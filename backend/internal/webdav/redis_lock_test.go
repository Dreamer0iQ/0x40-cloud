package webdav

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	xwebdav "golang.org/x/net/webdav"
)

func TestRedisLockSystem_ParseEntryHandlesCorruptedEntriesWithoutLuaError(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	ls := NewRedisLockSystem(rdb)
	now := time.Now().UTC().Truncate(time.Millisecond)

	// Create one valid lock first.
	validTok, err := ls.Create(now, xwebdav.LockDetails{
		Root:     "/keep.txt",
		Duration: 10 * time.Minute,
		OwnerXML: "<owner>valid</owner>",
	})
	if err != nil {
		t.Fatalf("Create(/keep.txt): %v", err)
	}

	// Inject corrupted/truncated entries covering every nil delimiter position (p1..p6),
	// non-numeric fields, negative rootLen, and out-of-bounds rootLen > #val.
	corrupted := map[string]string{
		"corrupt-empty":        "",
		"corrupt-no-p2":        "0|12345",
		"corrupt-no-p3":        "0|12345|hold",
		"corrupt-no-p4":        "0|12345|hold|0",
		"corrupt-no-p5":        "0|12345|hold|0|60000000000",
		"corrupt-no-p6":        "0|12345|hold|0|60000000000|5",
		"corrupt-neg-rootlen":  "0|9999999999999||0|60000000000|-5|/docs",
		"corrupt-oob-rootlen":  "0|9999999999999||0|60000000000|9999|/docs",
		"corrupt-non-numeric":  "bad|nan||nan|60000000000|nan|/docs",
	}
	ctx := context.Background()
	for field, val := range corrupted {
		if err := rdb.HSet(ctx, davRedisGlobalLockKey, field, val).Err(); err != nil {
			t.Fatalf("HSet(%s): %v", field, err)
		}
	}

	// Direct execution of release-hold and renew-hold Lua scripts against corrupted entries
	// must NOT raise any Lua runtime error.
	if err := davRedisReleaseHoldScript.Run(ctx, rdb, []string{davRedisGlobalLockKey}, "hold", "corrupt-no-p2", "corrupt-oob-rootlen").Err(); err != nil {
		t.Fatalf("davRedisReleaseHoldScript failed on corrupted entries: %v", err)
	}
	if renewed, err := davRedisRenewHoldScript.Run(
		ctx,
		rdb,
		[]string{davRedisGlobalLockKey},
		now.UnixMilli(),
		"hold",
		now.Add(time.Minute).UnixMilli(),
		davRedisLockKeyGraceMs,
		"corrupt-no-p3",
		"corrupt-neg-rootlen",
	).Int64(); err != nil || renewed != 0 {
		t.Fatalf("davRedisRenewHoldScript on corrupted entries: renewed=%d err=%v", renewed, err)
	}

	// Create triggers prune_and_load, which must cleanly prune every corrupted entry
	// without raising any Lua error while keeping the valid /keep.txt lock intact.
	newTok, err := ls.Create(now, xwebdav.LockDetails{
		Root:     "/other.txt",
		Duration: 5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("Create(/other.txt) with corrupted hash entries: %v", err)
	}

	// Every corrupted entry should have been pruned from Redis.
	for field := range corrupted {
		exists, err := rdb.HExists(ctx, davRedisGlobalLockKey, field).Result()
		if err != nil {
			t.Fatalf("HExists(%s): %v", field, err)
		}
		if exists {
			t.Errorf("expected corrupted lock entry %q to be pruned", field)
		}
	}

	// Valid locks remain fully functional (Confirm, Refresh, Unlock).
	if _, err := ls.Create(now, xwebdav.LockDetails{Root: "/keep.txt", Duration: time.Minute}); !errors.Is(err, xwebdav.ErrLocked) {
		t.Fatalf("expected /keep.txt to remain locked, got %v", err)
	}
	release, err := ls.Confirm(now, "/keep.txt", "", xwebdav.Condition{Token: validTok})
	if err != nil {
		t.Fatalf("Confirm(/keep.txt): %v", err)
	}
	release()
	if err := ls.Unlock(now, validTok); err != nil {
		t.Fatalf("Unlock(validTok): %v", err)
	}
	if err := ls.Unlock(now, newTok); err != nil {
		t.Fatalf("Unlock(newTok): %v", err)
	}
}
