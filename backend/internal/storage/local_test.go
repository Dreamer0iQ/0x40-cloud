package storage

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
)

func TestLocalBackendCRUDAndRanges(t *testing.T) {
	baseDir := t.TempDir()
	b, err := NewLocalBackend(baseDir)
	if err != nil {
		t.Fatalf("NewLocalBackend failed: %v", err)
	}

	if b.Name() != "local" {
		t.Fatalf("Name()=%q, want local", b.Name())
	}
	info := b.Info()
	if info["backend"] != "local" || info["path"] != filepath.Clean(baseDir) {
		t.Fatalf("unexpected Info(): %#v", info)
	}

	ctx := context.Background()
	key := "users/42/550e8400-e29b-41d4-a716-446655440000.enc"
	payload := []byte("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")

	// Put
	if err := b.Put(ctx, key, bytes.NewReader(payload), int64(len(payload))); err != nil {
		t.Fatalf("Put failed: %v", err)
	}

	// Verify restrictive permissions on written file and parent directory.
	fullPath := filepath.Join(baseDir, filepath.FromSlash(key))
	fileInfo, err := os.Stat(fullPath)
	if err != nil {
		t.Fatalf("os.Stat written file: %v", err)
	}
	if perm := fileInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("file perm=%#o, want 0600", perm)
	}
	dirInfo, err := os.Stat(filepath.Dir(fullPath))
	if err != nil {
		t.Fatalf("os.Stat parent dir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("parent dir perm=%#o, want 0700", perm)
	}

	// Stat
	sz, err := b.Stat(ctx, key)
	if err != nil {
		t.Fatalf("Stat failed: %v", err)
	}
	if sz != int64(len(payload)) {
		t.Fatalf("Stat size=%d, want %d", sz, len(payload))
	}

	// Get
	rc, gotSize, err := b.Get(ctx, key)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	gotBytes, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatalf("ReadAll Get: %v", err)
	}
	if gotSize != int64(len(payload)) || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("Get mismatch: size=%d, body=%q", gotSize, gotBytes)
	}

	// GetRange cases
	rangeTests := []struct {
		offset int64
		length int64
		want   []byte
	}{
		{0, 10, payload[0:10]},
		{10, 26, payload[10:36]},
		{int64(len(payload)) - 5, 5, payload[len(payload)-5:]},
		{int64(len(payload)) - 3, 100, payload[len(payload)-3:]}, // clamped at EOF
		{5, 0, []byte{}},
	}
	for _, tc := range rangeTests {
		rrc, err := b.GetRange(ctx, key, tc.offset, tc.length)
		if err != nil {
			t.Fatalf("GetRange(%d, %d) failed: %v", tc.offset, tc.length, err)
		}
		got, err := io.ReadAll(rrc)
		_ = rrc.Close()
		if err != nil {
			t.Fatalf("ReadAll GetRange(%d, %d): %v", tc.offset, tc.length, err)
		}
		if !bytes.Equal(got, tc.want) {
			t.Fatalf("GetRange(%d, %d)=%q, want %q", tc.offset, tc.length, got, tc.want)
		}
	}

	// Invalid ranges
	if _, err := b.GetRange(ctx, key, -1, 5); !errors.Is(err, ErrInvalidRange) {
		t.Fatalf("expected ErrInvalidRange for negative offset, got %v", err)
	}
	if _, err := b.GetRange(ctx, key, 0, -5); !errors.Is(err, ErrInvalidRange) {
		t.Fatalf("expected ErrInvalidRange for negative length, got %v", err)
	}
	if _, err := b.GetRange(ctx, key, int64(len(payload))+1, 5); !errors.Is(err, ErrInvalidRange) {
		t.Fatalf("expected ErrInvalidRange for offset past EOF, got %v", err)
	}

	// Atomic overwrite
	updated := []byte("overwritten-content")
	if err := b.Put(ctx, key, bytes.NewReader(updated), int64(len(updated))); err != nil {
		t.Fatalf("overwrite Put failed: %v", err)
	}
	rc2, sz2, err := b.Get(ctx, key)
	if err != nil {
		t.Fatalf("Get after overwrite failed: %v", err)
	}
	got2, _ := io.ReadAll(rc2)
	_ = rc2.Close()
	if sz2 != int64(len(updated)) || !bytes.Equal(got2, updated) {
		t.Fatalf("overwrite mismatch: size=%d, data=%q", sz2, got2)
	}

	// Delete + verify gone + idempotent delete
	if err := b.Delete(ctx, key); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	if _, err := b.Stat(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after Delete, got %v", err)
	}
	if _, _, err := b.Get(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on Get after Delete, got %v", err)
	}
	if err := b.Delete(ctx, key); err != nil {
		t.Fatalf("idempotent Delete failed: %v", err)
	}
}

func TestLocalBackendDiskUsageAndHealthCheck(t *testing.T) {
	baseDir := t.TempDir()
	b, err := NewLocalBackend(baseDir)
	if err != nil {
		t.Fatalf("NewLocalBackend failed: %v", err)
	}
	ctx := context.Background()

	total, free, ok := b.DiskUsage(ctx)
	if !ok {
		t.Fatal("expected DiskUsage available=true on local filesystem")
	}
	if total <= 0 || free < 0 || free > total {
		t.Fatalf("unexpected DiskUsage values: total=%d free=%d", total, free)
	}

	if err := b.HealthCheck(ctx); err != nil {
		t.Fatalf("HealthCheck failed: %v", err)
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := b.HealthCheck(canceled); err == nil {
		t.Fatal("expected HealthCheck to fail on canceled context")
	}
}

func TestLocalBackendPathTraversalRejection(t *testing.T) {
	baseDir := t.TempDir()
	b, err := NewLocalBackend(baseDir)
	if err != nil {
		t.Fatalf("NewLocalBackend failed: %v", err)
	}
	ctx := context.Background()

	badKeys := []string{
		"",
		"/",
		"/etc/passwd",
		"..",
		".",
		"../outside.txt",
		"users/../../outside.txt",
		"users/1/../2/file.enc",
		"users/./1/file.enc",
		"users//1/file.enc",
		"users/1/file.enc/",
		`users\1\file.enc`,
		"users/1/file\x00.enc",
		"users/1/file\n.enc",
	}

	for _, key := range badKeys {
		if err := b.Put(ctx, key, bytes.NewReader([]byte("x")), 1); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("Put(%q): expected ErrInvalidKey, got %v", key, err)
		}
		if _, _, err := b.Get(ctx, key); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("Get(%q): expected ErrInvalidKey, got %v", key, err)
		}
		if _, err := b.GetRange(ctx, key, 0, 1); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("GetRange(%q): expected ErrInvalidKey, got %v", key, err)
		}
		if _, err := b.Stat(ctx, key); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("Stat(%q): expected ErrInvalidKey, got %v", key, err)
		}
		if err := b.Delete(ctx, key); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("Delete(%q): expected ErrInvalidKey, got %v", key, err)
		}
	}
}

func TestNewFromConfigAndS3Metadata(t *testing.T) {
	ctx := context.Background()

	localDir := t.TempDir()
	lb, err := NewFromConfig(ctx, config.StorageConfig{
		Backend: "local",
		Path:    localDir,
	})
	if err != nil {
		t.Fatalf("NewFromConfig(local) failed: %v", err)
	}
	if lb.Name() != "local" {
		t.Fatalf("expected local backend, got %q", lb.Name())
	}

	s3Cfg := config.S3Config{
		Endpoint:     "https://s3.example.com",
		Region:       "eu-central-1",
		Bucket:       "my-bucket",
		AccessKey:    "SUPER_SECRET_ACCESS_KEY",
		SecretKey:    "SUPER_SECRET_KEY_VALUE",
		UsePathStyle: true,
		Prefix:       "/tenant-a/",
	}
	sb, err := NewFromConfig(ctx, config.StorageConfig{
		Backend: "s3",
		S3:      s3Cfg,
	})
	if err != nil {
		t.Fatalf("NewFromConfig(s3) failed: %v", err)
	}
	if sb.Name() != "s3" {
		t.Fatalf("expected s3 backend, got %q", sb.Name())
	}

	info := sb.Info()
	if info["backend"] != "s3" || info["bucket"] != "my-bucket" || info["region"] != "eu-central-1" || info["endpoint"] != "https://s3.example.com" {
		t.Fatalf("unexpected S3 Info(): %#v", info)
	}
	for k, v := range info {
		if s, ok := v.(string); ok {
			if s == s3Cfg.AccessKey || s == s3Cfg.SecretKey {
				t.Fatalf("S3 Info() leaked credential in field %q", k)
			}
		}
	}

	total, free, avail := sb.DiskUsage(ctx)
	if total != 0 || free != 0 || avail {
		t.Fatalf("expected S3 DiskUsage (0,0,false), got (%d,%d,%v)", total, free, avail)
	}

	s3Impl := sb.(*S3Backend)
	gotKey, err := s3Impl.objectKey("users/1/file.enc")
	if err != nil || gotKey != "tenant-a/users/1/file.enc" {
		t.Fatalf("objectKey prefix mismatch: key=%q err=%v", gotKey, err)
	}
	if _, err := s3Impl.objectKey("../escape"); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey for S3 traversal key, got %v", err)
	}

	// Verify S3 listPrefix & stripKeyPrefix helpers with configured tenant prefix.
	lp, err := s3Impl.listPrefix("")
	if err != nil || lp != "tenant-a/" {
		t.Fatalf("listPrefix(\"\")=%q err=%v, want tenant-a/", lp, err)
	}
	lp, err = s3Impl.listPrefix("/users/")
	if err != nil || lp != "tenant-a/users/" {
		t.Fatalf("listPrefix(\"/users/\")=%q err=%v, want tenant-a/users/", lp, err)
	}
	if stripped, ok := s3Impl.stripKeyPrefix("tenant-a/users/1/file.enc"); !ok || stripped != "users/1/file.enc" {
		t.Fatalf("stripKeyPrefix valid=%q ok=%v", stripped, ok)
	}
	if _, ok := s3Impl.stripKeyPrefix("tenant-a/users/"); ok {
		t.Fatal("stripKeyPrefix should skip directory marker ending in /")
	}
	if _, ok := s3Impl.stripKeyPrefix("tenant-b/users/1/file.enc"); ok {
		t.Fatal("stripKeyPrefix should skip keys outside prefix")
	}

	if _, err := NewFromConfig(ctx, config.StorageConfig{Backend: "gcs"}); err == nil {
		t.Fatal("expected error for unsupported storage backend")
	}
}

func TestLocalBackendList(t *testing.T) {
	baseDir := t.TempDir()
	b, err := NewLocalBackend(baseDir)
	if err != nil {
		t.Fatalf("NewLocalBackend failed: %v", err)
	}
	ctx := context.Background()

	expected := map[string][]byte{
		"_0x40/manifest.enc": []byte("manifest-bytes"),
		"thumbs/1/t1.enc":    []byte("thumb-1"),
		"users/1/a.enc":      []byte("alpha"),
		"users/1/b.enc":      []byte("bravo-123"),
		"users/2/c.enc":      []byte("charlie"),
	}
	for k, v := range expected {
		if err := b.Put(ctx, k, bytes.NewReader(v), int64(len(v))); err != nil {
			t.Fatalf("Put(%q) failed: %v", k, err)
		}
	}

	// Plant .tmp-* temporary files that must be skipped by List.
	tmpRoot := filepath.Join(baseDir, ".tmp-orphan-root")
	tmpNested := filepath.Join(baseDir, "users", "1", ".tmp-partial-upload")
	if err := os.WriteFile(tmpRoot, []byte("junk"), 0o600); err != nil {
		t.Fatalf("write tmpRoot: %v", err)
	}
	if err := os.WriteFile(tmpNested, []byte("junk"), 0o600); err != nil {
		t.Fatalf("write tmpNested: %v", err)
	}

	collect := func(prefix string) ([]string, map[string]ObjectInfo) {
		t.Helper()
		var keys []string
		byKey := make(map[string]ObjectInfo)
		if err := b.List(ctx, prefix, func(info ObjectInfo) error {
			keys = append(keys, info.Key)
			byKey[info.Key] = info
			return nil
		}); err != nil {
			t.Fatalf("List(%q) failed: %v", prefix, err)
		}
		sort.Strings(keys)
		return keys, byKey
	}

	// 1. Empty prefix lists everything except dirs and .tmp-* files.
	allKeys, byKey := collect("")
	wantAll := []string{"_0x40/manifest.enc", "thumbs/1/t1.enc", "users/1/a.enc", "users/1/b.enc", "users/2/c.enc"}
	if len(allKeys) != len(wantAll) {
		t.Fatalf("List(\"\") keys=%v, want %v", allKeys, wantAll)
	}
	for i, k := range wantAll {
		if allKeys[i] != k {
			t.Fatalf("List(\"\")[%d]=%q, want %q", i, allKeys[i], k)
		}
		if byKey[k].Size != int64(len(expected[k])) {
			t.Fatalf("List(\"\") %q size=%d, want %d", k, byKey[k].Size, len(expected[k]))
		}
		if byKey[k].LastModified.IsZero() {
			t.Fatalf("List(\"\") %q has zero LastModified", k)
		}
	}

	// 2. Specific prefix (with and without leading slash).
	userKeys, _ := collect("users/")
	wantUsers := []string{"users/1/a.enc", "users/1/b.enc", "users/2/c.enc"}
	if len(userKeys) != len(wantUsers) {
		t.Fatalf("List(\"users/\")=%v, want %v", userKeys, wantUsers)
	}
	for i, k := range wantUsers {
		if userKeys[i] != k {
			t.Fatalf("List(\"users/\")[%d]=%q, want %q", i, userKeys[i], k)
		}
	}
	leadingSlashKeys, _ := collect("/users/1/")
	if len(leadingSlashKeys) != 2 || leadingSlashKeys[0] != "users/1/a.enc" || leadingSlashKeys[1] != "users/1/b.enc" {
		t.Fatalf("List(\"/users/1/\")=%v, want [users/1/a.enc users/1/b.enc]", leadingSlashKeys)
	}

	// 3. Nonexistent prefix returns nil and 0 items (not an error).
	missingKeys, _ := collect("nonexistent/subdir/")
	if len(missingKeys) != 0 {
		t.Fatalf("List(nonexistent)=%v, want empty", missingKeys)
	}
	missingNoSlash, _ := collect("nonexistent")
	if len(missingNoSlash) != 0 {
		t.Fatalf("List(nonexistent no slash)=%v, want empty", missingNoSlash)
	}

	// 4. Early cancellation via callback error stops cleanly.
	errStop := errors.New("stop early")
	seenCount := 0
	err = b.List(ctx, "", func(info ObjectInfo) error {
		seenCount++
		if seenCount == 2 {
			return errStop
		}
		return nil
	})
	if !errors.Is(err, errStop) {
		t.Fatalf("expected errStop, got %v", err)
	}
	if seenCount != 2 {
		t.Fatalf("expected callback to stop after 2 items, saw %d", seenCount)
	}

	// 5. Invalid prefixes rejected with ErrInvalidKey.
	badPrefixes := []string{
		"..",
		"../etc",
		"users/../secret",
		"/../secret",
		".",
		"users/./1/",
		"users//1/",
		`users\1\`,
		"users/\x00",
		"users/\n",
	}
	for _, bp := range badPrefixes {
		if err := b.List(ctx, bp, func(ObjectInfo) error { return nil }); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("List(%q): expected ErrInvalidKey, got %v", bp, err)
		}
	}

	// 6. Canceled context fails cleanly.
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := b.List(canceled, "", func(ObjectInfo) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestLocalBackend_ShortWriteRejectionAndGetRangeCancellation(t *testing.T) {
	ctx := context.Background()
	b, err := NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	defer b.Close()

	// Short write against explicit positive size must fail and not create the object.
	if err := b.Put(ctx, "users/1/short.enc", bytes.NewReader([]byte("abcd")), 10); err == nil {
		t.Fatalf("expected Put with short stream to fail")
	}
	if _, err := b.Stat(ctx, "users/1/short.enc"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected short-write object not to exist, got %v", err)
	}

	// Unknown-size stream (size < 0) succeeds normally.
	payload := []byte("0123456789abcdef")
	if err := b.Put(ctx, "users/1/unknown.enc", bytes.NewReader(payload), -1); err != nil {
		t.Fatalf("Put(size=-1): %v", err)
	}

	// GetRange wraps the reader with ctxReader so mid-read cancellation aborts immediately.
	readCtx, cancel := context.WithCancel(ctx)
	rc, err := b.GetRange(readCtx, "users/1/unknown.enc", 0, int64(len(payload)))
	if err != nil {
		t.Fatalf("GetRange: %v", err)
	}
	defer rc.Close()

	buf := make([]byte, 4)
	if n, err := rc.Read(buf); err != nil || n != 4 {
		t.Fatalf("first Read: n=%d err=%v", n, err)
	}
	cancel()
	if _, err := rc.Read(buf); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled after ctx cancel, got %v", err)
	}
}

func TestLocalBackend_SweepStaleTempFiles(t *testing.T) {
	ctx := context.Background()
	baseDir := t.TempDir()
	b, err := NewLocalBackend(baseDir)
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	defer b.Close()

	// Seed legitimate objects in users/, thumbs/, and reserved _0x40/.
	for k, v := range map[string]string{
		"users/1/real.enc":   "user-object",
		"thumbs/1/real.jpg":  "thumb-object",
		"_0x40/manifest.enc": "manifest-object",
	} {
		if err := b.Put(ctx, k, bytes.NewReader([]byte(v)), int64(len(v))); err != nil {
			t.Fatalf("Put(%s): %v", k, err)
		}
	}

	staleUserTmp := filepath.Join(baseDir, "users", "1", ".tmp-stale-user")
	staleThumbTmp := filepath.Join(baseDir, "thumbs", "1", ".tmp-stale-thumb")
	freshUserTmp := filepath.Join(baseDir, "users", "1", ".tmp-fresh-user")
	reservedTmp := filepath.Join(baseDir, "_0x40", ".tmp-reserved")
	rootTmp := filepath.Join(baseDir, ".tmp-root")
	tmpDir := filepath.Join(baseDir, "users", "1", ".tmp-dir")

	outsideDir := t.TempDir()
	outsideTarget := filepath.Join(outsideDir, "secret.txt")
	outsideDirTmp := filepath.Join(outsideDir, ".tmp-outside-victim")
	symlinkFile := filepath.Join(baseDir, "users", "1", ".tmp-symlink")
	symlinkDir := filepath.Join(baseDir, "users", "1", "symdir")

	for p, data := range map[string][]byte{
		staleUserTmp:  bytes.Repeat([]byte("A"), 1500),
		staleThumbTmp: bytes.Repeat([]byte("B"), 700),
		freshUserTmp:  bytes.Repeat([]byte("C"), 400),
		reservedTmp:   []byte("reserved"),
		rootTmp:       []byte("root"),
		outsideTarget: []byte("outside-secret"),
		outsideDirTmp: []byte("outside-tmp"),
	} {
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}
	if err := os.Mkdir(tmpDir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", tmpDir, err)
	}
	if err := os.Symlink(outsideTarget, symlinkFile); err != nil {
		t.Fatalf("symlink file: %v", err)
	}
	if err := os.Symlink(outsideDir, symlinkDir); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}

	oldMod := time.Now().Add(-30 * time.Hour)
	freshMod := time.Now().Add(-1 * time.Hour)
	for _, p := range []string{staleUserTmp, staleThumbTmp, reservedTmp, rootTmp, outsideDirTmp} {
		_ = os.Chtimes(p, oldMod, oldMod)
	}
	_ = os.Chtimes(freshUserTmp, freshMod, freshMod)

	// 1. Periodic sweep (maxAge = 24h) removes ONLY stale .tmp-* regular files in users/ and thumbs/.
	count, bytesReclaimed, err := b.SweepStaleTempFiles(ctx, 24*time.Hour)
	if err != nil {
		t.Fatalf("SweepStaleTempFiles(24h): %v", err)
	}
	if count != 2 || bytesReclaimed != 2200 {
		t.Fatalf("SweepStaleTempFiles(24h) = (%d, %d), want (2, 2200)", count, bytesReclaimed)
	}
	for _, gone := range []string{staleUserTmp, staleThumbTmp} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be deleted, stat err=%v", gone, err)
		}
	}
	for _, kept := range []string{
		freshUserTmp,
		reservedTmp,
		rootTmp,
		tmpDir,
		outsideTarget,
		outsideDirTmp,
		filepath.Join(baseDir, "users", "1", "real.enc"),
		filepath.Join(baseDir, "thumbs", "1", "real.jpg"),
		filepath.Join(baseDir, "_0x40", "manifest.enc"),
	} {
		if _, err := os.Stat(kept); err != nil {
			t.Fatalf("expected %s to be preserved, stat err=%v", kept, err)
		}
	}
	if _, err := os.Lstat(symlinkFile); err != nil {
		t.Fatalf("expected symlink file skipped, lstat err=%v", err)
	}
	if _, err := os.Lstat(symlinkDir); err != nil {
		t.Fatalf("expected symlink dir skipped, lstat err=%v", err)
	}

	// 2. Startup crash-recovery sweep (maxAge = 0) removes remaining fresh .tmp-* under users/.
	count2, bytes2, err := b.SweepStaleTempFiles(ctx, 0)
	if err != nil {
		t.Fatalf("SweepStaleTempFiles(0): %v", err)
	}
	if count2 != 1 || bytes2 != 400 {
		t.Fatalf("SweepStaleTempFiles(0) = (%d, %d), want (1, 400)", count2, bytes2)
	}
	if _, err := os.Stat(freshUserTmp); !os.IsNotExist(err) {
		t.Fatalf("expected freshUserTmp removed on maxAge=0 sweep, stat err=%v", err)
	}

	// 3. Canceled context returns context.Canceled cleanly.
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := b.SweepStaleTempFiles(canceled, 24*time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatalf("SweepStaleTempFiles(canceled) = %v, want context.Canceled", err)
	}
}

func TestLocalBackend_StatInfo(t *testing.T) {
	ctx := context.Background()
	baseDir := t.TempDir()
	b, err := NewLocalBackend(baseDir)
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	defer b.Close()

	var provider StatInfoProvider = b
	key := "_0x40/manifest.enc"
	payload := []byte("sealed-manifest-payload")
	if err := b.Put(ctx, key, bytes.NewReader(payload), int64(len(payload))); err != nil {
		t.Fatalf("Put: %v", err)
	}

	wantMod := time.Date(2026, 6, 15, 10, 20, 30, 0, time.UTC)
	fullPath := filepath.Join(baseDir, filepath.FromSlash(key))
	if err := os.Chtimes(fullPath, wantMod, wantMod); err != nil {
		t.Fatalf("Chtimes: %v", err)
	}

	info, err := provider.StatInfo(ctx, key)
	if err != nil {
		t.Fatalf("StatInfo(%q): %v", key, err)
	}
	if info.Key != key || info.Size != int64(len(payload)) {
		t.Fatalf("StatInfo = %+v, want key=%q size=%d", info, key, len(payload))
	}
	if info.LastModified.Location() != time.UTC || !info.LastModified.Equal(wantMod) {
		t.Fatalf("StatInfo LastModified = %v (loc=%v), want %v UTC", info.LastModified, info.LastModified.Location(), wantMod)
	}

	if _, err := provider.StatInfo(ctx, "_0x40/missing.enc"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing key, got %v", err)
	}
	if _, err := provider.StatInfo(ctx, "_0x40"); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey for directory key, got %v", err)
	}
	if _, err := provider.StatInfo(ctx, "../escape"); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey for traversal key, got %v", err)
	}

	// Symlink rejection.
	outsideFile := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	linkPath := filepath.Join(baseDir, "_0x40", "link.enc")
	if err := os.Symlink(outsideFile, linkPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, err := provider.StatInfo(ctx, "_0x40/link.enc"); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey for symlink, got %v", err)
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := provider.StatInfo(canceled, key); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

