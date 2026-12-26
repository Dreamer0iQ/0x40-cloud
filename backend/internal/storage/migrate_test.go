package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"testing"
)

func mustPut(t *testing.T, b Backend, key string, data []byte) {
	t.Helper()
	if err := b.Put(context.Background(), key, bytes.NewReader(data), int64(len(data))); err != nil {
		t.Fatalf("Put(%q) failed: %v", key, err)
	}
}

func mustReadAll(t *testing.T, b Backend, key string) []byte {
	t.Helper()
	rc, _, err := b.Get(context.Background(), key)
	if err != nil {
		t.Fatalf("Get(%q) failed: %v", key, err)
	}
	defer rc.Close()
	data, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll(%q) failed: %v", key, err)
	}
	return data
}

func TestMigrateFullCopyAndIdempotentRerun(t *testing.T) {
	ctx := context.Background()
	src, err := NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend(src): %v", err)
	}
	dst, err := NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend(dst): %v", err)
	}

	objects := map[string][]byte{
		"users/1/file-a.enc":     []byte("ciphertext-alpha-payload"),
		"users/2/file-b.enc":     bytes.Repeat([]byte("B"), 8192),
		"thumbs/1/thumb-a.enc":   []byte("thumb-bytes"),
		"_0x40/manifest.enc":     []byte("pq-sealed-manifest"),
		"users/3/empty-blob.enc": {},
	}
	var totalBytes int64
	for k, v := range objects {
		mustPut(t, src, k, v)
		totalBytes += int64(len(v))
	}

	// First run: full copy
	var mu sync.Mutex
	actions := make(map[string]int)
	report, err := Migrate(ctx, src, dst, MigrateOptions{
		Concurrency: 4,
		ProgressFn: func(p MigrateProgress) {
			mu.Lock()
			actions[p.Action]++
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("Migrate full copy failed: %v", err)
	}
	if report.Scanned != int64(len(objects)) || report.Copied != int64(len(objects)) || report.Skipped != 0 || report.Deleted != 0 || report.Failed != 0 {
		t.Fatalf("unexpected first-run report: %+v", report)
	}
	if report.BytesCopied != totalBytes {
		t.Fatalf("BytesCopied=%d, want %d", report.BytesCopied, totalBytes)
	}
	if actions["copied"] != len(objects) {
		t.Fatalf("progress copied=%d, want %d", actions["copied"], len(objects))
	}

	// Verify byte-for-byte fidelity on dst and preservation on src
	for k, want := range objects {
		gotDst := mustReadAll(t, dst, k)
		if !bytes.Equal(gotDst, want) {
			t.Fatalf("dst %q content mismatch", k)
		}
		if _, err := src.Stat(ctx, k); err != nil {
			t.Fatalf("src %q should still exist: %v", k, err)
		}
	}

	// Second run: idempotent re-run -> all skipped
	report2, err := Migrate(ctx, src, dst, MigrateOptions{Concurrency: 4})
	if err != nil {
		t.Fatalf("Migrate idempotent rerun failed: %v", err)
	}
	if report2.Scanned != int64(len(objects)) || report2.Copied != 0 || report2.Skipped != int64(len(objects)) || report2.BytesCopied != 0 || report2.Failed != 0 {
		t.Fatalf("unexpected rerun report: %+v", report2)
	}

	// Simulate truncated partial file on dst -> should be overwritten on next run
	mustPut(t, dst, "users/2/file-b.enc", []byte("partial"))
	report3, err := Migrate(ctx, src, dst, MigrateOptions{Concurrency: 2})
	if err != nil {
		t.Fatalf("Migrate partial repair failed: %v", err)
	}
	if report3.Copied != 1 || report3.Skipped != int64(len(objects)-1) {
		t.Fatalf("expected 1 recopied and %d skipped, got %+v", len(objects)-1, report3)
	}
	if !bytes.Equal(mustReadAll(t, dst, "users/2/file-b.enc"), objects["users/2/file-b.enc"]) {
		t.Fatal("repaired object content mismatch")
	}
}

func TestMigrateDryRun(t *testing.T) {
	ctx := context.Background()
	src, err := NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend(src): %v", err)
	}
	dst, err := NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend(dst): %v", err)
	}

	mustPut(t, src, "users/1/a.enc", []byte("aaa"))
	mustPut(t, src, "users/1/b.enc", []byte("bbbb"))
	mustPut(t, dst, "users/1/b.enc", []byte("bbbb"))

	report, err := Migrate(ctx, src, dst, MigrateOptions{
		DryRun:       true,
		DeleteSource: true, // must NOT delete in DryRun!
		Concurrency:  2,
	})
	if err != nil {
		t.Fatalf("Migrate DryRun failed: %v", err)
	}
	if report.Scanned != 2 || report.Copied != 0 || report.Skipped != 1 || report.Deleted != 0 || report.BytesCopied != 0 || report.Failed != 0 {
		t.Fatalf("unexpected DryRun report: %+v", report)
	}

	// Destination must not receive a.enc, and source must retain both objects.
	if _, err := dst.Stat(ctx, "users/1/a.enc"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected a.enc absent on dst after DryRun, got err=%v", err)
	}
	if _, err := src.Stat(ctx, "users/1/a.enc"); err != nil {
		t.Fatalf("src a.enc unexpectedly deleted in DryRun: %v", err)
	}
	if _, err := src.Stat(ctx, "users/1/b.enc"); err != nil {
		t.Fatalf("src b.enc unexpectedly deleted in DryRun: %v", err)
	}
}

func TestMigrateDeleteSourceAndPrefixFilter(t *testing.T) {
	ctx := context.Background()
	src, err := NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend(src): %v", err)
	}
	dst, err := NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend(dst): %v", err)
	}

	mustPut(t, src, "users/1/a.enc", []byte("payload-a"))
	mustPut(t, src, "users/2/b.enc", []byte("payload-b"))
	mustPut(t, src, "thumbs/1/t.enc", []byte("thumb-data"))
	mustPut(t, src, "_0x40/manifest.enc", []byte("manifest"))

	// Pre-populate users/2/b.enc on dst so we test DeleteSource on BOTH copied and skipped objects.
	mustPut(t, dst, "users/2/b.enc", []byte("payload-b"))

	report, err := Migrate(ctx, src, dst, MigrateOptions{
		Prefix:       "users/",
		Concurrency:  4,
		DeleteSource: true,
	})
	if err != nil {
		t.Fatalf("Migrate with prefix & DeleteSource failed: %v", err)
	}
	if report.Scanned != 2 || report.Copied != 1 || report.Skipped != 1 || report.Deleted != 2 || report.Failed != 0 {
		t.Fatalf("unexpected prefix+delete report: %+v", report)
	}

	// Both users/* objects must exist on dst and be deleted from src.
	if !bytes.Equal(mustReadAll(t, dst, "users/1/a.enc"), []byte("payload-a")) {
		t.Fatal("dst users/1/a.enc mismatch")
	}
	if !bytes.Equal(mustReadAll(t, dst, "users/2/b.enc"), []byte("payload-b")) {
		t.Fatal("dst users/2/b.enc mismatch")
	}
	for _, k := range []string{"users/1/a.enc", "users/2/b.enc"} {
		if _, err := src.Stat(ctx, k); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expected src %q deleted, got err=%v", k, err)
		}
	}

	// Non-matching prefixes must remain untouched on src and absent on dst.
	for _, k := range []string{"thumbs/1/t.enc", "_0x40/manifest.enc"} {
		if _, err := src.Stat(ctx, k); err != nil {
			t.Fatalf("src %q should be untouched: %v", k, err)
		}
		if _, err := dst.Stat(ctx, k); !errors.Is(err, ErrNotFound) {
			t.Fatalf("dst %q should not have been copied, got err=%v", k, err)
		}
	}
}

func TestMigrateConcurrencyAndRace(t *testing.T) {
	ctx := context.Background()
	src, err := NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend(src): %v", err)
	}
	dst, err := NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend(dst): %v", err)
	}

	const totalObjects = 64
	for i := range totalObjects {
		key := fmt.Sprintf("users/%d/obj-%03d.enc", i%8, i)
		payload := bytes.Repeat([]byte{byte(i)}, (i%17+1)*256)
		mustPut(t, src, key, payload)
	}

	// Also test concurrency clamping (> 32 clamped to 32) and non-thread-safe ProgressFn caller slice
	var seen []MigrateProgress
	report, err := Migrate(ctx, src, dst, MigrateOptions{
		Concurrency: 64,
		ProgressFn: func(p MigrateProgress) {
			seen = append(seen, p)
		},
	})
	if err != nil {
		t.Fatalf("concurrent Migrate failed: %v", err)
	}
	if report.Scanned != totalObjects || report.Copied != totalObjects || report.Failed != 0 {
		t.Fatalf("unexpected concurrent report: %+v", report)
	}
	if len(seen) != totalObjects {
		t.Fatalf("progress events=%d, want %d", len(seen), totalObjects)
	}

	for i := range totalObjects {
		key := fmt.Sprintf("users/%d/obj-%03d.enc", i%8, i)
		want := bytes.Repeat([]byte{byte(i)}, (i%17+1)*256)
		got := mustReadAll(t, dst, key)
		if !bytes.Equal(got, want) {
			t.Fatalf("object %q content mismatch after concurrent migration", key)
		}
	}
}

func TestMigrateContextCancellation(t *testing.T) {
	src, err := NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend(src): %v", err)
	}
	dst, err := NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend(dst): %v", err)
	}
	mustPut(t, src, "users/1/file.enc", []byte("data"))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	report, err := Migrate(ctx, src, dst, MigrateOptions{Concurrency: 2})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if report == nil {
		t.Fatal("expected non-nil MigrateReport even on error")
	}
}

type failingKeyBackend struct {
	Backend
	failKey string
}

func (f *failingKeyBackend) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	if key == f.failKey {
		return errors.New("simulated put failure")
	}
	return f.Backend.Put(ctx, key, r, size)
}

func TestMigrate_SHA256VerificationTwoPassDeleteAndDefaultPrefixes(t *testing.T) {
	ctx := context.Background()
	src, err := NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend(src): %v", err)
	}
	dst, err := NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend(dst): %v", err)
	}

	// 1. Same-size corrupted destination object MUST NOT be skipped; must be repaired via SHA-256 check (SEC-42).
	mustPut(t, src, "users/1/good.enc", []byte("GOOD-PAYLOAD-123"))
	mustPut(t, dst, "users/1/good.enc", []byte("CORRUPTED---1234")) // identical 16-byte length!
	// Stray file outside users/, thumbs/, _0x40/ MUST NOT be migrated when Prefix == "".
	mustPut(t, src, "0x40.db", []byte("sqlite-db-secret"))
	mustPut(t, src, "other/stray.txt", []byte("stray"))

	rep, err := Migrate(ctx, src, dst, MigrateOptions{Concurrency: 2})
	if err != nil {
		t.Fatalf("Migrate repair: %v", err)
	}
	if rep.Scanned != 1 || rep.Copied != 1 || rep.Skipped != 0 {
		t.Fatalf("expected 1 scanned/copied (ignoring stray & repairing same-size mismatch), got %+v", rep)
	}
	if !bytes.Equal(mustReadAll(t, dst, "users/1/good.enc"), []byte("GOOD-PAYLOAD-123")) {
		t.Fatal("corrupted same-size destination was not repaired")
	}
	if _, err := dst.Stat(ctx, "0x40.db"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("stray 0x40.db should not have been migrated, err=%v", err)
	}
	if _, err := dst.Stat(ctx, "other/stray.txt"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("stray other/stray.txt should not have been migrated, err=%v", err)
	}

	// 2. Two-pass DeleteSource MUST NOT delete ANY source object if ANY object fails in Pass 1 (SEC-42).
	mustPut(t, src, "users/1/ok.enc", []byte("ok-data"))
	mustPut(t, src, "users/1/fail.enc", []byte("fail-data"))
	dst2, err := NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend(dst2): %v", err)
	}
	failingDst := &failingKeyBackend{Backend: dst2, failKey: "users/1/fail.enc"}

	rep2, err2 := Migrate(ctx, src, failingDst, MigrateOptions{
		Concurrency:  2,
		DeleteSource: true,
	})
	if err2 == nil || rep2.Failed == 0 {
		t.Fatalf("expected partial failure, rep=%+v err=%v", rep2, err2)
	}
	if rep2.Deleted != 0 {
		t.Fatalf("expected 0 source deletions when Failed > 0, got Deleted=%d", rep2.Deleted)
	}
	for _, k := range []string{"users/1/good.enc", "users/1/ok.enc", "users/1/fail.enc"} {
		if _, err := src.Stat(ctx, k); err != nil {
			t.Fatalf("source object %q was prematurely deleted despite migration error: %v", k, err)
		}
	}
}

type getCountingBackend struct {
	Backend
	mu       sync.Mutex
	getCalls int
}

func (g *getCountingBackend) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	g.mu.Lock()
	g.getCalls++
	g.mu.Unlock()
	return g.Backend.Get(ctx, key)
}

func (g *getCountingBackend) count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.getCalls
}

func TestMigrateDryRunSkipsDownloadsWhenDestSizeMatches(t *testing.T) {
	ctx := context.Background()
	srcLocal, err := NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend(src): %v", err)
	}
	dstLocal, err := NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend(dst): %v", err)
	}

	payload := bytes.Repeat([]byte("M"), 64*1024)
	mustPut(t, srcLocal, "users/1/big.enc", payload)
	mustPut(t, dstLocal, "users/1/big.enc", payload)
	mustPut(t, srcLocal, "users/1/new.enc", []byte("new-object"))

	srcSpy := &getCountingBackend{Backend: srcLocal}
	dstSpy := &getCountingBackend{Backend: dstLocal}

	rep, err := Migrate(ctx, srcSpy, dstSpy, MigrateOptions{
		DryRun:      true,
		Concurrency: 2,
	})
	if err != nil {
		t.Fatalf("Migrate(DryRun): %v", err)
	}
	if rep.Scanned != 2 || rep.Skipped != 1 || rep.Copied != 0 {
		t.Fatalf("unexpected DryRun report: %+v", rep)
	}
	if srcSpy.count() != 0 || dstSpy.count() != 0 {
		t.Fatalf("P2: expected 0 Get calls during DryRun when dest size matches, got src=%d dst=%d", srcSpy.count(), dstSpy.count())
	}
}

type checksumBatchSpyBackend struct {
	Backend
	getCalls         atomic.Int32
	statSHA256Calls  atomic.Int32
	deleteBatchCalls atomic.Int32
}

var (
	_ ChecksumProvider = (*checksumBatchSpyBackend)(nil)
	_ BatchDeleter     = (*checksumBatchSpyBackend)(nil)
)

func (c *checksumBatchSpyBackend) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	c.getCalls.Add(1)
	return c.Backend.Get(ctx, key)
}

func (c *checksumBatchSpyBackend) StatSHA256(ctx context.Context, key string) (int64, string, bool, error) {
	c.statSHA256Calls.Add(1)
	rc, sz, err := c.Backend.Get(ctx, key)
	if err != nil {
		return 0, "", false, err
	}
	defer rc.Close()
	h := sha256.New()
	n, err := io.Copy(h, rc)
	if err != nil {
		return 0, "", false, err
	}
	return max(sz, n), hex.EncodeToString(h.Sum(nil)), true, nil
}

func (c *checksumBatchSpyBackend) DeleteBatch(ctx context.Context, keys []string) (int, error) {
	c.deleteBatchCalls.Add(1)
	return DeleteBatch(ctx, c.Backend, keys)
}

func TestMigrate_ChecksumProviderAvoids2xEgressAndUsesDeleteBatch(t *testing.T) {
	ctx := context.Background()
	srcLocal, err := NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend(src): %v", err)
	}
	defer srcLocal.Close()
	dstLocal, err := NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend(dst): %v", err)
	}
	defer dstLocal.Close()

	mustPut(t, srcLocal, "users/1/new.enc", bytes.Repeat([]byte("N"), 4096))
	mustPut(t, srcLocal, "users/1/existing.enc", bytes.Repeat([]byte("E"), 4096))
	mustPut(t, dstLocal, "users/1/existing.enc", bytes.Repeat([]byte("E"), 4096))

	srcSpy := &checksumBatchSpyBackend{Backend: srcLocal}
	dstSpy := &checksumBatchSpyBackend{Backend: dstLocal}

	rep, err := Migrate(ctx, srcSpy, dstSpy, MigrateOptions{
		Concurrency:  2,
		DeleteSource: true,
	})
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if rep.Scanned != 2 || rep.Copied != 1 || rep.Skipped != 1 || rep.Deleted != 2 || rep.Failed != 0 {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if len(rep.VerifiedSourceKeys) != 2 {
		t.Fatalf("expected 2 VerifiedSourceKeys, got %v", rep.VerifiedSourceKeys)
	}
	// Destination must NEVER be downloaded (0 Get calls) when ChecksumProvider succeeds!
	if dstSpy.getCalls.Load() != 0 {
		t.Fatalf("expected 0 dst Get calls when ChecksumProvider is implemented, got %d", dstSpy.getCalls.Load())
	}
	if dstSpy.statSHA256Calls.Load() != 2 {
		t.Fatalf("expected 2 dst StatSHA256 calls (1 copied + 1 skipped), got %d", dstSpy.statSHA256Calls.Load())
	}
	// Source Pass 2 must use BatchDeleter.DeleteBatch.
	if srcSpy.deleteBatchCalls.Load() != 1 {
		t.Fatalf("expected 1 src DeleteBatch call in Pass 2, got %d", srcSpy.deleteBatchCalls.Load())
	}
}

type selfAssertedCorruptingBackend struct {
	Backend
	getCalls        atomic.Int32
	statVerifiedHit atomic.Int32
	corruptKey      string
}

var _ verifiedChecksumProvider = (*selfAssertedCorruptingBackend)(nil)

func (b *selfAssertedCorruptingBackend) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	if key == b.corruptKey {
		// Simulate silent multipart corruption on destination while keeping byte length identical.
		data, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		if len(data) > 0 {
			data[len(data)/2] ^= 0xFF
		}
		return b.Backend.Put(ctx, key, bytes.NewReader(data), int64(len(data)))
	}
	return b.Backend.Put(ctx, key, r, size)
}

func (b *selfAssertedCorruptingBackend) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	b.getCalls.Add(1)
	return b.Backend.Get(ctx, key)
}

func (b *selfAssertedCorruptingBackend) StatVerifiedSHA256(ctx context.Context, key string) (int64, string, bool, error) {
	b.statVerifiedHit.Add(1)
	sz, err := b.Backend.Stat(ctx, key)
	if err != nil {
		return 0, "", false, err
	}
	// Simulates multipart S3 where only self-asserted x-amz-meta-ox40-sha256 exists -> ok=false!
	return sz, "", false, nil
}

func TestMigrate_UnverifiedMetadataForcesReadBackAndProtectsDeleteSource(t *testing.T) {
	ctx := context.Background()
	srcLocal, err := NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend(src): %v", err)
	}
	defer srcLocal.Close()
	dstLocal, err := NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend(dst): %v", err)
	}
	defer dstLocal.Close()

	mustPut(t, srcLocal, "users/1/good.enc", bytes.Repeat([]byte("G"), 4096))
	mustPut(t, srcLocal, "users/1/corrupt.enc", bytes.Repeat([]byte("C"), 4096))

	dstSpy := &selfAssertedCorruptingBackend{
		Backend:    dstLocal,
		corruptKey: "users/1/corrupt.enc",
	}

	rep, err := Migrate(ctx, srcLocal, dstSpy, MigrateOptions{
		Concurrency:  2,
		DeleteSource: true,
	})
	if err == nil || rep.Failed != 1 {
		t.Fatalf("expected verification failure for corrupted destination, got rep=%+v err=%v", rep, err)
	}
	if rep.Deleted != 0 {
		t.Fatalf("expected 0 source deletions when destination read-back hash mismatches, got %d", rep.Deleted)
	}
	if dstSpy.statVerifiedHit.Load() < 2 {
		t.Fatalf("expected StatVerifiedSHA256 to be consulted for both objects, got %d", dstSpy.statVerifiedHit.Load())
	}
	if dstSpy.getCalls.Load() < 2 {
		t.Fatalf("expected real dst.Get read-back hashing when StatVerifiedSHA256 returns ok=false, got %d", dstSpy.getCalls.Load())
	}
	// Both source objects MUST still exist!
	for _, k := range []string{"users/1/good.enc", "users/1/corrupt.enc"} {
		if _, statErr := srcLocal.Stat(ctx, k); statErr != nil {
			t.Fatalf("source object %q was deleted despite failed read-back verification: %v", k, statErr)
		}
	}
}

type duplicateListBackend struct {
	Backend
}

func (d *duplicateListBackend) List(ctx context.Context, prefix string, fn func(ObjectInfo) error) error {
	return d.Backend.List(ctx, prefix, func(info ObjectInfo) error {
		if err := fn(info); err != nil {
			return err
		}
		// Simulate duplicate emission from an eventually consistent listing backend.
		return fn(info)
	})
}

func TestMigrate_VerifiedSourceKeysPopulatedWithoutDeleteSource(t *testing.T) {
	ctx := context.Background()
	srcLocal, err := NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend(src): %v", err)
	}
	defer srcLocal.Close()
	dstLocal, err := NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend(dst): %v", err)
	}
	defer dstLocal.Close()

	mustPut(t, srcLocal, "users/2/copied.enc", []byte("copied-payload"))
	mustPut(t, srcLocal, "users/1/skipped.enc", []byte("already-verified"))
	mustPut(t, dstLocal, "users/1/skipped.enc", []byte("already-verified"))
	mustPut(t, srcLocal, "_0x40/manifest.enc", []byte("manifest-payload"))

	// DryRun must leave VerifiedSourceKeys empty.
	dryRep, err := Migrate(ctx, srcLocal, dstLocal, MigrateOptions{
		DryRun:       true,
		DeleteSource: false,
		Concurrency:  2,
	})
	if err != nil {
		t.Fatalf("Migrate(DryRun): %v", err)
	}
	if len(dryRep.VerifiedSourceKeys) != 0 {
		t.Fatalf("expected empty VerifiedSourceKeys in DryRun, got %v", dryRep.VerifiedSourceKeys)
	}

	// Real migration with DeleteSource=false and duplicate listing emissions must still
	// return every copied AND skipped-verified key, sorted and deduplicated.
	rep, err := Migrate(ctx, &duplicateListBackend{Backend: srcLocal}, dstLocal, MigrateOptions{
		DryRun:       false,
		DeleteSource: false,
		Concurrency:  1,
	})
	if err != nil {
		t.Fatalf("Migrate(DeleteSource=false): %v", err)
	}
	want := []string{"_0x40/manifest.enc", "users/1/skipped.enc", "users/2/copied.enc"}
	if len(rep.VerifiedSourceKeys) != len(want) {
		t.Fatalf("VerifiedSourceKeys = %v, want %v", rep.VerifiedSourceKeys, want)
	}
	for i, k := range want {
		if rep.VerifiedSourceKeys[i] != k {
			t.Fatalf("VerifiedSourceKeys[%d] = %q, want %q (full=%v)", i, rep.VerifiedSourceKeys[i], k, rep.VerifiedSourceKeys)
		}
	}
}
