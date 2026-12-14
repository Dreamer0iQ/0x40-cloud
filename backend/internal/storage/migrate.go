package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultMigrateConcurrency = 4
	maxMigrateConcurrency     = 32
)

// defaultMigratePrefixes restricts unscoped migrations to 0x40-cloud object namespaces,
// preventing stray files (such as SQLite DB files or secrets) in STORAGE_PATH from being copied (SEC-42).
var defaultMigratePrefixes = []string{"users/", "thumbs/", "_0x40/"}

// MigrateOptions configures a raw-ciphertext Backend-to-Backend migration.
type MigrateOptions struct {
	Prefix       string
	Concurrency  int
	DryRun       bool
	DeleteSource bool
	ProgressFn   func(MigrateProgress)
}

// MigrateProgress describes a per-object event emitted during Migrate.
type MigrateProgress struct {
	Key    string
	Action string // "copied", "skipped", "deleted", "dry_run", "failed"
	Size   int64
}

// MigrateReport summarizes the results of a Migrate run.
type MigrateReport struct {
	Scanned     int64
	Copied      int64
	Skipped     int64
	Deleted     int64
	Failed      int64
	BytesCopied int64
	Duration    time.Duration
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func hashBackendObject(ctx context.Context, b Backend, key string) (digest string, size int64, err error) {
	rc, _, err := b.Get(ctx, key)
	if err != nil {
		return "", 0, err
	}
	h := sha256.New()
	n, copyErr := io.Copy(h, &ctxReader{ctx: ctx, r: rc})
	closeErr := rc.Close()
	if copyErr != nil {
		return "", n, copyErr
	}
	if closeErr != nil {
		return "", n, closeErr
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// Migrate streams raw ciphertext objects from src to dst using a bounded worker pool.
// It verifies end-to-end SHA-256 digests on both newly copied objects and skipped
// destination objects, restricts empty-prefix crawls to users/, thumbs/, and _0x40/,
// and executes DeleteSource in a second pass ONLY when Pass 1 completes with zero
// failures (SEC-42). Objects are never decrypted during transfer.
func Migrate(ctx context.Context, src, dst Backend, opts MigrateOptions) (*MigrateReport, error) {
	start := time.Now()
	report := &MigrateReport{}

	if src == nil || dst == nil {
		report.Duration = time.Since(start)
		return report, errors.New("storage: source and destination backends are required")
	}

	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = defaultMigrateConcurrency
	}
	if concurrency > maxMigrateConcurrency {
		concurrency = maxMigrateConcurrency
	}

	var (
		scanned     atomic.Int64
		copied      atomic.Int64
		skipped     atomic.Int64
		deleted     atomic.Int64
		failed      atomic.Int64
		bytesCopied atomic.Int64

		errMu      sync.Mutex
		workerErrs []error

		verifiedMu   sync.Mutex
		verifiedObjs []ObjectInfo

		progressMu sync.Mutex
	)

	recordErr := func(err error) {
		errMu.Lock()
		workerErrs = append(workerErrs, err)
		errMu.Unlock()
	}

	recordVerified := func(obj ObjectInfo) {
		if !opts.DeleteSource || opts.DryRun {
			return
		}
		verifiedMu.Lock()
		verifiedObjs = append(verifiedObjs, obj)
		verifiedMu.Unlock()
	}

	emitProgress := func(key, action string, size int64) {
		if opts.ProgressFn == nil {
			return
		}
		progressMu.Lock()
		opts.ProgressFn(MigrateProgress{
			Key:    key,
			Action: action,
			Size:   size,
		})
		progressMu.Unlock()
	}

	jobs := make(chan ObjectInfo, concurrency*2)
	var wg sync.WaitGroup

	processObj := func(obj ObjectInfo) {
		if err := ctx.Err(); err != nil {
			failed.Add(1)
			recordErr(fmt.Errorf("migrate %q: %w", obj.Key, err))
			emitProgress(obj.Key, "failed", obj.Size)
			return
		}

		dstSize, statErr := dst.Stat(ctx, obj.Key)
		if statErr == nil && dstSize == obj.Size {
			if opts.DryRun {
				skipped.Add(1)
				emitProgress(obj.Key, "skipped", dstSize)
				return
			}
			// Verify SHA-256 of both source and destination before skipping (SEC-42).
			srcHash, srcReadSize, srcHashErr := hashBackendObject(ctx, src, obj.Key)
			if srcHashErr != nil {
				failed.Add(1)
				recordErr(fmt.Errorf("hash source %q: %w", obj.Key, srcHashErr))
				emitProgress(obj.Key, "failed", obj.Size)
				return
			}
			dstHash, dstReadSize, dstHashErr := hashBackendObject(ctx, dst, obj.Key)
			if dstHashErr != nil {
				failed.Add(1)
				recordErr(fmt.Errorf("hash destination %q: %w", obj.Key, dstHashErr))
				emitProgress(obj.Key, "failed", obj.Size)
				return
			}
			if srcReadSize == dstReadSize && srcHash == dstHash {
				skipped.Add(1)
				emitProgress(obj.Key, "skipped", srcReadSize)
				recordVerified(ObjectInfo{Key: obj.Key, Size: srcReadSize})
				return
			}
			// Size matched but SHA-256 differed (corrupted destination): fall through to re-copy.
		} else if statErr != nil && !errors.Is(statErr, ErrNotFound) {
			failed.Add(1)
			recordErr(fmt.Errorf("stat destination %q: %w", obj.Key, statErr))
			emitProgress(obj.Key, "failed", obj.Size)
			return
		}

		if opts.DryRun {
			emitProgress(obj.Key, "dry_run", obj.Size)
			return
		}

		rc, srcSize, getErr := src.Get(ctx, obj.Key)
		if getErr != nil {
			failed.Add(1)
			recordErr(fmt.Errorf("get source %q: %w", obj.Key, getErr))
			emitProgress(obj.Key, "failed", obj.Size)
			return
		}

		srcHasher := sha256.New()
		cr := &countingReader{r: io.TeeReader(rc, srcHasher)}
		putErr := dst.Put(ctx, obj.Key, cr, srcSize)
		closeErr := rc.Close()

		if putErr != nil {
			failed.Add(1)
			recordErr(fmt.Errorf("put destination %q: %w", obj.Key, putErr))
			emitProgress(obj.Key, "failed", srcSize)
			return
		}
		if closeErr != nil {
			failed.Add(1)
			recordErr(fmt.Errorf("close source %q: %w", obj.Key, closeErr))
			emitProgress(obj.Key, "failed", srcSize)
			return
		}
		if cr.n != srcSize {
			failed.Add(1)
			recordErr(fmt.Errorf("verify stream %q: read %d bytes, expected %d", obj.Key, cr.n, srcSize))
			emitProgress(obj.Key, "failed", srcSize)
			return
		}

		srcDigest := hex.EncodeToString(srcHasher.Sum(nil))
		dstDigest, verifiedSize, verifyErr := hashBackendObject(ctx, dst, obj.Key)
		if verifyErr != nil {
			failed.Add(1)
			recordErr(fmt.Errorf("verify destination sha256 %q: %w", obj.Key, verifyErr))
			emitProgress(obj.Key, "failed", srcSize)
			return
		}
		if verifiedSize != srcSize {
			failed.Add(1)
			recordErr(fmt.Errorf("verify destination size %q: got %d, expected %d", obj.Key, verifiedSize, srcSize))
			emitProgress(obj.Key, "failed", srcSize)
			return
		}
		if dstDigest != srcDigest {
			failed.Add(1)
			recordErr(fmt.Errorf("verify destination sha256 mismatch %q: got %s, expected %s", obj.Key, dstDigest, srcDigest))
			emitProgress(obj.Key, "failed", srcSize)
			return
		}

		copied.Add(1)
		bytesCopied.Add(srcSize)
		emitProgress(obj.Key, "copied", srcSize)
		recordVerified(ObjectInfo{Key: obj.Key, Size: srcSize})
	}

	for range concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for obj := range jobs {
				processObj(obj)
			}
		}()
	}

	prefixes := []string{opts.Prefix}
	if strings.TrimSpace(opts.Prefix) == "" {
		prefixes = defaultMigratePrefixes
	}

	var listErr error
	for _, pfx := range prefixes {
		if err := src.List(ctx, pfx, func(obj ObjectInfo) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			scanned.Add(1)
			select {
			case jobs <- obj:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}); err != nil {
			listErr = err
			break
		}
	}

	close(jobs)
	wg.Wait()

	// Pass 2: delete source objects ONLY after Pass 1 completed with zero failures (SEC-42).
	if opts.DeleteSource && !opts.DryRun && listErr == nil && failed.Load() == 0 && ctx.Err() == nil && len(verifiedObjs) > 0 {
		delJobs := make(chan ObjectInfo, concurrency*2)
		var delWG sync.WaitGroup
		for range concurrency {
			delWG.Add(1)
			go func() {
				defer delWG.Done()
				for obj := range delJobs {
					if err := ctx.Err(); err != nil {
						failed.Add(1)
						recordErr(fmt.Errorf("delete source %q: %w", obj.Key, err))
						emitProgress(obj.Key, "failed", obj.Size)
						continue
					}
					if delErr := src.Delete(ctx, obj.Key); delErr != nil {
						failed.Add(1)
						recordErr(fmt.Errorf("delete source %q: %w", obj.Key, delErr))
						emitProgress(obj.Key, "failed", obj.Size)
						continue
					}
					deleted.Add(1)
					emitProgress(obj.Key, "deleted", obj.Size)
				}
			}()
		}
		for _, obj := range verifiedObjs {
			delJobs <- obj
		}
		close(delJobs)
		delWG.Wait()
	}

	report.Scanned = scanned.Load()
	report.Copied = copied.Load()
	report.Skipped = skipped.Load()
	report.Deleted = deleted.Load()
	report.Failed = failed.Load()
	report.BytesCopied = bytesCopied.Load()
	report.Duration = time.Since(start)

	var allErrs []error
	if listErr != nil {
		allErrs = append(allErrs, listErr)
	}
	if len(workerErrs) > 0 {
		allErrs = append(allErrs, workerErrs...)
	}

	return report, errors.Join(allErrs...)
}
