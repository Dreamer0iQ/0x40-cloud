package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultMigrateConcurrency = 4
	maxMigrateConcurrency     = 32
)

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

// Migrate streams raw ciphertext objects from src to dst using a bounded worker pool.
// It is idempotent and resumable: objects already present in dst with matching size are
// skipped (and deleted from src if DeleteSource && !DryRun). Objects are never decrypted
// during transfer. Migrate always returns a populated MigrateReport even when an error occurs.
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

		progressMu sync.Mutex
	)

	recordErr := func(err error) {
		errMu.Lock()
		workerErrs = append(workerErrs, err)
		errMu.Unlock()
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
			skipped.Add(1)
			emitProgress(obj.Key, "skipped", obj.Size)
			if opts.DeleteSource && !opts.DryRun {
				if delErr := src.Delete(ctx, obj.Key); delErr != nil {
					failed.Add(1)
					recordErr(fmt.Errorf("delete source %q: %w", obj.Key, delErr))
					emitProgress(obj.Key, "failed", obj.Size)
					return
				}
				deleted.Add(1)
				emitProgress(obj.Key, "deleted", obj.Size)
			}
			return
		}
		if statErr != nil && !errors.Is(statErr, ErrNotFound) {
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

		cr := &countingReader{r: rc}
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

		verifiedSize, verifyErr := dst.Stat(ctx, obj.Key)
		if verifyErr != nil {
			failed.Add(1)
			recordErr(fmt.Errorf("verify destination stat %q: %w", obj.Key, verifyErr))
			emitProgress(obj.Key, "failed", srcSize)
			return
		}
		if verifiedSize != srcSize {
			failed.Add(1)
			recordErr(fmt.Errorf("verify destination size %q: got %d, expected %d", obj.Key, verifiedSize, srcSize))
			emitProgress(obj.Key, "failed", srcSize)
			return
		}

		copied.Add(1)
		bytesCopied.Add(srcSize)
		emitProgress(obj.Key, "copied", srcSize)

		if opts.DeleteSource {
			if delErr := src.Delete(ctx, obj.Key); delErr != nil {
				failed.Add(1)
				recordErr(fmt.Errorf("delete source %q: %w", obj.Key, delErr))
				emitProgress(obj.Key, "failed", srcSize)
				return
			}
			deleted.Add(1)
			emitProgress(obj.Key, "deleted", srcSize)
		}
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

	listErr := src.List(ctx, opts.Prefix, func(obj ObjectInfo) error {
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
	})

	close(jobs)
	wg.Wait()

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
