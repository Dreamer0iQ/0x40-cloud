package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultMigrateConcurrency = 4
	maxMigrateConcurrency     = 32
	migrateDeleteBatchSize    = 1000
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
	Scanned            int64
	Copied             int64
	Skipped            int64
	Deleted            int64
	Failed             int64
	BytesCopied        int64
	Duration           time.Duration
	VerifiedSourceKeys []string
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

// verifiedChecksumProvider is implemented by backends that distinguish authoritative,
// server-computed whole-object SHA-256 digests from self-asserted user metadata headers.
type verifiedChecksumProvider interface {
	StatVerifiedSHA256(ctx context.Context, key string) (size int64, sha256Hex string, ok bool, err error)
}

// resolveBackendObjectSHA256 verifies an object's SHA-256 digest via authoritative server-computed
// checksum metadata (e.g. S3 FULL_OBJECT ChecksumSHA256) when available, and ALWAYS falls back to
// streaming back and genuinely hashing the object bytes whenever an authoritative digest is absent
// (such as multipart S3 uploads or objects carrying only self-asserted x-amz-meta-ox40-sha256).
func resolveBackendObjectSHA256(ctx context.Context, b Backend, key string) (digest string, size int64, err error) {
	if vcp, ok := b.(verifiedChecksumProvider); ok {
		sz, metaDigest, hasDigest, statErr := vcp.StatVerifiedSHA256(ctx, key)
		if statErr == nil && hasDigest && metaDigest != "" {
			return metaDigest, sz, nil
		}
		if statErr != nil && (errors.Is(statErr, ErrNotFound) || ctx.Err() != nil) {
			return "", 0, statErr
		}
		return hashBackendObject(ctx, b, key)
	}
	if cp, ok := b.(ChecksumProvider); ok {
		sz, metaDigest, hasDigest, statErr := cp.StatSHA256(ctx, key)
		if statErr == nil && hasDigest && metaDigest != "" {
			return metaDigest, sz, nil
		}
		if statErr != nil && (errors.Is(statErr, ErrNotFound) || ctx.Err() != nil) {
			return "", 0, statErr
		}
	}
	return hashBackendObject(ctx, b, key)
}

// Migrate streams raw ciphertext objects from src to dst using a bounded worker pool.
// It verifies end-to-end SHA-256 digests on both newly copied objects and skipped
// destination objects (using ChecksumProvider metadata when available to eliminate
// redundant downloads), restricts empty-prefix crawls to users/, thumbs/, and _0x40/,
// and executes DeleteSource in a second pass via chunked DeleteBatch ONLY when Pass 1
// completes with zero failures (SEC-42, P1-5). Objects are never decrypted during transfer.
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
		if opts.DryRun {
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
			// Verify SHA-256 of both source and destination before skipping (SEC-42 / P1-5).
			srcHash, srcReadSize, srcHashErr := resolveBackendObjectSHA256(ctx, src, obj.Key)
			if srcHashErr != nil {
				failed.Add(1)
				recordErr(fmt.Errorf("hash source %q: %w", obj.Key, srcHashErr))
				emitProgress(obj.Key, "failed", obj.Size)
				return
			}
			dstHash, dstReadSize, dstHashErr := resolveBackendObjectSHA256(ctx, dst, obj.Key)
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

		var preSHA string
		_, dstSupportsChecksum := dst.(ChecksumProvider)
		if dstSupportsChecksum {
			if srcCP, ok := src.(ChecksumProvider); ok {
				if sz, sha, hasSHA, statErr := srcCP.StatSHA256(ctx, obj.Key); statErr == nil && hasSHA && sha != "" && sz == obj.Size {
					preSHA = sha
				}
			}
		}

		rc, srcSize, getErr := src.Get(ctx, obj.Key)
		if getErr != nil {
			failed.Add(1)
			recordErr(fmt.Errorf("get source %q: %w", obj.Key, getErr))
			emitProgress(obj.Key, "failed", obj.Size)
			return
		}

		if dstSupportsChecksum && preSHA == "" {
			if rs, ok := rc.(io.ReadSeeker); ok {
				preHasher := sha256.New()
				preN, preErr := io.Copy(preHasher, &ctxReader{ctx: ctx, r: rc})
				if preErr != nil {
					_ = rc.Close()
					failed.Add(1)
					recordErr(fmt.Errorf("pre-hash source %q: %w", obj.Key, preErr))
					emitProgress(obj.Key, "failed", srcSize)
					return
				}
				if preN != srcSize {
					_ = rc.Close()
					failed.Add(1)
					recordErr(fmt.Errorf("pre-hash source %q: read %d bytes, expected %d", obj.Key, preN, srcSize))
					emitProgress(obj.Key, "failed", srcSize)
					return
				}
				if _, seekErr := rs.Seek(0, io.SeekStart); seekErr != nil {
					_ = rc.Close()
					failed.Add(1)
					recordErr(fmt.Errorf("rewind source %q: %w", obj.Key, seekErr))
					emitProgress(obj.Key, "failed", srcSize)
					return
				}
				preSHA = hex.EncodeToString(preHasher.Sum(nil))
			}
		}

		putCtx := ctx
		if preSHA != "" {
			putCtx = WithExpectedSHA256(ctx, preSHA)
		}

		srcHasher := sha256.New()
		cr := &countingReader{r: io.TeeReader(rc, srcHasher)}
		putErr := dst.Put(putCtx, obj.Key, cr, srcSize)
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
		if preSHA != "" && srcDigest != preSHA {
			failed.Add(1)
			recordErr(fmt.Errorf("verify stream %q: source modified during migration (pre-hash %s, stream %s)", obj.Key, preSHA, srcDigest))
			emitProgress(obj.Key, "failed", srcSize)
			return
		}
		dstDigest, verifiedSize, verifyErr := resolveBackendObjectSHA256(ctx, dst, obj.Key)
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

	if len(verifiedObjs) > 0 {
		keys := make([]string, 0, len(verifiedObjs))
		for _, obj := range verifiedObjs {
			keys = append(keys, obj.Key)
		}
		sort.Strings(keys)
		keys = slices.Compact(keys)
		report.VerifiedSourceKeys = keys
	}

	// Pass 2: delete source objects in chunks via DeleteBatch ONLY after Pass 1 completed
	// with zero failures (SEC-42, P1-5).
	if opts.DeleteSource && !opts.DryRun && listErr == nil && failed.Load() == 0 && ctx.Err() == nil && len(verifiedObjs) > 0 {
		for startIdx := 0; startIdx < len(verifiedObjs); startIdx += migrateDeleteBatchSize {
			endIdx := startIdx + migrateDeleteBatchSize
			if endIdx > len(verifiedObjs) {
				endIdx = len(verifiedObjs)
			}
			chunkObjs := verifiedObjs[startIdx:endIdx]
			if err := ctx.Err(); err != nil {
				failed.Add(int64(len(chunkObjs)))
				recordErr(fmt.Errorf("delete source batch: %w", err))
				for _, obj := range chunkObjs {
					emitProgress(obj.Key, "failed", obj.Size)
				}
				break
			}

			chunkKeys := make([]string, 0, len(chunkObjs))
			for _, obj := range chunkObjs {
				chunkKeys = append(chunkKeys, obj.Key)
			}

			delCount, delErr := DeleteBatch(ctx, src, chunkKeys)
			deleted.Add(int64(delCount))
			if delErr != nil {
				recordErr(fmt.Errorf("delete source batch [%d:%d]: %w", startIdx, endIdx, delErr))
				failedInChunk := len(chunkObjs) - delCount
				if failedInChunk < 1 {
					failedInChunk = 1
				}
				failed.Add(int64(failedInChunk))
				for _, obj := range chunkObjs {
					if _, statErr := src.Stat(ctx, obj.Key); errors.Is(statErr, ErrNotFound) {
						emitProgress(obj.Key, "deleted", obj.Size)
					} else {
						emitProgress(obj.Key, "failed", obj.Size)
					}
				}
				continue
			}
			for _, obj := range chunkObjs {
				emitProgress(obj.Key, "deleted", obj.Size)
			}
		}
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
