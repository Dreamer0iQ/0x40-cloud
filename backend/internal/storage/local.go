package storage

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

var (
	_ Backend          = (*LocalBackend)(nil)
	_ BatchDeleter     = (*LocalBackend)(nil)
	_ StatInfoProvider = (*LocalBackend)(nil)
)

// LocalBackend stores objects on the local filesystem rooted at baseDir using
// os.Root (Go 1.24+) for kernel-enforced, symlink-safe directory containment (SEC-68).
type LocalBackend struct {
	baseDir string
	root    *os.Root
}

// NewLocalBackend creates a LocalBackend rooted at baseDir, creating the directory if needed.
func NewLocalBackend(baseDir string) (*LocalBackend, error) {
	baseDir = strings.TrimSpace(baseDir)
	if baseDir == "" {
		return nil, errors.New("storage: local baseDir is empty")
	}

	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return nil, fmt.Errorf("storage: resolve local baseDir: %w", err)
	}
	absBase = filepath.Clean(absBase)

	if err := os.MkdirAll(absBase, 0o700); err != nil {
		return nil, fmt.Errorf("storage: create local baseDir: %w", err)
	}

	root, err := os.OpenRoot(absBase)
	if err != nil {
		return nil, fmt.Errorf("storage: open local root: %w", err)
	}

	return &LocalBackend{baseDir: absBase, root: root}, nil
}

// Close releases the underlying os.Root file descriptor.
func (b *LocalBackend) Close() error {
	if b == nil || b.root == nil {
		return nil
	}
	return b.root.Close()
}

func (b *LocalBackend) Name() string {
	return "local"
}

func (b *LocalBackend) Info() map[string]any {
	return map[string]any{
		"backend": "local",
		"path":    b.baseDir,
	}
}

func randomTempSuffix() (string, error) {
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

func (b *LocalBackend) resolveRelPath(key string) (string, error) {
	cleanKey, err := cleanObjectKey(key)
	if err != nil {
		return "", err
	}
	return filepath.FromSlash(cleanKey), nil
}

func (b *LocalBackend) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if r == nil {
		return errors.New("storage: reader is nil")
	}

	relPath, err := b.resolveRelPath(key)
	if err != nil {
		return err
	}

	parentRel := filepath.Dir(relPath)
	if parentRel != "." && parentRel != "" {
		if err := b.root.MkdirAll(parentRel, 0o700); err != nil {
			return fmt.Errorf("storage: create parent dir: %w", err)
		}
	}

	suffix, err := randomTempSuffix()
	if err != nil {
		return fmt.Errorf("storage: generate temp name: %w", err)
	}
	tmpName := ".tmp-" + suffix
	tmpRel := tmpName
	if parentRel != "." && parentRel != "" {
		tmpRel = filepath.Join(parentRel, tmpName)
	}

	tmpFile, err := b.root.OpenFile(tmpRel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("storage: create temp file: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmpFile.Close()
			_ = b.root.Remove(tmpRel)
		}
	}()

	if err := tmpFile.Chmod(0o600); err != nil {
		return fmt.Errorf("storage: chmod temp file: %w", err)
	}

	written, err := io.Copy(tmpFile, &ctxReader{ctx: ctx, r: r})
	if err != nil {
		return fmt.Errorf("storage: write temp file: %w", err)
	}
	if size >= 0 && written != size {
		return fmt.Errorf("storage: short or mismatched write for %q: wrote %d bytes, expected %d", key, written, size)
	}

	if err := tmpFile.Sync(); err != nil {
		return fmt.Errorf("storage: sync temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("storage: close temp file: %w", err)
	}

	if err := b.root.Rename(tmpRel, relPath); err != nil {
		return fmt.Errorf("storage: atomic rename: %w", err)
	}
	cleanup = false

	syncDir := parentRel
	if syncDir == "" {
		syncDir = "."
	}
	if dirF, dirErr := b.root.Open(syncDir); dirErr == nil {
		_ = dirF.Sync()
		_ = dirF.Close()
	}
	return nil
}

func (b *LocalBackend) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}

	relPath, err := b.resolveRelPath(key)
	if err != nil {
		return nil, 0, err
	}

	if linfo, lerr := b.root.Lstat(relPath); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
		return nil, 0, fmt.Errorf("%w: symlinks are not allowed", ErrInvalidKey)
	}

	f, err := b.root.Open(relPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, fmt.Errorf("%w: %w", ErrNotFound, err)
		}
		return nil, 0, fmt.Errorf("storage: open object: %w", err)
	}

	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, fmt.Errorf("storage: stat object: %w", err)
	}
	if info.IsDir() {
		_ = f.Close()
		return nil, 0, fmt.Errorf("%w: key points to directory", ErrInvalidKey)
	}

	return f, info.Size(), nil
}

func (b *LocalBackend) GetRange(ctx context.Context, key string, offset, length int64) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if offset < 0 || length < 0 {
		return nil, fmt.Errorf("%w: negative offset or length", ErrInvalidRange)
	}

	relPath, err := b.resolveRelPath(key)
	if err != nil {
		return nil, err
	}

	if linfo, lerr := b.root.Lstat(relPath); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: symlinks are not allowed", ErrInvalidKey)
	}

	f, err := b.root.Open(relPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %w", ErrNotFound, err)
		}
		return nil, fmt.Errorf("storage: open object for range: %w", err)
	}

	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("storage: stat object for range: %w", err)
	}
	if info.IsDir() {
		_ = f.Close()
		return nil, fmt.Errorf("%w: key points to directory", ErrInvalidKey)
	}
	if offset > info.Size() {
		_ = f.Close()
		return nil, fmt.Errorf("%w: offset %d exceeds size %d", ErrInvalidRange, offset, info.Size())
	}

	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("storage: seek object: %w", err)
	}

	return &limitedReadCloser{
		r: &ctxReader{ctx: ctx, r: io.LimitReader(f, length)},
		c: f,
	}, nil
}

func (b *LocalBackend) Stat(ctx context.Context, key string) (int64, error) {
	info, err := b.StatInfo(ctx, key)
	if err != nil {
		return 0, err
	}
	return info.Size, nil
}

// StatInfo returns full ObjectInfo metadata (key, size, UTC LastModified) for key
// in a single O(1) Lstat call while rejecting symlinks and directories.
func (b *LocalBackend) StatInfo(ctx context.Context, key string) (ObjectInfo, error) {
	if err := ctx.Err(); err != nil {
		return ObjectInfo{}, err
	}

	cleanKey, err := cleanObjectKey(key)
	if err != nil {
		return ObjectInfo{}, err
	}
	relPath := filepath.FromSlash(cleanKey)

	info, err := b.root.Lstat(relPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ObjectInfo{}, fmt.Errorf("%w: %w", ErrNotFound, err)
		}
		return ObjectInfo{}, fmt.Errorf("storage: stat object: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return ObjectInfo{}, fmt.Errorf("%w: symlinks are not allowed", ErrInvalidKey)
	}
	if info.IsDir() {
		return ObjectInfo{}, fmt.Errorf("%w: key points to directory", ErrInvalidKey)
	}

	return ObjectInfo{
		Key:          cleanKey,
		Size:         info.Size(),
		LastModified: info.ModTime().UTC(),
	}, nil
}

func (b *LocalBackend) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	relPath, err := b.resolveRelPath(key)
	if err != nil {
		return err
	}

	if err := b.root.Remove(relPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("storage: delete object: %w", err)
	}
	return nil
}

// DeleteBatch removes multiple keys from local storage, tolerating already-missing files
// and deduplicating keys while checking context cancellation.
func (b *LocalBackend) DeleteBatch(ctx context.Context, keys []string) (int, error) {
	if len(keys) == 0 {
		return 0, nil
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	seen := make(map[string]struct{}, len(keys))
	var (
		deleted int
		errs    []error
	)
	for _, key := range keys {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			return deleted, errors.Join(errs...)
		}
		relPath, err := b.resolveRelPath(key)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if _, dup := seen[relPath]; dup {
			continue
		}
		seen[relPath] = struct{}{}

		if err := b.root.Remove(relPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("storage: delete object %q: %w", key, err))
			continue
		}
		deleted++
	}
	return deleted, errors.Join(errs...)
}

func (b *LocalBackend) List(ctx context.Context, prefix string, fn func(ObjectInfo) error) error {
	if fn == nil {
		return errors.New("storage: list callback is nil")
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	cleanPrefix, err := cleanListPrefix(prefix)
	if err != nil {
		return err
	}

	walkRel := "."
	if cleanPrefix != "" {
		if strings.HasSuffix(cleanPrefix, "/") {
			walkRel = strings.TrimSuffix(cleanPrefix, "/")
		} else {
			walkRel = path.Dir(cleanPrefix)
		}
		if walkRel == "" {
			walkRel = "."
		}

		info, err := b.root.Lstat(filepath.FromSlash(walkRel))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("storage: stat list root: %w", err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return nil
		}
	}

	rootFS := b.root.FS()
	return fs.WalkDir(rootFS, walkRel, func(relKey string, d fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			if errors.Is(walkErr, os.ErrNotExist) {
				return nil
			}
			return walkErr
		}

		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}

		if d.IsDir() {
			if relKey == "." {
				return nil
			}
			if cleanPrefix != "" {
				dirPrefix := relKey + "/"
				if !strings.HasPrefix(dirPrefix, cleanPrefix) && !strings.HasPrefix(cleanPrefix, dirPrefix) {
					return fs.SkipDir
				}
			}
			return nil
		}

		name := d.Name()
		if strings.HasPrefix(name, ".tmp-") || strings.HasPrefix(name, ".health-") {
			return nil
		}
		if cleanPrefix != "" && !strings.HasPrefix(relKey, cleanPrefix) {
			return nil
		}

		info, err := d.Info()
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}

		return fn(ObjectInfo{
			Key:          relKey,
			Size:         info.Size(),
			LastModified: info.ModTime(),
		})
	})
}

func (b *LocalBackend) DiskUsage(ctx context.Context) (total int64, free int64, available bool) {
	if ctx.Err() != nil {
		return 0, 0, false
	}

	var stat syscall.Statfs_t
	if err := syscall.Statfs(b.baseDir, &stat); err != nil {
		return 0, 0, false
	}
	if stat.Bsize <= 0 {
		return 0, 0, false
	}

	bsize := uint64(stat.Bsize)
	return safeMulInt64(stat.Blocks, bsize), safeMulInt64(stat.Bavail, bsize), true
}

func (b *LocalBackend) HealthCheck(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	info, err := b.root.Stat(".")
	if err != nil {
		return fmt.Errorf("storage: stat baseDir: %w", err)
	}
	if !info.IsDir() {
		return errors.New("storage: baseDir is not a directory")
	}

	suffix, err := randomTempSuffix()
	if err != nil {
		return fmt.Errorf("storage: generate health probe name: %w", err)
	}
	probeRel := ".health-" + suffix
	probe, err := b.root.OpenFile(probeRel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("storage: baseDir not writable: %w", err)
	}
	_ = probe.Close()
	if err := b.root.Remove(probeRel); err != nil {
		return fmt.Errorf("storage: remove health probe: %w", err)
	}
	return nil
}

// SweepStaleTempFiles walks users/ and thumbs/ inside the local storage root safely via Lstat
// (refusing symlinks) and removes orphaned .tmp-* staging files left behind by crashed Put
// operations whose age is >= maxAge (or all of them when maxAge <= 0). Reserved _0x40/
// objects and active non-.tmp-* objects are never touched.
func (b *LocalBackend) SweepStaleTempFiles(ctx context.Context, maxAge time.Duration) (int, int64, error) {
	if b == nil || b.root == nil {
		return 0, 0, nil
	}
	if err := ctx.Err(); err != nil {
		return 0, 0, err
	}

	now := time.Now()
	rootFS := b.root.FS()
	var (
		sweptCount int
		sweptBytes int64
	)

	for _, rootDir := range []string{"users", "thumbs"} {
		if err := ctx.Err(); err != nil {
			return sweptCount, sweptBytes, err
		}

		rootInfo, err := b.root.Lstat(rootDir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return sweptCount, sweptBytes, fmt.Errorf("storage: lstat temp sweep root %q: %w", rootDir, err)
		}
		if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
			continue
		}

		walkErr := fs.WalkDir(rootFS, rootDir, func(relKey string, d fs.DirEntry, wErr error) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if wErr != nil {
				if errors.Is(wErr, os.ErrNotExist) {
					return nil
				}
				return wErr
			}

			// Never follow or remove symlinks (either directory symlinks or file symlinks).
			if d.Type()&os.ModeSymlink != 0 {
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				return nil
			}
			if !strings.HasPrefix(d.Name(), ".tmp-") {
				return nil
			}

			relPath := filepath.FromSlash(relKey)
			info, lerr := b.root.Lstat(relPath)
			if lerr != nil {
				if errors.Is(lerr, os.ErrNotExist) {
					return nil
				}
				return nil
			}
			if info.Mode()&os.ModeSymlink != 0 || info.IsDir() || !info.Mode().IsRegular() {
				return nil
			}
			if maxAge > 0 && now.Sub(info.ModTime()) < maxAge {
				return nil
			}

			size := info.Size()
			if err := b.root.Remove(relPath); err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return nil
				}
				return nil
			}
			sweptCount++
			if size > 0 {
				sweptBytes += size
			}
			return nil
		})
		if walkErr != nil {
			return sweptCount, sweptBytes, fmt.Errorf("storage: sweep temp files under %q: %w", rootDir, walkErr)
		}
	}

	return sweptCount, sweptBytes, nil
}

type limitedReadCloser struct {
	r io.Reader
	c io.Closer
}

func (l *limitedReadCloser) Read(p []byte) (int, error) {
	return l.r.Read(p)
}

func (l *limitedReadCloser) Close() error {
	return l.c.Close()
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (cr *ctxReader) Read(p []byte) (int, error) {
	if err := cr.ctx.Err(); err != nil {
		return 0, err
	}
	return cr.r.Read(p)
}

func safeMulInt64(a, b uint64) int64 {
	if a == 0 || b == 0 {
		return 0
	}
	if a > uint64(math.MaxInt64)/b {
		return math.MaxInt64
	}
	return int64(a * b)
}
