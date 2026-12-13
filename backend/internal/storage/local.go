package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

var (
	_ Backend      = (*LocalBackend)(nil)
	_ BatchDeleter = (*LocalBackend)(nil)
)

// LocalBackend stores objects on the local filesystem rooted at baseDir.
type LocalBackend struct {
	baseDir string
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

	return &LocalBackend{baseDir: absBase}, nil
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

func (b *LocalBackend) resolvePath(key string) (string, error) {
	cleanKey, err := cleanObjectKey(key)
	if err != nil {
		return "", err
	}

	candidate := filepath.Join(b.baseDir, filepath.FromSlash(cleanKey))
	absPath, err := filepath.Abs(candidate)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}

	prefix := b.baseDir
	if !strings.HasSuffix(prefix, string(os.PathSeparator)) {
		prefix += string(os.PathSeparator)
	}
	if !strings.HasPrefix(absPath, prefix) {
		return "", fmt.Errorf("%w: path escapes storage root", ErrInvalidKey)
	}

	return absPath, nil
}

func (b *LocalBackend) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if r == nil {
		return errors.New("storage: reader is nil")
	}

	targetPath, err := b.resolvePath(key)
	if err != nil {
		return err
	}

	parentDir := filepath.Dir(targetPath)
	if err := os.MkdirAll(parentDir, 0o700); err != nil {
		return fmt.Errorf("storage: create parent dir: %w", err)
	}

	tmpFile, err := os.CreateTemp(parentDir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("storage: create temp file: %w", err)
	}
	tmpName := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmpFile.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmpFile.Chmod(0o600); err != nil {
		return fmt.Errorf("storage: chmod temp file: %w", err)
	}

	if _, err := io.Copy(tmpFile, &ctxReader{ctx: ctx, r: r}); err != nil {
		return fmt.Errorf("storage: write temp file: %w", err)
	}

	if err := tmpFile.Sync(); err != nil {
		return fmt.Errorf("storage: sync temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("storage: close temp file: %w", err)
	}

	if err := os.Rename(tmpName, targetPath); err != nil {
		return fmt.Errorf("storage: atomic rename: %w", err)
	}
	cleanup = false
	return nil
}

func (b *LocalBackend) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}

	targetPath, err := b.resolvePath(key)
	if err != nil {
		return nil, 0, err
	}

	f, err := os.Open(targetPath)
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

	targetPath, err := b.resolvePath(key)
	if err != nil {
		return nil, err
	}

	f, err := os.Open(targetPath)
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
		r: io.LimitReader(f, length),
		c: f,
	}, nil
}

func (b *LocalBackend) Stat(ctx context.Context, key string) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	targetPath, err := b.resolvePath(key)
	if err != nil {
		return 0, err
	}

	info, err := os.Stat(targetPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, fmt.Errorf("%w: %w", ErrNotFound, err)
		}
		return 0, fmt.Errorf("storage: stat object: %w", err)
	}
	if info.IsDir() {
		return 0, fmt.Errorf("%w: key points to directory", ErrInvalidKey)
	}

	return info.Size(), nil
}

func (b *LocalBackend) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	targetPath, err := b.resolvePath(key)
	if err != nil {
		return err
	}

	if err := os.Remove(targetPath); err != nil {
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
		targetPath, err := b.resolvePath(key)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if _, dup := seen[targetPath]; dup {
			continue
		}
		seen[targetPath] = struct{}{}

		if err := os.Remove(targetPath); err != nil && !errors.Is(err, os.ErrNotExist) {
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

	walkRoot := b.baseDir
	if cleanPrefix != "" {
		relTarget := strings.TrimSuffix(cleanPrefix, "/")
		candidate := filepath.Join(b.baseDir, filepath.FromSlash(relTarget))
		absTarget, err := filepath.Abs(candidate)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidKey, err)
		}
		rootPrefix := b.baseDir
		if !strings.HasSuffix(rootPrefix, string(os.PathSeparator)) {
			rootPrefix += string(os.PathSeparator)
		}
		if !strings.HasPrefix(absTarget, rootPrefix) {
			return fmt.Errorf("%w: prefix escapes storage root", ErrInvalidKey)
		}

		if strings.HasSuffix(cleanPrefix, "/") {
			walkRoot = absTarget
		} else {
			walkRoot = filepath.Dir(absTarget)
		}

		info, err := os.Stat(walkRoot)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("storage: stat list root: %w", err)
		}
		if !info.IsDir() {
			return nil
		}
	}

	return filepath.WalkDir(walkRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			if errors.Is(walkErr, os.ErrNotExist) {
				return nil
			}
			return walkErr
		}

		relPath, err := filepath.Rel(b.baseDir, path)
		if err != nil {
			return err
		}
		relKey := filepath.ToSlash(relPath)

		if d.IsDir() {
			if relKey == "." {
				return nil
			}
			if cleanPrefix != "" {
				dirPrefix := relKey + "/"
				if !strings.HasPrefix(dirPrefix, cleanPrefix) && !strings.HasPrefix(cleanPrefix, dirPrefix) {
					return filepath.SkipDir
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

	info, err := os.Stat(b.baseDir)
	if err != nil {
		return fmt.Errorf("storage: stat baseDir: %w", err)
	}
	if !info.IsDir() {
		return errors.New("storage: baseDir is not a directory")
	}

	probe, err := os.CreateTemp(b.baseDir, ".health-*")
	if err != nil {
		return fmt.Errorf("storage: baseDir not writable: %w", err)
	}
	probeName := probe.Name()
	_ = probe.Close()
	if err := os.Remove(probeName); err != nil {
		return fmt.Errorf("storage: remove health probe: %w", err)
	}
	return nil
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
