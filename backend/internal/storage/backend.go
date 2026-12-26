package storage

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
)

var (
	ErrInvalidKey   = errors.New("storage: invalid object key")
	ErrNotFound     = errors.New("storage: object not found")
	ErrInvalidRange = errors.New("storage: invalid byte range")
)

type expectedSHA256ContextKey struct{}

// WithExpectedSHA256 attaches a validated 64-char hex SHA-256 digest to ctx so backends
// such as S3Backend can persist it in object metadata (x-amz-meta-ox40-sha256) on both
// single-shot and > 5 MiB multipart Put operations for diagnostic/informational visibility
// only. StatVerifiedSHA256 never trusts user-supplied metadata and relies exclusively on
// authoritative server-computed whole-object checksums (falling back to full stream-back
// SHA-256 verification otherwise).
func WithExpectedSHA256(ctx context.Context, hexSHA string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	clean := strings.ToLower(strings.TrimSpace(hexSHA))
	if len(clean) != 64 {
		return ctx
	}
	if _, err := hex.DecodeString(clean); err != nil {
		return ctx
	}
	return context.WithValue(ctx, expectedSHA256ContextKey{}, clean)
}

func expectedSHA256FromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, ok := ctx.Value(expectedSHA256ContextKey{}).(string)
	if !ok || len(v) != 64 {
		return ""
	}
	return v
}

// ObjectInfo describes a stored object returned by Backend.List.
type ObjectInfo struct {
	Key          string
	Size         int64
	LastModified time.Time
}

// Backend defines the object storage abstraction implemented by LocalBackend and S3Backend.
type Backend interface {
	Name() string
	Info() map[string]any
	Put(ctx context.Context, key string, r io.Reader, size int64) error
	Get(ctx context.Context, key string) (io.ReadCloser, int64, error)
	GetRange(ctx context.Context, key string, offset, length int64) (io.ReadCloser, error)
	Stat(ctx context.Context, key string) (int64, error)
	Delete(ctx context.Context, key string) error
	List(ctx context.Context, prefix string, fn func(ObjectInfo) error) error
	DiskUsage(ctx context.Context) (total int64, free int64, available bool)
	HealthCheck(ctx context.Context) error
}

// BatchDeleter is an optional extension interface implemented by storage backends
// capable of deleting multiple objects in batched operations (e.g. S3 DeleteObjects).
type BatchDeleter interface {
	DeleteBatch(ctx context.Context, keys []string) (deleted int, err error)
}

// ChecksumProvider is an optional extension interface implemented by storage backends
// capable of returning an object's authoritative server-computed whole-object SHA-256
// hex digest (such as S3 HeadObject with ChecksumMode=ENABLED, never self-asserted user
// metadata) without re-downloading the body.
type ChecksumProvider interface {
	StatSHA256(ctx context.Context, key string) (size int64, sha256Hex string, ok bool, err error)
}

// StatInfoProvider is an optional extension interface implemented by storage backends
// capable of returning full ObjectInfo metadata (key, size, last-modified timestamp) in
// a single O(1) Stat/HeadObject call without listing parent prefixes.
type StatInfoProvider interface {
	StatInfo(ctx context.Context, key string) (ObjectInfo, error)
}

// DeleteBatch removes multiple keys from b, delegating to BatchDeleter when supported
// and falling back to sequential b.Delete calls otherwise.
func DeleteBatch(ctx context.Context, b Backend, keys []string) (int, error) {
	if b == nil {
		return 0, errors.New("storage: backend is nil")
	}
	if len(keys) == 0 {
		return 0, nil
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if bd, ok := b.(BatchDeleter); ok {
		return bd.DeleteBatch(ctx, keys)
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
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}

		if err := b.Delete(ctx, key); err != nil {
			if errors.Is(err, ErrNotFound) {
				deleted++
				continue
			}
			errs = append(errs, err)
			continue
		}
		deleted++
	}
	return deleted, errors.Join(errs...)
}

// NewFromConfig initializes the configured storage backend ("local" or "s3").
func NewFromConfig(ctx context.Context, cfg config.StorageConfig) (Backend, error) {
	switch strings.ToLower(strings.TrimSpace(cfg.Backend)) {
	case "", "local":
		return NewLocalBackend(cfg.Path)
	case "s3":
		return NewS3Backend(ctx, cfg.S3)
	default:
		return nil, fmt.Errorf("storage: unsupported backend %q", cfg.Backend)
	}
}

// cleanObjectKey validates and normalizes a relative object key, rejecting
// empty keys, leading/trailing slashes, backslashes, null/control characters,
// and "." or ".." path traversal segments.
func cleanObjectKey(key string) (string, error) {
	if key == "" {
		return "", fmt.Errorf("%w: empty key", ErrInvalidKey)
	}
	if strings.HasPrefix(key, "/") || strings.HasSuffix(key, "/") {
		return "", fmt.Errorf("%w: leading or trailing slash", ErrInvalidKey)
	}
	if strings.ContainsRune(key, '\\') {
		return "", fmt.Errorf("%w: backslash not allowed", ErrInvalidKey)
	}
	for _, r := range key {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%w: control character not allowed", ErrInvalidKey)
		}
	}

	parts := strings.Split(key, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("%w: invalid path segment %q", ErrInvalidKey, part)
		}
	}

	return strings.Join(parts, "/"), nil
}

// cleanListPrefix validates and normalizes a listing prefix.
// Empty prefix (or "/") returns "" to list all objects. A single leading slash
// is stripped, while backslashes, control characters, empty intermediate path
// segments, and "." or ".." traversal segments are rejected with ErrInvalidKey.
func cleanListPrefix(prefix string) (string, error) {
	if prefix == "" {
		return "", nil
	}
	if strings.ContainsRune(prefix, '\\') {
		return "", fmt.Errorf("%w: backslash not allowed", ErrInvalidKey)
	}
	for _, r := range prefix {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%w: control character not allowed", ErrInvalidKey)
		}
	}

	trimmed := strings.TrimPrefix(prefix, "/")
	if trimmed == "" {
		return "", nil
	}

	hasTrailingSlash := strings.HasSuffix(trimmed, "/")
	body := trimmed
	if hasTrailingSlash {
		body = strings.TrimSuffix(trimmed, "/")
	}

	parts := strings.Split(body, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("%w: invalid prefix segment %q", ErrInvalidKey, part)
		}
	}

	normalized := strings.Join(parts, "/")
	if hasTrailingSlash {
		normalized += "/"
	}
	return normalized, nil
}
