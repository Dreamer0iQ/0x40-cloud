package storage

import (
	"context"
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
