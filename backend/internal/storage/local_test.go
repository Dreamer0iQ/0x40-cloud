package storage

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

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

	if _, err := NewFromConfig(ctx, config.StorageConfig{Backend: "gcs"}); err == nil {
		t.Fatal("expected error for unsupported storage backend")
	}
}
