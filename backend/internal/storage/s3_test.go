package storage

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
)

func TestS3Backend_DefaultCredentialChainAndValidation(t *testing.T) {
	ctx := context.Background()

	// Half-configured credentials must be rejected cleanly.
	if _, err := NewS3Backend(ctx, config.S3Config{
		Bucket:    "test-bucket",
		Region:    "us-east-1",
		AccessKey: "only-access-key",
	}); err == nil {
		t.Fatalf("expected error when only AccessKey is set")
	}
	if _, err := NewS3Backend(ctx, config.S3Config{
		Bucket:    "test-bucket",
		Region:    "us-east-1",
		SecretKey: "only-secret-key",
	}); err == nil {
		t.Fatalf("expected error when only SecretKey is set")
	}

	// Both empty -> uses AWS default credential chain (IAM role / IRSA / IMDS).
	b, err := NewS3Backend(ctx, config.S3Config{
		Endpoint:       "http://127.0.0.1:9000",
		Bucket:         "test-bucket",
		Region:         "us-east-1",
		UsePathStyle: true,
	})
	if err != nil {
		t.Fatalf("NewS3Backend with default credential chain (empty keys) failed: %v", err)
	}
	if b.Name() != "s3" {
		t.Fatalf("Name() = %q, want s3", b.Name())
	}
}

func TestS3Backend_SingleShotPutForSmallObjects(t *testing.T) {
	ctx := context.Background()

	var (
		mu       sync.Mutex
		requests []string
		bodies   = make(map[string][]byte)
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.RequestURI())
		if r.Method == http.MethodPut {
			bodies[r.URL.Path] = body
		}
		mu.Unlock()
		w.Header().Set("ETag", `"deadbeef"`)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	b, err := NewS3Backend(ctx, config.S3Config{
		Endpoint:       srv.URL,
		Bucket:         "mybucket",
		Region:         "us-east-1",
		AccessKey:      "test-ak",
		SecretKey:      "test-sk",
		UsePathStyle: true,
	})
	if err != nil {
		t.Fatalf("NewS3Backend: %v", err)
	}

	// 1. Seekable small object (<= 5 MiB) -> single-shot PutObject (no ?uploads multipart).
	smallSeekable := bytes.Repeat([]byte("S"), 4096)
	if err := b.Put(ctx, "users/1/seekable.enc", bytes.NewReader(smallSeekable), int64(len(smallSeekable))); err != nil {
		t.Fatalf("Put(seekable): %v", err)
	}

	// 2. Non-seekable pipe reader (<= 5 MiB) -> single-shot PutObject (buffered cleanly up to 5 MiB).
	smallPipe := bytes.Repeat([]byte("P"), 8192)
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write(smallPipe)
		_ = pw.Close()
	}()
	if err := b.Put(ctx, "users/1/pipe.enc", pr, int64(len(smallPipe))); err != nil {
		t.Fatalf("Put(pipe): %v", err)
	}

	// 3. Zero-byte object -> single-shot PutObject.
	if err := b.Put(ctx, "users/1/empty.enc", bytes.NewReader(nil), 0); err != nil {
		t.Fatalf("Put(empty): %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(requests) != 3 {
		t.Fatalf("expected exactly 3 single-shot PUT requests, got %d: %v", len(requests), requests)
	}
	for _, req := range requests {
		if !strings.HasPrefix(req, "PUT ") || strings.Contains(req, "uploads") {
			t.Fatalf("expected single-shot PutObject without multipart ?uploads, got %q", req)
		}
	}
	if !bytes.Equal(bodies["/mybucket/users/1/seekable.enc"], smallSeekable) {
		t.Fatalf("seekable body mismatch")
	}
	if !bytes.Equal(bodies["/mybucket/users/1/pipe.enc"], smallPipe) {
		t.Fatalf("pipe body mismatch")
	}
	if len(bodies["/mybucket/users/1/empty.enc"]) != 0 {
		t.Fatalf("expected 0-byte empty body")
	}
}
