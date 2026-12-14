package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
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
		Endpoint:     "http://127.0.0.1:9000",
		Bucket:       "test-bucket",
		Region:       "us-east-1",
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
		Endpoint:     srv.URL,
		Bucket:       "mybucket",
		Region:       "us-east-1",
		AccessKey:    "test-ak",
		SecretKey:    "test-sk",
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

	// 4. Unknown-size small stream (size = -1, <= 5 MiB) -> single-shot PutObject (no multipart ?uploads).
	smallUnknown := bytes.Repeat([]byte("Z"), 6144)
	if err := b.Put(ctx, "users/1/unknown-small.enc", io.NopCloser(bytes.NewReader(smallUnknown)), -1); err != nil {
		t.Fatalf("Put(unknown-small): %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(requests) != 4 {
		t.Fatalf("expected exactly 4 single-shot PUT requests, got %d: %v", len(requests), requests)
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
	if !bytes.Equal(bodies["/mybucket/users/1/unknown-small.enc"], smallUnknown) {
		t.Fatalf("unknown-small body mismatch")
	}
}

func TestS3Backend_GetRangeZeroLengthAndStatSHA256(t *testing.T) {
	ctx := context.Background()
	payload := []byte("0x40-s3-checksum-test-payload")
	rawSum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(rawSum[:])
	wantB64 := base64.StdEncoding.EncodeToString(rawSum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		switch r.URL.Path {
		case "/mybucket/users/1/whole.enc":
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.Header().Set("x-amz-checksum-sha256", wantB64)
			w.Header().Set("x-amz-checksum-type", "FULL_OBJECT")
			w.WriteHeader(http.StatusOK)
		case "/mybucket/users/1/composite.enc":
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.Header().Set("x-amz-checksum-sha256", wantB64+"-2")
			w.Header().Set("x-amz-checksum-type", "COMPOSITE")
			w.WriteHeader(http.StatusOK)
		case "/mybucket/users/1/meta.enc":
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.Header().Set("x-amz-meta-ox40-sha256", wantHex)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	b, err := NewS3Backend(ctx, config.S3Config{
		Endpoint:     srv.URL,
		Bucket:       "mybucket",
		Region:       "us-east-1",
		AccessKey:    "test-ak",
		SecretKey:    "test-sk",
		UsePathStyle: true,
	})
	if err != nil {
		t.Fatalf("NewS3Backend: %v", err)
	}

	// 1. GetRange(length==0) checks existence and bounds.
	if _, err := b.GetRange(ctx, "users/1/missing.enc", 0, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetRange(missing, 0, 0) = %v, want ErrNotFound", err)
	}
	if _, err := b.GetRange(ctx, "users/1/whole.enc", int64(len(payload))+1, 0); !errors.Is(err, ErrInvalidRange) {
		t.Fatalf("GetRange(offset > size, 0) = %v, want ErrInvalidRange", err)
	}
	rc, err := b.GetRange(ctx, "users/1/whole.enc", int64(len(payload)), 0)
	if err != nil {
		t.Fatalf("GetRange(offset==size, 0): %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if len(got) != 0 {
		t.Fatalf("expected 0 bytes from GetRange(length=0), got %d", len(got))
	}

	// 2. StatSHA256 decodes whole-object ChecksumSHA256 cleanly.
	sz, hexDigest, ok, err := b.StatSHA256(ctx, "users/1/whole.enc")
	if err != nil || !ok || sz != int64(len(payload)) || hexDigest != wantHex {
		t.Fatalf("StatSHA256(whole) = (%d, %q, %v, %v), want (%d, %q, true, nil)", sz, hexDigest, ok, err, len(payload), wantHex)
	}

	// 3. Composite multipart checksums must be ignored (ok=false) so Migrate falls back to full stream hash.
	sz, hexDigest, ok, err = b.StatSHA256(ctx, "users/1/composite.enc")
	if err != nil || ok || hexDigest != "" || sz != int64(len(payload)) {
		t.Fatalf("StatSHA256(composite) = (%d, %q, %v, %v), want (%d, \"\", false, nil)", sz, hexDigest, ok, err, len(payload))
	}

	// 4. Custom ox40-sha256 metadata fallback works when ChecksumSHA256 is absent.
	sz, hexDigest, ok, err = b.StatSHA256(ctx, "users/1/meta.enc")
	if err != nil || !ok || sz != int64(len(payload)) || hexDigest != wantHex {
		t.Fatalf("StatSHA256(meta) = (%d, %q, %v, %v), want (%d, %q, true, nil)", sz, hexDigest, ok, err, len(payload), wantHex)
	}
}
