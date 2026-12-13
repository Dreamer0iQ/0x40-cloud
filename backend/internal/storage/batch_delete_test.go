package storage

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
)

type s3DeleteXMLRequest struct {
	Quiet   bool `xml:"Quiet"`
	Objects []struct {
		Key string `xml:"Key"`
	} `xml:"Object"`
}

func TestS3Backend_DeleteBatchChunkingAndUploaderTuning(t *testing.T) {
	ctx := context.Background()

	var (
		mu          sync.Mutex
		batchSizes  []int
		quietFlags  []bool
		deletedKeys []string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.Contains(r.URL.RawQuery, "delete") {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		var req s3DeleteXMLRequest
		if err := xml.Unmarshal(body, &req); err != nil {
			http.Error(w, fmt.Sprintf("invalid xml: %v", err), http.StatusBadRequest)
			return
		}

		mu.Lock()
		batchSizes = append(batchSizes, len(req.Objects))
		quietFlags = append(quietFlags, req.Quiet)
		for _, obj := range req.Objects {
			deletedKeys = append(deletedKeys, obj.Key)
		}
		mu.Unlock()

		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><DeleteResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></DeleteResult>`))
	}))
	defer srv.Close()

	s3b, err := NewS3Backend(ctx, config.S3Config{
		Endpoint:     srv.URL,
		Region:       "us-east-1",
		Bucket:       "vault-bucket",
		AccessKey:    "test-access",
		SecretKey:    "test-secret",
		UsePathStyle: true,
		Prefix:       "tenant-a",
	})
	if err != nil {
		t.Fatalf("NewS3Backend: %v", err)
	}

	// Verify tuned multipart uploader settings.
	if s3b.uploader.PartSize != 8*1024*1024 {
		t.Fatalf("expected uploader PartSize=8MiB, got %d", s3b.uploader.PartSize)
	}
	if s3b.uploader.Concurrency != 4 {
		t.Fatalf("expected uploader Concurrency=4, got %d", s3b.uploader.Concurrency)
	}

	// Build 2350 unique keys + 2 duplicates to verify >1000 chunking (1000, 1000, 350) & dedup.
	const uniqueCount = 2350
	keys := make([]string, 0, uniqueCount+2)
	for i := 0; i < uniqueCount; i++ {
		keys = append(keys, fmt.Sprintf("users/1/file-%04d.enc", i))
	}
	keys = append(keys, "users/1/file-0000.enc", "users/1/file-0001.enc")

	deleted, err := DeleteBatch(ctx, s3b, keys)
	if err != nil {
		t.Fatalf("DeleteBatch(s3): %v", err)
	}
	if deleted != uniqueCount {
		t.Fatalf("deleted=%d, want %d", deleted, uniqueCount)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(batchSizes) != 3 || batchSizes[0] != 1000 || batchSizes[1] != 1000 || batchSizes[2] != 350 {
		t.Fatalf("expected 3 DeleteObjects batches [1000 1000 350], got %v", batchSizes)
	}
	for i, q := range quietFlags {
		if !q {
			t.Fatalf("batch %d did not set Quiet=true", i)
		}
	}
	if len(deletedKeys) != uniqueCount {
		t.Fatalf("recorded %d deleted keys, want %d", len(deletedKeys), uniqueCount)
	}
	if deletedKeys[0] != "tenant-a/users/1/file-0000.enc" || deletedKeys[uniqueCount-1] != "tenant-a/users/1/file-2349.enc" {
		t.Fatalf("prefix mapping mismatch: first=%q last=%q", deletedKeys[0], deletedKeys[uniqueCount-1])
	}

	// Path traversal key must be rejected before issuing any S3 calls.
	prevBatches := len(batchSizes)
	mu.Unlock()
	_, badErr := s3b.DeleteBatch(ctx, []string{"users/1/ok.enc", "../escape.enc"})
	mu.Lock()
	if !errors.Is(badErr, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey for traversal key, got %v", badErr)
	}
	if len(batchSizes) != prevBatches {
		t.Fatalf("expected no S3 request when invalid key is present")
	}
}

func TestS3Backend_DeleteBatchPartialErrors(t *testing.T) {
	ctx := context.Background()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<DeleteResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Error><Key>users/1/denied.enc</Key><Code>AccessDenied</Code><Message>Access Denied</Message></Error>
  <Error><Key>users/1/missing.enc</Key><Code>NoSuchKey</Code><Message>Not found</Message></Error>
</DeleteResult>`))
	}))
	defer srv.Close()

	s3b, err := NewS3Backend(ctx, config.S3Config{
		Endpoint:     srv.URL,
		Region:       "us-east-1",
		Bucket:       "vault-bucket",
		AccessKey:    "test-access",
		SecretKey:    "test-secret",
		UsePathStyle: true,
	})
	if err != nil {
		t.Fatalf("NewS3Backend: %v", err)
	}

	deleted, err := s3b.DeleteBatch(ctx, []string{
		"users/1/ok.enc",
		"users/1/denied.enc",
		"users/1/missing.enc",
	})
	if err == nil {
		t.Fatalf("expected partial error for AccessDenied")
	}
	if !strings.Contains(err.Error(), "AccessDenied") {
		t.Fatalf("expected AccessDenied error, got %v", err)
	}
	// ok.enc + missing.enc (NoSuchKey ignored) = 2 deleted, denied.enc failed.
	if deleted != 2 {
		t.Fatalf("expected deleted=2, got %d", deleted)
	}
}

func TestLocalBackend_DeleteBatchAndFallbackHelper(t *testing.T) {
	ctx := context.Background()
	local, err := NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}

	keys := []string{
		"users/1/a.enc",
		"users/1/b.enc",
		"thumbs/1/a.jpg.enc",
	}
	for _, k := range keys {
		if err := local.Put(ctx, k, bytes.NewReader([]byte("payload-"+k)), int64(len("payload-"+k))); err != nil {
			t.Fatalf("Put(%s): %v", k, err)
		}
	}

	// Include an already-missing key and a duplicate key.
	delKeys := append(append([]string{}, keys...), "users/1/already-gone.enc", "users/1/a.enc")
	deleted, err := DeleteBatch(ctx, local, delKeys)
	if err != nil {
		t.Fatalf("DeleteBatch(local): %v", err)
	}
	if deleted != 4 {
		t.Fatalf("expected 4 unique keys deleted (3 existing + 1 missing), got %d", deleted)
	}
	for _, k := range keys {
		if _, statErr := local.Stat(ctx, k); !errors.Is(statErr, ErrNotFound) {
			t.Fatalf("expected %q to be deleted, stat err=%v", k, statErr)
		}
	}

	// Test fallback helper when backend does NOT implement BatchDeleter.
	type plainBackend struct {
		Backend
	}
	if err := local.Put(ctx, "users/2/x.enc", bytes.NewReader([]byte("x")), 1); err != nil {
		t.Fatalf("Put(x): %v", err)
	}
	if err := local.Put(ctx, "users/2/y.enc", bytes.NewReader([]byte("y")), 1); err != nil {
		t.Fatalf("Put(y): %v", err)
	}

	// plainBackend hides BatchDeleter because Backend interface doesn't include DeleteBatch.
	var nonBatch Backend = plainBackend{Backend: local}
	if _, isBatch := nonBatch.(BatchDeleter); isBatch {
		t.Fatalf("plainBackend unexpectedly implements BatchDeleter")
	}
	deletedFB, err := DeleteBatch(ctx, nonBatch, []string{"users/2/x.enc", "users/2/y.enc", "users/2/x.enc"})
	if err != nil {
		t.Fatalf("DeleteBatch(fallback): %v", err)
	}
	if deletedFB != 2 {
		t.Fatalf("expected fallback deleted=2, got %d", deletedFB)
	}
	for _, k := range []string{"users/2/x.enc", "users/2/y.enc"} {
		if _, statErr := local.Stat(ctx, k); !errors.Is(statErr, ErrNotFound) {
			t.Fatalf("expected fallback %q deleted, stat err=%v", k, statErr)
		}
	}
}
