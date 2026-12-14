package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestV210_S3ClientRetryDelayJitterAndBounds(t *testing.T) {
	c := &S3Client{RetryBaseDelay: 200 * time.Millisecond}

	// 1. Exponential backoff stays within [exp/2, exp] and exhibits jitter across samples.
	for attempt := 1; attempt <= 4; attempt++ {
		exp := c.RetryBaseDelay * time.Duration(1<<(attempt-1))
		if exp > MaxRetryBackoff {
			exp = MaxRetryBackoff
		}
		lo := exp / 2
		seen := make(map[time.Duration]struct{})
		for i := 0; i < 64; i++ {
			d := c.retryDelay(attempt, 0, false)
			if d < lo || d > exp {
				t.Fatalf("attempt %d: retryDelay = %v outside [%v, %v]", attempt, d, lo, exp)
			}
			seen[d] = struct{}{}
		}
		if len(seen) < 2 {
			t.Fatalf("attempt %d: expected jittered variation across 64 samples, got constant values: %v", attempt, seen)
		}
	}

	// 2. Large attempts are capped at MaxRetryBackoff with [MaxRetryBackoff/2, MaxRetryBackoff].
	for i := 0; i < 32; i++ {
		d := c.retryDelay(20, 0, false)
		if d < MaxRetryBackoff/2 || d > MaxRetryBackoff {
			t.Fatalf("capped retryDelay = %v outside [%v, %v]", d, MaxRetryBackoff/2, MaxRetryBackoff)
		}
	}

	// 3. Server-provided Retry-After is honored with bounded positive jitter (<= min(RetryAfter/10, 250ms)).
	for _, tc := range []struct {
		ra     time.Duration
		maxAdd time.Duration
	}{
		{ra: 1 * time.Second, maxAdd: 100 * time.Millisecond},
		{ra: 10 * time.Second, maxAdd: 250 * time.Millisecond},
	} {
		seen := make(map[time.Duration]struct{})
		for i := 0; i < 64; i++ {
			d := c.retryDelay(1, tc.ra, true)
			if d < tc.ra || d > tc.ra+tc.maxAdd {
				t.Fatalf("Retry-After %v: retryDelay = %v outside [%v, %v]", tc.ra, d, tc.ra, tc.ra+tc.maxAdd)
			}
			seen[d] = struct{}{}
		}
		if len(seen) < 2 {
			t.Fatalf("Retry-After %v: expected positive jitter variation, got constant %v", tc.ra, seen)
		}
	}
}

func TestV210_S3ClientDoSignedGetUsesJitteredRetryBackoff(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`<Error><Code>SlowDown</Code><Message>slow down</Message></Error>`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("recovered-object-payload"))
	}))
	defer srv.Close()

	s3c, err := NewS3Client(S3Config{
		Bucket:       "test-bucket",
		Endpoint:     srv.URL,
		Region:       "us-east-1",
		AccessKey:    "AKIAEXAMPLE",
		SecretKey:    "SECRETEXAMPLE",
		UsePathStyle: true,
	}, srv.Client())
	if err != nil {
		t.Fatalf("NewS3Client: %v", err)
	}

	s3c.RetryBaseDelay = 100 * time.Millisecond
	var (
		mu     sync.Mutex
		sleeps []time.Duration
	)
	s3c.Sleep = func(d time.Duration) {
		mu.Lock()
		sleeps = append(sleeps, d)
		mu.Unlock()
	}

	rc, _, err := s3c.GetObject(context.Background(), "docs/file.0x40enc")
	if err != nil {
		t.Fatalf("GetObject after SlowDown retries failed: %v", err)
	}
	defer rc.Close()
	body, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if string(body) != "recovered-object-payload" {
		t.Fatalf("body = %q, want recovered-object-payload", string(body))
	}
	if attempts.Load() != 3 {
		t.Fatalf("attempts = %d, want 3", attempts.Load())
	}
	if len(sleeps) != 2 {
		t.Fatalf("sleeps len = %d, want 2 (%v)", len(sleeps), sleeps)
	}
	// Attempt 1 delay in [50ms, 100ms], Attempt 2 delay in [100ms, 200ms].
	if sleeps[0] < 50*time.Millisecond || sleeps[0] > 100*time.Millisecond {
		t.Errorf("sleep[0] = %v outside [50ms, 100ms]", sleeps[0])
	}
	if sleeps[1] < 100*time.Millisecond || sleeps[1] > 200*time.Millisecond {
		t.Errorf("sleep[1] = %v outside [100ms, 200ms]", sleeps[1])
	}
}
