package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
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

func TestV212_RescueS3ForwardsSleepAndWarnsInsecureHTTP(t *testing.T) {
	pub, priv, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	fixedNow := time.Date(2026, 12, 14, 19, 0, 0, 0, time.UTC)
	sealedManifest, err := SealRescueManifest(pub, &RescueManifest{
		Format:          RescueManifestFormat,
		GeneratedAt:     fixedNow,
		InstanceVersion: Version,
		StorageBackend:  "s3",
	})
	if err != nil {
		t.Fatalf("SealRescueManifest: %v", err)
	}

	t.Run("forwards App.Sleep to S3Client and stays silent on loopback HTTP", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if attempts.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`<Error><Code>SlowDown</Code><Message>slow down</Message></Error>`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(sealedManifest)
		}))
		defer srv.Close()

		app, _, stderr := newTestApp("", "", nil, fixedNow)
		app.HTTPClient = srv.Client()
		app.RetryBaseDelay = 100 * time.Millisecond
		var (
			mu     sync.Mutex
			sleeps []time.Duration
		)
		app.Sleep = func(d time.Duration) {
			mu.Lock()
			sleeps = append(sleeps, d)
			mu.Unlock()
		}

		err := app.Run([]string{
			"rescue", "--s3",
			"--s3-bucket", "test-bucket",
			"--s3-endpoint", srv.URL,
			"--s3-path-style",
			"--s3-access-key", "AKIAEXAMPLE",
			"--s3-secret-key", "SECRETEXAMPLE",
			"--key", priv.Encode(),
			"--verify-only",
		})
		if err != nil {
			t.Fatalf("rescue --s3 failed: %v (stderr=%s)", err, stderr.String())
		}
		if attempts.Load() != 2 {
			t.Fatalf("attempts = %d, want 2", attempts.Load())
		}
		mu.Lock()
		gotSleeps := append([]time.Duration(nil), sleeps...)
		mu.Unlock()
		if len(gotSleeps) != 1 {
			t.Fatalf("forwarded sleeps = %v, want 1 retry sleep", gotSleeps)
		}
		if gotSleeps[0] < 50*time.Millisecond || gotSleeps[0] > 100*time.Millisecond {
			t.Errorf("forwarded sleep[0] = %v, want within [50ms, 100ms]", gotSleeps[0])
		}
		if strings.Contains(stderr.String(), "Warning: using plaintext HTTP") {
			t.Errorf("unexpected insecure HTTP warning for loopback endpoint %s: %q", srv.URL, stderr.String())
		}
	})

	t.Run("warns on non-loopback plaintext HTTP S3 endpoint and stays silent on HTTPS", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			endpoint string
			wantWarn bool
		}{
			{
				name:     "non-loopback plaintext http",
				endpoint: "http://s3.remote.example.com:9000",
				wantWarn: true,
			},
			{
				name:     "non-loopback https",
				endpoint: "https://s3.remote.example.com:9000",
				wantWarn: false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				app, _, stderr := newTestApp("", "", nil, fixedNow)
				app.HTTPClient = &http.Client{
					Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     make(http.Header),
							Body:       io.NopCloser(bytes.NewReader(sealedManifest)),
							Request:    req,
						}, nil
					}),
				}
				app.Sleep = func(time.Duration) {}

				err := app.Run([]string{
					"rescue", "--s3",
					"--s3-bucket", "test-bucket",
					"--s3-endpoint", tc.endpoint,
					"--s3-path-style",
					"--s3-access-key", "AKIAEXAMPLE",
					"--s3-secret-key", "SECRETEXAMPLE",
					"--key", priv.Encode(),
					"--verify-only",
				})
				if err != nil {
					t.Fatalf("rescue --s3 (%s) failed: %v (stderr=%s)", tc.endpoint, err, stderr.String())
				}
				gotWarn := strings.Contains(stderr.String(), "Warning: using plaintext HTTP")
				if gotWarn != tc.wantWarn {
					t.Errorf("endpoint %s: got insecure HTTP warning=%v, want %v (stderr=%q)", tc.endpoint, gotWarn, tc.wantWarn, stderr.String())
				}
				if tc.wantWarn && !strings.Contains(stderr.String(), tc.endpoint) {
					t.Errorf("warning stderr %q did not include endpoint %q", stderr.String(), tc.endpoint)
				}
			})
		}
	})
}
