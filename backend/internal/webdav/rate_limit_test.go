package webdav

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestWebDAV_InMemoryAuthRateLimiterFallback(t *testing.T) {
	limiter := newMemoryAuthRateLimiter(3, 120*time.Millisecond)
	h := newHandlerWithBackend(
		nil,
		func(_ context.Context, _, _ string) (uint, bool, error) {
			return 0, false, errors.New("bad credentials")
		},
		nil,
		limiter,
		t.TempDir(),
	)

	// First 3 failures -> 401 Unauthorized.
	for i := 1; i <= 3; i++ {
		req := httptest.NewRequest("PROPFIND", "/dav/", nil)
		req.RemoteAddr = "198.51.100.42:5555"
		req.SetBasicAuth("alice", "wrong")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i, w.Code)
		}
	}

	// 4th failure -> 429 Too Many Requests with Retry-After.
	req4 := httptest.NewRequest("PROPFIND", "/dav/", nil)
	req4.RemoteAddr = "198.51.100.42:5555"
	req4.SetBasicAuth("alice", "wrong")
	w4 := httptest.NewRecorder()
	h.ServeHTTP(w4, req4)
	if w4.Code != http.StatusTooManyRequests {
		t.Fatalf("attempt 4: expected 429, got %d", w4.Code)
	}
	if w4.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429")
	}

	// Subsequent request before window expiry is blocked immediately via IsLimited.
	req5 := httptest.NewRequest("PROPFIND", "/dav/", nil)
	req5.RemoteAddr = "198.51.100.42:5555"
	req5.SetBasicAuth("alice", "even-valid")
	w5 := httptest.NewRecorder()
	h.ServeHTTP(w5, req5)
	if w5.Code != http.StatusTooManyRequests {
		t.Fatalf("blocked attempt: expected 429, got %d", w5.Code)
	}

	// Window resets cleanly.
	time.Sleep(140 * time.Millisecond)
	req6 := httptest.NewRequest("PROPFIND", "/dav/", nil)
	req6.RemoteAddr = "198.51.100.42:5555"
	req6.SetBasicAuth("alice", "wrong")
	w6 := httptest.NewRecorder()
	h.ServeHTTP(w6, req6)
	if w6.Code != http.StatusUnauthorized {
		t.Fatalf("after reset: expected 401, got %d", w6.Code)
	}

	// Verify NewHandler(nil, ..., nil, ...) wires an in-memory limiter automatically.
	aioHandler := NewHandler(nil, nil, nil, nil, t.TempDir())
	if aioHandler.limiter == nil {
		t.Fatalf("expected NewHandler with nil redisClient to initialize in-memory limiter")
	}
}
