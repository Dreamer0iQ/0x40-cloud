package webdav

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	xwebdav "golang.org/x/net/webdav"
)

var errExpectedLocked = xwebdav.ErrLocked

func bytesReader(b []byte) *bytes.Reader {
	return bytes.NewReader(b)
}

func xwebdavLockDetails(root string, dur time.Duration, owner string) xwebdav.LockDetails {
	return xwebdav.LockDetails{
		Root:     root,
		Duration: dur,
		OwnerXML: owner,
	}
}

func newUnreachableRedisClient() *redis.Client {
	return redis.NewClient(&redis.Options{
		Addr:         "127.0.0.1:1",
		DialTimeout:  50 * time.Millisecond,
		ReadTimeout:  50 * time.Millisecond,
		WriteTimeout: 50 * time.Millisecond,
		MaxRetries:   0,
	})
}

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

func TestWebDAV_Hardening_DepthInfinityBodyCapUserRateLimitAndBoundedLocks(t *testing.T) {
	h := newHandlerWithBackend(
		nil,
		func(_ context.Context, user, pass string) (uint, bool, error) {
			if user == "alice" && pass == "ok" {
				return 7, true, nil
			}
			return 0, false, errors.New("denied")
		},
		nil,
		newMemoryAuthRateLimiter(20, time.Minute),
		t.TempDir(),
	)

	// 1. PROPFIND with Depth: infinity MUST return 403 Forbidden (SEC-11).
	reqInf := httptest.NewRequest("PROPFIND", "/dav/", nil)
	reqInf.SetBasicAuth("alice", "ok")
	reqInf.Header.Set("Depth", "infinity")
	wInf := httptest.NewRecorder()
	h.ServeHTTP(wInf, reqInf)
	if wInf.Code != http.StatusForbidden {
		t.Fatalf("PROPFIND Depth: infinity expected 403, got %d", wInf.Code)
	}

	// 2. Non-PUT body > 256 KiB MUST return 413 Request Entity Too Large (SEC-11).
	bigBody := make([]byte, davMaxNonPutBodyBytes+1024)
	reqBig := httptest.NewRequest("PROPFIND", "/dav/", bytesReader(bigBody))
	reqBig.SetBasicAuth("alice", "ok")
	reqBig.Header.Set("Depth", "0")
	wBig := httptest.NewRecorder()
	h.ServeHTTP(wBig, reqBig)
	if wBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized PROPFIND expected 413, got %d", wBig.Code)
	}

	// 3. Per-user authenticated rate limiter enforces limit (SEC-11).
	h.userLimiter = newDAVUserRateLimiter(nil, 2, time.Minute)
	for i := 1; i <= 2; i++ {
		req := httptest.NewRequest("PROPFIND", "/dav/", nil)
		req.SetBasicAuth("alice", "ok")
		req.Header.Set("Depth", "infinity")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("req %d expected 403 before rate limit, got %d", i, w.Code)
		}
	}
	req3 := httptest.NewRequest("PROPFIND", "/dav/", nil)
	req3.SetBasicAuth("alice", "ok")
	req3.Header.Set("Depth", "0")
	w3 := httptest.NewRecorder()
	h.ServeHTTP(w3, req3)
	if w3.Code != http.StatusTooManyRequests {
		t.Fatalf("3rd authenticated req expected 429, got %d", w3.Code)
	}

	// 4. boundedLockSystem enforces max locks, max OwnerXML (4 KiB), and clamps infinite TTL (SEC-11).
	ls := newBoundedLockSystem(2, 64, time.Hour)
	now := time.Now()
	if _, err := ls.Create(now, xwebdavLockDetails("/oversized", -1, string(make([]byte, 65)))); err == nil {
		t.Fatal("expected oversized OwnerXML to be rejected")
	}
	tok1, err := ls.Create(now, xwebdavLockDetails("/a", -1, "<owner>a</owner>"))
	if err != nil {
		t.Fatalf("lock 1 failed: %v", err)
	}
	tok2, err := ls.Create(now, xwebdavLockDetails("/b", 24*time.Hour, "<owner>b</owner>"))
	if err != nil {
		t.Fatalf("lock 2 failed: %v", err)
	}
	if _, err := ls.Create(now, xwebdavLockDetails("/c", time.Minute, "<owner>c</owner>")); !errors.Is(err, errExpectedLocked) {
		t.Fatalf("lock 3 expected ErrLocked, got %v", err)
	}
	// After 1h + 1s, both locks (including the one requested with Duration=-1 Infinite) must expire and prune!
	later := now.Add(time.Hour + time.Second)
	if _, err := ls.Create(later, xwebdavLockDetails("/c", time.Minute, "<owner>c</owner>")); err != nil {
		t.Fatalf("expected expired locks to be pruned after max TTL: %v", err)
	}
	_ = ls.Unlock(later, tok1)
	_ = ls.Unlock(later, tok2)
}

func TestWebDAV_RedisAuthLimiterFailsClosedToMemoryOnOutage(t *testing.T) {
	// Point to a closed local port so Redis commands deterministically error.
	badClient := newUnreachableRedisClient()
	defer badClient.Close()

	lim := newRedisAuthRateLimiter(badClient, 2, time.Minute)
	ctx := context.Background()
	if limited, _ := lim.RecordFailure(ctx, "203.0.113.9"); limited {
		t.Fatal("attempt 1 should not be limited yet")
	}
	if limited, _ := lim.RecordFailure(ctx, "203.0.113.9"); limited {
		t.Fatal("attempt 2 should not be limited yet")
	}
	if limited, _ := lim.RecordFailure(ctx, "203.0.113.9"); !limited {
		t.Fatal("attempt 3 MUST fail-closed via in-memory fallback when Redis is unreachable (SEC-37)")
	}
	if limited, _ := lim.IsLimited(ctx, "203.0.113.9"); !limited {
		t.Fatal("IsLimited MUST report limited via in-memory fallback when Redis is unreachable (SEC-37)")
	}
}
