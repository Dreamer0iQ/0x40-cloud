package middleware

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
)

func TestRateLimitMiddleware_InMemoryFallback(t *testing.T) {
	gin.SetMode(gin.TestMode)

	r := gin.New()
	r.Use(RateLimitMiddleware(nil, "auth", 3, 120*time.Millisecond))
	r.GET("/ping", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})

	for i := 1; i <= 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "/ping", nil)
		req.RemoteAddr = "198.51.100.10:12345"
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("request %d: expected 200, got %d", i, w.Code)
		}
		if got := w.Header().Get("X-RateLimit-Limit"); got != "3" {
			t.Fatalf("request %d: X-RateLimit-Limit = %q, want 3", i, got)
		}
		wantRemaining := string(rune('0' + (3 - i)))
		if got := w.Header().Get("X-RateLimit-Remaining"); got != wantRemaining {
			t.Fatalf("request %d: X-RateLimit-Remaining = %q, want %q", i, got, wantRemaining)
		}
	}

	// 4th request must be rejected with 429 + Retry-After.
	req4 := httptest.NewRequest(http.MethodGet, "/ping", nil)
	req4.RemoteAddr = "198.51.100.10:12345"
	w4 := httptest.NewRecorder()
	r.ServeHTTP(w4, req4)
	if w4.Code != http.StatusTooManyRequests {
		t.Fatalf("request 4: expected 429, got %d", w4.Code)
	}
	if w4.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429")
	}
	if got := w4.Header().Get("X-RateLimit-Remaining"); got != "0" {
		t.Fatalf("expected X-RateLimit-Remaining=0 on 429, got %q", got)
	}
	var body map[string]any
	if err := json.Unmarshal(w4.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal 429 body: %v", err)
	}
	if body["error"] == "" || body["retry_after"] == nil {
		t.Fatalf("unexpected 429 JSON body: %+v", body)
	}

	// Different IP is unaffected.
	otherReq := httptest.NewRequest(http.MethodGet, "/ping", nil)
	otherReq.RemoteAddr = "198.51.100.11:12345"
	otherW := httptest.NewRecorder()
	r.ServeHTTP(otherW, otherReq)
	if otherW.Code != http.StatusOK {
		t.Fatalf("other IP: expected 200, got %d", otherW.Code)
	}

	// After window expires, original IP can make requests again.
	time.Sleep(140 * time.Millisecond)
	reqAfter := httptest.NewRequest(http.MethodGet, "/ping", nil)
	reqAfter.RemoteAddr = "198.51.100.10:12345"
	wAfter := httptest.NewRecorder()
	r.ServeHTTP(wAfter, reqAfter)
	if wAfter.Code != http.StatusOK {
		t.Fatalf("after window expiry: expected 200, got %d", wAfter.Code)
	}
}

func TestRateLimitMiddleware_InMemoryConcurrent(t *testing.T) {
	gin.SetMode(gin.TestMode)

	r := gin.New()
	r.Use(RateLimitMiddleware(nil, "concurrent", 10, time.Second))
	r.GET("/ping", func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		okCount   int
		dropCount int
	)
	for i := 0; i < 25; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "/ping", nil)
			req.RemoteAddr = "203.0.113.7:9999"
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			mu.Lock()
			if w.Code == http.StatusOK {
				okCount++
			} else if w.Code == http.StatusTooManyRequests {
				dropCount++
			}
			mu.Unlock()
		}()
	}
	wg.Wait()

	if okCount != 10 || dropCount != 15 {
		t.Fatalf("expected 10 allowed and 15 rate-limited, got ok=%d drop=%d", okCount, dropCount)
	}
}

func TestRateLimitMiddleware_RedisErrorFallsBackToMemory(t *testing.T) {
	gin.SetMode(gin.TestMode)

	// Point Redis client at an unreachable closed local port with fast fail timeouts.
	deadRedis := redis.NewClient(&redis.Options{
		Addr:         "127.0.0.1:1",
		DialTimeout:  20 * time.Millisecond,
		ReadTimeout:  20 * time.Millisecond,
		WriteTimeout: 20 * time.Millisecond,
		MaxRetries:   0,
	})
	defer deadRedis.Close()

	r := gin.New()
	r.Use(RateLimitMiddleware(deadRedis, "redis-err", 2, time.Minute))
	r.GET("/ping", func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	for i := 1; i <= 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "/ping", nil)
		req.RemoteAddr = "198.51.100.77:5555"
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("req %d: expected 200 on memory fallback, got %d", i, w.Code)
		}
	}

	// 3rd request MUST be blocked with 429 (fail closed to in-memory limiter, NOT fail open!).
	req3 := httptest.NewRequest(http.MethodGet, "/ping", nil)
	req3.RemoteAddr = "198.51.100.77:5555"
	w3 := httptest.NewRecorder()
	r.ServeHTTP(w3, req3)
	if w3.Code != http.StatusTooManyRequests {
		t.Fatalf("req 3: expected 429 on Redis fallback, got %d", w3.Code)
	}
}

func TestMemRateLimiter_EnforcesMaxEntriesCap(t *testing.T) {
	origMax := memRateLimiterMaxEntries
	memRateLimiterMaxEntries = 100
	defer func() { memRateLimiterMaxEntries = origMax }()

	limiter := newMemRateLimiter(time.Minute)
	for i := 0; i < 350; i++ {
		limiter.hit(fmt.Sprintf("ratelimit:test:10.0.%d.%d", i/256, i%256))
	}

	limiter.mu.Lock()
	size := len(limiter.entries)
	orderLen := limiter.order.Len()
	// SEC-67: oldest entries (0..249) must be evicted; newest entries (250..349) must remain.
	_, oldestPresent := limiter.entries["ratelimit:test:10.0.0.0"]
	_, newestPresent := limiter.entries[fmt.Sprintf("ratelimit:test:10.0.%d.%d", 349/256, 349%256)]
	limiter.mu.Unlock()
	if size > 100 || orderLen != size {
		t.Fatalf("memRateLimiter exceeded cap or order mismatch: len=%d order=%d", size, orderLen)
	}
	if oldestPresent {
		t.Fatalf("expected oldest entry to be evicted deterministically")
	}
	if !newestPresent {
		t.Fatalf("expected newest entry to be retained")
	}
}

func TestRateLimitMiddleware_IPv6Prefix64Aggregation(t *testing.T) {
	gin.SetMode(gin.TestMode)

	// Verify canonical key normalization directly.
	if got := rateLimitClientKey("2001:db8:abcd:1234::1"); got != "2001:db8:abcd:1234::/64" {
		t.Fatalf("rateLimitClientKey(v6 #1) = %q, want 2001:db8:abcd:1234::/64", got)
	}
	if got := rateLimitClientKey("2001:db8:abcd:1234::ffff"); got != "2001:db8:abcd:1234::/64" {
		t.Fatalf("rateLimitClientKey(v6 #2) = %q, want 2001:db8:abcd:1234::/64", got)
	}
	if got := rateLimitClientKey("2001:db8:abcd:5678::1"); got != "2001:db8:abcd:5678::/64" {
		t.Fatalf("rateLimitClientKey(different /64) = %q, want 2001:db8:abcd:5678::/64", got)
	}
	if got := rateLimitClientKey("::ffff:198.51.100.42"); got != "198.51.100.42" {
		t.Fatalf("rateLimitClientKey(v4-in-v6) = %q, want 198.51.100.42", got)
	}
	if got := rateLimitClientKey("198.51.100.42"); got != "198.51.100.42" {
		t.Fatalf("rateLimitClientKey(v4) = %q, want 198.51.100.42", got)
	}
	if got := rateLimitClientKey("fe80::1%eth0"); got != "fe80::/64" {
		t.Fatalf("rateLimitClientKey(v6 zone) = %q, want fe80::/64", got)
	}

	r := gin.New()
	r.Use(RateLimitMiddleware(nil, "auth-v6", 3, time.Minute))
	r.GET("/ping", func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	// Rotating /128 host addresses within the same /64 allocation MUST share ONE bucket!
	v6Addrs := []string{
		"[2001:db8:abcd:1234::1]:10001",
		"[2001:db8:abcd:1234::2]:10002",
		"[2001:db8:abcd:1234::ffff]:10003",
	}
	for i, remote := range v6Addrs {
		req := httptest.NewRequest(http.MethodGet, "/ping", nil)
		req.RemoteAddr = remote
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("v6 request %d (%s): expected 200, got %d", i+1, remote, w.Code)
		}
	}

	// 4th request from yet another /128 in the same /64 MUST be rate-limited with 429!
	reqBlocked := httptest.NewRequest(http.MethodGet, "/ping", nil)
	reqBlocked.RemoteAddr = "[2001:db8:abcd:1234:dead:beef::9999]:10004"
	wBlocked := httptest.NewRecorder()
	r.ServeHTTP(wBlocked, reqBlocked)
	if wBlocked.Code != http.StatusTooManyRequests {
		t.Fatalf("4th request from same /64 (%s): expected 429, got %d", reqBlocked.RemoteAddr, wBlocked.Code)
	}

	// Distinct IPv6 /64 allocation gets its own independent bucket.
	reqOther64 := httptest.NewRequest(http.MethodGet, "/ping", nil)
	reqOther64.RemoteAddr = "[2001:db8:abcd:5678::1]:10005"
	wOther64 := httptest.NewRecorder()
	r.ServeHTTP(wOther64, reqOther64)
	if wOther64.Code != http.StatusOK {
		t.Fatalf("different IPv6 /64: expected 200, got %d", wOther64.Code)
	}

	// IPv4-in-IPv6 mapped address shares the exact same bucket as its native IPv4 /32.
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "/ping", nil)
		req.RemoteAddr = "198.51.100.55:20001"
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("v4 req %d: expected 200, got %d", i+1, w.Code)
		}
	}
	reqMapped3 := httptest.NewRequest(http.MethodGet, "/ping", nil)
	reqMapped3.RemoteAddr = "[::ffff:198.51.100.55]:20002"
	wMapped3 := httptest.NewRecorder()
	r.ServeHTTP(wMapped3, reqMapped3)
	if wMapped3.Code != http.StatusOK {
		t.Fatalf("v4-in-v6 req 3: expected 200, got %d", wMapped3.Code)
	}
	reqMapped4 := httptest.NewRequest(http.MethodGet, "/ping", nil)
	reqMapped4.RemoteAddr = "[::ffff:198.51.100.55]:20003"
	wMapped4 := httptest.NewRecorder()
	r.ServeHTTP(wMapped4, reqMapped4)
	if wMapped4.Code != http.StatusTooManyRequests {
		t.Fatalf("v4-in-v6 req 4 (shared bucket with native IPv4): expected 429, got %d", wMapped4.Code)
	}
}

func TestNormalizeRateLimitKey(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", "unknown"},
		{"   ", "unknown"},
		{"198.51.100.42", "198.51.100.42"},
		{"198.51.100.42:8443", "198.51.100.42"},
		{"::ffff:198.51.100.42", "198.51.100.42"},
		{"[::ffff:198.51.100.42]:443", "198.51.100.42"},
		{"2001:db8:abcd:1234::1", "2001:db8:abcd:1234::/64"},
		{"2001:db8:abcd:1234::ffff", "2001:db8:abcd:1234::/64"},
		{"[2001:db8:abcd:1234::cafe]:12345", "2001:db8:abcd:1234::/64"},
		{"fe80::1%eth0", "fe80::/64"},
		{"dav_user:42", "dav_user:42"},
		{"non-ip-key", "non-ip-key"},
	}
	for _, tc := range cases {
		if got := NormalizeRateLimitKey(tc.in); got != tc.want {
			t.Errorf("NormalizeRateLimitKey(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}


