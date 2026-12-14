package webdav

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestWebDAV_AuthRateLimiter_IPv6Prefix64AndMappedIPv4(t *testing.T) {
	limiter := newMemoryAuthRateLimiter(3, time.Minute)
	h := newHandlerWithBackend(
		nil,
		func(_ context.Context, _, _ string) (uint, bool, error) {
			return 0, false, errors.New("bad credentials")
		},
		nil,
		limiter,
		t.TempDir(),
	)

	// Two/three distinct IPv6 /128 addresses in the same /64 MUST share one rate-limit bucket.
	samePrefixAddrs := []string{
		"[2001:db8:abcd:1234::1]:10001",
		"[2001:db8:abcd:1234::2]:10002",
		"[2001:db8:abcd:1234:dead:beef::ffff]:10003",
	}
	for i, remote := range samePrefixAddrs {
		req := httptest.NewRequest("PROPFIND", "/dav/", nil)
		req.RemoteAddr = remote
		req.SetBasicAuth("alice", "wrong")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d (%s): expected 401, got %d", i+1, remote, w.Code)
		}
	}

	// 4th attempt from another distinct /128 inside the SAME /64 MUST trigger 429 Too Many Requests!
	req4 := httptest.NewRequest("PROPFIND", "/dav/", nil)
	req4.RemoteAddr = "[2001:db8:abcd:1234:1111:2222:3333:4444]:10004"
	req4.SetBasicAuth("alice", "wrong")
	w4 := httptest.NewRecorder()
	h.ServeHTTP(w4, req4)
	if w4.Code != http.StatusTooManyRequests {
		t.Fatalf("4th attempt in same IPv6 /64: expected 429, got %d", w4.Code)
	}

	// Distinct IPv6 /64 gets an independent bucket.
	reqOther64 := httptest.NewRequest("PROPFIND", "/dav/", nil)
	reqOther64.RemoteAddr = "[2001:db8:abcd:5678::1]:10005"
	reqOther64.SetBasicAuth("alice", "wrong")
	wOther64 := httptest.NewRecorder()
	h.ServeHTTP(wOther64, reqOther64)
	if wOther64.Code != http.StatusUnauthorized {
		t.Fatalf("distinct IPv6 /64: expected 401, got %d", wOther64.Code)
	}

	// IPv4-in-IPv6 mapped address MUST share the exact same bucket as native IPv4 /32.
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest("PROPFIND", "/dav/", nil)
		req.RemoteAddr = "198.51.100.88:20001"
		req.SetBasicAuth("alice", "wrong")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("IPv4 attempt %d: expected 401, got %d", i+1, w.Code)
		}
	}
	reqMapped3 := httptest.NewRequest("PROPFIND", "/dav/", nil)
	reqMapped3.RemoteAddr = "[::ffff:198.51.100.88]:20002"
	reqMapped3.SetBasicAuth("alice", "wrong")
	wMapped3 := httptest.NewRecorder()
	h.ServeHTTP(wMapped3, reqMapped3)
	if wMapped3.Code != http.StatusUnauthorized {
		t.Fatalf("IPv4-in-IPv6 attempt 3: expected 401, got %d", wMapped3.Code)
	}
	reqMapped4 := httptest.NewRequest("PROPFIND", "/dav/", nil)
	reqMapped4.RemoteAddr = "[::ffff:198.51.100.88]:20003"
	reqMapped4.SetBasicAuth("alice", "wrong")
	wMapped4 := httptest.NewRecorder()
	h.ServeHTTP(wMapped4, reqMapped4)
	if wMapped4.Code != http.StatusTooManyRequests {
		t.Fatalf("IPv4-in-IPv6 attempt 4 (shared bucket with native IPv4): expected 429, got %d", wMapped4.Code)
	}
}

func TestWebDAV_RedisAuthRateLimiter_IPv6Prefix64SharedBucket(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	lim := newRedisAuthRateLimiter(rdb, 2, time.Minute)
	redisLim, ok := lim.(*redisAuthRateLimiter)
	if !ok {
		t.Fatalf("expected *redisAuthRateLimiter")
	}

	if got1, got2 := redisLim.key("2001:db8:cafe:1::1"), redisLim.key("2001:db8:cafe:1::9999"); got1 != "dav_auth:2001:db8:cafe:1::/64" || got1 != got2 {
		t.Fatalf("expected identical /64 Redis key for same /64, got %q vs %q", got1, got2)
	}
	if gotV4, gotMapped := redisLim.key("198.51.100.7"), redisLim.key("::ffff:198.51.100.7"); gotV4 != "dav_auth:198.51.100.7" || gotV4 != gotMapped {
		t.Fatalf("expected identical Redis key for IPv4 and IPv4-in-IPv6, got %q vs %q", gotV4, gotMapped)
	}

	ctx := context.Background()
	if limited, _ := lim.RecordFailure(ctx, "2001:db8:cafe:1::1"); limited {
		t.Fatalf("1st failure should not be limited yet")
	}
	if limited, _ := lim.RecordFailure(ctx, "2001:db8:cafe:1::2"); limited {
		t.Fatalf("2nd failure should not be limited yet")
	}
	if limited, _ := lim.RecordFailure(ctx, "2001:db8:cafe:1::3"); !limited {
		t.Fatalf("3rd failure from another /128 in same /64 MUST be rate-limited in Redis")
	}
	if limited, _ := lim.IsLimited(ctx, "2001:db8:cafe:1:abcd::42"); !limited {
		t.Fatalf("IsLimited MUST return true for any /128 in the blocked /64")
	}
	if limited, _ := lim.IsLimited(ctx, "2001:db8:cafe:2::1"); limited {
		t.Fatalf("distinct /64 must not be limited")
	}

	// Ensure per-user in-memory fallback buckets remain distinct per userID (dav_user:<id> is not mangled).
	userLim := newDAVUserRateLimiter(nil, 1, time.Minute)
	if allowed, _ := userLim.Allow(ctx, 1); !allowed {
		t.Fatalf("user 1 first request should be allowed")
	}
	if allowed, _ := userLim.Allow(ctx, 1); allowed {
		t.Fatalf("user 1 second request should be rate-limited")
	}
	if allowed, _ := userLim.Allow(ctx, 2); !allowed {
		t.Fatalf("user 2 first request must remain unaffected by user 1")
	}
}
