package middleware

import (
	"container/list"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
)

// NormalizeRateLimitKey normalizes a client IP for rate-limit bucketing:
//   - IPv4-in-IPv6 addresses (::ffff:a.b.c.d) are unmapped to their canonical IPv4 /32.
//   - IPv4 addresses keep their exact /32 address.
//   - IPv6 addresses are aggregated to their canonical /64 prefix so a single IPv6 /64
//     allocation cannot rotate /128 host suffixes to bypass auth/public rate limiters.
//   - Optional host:port strings (when host parses as an IP address) have their port stripped.
func NormalizeRateLimitKey(rawIP string) string {
	trimmed := strings.TrimSpace(rawIP)
	if trimmed == "" {
		return "unknown"
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		if host, _, splitErr := net.SplitHostPort(trimmed); splitErr == nil {
			addr, err = netip.ParseAddr(host)
		}
		if err != nil {
			return trimmed
		}
	}
	addr = addr.WithZone("").Unmap()
	if addr.Is4() {
		return addr.String()
	}
	return netip.PrefixFrom(addr, 64).Masked().String()
}

func rateLimitClientKey(rawIP string) string {
	return NormalizeRateLimitKey(rawIP)
}

// rateLimitScript atomically increments a fixed-window counter, sets its TTL on
// the first hit, and returns {current_count, remaining_ttl_ms}.
var rateLimitScript = redis.NewScript(`
local current = redis.call("INCR", KEYS[1])
if current == 1 then
	redis.call("PEXPIRE", KEYS[1], ARGV[1])
end
local ttl = redis.call("PTTL", KEYS[1])
if ttl < 0 then
	redis.call("PEXPIRE", KEYS[1], ARGV[1])
	ttl = tonumber(ARGV[1])
end
return {current, ttl}
`)

// memRateLimiterMaxEntries caps the in-memory rate limiter map to bound memory under IP-flood DoS.
var memRateLimiterMaxEntries = 50000

type memRateLimitEntry struct {
	key       string
	count     int64
	expiresAt time.Time
	elem      *list.Element
}

type memRateLimiter struct {
	mu      sync.Mutex
	entries map[string]*memRateLimitEntry
	order   *list.List // front = oldest / earliest-expiring, back = newest
	window  time.Duration
}

func newMemRateLimiter(window time.Duration) *memRateLimiter {
	return &memRateLimiter{
		entries: make(map[string]*memRateLimitEntry),
		order:   list.New(),
		window:  window,
	}
}

func (l *memRateLimiter) evictExpiredLocked(now time.Time) {
	for front := l.order.Front(); front != nil; {
		entry := front.Value.(*memRateLimitEntry)
		if now.Before(entry.expiresAt) {
			break
		}
		next := front.Next()
		l.order.Remove(front)
		delete(l.entries, entry.key)
		front = next
	}
}

func (l *memRateLimiter) hit(key string) (count int64, ttlMs int64) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	maxEntries := memRateLimiterMaxEntries
	if maxEntries <= 0 {
		maxEntries = 50000
	}

	// Amortized O(1) expiration cleanup from the oldest end of the FIFO list.
	l.evictExpiredLocked(now)

	entry, ok := l.entries[key]
	if !ok {
		// If still at capacity after purging expired entries, evict oldest entries deterministically.
		for len(l.entries) >= maxEntries {
			front := l.order.Front()
			if front == nil {
				break
			}
			oldest := front.Value.(*memRateLimitEntry)
			l.order.Remove(front)
			delete(l.entries, oldest.key)
		}
		entry = &memRateLimitEntry{
			key:       key,
			count:     1,
			expiresAt: now.Add(l.window),
		}
		entry.elem = l.order.PushBack(entry)
		l.entries[key] = entry
	} else if !now.Before(entry.expiresAt) {
		entry.count = 1
		entry.expiresAt = now.Add(l.window)
		l.order.MoveToBack(entry.elem)
	} else {
		entry.count++
	}

	remainingMs := entry.expiresAt.Sub(now).Milliseconds()
	if remainingMs < 1 {
		remainingMs = 1
	}
	return entry.count, remainingMs
}

func RateLimitMiddleware(redisClient *redis.Client, prefix string, limit int, window time.Duration) gin.HandlerFunc {
	windowMs := window.Milliseconds()
	if windowMs <= 0 {
		windowMs = 1000
	}

	var memLimiter *memRateLimiter
	if limit > 0 && window > 0 {
		memLimiter = newMemRateLimiter(window)
	}

	return func(c *gin.Context) {
		if limit <= 0 || window <= 0 {
			c.Next()
			return
		}

		key := fmt.Sprintf("ratelimit:%s:%s", prefix, rateLimitClientKey(c.ClientIP()))

		var (
			count int64
			ttlMs int64
		)

		if redisClient != nil {
			vals, err := rateLimitScript.Run(c.Request.Context(), redisClient, []string{key}, windowMs).Int64Slice()
			if err != nil || len(vals) < 2 {
				// Fall back to the local in-memory limiter rather than failing open when Redis errors.
				count, ttlMs = memLimiter.hit(key)
			} else {
				count = vals[0]
				ttlMs = vals[1]
			}
		} else {
			count, ttlMs = memLimiter.hit(key)
		}

		remaining := int64(limit) - count
		if remaining < 0 {
			remaining = 0
		}

		c.Header("X-RateLimit-Limit", strconv.Itoa(limit))
		c.Header("X-RateLimit-Remaining", strconv.FormatInt(remaining, 10))

		if count > int64(limit) {
			retryAfter := int64(math.Ceil(float64(ttlMs) / 1000.0))
			if retryAfter < 1 {
				retryAfter = 1
			}
			c.Header("Retry-After", strconv.FormatInt(retryAfter, 10))
			c.JSON(http.StatusTooManyRequests, gin.H{
				"error":       "too many requests, please try again later",
				"retry_after": retryAfter,
			})
			c.Abort()
			return
		}

		c.Next()
	}
}
