package middleware

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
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
