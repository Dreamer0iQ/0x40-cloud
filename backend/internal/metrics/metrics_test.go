package metrics

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

var prometheusMetricNameRe = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*$`)

func assertAllPrometheusNamesValid(t *testing.T, exposition string) {
	t.Helper()
	var checked int
	for _, rawLine := range strings.Split(exposition, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		var name string
		if strings.HasPrefix(line, "# HELP ") || strings.HasPrefix(line, "# TYPE ") {
			fields := strings.Fields(line)
			if len(fields) < 3 {
				t.Fatalf("malformed Prometheus metadata line: %q", line)
			}
			name = fields[2]
		} else if strings.HasPrefix(line, "#") {
			continue
		} else {
			nameEnd := strings.IndexAny(line, "{ \t")
			if nameEnd <= 0 {
				t.Fatalf("malformed Prometheus sample line: %q", line)
			}
			name = line[:nameEnd]
		}
		if !prometheusMetricNameRe.MatchString(name) {
			t.Fatalf("invalid Prometheus metric name %q in line %q (must match %s)", name, line, prometheusMetricNameRe.String())
		}
		checked++
	}
	if checked == 0 {
		t.Fatalf("expected non-empty Prometheus exposition output")
	}
}

func TestMetrics_MiddlewareAndPrometheusOutput(t *testing.T) {
	gin.SetMode(gin.TestMode)

	col := NewCollector(func() (DBStats, error) {
		return DBStats{
			UsersTotal:       5,
			FilesTotal:       42,
			StorageUsedBytes: 1048576,
		}, nil
	})

	r := gin.New()
	r.Use(col.Middleware())
	r.GET("/api/files/:id", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"id": c.Param("id")})
	})
	r.GET("/metrics", col.Handler(""))

	// Fire concurrent requests to verify race safety and route label normalization.
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "/api/files/11111111-1111-1111-1111-111111111111", nil)
			req.RemoteAddr = "127.0.0.1:12345"
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Errorf("expected 200, got %d", w.Code)
			}
		}()
	}
	wg.Wait()

	// Scrape from loopback without token -> 200 OK.
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.RemoteAddr = "127.0.0.1:9090"
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /metrics from loopback: expected 200, got %d", w.Code)
	}

	body := w.Body.String()
	assertAllPrometheusNamesValid(t, body)

	for _, want := range []string{
		"ox40_up 1",
		"go_goroutines ",
		"go_memstats_alloc_bytes ",
		`ox40_http_requests_total{method="GET",path="/api/files/:id",status="200"} 10`,
		`ox40_http_request_duration_seconds_bucket{le="+Inf"} 10`,
		"ox40_http_request_duration_seconds_sum ",
		"ox40_http_request_duration_seconds_count 10",
		"ox40_users_total 5",
		"ox40_files_total 42",
		"ox40_storage_used_bytes 1048576",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("expected metrics output to contain %q, got:\n%s", want, body)
		}
	}
}

func TestMetrics_MethodWhitelistAndDBStatsCache(t *testing.T) {
	var calls atomic.Int32
	nowMu := sync.Mutex{}
	fakeNow := time.Date(2026, 12, 14, 6, 0, 0, 0, time.UTC)

	col := NewCollector(func() (DBStats, error) {
		n := calls.Add(1)
		return DBStats{
			UsersTotal:       int64(n),
			FilesTotal:       int64(n * 10),
			StorageUsedBytes: int64(n * 1024),
		}, nil
	})
	col.nowFunc = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return fakeNow
	}

	// Whitelisted HTTP and WebDAV methods preserved; arbitrary methods collapsed to OTHER.
	col.ObserveRequest("PROPFIND", "/dav/*filepath", 207, 5*time.Millisecond)
	col.ObserveRequest("UNLOCK", "/dav/*filepath", 204, 2*time.Millisecond)
	col.ObserveRequest("EVIL_RANDOM_1", "unmatched", 405, time.Millisecond)
	col.ObserveRequest("BREW", "unmatched", 418, time.Millisecond)

	body1 := col.Render()
	assertAllPrometheusNamesValid(t, body1)
	if !strings.Contains(body1, `ox40_http_requests_total{method="PROPFIND",path="/dav/*filepath",status="207"} 1`) {
		t.Fatalf("expected PROPFIND method preserved, got:\n%s", body1)
	}
	if !strings.Contains(body1, `ox40_http_requests_total{method="UNLOCK",path="/dav/*filepath",status="204"} 1`) {
		t.Fatalf("expected UNLOCK method preserved, got:\n%s", body1)
	}
	if strings.Contains(body1, "EVIL_RANDOM_1") || strings.Contains(body1, "BREW") {
		t.Fatalf("unexpected non-whitelisted method label leaked into metrics:\n%s", body1)
	}
	if !strings.Contains(body1, `ox40_http_requests_total{method="OTHER",path="unmatched",status="405"} 1`) {
		t.Fatalf("expected non-whitelisted method mapped to OTHER, got:\n%s", body1)
	}

	// Repeated scrapes within 30s must hit cache without re-querying DB.
	_ = col.Render()
	_ = col.Render()
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected DBStatsFunc called once within 30s cache window, got %d", got)
	}

	// Advance clock past 30s -> triggers fresh DB stats fetch.
	nowMu.Lock()
	fakeNow = fakeNow.Add(31 * time.Second)
	nowMu.Unlock()

	body2 := col.Render()
	if got := calls.Load(); got != 2 {
		t.Fatalf("expected DBStatsFunc refreshed after 30s, got %d calls", got)
	}
	if !strings.Contains(body2, "ox40_users_total 2") {
		t.Fatalf("expected refreshed ox40_users_total 2, got:\n%s", body2)
	}
}

func TestMetrics_AccessControl(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("no token allows loopback and RFC1918, denies public IP", func(t *testing.T) {
		col := NewCollector(nil)
		r := gin.New()
		r.GET("/metrics", col.Handler(""))

		for _, allowedIP := range []string{"127.0.0.1:1234", "[::1]:1234", "10.0.0.5:1234", "172.18.0.2:1234", "192.168.1.50:1234"} {
			req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
			req.RemoteAddr = allowedIP
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Errorf("remote %s: expected 200, got %d", allowedIP, w.Code)
			}
		}

		for _, deniedIP := range []string{"8.8.8.8:1234", "203.0.113.9:5555"} {
			req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
			req.RemoteAddr = deniedIP
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != http.StatusForbidden {
				t.Errorf("remote %s: expected 403, got %d", deniedIP, w.Code)
			}
		}
	})

	t.Run("configured token requires Authorization Bearer from any IP", func(t *testing.T) {
		col := NewCollector(nil)
		r := gin.New()
		r.GET("/metrics", col.Handler("secret-scrape-token"))

		// Loopback WITHOUT token -> 401.
		req1 := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		req1.RemoteAddr = "127.0.0.1:1234"
		w1 := httptest.NewRecorder()
		r.ServeHTTP(w1, req1)
		if w1.Code != http.StatusUnauthorized {
			t.Fatalf("missing token: expected 401, got %d", w1.Code)
		}

		// Wrong token -> 401.
		req2 := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		req2.RemoteAddr = "203.0.113.9:1234"
		req2.Header.Set("Authorization", "Bearer wrong-token")
		w2 := httptest.NewRecorder()
		r.ServeHTTP(w2, req2)
		if w2.Code != http.StatusUnauthorized {
			t.Fatalf("wrong token: expected 401, got %d", w2.Code)
		}

		// Valid Bearer token from public IP -> 200.
		req3 := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		req3.RemoteAddr = "203.0.113.9:1234"
		req3.Header.Set("Authorization", "Bearer secret-scrape-token")
		w3 := httptest.NewRecorder()
		r.ServeHTTP(w3, req3)
		if w3.Code != http.StatusOK {
			t.Fatalf("valid token: expected 200, got %d", w3.Code)
		}
	})

	t.Run("rejects spoofed X-Forwarded-For, proxied public clients, and empty RemoteAddr", func(t *testing.T) {
		col := NewCollector(nil)
		r := gin.New()
		r.GET("/metrics", col.Handler(""))

		// Public peer spoofing X-Forwarded-For: 127.0.0.1 -> 403.
		reqSpoof := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		reqSpoof.RemoteAddr = "203.0.113.9:1234"
		reqSpoof.Header.Set("X-Forwarded-For", "127.0.0.1")
		reqSpoof.Header.Set("X-Real-IP", "127.0.0.1")
		wSpoof := httptest.NewRecorder()
		r.ServeHTTP(wSpoof, reqSpoof)
		if wSpoof.Code != http.StatusForbidden {
			t.Fatalf("public RemoteAddr with spoofed XFF: expected 403, got %d", wSpoof.Code)
		}

		// Private proxy forwarding a public internet client -> 403.
		reqProxied := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		reqProxied.RemoteAddr = "127.0.0.1:1234"
		reqProxied.Header.Set("X-Forwarded-For", "198.51.100.42")
		wProxied := httptest.NewRecorder()
		r.ServeHTTP(wProxied, reqProxied)
		if wProxied.Code != http.StatusForbidden {
			t.Fatalf("loopback RemoteAddr forwarding public XFF: expected 403, got %d", wProxied.Code)
		}

		// Empty RemoteAddr must fail closed -> 403.
		reqEmpty := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		reqEmpty.RemoteAddr = ""
		wEmpty := httptest.NewRecorder()
		r.ServeHTTP(wEmpty, reqEmpty)
		if wEmpty.Code != http.StatusForbidden {
			t.Fatalf("empty RemoteAddr: expected 403, got %d", wEmpty.Code)
		}
	})
}

func TestMetrics_AuditWriteErrorCounter(t *testing.T) {
	col := NewCollector(nil)
	col.IncAuditWriteError()
	col.IncAuditWriteError()
	col.IncAuditWriteError()

	body := col.Render()
	assertAllPrometheusNamesValid(t, body)
	if !strings.Contains(body, "# TYPE ox40_audit_write_errors_total counter") {
		t.Fatalf("missing ox40_audit_write_errors_total TYPE header:\n%s", body)
	}
	if !strings.Contains(body, "ox40_audit_write_errors_total 3") {
		t.Fatalf("expected ox40_audit_write_errors_total 3, got:\n%s", body)
	}

	// Verify package-level IncAuditWriteError helper increments the default collector safely.
	before := defaultCollector.auditWriteErrors.Load()
	IncAuditWriteError()
	if after := defaultCollector.auditWriteErrors.Load(); after != before+1 {
		t.Fatalf("expected package IncAuditWriteError to increment %d -> %d, got %d", before, before+1, after)
	}
}
