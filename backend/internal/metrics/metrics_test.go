package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
)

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
	for _, want := range []string{
		"0x40_up 1",
		"go_goroutines ",
		"go_memstats_alloc_bytes ",
		`0x40_http_requests_total{method="GET",path="/api/files/:id",status="200"} 10`,
		`0x40_http_request_duration_seconds_bucket{le="+Inf"} 10`,
		"0x40_http_request_duration_seconds_sum ",
		"0x40_http_request_duration_seconds_count 10",
		"0x40_users_total 5",
		"0x40_files_total 42",
		"0x40_storage_used_bytes 1048576",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("expected metrics output to contain %q, got:\n%s", want, body)
		}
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
}
