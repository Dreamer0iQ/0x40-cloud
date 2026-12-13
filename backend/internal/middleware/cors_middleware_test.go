package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/gin-gonic/gin"
)

func TestCORSMiddleware_Exposes0x40Headers(t *testing.T) {
	gin.SetMode(gin.TestMode)

	cfg := &config.Config{
		CORS: config.CORSConfig{
			AllowedOrigins: []string{"https://cloud.example.com"},
		},
	}

	r := gin.New()
	r.Use(CORSMiddleware(cfg))
	r.GET("/api/files/1/download", func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/api/files/1/download", nil)
	req.Header.Set("Origin", "https://cloud.example.com")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", w.Code)
	}

	exposed := strings.ToLower(w.Header().Get("Access-Control-Expose-Headers"))
	for _, want := range []string{
		"content-disposition",
		"x-0x40-e2ee",
		"x-0x40-pq-fingerprint",
		"x-0x40-object-key",
	} {
		if !strings.Contains(exposed, want) {
			t.Errorf("Access-Control-Expose-Headers missing %q; got %q", want, w.Header().Get("Access-Control-Expose-Headers"))
		}
	}
}
