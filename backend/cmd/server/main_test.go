package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/middleware"
	"github.com/gin-gonic/gin"
)

// TestRouterChunkUploadRateLimitSeparation verifies that the Gin route layout used by
// cmd/server/main.go registers without radix-tree conflicts and routes chunk transfer
// endpoints through their dedicated high-throughput limiter instead of the 300/min API bucket.
func TestRouterChunkUploadRateLimitSeparation(t *testing.T) {
	gin.SetMode(gin.TestMode)

	cfg := &config.Config{
		CORS: config.CORSConfig{
			AllowedOrigins: []string{"https://app.example.com"},
		},
	}

	var apiHits, chunkHits int
	fakeAPILimiter := func(c *gin.Context) {
		apiHits++
		c.Header("X-Limiter-Bucket", "api")
		c.Next()
	}
	fakeChunkLimiter := func(c *gin.Context) {
		chunkHits++
		c.Header("X-Limiter-Bucket", "upload_chunks")
		c.Next()
	}
	okHandler := func(c *gin.Context) {
		c.Status(http.StatusOK)
	}

	r := gin.New()
	r.Use(middleware.CORSMiddleware(cfg))

	api := r.Group("/api")
	{
		uploadTransfers := api.Group("")
		uploadTransfers.Use(fakeChunkLimiter)
		{
			uploadTransfers.PUT("/files/uploads/:upload_id/chunks/:index", okHandler)
			uploadTransfers.GET("/files/uploads/:upload_id/status", okHandler)
		}

		protected := api.Group("")
		protected.Use(fakeAPILimiter)
		{
			protected.POST("/files/uploads/init", okHandler)
			protected.POST("/files/uploads/:upload_id/complete", okHandler)
			protected.DELETE("/files/uploads/:upload_id", okHandler)

			protected.GET("/files/duplicates", okHandler)
			protected.GET("/files/search", okHandler)
			protected.POST("/files/copy", okHandler)
			protected.PUT("/files/:id/content", okHandler)
			protected.GET("/files/:id/download", okHandler)
		}
	}

	// Chunk transfer endpoints hit ONLY upload_chunks bucket (never api bucket).
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPut, "/api/files/uploads/abc-123/chunks/0"},
		{http.MethodGet, "/api/files/uploads/abc-123/status"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("%s %s: expected 200, got %d", tc.method, tc.path, w.Code)
		}
		if got := w.Header().Get("X-Limiter-Bucket"); got != "upload_chunks" {
			t.Fatalf("%s %s: expected upload_chunks bucket, got %q", tc.method, tc.path, got)
		}
	}
	if chunkHits != 2 || apiHits != 0 {
		t.Fatalf("expected chunkHits=2 apiHits=0, got chunkHits=%d apiHits=%d", chunkHits, apiHits)
	}

	// General file routes (including new Wave A endpoints) hit api bucket without route conflicts.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/files/duplicates"},
		{http.MethodPost, "/api/files/copy"},
		{http.MethodPut, "/api/files/11111111-1111-1111-1111-111111111111/content"},
		{http.MethodPost, "/api/files/uploads/init"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("%s %s: expected 200, got %d", tc.method, tc.path, w.Code)
		}
		if got := w.Header().Get("X-Limiter-Bucket"); got != "api" {
			t.Fatalf("%s %s: expected api bucket, got %q", tc.method, tc.path, got)
		}
	}
	if apiHits != 4 || chunkHits != 2 {
		t.Fatalf("expected apiHits=4 chunkHits=2, got apiHits=%d chunkHits=%d", apiHits, chunkHits)
	}
}
