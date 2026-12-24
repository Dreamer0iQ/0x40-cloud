package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/handlers"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/metrics"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/middleware"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

// apiBodyLimitMiddleware mirrors the exact SEC-35 1 MiB body-limit policy configured in
// cmd/server/main.go so tests verify real route exemptions and MaxBytesReader enforcement.
func apiBodyLimitMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		p := c.Request.URL.Path
		isDedicatedUpload := p == "/api/files/upload" ||
			p == "/api/shares/zk" ||
			(strings.HasPrefix(p, "/api/files/uploads/") && strings.Contains(p, "/chunks/")) ||
			(strings.HasPrefix(p, "/api/public/drop/") && strings.HasSuffix(p, "/upload")) ||
			(strings.HasPrefix(p, "/api/files/") && strings.HasSuffix(p, "/content"))
		if !isDedicatedUpload && c.Request.Body != nil {
			c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1<<20)
		}
		c.Next()
	}
}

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

// TestServerBodyLimitMiddleware_InitCappedVsChunksExempt verifies real body-limit enforcement:
// /api/files/uploads/init is capped at 1 MiB (returning 413), while /api/files/uploads/:id/chunks/:index
// is exempt from the 1 MiB cap and accepts multi-MiB chunks cleanly.
func TestServerBodyLimitMiddleware_InitCappedVsChunksExempt(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	defer sqlDB.Close()
	if err := config.RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}

	user := &models.User{Username: "bodylim", Email: "bodylim@example.com", Password: "h", Role: models.RoleUser, IsActive: true}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	local, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	defer local.Close()

	fileRepo := repositories.NewFileRepository(db)
	userRepo := repositories.NewUserRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)
	settingsSvc := services.NewSettingsService(settingsRepo, userRepo, &config.Config{
		Storage: config.StorageConfig{Limit: 50 << 20, MaxUploadSize: 50 << 20},
	})
	fileSvc, err := services.NewFileService(fileRepo, nil, nil, local, bytes.Repeat([]byte{0x2A}, 32), settingsSvc, nil)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}
	uploadSvc, err := services.NewUploadService(nil, fileSvc, settingsSvc, t.TempDir())
	if err != nil {
		t.Fatalf("NewUploadService: %v", err)
	}
	uploadHandler := handlers.NewUploadHandler(uploadSvc)

	r := gin.New()
	api := r.Group("/api")
	api.Use(apiBodyLimitMiddleware(), func(c *gin.Context) {
		c.Set("user_id", user.ID)
		c.Next()
	})
	api.POST("/files/uploads/init", uploadHandler.InitUpload)
	api.PUT("/files/uploads/:upload_id/chunks/:index", uploadHandler.UploadChunk)

	// 1. Oversized (> 1 MiB) JSON payload to /api/files/uploads/init MUST be rejected with 413.
	oversizedJSON := `{"filename":"a.bin","size":1024,"folder_name":"` + strings.Repeat("x", (1<<20)+1024) + `"}`
	reqOver := httptest.NewRequest(http.MethodPost, "/api/files/uploads/init", strings.NewReader(oversizedJSON))
	reqOver.Header.Set("Content-Type", "application/json")
	recOver := httptest.NewRecorder()
	r.ServeHTTP(recOver, reqOver)
	if recOver.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("POST /api/files/uploads/init (>1MiB): status=%d, want 413 (body=%s)", recOver.Code, recOver.Body.String())
	}

	// 2. Normal JSON init for a 1.5 MiB single-chunk upload succeeds with 201.
	chunkLen := 1536 * 1024 // 1.5 MiB (> 1 MiB general API cap)
	initBody, _ := json.Marshal(services.InitUploadRequest{
		Filename:    "big-chunk.bin",
		Size:        int64(chunkLen),
		VirtualPath: "/",
		ChunkSize:   2 << 20,
	})
	reqInit := httptest.NewRequest(http.MethodPost, "/api/files/uploads/init", bytes.NewReader(initBody))
	reqInit.Header.Set("Content-Type", "application/json")
	recInit := httptest.NewRecorder()
	r.ServeHTTP(recInit, reqInit)
	if recInit.Code != http.StatusCreated {
		t.Fatalf("POST /api/files/uploads/init (valid): status=%d, want 201 (body=%s)", recInit.Code, recInit.Body.String())
	}
	var initResp services.UploadStatusResponse
	if err := json.Unmarshal(recInit.Body.Bytes(), &initResp); err != nil {
		t.Fatalf("decode init response: %v", err)
	}

	// 3. PUT > 1 MiB (1.5 MiB) binary chunk to /api/files/uploads/:id/chunks/0 is EXEMPT from 1 MiB cap -> 200 OK!
	chunkPayload := bytes.Repeat([]byte("C"), chunkLen)
	reqChunk := httptest.NewRequest(http.MethodPut, "/api/files/uploads/"+initResp.UploadID+"/chunks/0", bytes.NewReader(chunkPayload))
	recChunk := httptest.NewRecorder()
	r.ServeHTTP(recChunk, reqChunk)
	if recChunk.Code != http.StatusOK {
		t.Fatalf("PUT /api/files/uploads/%s/chunks/0 (1.5MiB): status=%d, want 200 (body=%s)",
			initResp.UploadID, recChunk.Code, recChunk.Body.String())
	}
}

// TestServerHealthAndReadyzEndpoints verifies /health and /readyz behavior when dependencies
// are healthy vs degraded (e.g. unreachable Redis returns 503 on /readyz while /health remains 200).
func TestServerHealthAndReadyzEndpoints(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	sqlDB, _ := db.DB()
	defer sqlDB.Close()

	local, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	defer local.Close()

	cfg := &config.Config{Server: config.ServerConfig{Env: "test"}}

	// Healthy stack (no Redis, valid SQLite + local storage).
	hHealthy := handlers.NewHealthHandler(db, nil, local, cfg)
	r := gin.New()
	r.GET("/health", hHealthy.Health)
	r.HEAD("/health", hHealthy.Health)
	r.GET("/readyz", hHealthy.Readyz)
	r.HEAD("/readyz", hHealthy.Readyz)

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/health"},
		{http.MethodHead, "/health"},
		{http.MethodGet, "/readyz"},
		{http.MethodHead, "/readyz"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s (healthy): status=%d, want 200 (body=%s)", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// Degraded stack (unreachable Redis configured) -> /health stays 200, /readyz returns 503 Service Unavailable.
	deadRedis := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"})
	defer deadRedis.Close()
	hDegraded := handlers.NewHealthHandler(db, deadRedis, local, cfg)
	rDeg := gin.New()
	rDeg.GET("/health", hDegraded.Health)
	rDeg.GET("/readyz", hDegraded.Readyz)

	recHealth := httptest.NewRecorder()
	rDeg.ServeHTTP(recHealth, httptest.NewRequest(http.MethodGet, "/health", nil))
	if recHealth.Code != http.StatusOK {
		t.Fatalf("GET /health (degraded redis): status=%d, want 200", recHealth.Code)
	}

	recReady := httptest.NewRecorder()
	rDeg.ServeHTTP(recReady, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if recReady.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /readyz (degraded redis): status=%d, want 503 (body=%s)", recReady.Code, recReady.Body.String())
	}
}

// TestServerCSRFAndSecurityHeadersMiddleware verifies SecurityHeadersMiddleware and
// CSRFMiddleware as wired in cmd/server/main.go.
func TestServerCSRFAndSecurityHeadersMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)

	allowedOrigins := []string{"https://app.example.com"}
	cfg := &config.Config{
		CORS: config.CORSConfig{AllowedOrigins: allowedOrigins},
	}

	r := gin.New()
	r.Use(middleware.SecurityHeadersMiddleware())
	r.Use(middleware.CORSMiddleware(cfg))
	r.Use(middleware.CSRFMiddleware(allowedOrigins))
	r.GET("/api/ping", func(c *gin.Context) { c.Status(http.StatusOK) })
	r.POST("/api/mutate", func(c *gin.Context) { c.Status(http.StatusOK) })

	// 1. Security headers present on responses.
	recGet := httptest.NewRecorder()
	r.ServeHTTP(recGet, httptest.NewRequest(http.MethodGet, "/api/ping", nil))
	if recGet.Code != http.StatusOK {
		t.Fatalf("GET /api/ping: status=%d, want 200", recGet.Code)
	}
	if got := recGet.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := recGet.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("X-Frame-Options = %q, want DENY", got)
	}
	if recGet.Header().Get("Referrer-Policy") == "" {
		t.Fatalf("expected Referrer-Policy header")
	}
	if recGet.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("expected Content-Security-Policy header")
	}

	// 2. Cross-origin cookie-authenticated state-changing POST is rejected with 403 Forbidden.
	reqEvil := httptest.NewRequest(http.MethodPost, "/api/mutate", nil)
	reqEvil.AddCookie(&http.Cookie{Name: "access_token", Value: "fake-session"})
	reqEvil.Header.Set("Origin", "https://evil.attacker.invalid")
	recEvil := httptest.NewRecorder()
	r.ServeHTTP(recEvil, reqEvil)
	if recEvil.Code != http.StatusForbidden {
		t.Fatalf("cross-origin cookie POST: status=%d, want 403", recEvil.Code)
	}

	// 3. Same-origin / allowed-origin cookie-authenticated POST is permitted.
	reqAllowed := httptest.NewRequest(http.MethodPost, "/api/mutate", nil)
	reqAllowed.AddCookie(&http.Cookie{Name: "access_token", Value: "fake-session"})
	reqAllowed.Header.Set("Origin", "https://app.example.com")
	recAllowed := httptest.NewRecorder()
	r.ServeHTTP(recAllowed, reqAllowed)
	if recAllowed.Code != http.StatusOK {
		t.Fatalf("allowed-origin cookie POST: status=%d, want 200", recAllowed.Code)
	}

	// 4. Non-cookie Bearer token API request (CLI/PAT) bypasses cookie CSRF gate cleanly.
	reqPAT := httptest.NewRequest(http.MethodPost, "/api/mutate", nil)
	reqPAT.Header.Set("Authorization", "Bearer 0x40_pat_example")
	recPAT := httptest.NewRecorder()
	r.ServeHTTP(recPAT, reqPAT)
	if recPAT.Code != http.StatusOK {
		t.Fatalf("Bearer API POST: status=%d, want 200", recPAT.Code)
	}
}

// TestShareAndDropBoxPATScopeEnforcement verifies that a PAT carrying only shares:write cannot
// exfiltrate files via file/folder share creation (requires files:read + shares:write) or write
// data via ZK shares / Drop-Box creation & toggling (requires files:write + shares:write).
func TestShareAndDropBoxPATScopeEnforcement(t *testing.T) {
	gin.SetMode(gin.TestMode)

	ok := func(c *gin.Context) { c.Status(http.StatusOK) }
	newRouter := func(authMethod string, scopes []string) *gin.Engine {
		r := gin.New()
		api := r.Group("/api")
		api.Use(func(c *gin.Context) {
			c.Set("auth_method", authMethod)
			if scopes != nil {
				c.Set("token_scopes", scopes)
			}
			c.Next()
		})
		registerShareAndDropBoxRoutes(
			api,
			middleware.RequireScope(models.ScopeFilesRead),
			middleware.RequireScope(models.ScopeFilesWrite),
			middleware.RequireScope(models.ScopeSharesWrite),
			shareDropBoxHandlers{
				CreateShare:       ok,
				CreateFolderShare: ok,
				CreateZKShare:     ok,
				ListShares:        ok,
				RevokeShare:       ok,
				CreateDropBox:     ok,
				ListDropBoxes:     ok,
				ToggleDropBox:     ok,
				DeleteDropBox:     ok,
			},
		)
		return r
	}

	type routeCase struct {
		method string
		path   string
		want   int
	}

	// 1. PAT with ONLY shares:write: blocked from creating/listing shares & Drop-Boxes (only known-token revocation allowed).
	rSharesOnly := newRouter(middleware.AuthMethodPAT, []string{models.ScopeSharesWrite})
	for _, tc := range []routeCase{
		{http.MethodPost, "/api/files/11111111-1111-1111-1111-111111111111/share", http.StatusForbidden},
		{http.MethodPost, "/api/files/folder/share", http.StatusForbidden},
		{http.MethodPost, "/api/shares/zk", http.StatusForbidden},
		{http.MethodGet, "/api/shares", http.StatusForbidden},
		{http.MethodPost, "/api/dropboxes", http.StatusForbidden},
		{http.MethodGet, "/api/dropboxes", http.StatusForbidden},
		{http.MethodPatch, "/api/dropboxes/tok123/toggle", http.StatusForbidden},
		{http.MethodDelete, "/api/shares/tok123", http.StatusOK},
		{http.MethodDelete, "/api/dropboxes/tok123", http.StatusOK},
	} {
		rec := httptest.NewRecorder()
		rSharesOnly.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != tc.want {
			t.Fatalf("shares:write-only PAT %s %s: status=%d, want %d (body=%s)", tc.method, tc.path, rec.Code, tc.want, rec.Body.String())
		}
	}

	// 2. PAT with files:read + shares:write: allowed to share & list shares, still blocked from write-capable ZK shares & Drop-Boxes.
	rReadShares := newRouter(middleware.AuthMethodPAT, []string{models.ScopeFilesRead, models.ScopeSharesWrite})
	for _, tc := range []routeCase{
		{http.MethodPost, "/api/files/11111111-1111-1111-1111-111111111111/share", http.StatusOK},
		{http.MethodPost, "/api/files/folder/share", http.StatusOK},
		{http.MethodGet, "/api/shares", http.StatusOK},
		{http.MethodPost, "/api/shares/zk", http.StatusForbidden},
		{http.MethodPost, "/api/dropboxes", http.StatusForbidden},
		{http.MethodGet, "/api/dropboxes", http.StatusForbidden},
		{http.MethodPatch, "/api/dropboxes/tok123/toggle", http.StatusForbidden},
	} {
		rec := httptest.NewRecorder()
		rReadShares.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != tc.want {
			t.Fatalf("files:read+shares:write PAT %s %s: status=%d, want %d (body=%s)", tc.method, tc.path, rec.Code, tc.want, rec.Body.String())
		}
	}

	// 3. PAT with files:write + shares:write (files:write implies files:read): permitted on all share & Drop-Box routes.
	rWriteShares := newRouter(middleware.AuthMethodPAT, []string{models.ScopeFilesWrite, models.ScopeSharesWrite})
	for _, tc := range []routeCase{
		{http.MethodPost, "/api/files/11111111-1111-1111-1111-111111111111/share", http.StatusOK},
		{http.MethodPost, "/api/files/folder/share", http.StatusOK},
		{http.MethodGet, "/api/shares", http.StatusOK},
		{http.MethodPost, "/api/shares/zk", http.StatusOK},
		{http.MethodPost, "/api/dropboxes", http.StatusOK},
		{http.MethodGet, "/api/dropboxes", http.StatusOK},
		{http.MethodPatch, "/api/dropboxes/tok123/toggle", http.StatusOK},
	} {
		rec := httptest.NewRecorder()
		rWriteShares.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != tc.want {
			t.Fatalf("files:write+shares:write PAT %s %s: status=%d, want %d (body=%s)", tc.method, tc.path, rec.Code, tc.want, rec.Body.String())
		}
	}

	// 4. Interactive session continues to work across all share & Drop-Box routes.
	rSession := newRouter(middleware.AuthMethodSession, nil)
	for _, tc := range []routeCase{
		{http.MethodPost, "/api/files/11111111-1111-1111-1111-111111111111/share", http.StatusOK},
		{http.MethodPost, "/api/shares/zk", http.StatusOK},
		{http.MethodPost, "/api/dropboxes", http.StatusOK},
	} {
		rec := httptest.NewRecorder()
		rSession.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != tc.want {
			t.Fatalf("session %s %s: status=%d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
	}
}

// TestMetricsMiddlewareRecordsPanicked500 verifies that placing metrics.Middleware() before
// gin.Recovery() (as in cmd/server/main.go) records HTTP 500 responses produced by recovered panics.
func TestMetricsMiddlewareRecordsPanicked500(t *testing.T) {
	gin.SetMode(gin.TestMode)

	col := metrics.NewCollector(nil)
	r := gin.New()
	r.Use(col.Middleware(), gin.Recovery())
	r.GET("/api/panic-test", func(c *gin.Context) {
		panic("boom")
	})
	r.GET("/metrics", col.Handler(""))

	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/panic-test", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("panicking handler status=%d, want 500", rec.Code)
	}

	reqMetrics := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	reqMetrics.RemoteAddr = "127.0.0.1:9090"
	recMetrics := httptest.NewRecorder()
	r.ServeHTTP(recMetrics, reqMetrics)
	if recMetrics.Code != http.StatusOK {
		t.Fatalf("GET /metrics status=%d, want 200", recMetrics.Code)
	}

	wantMetric := `ox40_http_requests_total{method="GET",path="/api/panic-test",status="500"} 1`
	if !strings.Contains(recMetrics.Body.String(), wantMetric) {
		t.Fatalf("expected Prometheus output to record recovered 500 (%q), got:\n%s", wantMetric, recMetrics.Body.String())
	}
}
