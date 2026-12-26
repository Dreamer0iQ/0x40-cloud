package handlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func newTestSQLiteDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open(sqlite): %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("db.DB(): %v", err)
	}
	sqlDB.SetMaxOpenConns(1)
	if err := config.RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}
	return db
}

func TestSetupHandler_FirstRunCreationAndLockout(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db := newTestSQLiteDB(t)
	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)
	auditRepo := repositories.NewAuditRepository(db)

	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i + 1)
	}
	cfg := &config.Config{
		Server: config.ServerConfig{
			CookieSecure: "false",
		},
		Database: config.DatabaseConfig{
			Driver:     "sqlite",
			SQLitePath: ":memory:",
		},
		JWT: config.JWTConfig{
			Secret:     strings.Repeat("k", 48),
			Expiration: "24h",
		},
		Storage: config.StorageConfig{
			Backend:            "local",
			EncryptionKeyBytes: masterKey,
			Limit:              10 * 1024 * 1024 * 1024,
			MaxUploadSize:      5 * 1024 * 1024 * 1024,
		},
	}

	settingsSvc := services.NewSettingsService(settingsRepo, userRepo, cfg)
	authSvc := services.NewAuthService(userRepo, sessionRepo, settingsSvc, nil, cfg)
	auditSvc := services.NewAuditService(auditRepo)

	setupHandler := NewSetupHandler(userRepo, settingsSvc, authSvc, auditSvc, cfg)
	auditHandler := NewAuditHandler(auditSvc)

	r := gin.New()
	r.GET("/api/setup/status", setupHandler.Status)
	r.POST("/api/setup/init", setupHandler.Init)
	r.GET("/api/admin/audit", auditHandler.ListAdminAudit)
	r.GET("/api/admin/audit/verify", auditHandler.VerifyAuditChain)
	r.GET("/api/auth/audit", func(c *gin.Context) {
		c.Set("user_id", uint(1))
		auditHandler.ListUserAudit(c)
	})

	// 1. Before setup: needs_setup == true.
	wStatus1 := httptest.NewRecorder()
	r.ServeHTTP(wStatus1, httptest.NewRequest(http.MethodGet, "/api/setup/status", nil))
	if wStatus1.Code != http.StatusOK {
		t.Fatalf("GET /api/setup/status: status=%d", wStatus1.Code)
	}
	var statusBefore map[string]any
	if err := json.Unmarshal(wStatus1.Body.Bytes(), &statusBefore); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if statusBefore["needs_setup"] != true || statusBefore["db_driver"] != "sqlite" || statusBefore["storage_backend"] != "local" || statusBefore["version"] != AppVersion {
		t.Fatalf("unexpected pre-setup status: %+v", statusBefore)
	}

	// 2. Weak / short password and unsafe usernames rejected with 400 Bad Request.
	badPayload := `{"username":"admin","email":"admin@example.com","password":"short"}`
	wBad := httptest.NewRecorder()
	r.ServeHTTP(wBad, httptest.NewRequest(http.MethodPost, "/api/setup/init", bytes.NewBufferString(badPayload)))
	if wBad.Code != http.StatusBadRequest {
		t.Fatalf("short password: expected 400, got %d (%s)", wBad.Code, wBad.Body.String())
	}

	for _, badUser := range []string{"admin@corp.com", "_versions", "CON", "a/b"} {
		badUserBody, _ := json.Marshal(map[string]any{
			"username": badUser,
			"email":    "admin@example.com",
			"password": "SuperSecurePass!2026",
		})
		reqBadUser := httptest.NewRequest(http.MethodPost, "/api/setup/init", bytes.NewReader(badUserBody))
		reqBadUser.Header.Set("Content-Type", "application/json")
		wBadUser := httptest.NewRecorder()
		r.ServeHTTP(wBadUser, reqBadUser)
		if wBadUser.Code != http.StatusBadRequest {
			t.Fatalf("unsafe setup username %q: expected 400, got %d (%s)", badUser, wBadUser.Code, wBadUser.Body.String())
		}
	}

	// 3. Valid first-run setup creates admin, sets auth_token cookie, updates settings, logs audit.
	customLimit := int64(20 * 1024 * 1024 * 1024)
	initBody, _ := json.Marshal(map[string]any{
		"username":              "rootadmin",
		"email":                 "admin@example.com",
		"password":              "SuperSecurePass!2026",
		"default_storage_limit": customLimit,
	})
	reqInit := httptest.NewRequest(http.MethodPost, "/api/setup/init", bytes.NewReader(initBody))
	reqInit.Header.Set("Content-Type", "application/json")
	wInit := httptest.NewRecorder()
	r.ServeHTTP(wInit, reqInit)
	if wInit.Code != http.StatusCreated {
		t.Fatalf("POST /api/setup/init: expected 201, got %d (%s)", wInit.Code, wInit.Body.String())
	}

	var initResp struct {
		User          models.UserResponse `json:"user"`
		SetupComplete bool                `json:"setup_complete"`
	}
	if err := json.Unmarshal(wInit.Body.Bytes(), &initResp); err != nil {
		t.Fatalf("unmarshal init response: %v", err)
	}
	if !initResp.SetupComplete || initResp.User.Role != models.RoleAdmin || initResp.User.Username != "rootadmin" {
		t.Fatalf("unexpected init response: %+v", initResp)
	}

	// Verify HttpOnly auth_token cookie was set and validates against AuthService.
	var authCookie string
	for _, cookie := range wInit.Result().Cookies() {
		if cookie.Name == "auth_token" {
			authCookie = cookie.Value
			if !cookie.HttpOnly {
				t.Fatalf("expected auth_token cookie to be HttpOnly")
			}
		}
	}
	if authCookie == "" {
		t.Fatalf("expected auth_token cookie to be issued")
	}
	claims, err := authSvc.ValidateSessionToken(reqInit.Context(), authCookie)
	if err != nil || claims.UserID != initResp.User.ID || claims.Role != models.RoleAdmin {
		t.Fatalf("ValidateSessionToken(setup cookie): claims=%+v err=%v", claims, err)
	}

	// Verify disable_registration defaulted to true and default_storage_limit persisted.
	if !settingsSvc.IsRegistrationDisabled() {
		t.Fatalf("expected registration to be disabled by default after setup")
	}
	if gotLimit := settingsSvc.GetDefaultStorageLimit(); gotLimit != customLimit {
		t.Fatalf("DefaultStorageLimit = %d, want %d", gotLimit, customLimit)
	}

	// 4. After setup: needs_setup == false AND internal db_driver/storage_backend are omitted.
	wStatus2 := httptest.NewRecorder()
	r.ServeHTTP(wStatus2, httptest.NewRequest(http.MethodGet, "/api/setup/status", nil))
	var statusAfter map[string]any
	_ = json.Unmarshal(wStatus2.Body.Bytes(), &statusAfter)
	if statusAfter["needs_setup"] != false {
		t.Fatalf("expected needs_setup=false after init, got %+v", statusAfter)
	}
	if _, leaked := statusAfter["db_driver"]; leaked {
		t.Fatalf("post-setup /api/setup/status must omit db_driver, got %+v", statusAfter)
	}
	if _, leaked := statusAfter["storage_backend"]; leaked {
		t.Fatalf("post-setup /api/setup/status must omit storage_backend, got %+v", statusAfter)
	}

	// 5. Re-running POST /api/setup/init MUST return 409 Conflict!
	reqAgain := httptest.NewRequest(http.MethodPost, "/api/setup/init", bytes.NewReader(initBody))
	reqAgain.Header.Set("Content-Type", "application/json")
	wAgain := httptest.NewRecorder()
	r.ServeHTTP(wAgain, reqAgain)
	if wAgain.Code != http.StatusConflict {
		t.Fatalf("second POST /api/setup/init: expected 409 Conflict, got %d (%s)", wAgain.Code, wAgain.Body.String())
	}

	// 6. Verify setup.init was recorded in tamper-evident audit log and chain verifies via AuditHandler.
	wAudit := httptest.NewRecorder()
	r.ServeHTTP(wAudit, httptest.NewRequest(http.MethodGet, "/api/admin/audit?action=setup.init", nil))
	if wAudit.Code != http.StatusOK {
		t.Fatalf("GET /api/admin/audit: status=%d", wAudit.Code)
	}
	var auditList struct {
		Entries []models.AuditLog `json:"entries"`
		Total   int64             `json:"total"`
	}
	if err := json.Unmarshal(wAudit.Body.Bytes(), &auditList); err != nil {
		t.Fatalf("unmarshal audit list: %v", err)
	}
	if auditList.Total != 1 || len(auditList.Entries) != 1 || auditList.Entries[0].Action != "setup.init" {
		t.Fatalf("expected 1 setup.init audit entry, got %+v", auditList)
	}

	wVerify := httptest.NewRecorder()
	r.ServeHTTP(wVerify, httptest.NewRequest(http.MethodGet, "/api/admin/audit/verify", nil))
	if wVerify.Code != http.StatusOK {
		t.Fatalf("GET /api/admin/audit/verify: status=%d", wVerify.Code)
	}
	var verifyResp services.AuditVerifyResult
	if err := json.Unmarshal(wVerify.Body.Bytes(), &verifyResp); err != nil {
		t.Fatalf("unmarshal audit verify: %v", err)
	}
	if !verifyResp.Valid || verifyResp.VerifiedCount != 1 {
		t.Fatalf("expected valid audit chain with 1 entry, got %+v", verifyResp)
	}

	// User-scoped audit endpoint returns actor's entries.
	wUserAudit := httptest.NewRecorder()
	r.ServeHTTP(wUserAudit, httptest.NewRequest(http.MethodGet, "/api/auth/audit", nil))
	if wUserAudit.Code != http.StatusOK {
		t.Fatalf("GET /api/auth/audit: status=%d", wUserAudit.Code)
	}

	// 7. SEC-67: Even if all users are deleted later, setup_completed keeps /api/setup/status
	// and /api/setup/init permanently locked (409 Conflict).
	if AppVersion != "2.13.1" {
		t.Fatalf("AppVersion = %q, want 2.13.1", AppVersion)
	}
	if err := db.Unscoped().Where("1 = 1").Delete(&models.User{}).Error; err != nil {
		t.Fatalf("delete all users: %v", err)
	}
	wStatusAfterDelete := httptest.NewRecorder()
	r.ServeHTTP(wStatusAfterDelete, httptest.NewRequest(http.MethodGet, "/api/setup/status", nil))
	var statusDeleted map[string]any
	_ = json.Unmarshal(wStatusAfterDelete.Body.Bytes(), &statusDeleted)
	if statusDeleted["needs_setup"] != false {
		t.Fatalf("expected needs_setup=false after deleting users once setup completed, got %+v", statusDeleted)
	}

	reqReinit := httptest.NewRequest(http.MethodPost, "/api/setup/init", bytes.NewReader(initBody))
	reqReinit.Header.Set("Content-Type", "application/json")
	wReinit := httptest.NewRecorder()
	r.ServeHTTP(wReinit, reqReinit)
	if wReinit.Code != http.StatusConflict {
		t.Fatalf("POST /api/setup/init after user deletion: expected 409 Conflict, got %d (%s)", wReinit.Code, wReinit.Body.String())
	}
}

func TestHealthHandler_HealthAndReadyz(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db := newTestSQLiteDB(t)
	backend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	cfg := &config.Config{
		Database: config.DatabaseConfig{Driver: "sqlite"},
		Storage:  config.StorageConfig{Backend: "local"},
	}

	h := NewHealthHandler(db, nil, backend, cfg)
	r := gin.New()
	r.GET("/health", h.Health)
	r.GET("/readyz", h.Readyz)

	wHealth := httptest.NewRecorder()
	r.ServeHTTP(wHealth, httptest.NewRequest(http.MethodGet, "/health", nil))
	if wHealth.Code != http.StatusOK {
		t.Fatalf("GET /health: expected 200, got %d", wHealth.Code)
	}
	var healthResp map[string]any
	if err := json.Unmarshal(wHealth.Body.Bytes(), &healthResp); err != nil {
		t.Fatalf("unmarshal health: %v", err)
	}
	if healthResp["status"] != "ok" || healthResp["version"] != AppVersion {
		t.Fatalf("unexpected /health payload: %+v", healthResp)
	}
	for _, forbidden := range []string{"db_driver", "cache_mode", "storage_backend"} {
		if _, leaked := healthResp[forbidden]; leaked {
			t.Fatalf("/health leaked internal field %q: %+v", forbidden, healthResp)
		}
	}

	wReady := httptest.NewRecorder()
	r.ServeHTTP(wReady, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if wReady.Code != http.StatusOK {
		t.Fatalf("GET /readyz: expected 200, got %d (%s)", wReady.Code, wReady.Body.String())
	}
	var readyResp map[string]any
	if err := json.Unmarshal(wReady.Body.Bytes(), &readyResp); err != nil {
		t.Fatalf("unmarshal readyz: %v", err)
	}
	if readyResp["status"] != "ready" {
		t.Fatalf("unexpected readyz payload: %+v", readyResp)
	}
	if _, leaked := readyResp["checks"]; leaked {
		t.Fatalf("/readyz must not leak internal checks/driver details: %+v", readyResp)
	}

	// Missing storage backend causes 503 Service Unavailable with minimal payload.
	hBroken := NewHealthHandler(db, nil, nil, cfg)
	rBroken := gin.New()
	rBroken.GET("/readyz", hBroken.Readyz)
	wBroken := httptest.NewRecorder()
	rBroken.ServeHTTP(wBroken, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if wBroken.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /readyz (broken storage): expected 503, got %d", wBroken.Code)
	}
	var brokenResp map[string]any
	if err := json.Unmarshal(wBroken.Body.Bytes(), &brokenResp); err != nil || brokenResp["status"] != "not_ready" {
		t.Fatalf("unexpected broken /readyz payload: %s", wBroken.Body.String())
	}
}
