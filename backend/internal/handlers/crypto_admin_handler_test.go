package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	appcrypto "github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

type recordedAuditEvent struct {
	ActorID       uint
	ActorUsername string
	Action        string
	Target        string
	IP            string
}

type capturingAuditRecorder struct {
	mu     sync.Mutex
	events []recordedAuditEvent
}

func (r *capturingAuditRecorder) Record(actorID uint, actorUsername, action, target, ip string, _ map[string]any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, recordedAuditEvent{
		ActorID:       actorID,
		ActorUsername: actorUsername,
		Action:        action,
		Target:        target,
		IP:            ip,
	})
}

func (r *capturingAuditRecorder) snapshot() []recordedAuditEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]recordedAuditEvent, len(r.events))
	copy(out, r.events)
	return out
}

func TestCryptoAdminHandler_AuditActorIDNonZero(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = sqlDB.Close() })

	if err := db.AutoMigrate(
		&models.EncryptionKey{},
		&models.SystemSetting{},
		&models.User{},
		&models.File{},
		&models.FileVersion{},
	); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}

	backend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	t.Cleanup(func() { _ = backend.Close() })

	fileRepo := repositories.NewFileRepository(db)
	verRepo := repositories.NewFileVersionRepository(db)
	cryptoSvc := services.NewCryptoService(
		repositories.NewEncryptionKeyRepository(db),
		repositories.NewSettingsRepository(db),
		repositories.NewUserRepository(db),
		fileRepo,
		verRepo,
		backend,
	)
	cryptoSvc.SetDB(db)

	recorder := &capturingAuditRecorder{}
	cryptoSvc.SetAuditRecorder(recorder)

	janitorSvc := services.NewJanitorService(
		backend,
		fileRepo,
		verRepo,
		nil,
		nil,
		func() int { return 30 },
		24*time.Hour,
	)
	janitorSvc.SetTempUploadDir(t.TempDir())
	janitorSvc.SetAuditRecorder(recorder)

	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(0x30 + i)
	}
	if _, _, err := cryptoSvc.BootstrapKeyRing(ctx, masterKey, nil); err != nil {
		t.Fatalf("BootstrapKeyRing: %v", err)
	}

	const adminID uint = 42
	const adminUsername = "sec_admin"
	const adminIP = "203.0.113.42"

	handler := NewCryptoAdminHandler(cryptoSvc, janitorSvc)
	r := gin.New()
	authMW := func(c *gin.Context) {
		c.Set("user_id", adminID)
		c.Set("username", adminUsername)
		c.Next()
	}
	r.PUT("/api/admin/crypto/pq-recovery/public-key", authMW, handler.SetPQRecoveryPublicKey)
	r.POST("/api/admin/crypto/rotate-kek", authMW, handler.RotateKEK)
	r.POST("/api/admin/crypto/manifest/sync", authMW, handler.SyncManifest)
	r.POST("/api/admin/maintenance/janitor", authMW, handler.RunJanitor)

	// 1. SetPQRecoveryPublicKey
	pqPriv, pqPub, err := appcrypto.GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	defer pqPriv.Zeroize()

	pqBody, _ := json.Marshal(map[string]string{"public_key": pqPub.String()})
	wSet := httptest.NewRecorder()
	reqSet := httptest.NewRequest(http.MethodPut, "/api/admin/crypto/pq-recovery/public-key", bytes.NewReader(pqBody))
	reqSet.Header.Set("Content-Type", "application/json")
	reqSet.RemoteAddr = adminIP + ":54321"
	r.ServeHTTP(wSet, reqSet)
	if wSet.Code != http.StatusOK {
		t.Fatalf("PUT pq-recovery/public-key status=%d body=%s", wSet.Code, wSet.Body.String())
	}

	// 2. RotateKEK (also triggers auto SyncManifest!)
	wRot := httptest.NewRecorder()
	reqRot := httptest.NewRequest(http.MethodPost, "/api/admin/crypto/rotate-kek", nil)
	reqRot.RemoteAddr = adminIP + ":54322"
	r.ServeHTTP(wRot, reqRot)
	if wRot.Code != http.StatusOK {
		t.Fatalf("POST rotate-kek status=%d body=%s", wRot.Code, wRot.Body.String())
	}
	var rotResp services.RotateKEKResponse
	if err := json.Unmarshal(wRot.Body.Bytes(), &rotResp); err != nil {
		t.Fatalf("unmarshal rotate response: %v", err)
	}
	if !rotResp.ManifestSynced {
		t.Fatalf("expected rotate-kek response manifest_synced=true, got %+v", rotResp)
	}

	// 3. Explicit SyncManifest
	wSync := httptest.NewRecorder()
	reqSync := httptest.NewRequest(http.MethodPost, "/api/admin/crypto/manifest/sync", nil)
	reqSync.RemoteAddr = adminIP + ":54323"
	r.ServeHTTP(wSync, reqSync)
	if wSync.Code != http.StatusOK {
		t.Fatalf("POST manifest/sync status=%d body=%s", wSync.Code, wSync.Body.String())
	}

	// 4. RunJanitor (dry_run=true)
	wJan := httptest.NewRecorder()
	reqJan := httptest.NewRequest(http.MethodPost, "/api/admin/maintenance/janitor", bytes.NewReader([]byte(`{"dry_run":true}`)))
	reqJan.Header.Set("Content-Type", "application/json")
	reqJan.RemoteAddr = adminIP + ":54324"
	r.ServeHTTP(wJan, reqJan)
	if wJan.Code != http.StatusOK {
		t.Fatalf("POST maintenance/janitor status=%d body=%s", wJan.Code, wJan.Body.String())
	}

	events := recorder.snapshot()
	expectedActions := map[string]int{
		"admin.pq_recovery.set": 0,
		"admin.kek.rotate":      0,
		"admin.manifest.sync":   0,
		"admin.janitor.run":     0,
	}
	for _, ev := range events {
		if ev.ActorID != adminID {
			t.Fatalf("audit action %q recorded actor_id=%d, want %d (must not be 0!)", ev.Action, ev.ActorID, adminID)
		}
		if ev.ActorUsername != adminUsername {
			t.Fatalf("audit action %q recorded actor_username=%q, want %q", ev.Action, ev.ActorUsername, adminUsername)
		}
		if ev.IP != adminIP {
			t.Fatalf("audit action %q recorded actor_ip=%q, want %q", ev.Action, ev.IP, adminIP)
		}
		if _, ok := expectedActions[ev.Action]; ok {
			expectedActions[ev.Action]++
		}
	}
	if expectedActions["admin.pq_recovery.set"] != 1 ||
		expectedActions["admin.kek.rotate"] != 1 ||
		expectedActions["admin.manifest.sync"] < 2 ||
		expectedActions["admin.janitor.run"] != 1 {
		t.Fatalf("unexpected audit event counts: %+v (all=%+v)", expectedActions, events)
	}
}

func TestOIDCHandler_BeginOIDCLogin_StepUpQueryParam(t *testing.T) {
	gin.SetMode(gin.TestMode)

	var idp *httptest.Server
	idp = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 idp.URL,
				"authorization_endpoint": idp.URL + "/authorize",
				"token_endpoint":         idp.URL + "/token",
				"jwks_uri":               idp.URL + "/jwks",
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer idp.Close()

	oidcSvc := services.NewOIDCService(
		nil,
		nil,
		nil,
		"oidc-handler-stepup-secret",
		services.OIDCConfig{
			DisplayName: "TestIdP",
			IssuerURL:   idp.URL,
			ClientID:    "client-1",
			RedirectURL: "https://cloud.example.com/api/auth/oidc/callback",
			HTTPClient:  idp.Client(),
		},
		services.ForwardAuthConfig{},
	)
	h := NewOIDCHandler(oidcSvc, false, nil, "off", time.Hour)

	r := gin.New()
	r.GET("/api/auth/oidc/login", h.BeginOIDCLogin)

	// Regular login must NOT include prompt=login or max_age=0.
	wNorm := httptest.NewRecorder()
	r.ServeHTTP(wNorm, httptest.NewRequest(http.MethodGet, "/api/auth/oidc/login?mode=json", nil))
	if wNorm.Code != http.StatusOK {
		t.Fatalf("GET /api/auth/oidc/login status=%d body=%s", wNorm.Code, wNorm.Body.String())
	}
	var normBody struct {
		AuthorizationURL string `json:"authorization_url"`
	}
	_ = json.Unmarshal(wNorm.Body.Bytes(), &normBody)
	uNorm, err := url.Parse(normBody.AuthorizationURL)
	if err != nil {
		t.Fatalf("url.Parse(norm): %v", err)
	}
	if uNorm.Query().Get("prompt") != "" || uNorm.Query().Get("max_age") != "" {
		t.Fatalf("expected no prompt/max_age on normal OIDC login, got %q", normBody.AuthorizationURL)
	}

	// Step-up login (?step_up=1) MUST include prompt=login and max_age=0.
	wStep := httptest.NewRecorder()
	r.ServeHTTP(wStep, httptest.NewRequest(http.MethodGet, "/api/auth/oidc/login?step_up=1&mode=json", nil))
	if wStep.Code != http.StatusOK {
		t.Fatalf("GET /api/auth/oidc/login?step_up=1 status=%d body=%s", wStep.Code, wStep.Body.String())
	}
	var stepBody struct {
		AuthorizationURL string `json:"authorization_url"`
	}
	_ = json.Unmarshal(wStep.Body.Bytes(), &stepBody)
	uStep, err := url.Parse(stepBody.AuthorizationURL)
	if err != nil {
		t.Fatalf("url.Parse(step): %v", err)
	}
	if uStep.Query().Get("prompt") != "login" || uStep.Query().Get("max_age") != "0" {
		t.Fatalf("expected prompt=login & max_age=0 on step_up=1 login, got %q", stepBody.AuthorizationURL)
	}
}
