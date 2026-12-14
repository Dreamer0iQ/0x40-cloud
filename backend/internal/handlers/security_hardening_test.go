package handlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	appcrypto "github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/gin-gonic/gin"
)

func TestAuthHandler_LogoutIgnoresCookieOnPATHeader(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db := newTestSQLiteDB(t)
	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)

	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i + 10)
	}
	cfg := &config.Config{
		Server:  config.ServerConfig{CookieSecure: "false"},
		JWT:     config.JWTConfig{Secret: "logout-pat-test-secret-key-at-least-32-chars!", Expiration: "24h"},
		Storage: config.StorageConfig{EncryptionKeyBytes: masterKey},
	}
	settingsSvc := services.NewSettingsService(settingsRepo, userRepo, cfg)
	authSvc := services.NewAuthService(userRepo, sessionRepo, settingsSvc, nil, cfg)
	authHandler := NewAuthHandler(authSvc)

	user := &models.User{
		Username: "bob",
		Email:    "bob@example.com",
		Password: "hash",
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := userRepo.Create(user); err != nil {
		t.Fatalf("create user: %v", err)
	}

	_, sessionJWT, err := authSvc.IssueSessionForUser(user, "Browser", "127.0.0.1")
	if err != nil {
		t.Fatalf("IssueSessionForUser: %v", err)
	}

	r := gin.New()
	r.POST("/api/auth/logout", authHandler.Logout)

	// SEC-66: Request with Authorization: Bearer 0x40_pat_... AND an auth_token cookie
	// must NOT revoke or clear the browser session cookie.
	req := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	req.Header.Set("Authorization", "Bearer "+models.PATRawPrefix+strings.Repeat("a", 64))
	req.AddCookie(&http.Cookie{Name: "auth_token", Value: sessionJWT})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	for _, ck := range w.Result().Cookies() {
		if ck.Name == "auth_token" && ck.MaxAge < 0 {
			t.Fatalf("expected auth_token cookie NOT to be cleared when Bearer PAT is supplied")
		}
	}
	if _, err := authSvc.ValidateSessionToken(req.Context(), sessionJWT); err != nil {
		t.Fatalf("browser session must remain valid after PAT-authenticated logout call, got %v", err)
	}
}

func TestPasskeyHandler_RequiresCookieAndUniform401OnFinishLogin(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db := newTestSQLiteDB(t)
	userRepo := repositories.NewUserRepository(db)
	passkeyRepo := repositories.NewPasskeyRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)

	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i + 20)
	}
	cfg := &config.Config{
		Server:  config.ServerConfig{CookieSecure: "false"},
		JWT:     config.JWTConfig{Secret: "passkey-handler-test-secret-key-32-chars-min!", Expiration: "24h"},
		Storage: config.StorageConfig{EncryptionKeyBytes: masterKey},
	}
	settingsSvc := services.NewSettingsService(settingsRepo, userRepo, cfg)
	authSvc := services.NewAuthService(userRepo, sessionRepo, settingsSvc, nil, cfg)
	pkSvc := services.NewPasskeyService(passkeyRepo, userRepo, authSvc, nil, services.PasskeyConfig{
		RPDisplayName:  "Test Cloud",
		AllowedOrigins: []string{"https://cloud.example.com"},
		DummyIDSecret:  masterKey,
	})
	pkHandler := NewPasskeyHandler(pkSvc, "false", 24*time.Hour)

	r := gin.New()
	r.POST("/api/auth/passkeys/login/begin", pkHandler.BeginLogin)
	r.POST("/api/auth/passkeys/login/finish", pkHandler.FinishLogin)

	// Begin login to obtain a valid ceremony cookie & ID.
	beginReq := httptest.NewRequest(http.MethodPost, "/api/auth/passkeys/login/begin", strings.NewReader(`{"email":"unknown@example.com"}`))
	beginReq.Header.Set("Content-Type", "application/json")
	beginReq.Header.Set("Origin", "https://cloud.example.com")
	wBegin := httptest.NewRecorder()
	r.ServeHTTP(wBegin, beginReq)
	if wBegin.Code != http.StatusOK {
		t.Fatalf("BeginLogin: expected 200, got %d (%s)", wBegin.Code, wBegin.Body.String())
	}

	var beginBody struct {
		CeremonyID string `json:"ceremony_id"`
	}
	_ = json.Unmarshal(wBegin.Body.Bytes(), &beginBody)
	var ceremonyCookie *http.Cookie
	for _, ck := range wBegin.Result().Cookies() {
		if ck.Name == passkeyLoginCookieName {
			ceremonyCookie = ck
		}
	}
	if ceremonyCookie == nil || beginBody.CeremonyID == "" {
		t.Fatalf("expected ceremony cookie and ceremony_id")
	}

	// SEC-64: Supplying ceremony_id ONLY via query string (without HttpOnly cookie) MUST fail with uniform 401.
	reqNoCookie := httptest.NewRequest(http.MethodPost, "/api/auth/passkeys/login/finish?ceremony_id="+beginBody.CeremonyID, strings.NewReader(`{"id":"abc"}`))
	reqNoCookie.Header.Set("Content-Type", "application/json")
	wNoCookie := httptest.NewRecorder()
	r.ServeHTTP(wNoCookie, reqNoCookie)
	if wNoCookie.Code != http.StatusUnauthorized {
		t.Fatalf("FinishLogin without cookie: expected 401, got %d", wNoCookie.Code)
	}
	if !strings.Contains(wNoCookie.Body.String(), `"passkey authentication failed"`) {
		t.Fatalf("expected uniform generic 401 message, got %s", wNoCookie.Body.String())
	}

	// SEC-31: Even with valid cookie + malformed WebAuthn JSON, FinishLogin MUST return uniform 401
	// and NEVER leak internal go-webauthn parser error details.
	reqBadBody := httptest.NewRequest(http.MethodPost, "/api/auth/passkeys/login/finish", strings.NewReader(`{"not_webauthn":true}`))
	reqBadBody.Header.Set("Content-Type", "application/json")
	reqBadBody.AddCookie(ceremonyCookie)
	wBadBody := httptest.NewRecorder()
	r.ServeHTTP(wBadBody, reqBadBody)
	if wBadBody.Code != http.StatusUnauthorized {
		t.Fatalf("FinishLogin malformed assertion: expected 401, got %d", wBadBody.Code)
	}
	var errResp map[string]string
	_ = json.Unmarshal(wBadBody.Body.Bytes(), &errResp)
	if errResp["error"] != "passkey authentication failed" {
		t.Fatalf("expected uniform error 'passkey authentication failed', got %q", errResp["error"])
	}
}

func TestHandlers_Sec68ErrorRedactionAndSec28DeprecatedPQGenerate(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db := newTestSQLiteDB(t)
	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)
	keyRepo := repositories.NewEncryptionKeyRepository(db)
	auditRepo := repositories.NewAuditRepository(db)

	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i + 30)
	}
	cfg := &config.Config{
		Storage: config.StorageConfig{EncryptionKeyBytes: masterKey},
	}
	settingsSvc := services.NewSettingsService(settingsRepo, userRepo, cfg)
	adminSvc := services.NewAdminService(userRepo, sessionRepo, settingsSvc, nil, nil, nil)
	auditSvc := services.NewAuditService(auditRepo)
	cryptoSvc := services.NewCryptoService(keyRepo, settingsRepo, userRepo, nil, nil, nil)
	cryptoSvc.SetAuditRecorder(auditSvc)

	// Notification server that always fails with HTTP 500 to trigger 502 Bad Gateway.
	failingSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "internal secret backend stacktrace", http.StatusInternalServerError)
	}))
	defer failingSrv.Close()

	notifSvc := services.NewNotificationService(&staticHandlerNotifyProvider{
		cfg: services.NotificationConfig{
			InstanceName: "Test",
			WebhookURL:   failingSrv.URL + "/internal-only-path",
		},
	})
	defer notifSvc.Close()
	notifSvc.AllowPrivateTargets = true

	adminHandler := NewAdminHandler(adminSvc)
	adminHandler.SetNotificationService(notifSvc)
	cryptoHandler := NewCryptoAdminHandler(cryptoSvc, nil)

	r := gin.New()
	r.PUT("/api/admin/settings", adminHandler.UpdateSettings)
	r.POST("/api/admin/notifications/test", adminHandler.SendTestNotification)
	r.POST("/api/admin/crypto/pq-recovery/generate", cryptoHandler.GeneratePQRecoveryKey)
	r.PUT("/api/admin/crypto/pq-recovery/public-key", func(c *gin.Context) {
		c.Request = c.Request.WithContext(services.WithAuditActor(c.Request.Context(), services.AuditActor{
			UserID:   1,
			Username: "admin",
			IP:       "198.51.100.42",
		}))
		cryptoHandler.SetPQRecoveryPublicKey(c)
	})

	// 1. SEC-29: SSRF URL rejected with 400 on UpdateSettings.
	wSSRF := httptest.NewRecorder()
	reqSSRF := httptest.NewRequest(http.MethodPut, "/api/admin/settings", bytes.NewBufferString(`{"webhook_url":"http://169.254.169.254/latest/meta-data/"}`))
	reqSSRF.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(wSSRF, reqSSRF)
	if wSSRF.Code != http.StatusBadRequest {
		t.Fatalf("UpdateSettings(SSRF): expected 400, got %d (%s)", wSSRF.Code, wSSRF.Body.String())
	}

	// 2. SEC-68: SendTestNotification 502 MUST hide internal error details / target URL.
	wTestNotif := httptest.NewRecorder()
	r.ServeHTTP(wTestNotif, httptest.NewRequest(http.MethodPost, "/api/admin/notifications/test", nil))
	if wTestNotif.Code != http.StatusBadGateway {
		t.Fatalf("SendTestNotification(500 upstream): expected 502, got %d (%s)", wTestNotif.Code, wTestNotif.Body.String())
	}
	var notifErr map[string]string
	_ = json.Unmarshal(wTestNotif.Body.Bytes(), &notifErr)
	if notifErr["error"] != "failed to deliver test notification" {
		t.Fatalf("expected static redacted 502 error, got %q", notifErr["error"])
	}

	// 3. SEC-28: Legacy server-side PQ recovery key generation returns 410 Gone.
	wGen := httptest.NewRecorder()
	r.ServeHTTP(wGen, httptest.NewRequest(http.MethodPost, "/api/admin/crypto/pq-recovery/generate", nil))
	if wGen.Code != http.StatusGone {
		t.Fatalf("GeneratePQRecoveryKey: expected 410 Gone, got %d (%s)", wGen.Code, wGen.Body.String())
	}

	// 4. SEC-28: SetPQRecoveryPublicKey audits actor IP from context.
	priv, pub, err := appcrypto.GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	priv.Zeroize()
	body, _ := json.Marshal(map[string]string{"public_key": pub.String()})
	wSetPQ := httptest.NewRecorder()
	reqSetPQ := httptest.NewRequest(http.MethodPut, "/api/admin/crypto/pq-recovery/public-key", bytes.NewReader(body))
	reqSetPQ.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(wSetPQ, reqSetPQ)
	if wSetPQ.Code != http.StatusOK {
		t.Fatalf("SetPQRecoveryPublicKey: expected 200, got %d (%s)", wSetPQ.Code, wSetPQ.Body.String())
	}
	entries, total, err := auditSvc.List(10, 0, "admin.pq_recovery.set", nil)
	if err != nil || total != 1 || entries[0].IPAddress != "198.51.100.42" {
		t.Fatalf("expected admin.pq_recovery.set audit with IP 198.51.100.42, got total=%d entries=%+v err=%v", total, entries, err)
	}
}

type staticHandlerNotifyProvider struct {
	cfg services.NotificationConfig
}

func (p *staticHandlerNotifyProvider) GetNotificationConfig() services.NotificationConfig {
	return p.cfg
}
