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
	"github.com/google/uuid"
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

func TestHandlers_V270SecurityHardening(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db := newTestSQLiteDB(t)
	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)
	tokenRepo := repositories.NewAPITokenRepository(db)
	dropRepo := repositories.NewDropBoxRepository(db)

	masterKey := bytes.Repeat([]byte{0x44}, 32)
	cfg := &config.Config{
		Server:  config.ServerConfig{CookieSecure: "false"},
		JWT:     config.JWTConfig{Secret: "v270-handler-hardening-secret-key-32-chars!!", Expiration: "24h"},
		Auth:    config.AuthConfig{DisableRegistration: false},
		Storage: config.StorageConfig{EncryptionKeyBytes: masterKey},
	}

	settingsSvc := services.NewSettingsService(settingsRepo, userRepo, cfg)
	authSvc := services.NewAuthService(userRepo, sessionRepo, settingsSvc, nil, cfg)
	authSvc.SetAPITokenRevoker(tokenRepo)
	authHandler := NewAuthHandler(authSvc)

	dropSvc := services.NewDropBoxService(dropRepo, nil, nil, cfg.JWT.Secret)
	dropHandler := NewDropBoxHandler(dropSvc, "false")

	r := gin.New()
	r.POST("/api/auth/register", authHandler.Register)
	r.PUT("/api/auth/password", func(c *gin.Context) {
		c.Set("user_id", uint(1))
		authHandler.ChangePassword(c)
	})
	r.POST("/api/public/drop/:token/unlock", dropHandler.UnlockDropBox)

	// 1. Register on empty DB provisions RoleUser (never implicit RoleAdmin).
	reg1 := httptest.NewRequest(http.MethodPost, "/api/auth/register", bytes.NewBufferString(`{"username":"alice","email":"alice@example.com","password":"StrongPassword!2026","confirm_password":"StrongPassword!2026"}`))
	reg1.Header.Set("Content-Type", "application/json")
	w1 := httptest.NewRecorder()
	r.ServeHTTP(w1, reg1)
	if w1.Code != http.StatusCreated {
		t.Fatalf("Register(first): expected 201, got %d (%s)", w1.Code, w1.Body.String())
	}
	var regResp struct {
		User models.UserResponse `json:"user"`
	}
	if err := json.Unmarshal(w1.Body.Bytes(), &regResp); err != nil {
		t.Fatalf("unmarshal register response: %v", err)
	}
	if regResp.User.Role != models.RoleUser {
		t.Fatalf("expected RoleUser from /api/auth/register on empty DB, got %q", regResp.User.Role)
	}

	// 2. Duplicate email and duplicate username return identical 409 responses (no oracle).
	regDupEmail := httptest.NewRequest(http.MethodPost, "/api/auth/register", bytes.NewBufferString(`{"username":"bob","email":"alice@example.com","password":"StrongPassword!2026","confirm_password":"StrongPassword!2026"}`))
	regDupEmail.Header.Set("Content-Type", "application/json")
	wDupEmail := httptest.NewRecorder()
	r.ServeHTTP(wDupEmail, regDupEmail)

	regDupUser := httptest.NewRequest(http.MethodPost, "/api/auth/register", bytes.NewBufferString(`{"username":"alice","email":"bob@example.com","password":"StrongPassword!2026","confirm_password":"StrongPassword!2026"}`))
	regDupUser.Header.Set("Content-Type", "application/json")
	wDupUser := httptest.NewRecorder()
	r.ServeHTTP(wDupUser, regDupUser)

	if wDupEmail.Code != http.StatusConflict || wDupUser.Code != http.StatusConflict {
		t.Fatalf("expected 409 for duplicate email (%d) and duplicate username (%d)", wDupEmail.Code, wDupUser.Code)
	}
	if wDupEmail.Body.String() != wDupUser.Body.String() {
		t.Fatalf("duplicate email and username responses must be identical: %s vs %s", wDupEmail.Body.String(), wDupUser.Body.String())
	}

	// 3. ChangePassword revokes active PATs by default via tokenRepo.
	pat := &models.APIToken{
		ID:          uuid.New(),
		UserID:      regResp.User.ID,
		Name:        "cli-token",
		TokenPrefix: "0x40_pat_abcdef1",
		TokenHash:   strings.Repeat("a", 64),
		Scopes:      `["files:read"]`,
	}
	if err := tokenRepo.Create(pat); err != nil {
		t.Fatalf("tokenRepo.Create: %v", err)
	}
	reqPW := httptest.NewRequest(http.MethodPut, "/api/auth/password", bytes.NewBufferString(`{"current_password":"StrongPassword!2026","new_password":"NewStrongPassword!2026"}`))
	reqPW.Header.Set("Content-Type", "application/json")
	wPW := httptest.NewRecorder()
	r.ServeHTTP(wPW, reqPW)
	if wPW.Code != http.StatusOK {
		t.Fatalf("ChangePassword: expected 200, got %d (%s)", wPW.Code, wPW.Body.String())
	}
	patAfter, err := tokenRepo.FindByHash(pat.TokenHash)
	if err != nil {
		t.Fatalf("FindByHash: %v", err)
	}
	if patAfter != nil && patAfter.RevokedAt == nil {
		t.Fatalf("expected PAT to be revoked on password change")
	}

	// 4. DropBoxHandler.UnlockDropBox returns 429 Too Many Requests after 20 failed attempts.
	box, err := dropSvc.CreateDropBox(regResp.User.ID, models.CreateDropBoxRequest{
		Title:      "Locked Drop",
		FolderPath: "/",
		Password:   "DropSecret!2026",
	})
	if err != nil {
		t.Fatalf("CreateDropBox: %v", err)
	}
	for i := 1; i <= 19; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/public/drop/"+box.Token+"/unlock", bytes.NewBufferString(`{"password":"wrong"}`))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("drop unlock attempt %d: expected 401, got %d", i, w.Code)
		}
	}
	req20 := httptest.NewRequest(http.MethodPost, "/api/public/drop/"+box.Token+"/unlock", bytes.NewBufferString(`{"password":"wrong"}`))
	req20.Header.Set("Content-Type", "application/json")
	w20 := httptest.NewRecorder()
	r.ServeHTTP(w20, req20)
	if w20.Code != http.StatusTooManyRequests {
		t.Fatalf("drop unlock 20th attempt: expected 429, got %d (%s)", w20.Code, w20.Body.String())
	}
}

func TestPasskeyHandler_EnrollmentUnlockAllowsBeginRegistrationButBlocksDeletePasskey(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db := newTestSQLiteDB(t)
	userRepo := repositories.NewUserRepository(db)
	passkeyRepo := repositories.NewPasskeyRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)

	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i + 40)
	}
	cfg := &config.Config{
		Server:  config.ServerConfig{CookieSecure: "false"},
		JWT:     config.JWTConfig{Secret: "passkey-delete-stepup-regression-secret-32chars!", Expiration: "24h"},
		Storage: config.StorageConfig{EncryptionKeyBytes: masterKey},
	}
	settingsSvc := services.NewSettingsService(settingsRepo, userRepo, cfg)
	authSvc := services.NewAuthService(userRepo, sessionRepo, settingsSvc, nil, cfg)
	pkSvc := services.NewPasskeyService(passkeyRepo, userRepo, authSvc, nil, services.PasskeyConfig{
		RPDisplayName:  "Test Cloud",
		RPID:           "cloud.example.com",
		RPOrigins:      []string{"https://cloud.example.com"},
		AllowedOrigins: []string{"https://cloud.example.com"},
		DummyIDSecret:  masterKey,
	})
	pkHandler := NewPasskeyHandler(pkSvc, "false", 24*time.Hour)
	pkHandler.SetStepUpVerifier(authSvc.VerifyStepUpSessionContext)
	pkHandler.SetEnrollmentStepUpVerifier(authSvc.VerifyFactorEnrollmentStepUpSessionContext)

	unlockUntil := time.Now().UTC().Add(15 * time.Minute)
	user := &models.User{
		Username:          "fwd_pk_del",
		Email:             "fwd_pk_del@example.com",
		Password:          "!",
		HasLocalPassword:  true,
		Role:              models.RoleUser,
		IsActive:          true,
		StepUpUnlockUntil: &unlockUntil,
	}
	if err := userRepo.Create(user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := userRepo.UpdateColumns(user.ID, map[string]any{
		"has_local_password":   false,
		"step_up_unlock_until": unlockUntil,
	}); err != nil {
		t.Fatalf("mark passwordless + unlock: %v", err)
	}
	user, err := userRepo.FindByID(user.ID)
	if err != nil || user == nil {
		t.Fatalf("FindByID: %v", err)
	}

	existingCred := &models.PasskeyCredential{
		ID:             uuid.New(),
		UserID:         user.ID,
		CredentialID:   "cred-regression-test",
		Name:           "Hardware Key",
		CredentialJSON: `{"id":"cred-regression-test"}`,
		CreatedAt:      time.Now().UTC(),
	}
	if err := passkeyRepo.Create(existingCred); err != nil {
		t.Fatalf("create passkey: %v", err)
	}

	_, tok, err := authSvc.IssueSessionForUser(user, "ForwardAuth-UA", "10.0.0.10")
	if err != nil {
		t.Fatalf("IssueSessionForUser: %v", err)
	}
	claims, err := authSvc.ValidateSessionToken(t.Context(), tok)
	if err != nil {
		t.Fatalf("ValidateSessionToken: %v", err)
	}
	staleTS := time.Now().UTC().Add(-30 * time.Minute)
	if err := db.Model(&models.Session{}).Where("id = ?", claims.SessionID).Updates(map[string]any{
		"created_at":          staleTS,
		"step_up_verified_at": staleTS,
	}).Error; err != nil {
		t.Fatalf("age session: %v", err)
	}

	r := gin.New()
	attachCtx := func(c *gin.Context) {
		c.Set("user_id", user.ID)
		c.Set("session_id", claims.SessionID)
	}
	r.POST("/api/auth/passkeys/register/begin", func(c *gin.Context) {
		attachCtx(c)
		pkHandler.BeginRegistration(c)
	})
	r.DELETE("/api/auth/passkeys/:id", func(c *gin.Context) {
		attachCtx(c)
		pkHandler.DeletePasskey(c)
	})
	r.POST("/api/auth/passkeys/:id/revoke", func(c *gin.Context) {
		attachCtx(c)
		pkHandler.DeletePasskey(c)
	})

	// 1. BeginRegistration honors active StepUpUnlockUntil -> 200 OK.
	reqBegin := httptest.NewRequest(http.MethodPost, "https://cloud.example.com/api/auth/passkeys/register/begin", bytes.NewBufferString(`{}`))
	reqBegin.Header.Set("Content-Type", "application/json")
	reqBegin.Header.Set("Origin", "https://cloud.example.com")
	wBegin := httptest.NewRecorder()
	r.ServeHTTP(wBegin, reqBegin)
	if wBegin.Code != http.StatusOK {
		t.Fatalf("BeginRegistration with StepUpUnlockUntil: expected 200, got %d (%s)", wBegin.Code, wBegin.Body.String())
	}

	// 2. DeletePasskey (DELETE + POST /revoke) MUST reject StepUpUnlockUntil with 403 requires_reauth
	//    and keep the passkey intact in DB.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodDelete, "https://cloud.example.com/api/auth/passkeys/" + existingCred.ID.String()},
		{http.MethodPost, "https://cloud.example.com/api/auth/passkeys/" + existingCred.ID.String() + "/revoke"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, bytes.NewBufferString(`{}`))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s %s with StepUpUnlockUntil: expected 403, got %d (%s)", tc.method, tc.path, w.Code, w.Body.String())
		}
		var body map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		if body["requires_reauth"] != true {
			t.Fatalf("%s %s expected requires_reauth=true, got %v", tc.method, tc.path, body)
		}
	}

	credsAfter, err := passkeyRepo.ListByUserID(user.ID)
	if err != nil {
		t.Fatalf("ListByUserID: %v", err)
	}
	if len(credsAfter) != 1 || credsAfter[0].ID != existingCred.ID {
		t.Fatalf("expected passkey %s to remain untouched after rejected DeletePasskey, got %+v", existingCred.ID, credsAfter)
	}
}

