package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	appcrypto "github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"
)

func TestAuthHandler_Setup2FA_MandatoryStepUp(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db := newTestSQLiteDB(t)
	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)

	masterKey := bytes.Repeat([]byte{0x31}, 32)
	cfg := &config.Config{
		Server:  config.ServerConfig{CookieSecure: "false"},
		JWT:     config.JWTConfig{Secret: "setup2fa-stepup-secret-key-at-least-32-chars!", Expiration: "24h"},
		Storage: config.StorageConfig{EncryptionKeyBytes: masterKey},
	}
	settingsSvc := services.NewSettingsService(settingsRepo, userRepo, cfg)
	authSvc := services.NewAuthService(userRepo, sessionRepo, settingsSvc, nil, cfg)
	authHandler := NewAuthHandler(authSvc)

	pwHash, err := appcrypto.HashPassword("LocalSecret!2026")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	localUser := &models.User{
		Username:         "local_alice",
		Email:            "local_alice@example.com",
		Password:         pwHash,
		HasLocalPassword: true,
		Role:             models.RoleUser,
		IsActive:         true,
	}
	if err := userRepo.Create(localUser); err != nil {
		t.Fatalf("create localUser: %v", err)
	}
	_, localJWT, err := authSvc.IssueSessionForUser(localUser, "Browser", "127.0.0.1")
	if err != nil {
		t.Fatalf("IssueSessionForUser(local): %v", err)
	}
	localClaims, err := authSvc.ValidateSessionToken(context.Background(), localJWT)
	if err != nil {
		t.Fatalf("ValidateSessionToken(local): %v", err)
	}

	ssoUser := &models.User{
		Username:         "sso_bob",
		Email:            "sso_bob@example.com",
		Password:         pwHash,
		HasLocalPassword: false,
		Role:             models.RoleUser,
		IsActive:         true,
	}
	if err := userRepo.Create(ssoUser); err != nil {
		t.Fatalf("create ssoUser: %v", err)
	}
	ssoUser.HasLocalPassword = false
	if err := userRepo.Update(ssoUser); err != nil {
		t.Fatalf("mark ssoUser passwordless: %v", err)
	}

	_, freshSSOTok, err := authSvc.IssueSessionForUser(ssoUser, "SSO-Browser", "127.0.0.1")
	if err != nil {
		t.Fatalf("IssueSessionForUser(fresh SSO): %v", err)
	}
	freshSSOClaims, err := authSvc.ValidateSessionToken(context.Background(), freshSSOTok)
	if err != nil {
		t.Fatalf("ValidateSessionToken(fresh SSO): %v", err)
	}

	_, staleSSOTok, err := authSvc.IssueSessionForUser(ssoUser, "Old-SSO-Browser", "127.0.0.1")
	if err != nil {
		t.Fatalf("IssueSessionForUser(stale SSO): %v", err)
	}
	staleSSOClaims, err := authSvc.ValidateSessionToken(context.Background(), staleSSOTok)
	if err != nil {
		t.Fatalf("ValidateSessionToken(stale SSO): %v", err)
	}
	if err := db.Model(&models.Session{}).
		Where("id = ?", staleSSOClaims.SessionID).
		Update("created_at", time.Now().Add(-15*time.Minute)).Error; err != nil {
		t.Fatalf("age stale SSO session: %v", err)
	}

	r := gin.New()
	var activeUID uint
	var activeSID uuid.UUID
	r.POST("/api/auth/2fa/setup", func(c *gin.Context) {
		c.Set("user_id", activeUID)
		if activeSID != uuid.Nil {
			c.Set("session_id", activeSID)
		}
		authHandler.Setup2FA(c)
	})

	// 1. Local password user calling Setup2FA with empty body or {} MUST be rejected with 401 (NEVER skip step-up!).
	activeUID = localUser.ID
	activeSID = localClaims.SessionID
	wEmpty := httptest.NewRecorder()
	r.ServeHTTP(wEmpty, httptest.NewRequest(http.MethodPost, "/api/auth/2fa/setup", nil))
	if wEmpty.Code != http.StatusUnauthorized {
		t.Fatalf("Setup2FA empty body for password user: expected 401, got %d body=%s", wEmpty.Code, wEmpty.Body.String())
	}

	reqEmptyObj := httptest.NewRequest(http.MethodPost, "/api/auth/2fa/setup", bytes.NewBufferString(`{"current_password":""}`))
	reqEmptyObj.Header.Set("Content-Type", "application/json")
	wEmptyObj := httptest.NewRecorder()
	r.ServeHTTP(wEmptyObj, reqEmptyObj)
	if wEmptyObj.Code != http.StatusUnauthorized {
		t.Fatalf("Setup2FA empty current_password for password user: expected 401, got %d body=%s", wEmptyObj.Code, wEmptyObj.Body.String())
	}

	// 2. Oversized password -> 400 Bad Request.
	overBody, _ := json.Marshal(map[string]string{"current_password": string(bytes.Repeat([]byte("A"), appcrypto.MaxPasswordBytes+1))})
	reqOver := httptest.NewRequest(http.MethodPost, "/api/auth/2fa/setup", bytes.NewReader(overBody))
	reqOver.Header.Set("Content-Type", "application/json")
	wOver := httptest.NewRecorder()
	r.ServeHTTP(wOver, reqOver)
	if wOver.Code != http.StatusBadRequest {
		t.Fatalf("Setup2FA oversized password: expected 400, got %d body=%s", wOver.Code, wOver.Body.String())
	}

	// 3. Valid password -> 200 OK with secret & otpauth_url.
	reqValid := httptest.NewRequest(http.MethodPost, "/api/auth/2fa/setup", bytes.NewBufferString(`{"current_password":"LocalSecret!2026"}`))
	reqValid.Header.Set("Content-Type", "application/json")
	wValid := httptest.NewRecorder()
	r.ServeHTTP(wValid, reqValid)
	if wValid.Code != http.StatusOK {
		t.Fatalf("Setup2FA valid password: expected 200, got %d body=%s", wValid.Code, wValid.Body.String())
	}
	var setupResp map[string]string
	_ = json.Unmarshal(wValid.Body.Bytes(), &setupResp)
	if setupResp["secret"] == "" || setupResp["otpauth_url"] == "" {
		t.Fatalf("expected secret and otpauth_url, got %+v", setupResp)
	}

	// 4. Passwordless SSO user with stale session (> 10m) -> 403 Forbidden (ErrStepUpReauthRequired).
	activeUID = ssoUser.ID
	activeSID = staleSSOClaims.SessionID
	wStale := httptest.NewRecorder()
	r.ServeHTTP(wStale, httptest.NewRequest(http.MethodPost, "/api/auth/2fa/setup", bytes.NewBufferString(`{}`)))
	if wStale.Code != http.StatusForbidden {
		t.Fatalf("Setup2FA passwordless stale session: expected 403, got %d body=%s", wStale.Code, wStale.Body.String())
	}

	// 5. Passwordless SSO user with missing session -> 403 Forbidden.
	activeSID = uuid.Nil
	wNoSess := httptest.NewRecorder()
	r.ServeHTTP(wNoSess, httptest.NewRequest(http.MethodPost, "/api/auth/2fa/setup", nil))
	if wNoSess.Code != http.StatusForbidden {
		t.Fatalf("Setup2FA passwordless missing session: expected 403, got %d body=%s", wNoSess.Code, wNoSess.Body.String())
	}

	// 6. Passwordless SSO user with fresh session (<= 10m) and empty JSON body -> 200 OK!
	activeSID = freshSSOClaims.SessionID
	wFresh := httptest.NewRecorder()
	r.ServeHTTP(wFresh, httptest.NewRequest(http.MethodPost, "/api/auth/2fa/setup", bytes.NewBufferString(`{}`)))
	if wFresh.Code != http.StatusOK {
		t.Fatalf("Setup2FA passwordless fresh session: expected 200, got %d body=%s", wFresh.Code, wFresh.Body.String())
	}
}

func TestPasskeyAndTokenHandlers_NoPlaintextHeadersAndSessionStepUp(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db := newTestSQLiteDB(t)
	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	passkeyRepo := repositories.NewPasskeyRepository(db)
	tokenRepo := repositories.NewAPITokenRepository(db)

	masterKey := bytes.Repeat([]byte{0x32}, 32)
	cfg := &config.Config{
		Server:  config.ServerConfig{CookieSecure: "false"},
		JWT:     config.JWTConfig{Secret: "passkey-token-v211-stepup-secret-32-chars!!", Expiration: "24h"},
		Storage: config.StorageConfig{EncryptionKeyBytes: masterKey},
	}
	authSvc := services.NewAuthService(userRepo, sessionRepo, nil, nil, cfg)
	passkeySvc := services.NewPasskeyService(passkeyRepo, userRepo, authSvc, nil, services.PasskeyConfig{
		RPDisplayName:  "0x40 Cloud",
		RPID:           "cloud.example.com",
		RPOrigins:      []string{"https://cloud.example.com"},
		AllowedOrigins: []string{"https://cloud.example.com"},
		DummyIDSecret:  masterKey,
	})
	tokenSvc, err := services.NewTokenService(tokenRepo, userRepo, masterKey)
	if err != nil {
		t.Fatalf("NewTokenService: %v", err)
	}

	passkeyHandler := NewPasskeyHandler(passkeySvc, "false", time.Hour)
	passkeyHandler.SetStepUpVerifier(authSvc.VerifyStepUpSessionContext)
	tokenHandler := NewTokenHandler(tokenSvc)
	tokenHandler.SetStepUpVerifier(authSvc.VerifyStepUpSessionContext)

	pwHash, err := appcrypto.HashPassword("PasskeyPW!2026")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	localUser := &models.User{
		Username:         "pk_local",
		Email:            "pk_local@example.com",
		Password:         pwHash,
		HasLocalPassword: true,
		Role:             models.RoleUser,
		IsActive:         true,
	}
	if err := userRepo.Create(localUser); err != nil {
		t.Fatalf("create localUser: %v", err)
	}
	secret, _, err := authSvc.Setup2FA(localUser.ID)
	if err != nil {
		t.Fatalf("Setup2FA: %v", err)
	}
	initCode, err := totp.GenerateCode(secret, time.Now().Add(-30*time.Second))
	if err != nil {
		t.Fatalf("totp.GenerateCode: %v", err)
	}
	backupCodes, err := authSvc.VerifyAndEnable2FA(localUser.ID, initCode)
	if err != nil || len(backupCodes) < 2 {
		t.Fatalf("VerifyAndEnable2FA: err=%v codes=%d", err, len(backupCodes))
	}

	pk1 := &models.PasskeyCredential{
		ID:             uuid.New(),
		UserID:         localUser.ID,
		Name:           "Key 1",
		CredentialID:   "cred-v211-1",
		CredentialJSON: "{}",
	}
	if err := passkeyRepo.Create(pk1); err != nil {
		t.Fatalf("create pk1: %v", err)
	}

	// Passwordless SSO user for fresh vs stale session step-up checks.
	ssoUser := &models.User{
		Username:         "pk_sso",
		Email:            "pk_sso@example.com",
		Password:         pwHash,
		HasLocalPassword: false,
		Role:             models.RoleUser,
		IsActive:         true,
	}
	if err := userRepo.Create(ssoUser); err != nil {
		t.Fatalf("create ssoUser: %v", err)
	}
	ssoUser.HasLocalPassword = false
	if err := userRepo.Update(ssoUser); err != nil {
		t.Fatalf("update ssoUser: %v", err)
	}
	pkSSO := &models.PasskeyCredential{
		ID:             uuid.New(),
		UserID:         ssoUser.ID,
		Name:           "SSO Key",
		CredentialID:   "cred-v211-sso",
		CredentialJSON: "{}",
	}
	if err := passkeyRepo.Create(pkSSO); err != nil {
		t.Fatalf("create pkSSO: %v", err)
	}
	_, freshTok, _ := authSvc.IssueSessionForUser(ssoUser, "UA", "127.0.0.1")
	freshClaims, _ := authSvc.ValidateSessionToken(context.Background(), freshTok)
	_, staleTok, _ := authSvc.IssueSessionForUser(ssoUser, "UA-old", "127.0.0.1")
	staleClaims, _ := authSvc.ValidateSessionToken(context.Background(), staleTok)
	_ = db.Model(&models.Session{}).Where("id = ?", staleClaims.SessionID).Update("created_at", time.Now().Add(-15*time.Minute)).Error

	r := gin.New()
	var activeUID uint
	var activeSID uuid.UUID
	attachCtx := func(c *gin.Context) {
		c.Set("user_id", activeUID)
		if activeSID != uuid.Nil {
			c.Set("session_id", activeSID)
		}
	}
	r.DELETE("/api/auth/passkeys/:id", func(c *gin.Context) {
		attachCtx(c)
		passkeyHandler.DeletePasskey(c)
	})
	r.POST("/api/auth/passkeys/:id/revoke", func(c *gin.Context) {
		attachCtx(c)
		passkeyHandler.DeletePasskey(c)
	})
	r.POST("/api/auth/passkeys/register/begin", func(c *gin.Context) {
		attachCtx(c)
		passkeyHandler.BeginRegistration(c)
	})
	r.POST("/api/auth/tokens", func(c *gin.Context) {
		attachCtx(c)
		tokenHandler.CreateToken(c)
	})

	// 1. Plaintext X-Step-Up-Password + X-Step-Up-TOTP headers MUST be completely ignored -> 401!
	activeUID = localUser.ID
	activeSID = uuid.Nil
	reqHdr := httptest.NewRequest(http.MethodDelete, "/api/auth/passkeys/"+pk1.ID.String(), nil)
	reqHdr.Header.Set("X-Step-Up-Password", "PasskeyPW!2026")
	reqHdr.Header.Set("X-Step-Up-TOTP", backupCodes[0])
	wHdr := httptest.NewRecorder()
	r.ServeHTTP(wHdr, reqHdr)
	if wHdr.Code != http.StatusUnauthorized {
		t.Fatalf("DeletePasskey with X-Step-Up-* headers only: expected 401, got %d body=%s", wHdr.Code, wHdr.Body.String())
	}
	if list, err := passkeyRepo.ListByUserID(localUser.ID); err != nil || len(list) != 1 {
		t.Fatalf("passkey must remain intact when only X-Step-Up-* headers supplied: len=%d err=%v", len(list), err)
	}

	// 2. POST /api/auth/passkeys/:id/revoke with JSON body {current_password, totp_code} -> 200 OK!
	revokeBody, _ := json.Marshal(map[string]string{
		"current_password": "PasskeyPW!2026",
		"totp_code":        backupCodes[0],
	})
	reqRevoke := httptest.NewRequest(http.MethodPost, "/api/auth/passkeys/"+pk1.ID.String()+"/revoke", bytes.NewReader(revokeBody))
	reqRevoke.Header.Set("Content-Type", "application/json")
	wRevoke := httptest.NewRecorder()
	r.ServeHTTP(wRevoke, reqRevoke)
	if wRevoke.Code != http.StatusOK {
		t.Fatalf("POST /api/auth/passkeys/:id/revoke with JSON step-up: expected 200, got %d body=%s", wRevoke.Code, wRevoke.Body.String())
	}

	// 3. Passwordless SSO user with stale session -> 403 Forbidden on Passkey BeginRegistration, DeletePasskey, and Token CreateToken!
	activeUID = ssoUser.ID
	activeSID = staleClaims.SessionID
	reqStaleReg := httptest.NewRequest(http.MethodPost, "https://cloud.example.com/api/auth/passkeys/register/begin", bytes.NewBufferString(`{}`))
	reqStaleReg.Header.Set("Content-Type", "application/json")
	reqStaleReg.Header.Set("Origin", "https://cloud.example.com")
	wStaleReg := httptest.NewRecorder()
	r.ServeHTTP(wStaleReg, reqStaleReg)
	if wStaleReg.Code != http.StatusForbidden {
		t.Fatalf("BeginRegistration passwordless stale session: expected 403, got %d body=%s", wStaleReg.Code, wStaleReg.Body.String())
	}

	reqStaleDel := httptest.NewRequest(http.MethodPost, "/api/auth/passkeys/"+pkSSO.ID.String()+"/revoke", bytes.NewBufferString(`{}`))
	reqStaleDel.Header.Set("Content-Type", "application/json")
	wStaleDel := httptest.NewRecorder()
	r.ServeHTTP(wStaleDel, reqStaleDel)
	if wStaleDel.Code != http.StatusForbidden {
		t.Fatalf("DeletePasskey passwordless stale session: expected 403, got %d body=%s", wStaleDel.Code, wStaleDel.Body.String())
	}

	reqStalePAT := httptest.NewRequest(http.MethodPost, "/api/auth/tokens", bytes.NewBufferString(`{"name":"sso-cli","scopes":["files:read"]}`))
	reqStalePAT.Header.Set("Content-Type", "application/json")
	wStalePAT := httptest.NewRecorder()
	r.ServeHTTP(wStalePAT, reqStalePAT)
	if wStalePAT.Code != http.StatusForbidden {
		t.Fatalf("CreateToken passwordless stale session: expected 403, got %d body=%s", wStalePAT.Code, wStalePAT.Body.String())
	}

	// 4. Passwordless SSO user with fresh session -> 200/201 OK across Passkey & Token handlers!
	activeSID = freshClaims.SessionID
	reqFreshPAT := httptest.NewRequest(http.MethodPost, "/api/auth/tokens", bytes.NewBufferString(`{"name":"sso-cli","scopes":["files:read"]}`))
	reqFreshPAT.Header.Set("Content-Type", "application/json")
	wFreshPAT := httptest.NewRecorder()
	r.ServeHTTP(wFreshPAT, reqFreshPAT)
	if wFreshPAT.Code != http.StatusCreated {
		t.Fatalf("CreateToken passwordless fresh session: expected 201, got %d body=%s", wFreshPAT.Code, wFreshPAT.Body.String())
	}

	reqFreshDel := httptest.NewRequest(http.MethodPost, "/api/auth/passkeys/"+pkSSO.ID.String()+"/revoke", bytes.NewBufferString(`{}`))
	reqFreshDel.Header.Set("Content-Type", "application/json")
	wFreshDel := httptest.NewRecorder()
	r.ServeHTTP(wFreshDel, reqFreshDel)
	if wFreshDel.Code != http.StatusOK {
		t.Fatalf("DeletePasskey passwordless fresh session: expected 200, got %d body=%s", wFreshDel.Code, wFreshDel.Body.String())
	}
}

func TestAdminAndCryptoAdminHandlers_StepUpAndJanitorErrors(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db := newTestSQLiteDB(t)
	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)
	keyRepo := repositories.NewEncryptionKeyRepository(db)

	masterKey := bytes.Repeat([]byte{0x33}, 32)
	cfg := &config.Config{
		Server:  config.ServerConfig{CookieSecure: "false"},
		JWT:     config.JWTConfig{Secret: "admin-crypto-stepup-secret-at-least-32-chars!", Expiration: "24h"},
		Storage: config.StorageConfig{EncryptionKeyBytes: masterKey},
	}

	settingsSvc := services.NewSettingsService(settingsRepo, userRepo, cfg)
	authSvc := services.NewAuthService(userRepo, sessionRepo, settingsSvc, nil, cfg)
	adminSvc := services.NewAdminService(userRepo, sessionRepo, settingsSvc, nil, nil, nil)
	cryptoSvc := services.NewCryptoService(keyRepo, settingsRepo, userRepo, nil, nil, nil)
	if _, _, err := cryptoSvc.BootstrapKeyRing(context.Background(), masterKey, nil); err != nil {
		t.Fatalf("BootstrapKeyRing: %v", err)
	}

	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	fileRepo := repositories.NewFileRepository(db)
	localBackend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	janitorBackend := &leaseLostStorageBackend{Backend: localBackend}
	janitorSvc := services.NewJanitorService(janitorBackend, fileRepo, nil, nil, nil, nil, time.Minute)
	janitorSvc.SetRedisClient(rdb)

	adminHandler := NewAdminHandler(adminSvc)
	adminHandler.SetStepUpVerifier(authSvc.VerifyStepUpSessionContext)
	cryptoHandler := NewCryptoAdminHandler(cryptoSvc, janitorSvc)
	cryptoHandler.SetStepUpVerifier(authSvc.VerifyStepUpSessionContext)

	adminPWHash, err := appcrypto.HashPassword("AdminSecret!2026")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	adminUser := &models.User{
		Username:         "root_admin",
		Email:            "root_admin@example.com",
		Password:         adminPWHash,
		HasLocalPassword: true,
		Role:             models.RoleAdmin,
		IsActive:         true,
	}
	if err := userRepo.Create(adminUser); err != nil {
		t.Fatalf("create adminUser: %v", err)
	}
	targetUser := &models.User{
		Username:         "victim_user",
		Email:            "victim@example.com",
		Password:         adminPWHash,
		HasLocalPassword: true,
		Role:             models.RoleUser,
		IsActive:         true,
	}
	if err := userRepo.Create(targetUser); err != nil {
		t.Fatalf("create targetUser: %v", err)
	}

	r := gin.New()
	attachAdmin := func(c *gin.Context) {
		c.Set("user_id", adminUser.ID)
	}
	r.PATCH("/api/admin/users/:id", func(c *gin.Context) { attachAdmin(c); adminHandler.UpdateUser(c) })
	r.DELETE("/api/admin/users/:id", func(c *gin.Context) { attachAdmin(c); adminHandler.DeleteUser(c) })
	r.POST("/api/admin/users/:id/delete", func(c *gin.Context) { attachAdmin(c); adminHandler.DeleteUser(c) })
	r.PATCH("/api/admin/settings", func(c *gin.Context) { attachAdmin(c); adminHandler.UpdateSettings(c) })
	r.PUT("/api/admin/crypto/pq-recovery/public-key", func(c *gin.Context) { attachAdmin(c); cryptoHandler.SetPQRecoveryPublicKey(c) })
	r.POST("/api/admin/crypto/manifest/sync", func(c *gin.Context) { attachAdmin(c); cryptoHandler.SyncManifest(c) })
	r.POST("/api/admin/crypto/rotate-kek", func(c *gin.Context) { attachAdmin(c); cryptoHandler.RotateKEK(c) })
	r.POST("/api/admin/maintenance/janitor", func(c *gin.Context) { attachAdmin(c); cryptoHandler.RunJanitor(c) })

	// 1. All 6 high-privilege admin/crypto mutation endpoints MUST reject missing step-up with 401!
	priv, pub, err := appcrypto.GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	defer priv.Zeroize()

	pqNoAuthBody, _ := json.Marshal(map[string]string{"public_key": pub.String()})
	unauthCases := []struct {
		name   string
		method string
		path   string
		body   []byte
	}{
		{"UpdateUser", http.MethodPatch, "/api/admin/users/2", []byte(`{"role":"admin"}`)},
		{"DeleteUser(DELETE)", http.MethodDelete, "/api/admin/users/2", nil},
		{"DeleteUser(POST)", http.MethodPost, "/api/admin/users/2/delete", []byte(`{}`)},
		{"UpdateSettings", http.MethodPatch, "/api/admin/settings", []byte(`{"instance_name":"Pwned"}`)},
		{"SetPQRecoveryPublicKey", http.MethodPut, "/api/admin/crypto/pq-recovery/public-key", pqNoAuthBody},
		{"SyncManifest", http.MethodPost, "/api/admin/crypto/manifest/sync", nil},
		{"RotateKEK", http.MethodPost, "/api/admin/crypto/rotate-kek", nil},
		{"RunJanitor(live)", http.MethodPost, "/api/admin/maintenance/janitor", []byte(`{"dry_run":false}`)},
		{"RunJanitor(empty->live)", http.MethodPost, "/api/admin/maintenance/janitor", nil},
	}
	for _, tc := range unauthCases {
		var bodyReader *bytes.Reader
		if tc.body != nil {
			bodyReader = bytes.NewReader(tc.body)
		} else {
			bodyReader = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(tc.method, tc.path, bodyReader)
		if tc.body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s without step-up: expected 401, got %d body=%s", tc.name, w.Code, w.Body.String())
		}
	}

	// 2. With valid step-up current_password -> all high-privilege endpoints pass step-up!
	// 2a. UpdateSettings
	reqSettings := httptest.NewRequest(http.MethodPatch, "/api/admin/settings", bytes.NewBufferString(`{"instance_name":"Hardened Cloud","current_password":"AdminSecret!2026"}`))
	reqSettings.Header.Set("Content-Type", "application/json")
	wSettings := httptest.NewRecorder()
	r.ServeHTTP(wSettings, reqSettings)
	if wSettings.Code != http.StatusOK {
		t.Fatalf("UpdateSettings with valid step-up: expected 200, got %d body=%s", wSettings.Code, wSettings.Body.String())
	}

	// 2b. SetPQRecoveryPublicKey
	pqAuthBody, _ := json.Marshal(map[string]string{
		"public_key":       pub.String(),
		"current_password": "AdminSecret!2026",
	})
	reqPQ := httptest.NewRequest(http.MethodPut, "/api/admin/crypto/pq-recovery/public-key", bytes.NewReader(pqAuthBody))
	reqPQ.Header.Set("Content-Type", "application/json")
	wPQ := httptest.NewRecorder()
	r.ServeHTTP(wPQ, reqPQ)
	if wPQ.Code != http.StatusOK {
		t.Fatalf("SetPQRecoveryPublicKey with valid step-up: expected 200, got %d body=%s", wPQ.Code, wPQ.Body.String())
	}

	// 2c. RotateKEK
	reqRot := httptest.NewRequest(http.MethodPost, "/api/admin/crypto/rotate-kek", bytes.NewBufferString(`{"current_password":"AdminSecret!2026"}`))
	reqRot.Header.Set("Content-Type", "application/json")
	wRot := httptest.NewRecorder()
	r.ServeHTTP(wRot, reqRot)
	if wRot.Code != http.StatusOK {
		t.Fatalf("RotateKEK with valid step-up: expected 200, got %d body=%s", wRot.Code, wRot.Body.String())
	}

	// 2d. SyncManifest (passes step-up; returns 503 only because storageBackend is nil in this minimal harness, NOT 401/403!)
	reqSync := httptest.NewRequest(http.MethodPost, "/api/admin/crypto/manifest/sync", bytes.NewBufferString(`{"current_password":"AdminSecret!2026"}`))
	reqSync.Header.Set("Content-Type", "application/json")
	wSync := httptest.NewRecorder()
	r.ServeHTTP(wSync, reqSync)
	if wSync.Code == http.StatusUnauthorized || wSync.Code == http.StatusForbidden {
		t.Fatalf("SyncManifest with valid step-up should pass auth gate, got %d body=%s", wSync.Code, wSync.Body.String())
	}

	// 2e. UpdateUser
	reqUpdUser := httptest.NewRequest(http.MethodPatch, "/api/admin/users/2", bytes.NewBufferString(`{"is_active":false,"current_password":"AdminSecret!2026"}`))
	reqUpdUser.Header.Set("Content-Type", "application/json")
	wUpdUser := httptest.NewRecorder()
	r.ServeHTTP(wUpdUser, reqUpdUser)
	if wUpdUser.Code != http.StatusOK {
		t.Fatalf("UpdateUser with valid step-up: expected 200, got %d body=%s", wUpdUser.Code, wUpdUser.Body.String())
	}

	// 2f. DeleteUser via POST /api/admin/users/:id/delete
	reqDelUser := httptest.NewRequest(http.MethodPost, "/api/admin/users/2/delete", bytes.NewBufferString(`{"current_password":"AdminSecret!2026"}`))
	reqDelUser.Header.Set("Content-Type", "application/json")
	wDelUser := httptest.NewRecorder()
	r.ServeHTTP(wDelUser, reqDelUser)
	if wDelUser.Code != http.StatusOK {
		t.Fatalf("DeleteUser with valid step-up: expected 200, got %d body=%s", wDelUser.Code, wDelUser.Body.String())
	}

	// 3. RunJanitor step-up and error mapping:
	// 3a. dry_run: true (read-only preview) succeeds WITHOUT step-up password!
	reqJanDry := httptest.NewRequest(http.MethodPost, "/api/admin/maintenance/janitor", bytes.NewBufferString(`{"dry_run":true}`))
	reqJanDry.Header.Set("Content-Type", "application/json")
	wJanDry := httptest.NewRecorder()
	r.ServeHTTP(wJanDry, reqJanDry)
	if wJanDry.Code != http.StatusOK {
		t.Fatalf("RunJanitor dry_run=true without password: expected 200 OK, got %d body=%s", wJanDry.Code, wJanDry.Body.String())
	}

	// 3b. dry_run: false WITH valid step-up succeeds!
	reqJanLive := httptest.NewRequest(http.MethodPost, "/api/admin/maintenance/janitor", bytes.NewBufferString(`{"dry_run":false,"current_password":"AdminSecret!2026"}`))
	reqJanLive.Header.Set("Content-Type", "application/json")
	wJanLive := httptest.NewRecorder()
	r.ServeHTTP(wJanLive, reqJanLive)
	if wJanLive.Code != http.StatusOK {
		t.Fatalf("RunJanitor dry_run=false with valid step-up: expected 200 OK, got %d body=%s", wJanLive.Code, wJanLive.Body.String())
	}

	// 3c. ErrJanitorAlreadyRunning -> 409 Conflict when Redis lease is already held by another replica.
	if err := mr.Set("janitor:run:lease", "other-replica-token"); err != nil {
		t.Fatalf("mr.Set(lease): %v", err)
	}
	reqJan409 := httptest.NewRequest(http.MethodPost, "/api/admin/maintenance/janitor", bytes.NewBufferString(`{"dry_run":false,"current_password":"AdminSecret!2026"}`))
	reqJan409.Header.Set("Content-Type", "application/json")
	wJan409 := httptest.NewRecorder()
	r.ServeHTTP(wJan409, reqJan409)
	if wJan409.Code != http.StatusConflict {
		t.Fatalf("RunJanitor when lease already held: expected 409 Conflict, got %d body=%s", wJan409.Code, wJan409.Body.String())
	}
	mr.Del("janitor:run:lease")

	// 3d. ErrJanitorLeaseLost -> 503 Service Unavailable.
	janitorBackend.failWithLeaseLost = true
	reqJan503 := httptest.NewRequest(http.MethodPost, "/api/admin/maintenance/janitor", bytes.NewBufferString(`{"dry_run":false,"current_password":"AdminSecret!2026"}`))
	reqJan503.Header.Set("Content-Type", "application/json")
	wJan503 := httptest.NewRecorder()
	r.ServeHTTP(wJan503, reqJan503)
	if wJan503.Code != http.StatusServiceUnavailable {
		t.Fatalf("RunJanitor when lease lost: expected 503 Service Unavailable, got %d body=%s", wJan503.Code, wJan503.Body.String())
	}
}

func TestAuthHandler_PasswordlessSSO_Disable2FAAndChangePassword(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db := newTestSQLiteDB(t)
	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)

	masterKey := bytes.Repeat([]byte{0x34}, 32)
	cfg := &config.Config{
		Server:  config.ServerConfig{CookieSecure: "false"},
		JWT:     config.JWTConfig{Secret: "pwless-2fa-changepw-secret-at-least-32-chars!!", Expiration: "24h"},
		Storage: config.StorageConfig{EncryptionKeyBytes: masterKey},
	}
	settingsSvc := services.NewSettingsService(settingsRepo, userRepo, cfg)
	authSvc := services.NewAuthService(userRepo, sessionRepo, settingsSvc, nil, cfg)
	authHandler := NewAuthHandler(authSvc)

	pwHash, err := appcrypto.HashPassword("LocalPass!2026")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}

	localUser := &models.User{
		Username:         "local_v212",
		Email:            "local_v212@example.com",
		Password:         pwHash,
		HasLocalPassword: true,
		Role:             models.RoleUser,
		IsActive:         true,
	}
	if err := userRepo.Create(localUser); err != nil {
		t.Fatalf("create localUser: %v", err)
	}
	_, localJWT, err := authSvc.IssueSessionForUser(localUser, "LocalUA", "127.0.0.1")
	if err != nil {
		t.Fatalf("IssueSessionForUser(local): %v", err)
	}
	localClaims, err := authSvc.ValidateSessionToken(context.Background(), localJWT)
	if err != nil {
		t.Fatalf("ValidateSessionToken(local): %v", err)
	}

	ssoUser := &models.User{
		Username:         "sso_v212_http",
		Email:            "sso_v212_http@example.com",
		Password:         pwHash,
		HasLocalPassword: false,
		Role:             models.RoleUser,
		IsActive:         true,
	}
	if err := userRepo.Create(ssoUser); err != nil {
		t.Fatalf("create ssoUser: %v", err)
	}
	ssoUser.HasLocalPassword = false
	if err := userRepo.Update(ssoUser); err != nil {
		t.Fatalf("mark ssoUser passwordless: %v", err)
	}

	_, freshSSOTok, err := authSvc.IssueSessionForUser(ssoUser, "SSO-Fresh", "127.0.0.1")
	if err != nil {
		t.Fatalf("IssueSessionForUser(fresh): %v", err)
	}
	freshSSOClaims, err := authSvc.ValidateSessionToken(context.Background(), freshSSOTok)
	if err != nil {
		t.Fatalf("ValidateSessionToken(fresh): %v", err)
	}

	_, staleSSOTok, err := authSvc.IssueSessionForUser(ssoUser, "SSO-Stale", "127.0.0.1")
	if err != nil {
		t.Fatalf("IssueSessionForUser(stale): %v", err)
	}
	staleSSOClaims, err := authSvc.ValidateSessionToken(context.Background(), staleSSOTok)
	if err != nil {
		t.Fatalf("ValidateSessionToken(stale): %v", err)
	}
	if err := db.Model(&models.Session{}).
		Where("id = ?", staleSSOClaims.SessionID).
		Update("created_at", time.Now().Add(-15*time.Minute)).Error; err != nil {
		t.Fatalf("age stale SSO session: %v", err)
	}

	r := gin.New()
	var activeUID uint
	var activeSID uuid.UUID
	attachCtx := func(c *gin.Context) {
		c.Set("user_id", activeUID)
		if activeSID != uuid.Nil {
			c.Set("session_id", activeSID)
		}
	}
	r.POST("/api/auth/2fa/setup", func(c *gin.Context) { attachCtx(c); authHandler.Setup2FA(c) })
	r.POST("/api/auth/2fa/verify", func(c *gin.Context) { attachCtx(c); authHandler.Verify2FA(c) })
	r.POST("/api/auth/2fa/disable", func(c *gin.Context) { attachCtx(c); authHandler.Disable2FA(c) })
	r.POST("/api/auth/change-password", func(c *gin.Context) { attachCtx(c); authHandler.ChangePassword(c) })

	// 1. Passwordless SSO user with fresh session enables 2FA -> verifies -> disables 2FA!
	activeUID = ssoUser.ID
	activeSID = freshSSOClaims.SessionID

	reqSetup := httptest.NewRequest(http.MethodPost, "/api/auth/2fa/setup", bytes.NewBufferString(`{}`))
	reqSetup.Header.Set("Content-Type", "application/json")
	wSetup := httptest.NewRecorder()
	r.ServeHTTP(wSetup, reqSetup)
	if wSetup.Code != http.StatusOK {
		t.Fatalf("SSO Setup2FA: expected 200, got %d body=%s", wSetup.Code, wSetup.Body.String())
	}
	var setupResp struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(wSetup.Body.Bytes(), &setupResp)
	initCode, err := totp.GenerateCode(setupResp.Secret, time.Now().Add(-30*time.Second))
	if err != nil {
		t.Fatalf("totp.GenerateCode: %v", err)
	}

	verifyPayload, _ := json.Marshal(map[string]string{"code": initCode})
	reqVerify := httptest.NewRequest(http.MethodPost, "/api/auth/2fa/verify", bytes.NewReader(verifyPayload))
	reqVerify.Header.Set("Content-Type", "application/json")
	wVerify := httptest.NewRecorder()
	r.ServeHTTP(wVerify, reqVerify)
	if wVerify.Code != http.StatusOK {
		t.Fatalf("SSO Verify2FA: expected 200, got %d body=%s", wVerify.Code, wVerify.Body.String())
	}
	var verifyResp struct {
		Enabled     bool     `json:"enabled"`
		BackupCodes []string `json:"backup_codes"`
	}
	_ = json.Unmarshal(wVerify.Body.Bytes(), &verifyResp)
	if !verifyResp.Enabled || len(verifyResp.BackupCodes) < 2 {
		t.Fatalf("unexpected Verify2FA response: %+v", verifyResp)
	}

	// 1a. Stale SSO session trying to disable 2FA -> 403 Forbidden (requires_reauth: true).
	activeSID = staleSSOClaims.SessionID
	staleDisablePayload, _ := json.Marshal(map[string]string{"code": verifyResp.BackupCodes[0]})
	reqStaleDis := httptest.NewRequest(http.MethodPost, "/api/auth/2fa/disable", bytes.NewReader(staleDisablePayload))
	reqStaleDis.Header.Set("Content-Type", "application/json")
	wStaleDis := httptest.NewRecorder()
	r.ServeHTTP(wStaleDis, reqStaleDis)
	if wStaleDis.Code != http.StatusForbidden {
		t.Fatalf("SSO stale Disable2FA: expected 403, got %d body=%s", wStaleDis.Code, wStaleDis.Body.String())
	}
	var staleDisBody map[string]any
	_ = json.Unmarshal(wStaleDis.Body.Bytes(), &staleDisBody)
	if staleDisBody["requires_reauth"] != true {
		t.Fatalf("SSO stale Disable2FA: expected requires_reauth=true, got %+v", staleDisBody)
	}

	// 1b. Fresh SSO session omitting code -> 403 Forbidden (requires_2fa: true).
	activeSID = freshSSOClaims.SessionID
	reqNoCode := httptest.NewRequest(http.MethodPost, "/api/auth/2fa/disable", bytes.NewBufferString(`{}`))
	reqNoCode.Header.Set("Content-Type", "application/json")
	wNoCode := httptest.NewRecorder()
	r.ServeHTTP(wNoCode, reqNoCode)
	if wNoCode.Code != http.StatusForbidden {
		t.Fatalf("SSO fresh Disable2FA missing code: expected 403, got %d body=%s", wNoCode.Code, wNoCode.Body.String())
	}
	var noCodeBody map[string]any
	_ = json.Unmarshal(wNoCode.Body.Bytes(), &noCodeBody)
	if noCodeBody["requires_2fa"] != true {
		t.Fatalf("SSO fresh Disable2FA missing code: expected requires_2fa=true, got %+v", noCodeBody)
	}

	// 1c. Fresh SSO session with wrong code -> 401 Unauthorized.
	reqBadCode := httptest.NewRequest(http.MethodPost, "/api/auth/2fa/disable", bytes.NewBufferString(`{"totp_code":"000000"}`))
	reqBadCode.Header.Set("Content-Type", "application/json")
	wBadCode := httptest.NewRecorder()
	r.ServeHTTP(wBadCode, reqBadCode)
	if wBadCode.Code != http.StatusUnauthorized {
		t.Fatalf("SSO fresh Disable2FA wrong code: expected 401, got %d body=%s", wBadCode.Code, wBadCode.Body.String())
	}

	// 1d. Fresh SSO session with valid totp_code alias and NO password -> 200 OK!
	freshDisablePayload, _ := json.Marshal(map[string]string{"totp_code": verifyResp.BackupCodes[0]})
	reqFreshDis := httptest.NewRequest(http.MethodPost, "/api/auth/2fa/disable", bytes.NewReader(freshDisablePayload))
	reqFreshDis.Header.Set("Content-Type", "application/json")
	wFreshDis := httptest.NewRecorder()
	r.ServeHTTP(wFreshDis, reqFreshDis)
	if wFreshDis.Code != http.StatusOK {
		t.Fatalf("SSO fresh Disable2FA with valid totp_code: expected 200, got %d body=%s", wFreshDis.Code, wFreshDis.Body.String())
	}

	// 1e. Calling Disable2FA again when 2FA is already off -> 400 Bad Request.
	reqAlreadyOff := httptest.NewRequest(http.MethodPost, "/api/auth/2fa/disable", bytes.NewBufferString(`{"code":"123456"}`))
	reqAlreadyOff.Header.Set("Content-Type", "application/json")
	wAlreadyOff := httptest.NewRecorder()
	r.ServeHTTP(wAlreadyOff, reqAlreadyOff)
	if wAlreadyOff.Code != http.StatusBadRequest {
		t.Fatalf("Disable2FA when already disabled: expected 400, got %d body=%s", wAlreadyOff.Code, wAlreadyOff.Body.String())
	}

	// 2. Passwordless SSO user setting first local password via POST /api/auth/change-password:
	// 2a. Stale session -> 403 Forbidden (requires_reauth: true).
	activeSID = staleSSOClaims.SessionID
	reqStaleSetPW := httptest.NewRequest(http.MethodPost, "/api/auth/change-password", bytes.NewBufferString(`{"new_password":"BrandNewLocalPW!2026"}`))
	reqStaleSetPW.Header.Set("Content-Type", "application/json")
	wStaleSetPW := httptest.NewRecorder()
	r.ServeHTTP(wStaleSetPW, reqStaleSetPW)
	if wStaleSetPW.Code != http.StatusForbidden {
		t.Fatalf("SSO stale ChangePassword: expected 403, got %d body=%s", wStaleSetPW.Code, wStaleSetPW.Body.String())
	}
	var staleSetBody map[string]any
	_ = json.Unmarshal(wStaleSetPW.Body.Bytes(), &staleSetBody)
	if staleSetBody["requires_reauth"] != true {
		t.Fatalf("SSO stale ChangePassword: expected requires_reauth=true, got %+v", staleSetBody)
	}

	// 2b. Fresh session -> 200 OK AND flips HasLocalPassword = true!
	activeSID = freshSSOClaims.SessionID
	reqFreshSetPW := httptest.NewRequest(http.MethodPost, "/api/auth/change-password", bytes.NewBufferString(`{"new_password":"BrandNewLocalPW!2026"}`))
	reqFreshSetPW.Header.Set("Content-Type", "application/json")
	wFreshSetPW := httptest.NewRecorder()
	r.ServeHTTP(wFreshSetPW, reqFreshSetPW)
	if wFreshSetPW.Code != http.StatusOK {
		t.Fatalf("SSO fresh ChangePassword (initial set): expected 200, got %d body=%s", wFreshSetPW.Code, wFreshSetPW.Body.String())
	}
	reloadedSSO, err := userRepo.FindByID(ssoUser.ID)
	if err != nil || reloadedSSO == nil || !reloadedSSO.HasLocalPassword {
		t.Fatalf("expected HasLocalPassword=true after initial set, got user=%+v err=%v", reloadedSSO, err)
	}

	// 2c. Subsequent change-password omitting current_password -> 401 Unauthorized!
	reqAfterSetNoPW := httptest.NewRequest(http.MethodPost, "/api/auth/change-password", bytes.NewBufferString(`{"new_password":"AnotherLocalPW!2026"}`))
	reqAfterSetNoPW.Header.Set("Content-Type", "application/json")
	wAfterSetNoPW := httptest.NewRecorder()
	r.ServeHTTP(wAfterSetNoPW, reqAfterSetNoPW)
	if wAfterSetNoPW.Code != http.StatusUnauthorized {
		t.Fatalf("subsequent ChangePassword without current_password: expected 401, got %d body=%s", wAfterSetNoPW.Code, wAfterSetNoPW.Body.String())
	}

	// 2d. Subsequent change-password WITH the new local password -> 200 OK!
	reqAfterSetOK := httptest.NewRequest(http.MethodPost, "/api/auth/change-password", bytes.NewBufferString(`{"current_password":"BrandNewLocalPW!2026","new_password":"AnotherLocalPW!2026"}`))
	reqAfterSetOK.Header.Set("Content-Type", "application/json")
	wAfterSetOK := httptest.NewRecorder()
	r.ServeHTTP(wAfterSetOK, reqAfterSetOK)
	if wAfterSetOK.Code != http.StatusOK {
		t.Fatalf("subsequent ChangePassword with new local password: expected 200, got %d body=%s", wAfterSetOK.Code, wAfterSetOK.Body.String())
	}

	// 3. Local-password user (HasLocalPassword=true):
	activeUID = localUser.ID
	activeSID = localClaims.SessionID

	// 3a. Omitting current_password on change-password -> 401 Unauthorized!
	reqLocalNoPW := httptest.NewRequest(http.MethodPost, "/api/auth/change-password", bytes.NewBufferString(`{"new_password":"ShouldFailPW!2026"}`))
	reqLocalNoPW.Header.Set("Content-Type", "application/json")
	wLocalNoPW := httptest.NewRecorder()
	r.ServeHTTP(wLocalNoPW, reqLocalNoPW)
	if wLocalNoPW.Code != http.StatusUnauthorized {
		t.Fatalf("local user ChangePassword omitting current_password: expected 401, got %d body=%s", wLocalNoPW.Code, wLocalNoPW.Body.String())
	}

	// 3b. Enable 2FA on local user; omitting password on 2fa/disable -> 401 Unauthorized;
	// both { current_password, totp_code } and { password, code } payload shapes succeed!
	localSecret, _, err := authSvc.Setup2FA(localUser.ID)
	if err != nil {
		t.Fatalf("Setup2FA(local): %v", err)
	}
	localInitCode, _ := totp.GenerateCode(localSecret, time.Now().Add(-30*time.Second))
	localBackupCodes, err := authSvc.VerifyAndEnable2FA(localUser.ID, localInitCode)
	if err != nil || len(localBackupCodes) < 2 {
		t.Fatalf("VerifyAndEnable2FA(local): err=%v", err)
	}

	noPWDisPayload, _ := json.Marshal(map[string]string{"code": localBackupCodes[0]})
	reqLocalDisNoPW := httptest.NewRequest(http.MethodPost, "/api/auth/2fa/disable", bytes.NewReader(noPWDisPayload))
	reqLocalDisNoPW.Header.Set("Content-Type", "application/json")
	wLocalDisNoPW := httptest.NewRecorder()
	r.ServeHTTP(wLocalDisNoPW, reqLocalDisNoPW)
	if wLocalDisNoPW.Code != http.StatusUnauthorized {
		t.Fatalf("local user Disable2FA omitting password: expected 401, got %d body=%s", wLocalDisNoPW.Code, wLocalDisNoPW.Body.String())
	}

	aliasDisPayload, _ := json.Marshal(map[string]string{
		"current_password": "LocalPass!2026",
		"totp_code":        localBackupCodes[0],
	})
	reqLocalDisAlias := httptest.NewRequest(http.MethodPost, "/api/auth/2fa/disable", bytes.NewReader(aliasDisPayload))
	reqLocalDisAlias.Header.Set("Content-Type", "application/json")
	wLocalDisAlias := httptest.NewRecorder()
	r.ServeHTTP(wLocalDisAlias, reqLocalDisAlias)
	if wLocalDisAlias.Code != http.StatusOK {
		t.Fatalf("local user Disable2FA with {current_password, totp_code}: expected 200, got %d body=%s", wLocalDisAlias.Code, wLocalDisAlias.Body.String())
	}

	// Re-enable 2FA and verify legacy { password, code } payload shape also works!
	localSecret2, _, err := authSvc.Setup2FA(localUser.ID)
	if err != nil {
		t.Fatalf("Setup2FA(local #2): %v", err)
	}
	localInitCode2, _ := totp.GenerateCode(localSecret2, time.Now().Add(-30*time.Second))
	localBackupCodes2, err := authSvc.VerifyAndEnable2FA(localUser.ID, localInitCode2)
	if err != nil || len(localBackupCodes2) == 0 {
		t.Fatalf("VerifyAndEnable2FA(local #2): err=%v", err)
	}
	legacyDisPayload, _ := json.Marshal(map[string]string{
		"password": "LocalPass!2026",
		"code":     localBackupCodes2[0],
	})
	reqLocalDisLegacy := httptest.NewRequest(http.MethodPost, "/api/auth/2fa/disable", bytes.NewReader(legacyDisPayload))
	reqLocalDisLegacy.Header.Set("Content-Type", "application/json")
	wLocalDisLegacy := httptest.NewRecorder()
	r.ServeHTTP(wLocalDisLegacy, reqLocalDisLegacy)
	if wLocalDisLegacy.Code != http.StatusOK {
		t.Fatalf("local user Disable2FA with {password, code}: expected 200, got %d body=%s", wLocalDisLegacy.Code, wLocalDisLegacy.Body.String())
	}
}

type leaseLostStorageBackend struct {
	storage.Backend
	failWithLeaseLost bool
}

func (b *leaseLostStorageBackend) List(ctx context.Context, prefix string, fn func(storage.ObjectInfo) error) error {
	if b.failWithLeaseLost {
		return services.ErrJanitorLeaseLost
	}
	return b.Backend.List(ctx, prefix, fn)
}
