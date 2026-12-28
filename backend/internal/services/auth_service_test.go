package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	appcrypto "github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

type memAuthUserStore struct {
	mu            sync.Mutex
	users         map[uint]*models.User
	updateHistory []models.User
	failOnUpdateN int // if > 0, fail the Nth Update call (1-indexed)
	updateCalls   int
}

func newMemAuthUserStore(users ...*models.User) *memAuthUserStore {
	m := &memAuthUserStore{
		users: make(map[uint]*models.User),
	}
	for _, u := range users {
		cp := *u
		m.users[cp.ID] = &cp
	}
	return m
}

func (m *memAuthUserStore) FindByEmail(email string) (*models.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if u.Email == email {
			cp := *u
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *memAuthUserStore) FindByUsername(username string) (*models.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if u.Username == username {
			cp := *u
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *memAuthUserStore) FindByID(id uint) (*models.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return nil, nil
	}
	cp := *u
	return &cp, nil
}

func (m *memAuthUserStore) Create(user *models.User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if user.ID == 0 {
		var maxID uint
		for id := range m.users {
			if id > maxID {
				maxID = id
			}
		}
		user.ID = maxID + 1
	}
	cp := *user
	m.users[cp.ID] = &cp
	return nil
}

func (m *memAuthUserStore) Update(user *models.User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.updateCalls++
	if m.failOnUpdateN > 0 && m.updateCalls == m.failOnUpdateN {
		return errors.New("injected db write failure")
	}
	cp := *user
	m.users[cp.ID] = &cp
	m.updateHistory = append(m.updateHistory, cp)
	return nil
}

func (m *memAuthUserStore) CompareAndSwapBackupCodes(userID uint, expectedBackupCodes, newBackupCodes string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.updateCalls++
	if m.failOnUpdateN > 0 && m.updateCalls == m.failOnUpdateN {
		return false, errors.New("injected db write failure")
	}
	u, ok := m.users[userID]
	if !ok || u.BackupCodes != expectedBackupCodes {
		return false, nil
	}
	u.BackupCodes = newBackupCodes
	m.updateHistory = append(m.updateHistory, *u)
	return true, nil
}

func (m *memAuthUserStore) UpdateColumns(userID uint, fields map[string]any) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.updateCalls++
	if m.failOnUpdateN > 0 && m.updateCalls == m.failOnUpdateN {
		return errors.New("injected db write failure")
	}
	u, ok := m.users[userID]
	if !ok {
		return nil
	}
	for col, val := range fields {
		switch col {
		case "password":
			u.Password = val.(string)
		case "has_local_password":
			u.HasLocalPassword = val.(bool)
		case "totp_secret":
			u.TOTPSecret = val.(string)
		case "totp_enabled":
			u.TOTPEnabled = val.(bool)
		case "backup_codes":
			u.BackupCodes = val.(string)
		case "role":
			u.Role = val.(string)
		case "is_active":
			u.IsActive = val.(bool)
		case "storage_limit":
			u.StorageLimit = val.(int64)
		case "oidc_issuer":
			u.OIDCIssuer = val.(string)
		case "oidc_subject":
			u.OIDCSubject = val.(string)
		}
	}
	m.updateHistory = append(m.updateHistory, *u)
	return nil
}

func TestDisable2FA_ConsumesBackupCodeAndRateLimits(t *testing.T) {
	masterKey := makeTestMasterKey(0x33)
	pwHash, err := appcrypto.HashPassword("StrongPass!123")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}

	userStore := newMemAuthUserStore(&models.User{
		ID:               1,
		Username:         "alice",
		Email:            "alice@example.com",
		Password:         pwHash,
		HasLocalPassword: true,
		Role:             models.RoleUser,
		IsActive:         true,
	})
	cfg := &config.Config{
		Storage: config.StorageConfig{
			EncryptionKeyBytes: masterKey,
		},
	}
	authSvc := newAuthServiceWithStore(userStore, nil, nil, nil, cfg)

	// Setup and enable 2FA to generate 8 backup codes.
	secret, _, err := authSvc.Setup2FA(1)
	if err != nil {
		t.Fatalf("Setup2FA: %v", err)
	}
	validTOTP, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("totp.GenerateCode: %v", err)
	}
	backupCodes, err := authSvc.VerifyAndEnable2FA(1, validTOTP)
	if err != nil {
		t.Fatalf("VerifyAndEnable2FA: %v", err)
	}
	if len(backupCodes) != backupCodeCount {
		t.Fatalf("expected %d backup codes, got %d", backupCodeCount, len(backupCodes))
	}

	// 1. Inject failure on the 2nd Update (final disable write) AFTER backup code consumption (1st Update).
	// Verify backup code #0 is permanently consumed and CANNOT be replayed!
	userStore.mu.Lock()
	userStore.updateCalls = 0
	userStore.updateHistory = nil
	userStore.failOnUpdateN = 2
	userStore.mu.Unlock()

	if err := authSvc.Disable2FA(1, "StrongPass!123", backupCodes[0]); err == nil {
		t.Fatalf("expected injected failure on final Disable2FA update")
	}
	userStore.mu.Lock()
	userStore.failOnUpdateN = 0
	userStore.mu.Unlock()

	// Stored backup codes must now contain 7 remaining hashes (backupCodes[0] consumed!).
	afterFail, _ := userStore.FindByID(1)
	if !afterFail.TOTPEnabled {
		t.Fatalf("expected 2FA to remain enabled after injected failure on final write")
	}
	var remainingHashes []string
	if err := json.Unmarshal([]byte(afterFail.BackupCodes), &remainingHashes); err != nil {
		t.Fatalf("unmarshal remaining backup codes: %v", err)
	}
	if len(remainingHashes) != backupCodeCount-1 {
		t.Fatalf("expected %d remaining backup codes after consumption, got %d", backupCodeCount-1, len(remainingHashes))
	}

	// Replaying the already-consumed backupCodes[0] MUST fail with ErrInvalid2FACode.
	if err := authSvc.Disable2FA(1, "StrongPass!123", backupCodes[0]); !errors.Is(err, ErrInvalid2FACode) {
		t.Fatalf("expected consumed backup code replay to fail with ErrInvalid2FACode, got %v", err)
	}

	// 2. Rate limiting via Check2FAAttempt: 4 more failures (total 5) trigger ErrTooMany2FAAttempts,
	// blocking even a valid unused backup code!
	for i := 0; i < 3; i++ {
		if err := authSvc.Disable2FA(1, "StrongPass!123", "ZZZZ-ZZZZ"); !errors.Is(err, ErrInvalid2FACode) {
			t.Fatalf("bad attempt %d: expected ErrInvalid2FACode, got %v", i+2, err)
		}
	}
	if err := authSvc.Disable2FA(1, "StrongPass!123", "ZZZZ-ZZZZ"); !errors.Is(err, ErrTooMany2FAAttempts) {
		t.Fatalf("5th bad attempt: expected ErrTooMany2FAAttempts, got %v", err)
	}
	// Even with valid backupCodes[1], Check2FAAttempt must now block with ErrTooMany2FAAttempts!
	if err := authSvc.Disable2FA(1, "StrongPass!123", backupCodes[1]); !errors.Is(err, ErrTooMany2FAAttempts) {
		t.Fatalf("expected Check2FAAttempt to block valid backup code after 5 failures, got %v", err)
	}

	// Clearing attempts window allows disabling 2FA cleanly with backupCodes[1].
	authSvc.clear2FAAttempts(context.Background(), twoFAUserScope(1))
	if err := authSvc.Disable2FA(1, "StrongPass!123", backupCodes[1]); err != nil {
		t.Fatalf("Disable2FA with valid backup code after lockout reset failed: %v", err)
	}
	finalUser, _ := userStore.FindByID(1)
	if finalUser.TOTPEnabled || finalUser.TOTPSecret != "" || finalUser.BackupCodes != "" {
		t.Fatalf("expected 2FA fully disabled, got enabled=%v secret=%q codes=%q",
			finalUser.TOTPEnabled, finalUser.TOTPSecret, finalUser.BackupCodes)
	}
}

func TestBackupCode_PreviousEncryptionKeyAndCryptoServiceFallback(t *testing.T) {
	ctx := context.Background()
	masterKey1 := makeTestMasterKey(0x41)
	masterKey2 := makeTestMasterKey(0x82)

	pwHash, err := appcrypto.HashPassword("RotatePass!456")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}

	// Step 1: User enables 2FA under masterKey1 (TOTP secret + HMAC backup codes).
	userStore := newMemAuthUserStore(&models.User{
		ID:               1,
		Username:         "bob",
		Email:            "bob@example.com",
		Password:         pwHash,
		HasLocalPassword: true,
		Role:             models.RoleUser,
		IsActive:         true,
	})
	authV1 := newAuthServiceWithStore(userStore, nil, nil, nil, &config.Config{
		Storage: config.StorageConfig{EncryptionKeyBytes: masterKey1},
	})
	secret, _, err := authV1.Setup2FA(1)
	if err != nil {
		t.Fatalf("Setup2FA: %v", err)
	}
	code, _ := totp.GenerateCode(secret, time.Now())
	backupCodes, err := authV1.VerifyAndEnable2FA(1, code)
	if err != nil {
		t.Fatalf("VerifyAndEnable2FA: %v", err)
	}

	// Step 2: Run full O(1) Master Key rotation via CryptoService (masterKey1 -> masterKey2).
	backend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	keyStore := newMemEncryptionKeyStore()
	settingsStore := newMemCryptoSettingsStore()
	dataStore := newMemManifestDataStore()
	u1, _ := userStore.FindByID(1)
	dataStore.users[1] = *u1

	cryptoSvc1 := NewCryptoServiceWithStores(keyStore, settingsStore, dataStore, backend)
	if _, _, err := cryptoSvc1.BootstrapKeyRing(ctx, masterKey1, nil); err != nil {
		t.Fatalf("BootstrapKeyRing(v1): %v", err)
	}

	cryptoSvc2 := NewCryptoServiceWithStores(keyStore, settingsStore, dataStore, backend)
	if _, rewrapped, err := cryptoSvc2.BootstrapKeyRing(ctx, masterKey2, masterKey1); err != nil || !rewrapped {
		t.Fatalf("BootstrapKeyRing(rotate): rewrapped=%v err=%v", rewrapped, err)
	}
	// Sync re-encrypted TOTP secret back to userStore (backup code hashes stay as masterKey1 HMACs!).
	rotatedUser := dataStore.users[1]
	_ = userStore.Update(&rotatedUser)

	// Step 3: AuthService with ONLY masterKey2 (no fallback) rejects old backup code.
	authNoFallback := newAuthServiceWithStore(userStore, nil, nil, nil, &config.Config{
		Storage: config.StorageConfig{EncryptionKeyBytes: masterKey2},
	})
	if ok, _, _, err := authNoFallback.checkTOTPOrBackupCode(ctx, &rotatedUser, backupCodes[0]); err != nil || ok {
		t.Fatalf("expected old backup code to fail without fallback pepper, got ok=%v err=%v", ok, err)
	}

	// Step 4: AuthService with ENCRYPTION_KEY_PREVIOUS verifies old backup code directly.
	authWithPrev := newAuthServiceWithStore(userStore, nil, nil, nil, &config.Config{
		Storage: config.StorageConfig{
			EncryptionKeyBytes:         masterKey2,
			PreviousEncryptionKeyBytes: masterKey1,
		},
	})
	ok, idx, _, err := authWithPrev.checkTOTPOrBackupCode(ctx, &rotatedUser, backupCodes[0])
	if err != nil || !ok || idx != 0 {
		t.Fatalf("expected old backup code to verify via ENCRYPTION_KEY_PREVIOUS, got ok=%v idx=%d err=%v", ok, idx, err)
	}

	// Step 5: Simulate removing ENCRYPTION_KEY_PREVIOUS from .env and restarting!
	// CryptoService unwraps the persisted legacy backup peppers and supplies them to AuthService.
	cryptoSvc3 := NewCryptoServiceWithStores(keyStore, settingsStore, dataStore, backend)
	if _, rewrapped, err := cryptoSvc3.BootstrapKeyRing(ctx, masterKey2, nil); err != nil || rewrapped {
		t.Fatalf("BootstrapKeyRing(restart without prev): rewrapped=%v err=%v", rewrapped, err)
	}
	authAfterRestart := newAuthServiceWithStore(userStore, nil, nil, nil, &config.Config{
		Storage: config.StorageConfig{EncryptionKeyBytes: masterKey2},
	})
	authAfterRestart.SetFallbackBackupPeppers(cryptoSvc3.FallbackBackupPeppers())

	if err := authAfterRestart.Disable2FA(1, "RotatePass!456", backupCodes[2]); err != nil {
		t.Fatalf("expected Disable2FA to succeed using rotated legacy backup code after removing ENCRYPTION_KEY_PREVIOUS: %v", err)
	}
}

func TestAuthService_InMemory2FAAndIssueSessionForUser(t *testing.T) {
	ctx := context.Background()

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open(sqlite): %v", err)
	}
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	if err := config.RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}

	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)
	masterKey := makeTestMasterKey(0x77)
	cfg := &config.Config{
		JWT: config.JWTConfig{
			Secret:     "super-secret-jwt-key-for-wave-b-testing-32bytes+",
			Expiration: "24h",
		},
		Storage: config.StorageConfig{
			EncryptionKeyBytes: masterKey,
		},
	}
	settingsSvc := NewSettingsService(settingsRepo, userRepo, cfg)
	// nil redisClient -> full in-memory fallback!
	authSvc := NewAuthService(userRepo, sessionRepo, settingsSvc, nil, cfg)

	pwHash, err := appcrypto.HashPassword("ValidPass!999")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	user := &models.User{
		Username: "carol",
		Email:    "carol@example.com",
		Password: pwHash,
		Role:     models.RoleAdmin,
		IsActive: true,
	}
	if err := userRepo.Create(user); err != nil {
		t.Fatalf("userRepo.Create: %v", err)
	}

	// 1. IssueSessionForUser creates a DB session and valid JWT token.
	authResp, token, err := authSvc.IssueSessionForUser(user, "TestAgent/1.0", "127.0.0.1")
	if err != nil {
		t.Fatalf("IssueSessionForUser: %v", err)
	}
	if token == "" || authResp == nil || authResp.Token != token || authResp.User.Username != "carol" {
		t.Fatalf("unexpected IssueSessionForUser response: resp=%+v token=%q", authResp, token)
	}
	claims, err := authSvc.ValidateSessionToken(ctx, token)
	if err != nil || claims.UserID != user.ID || claims.Role != models.RoleAdmin {
		t.Fatalf("ValidateSessionToken: claims=%+v err=%v", claims, err)
	}

	// Logout revokes the session both in DB and in-memory fast-path revocation cache.
	if err := authSvc.Logout(ctx, claims.SessionID); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if _, err := authSvc.ValidateSessionToken(ctx, token); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken after Logout, got %v", err)
	}

	// 2. Enable 2FA and test full Login -> CompleteLogin2FA flow with nil Redis.
	secret, _, err := authSvc.Setup2FA(user.ID)
	if err != nil {
		t.Fatalf("Setup2FA: %v", err)
	}
	totpCode, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("totp.GenerateCode: %v", err)
	}
	backupCodes, err := authSvc.VerifyAndEnable2FA(user.ID, totpCode)
	if err != nil {
		t.Fatalf("VerifyAndEnable2FA: %v", err)
	}

	// Login triggers 2FA challenge stored in memory.
	loginResp, err := authSvc.Login(ctx, &models.LoginRequest{
		Email:    "carol@example.com",
		Password: "ValidPass!999",
	}, "TestAgent/1.0", "127.0.0.1")
	if err != nil || !loginResp.Requires2FA || loginResp.ChallengeToken == "" {
		t.Fatalf("expected Requires2FA challenge, got resp=%+v err=%v", loginResp, err)
	}

	// Replaying the same TOTP code used during VerifyAndEnable2FA must be rejected by in-memory replay cache.
	if _, err := authSvc.CompleteLogin2FA(ctx, loginResp.ChallengeToken, totpCode, "TestAgent/1.0", "127.0.0.1"); !errors.Is(err, ErrInvalid2FACode) {
		t.Fatalf("expected replayed TOTP code to fail with ErrInvalid2FACode, got %v", err)
	}

	// 4 more wrong attempts (total 5) trigger ErrTooMany2FAAttempts and invalidate the challenge.
	for i := 0; i < 3; i++ {
		if _, err := authSvc.CompleteLogin2FA(ctx, loginResp.ChallengeToken, "000000", "TestAgent/1.0", "127.0.0.1"); !errors.Is(err, ErrInvalid2FACode) {
			t.Fatalf("bad code %d: expected ErrInvalid2FACode, got %v", i+2, err)
		}
	}
	if _, err := authSvc.CompleteLogin2FA(ctx, loginResp.ChallengeToken, "000000", "TestAgent/1.0", "127.0.0.1"); !errors.Is(err, ErrTooMany2FAAttempts) {
		t.Fatalf("5th bad code: expected ErrTooMany2FAAttempts, got %v", err)
	}

	// Fresh challenge MUST ALSO be blocked by the per-user 2FA lockout (5 failures / 15m across challenges).
	loginRespBlocked, err := authSvc.Login(ctx, &models.LoginRequest{
		Email:    "carol@example.com",
		Password: "ValidPass!999",
	}, "TestAgent/1.0", "127.0.0.1")
	if err != nil || !loginRespBlocked.Requires2FA {
		t.Fatalf("Login (blocked check): resp=%+v err=%v", loginRespBlocked, err)
	}
	if _, err := authSvc.CompleteLogin2FA(ctx, loginRespBlocked.ChallengeToken, backupCodes[0], "TestAgent/1.0", "127.0.0.1"); !errors.Is(err, ErrTooMany2FAAttempts) {
		t.Fatalf("expected fresh challenge to be blocked by per-user 2FA lockout, got %v", err)
	}

	// After per-user lockout window clears, a fresh challenge completes cleanly using a backup code and cannot be reused.
	authSvc.clear2FAAttempts(ctx, twoFAUserScope(user.ID))
	loginResp2, err := authSvc.Login(ctx, &models.LoginRequest{
		Email:    "carol@example.com",
		Password: "ValidPass!999",
	}, "TestAgent/1.0", "127.0.0.1")
	if err != nil || !loginResp2.Requires2FA {
		t.Fatalf("Login #2: resp=%+v err=%v", loginResp2, err)
	}
	finalAuth, err := authSvc.CompleteLogin2FA(ctx, loginResp2.ChallengeToken, backupCodes[0], "TestAgent/1.0", "127.0.0.1")
	if err != nil || finalAuth.Token == "" {
		t.Fatalf("CompleteLogin2FA with backup code: resp=%+v err=%v", finalAuth, err)
	}
	if _, err := authSvc.CompleteLogin2FA(ctx, loginResp2.ChallengeToken, backupCodes[1], "TestAgent/1.0", "127.0.0.1"); !errors.Is(err, ErrInvalid2FAChallenge) {
		t.Fatalf("reusing consumed challenge: expected ErrInvalid2FAChallenge, got %v", err)
	}
}

func TestAuthService_PerUser2FALockoutVerifyEnableRateLimitAndAudit(t *testing.T) {
	ctx := context.Background()

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open(sqlite): %v", err)
	}
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	if err := config.RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}

	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)
	tokenRepo := repositories.NewAPITokenRepository(db)

	masterKey1 := makeTestMasterKey(0x51)
	cfg := &config.Config{
		JWT: config.JWTConfig{
			Secret:     "audit-and-2fa-lockout-test-secret-key-32bytes+",
			Expiration: "24h",
		},
		Storage: config.StorageConfig{
			EncryptionKeyBytes: masterKey1,
		},
	}

	audit := &mockAuditRecorder{}
	settingsSvc := NewSettingsService(settingsRepo, userRepo, cfg)
	authSvc := NewAuthService(userRepo, sessionRepo, settingsSvc, nil, cfg)
	authSvc.SetAuditRecorder(audit)

	tokenSvc, err := NewTokenService(tokenRepo, userRepo, masterKey1)
	if err != nil {
		t.Fatalf("NewTokenService: %v", err)
	}
	tokenSvc.SetAuditRecorder(audit)

	pwHash, err := appcrypto.HashPassword("StartPass!123")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	user := &models.User{
		Username: "dana",
		Email:    "dana@example.com",
		Password: pwHash,
		Role:     models.RoleAdmin,
		IsActive: true,
	}
	if err := userRepo.Create(user); err != nil {
		t.Fatalf("userRepo.Create: %v", err)
	}

	// 1. Failed password login emits auth.login.failed; successful login emits auth.login.
	if _, err := authSvc.Login(ctx, &models.LoginRequest{Email: user.Email, Password: "WrongPassword!"}, "UA", "10.0.0.1"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials, got %v", err)
	}
	if !audit.hasAction("auth.login.failed") {
		t.Fatalf("expected auth.login.failed audit event")
	}

	loginOK, err := authSvc.Login(ctx, &models.LoginRequest{Email: user.Email, Password: "StartPass!123"}, "UA", "10.0.0.1")
	if err != nil || loginOK.Token == "" {
		t.Fatalf("Login success: resp=%+v err=%v", loginOK, err)
	}
	if !audit.hasAction("auth.login") {
		t.Fatalf("expected auth.login audit event")
	}

	// 2. VerifyAndEnable2FA rate-limits after 5 invalid codes!
	secret, _, err := authSvc.Setup2FA(user.ID)
	if err != nil {
		t.Fatalf("Setup2FA: %v", err)
	}
	for i := 0; i < 4; i++ {
		if _, err := authSvc.VerifyAndEnable2FA(user.ID, "000000"); !errors.Is(err, ErrInvalid2FACode) {
			t.Fatalf("VerifyAndEnable2FA bad #%d: expected ErrInvalid2FACode, got %v", i+1, err)
		}
	}
	if _, err := authSvc.VerifyAndEnable2FA(user.ID, "000000"); !errors.Is(err, ErrTooMany2FAAttempts) {
		t.Fatalf("VerifyAndEnable2FA bad #5: expected ErrTooMany2FAAttempts, got %v", err)
	}
	validCode, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("totp.GenerateCode: %v", err)
	}
	if _, err := authSvc.VerifyAndEnable2FA(user.ID, validCode); !errors.Is(err, ErrTooMany2FAAttempts) {
		t.Fatalf("expected VerifyAndEnable2FA to stay locked even for valid code, got %v", err)
	}

	// Clear lockout and enable 2FA -> emits auth.2fa.enable.
	authSvc.clear2FAAttempts(ctx, twoFAEnableScope(user.ID))
	authSvc.clear2FAAttempts(ctx, twoFAUserScope(user.ID))
	backupCodes, err := authSvc.VerifyAndEnable2FA(user.ID, validCode)
	if err != nil || len(backupCodes) == 0 {
		t.Fatalf("VerifyAndEnable2FA after clear: err=%v", err)
	}
	if !audit.hasAction("auth.2fa.enable") {
		t.Fatalf("expected auth.2fa.enable audit event")
	}

	// 3. Per-user lockout across 5 DISTINCT challenge tokens (1 failed attempt per fresh challenge).
	for i := 0; i < 5; i++ {
		chResp, err := authSvc.Login(ctx, &models.LoginRequest{Email: user.Email, Password: "StartPass!123"}, "UA", "10.0.0.2")
		if err != nil || !chResp.Requires2FA {
			t.Fatalf("Login challenge %d: resp=%+v err=%v", i+1, chResp, err)
		}
		_, err = authSvc.CompleteLogin2FA(ctx, chResp.ChallengeToken, "999999", "UA", "10.0.0.2")
		if i < 4 {
			if !errors.Is(err, ErrInvalid2FACode) {
				t.Fatalf("distinct challenge #%d: expected ErrInvalid2FACode, got %v", i+1, err)
			}
		} else if !errors.Is(err, ErrTooMany2FAAttempts) {
			t.Fatalf("5th distinct challenge: expected ErrTooMany2FAAttempts, got %v", err)
		}
	}

	// 4. ChangePassword requires 2FA step-up when TOTPEnabled==true and emits auth.password.change;
	// Disable2FA emits auth.2fa.disable.
	claims, err := authSvc.ValidateSessionToken(ctx, loginOK.Token)
	if err != nil {
		t.Fatalf("ValidateSessionToken: %v", err)
	}
	falseVal := false
	actorCtx := WithAuditActor(ctx, AuditActor{UserID: user.ID, Username: user.Username, IP: "203.0.113.88"})
	// P2-1: ChangePassword shares the unified twoFAUserScope(user.ID) lockout from step 3,
	// so it must fast-fail with ErrTooMany2FAAttempts before running Argon2id while locked.
	if err := authSvc.ChangePassword(actorCtx, user.ID, claims.SessionID, &models.ChangePasswordRequest{
		CurrentPassword:     "StartPass!123",
		NewPassword:         "RotatedPass!789",
		RevokeOtherSessions: &falseVal,
	}); !errors.Is(err, ErrTooMany2FAAttempts) {
		t.Fatalf("ChangePassword while locked by unified twoFAUserScope: expected ErrTooMany2FAAttempts, got %v", err)
	}
	authSvc.clear2FAAttempts(ctx, twoFAUserScope(user.ID))
	if err := authSvc.ChangePassword(actorCtx, user.ID, claims.SessionID, &models.ChangePasswordRequest{
		CurrentPassword:     "StartPass!123",
		NewPassword:         "RotatedPass!789",
		RevokeOtherSessions: &falseVal,
	}); !errors.Is(err, Err2FARequired) {
		t.Fatalf("ChangePassword without 2FA code: expected Err2FARequired, got %v", err)
	}
	if err := authSvc.ChangePasswordWithOptions(actorCtx, user.ID, claims.SessionID, &models.ChangePasswordRequest{
		CurrentPassword:     "StartPass!123",
		NewPassword:         "RotatedPass!789",
		RevokeOtherSessions: &falseVal,
	}, ChangePasswordOptions{TOTPCode: backupCodes[1]}); err != nil {
		t.Fatalf("ChangePasswordWithOptions with backup code: %v", err)
	}
	if !audit.hasAction("auth.password.change") {
		t.Fatalf("expected auth.password.change audit event")
	}

	if err := authSvc.Disable2FAWithContext(actorCtx, user.ID, "RotatedPass!789", backupCodes[0]); err != nil {
		t.Fatalf("Disable2FAWithContext: %v", err)
	}
	if !audit.hasAction("auth.2fa.disable") {
		t.Fatalf("expected auth.2fa.disable audit event")
	}

	// 5. TokenService emits token.create & token.revoke with actor IP from context (SEC-28).
	createdTok, _, err := tokenSvc.CreateTokenWithContext(actorCtx, user.ID, models.CreateAPITokenRequest{
		Name:   "ci-bot",
		Scopes: []string{models.ScopeFilesRead},
	})
	if err != nil {
		t.Fatalf("CreateTokenWithContext: %v", err)
	}
	if err := tokenSvc.RevokeTokenWithContext(actorCtx, user.ID, createdTok.ID); err != nil {
		t.Fatalf("RevokeTokenWithContext: %v", err)
	}
	if !audit.hasAction("token.create") || !audit.hasAction("token.revoke") {
		t.Fatalf("expected token.create and token.revoke audit events")
	}
	audit.mu.Lock()
	var sawChangePassIP, sawDisable2FAIP, sawTokenCreateIP, sawTokenRevokeIP bool
	for _, ev := range audit.events {
		switch ev.Action {
		case "auth.password.change":
			sawChangePassIP = ev.IP == "203.0.113.88"
		case "auth.2fa.disable":
			sawDisable2FAIP = ev.IP == "203.0.113.88"
		case "token.create":
			sawTokenCreateIP = ev.IP == "203.0.113.88"
		case "token.revoke":
			sawTokenRevokeIP = ev.IP == "203.0.113.88"
		}
	}
	audit.mu.Unlock()
	if !sawChangePassIP || !sawDisable2FAIP || !sawTokenCreateIP || !sawTokenRevokeIP {
		t.Fatalf("expected audit IP 203.0.113.88 on password/2fa/token events, got change=%v disable=%v create=%v revoke=%v",
			sawChangePassIP, sawDisable2FAIP, sawTokenCreateIP, sawTokenRevokeIP)
	}

	// 6. CryptoService emits admin.kek.rotate on KEK rotation.
	backend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	keyStore := newMemEncryptionKeyStore()
	settingsStore := newMemCryptoSettingsStore()
	dataStore := newMemManifestDataStore()
	cryptoSvc := NewCryptoServiceWithStores(keyStore, settingsStore, dataStore, backend)
	cryptoSvc.SetAuditRecorder(audit)
	if _, _, err := cryptoSvc.BootstrapKeyRing(ctx, masterKey1, nil); err != nil {
		t.Fatalf("BootstrapKeyRing(v1): %v", err)
	}
	if _, err := cryptoSvc.RotateActiveKEK(WithAuditActor(ctx, AuditActor{
		UserID:   user.ID,
		Username: user.Username,
		IP:       "10.0.0.1",
	})); err != nil {
		t.Fatalf("RotateActiveKEK: %v", err)
	}
	if !audit.hasAction("admin.kek.rotate") {
		t.Fatalf("expected admin.kek.rotate audit event")
	}
}

func TestAuthService_Sec26OversizedPasswordSec30AtomicBackupCASAndSec66Defaults(t *testing.T) {
	ctx := context.Background()

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open(sqlite): %v", err)
	}
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	if err := config.RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}

	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)
	masterKey := makeTestMasterKey(0x99)
	cfg := &config.Config{
		JWT: config.JWTConfig{
			Secret:     "sec26-sec30-sec66-auth-test-secret-32-bytes!",
			Expiration: "24h",
		},
		Storage: config.StorageConfig{
			EncryptionKeyBytes: masterKey,
		},
	}
	settingsSvc := NewSettingsService(settingsRepo, userRepo, cfg)
	authSvc := NewAuthService(userRepo, sessionRepo, settingsSvc, nil, cfg)

	pwHash, err := appcrypto.HashPassword("ValidPass!2026")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	user := &models.User{
		Username: "eve",
		Email:    "eve@example.com",
		Password: pwHash,
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := userRepo.Create(user); err != nil {
		t.Fatalf("userRepo.Create: %v", err)
	}

	// 1. SEC-26: >1024-byte password rejects uniformly BEFORE DB/Argon2id for both existing and nonexistent users.
	hugePass := strings.Repeat("A", appcrypto.MaxPasswordBytes+1)
	startExisting := time.Now()
	_, errExisting := authSvc.Login(ctx, &models.LoginRequest{Email: user.Email, Password: hugePass}, "UA", "127.0.0.1")
	elapsedExisting := time.Since(startExisting)

	startMissing := time.Now()
	_, errMissing := authSvc.Login(ctx, &models.LoginRequest{Email: "nobody@example.com", Password: hugePass}, "UA", "127.0.0.1")
	elapsedMissing := time.Since(startMissing)

	if !errors.Is(errExisting, ErrInvalidCredentials) || !errors.Is(errMissing, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials for oversized passwords, got existing=%v missing=%v", errExisting, errMissing)
	}
	// Both must be sub-50ms (no Argon2id ran for either path!).
	if elapsedExisting > 50*time.Millisecond || elapsedMissing > 50*time.Millisecond {
		t.Fatalf("oversized password ran slow hash: existing=%v missing=%v", elapsedExisting, elapsedMissing)
	}

	// 2. SEC-66: ChangePassword with omitted RevokeOtherSessions (nil) defaults to revoking other sessions!
	_, tok1, err := authSvc.IssueSessionForUser(user, "Session1", "10.0.0.1")
	if err != nil {
		t.Fatalf("IssueSessionForUser(#1): %v", err)
	}
	_, tok2, err := authSvc.IssueSessionForUser(user, "Session2", "10.0.0.2")
	if err != nil {
		t.Fatalf("IssueSessionForUser(#2): %v", err)
	}
	c1, _ := authSvc.ValidateSessionToken(ctx, tok1)
	if err := authSvc.ChangePassword(ctx, user.ID, c1.SessionID, &models.ChangePasswordRequest{
		CurrentPassword: "ValidPass!2026",
		NewPassword:     "NewValidPass!2026",
		// RevokeOtherSessions intentionally nil -> must default to true!
	}); err != nil {
		t.Fatalf("ChangePassword(default revoke): %v", err)
	}
	if _, err := authSvc.ValidateSessionToken(ctx, tok1); err != nil {
		t.Fatalf("current session must remain active, got %v", err)
	}
	if _, err := authSvc.ValidateSessionToken(ctx, tok2); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("other session must be revoked when RevokeOtherSessions is omitted, got %v", err)
	}

	// 3. SEC-30: Concurrent parallel login attempts using the SAME one-time backup code
	// across distinct 2FA challenges MUST allow strictly ONE login to succeed!
	secret, _, err := authSvc.Setup2FA(user.ID)
	if err != nil {
		t.Fatalf("Setup2FA: %v", err)
	}
	totpCode, _ := totp.GenerateCode(secret, time.Now())
	backupCodes, err := authSvc.VerifyAndEnable2FA(user.ID, totpCode)
	if err != nil {
		t.Fatalf("VerifyAndEnable2FA: %v", err)
	}

	const parallel = 8
	challenges := make([]string, parallel)
	for i := 0; i < parallel; i++ {
		chResp, err := authSvc.Login(ctx, &models.LoginRequest{
			Email:    user.Email,
			Password: "NewValidPass!2026",
		}, "RaceUA", "10.0.0.9")
		if err != nil || !chResp.Requires2FA {
			t.Fatalf("Login(challenge %d): resp=%+v err=%v", i, chResp, err)
		}
		challenges[i] = chResp.ChallengeToken
	}

	startCh := make(chan struct{})
	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		successes int
	)
	for i := 0; i < parallel; i++ {
		wg.Add(1)
		go func(ch string) {
			defer wg.Done()
			<-startCh
			resp, err := authSvc.CompleteLogin2FA(ctx, ch, backupCodes[0], "RaceUA", "10.0.0.9")
			if err == nil && resp != nil && resp.Token != "" {
				mu.Lock()
				successes++
				mu.Unlock()
			}
		}(challenges[i])
	}
	close(startCh)
	wg.Wait()

	if successes != 1 {
		t.Fatalf("concurrent backup code double-spend: expected strictly 1 success, got %d", successes)
	}

	// 4. SEC-30: localAttempts map is strictly bounded and evicts expired/oldest entries.
	origLimit := localAuthMapLimit
	localAuthMapLimit = 32
	defer func() { localAuthMapLimit = origLimit }()

	for i := 0; i < 100; i++ {
		_ = authSvc.record2FAFailureWithTTL(ctx, fmt.Sprintf("spray-scope-%d", i), time.Minute)
	}
	authSvc.attemptsMu.Lock()
	gotLen := len(authSvc.localAttempts)
	authSvc.attemptsMu.Unlock()
	if gotLen > 32 {
		t.Fatalf("localAttempts exceeded configured bound 32: got %d", gotLen)
	}
}

type mockTokenRevoker struct {
	mu      sync.Mutex
	revoked []uint
}

func (m *mockTokenRevoker) RevokeAllForUser(userID uint) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.revoked = append(m.revoked, userID)
	return nil
}

func (m *mockTokenRevoker) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.revoked)
}

func TestAuthRegister_NoFirstAdminElevationAndUniformConflict(t *testing.T) {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open("file:auth_reg_p16?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	if err := db.AutoMigrate(&models.User{}, &models.Session{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}

	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	cfg := &config.Config{
		JWT: config.JWTConfig{
			Secret:     "test-jwt-secret-register-p16",
			Expiration: "24h",
		},
		Auth: config.AuthConfig{
			DisableRegistration: false,
		},
		Storage: config.StorageConfig{
			EncryptionKeyBytes: makeTestMasterKey(0x61),
		},
	}
	authSvc := NewAuthService(userRepo, sessionRepo, nil, nil, cfg)

	// P1-6: First registrant on an empty database MUST receive RoleUser (never RoleAdmin).
	resp, err := authSvc.Register(ctx, &models.RegisterRequest{
		Username: "firstuser",
		Email:    "first@example.com",
		Password: "StrongPassword!2026",
	}, "TestUA", "127.0.0.1")
	if err != nil {
		t.Fatalf("Register(first): %v", err)
	}
	if resp.User.Role != models.RoleUser {
		t.Fatalf("expected first registrant to have RoleUser (never implicit RoleAdmin), got %q", resp.User.Role)
	}

	// Duplicate email and duplicate username MUST return the exact same ErrAccountAlreadyExists error.
	_, errDupEmail := authSvc.Register(ctx, &models.RegisterRequest{
		Username: "differentuser",
		Email:    "FIRST@example.com",
		Password: "StrongPassword!2026",
	}, "TestUA", "127.0.0.1")
	if !errors.Is(errDupEmail, ErrAccountAlreadyExists) {
		t.Fatalf("expected ErrAccountAlreadyExists on duplicate email, got %v", errDupEmail)
	}

	_, errDupUser := authSvc.Register(ctx, &models.RegisterRequest{
		Username: "firstuser",
		Email:    "other@example.com",
		Password: "StrongPassword!2026",
	}, "TestUA", "127.0.0.1")
	if !errors.Is(errDupUser, ErrAccountAlreadyExists) {
		t.Fatalf("expected ErrAccountAlreadyExists on duplicate username, got %v", errDupUser)
	}
	if errDupEmail.Error() != errDupUser.Error() {
		t.Fatalf("duplicate email and username errors must be indistinguishable: %q vs %q", errDupEmail.Error(), errDupUser.Error())
	}
}

func TestAuthChangePasswordWithOptions_PATRevocationAndMandatory2FA(t *testing.T) {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open("file:auth_changepw_opts?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	if err := db.AutoMigrate(&models.User{}, &models.Session{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}

	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	cfg := &config.Config{
		JWT: config.JWTConfig{
			Secret:     "test-jwt-secret-changepw-opts",
			Expiration: "24h",
		},
		Storage: config.StorageConfig{
			EncryptionKeyBytes: makeTestMasterKey(0x62),
		},
	}
	authSvc := NewAuthService(userRepo, sessionRepo, nil, nil, cfg)
	revoker := &mockTokenRevoker{}
	authSvc.SetAPITokenRevoker(revoker)

	pwHash, err := appcrypto.HashPassword("InitialPass!2026")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	user := &models.User{
		Username: "pwuser",
		Email:    "pwuser@example.com",
		Password: pwHash,
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := userRepo.Create(user); err != nil {
		t.Fatalf("userRepo.Create: %v", err)
	}

	// Enable 2FA so mandatory step-up is enforced on password change.
	secret, _, err := authSvc.Setup2FA(user.ID)
	if err != nil {
		t.Fatalf("Setup2FA: %v", err)
	}
	validCode, err := totp.GenerateCode(secret, time.Now().Add(-30*time.Second))
	if err != nil {
		t.Fatalf("totp.GenerateCode: %v", err)
	}
	backupCodes, err := authSvc.VerifyAndEnable2FA(user.ID, validCode)
	if err != nil || len(backupCodes) < 2 {
		t.Fatalf("VerifyAndEnable2FA: err=%v codes=%d", err, len(backupCodes))
	}

	_, tok1, err := authSvc.IssueSessionForUser(user, "S1", "10.0.0.1")
	if err != nil {
		t.Fatalf("IssueSessionForUser(1): %v", err)
	}
	_, tok2, err := authSvc.IssueSessionForUser(user, "S2", "10.0.0.2")
	if err != nil {
		t.Fatalf("IssueSessionForUser(2): %v", err)
	}
	c1, _ := authSvc.ValidateSessionToken(ctx, tok1)

	// 1. Omitting totp_code when 2FA is enabled MUST fail with Err2FARequired and NOT revoke PATs/sessions.
	if err := authSvc.ChangePassword(ctx, user.ID, c1.SessionID, &models.ChangePasswordRequest{
		CurrentPassword: "InitialPass!2026",
		NewPassword:     "SecondPass!2026",
	}); !errors.Is(err, Err2FARequired) {
		t.Fatalf("ChangePassword without totp_code: expected Err2FARequired, got %v", err)
	}
	if revoker.count() != 0 {
		t.Fatalf("expected 0 PAT revocations on rejected missing-2FA password change, got %d", revoker.count())
	}
	if _, err := authSvc.ValidateSessionToken(ctx, tok2); err != nil {
		t.Fatalf("other session should still be valid after rejected password change: %v", err)
	}

	// 2. Providing an invalid TOTP code when 2FA is enabled MUST be rejected.
	if err := authSvc.ChangePasswordWithOptions(ctx, user.ID, c1.SessionID, &models.ChangePasswordRequest{
		CurrentPassword: "InitialPass!2026",
		NewPassword:     "SecondPass!2026",
	}, ChangePasswordOptions{TOTPCode: "000000"}); !errors.Is(err, ErrInvalid2FACode) {
		t.Fatalf("expected ErrInvalid2FACode for wrong TOTP code, got %v", err)
	}

	// 3. Valid live TOTP code (distinct 30s step from setup) succeeds and revokes other sessions & PATs by default.
	liveCode, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("totp.GenerateCode: %v", err)
	}
	if liveCode == validCode {
		liveCode, err = totp.GenerateCode(secret, time.Now().Add(30*time.Second))
		if err != nil {
			t.Fatalf("totp.GenerateCode(+30s): %v", err)
		}
	}
	if err := authSvc.ChangePasswordWithOptions(ctx, user.ID, c1.SessionID, &models.ChangePasswordRequest{
		CurrentPassword: "InitialPass!2026",
		NewPassword:     "SecondPass!2026",
	}, ChangePasswordOptions{TOTPCode: liveCode}); err != nil {
		t.Fatalf("ChangePasswordWithOptions(valid TOTP): %v", err)
	}
	if revoker.count() != 1 {
		t.Fatalf("expected 1 PAT revocation call by default, got %d", revoker.count())
	}
	if _, err := authSvc.ValidateSessionToken(ctx, tok2); err == nil {
		t.Fatalf("expected other session tok2 to be revoked by default after password change")
	}
	if _, err := authSvc.ValidateSessionToken(ctx, tok1); err != nil {
		t.Fatalf("expected current session tok1 to remain valid: %v", err)
	}

	// 4. Valid backup code with explicit RevokeAPITokens=false succeeds, consumes the backup
	// code atomically, and skips PAT revocation.
	keepPATs := false
	if err := authSvc.ChangePasswordWithOptions(ctx, user.ID, c1.SessionID, &models.ChangePasswordRequest{
		CurrentPassword: "SecondPass!2026",
		NewPassword:     "ThirdPass!2026",
	}, ChangePasswordOptions{TOTPCode: backupCodes[0], RevokeAPITokens: &keepPATs}); err != nil {
		t.Fatalf("ChangePasswordWithOptions(backup code, keepPATs=false): %v", err)
	}
	if revoker.count() != 1 {
		t.Fatalf("expected PAT revocation count to stay 1 when revoke_api_tokens=false, got %d", revoker.count())
	}

	// 5. Reusing the consumed backup code MUST fail with ErrInvalid2FACode.
	if err := authSvc.ChangePasswordWithOptions(ctx, user.ID, c1.SessionID, &models.ChangePasswordRequest{
		CurrentPassword: "ThirdPass!2026",
		NewPassword:     "FourthPass!2026",
	}, ChangePasswordOptions{TOTPCode: backupCodes[0]}); !errors.Is(err, ErrInvalid2FACode) {
		t.Fatalf("reusing consumed backup code: expected ErrInvalid2FACode, got %v", err)
	}
}

func TestAuthService_ChangePasswordLockoutAndUnifiedDisable2FA(t *testing.T) {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open("file:auth_v29_lockout_parity?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	if err := db.AutoMigrate(&models.User{}, &models.Session{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}

	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	cfg := &config.Config{
		JWT: config.JWTConfig{
			Secret:     "test-jwt-secret-v29-lockout-parity",
			Expiration: "24h",
		},
		Storage: config.StorageConfig{
			EncryptionKeyBytes: makeTestMasterKey(0x63),
		},
	}
	authSvc := NewAuthService(userRepo, sessionRepo, nil, nil, cfg)

	pwHash, err := appcrypto.HashPassword("StartPass!2026")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	u1 := &models.User{
		Username: "pwlock_user",
		Email:    "pwlock_user@example.com",
		Password: pwHash,
		Role:     models.RoleUser,
		IsActive: true,
	}
	u2 := &models.User{
		Username: "other_user",
		Email:    "other_user@example.com",
		Password: pwHash,
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := userRepo.Create(u1); err != nil {
		t.Fatalf("create u1: %v", err)
	}
	if err := userRepo.Create(u2); err != nil {
		t.Fatalf("create u2: %v", err)
	}

	_, tok1, err := authSvc.IssueSessionForUser(u1, "UA", "10.0.0.1")
	if err != nil {
		t.Fatalf("IssueSessionForUser(u1): %v", err)
	}
	c1, _ := authSvc.ValidateSessionToken(ctx, tok1)

	_, tok2, err := authSvc.IssueSessionForUser(u2, "UA", "10.0.0.2")
	if err != nil {
		t.Fatalf("IssueSessionForUser(u2): %v", err)
	}
	c2, _ := authSvc.ValidateSessionToken(ctx, tok2)

	// 1. Even with 2FA disabled, 5 wrong CurrentPassword attempts on u1 trigger per-user lockout,
	// without affecting u2!
	for i := 0; i < 4; i++ {
		if err := authSvc.ChangePassword(ctx, u1.ID, c1.SessionID, &models.ChangePasswordRequest{
			CurrentPassword: "WrongPassword!",
			NewPassword:     "NewPass!2026",
		}); !errors.Is(err, ErrInvalidPassword) {
			t.Fatalf("u1 wrong attempt %d: expected ErrInvalidPassword, got %v", i+1, err)
		}
	}
	if err := authSvc.ChangePassword(ctx, u1.ID, c1.SessionID, &models.ChangePasswordRequest{
		CurrentPassword: "WrongPassword!",
		NewPassword:     "NewPass!2026",
	}); !errors.Is(err, ErrTooMany2FAAttempts) {
		t.Fatalf("u1 5th wrong attempt: expected ErrTooMany2FAAttempts, got %v", err)
	}
	if err := authSvc.ChangePassword(ctx, u1.ID, c1.SessionID, &models.ChangePasswordRequest{
		CurrentPassword: "StartPass!2026",
		NewPassword:     "NewPass!2026",
	}); !errors.Is(err, ErrTooMany2FAAttempts) {
		t.Fatalf("u1 valid password while locked: expected ErrTooMany2FAAttempts, got %v", err)
	}

	// u2 remains unaffected and can change password cleanly.
	if err := authSvc.ChangePassword(ctx, u2.ID, c2.SessionID, &models.ChangePasswordRequest{
		CurrentPassword: "StartPass!2026",
		NewPassword:     "OtherNewPass!2026",
	}); err != nil {
		t.Fatalf("u2 ChangePassword should not be affected by u1 lockout: %v", err)
	}

	// 2. Unified Disable2FA / ChangePassword 2FA lockout scope on u2:
	secret, _, err := authSvc.Setup2FA(u2.ID)
	if err != nil {
		t.Fatalf("Setup2FA(u2): %v", err)
	}
	initCode, err := totp.GenerateCode(secret, time.Now().Add(-30*time.Second))
	if err != nil {
		t.Fatalf("totp.GenerateCode: %v", err)
	}
	backupCodes, err := authSvc.VerifyAndEnable2FA(u2.ID, initCode)
	if err != nil || len(backupCodes) == 0 {
		t.Fatalf("VerifyAndEnable2FA(u2): err=%v", err)
	}

	// 2 bad 2FA attempts via ChangePassword + 3 bad 2FA attempts via Disable2FA = 5 -> locked out on shared twoFAUserScope!
	for i := 0; i < 2; i++ {
		if err := authSvc.ChangePasswordWithOptions(ctx, u2.ID, c2.SessionID, &models.ChangePasswordRequest{
			CurrentPassword: "OtherNewPass!2026",
			NewPassword:     "FinalPass!2026",
		}, ChangePasswordOptions{TOTPCode: "000000"}); !errors.Is(err, ErrInvalid2FACode) {
			t.Fatalf("u2 ChangePassword bad 2FA #%d: expected ErrInvalid2FACode, got %v", i+1, err)
		}
	}
	for i := 0; i < 2; i++ {
		if err := authSvc.Disable2FAWithContext(ctx, u2.ID, "OtherNewPass!2026", "000000"); !errors.Is(err, ErrInvalid2FACode) {
			t.Fatalf("u2 Disable2FA bad 2FA #%d: expected ErrInvalid2FACode, got %v", i+1, err)
		}
	}
	if err := authSvc.Disable2FAWithContext(ctx, u2.ID, "OtherNewPass!2026", "000000"); !errors.Is(err, ErrTooMany2FAAttempts) {
		t.Fatalf("u2 5th combined 2FA failure via Disable2FA: expected ErrTooMany2FAAttempts, got %v", err)
	}
	// Even ChangePassword with a valid backup code is now blocked by the shared twoFAUserScope!
	if err := authSvc.ChangePasswordWithOptions(ctx, u2.ID, c2.SessionID, &models.ChangePasswordRequest{
		CurrentPassword: "OtherNewPass!2026",
		NewPassword:     "FinalPass!2026",
	}, ChangePasswordOptions{TOTPCode: backupCodes[0]}); !errors.Is(err, ErrTooMany2FAAttempts) {
		t.Fatalf("u2 ChangePassword during unified 2FA lockout: expected ErrTooMany2FAAttempts, got %v", err)
	}
}

type interceptingAuthUserStore struct {
	inner             *repositories.UserRepository
	mu                sync.Mutex
	fullUpdateCalls   int
	columnUpdateCalls int
	onFindByEmail     func(u *models.User)
	onFindByID        func(callNum int, u *models.User)
	findByIDCalls     int
}

func (s *interceptingAuthUserStore) FindByEmail(email string) (*models.User, error) {
	u, err := s.inner.FindByEmail(email)
	if err == nil && u != nil && s.onFindByEmail != nil {
		s.onFindByEmail(u)
	}
	return u, err
}

func (s *interceptingAuthUserStore) FindByUsername(username string) (*models.User, error) {
	return s.inner.FindByUsername(username)
}

func (s *interceptingAuthUserStore) FindByID(id uint) (*models.User, error) {
	u, err := s.inner.FindByID(id)
	if err == nil && u != nil {
		s.mu.Lock()
		s.findByIDCalls++
		n := s.findByIDCalls
		fn := s.onFindByID
		s.mu.Unlock()
		if fn != nil {
			fn(n, u)
		}
	}
	return u, err
}

func (s *interceptingAuthUserStore) Create(user *models.User) error {
	return s.inner.Create(user)
}

func (s *interceptingAuthUserStore) Update(user *models.User) error {
	s.mu.Lock()
	s.fullUpdateCalls++
	s.mu.Unlock()
	return s.inner.Update(user)
}

func (s *interceptingAuthUserStore) UpdateColumns(userID uint, fields map[string]any) error {
	s.mu.Lock()
	s.columnUpdateCalls++
	s.mu.Unlock()
	return s.inner.UpdateColumns(userID, fields)
}

func (s *interceptingAuthUserStore) CompareAndSwapBackupCodes(userID uint, expectedCurrent, updated string) (bool, error) {
	return s.inner.CompareAndSwapBackupCodes(userID, expectedCurrent, updated)
}

func TestAuthService_TargetedColumnUpdatesPreventLostUpdates(t *testing.T) {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	if err := config.RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}

	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	cfg := &config.Config{
		JWT: config.JWTConfig{
			Secret:     strings.Repeat("z", 48),
			Expiration: "24h",
		},
		Storage: config.StorageConfig{
			EncryptionKeyBytes: makeTestMasterKey(0x61),
		},
	}

	// 1. Login transparent bcrypt -> Argon2id upgrade MUST NOT clobber concurrent role,
	//    is_active, storage_limit, or backup_codes updates occurring while password verification/hashing runs.
	bcryptBytes, err := bcrypt.GenerateFromPassword([]byte("LegacyPass!2026"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt.GenerateFromPassword: %v", err)
	}
	loginUser := &models.User{
		Username:         "legacy_login",
		Email:            "legacy_login@example.com",
		Password:         string(bcryptBytes),
		HasLocalPassword: true,
		Role:             models.RoleUser,
		IsActive:         true,
		StorageLimit:     1000,
		BackupCodes:      `["initial"]`,
	}
	if err := userRepo.Create(loginUser); err != nil {
		t.Fatalf("create loginUser: %v", err)
	}

	loginStore := &interceptingAuthUserStore{
		inner: userRepo,
		onFindByEmail: func(u *models.User) {
			// Simulate concurrent admin mutation right after Login reads the user row
			// and before bcrypt verify + Argon2id rehash completes.
			if err := userRepo.UpdateColumns(u.ID, map[string]any{
				"role":          models.RoleAdmin,
				"is_active":     false,
				"storage_limit": int64(555555),
				"backup_codes":  `["concurrent_edit"]`,
			}); err != nil {
				t.Errorf("concurrent admin UpdateColumns during Login: %v", err)
			}
		},
	}
	authLogin := newAuthServiceWithStore(loginStore, sessionRepo, nil, nil, cfg)
	if _, err := authLogin.Login(ctx, &models.LoginRequest{
		Email:    loginUser.Email,
		Password: "LegacyPass!2026",
	}, "TestUA", "127.0.0.1"); err != nil {
		t.Fatalf("Login(legacy bcrypt): %v", err)
	}

	afterLogin, err := userRepo.FindByID(loginUser.ID)
	if err != nil || afterLogin == nil {
		t.Fatalf("FindByID(loginUser): got=%v err=%v", afterLogin, err)
	}
	if !strings.HasPrefix(afterLogin.Password, "$argon2id$") {
		t.Fatalf("expected legacy bcrypt hash transparently upgraded to argon2id, got %q", afterLogin.Password)
	}
	if afterLogin.Role != models.RoleAdmin || afterLogin.IsActive != false || afterLogin.StorageLimit != 555555 || afterLogin.BackupCodes != `["concurrent_edit"]` {
		t.Fatalf("Login rehash clobbered concurrent DB edits: role=%q is_active=%v storage_limit=%d backup_codes=%q",
			afterLogin.Role, afterLogin.IsActive, afterLogin.StorageLimit, afterLogin.BackupCodes)
	}
	if loginStore.fullUpdateCalls != 0 || loginStore.columnUpdateCalls != 1 {
		t.Fatalf("expected 0 full Update calls and 1 UpdateColumns call during Login rehash, got full=%d cols=%d",
			loginStore.fullUpdateCalls, loginStore.columnUpdateCalls)
	}

	// 2. ChangePassword MUST NOT clobber concurrent role, is_active, storage_limit, or backup_codes
	//    updates occurring during slow Argon2id hashing of the new password.
	pwHash, err := appcrypto.HashPassword("StartPass!2026")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	pwUser := &models.User{
		Username:         "pw_race_user",
		Email:            "pw_race@example.com",
		Password:         pwHash,
		HasLocalPassword: true,
		Role:             models.RoleUser,
		IsActive:         true,
		StorageLimit:     2000,
		BackupCodes:      `["b1","b2"]`,
	}
	if err := userRepo.Create(pwUser); err != nil {
		t.Fatalf("create pwUser: %v", err)
	}

	changeStore := &interceptingAuthUserStore{
		inner: userRepo,
		onFindByID: func(callNum int, u *models.User) {
			// Call #1 is inside VerifyStepUpSessionContext; call #2 is the reload right before
			// Argon2id hashes req.NewPassword. Mutate DB concurrently on call #2.
			if callNum == 2 {
				if err := userRepo.UpdateColumns(u.ID, map[string]any{
					"role":          models.RoleAdmin,
					"is_active":     false,
					"storage_limit": int64(888888),
					"backup_codes":  `["b2"]`,
				}); err != nil {
					t.Errorf("concurrent admin UpdateColumns during ChangePassword: %v", err)
				}
			}
		},
	}
	authChange := newAuthServiceWithStore(changeStore, sessionRepo, nil, nil, cfg)
	if err := authChange.ChangePassword(ctx, pwUser.ID, uuid.Nil, &models.ChangePasswordRequest{
		CurrentPassword: "StartPass!2026",
		NewPassword:     "BrandNewPass!2026",
	}); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}

	afterChange, err := userRepo.FindByID(pwUser.ID)
	if err != nil || afterChange == nil {
		t.Fatalf("FindByID(pwUser): got=%v err=%v", afterChange, err)
	}
	if ok, _, err := appcrypto.VerifyPassword(afterChange.Password, "BrandNewPass!2026"); err != nil || !ok {
		t.Fatalf("new password failed verification after ChangePassword: ok=%v err=%v", ok, err)
	}
	if !afterChange.HasLocalPassword {
		t.Fatalf("expected HasLocalPassword=true after ChangePassword")
	}
	if afterChange.Role != models.RoleAdmin || afterChange.IsActive != false || afterChange.StorageLimit != 888888 || afterChange.BackupCodes != `["b2"]` {
		t.Fatalf("ChangePassword clobbered concurrent DB edits: role=%q is_active=%v storage_limit=%d backup_codes=%q",
			afterChange.Role, afterChange.IsActive, afterChange.StorageLimit, afterChange.BackupCodes)
	}
	if changeStore.fullUpdateCalls != 0 || changeStore.columnUpdateCalls != 1 {
		t.Fatalf("expected 0 full Update calls and 1 UpdateColumns call during ChangePassword, got full=%d cols=%d",
			changeStore.fullUpdateCalls, changeStore.columnUpdateCalls)
	}

	// 3. Setup2FA, VerifyAndEnable2FA, and Disable2FA MUST also use targeted UpdateColumns
	//    and never clobber concurrent role/storage_limit edits.
	twoFAUser := &models.User{
		Username:         "tfa_race_user",
		Email:            "tfa_race@example.com",
		Password:         pwHash,
		HasLocalPassword: true,
		Role:             models.RoleUser,
		IsActive:         true,
		StorageLimit:     100,
	}
	if err := userRepo.Create(twoFAUser); err != nil {
		t.Fatalf("create twoFAUser: %v", err)
	}

	var nextConcurrentLimit int64 = 100
	tfaStore := &interceptingAuthUserStore{
		inner: userRepo,
		onFindByID: func(_ int, u *models.User) {
			nextConcurrentLimit += 500
			_ = userRepo.UpdateColumns(u.ID, map[string]any{
				"storage_limit": nextConcurrentLimit,
				"role":          models.RoleAdmin,
			})
		},
	}
	authTFA := newAuthServiceWithStore(tfaStore, sessionRepo, nil, nil, cfg)
	secret, _, err := authTFA.Setup2FA(twoFAUser.ID)
	if err != nil {
		t.Fatalf("Setup2FA: %v", err)
	}
	gotAfterSetup, _ := userRepo.FindByID(twoFAUser.ID)
	if gotAfterSetup.Role != models.RoleAdmin || gotAfterSetup.StorageLimit != nextConcurrentLimit || gotAfterSetup.TOTPSecret == "" {
		t.Fatalf("Setup2FA clobbered concurrent edits: %+v (want limit=%d)", gotAfterSetup, nextConcurrentLimit)
	}

	code1, err := totp.GenerateCode(secret, time.Now().Add(-30*time.Second))
	if err != nil {
		t.Fatalf("totp.GenerateCode(1): %v", err)
	}
	backupCodes, err := authTFA.VerifyAndEnable2FA(twoFAUser.ID, code1)
	if err != nil || len(backupCodes) == 0 {
		t.Fatalf("VerifyAndEnable2FA: err=%v", err)
	}
	gotAfterEnable, _ := userRepo.FindByID(twoFAUser.ID)
	if gotAfterEnable.Role != models.RoleAdmin || gotAfterEnable.StorageLimit != nextConcurrentLimit || !gotAfterEnable.TOTPEnabled {
		t.Fatalf("VerifyAndEnable2FA clobbered concurrent edits: %+v (want limit=%d)", gotAfterEnable, nextConcurrentLimit)
	}

	if err := authTFA.Disable2FA(twoFAUser.ID, "StartPass!2026", backupCodes[0]); err != nil {
		t.Fatalf("Disable2FA: %v", err)
	}
	gotAfterDisable, _ := userRepo.FindByID(twoFAUser.ID)
	if gotAfterDisable.Role != models.RoleAdmin || gotAfterDisable.StorageLimit != nextConcurrentLimit || gotAfterDisable.TOTPEnabled || gotAfterDisable.TOTPSecret != "" || gotAfterDisable.BackupCodes != "" {
		t.Fatalf("Disable2FA clobbered concurrent edits or failed to clear 2FA: %+v (want limit=%d)", gotAfterDisable, nextConcurrentLimit)
	}
	if tfaStore.fullUpdateCalls != 0 {
		t.Fatalf("expected 0 full Update calls across 2FA lifecycle, got %d", tfaStore.fullUpdateCalls)
	}
}

func TestAuthRegister_RejectsInvalidAndCaseCollidingUsernames(t *testing.T) {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open("file:auth_reg_username_policy?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	if err := db.AutoMigrate(&models.User{}, &models.Session{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}

	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	cfg := &config.Config{
		JWT:  config.JWTConfig{Secret: "test-jwt-secret-uname-policy", Expiration: "24h"},
		Auth: config.AuthConfig{DisableRegistration: false},
		Storage: config.StorageConfig{
			EncryptionKeyBytes: makeTestMasterKey(0x63),
		},
	}
	authSvc := NewAuthService(userRepo, sessionRepo, nil, nil, cfg)

	badUsernames := []string{
		"admin@corp.com",
		"_versions",
		"_trash",
		"_0x40",
		"a/b",
		"a:b",
		"CON",
		"con.txt",
		"alice.",
		"al..ice",
	}
	for i, bad := range badUsernames {
		_, err := authSvc.Register(ctx, &models.RegisterRequest{
			Username: bad,
			Email:    fmt.Sprintf("bad%d@example.com", i),
			Password: "StrongPassword!2026",
		}, "TestUA", "127.0.0.1")
		if !errors.Is(err, ErrInvalidUsername) {
			t.Fatalf("Register(%q): expected ErrInvalidUsername, got %v", bad, err)
		}
	}

	if _, err := authSvc.Register(ctx, &models.RegisterRequest{
		Username: "admin",
		Email:    "admin@example.com",
		Password: "StrongPassword!2026",
	}, "TestUA", "127.0.0.1"); err != nil {
		t.Fatalf("Register(admin): %v", err)
	}

	if _, err := authSvc.Register(ctx, &models.RegisterRequest{
		Username: "Admin",
		Email:    "other-admin@example.com",
		Password: "StrongPassword!2026",
	}, "TestUA", "127.0.0.1"); !errors.Is(err, ErrAccountAlreadyExists) {
		t.Fatalf("Register(Admin): expected ErrAccountAlreadyExists on case collision, got %v", err)
	}
}

func TestTruncateString_UTF8RuneSafe(t *testing.T) {
	if got := truncateString("abc", 0); got != "" {
		t.Fatalf("truncateString(0) = %q, want empty", got)
	}
	// Multi-byte Cyrillic + emoji (2-byte + 4-byte runes) must never split mid-rune.
	input := "Привет🚀Мир"
	for limit := 0; limit <= len(input)+2; limit++ {
		out := truncateString(input, limit)
		if len(out) > limit {
			t.Fatalf("truncateString(limit=%d) len=%d > limit", limit, len(out))
		}
		if !utf8.ValidString(out) {
			t.Fatalf("truncateString(limit=%d) produced invalid UTF-8: %x", limit, []byte(out))
		}
	}
	// "Привет" is 12 bytes, "🚀" is 4 bytes -> limit 14 must stop cleanly at "Привет".
	if got := truncateString(input, 14); got != "Привет" {
		t.Fatalf("truncateString(14) = %q, want %q", got, "Привет")
	}
}

