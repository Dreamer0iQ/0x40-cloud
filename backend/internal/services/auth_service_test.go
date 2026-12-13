package services

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	appcrypto "github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/glebarez/sqlite"
	"github.com/pquerna/otp/totp"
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

func (m *memAuthUserStore) CreateWithFirstAdminRole(user *models.User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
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

func TestDisable2FA_ConsumesBackupCodeAndRateLimits(t *testing.T) {
	masterKey := makeTestMasterKey(0x33)
	pwHash, err := appcrypto.HashPassword("StrongPass!123")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}

	userStore := newMemAuthUserStore(&models.User{
		ID:       1,
		Username: "alice",
		Email:    "alice@example.com",
		Password: pwHash,
		Role:     models.RoleUser,
		IsActive: true,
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
	authSvc.clear2FAAttempts(context.Background(), "disable:1")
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
		ID:       1,
		Username: "bob",
		Email:    "bob@example.com",
		Password: pwHash,
		Role:     models.RoleUser,
		IsActive: true,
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

	// Fresh challenge completes cleanly using a backup code and cannot be reused.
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
