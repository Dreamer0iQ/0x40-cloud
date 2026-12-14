package services

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	appcrypto "github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"
	"gorm.io/gorm"
)

// TestSecurityHardening_ChangePasswordMandatory2FAStepUp verifies that v2.8.0 unconditionally
// requires a valid live TOTP or single-use backup code whenever TOTPEnabled == true, and
// revokes other sessions and API tokens by default upon successful rotation.
func TestSecurityHardening_ChangePasswordMandatory2FAStepUp(t *testing.T) {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open("file:sec_hardening_changepw_2fa?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	if err := db.AutoMigrate(&models.User{}, &models.Session{}, &models.APIToken{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}

	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	tokenRepo := repositories.NewAPITokenRepository(db)
	masterKey := makeTestMasterKey(0xA4)
	cfg := &config.Config{
		JWT: config.JWTConfig{
			Secret:     "sec-hardening-jwt-secret-v280",
			Expiration: "24h",
		},
		Storage: config.StorageConfig{
			EncryptionKeyBytes: masterKey,
		},
	}

	authSvc := NewAuthService(userRepo, sessionRepo, nil, nil, cfg)
	tokenSvc, err := NewTokenService(tokenRepo, userRepo, masterKey)
	if err != nil {
		t.Fatalf("NewTokenService: %v", err)
	}
	authSvc.SetAPITokenRevoker(tokenRepo)

	pwHash, err := appcrypto.HashPassword("StartSecret!2026")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	user := &models.User{
		Username: "hardened_alice",
		Email:    "hardened_alice@example.com",
		Password: pwHash,
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := userRepo.Create(user); err != nil {
		t.Fatalf("userRepo.Create: %v", err)
	}

	secret, _, err := authSvc.Setup2FA(user.ID)
	if err != nil {
		t.Fatalf("Setup2FA: %v", err)
	}
	setupCode, err := totp.GenerateCode(secret, time.Now().Add(-30*time.Second))
	if err != nil {
		t.Fatalf("totp.GenerateCode: %v", err)
	}
	backupCodes, err := authSvc.VerifyAndEnable2FA(user.ID, setupCode)
	if err != nil || len(backupCodes) < 2 {
		t.Fatalf("VerifyAndEnable2FA: err=%v codes=%d", err, len(backupCodes))
	}

	_, curTok, err := authSvc.IssueSessionForUser(user, "CurrentDevice", "10.0.0.1")
	if err != nil {
		t.Fatalf("IssueSessionForUser(cur): %v", err)
	}
	_, otherTok, err := authSvc.IssueSessionForUser(user, "OtherDevice", "10.0.0.2")
	if err != nil {
		t.Fatalf("IssueSessionForUser(other): %v", err)
	}
	curClaims, err := authSvc.ValidateSessionToken(ctx, curTok)
	if err != nil {
		t.Fatalf("ValidateSessionToken(cur): %v", err)
	}

	_, rawPAT, err := tokenSvc.CreateToken(user.ID, models.CreateAPITokenRequest{
		Name:   "backup-bot",
		Scopes: []string{models.ScopeFilesRead},
	})
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}

	// 1. Omitted totp_code -> Err2FARequired; password, other session, and PAT remain intact.
	if err := authSvc.ChangePasswordWithOptions(ctx, user.ID, curClaims.SessionID, &models.ChangePasswordRequest{
		CurrentPassword: "StartSecret!2026",
		NewPassword:     "NewSecret!2026",
	}, ChangePasswordOptions{TOTPCode: "   "}); !errors.Is(err, Err2FARequired) {
		t.Fatalf("omitted/whitespace totp_code: expected Err2FARequired, got %v", err)
	}
	if _, err := tokenSvc.ValidateToken(ctx, rawPAT); err != nil {
		t.Fatalf("PAT must remain valid after rejected missing-2FA password change: %v", err)
	}
	if _, err := authSvc.ValidateSessionToken(ctx, otherTok); err != nil {
		t.Fatalf("other session must remain valid after rejected password change: %v", err)
	}

	// 2. Wrong totp_code -> ErrInvalid2FACode.
	if err := authSvc.ChangePasswordWithOptions(ctx, user.ID, curClaims.SessionID, &models.ChangePasswordRequest{
		CurrentPassword: "StartSecret!2026",
		NewPassword:     "NewSecret!2026",
	}, ChangePasswordOptions{TOTPCode: "000000"}); !errors.Is(err, ErrInvalid2FACode) {
		t.Fatalf("wrong totp_code: expected ErrInvalid2FACode, got %v", err)
	}

	// 3. Valid live TOTP code (distinct 30s step from setupCode) -> succeeds and revokes other sessions & PATs!
	liveCode, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("totp.GenerateCode(live): %v", err)
	}
	if liveCode == setupCode {
		liveCode, err = totp.GenerateCode(secret, time.Now().Add(30*time.Second))
		if err != nil {
			t.Fatalf("totp.GenerateCode(live+30s): %v", err)
		}
	}
	if err := authSvc.ChangePasswordWithOptions(ctx, user.ID, curClaims.SessionID, &models.ChangePasswordRequest{
		CurrentPassword: "StartSecret!2026",
		NewPassword:     "NewSecret!2026",
	}, ChangePasswordOptions{TOTPCode: liveCode}); err != nil {
		t.Fatalf("ChangePasswordWithOptions(valid live TOTP): %v", err)
	}
	if _, err := authSvc.ValidateSessionToken(ctx, otherTok); err == nil {
		t.Fatalf("expected other session to be revoked by default after password change")
	}
	if _, err := tokenSvc.ValidateToken(ctx, rawPAT); err == nil {
		t.Fatalf("expected PAT to be revoked by default after password change")
	}
	if _, err := authSvc.ValidateSessionToken(ctx, curTok); err != nil {
		t.Fatalf("expected current session to remain valid: %v", err)
	}

	// 4. Valid atomic single-use backup code -> succeeds, revokes newly issued PAT, and cannot be replayed.
	_, rawPAT2, err := tokenSvc.CreateToken(user.ID, models.CreateAPITokenRequest{
		Name:   "backup-bot-2",
		Scopes: []string{models.ScopeFilesRead},
	})
	if err != nil {
		t.Fatalf("CreateToken(#2): %v", err)
	}
	if err := authSvc.ChangePasswordWithOptions(ctx, user.ID, curClaims.SessionID, &models.ChangePasswordRequest{
		CurrentPassword: "NewSecret!2026",
		NewPassword:     "FinalSecret!2026",
	}, ChangePasswordOptions{TOTPCode: backupCodes[0]}); err != nil {
		t.Fatalf("ChangePasswordWithOptions(backup code): %v", err)
	}
	if _, err := tokenSvc.ValidateToken(ctx, rawPAT2); err == nil {
		t.Fatalf("expected PAT2 to be revoked after backup-code password change")
	}
	if err := authSvc.ChangePasswordWithOptions(ctx, user.ID, curClaims.SessionID, &models.ChangePasswordRequest{
		CurrentPassword: "FinalSecret!2026",
		NewPassword:     "ReplaySecret!2026",
	}, ChangePasswordOptions{TOTPCode: backupCodes[0]}); !errors.Is(err, ErrInvalid2FACode) {
		t.Fatalf("replayed backup code: expected ErrInvalid2FACode, got %v", err)
	}
}

// TestSecurityHardening_ChangePasswordLockoutAndUnifiedDisable2FAScope verifies v2.9.0
// auth lockout parity:
// 1. ChangePasswordWithOptions enforces per-user failed-password lockout (5 failures / 15m)
//    even when 2FA is disabled, and resets the counter upon success.
// 2. Disable2FAWithContext shares the unified twoFAUserScope(userID) lockout counter with
//    CompleteLogin2FA and ChangePasswordWithOptions so attackers cannot double their 2FA guesses.
func TestSecurityHardening_ChangePasswordLockoutAndUnifiedDisable2FAScope(t *testing.T) {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open("file:sec_hardening_v29_lockout?mode=memory&cache=shared"), &gorm.Config{})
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
			Secret:     "sec-hardening-jwt-secret-v290-lockout",
			Expiration: "24h",
		},
		Storage: config.StorageConfig{
			EncryptionKeyBytes: makeTestMasterKey(0xB5),
		},
	}
	authSvc := NewAuthService(userRepo, sessionRepo, nil, nil, cfg)

	pwHash, err := appcrypto.HashPassword("InitialSecret!2026")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}

	// User 1: 2FA disabled -> ChangePassword wrong-current-password lockout MUST still enforce 5 failures / 15m.
	uNo2FA := &models.User{
		Username: "no2fa_user",
		Email:    "no2fa_user@example.com",
		Password: pwHash,
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := userRepo.Create(uNo2FA); err != nil {
		t.Fatalf("create uNo2FA: %v", err)
	}
	_, tok1, err := authSvc.IssueSessionForUser(uNo2FA, "UA", "10.0.0.1")
	if err != nil {
		t.Fatalf("IssueSessionForUser(uNo2FA): %v", err)
	}
	claims1, err := authSvc.ValidateSessionToken(ctx, tok1)
	if err != nil {
		t.Fatalf("ValidateSessionToken(uNo2FA): %v", err)
	}

	// 3 wrong attempts followed by 1 successful password change resets the counter.
	for i := 0; i < 3; i++ {
		err := authSvc.ChangePassword(ctx, uNo2FA.ID, claims1.SessionID, &models.ChangePasswordRequest{
			CurrentPassword: "WrongPassword!1",
			NewPassword:     "NextSecret!2026",
		})
		if !errors.Is(err, ErrInvalidPassword) {
			t.Fatalf("pre-reset attempt %d: expected ErrInvalidPassword, got %v", i+1, err)
		}
	}
	if err := authSvc.ChangePassword(ctx, uNo2FA.ID, claims1.SessionID, &models.ChangePasswordRequest{
		CurrentPassword: "InitialSecret!2026",
		NewPassword:     "RotatedSecret!2026",
	}); err != nil {
		t.Fatalf("ChangePassword success should work before 5 failures and reset counter: %v", err)
	}

	// Now 4 wrong attempts return ErrInvalidPassword, 5th returns ErrTooMany2FAAttempts,
	// and 6th with the VALID current password MUST stay blocked with ErrTooMany2FAAttempts.
	for i := 0; i < 4; i++ {
		err := authSvc.ChangePassword(ctx, uNo2FA.ID, claims1.SessionID, &models.ChangePasswordRequest{
			CurrentPassword: "StillWrong!2",
			NewPassword:     "BlockedSecret!2026",
		})
		if !errors.Is(err, ErrInvalidPassword) {
			t.Fatalf("lockout attempt %d: expected ErrInvalidPassword, got %v", i+1, err)
		}
	}
	if err := authSvc.ChangePassword(ctx, uNo2FA.ID, claims1.SessionID, &models.ChangePasswordRequest{
		CurrentPassword: "StillWrong!2",
		NewPassword:     "BlockedSecret!2026",
	}); !errors.Is(err, ErrTooMany2FAAttempts) {
		t.Fatalf("5th wrong current_password: expected ErrTooMany2FAAttempts, got %v", err)
	}
	if err := authSvc.ChangePassword(ctx, uNo2FA.ID, claims1.SessionID, &models.ChangePasswordRequest{
		CurrentPassword: "RotatedSecret!2026",
		NewPassword:     "ShouldBeBlocked!2026",
	}); !errors.Is(err, ErrTooMany2FAAttempts) {
		t.Fatalf("valid current_password during active lockout: expected ErrTooMany2FAAttempts, got %v", err)
	}

	// User 2: 2FA enabled -> Disable2FA and Login2FA/ChangePassword share the SAME twoFAUserScope(userID).
	u2FA := &models.User{
		Username: "unified_2fa_user",
		Email:    "unified_2fa_user@example.com",
		Password: pwHash,
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := userRepo.Create(u2FA); err != nil {
		t.Fatalf("create u2FA: %v", err)
	}
	secret, _, err := authSvc.Setup2FA(u2FA.ID)
	if err != nil {
		t.Fatalf("Setup2FA: %v", err)
	}
	initCode, err := totp.GenerateCode(secret, time.Now().Add(-30*time.Second))
	if err != nil {
		t.Fatalf("totp.GenerateCode: %v", err)
	}
	backupCodes, err := authSvc.VerifyAndEnable2FA(u2FA.ID, initCode)
	if err != nil || len(backupCodes) == 0 {
		t.Fatalf("VerifyAndEnable2FA: err=%v", err)
	}

	// 3 bad 2FA attempts on Disable2FA...
	for i := 0; i < 3; i++ {
		if err := authSvc.Disable2FAWithContext(ctx, u2FA.ID, "InitialSecret!2026", "000000"); !errors.Is(err, ErrInvalid2FACode) {
			t.Fatalf("Disable2FA bad #%d: expected ErrInvalid2FACode, got %v", i+1, err)
		}
	}
	// ...plus 2 bad 2FA attempts on Login2FA (total 5 across shared twoFAUserScope) MUST trigger lockout!
	loginCh, err := authSvc.Login(ctx, &models.LoginRequest{
		Email:    u2FA.Email,
		Password: "InitialSecret!2026",
	}, "UA", "10.0.0.2")
	if err != nil || !loginCh.Requires2FA {
		t.Fatalf("Login(u2FA): resp=%+v err=%v", loginCh, err)
	}
	if _, err := authSvc.CompleteLogin2FA(ctx, loginCh.ChallengeToken, "000000", "UA", "10.0.0.2"); !errors.Is(err, ErrInvalid2FACode) {
		t.Fatalf("4th combined 2FA failure: expected ErrInvalid2FACode, got %v", err)
	}
	if _, err := authSvc.CompleteLogin2FA(ctx, loginCh.ChallengeToken, "000000", "UA", "10.0.0.2"); !errors.Is(err, ErrTooMany2FAAttempts) {
		t.Fatalf("5th combined 2FA failure across Disable2FA+Login2FA: expected ErrTooMany2FAAttempts, got %v", err)
	}
	// Disable2FA MUST immediately see the unified lockout even with a valid backup code!
	if err := authSvc.Disable2FAWithContext(ctx, u2FA.ID, "InitialSecret!2026", backupCodes[0]); !errors.Is(err, ErrTooMany2FAAttempts) {
		t.Fatalf("Disable2FA during unified lockout: expected ErrTooMany2FAAttempts, got %v", err)
	}
}

func TestSecurityHardening_StepUpUnifiedLockoutAndPerAccountLoginBackoff(t *testing.T) {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open("file:sec_hardening_v210_stepup_login?mode=memory&cache=shared"), &gorm.Config{})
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
			Secret:     "sec-hardening-jwt-secret-v210-stepup",
			Expiration: "24h",
		},
		Storage: config.StorageConfig{
			EncryptionKeyBytes: makeTestMasterKey(0xC6),
		},
	}
	authSvc := NewAuthService(userRepo, sessionRepo, nil, nil, cfg)

	pwHash, err := appcrypto.HashPassword("StepUpSecret!2026")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	user := &models.User{
		Username: "stepup_alice",
		Email:    "stepup_alice@example.com",
		Password: pwHash,
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := userRepo.Create(user); err != nil {
		t.Fatalf("create user: %v", err)
	}

	// 1. VerifyStepUpContext without 2FA: empty/oversized/wrong password rejected, valid succeeds.
	if err := authSvc.VerifyStepUpContext(ctx, user.ID, "", ""); !errors.Is(err, ErrInvalidPassword) {
		t.Fatalf("empty password: expected ErrInvalidPassword, got %v", err)
	}
	if err := authSvc.VerifyStepUpContext(ctx, user.ID, string(make([]byte, appcrypto.MaxPasswordBytes+1)), ""); !errors.Is(err, ErrPasswordTooLong) {
		t.Fatalf("oversized password: expected ErrPasswordTooLong, got %v", err)
	}
	if err := authSvc.VerifyStepUpContext(ctx, user.ID, "StepUpSecret!2026", ""); err != nil {
		t.Fatalf("valid password (2FA off): %v", err)
	}

	// 2. Enable 2FA -> VerifyStepUpContext requires live TOTP or single-use backup code.
	secret, _, err := authSvc.Setup2FA(user.ID)
	if err != nil {
		t.Fatalf("Setup2FA: %v", err)
	}
	initCode, err := totp.GenerateCode(secret, time.Now().Add(-30*time.Second))
	if err != nil {
		t.Fatalf("totp.GenerateCode: %v", err)
	}
	backupCodes, err := authSvc.VerifyAndEnable2FA(user.ID, initCode)
	if err != nil || len(backupCodes) < 2 {
		t.Fatalf("VerifyAndEnable2FA: err=%v codes=%d", err, len(backupCodes))
	}

	if err := authSvc.VerifyStepUpContext(ctx, user.ID, "StepUpSecret!2026", ""); !errors.Is(err, Err2FARequired) {
		t.Fatalf("missing 2FA code: expected Err2FARequired, got %v", err)
	}
	if err := authSvc.VerifyStepUpContext(ctx, user.ID, "StepUpSecret!2026", "000000"); !errors.Is(err, ErrInvalid2FACode) {
		t.Fatalf("wrong 2FA code: expected ErrInvalid2FACode, got %v", err)
	}
	// Valid single-use backup code succeeds, resets counter, and cannot be replayed.
	if err := authSvc.VerifyStepUpContext(ctx, user.ID, "StepUpSecret!2026", backupCodes[0]); err != nil {
		t.Fatalf("valid backup code: %v", err)
	}
	if err := authSvc.VerifyStepUpContext(ctx, user.ID, "StepUpSecret!2026", backupCodes[0]); !errors.Is(err, ErrInvalid2FACode) {
		t.Fatalf("replayed backup code: expected ErrInvalid2FACode, got %v", err)
	}
	// Reset counter with backupCodes[1].
	if err := authSvc.VerifyStepUpContext(ctx, user.ID, "StepUpSecret!2026", backupCodes[1]); err != nil {
		t.Fatalf("second backup code: %v", err)
	}

	// 3. P2-1 Unified twoFAUserScope(userID): wrong CurrentPassword in ChangePassword + wrong attempts
	// in Disable2FA + VerifyStepUpContext ALL share ONE 5-attempt/15m lockout bucket!
	_, tok, err := authSvc.IssueSessionForUser(user, "UA", "10.0.0.1")
	if err != nil {
		t.Fatalf("IssueSessionForUser: %v", err)
	}
	claims, _ := authSvc.ValidateSessionToken(ctx, tok)

	// 2 wrong current passwords in ChangePassword...
	for i := 0; i < 2; i++ {
		if err := authSvc.ChangePasswordWithOptions(ctx, user.ID, claims.SessionID, &models.ChangePasswordRequest{
			CurrentPassword: "WrongPW!",
			NewPassword:     "NextSecret!2026",
		}, ChangePasswordOptions{}); !errors.Is(err, ErrInvalidPassword) {
			t.Fatalf("ChangePassword wrong pw #%d: expected ErrInvalidPassword, got %v", i+1, err)
		}
	}
	// ...plus 2 wrong passwords in Disable2FA...
	for i := 0; i < 2; i++ {
		if err := authSvc.Disable2FAWithContext(ctx, user.ID, "WrongPW!", "000000"); !errors.Is(err, ErrInvalidPassword) {
			t.Fatalf("Disable2FA wrong pw #%d: expected ErrInvalidPassword, got %v", i+1, err)
		}
	}
	// ...plus 1 wrong password in VerifyStepUpContext = 5 combined failures -> LOCKED OUT!
	if err := authSvc.VerifyStepUpContext(ctx, user.ID, "WrongPW!", ""); !errors.Is(err, ErrTooMany2FAAttempts) {
		t.Fatalf("5th combined failure across ChangePassword+Disable2FA+VerifyStepUp: expected ErrTooMany2FAAttempts, got %v", err)
	}
	if err := authSvc.VerifyStepUpContext(ctx, user.ID, "StepUpSecret!2026", backupCodes[2]); !errors.Is(err, ErrTooMany2FAAttempts) {
		t.Fatalf("valid credentials during unified lockout: expected ErrTooMany2FAAttempts, got %v", err)
	}

	// 4. P1-3 Per-account progressive login backoff (10 failures / 15m -> ErrTooManyLoginAttempts before Argon2id).
	otherUser := &models.User{
		Username: "login_backoff_bob",
		Email:    "Login_Backoff_Bob@Example.com",
		Password: pwHash,
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := userRepo.Create(otherUser); err != nil {
		t.Fatalf("create otherUser: %v", err)
	}
	// Normalize stored email as Register does.
	otherUser.Email = "login_backoff_bob@example.com"
	if err := userRepo.Update(otherUser); err != nil {
		t.Fatalf("update otherUser: %v", err)
	}

	// 5 failures followed by a valid login resets the per-account counter!
	for i := 0; i < 5; i++ {
		if _, err := authSvc.Login(ctx, &models.LoginRequest{
			Email:    "LOGIN_BACKOFF_BOB@EXAMPLE.COM",
			Password: "WrongPassword!",
		}, "UA", "198.51.100.1"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("pre-reset login attempt %d: expected ErrInvalidCredentials, got %v", i+1, err)
		}
	}
	if _, err := authSvc.Login(ctx, &models.LoginRequest{
		Email:    "login_backoff_bob@example.com",
		Password: "StepUpSecret!2026",
	}, "UA", "198.51.100.2"); err != nil {
		t.Fatalf("valid login before 10 failures should succeed and reset counter: %v", err)
	}

	// Now 9 wrong passwords across rotating IPs return ErrInvalidCredentials; 10th returns ErrTooManyLoginAttempts!
	for i := 0; i < loginMaxFailedAttempts-1; i++ {
		if _, err := authSvc.Login(ctx, &models.LoginRequest{
			Email:    "login_backoff_bob@example.com",
			Password: "BruteForceGuess!",
		}, "UA", "2001:db8:abcd:1234::"+string(rune('1'+i))); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("brute attempt %d: expected ErrInvalidCredentials, got %v", i+1, err)
		}
	}
	if _, err := authSvc.Login(ctx, &models.LoginRequest{
		Email:    "login_backoff_bob@example.com",
		Password: "BruteForceGuess!",
	}, "UA", "2001:db8:abcd:1234::ff"); !errors.Is(err, ErrTooManyLoginAttempts) {
		t.Fatalf("10th failed login: expected ErrTooManyLoginAttempts, got %v", err)
	}

	// 11th attempt with the VALID password is STILL blocked with ErrTooManyLoginAttempts (fast-fails before Argon2id!).
	if _, err := authSvc.Login(ctx, &models.LoginRequest{
		Email:    "login_backoff_bob@example.com",
		Password: "StepUpSecret!2026",
	}, "UA", "198.51.100.99"); !errors.Is(err, ErrTooManyLoginAttempts) {
		t.Fatalf("valid password during active login backoff: expected ErrTooManyLoginAttempts, got %v", err)
	}

	// Different email account is completely unaffected.
	if resp, err := authSvc.Login(ctx, &models.LoginRequest{
		Email:    user.Email,
		Password: "StepUpSecret!2026",
	}, "UA", "198.51.100.99"); err != nil || !resp.Requires2FA {
		t.Fatalf("unrelated account login affected by bob backoff: resp=%+v err=%v", resp, err)
	}
}

func TestSecurityHardening_VerifyStepUpSessionContext_PasswordlessSSOAndLocalPassword(t *testing.T) {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open("file:sec_hardening_v211_pwless_stepup?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	if err := db.AutoMigrate(&models.User{}, &models.Session{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}

	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	cfg := &config.Config{
		JWT:     config.JWTConfig{Secret: "sec-hardening-jwt-secret-v211-pwless", Expiration: "24h"},
		Storage: config.StorageConfig{EncryptionKeyBytes: makeTestMasterKey(0xD7)},
	}
	authSvc := NewAuthService(userRepo, sessionRepo, nil, nil, cfg)

	pwHash, err := appcrypto.HashPassword("LocalPass!2026")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}

	// 1. Password account (HasLocalPassword=true): NEVER skips password even with a brand-new session!
	localUser := &models.User{
		Username:         "local_pw_user",
		Email:            "local_pw_user@example.com",
		Password:         pwHash,
		HasLocalPassword: true,
		Role:             models.RoleUser,
		IsActive:         true,
	}
	if err := userRepo.Create(localUser); err != nil {
		t.Fatalf("create localUser: %v", err)
	}
	_, localTok, err := authSvc.IssueSessionForUser(localUser, "UA", "10.0.0.1")
	if err != nil {
		t.Fatalf("IssueSessionForUser(local): %v", err)
	}
	localClaims, _ := authSvc.ValidateSessionToken(ctx, localTok)

	if err := authSvc.VerifyStepUpSessionContext(ctx, localUser.ID, localClaims.SessionID, "", ""); !errors.Is(err, ErrInvalidPassword) {
		t.Fatalf("local password user with empty password + fresh session: expected ErrInvalidPassword, got %v", err)
	}
	if err := authSvc.VerifyStepUpSessionContext(ctx, localUser.ID, localClaims.SessionID, "LocalPass!2026", ""); err != nil {
		t.Fatalf("local password user with valid password: %v", err)
	}

	// 2. Passwordless SSO account (HasLocalPassword=false): accepts fresh active session (<= 10m),
	// rejects missing, revoked, stale (> 10m), or another user's session with ErrStepUpReauthRequired.
	ssoUser := &models.User{
		Username:         "sso_pwless_user",
		Email:            "sso_pwless_user@example.com",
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
		t.Fatalf("persist HasLocalPassword=false: %v", err)
	}

	_, freshTok, err := authSvc.IssueSessionForUser(ssoUser, "SSO-UA", "10.0.0.2")
	if err != nil {
		t.Fatalf("IssueSessionForUser(fresh): %v", err)
	}
	freshClaims, _ := authSvc.ValidateSessionToken(ctx, freshTok)

	_, staleTok, err := authSvc.IssueSessionForUser(ssoUser, "SSO-Old", "10.0.0.3")
	if err != nil {
		t.Fatalf("IssueSessionForUser(stale): %v", err)
	}
	staleClaims, _ := authSvc.ValidateSessionToken(ctx, staleTok)
	if err := db.Model(&models.Session{}).Where("id = ?", staleClaims.SessionID).Update("created_at", time.Now().Add(-11*time.Minute)).Error; err != nil {
		t.Fatalf("age stale session: %v", err)
	}

	_, revokedTok, err := authSvc.IssueSessionForUser(ssoUser, "SSO-Revoked", "10.0.0.4")
	if err != nil {
		t.Fatalf("IssueSessionForUser(revoked): %v", err)
	}
	revokedClaims, _ := authSvc.ValidateSessionToken(ctx, revokedTok)
	if err := authSvc.Logout(ctx, revokedClaims.SessionID); err != nil {
		t.Fatalf("Logout(revoked): %v", err)
	}

	if err := authSvc.VerifyStepUpSessionContext(ctx, ssoUser.ID, uuid.Nil, "", ""); !errors.Is(err, ErrStepUpReauthRequired) {
		t.Fatalf("passwordless uuid.Nil session: expected ErrStepUpReauthRequired, got %v", err)
	}
	if err := authSvc.VerifyStepUpSessionContext(ctx, ssoUser.ID, localClaims.SessionID, "", ""); !errors.Is(err, ErrStepUpReauthRequired) {
		t.Fatalf("passwordless foreign user session: expected ErrStepUpReauthRequired, got %v", err)
	}
	if err := authSvc.VerifyStepUpSessionContext(ctx, ssoUser.ID, staleClaims.SessionID, "", ""); !errors.Is(err, ErrStepUpReauthRequired) {
		t.Fatalf("passwordless stale session (>10m): expected ErrStepUpReauthRequired, got %v", err)
	}
	if err := authSvc.VerifyStepUpSessionContext(ctx, ssoUser.ID, revokedClaims.SessionID, "", ""); !errors.Is(err, ErrStepUpReauthRequired) {
		t.Fatalf("passwordless revoked session: expected ErrStepUpReauthRequired, got %v", err)
	}
	if err := authSvc.VerifyStepUpSessionContext(ctx, ssoUser.ID, freshClaims.SessionID, "", ""); err != nil {
		t.Fatalf("passwordless fresh session (2FA off): expected nil, got %v", err)
	}

	// 3. When 2FA is enabled on a passwordless account, fresh session STILL requires valid TOTP/backup code!
	secret, _, err := authSvc.Setup2FA(ssoUser.ID)
	if err != nil {
		t.Fatalf("Setup2FA(ssoUser): %v", err)
	}
	initCode, err := totp.GenerateCode(secret, time.Now().Add(-30*time.Second))
	if err != nil {
		t.Fatalf("totp.GenerateCode: %v", err)
	}
	backupCodes, err := authSvc.VerifyAndEnable2FA(ssoUser.ID, initCode)
	if err != nil || len(backupCodes) < 2 {
		t.Fatalf("VerifyAndEnable2FA(ssoUser): err=%v codes=%d", err, len(backupCodes))
	}

	if err := authSvc.VerifyStepUpSessionContext(ctx, ssoUser.ID, freshClaims.SessionID, "", ""); !errors.Is(err, Err2FARequired) {
		t.Fatalf("passwordless+2FA without totp_code: expected Err2FARequired, got %v", err)
	}
	if err := authSvc.VerifyStepUpSessionContext(ctx, ssoUser.ID, freshClaims.SessionID, "", "000000"); !errors.Is(err, ErrInvalid2FACode) {
		t.Fatalf("passwordless+2FA wrong totp_code: expected ErrInvalid2FACode, got %v", err)
	}
	if err := authSvc.VerifyStepUpSessionContext(ctx, ssoUser.ID, staleClaims.SessionID, "", backupCodes[0]); !errors.Is(err, ErrStepUpReauthRequired) {
		t.Fatalf("passwordless+2FA stale session even with valid backup code: expected ErrStepUpReauthRequired, got %v", err)
	}
	if err := authSvc.VerifyStepUpSessionContext(ctx, ssoUser.ID, freshClaims.SessionID, "", backupCodes[0]); err != nil {
		t.Fatalf("passwordless+2FA fresh session + valid backup code: expected nil, got %v", err)
	}

	// 4. Setting/changing a local password via ChangePasswordWithOptions flips HasLocalPassword=true in DB!
	if err := authSvc.ChangePasswordWithOptions(ctx, ssoUser.ID, freshClaims.SessionID, &models.ChangePasswordRequest{
		CurrentPassword: "LocalPass!2026",
		NewPassword:     "NowHasLocalPW!2026",
	}, ChangePasswordOptions{TOTPCode: backupCodes[1]}); err != nil {
		t.Fatalf("ChangePasswordWithOptions: %v", err)
	}
	reloaded, err := userRepo.FindByID(ssoUser.ID)
	if err != nil || reloaded == nil || !reloaded.HasLocalPassword {
		t.Fatalf("expected HasLocalPassword=true after ChangePasswordWithOptions, got user=%+v err=%v", reloaded, err)
	}
}

func TestSecurityHardening_PasswordlessSSO_Disable2FAAndInitialLocalPassword(t *testing.T) {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open("file:sec_hardening_v212_pwless_2fa_pw?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	if err := db.AutoMigrate(&models.User{}, &models.Session{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}

	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	cfg := &config.Config{
		JWT:     config.JWTConfig{Secret: "sec-hardening-jwt-secret-v212-pwless-2fa", Expiration: "24h"},
		Storage: config.StorageConfig{EncryptionKeyBytes: makeTestMasterKey(0xE8)},
	}
	authSvc := NewAuthService(userRepo, sessionRepo, nil, nil, cfg)

	pwHash, err := appcrypto.HashPassword("RandomPlaceholder!2026")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}

	// Passwordless SSO user (HasLocalPassword=false).
	ssoUser := &models.User{
		Username:         "sso_v212",
		Email:            "sso_v212@example.com",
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

	_, freshTok, err := authSvc.IssueSessionForUser(ssoUser, "SSO-Fresh", "10.0.0.1")
	if err != nil {
		t.Fatalf("IssueSessionForUser(fresh): %v", err)
	}
	freshClaims, err := authSvc.ValidateSessionToken(ctx, freshTok)
	if err != nil {
		t.Fatalf("ValidateSessionToken(fresh): %v", err)
	}

	_, staleTok, err := authSvc.IssueSessionForUser(ssoUser, "SSO-Stale", "10.0.0.2")
	if err != nil {
		t.Fatalf("IssueSessionForUser(stale): %v", err)
	}
	staleClaims, err := authSvc.ValidateSessionToken(ctx, staleTok)
	if err != nil {
		t.Fatalf("ValidateSessionToken(stale): %v", err)
	}
	if err := db.Model(&models.Session{}).
		Where("id = ?", staleClaims.SessionID).
		Update("created_at", time.Now().Add(-15*time.Minute)).Error; err != nil {
		t.Fatalf("age stale session: %v", err)
	}

	// 1. Enable 2FA on passwordless SSO user and verify Disable2FAWithSessionContext rules.
	secret, _, err := authSvc.Setup2FA(ssoUser.ID)
	if err != nil {
		t.Fatalf("Setup2FA: %v", err)
	}
	setupCode, err := totp.GenerateCode(secret, time.Now().Add(-30*time.Second))
	if err != nil {
		t.Fatalf("totp.GenerateCode: %v", err)
	}
	backupCodes, err := authSvc.VerifyAndEnable2FA(ssoUser.ID, setupCode)
	if err != nil || len(backupCodes) < 3 {
		t.Fatalf("VerifyAndEnable2FA: err=%v codes=%d", err, len(backupCodes))
	}

	// Stale session -> ErrStepUpReauthRequired (even with a valid backup code; code must NOT be consumed).
	if err := authSvc.Disable2FAWithSessionContext(ctx, ssoUser.ID, staleClaims.SessionID, "", backupCodes[0]); !errors.Is(err, ErrStepUpReauthRequired) {
		t.Fatalf("Disable2FA stale SSO session: expected ErrStepUpReauthRequired, got %v", err)
	}
	// Missing session (uuid.Nil) -> ErrStepUpReauthRequired.
	if err := authSvc.Disable2FAWithSessionContext(ctx, ssoUser.ID, uuid.Nil, "", backupCodes[0]); !errors.Is(err, ErrStepUpReauthRequired) {
		t.Fatalf("Disable2FA uuid.Nil SSO session: expected ErrStepUpReauthRequired, got %v", err)
	}
	// Fresh session but missing 2FA code -> Err2FARequired.
	if err := authSvc.Disable2FAWithSessionContext(ctx, ssoUser.ID, freshClaims.SessionID, "", ""); !errors.Is(err, Err2FARequired) {
		t.Fatalf("Disable2FA fresh SSO session missing code: expected Err2FARequired, got %v", err)
	}
	// Fresh session + valid backup code (no local password) -> succeeds!
	if err := authSvc.Disable2FAWithSessionContext(ctx, ssoUser.ID, freshClaims.SessionID, "", backupCodes[0]); err != nil {
		t.Fatalf("Disable2FA fresh SSO session + valid backup code: expected nil, got %v", err)
	}
	afterDisable, err := userRepo.FindByID(ssoUser.ID)
	if err != nil || afterDisable == nil || afterDisable.TOTPEnabled || afterDisable.TOTPSecret != "" || afterDisable.BackupCodes != "" {
		t.Fatalf("expected 2FA disabled on ssoUser, got user=%+v err=%v", afterDisable, err)
	}

	// 2. Passwordless SSO user setting first local password via ChangePasswordWithOptions:
	// Stale session -> ErrStepUpReauthRequired; HasLocalPassword remains false.
	if err := authSvc.ChangePasswordWithOptions(ctx, ssoUser.ID, staleClaims.SessionID, &models.ChangePasswordRequest{
		NewPassword: "FirstLocalSecret!2026",
	}, ChangePasswordOptions{}); !errors.Is(err, ErrStepUpReauthRequired) {
		t.Fatalf("ChangePassword stale SSO session: expected ErrStepUpReauthRequired, got %v", err)
	}
	stillPasswordless, _ := userRepo.FindByID(ssoUser.ID)
	if stillPasswordless.HasLocalPassword {
		t.Fatalf("HasLocalPassword must remain false after rejected stale-session password set")
	}

	// Fresh session + empty CurrentPassword -> succeeds, revokes stale session, flips HasLocalPassword=true!
	if err := authSvc.ChangePasswordWithOptions(ctx, ssoUser.ID, freshClaims.SessionID, &models.ChangePasswordRequest{
		NewPassword: "FirstLocalSecret!2026",
	}, ChangePasswordOptions{}); err != nil {
		t.Fatalf("ChangePassword fresh SSO session (initial local password): expected nil, got %v", err)
	}
	afterSet, err := userRepo.FindByID(ssoUser.ID)
	if err != nil || afterSet == nil || !afterSet.HasLocalPassword {
		t.Fatalf("expected HasLocalPassword=true after initial password set, got user=%+v err=%v", afterSet, err)
	}
	if _, err := authSvc.ValidateSessionToken(ctx, staleTok); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected other SSO session to be revoked by default after setting local password, got %v", err)
	}

	// 3. Subsequent password change MUST now require the newly set local password!
	if err := authSvc.ChangePasswordWithOptions(ctx, ssoUser.ID, freshClaims.SessionID, &models.ChangePasswordRequest{
		CurrentPassword: "",
		NewPassword:     "SecondLocalSecret!2026",
	}, ChangePasswordOptions{}); !errors.Is(err, ErrInvalidPassword) {
		t.Fatalf("subsequent ChangePassword omitting CurrentPassword: expected ErrInvalidPassword, got %v", err)
	}
	if err := authSvc.ChangePasswordWithOptions(ctx, ssoUser.ID, freshClaims.SessionID, &models.ChangePasswordRequest{
		CurrentPassword: "FirstLocalSecret!2026",
		NewPassword:     "SecondLocalSecret!2026",
	}, ChangePasswordOptions{}); err != nil {
		t.Fatalf("subsequent ChangePassword with new local password: expected nil, got %v", err)
	}

	// 4. Local-password user omitting password on Disable2FAWithSessionContext -> ErrInvalidPassword.
	secret2, _, err := authSvc.Setup2FA(ssoUser.ID)
	if err != nil {
		t.Fatalf("Setup2FA(#2): %v", err)
	}
	code2, err := totp.GenerateCode(secret2, time.Now().Add(-30*time.Second))
	if err != nil {
		t.Fatalf("totp.GenerateCode(#2): %v", err)
	}
	backupCodes2, err := authSvc.VerifyAndEnable2FA(ssoUser.ID, code2)
	if err != nil || len(backupCodes2) == 0 {
		t.Fatalf("VerifyAndEnable2FA(#2): err=%v", err)
	}
	if err := authSvc.Disable2FAWithSessionContext(ctx, ssoUser.ID, freshClaims.SessionID, "", backupCodes2[0]); !errors.Is(err, ErrInvalidPassword) {
		t.Fatalf("local-password user omitting password on Disable2FA: expected ErrInvalidPassword, got %v", err)
	}

	// 5. Passwordless SSO user WITH 2FA enabled setting first local password requires BOTH fresh session AND TOTP/backup code.
	sso2FAUser := &models.User{
		Username:         "sso_2fa_v212",
		Email:            "sso_2fa_v212@example.com",
		Password:         pwHash,
		HasLocalPassword: false,
		Role:             models.RoleUser,
		IsActive:         true,
	}
	if err := userRepo.Create(sso2FAUser); err != nil {
		t.Fatalf("create sso2FAUser: %v", err)
	}
	sso2FAUser.HasLocalPassword = false
	if err := userRepo.Update(sso2FAUser); err != nil {
		t.Fatalf("mark sso2FAUser passwordless: %v", err)
	}
	_, sso2FATok, err := authSvc.IssueSessionForUser(sso2FAUser, "SSO-2FA", "10.0.0.3")
	if err != nil {
		t.Fatalf("IssueSessionForUser(sso2FAUser): %v", err)
	}
	sso2FAClaims, _ := authSvc.ValidateSessionToken(ctx, sso2FATok)

	secret3, _, err := authSvc.Setup2FA(sso2FAUser.ID)
	if err != nil {
		t.Fatalf("Setup2FA(sso2FAUser): %v", err)
	}
	code3, _ := totp.GenerateCode(secret3, time.Now().Add(-30*time.Second))
	backupCodes3, err := authSvc.VerifyAndEnable2FA(sso2FAUser.ID, code3)
	if err != nil || len(backupCodes3) == 0 {
		t.Fatalf("VerifyAndEnable2FA(sso2FAUser): err=%v", err)
	}
	if err := authSvc.ChangePassword(ctx, sso2FAUser.ID, sso2FAClaims.SessionID, &models.ChangePasswordRequest{
		NewPassword: "First2FALocalPW!2026",
	}); !errors.Is(err, Err2FARequired) {
		t.Fatalf("passwordless+2FA initial password without TOTP: expected Err2FARequired, got %v", err)
	}
	if err := authSvc.ChangePassword(ctx, sso2FAUser.ID, sso2FAClaims.SessionID, &models.ChangePasswordRequest{
		NewPassword: "First2FALocalPW!2026",
		TOTPCode:    backupCodes3[0],
	}); err != nil {
		t.Fatalf("passwordless+2FA initial password with ChangePasswordRequest.TOTPCode: expected nil, got %v", err)
	}
	// Verify backup code was preserved as consumed after userRepo.Update!
	if err := authSvc.ChangePassword(ctx, sso2FAUser.ID, sso2FAClaims.SessionID, &models.ChangePasswordRequest{
		CurrentPassword: "First2FALocalPW!2026",
		NewPassword:     "ReplayAttemptPW!2026",
		TOTPCode:        backupCodes3[0],
	}); !errors.Is(err, ErrInvalid2FACode) {
		t.Fatalf("replayed backup code after initial password set: expected ErrInvalid2FACode, got %v", err)
	}
}



