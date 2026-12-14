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
