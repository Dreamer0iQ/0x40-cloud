package services

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

type stubFileAdmin struct {
	mu             sync.Mutex
	deletedUserIDs []uint
}

func (s *stubFileAdmin) GetGlobalFileStats() (int64, int64, error) { return 0, 0, nil }
func (s *stubFileAdmin) GetAllUsersStorageUsage() (map[uint]UserStorageUsage, error) {
	return map[uint]UserStorageUsage{}, nil
}
func (s *stubFileAdmin) DeleteAllUserFilesPermanently(_ context.Context, userID uint) error {
	s.mu.Lock()
	s.deletedUserIDs = append(s.deletedUserIDs, userID)
	s.mu.Unlock()
	return nil
}

type stubAtomicFileAdmin struct {
	stubFileAdmin
	db            *gorm.DB
	atomicDeleted []uint
}

func (s *stubAtomicFileAdmin) DeleteAllUserDataAndAccount(_ context.Context, userID uint) error {
	s.mu.Lock()
	s.atomicDeleted = append(s.atomicDeleted, userID)
	s.mu.Unlock()
	return s.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("user_id = ?", userID).Delete(&models.PasskeyCredential{}).Error; err != nil {
			return err
		}
		return tx.Unscoped().Delete(&models.User{}, userID).Error
	})
}

func openAdminTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "admin_sec05.db")
	db, err := config.InitDatabase(&config.Config{
		Database: config.DatabaseConfig{
			Driver:     "sqlite",
			SQLitePath: dbPath,
		},
	})
	if err != nil {
		t.Fatalf("InitDatabase: %v", err)
	}
	sqlDB, _ := db.DB()
	t.Cleanup(func() { _ = sqlDB.Close() })
	return db
}

func TestAdminService_DeleteUserWithPasskeysAndAtomicDeleter(t *testing.T) {
	ctx := WithAuditActor(context.Background(), AuditActor{
		UserID:   1,
		Username: "rootadmin",
		IP:       "10.10.0.1",
	})
	db := openAdminTestDB(t)
	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	passkeyRepo := repositories.NewPasskeyRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)

	cfg := &config.Config{
		Storage: config.StorageConfig{
			EncryptionKeyBytes: makeTestMasterKey(0x21),
		},
	}
	settingsSvc := NewSettingsService(settingsRepo, userRepo, cfg)

	admin := &models.User{Username: "rootadmin", Email: "root@example.com", Password: "h", Role: models.RoleAdmin, IsActive: true}
	victim1 := &models.User{Username: "victim1", Email: "v1@example.com", Password: "h", Role: models.RoleUser, IsActive: true}
	victim2 := &models.User{Username: "victim2", Email: "v2@example.com", Password: "h", Role: models.RoleUser, IsActive: true}
	for _, u := range []*models.User{admin, victim1, victim2} {
		if err := userRepo.Create(u); err != nil {
			t.Fatalf("create user %s: %v", u.Username, err)
		}
	}

	// Attach PasskeyCredentials to BOTH victims under PRAGMA foreign_keys=ON (SEC-05).
	for _, u := range []*models.User{victim1, victim2} {
		if err := passkeyRepo.Create(&models.PasskeyCredential{
			ID:             uuid.New(),
			UserID:         u.ID,
			CredentialID:   "cred-" + u.Username,
			Name:           "Security Key",
			CredentialJSON: `{"id":"AQID"}`,
			CreatedAt:      time.Now().UTC(),
		}); err != nil {
			t.Fatalf("create passkey for %s: %v", u.Username, err)
		}
	}

	// 1. Fallback path (fileAdmin does NOT implement atomicUserDeleter): must succeed under FK=ON and remove passkeys.
	fallbackFileAdmin := &stubFileAdmin{}
	adminSvcFallback := NewAdminService(userRepo, sessionRepo, settingsSvc, fallbackFileAdmin, nil, nil)
	if err := adminSvcFallback.DeleteUser(ctx, admin.ID, victim1.ID); err != nil {
		t.Fatalf("DeleteUser(fallback with passkeys): %v", err)
	}
	if u, _ := userRepo.FindByID(victim1.ID); u != nil {
		t.Fatalf("expected victim1 deleted")
	}
	if pks, _ := passkeyRepo.ListByUserID(victim1.ID); len(pks) != 0 {
		t.Fatalf("expected victim1 passkeys deleted, got %d", len(pks))
	}

	// 2. Atomic deleter path (fileAdmin implements atomicUserDeleter): delegates cleanly to DeleteAllUserDataAndAccount.
	atomicFileAdmin := &stubAtomicFileAdmin{db: db}
	adminSvcAtomic := NewAdminService(userRepo, sessionRepo, settingsSvc, atomicFileAdmin, nil, nil)
	if err := adminSvcAtomic.DeleteUser(ctx, admin.ID, victim2.ID); err != nil {
		t.Fatalf("DeleteUser(atomicUserDeleter): %v", err)
	}
	if len(atomicFileAdmin.atomicDeleted) != 1 || atomicFileAdmin.atomicDeleted[0] != victim2.ID {
		t.Fatalf("expected DeleteAllUserDataAndAccount called for victim2, got %v", atomicFileAdmin.atomicDeleted)
	}
	if len(atomicFileAdmin.deletedUserIDs) != 0 {
		t.Fatalf("expected legacy DeleteAllUserFilesPermanently skipped when atomicUserDeleter is implemented")
	}
	if u, _ := userRepo.FindByID(victim2.ID); u != nil {
		t.Fatalf("expected victim2 deleted")
	}
}

func TestAdminService_ConcurrentLastAdminGuardAndNotificationSettingsAudit(t *testing.T) {
	ctx := WithAuditActor(context.Background(), AuditActor{
		UserID:   1,
		Username: "admin1",
		IP:       "192.0.2.50",
	})
	db := openAdminTestDB(t)
	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)

	cfg := &config.Config{
		Storage: config.StorageConfig{
			EncryptionKeyBytes: makeTestMasterKey(0x22),
		},
	}
	settingsSvc := NewSettingsService(settingsRepo, userRepo, cfg)
	audit := &mockAuditRecorder{}
	adminSvc := NewAdminService(userRepo, sessionRepo, settingsSvc, &stubFileAdmin{}, nil, nil)
	adminSvc.SetAuditRecorder(audit)

	admin1 := &models.User{Username: "admin1", Email: "a1@example.com", Password: "h", Role: models.RoleAdmin, IsActive: true}
	admin2 := &models.User{Username: "admin2", Email: "a2@example.com", Password: "h", Role: models.RoleAdmin, IsActive: true}
	if err := userRepo.Create(admin1); err != nil {
		t.Fatalf("create admin1: %v", err)
	}
	if err := userRepo.Create(admin2); err != nil {
		t.Fatalf("create admin2: %v", err)
	}

	// SEC-67: Two concurrent attempts to demote admin1 and admin2 simultaneously must NEVER leave 0 active admins!
	roleUser := models.RoleUser
	var (
		wg      sync.WaitGroup
		err1    error
		err2    error
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err1 = adminSvc.UpdateUser(ctx, admin2.ID, admin1.ID, &AdminUpdateUserRequest{Role: &roleUser})
	}()
	go func() {
		defer wg.Done()
		_, err2 = adminSvc.UpdateUser(ctx, admin1.ID, admin2.ID, &AdminUpdateUserRequest{Role: &roleUser})
	}()
	wg.Wait()

	activeAdmins, err := userRepo.CountActiveAdmins()
	if err != nil {
		t.Fatalf("CountActiveAdmins: %v", err)
	}
	if activeAdmins < 1 {
		t.Fatalf("concurrent demotion left %d active admins! err1=%v err2=%v", activeAdmins, err1, err2)
	}
	if (err1 == nil && err2 == nil) || (err1 != nil && err2 != nil) {
		t.Fatalf("expected exactly one demotion to succeed and one to fail with ErrCannotDemoteLastAdmin, got err1=%v err2=%v", err1, err2)
	}
	failedErr := err1
	if failedErr == nil {
		failedErr = err2
	}
	if !errors.Is(failedErr, ErrCannotDemoteLastAdmin) {
		t.Fatalf("expected ErrCannotDemoteLastAdmin, got %v", failedErr)
	}

	// SEC-28: Updating notification URLs and secrets audits non-secret fields + boolean flags without logging raw secrets.
	whURL := "https://hooks.example.com/alerts"
	whSecret := "top-secret-webhook-signing-key"
	tgToken := "999:secret-telegram-token"
	if _, err := adminSvc.UpdateSettingsWithContext(ctx, &models.UpdateSystemSettingsRequest{
		WebhookURL:       &whURL,
		WebhookSecret:    &whSecret,
		TelegramBotToken: &tgToken,
	}); err != nil {
		t.Fatalf("UpdateSettingsWithContext: %v", err)
	}

	audit.mu.Lock()
	defer audit.mu.Unlock()
	var foundSettingsEvent *mockAuditEvent
	for i := range audit.events {
		if audit.events[i].Action == "admin.settings.update" {
			foundSettingsEvent = &audit.events[i]
		}
	}
	if foundSettingsEvent == nil {
		t.Fatalf("expected admin.settings.update audit event")
	}
	if foundSettingsEvent.IP != "192.0.2.50" {
		t.Fatalf("expected audit IP 192.0.2.50, got %q", foundSettingsEvent.IP)
	}
	if foundSettingsEvent.Metadata["webhook_url"] != whURL ||
		foundSettingsEvent.Metadata["webhook_secret_updated"] != true ||
		foundSettingsEvent.Metadata["telegram_bot_token_updated"] != true {
		t.Fatalf("unexpected notification audit metadata: %+v", foundSettingsEvent.Metadata)
	}
	for k, v := range foundSettingsEvent.Metadata {
		if s, ok := v.(string); ok && (s == whSecret || s == tgToken) {
			t.Fatalf("raw secret leaked in audit metadata field %q", k)
		}
	}
}

func TestAdminService_RejectsEmbeddedCredentialsInNotificationURLsAndNeverAudits(t *testing.T) {
	ctx := WithAuditActor(context.Background(), AuditActor{
		UserID:   1,
		Username: "admin1",
		IP:       "192.0.2.99",
	})
	db := openAdminTestDB(t)
	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)

	cfg := &config.Config{
		Storage: config.StorageConfig{
			EncryptionKeyBytes: makeTestMasterKey(0x23),
		},
	}
	settingsSvc := NewSettingsService(settingsRepo, userRepo, cfg)
	audit := &mockAuditRecorder{}
	adminSvc := NewAdminService(userRepo, sessionRepo, settingsSvc, &stubFileAdmin{}, nil, nil)
	adminSvc.SetAuditRecorder(audit)

	badWebhook := "https://admin:secret@hooks.example.com/notify"
	if _, err := adminSvc.UpdateSettingsWithContext(ctx, &models.UpdateSystemSettingsRequest{
		WebhookURL: &badWebhook,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("UpdateSettings(webhook with embedded creds) = %v, want ErrInvalidInput", err)
	}

	badNtfy := "https://u:p@ntfy.sh"
	if _, err := adminSvc.UpdateSettingsWithContext(ctx, &models.UpdateSystemSettingsRequest{
		NtfyURL: &badNtfy,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("UpdateSettings(ntfy with embedded creds) = %v, want ErrInvalidInput", err)
	}

	// Verify neither URL was persisted in DB.
	gotSettings, err := adminSvc.GetSettings()
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if gotSettings.WebhookURL != "" || gotSettings.NtfyURL != "" {
		t.Fatalf("expected rejected credentialed URLs not to be persisted, got webhook=%q ntfy=%q", gotSettings.WebhookURL, gotSettings.NtfyURL)
	}

	// Verify zero audit events were recorded (validation ran before auditing, and secrets were never logged).
	audit.mu.Lock()
	defer audit.mu.Unlock()
	if len(audit.events) != 0 {
		t.Fatalf("expected 0 audit events after rejected settings updates, got %+v", audit.events)
	}

	// Also verify defensive redaction helper directly.
	if got := redactURLCredentials(badWebhook); got != "https://hooks.example.com/notify" || strings.Contains(got, "secret") {
		t.Fatalf("redactURLCredentials(%q) = %q", badWebhook, got)
	}
	if got := redactURLCredentials(badNtfy); got != "https://ntfy.sh" || strings.Contains(got, "u:p") {
		t.Fatalf("redactURLCredentials(%q) = %q", badNtfy, got)
	}
	if got := redactURLCredentials("https://hooks.example.com/notify?token=ok"); got != "https://hooks.example.com/notify?token=ok" {
		t.Fatalf("redactURLCredentials(clean) = %q", got)
	}
}

func TestDeactivatedUserBlocksSharesAndDropBoxes_AndAdminCanInspectAndRevokeLinks(t *testing.T) {
	ctx := WithAuditActor(context.Background(), AuditActor{
		UserID:   1,
		Username: "rootadmin",
		IP:       "10.20.0.1",
	})
	db := openAdminTestDB(t)
	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)
	fileRepo := repositories.NewFileRepository(db)
	shareRepo := repositories.NewSharedFileRepository(db)
	dropBoxRepo := repositories.NewDropBoxRepository(db)

	localBackend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}

	cfg := &config.Config{
		JWT: config.JWTConfig{Secret: "test-jwt-secret-chain3", Expiration: "24h"},
		Storage: config.StorageConfig{
			EncryptionKeyBytes: makeTestMasterKey(0x29),
		},
	}
	settingsSvc := NewSettingsService(settingsRepo, userRepo, cfg)
	audit := &mockAuditRecorder{}

	admin := &models.User{Username: "rootadmin", Email: "root@example.com", Password: "h", Role: models.RoleAdmin, IsActive: true}
	alice := &models.User{Username: "alice", Email: "alice@example.com", Password: "h", Role: models.RoleUser, IsActive: true}
	for _, u := range []*models.User{admin, alice} {
		if err := userRepo.Create(u); err != nil {
			t.Fatalf("create %s: %v", u.Username, err)
		}
	}

	// Seed a regular file, a file share, a ZK share (with blob), and a Drop-Box for alice.
	file := &models.File{
		ID:           uuid.New(),
		UserID:       alice.ID,
		Filename:     "secret.txt",
		OriginalName: "secret.txt",
		ObjectKey:    "users/2/secret.enc",
		VirtualPath:  "/",
		MimeType:     "text/plain",
		Size:         12,
	}
	if err := db.Create(file).Error; err != nil {
		t.Fatalf("create file: %v", err)
	}

	fileShare := &models.SharedFile{
		Token:        "tok-alice-file",
		UserID:       alice.ID,
		ShareType:    models.ShareTypeFile,
		FileID:       &file.ID,
		AllowPreview: true,
	}
	if err := shareRepo.Create(fileShare); err != nil {
		t.Fatalf("create file share: %v", err)
	}

	zkKey := "users/2/zk/zkblob.enc"
	if err := localBackend.Put(ctx, zkKey, bytes.NewReader([]byte("zk-ciphertext")), 13); err != nil {
		t.Fatalf("put zk blob: %v", err)
	}
	zkShare := &models.SharedFile{
		Token:       "tok-alice-zk",
		UserID:      alice.ID,
		ShareType:   models.ShareTypeFile,
		IsZK:        true,
		ZKObjectKey: zkKey,
		ZKFileName:  "zk.txt",
		ZKMimeType:  "text/plain",
		ZKSize:      13,
	}
	if err := shareRepo.Create(zkShare); err != nil {
		t.Fatalf("create zk share: %v", err)
	}

	box := &models.DropBox{
		Token:        "tok-alice-box",
		UserID:       alice.ID,
		Title:        "Alice Inbox",
		FolderPath:   "/Inbox/",
		MaxFileSize:  1024 * 1024,
		MaxTotalSize: 10 * 1024 * 1024,
		IsActive:     true,
	}
	if err := dropBoxRepo.Create(box); err != nil {
		t.Fatalf("create dropbox: %v", err)
	}

	shareSvc := NewShareService(shareRepo, fileRepo, nil, cfg.JWT.Secret)
	shareSvc.SetUserRepository(userRepo)
	shareSvc.SetDB(db)

	dropBoxSvc := NewDropBoxService(dropBoxRepo, nil, settingsSvc, cfg.JWT.Secret)
	dropBoxSvc.SetUserRepository(userRepo)
	dropBoxSvc.SetDB(db)

	adminSvc := NewAdminService(userRepo, sessionRepo, settingsSvc, &stubFileAdmin{}, localBackend, nil)
	adminSvc.SetShareRepository(shareRepo)
	adminSvc.SetDropBoxRepository(dropBoxRepo)
	adminSvc.SetAuditRecorder(audit)

	// 1. Active user: share & drop-box work.
	if _, err := shareSvc.GetPublicShareInfo(fileShare.Token, false); err != nil {
		t.Fatalf("active share GetPublicShareInfo: %v", err)
	}
	if _, err := dropBoxSvc.GetPublicDropBoxInfo(box.Token, false); err != nil {
		t.Fatalf("active dropbox GetPublicDropBoxInfo: %v", err)
	}

	// 2. Deactivate alice -> BOTH share AND drop-box fail closed immediately AND drop-box row is paused.
	inactive := false
	if _, err := adminSvc.UpdateUser(ctx, admin.ID, alice.ID, &AdminUpdateUserRequest{IsActive: &inactive}); err != nil {
		t.Fatalf("UpdateUser(deactivate alice): %v", err)
	}
	if _, err := shareSvc.GetPublicShareInfo(fileShare.Token, false); !errors.Is(err, ErrShareNotFound) {
		t.Fatalf("deactivated user share GetPublicShareInfo = %v, want ErrShareNotFound", err)
	}
	if _, err := shareSvc.ResolvePublicShareTarget(fileShare.Token, nil, true, true); !errors.Is(err, ErrShareNotFound) {
		t.Fatalf("deactivated user share ResolvePublicShareTarget = %v, want ErrShareNotFound", err)
	}
	if _, err := dropBoxSvc.GetPublicDropBoxInfo(box.Token, false); !errors.Is(err, ErrDropBoxInactive) {
		t.Fatalf("deactivated user dropbox GetPublicDropBoxInfo = %v, want ErrDropBoxInactive", err)
	}
	if _, err := dropBoxSvc.PreflightUpload(box.Token, true); !errors.Is(err, ErrDropBoxInactive) {
		t.Fatalf("deactivated user dropbox PreflightUpload = %v, want ErrDropBoxInactive", err)
	}
	storedBox, err := dropBoxRepo.GetByToken(box.Token)
	if err != nil || storedBox.IsActive {
		t.Fatalf("expected drop-box row paused on user deactivation, got is_active=%v err=%v", storedBox.IsActive, err)
	}

	// 3. Admin inspects alice's links and revokes the ZK share (purging ZK blob from storage).
	links, err := adminSvc.ListUserPublicLinks(ctx, alice.ID)
	if err != nil {
		t.Fatalf("ListUserPublicLinks: %v", err)
	}
	if len(links.Shares) != 2 || len(links.DropBoxes) != 1 {
		t.Fatalf("expected 2 shares and 1 dropbox, got %d shares and %d dropboxes", len(links.Shares), len(links.DropBoxes))
	}
	if err := adminSvc.RevokeUserShare(ctx, admin.ID, alice.ID, zkShare.ID); err != nil {
		t.Fatalf("RevokeUserShare: %v", err)
	}
	if _, err := localBackend.Stat(ctx, zkKey); err == nil {
		t.Fatalf("expected ZK object %s deleted after RevokeUserShare", zkKey)
	}

	// 4. Admin revokes all remaining public links.
	sRev, bRev, err := adminSvc.RevokeAllUserPublicLinks(ctx, admin.ID, alice.ID)
	if err != nil {
		t.Fatalf("RevokeAllUserPublicLinks: %v", err)
	}
	if sRev != 1 || bRev != 1 {
		t.Fatalf("expected 1 share and 1 dropbox revoked, got shares=%d boxes=%d", sRev, bRev)
	}
	linksAfter, err := adminSvc.ListUserPublicLinks(ctx, alice.ID)
	if err != nil {
		t.Fatalf("ListUserPublicLinks(after): %v", err)
	}
	if len(linksAfter.Shares) != 0 || len(linksAfter.DropBoxes) != 0 {
		t.Fatalf("expected 0 remaining links, got %+v", linksAfter)
	}
}

func TestAdminGrantStepUpUnlock_UnblocksStaleForwardAuthUserAndClearsOnPasswordSet(t *testing.T) {
	ctx := WithAuditActor(context.Background(), AuditActor{
		UserID:   1,
		Username: "rootadmin",
		IP:       "10.20.0.2",
	})
	db := openAdminTestDB(t)
	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)

	cfg := &config.Config{
		JWT:     config.JWTConfig{Secret: "test-jwt-secret-stepup-unlock", Expiration: "24h"},
		Storage: config.StorageConfig{EncryptionKeyBytes: makeTestMasterKey(0x31)},
	}
	settingsSvc := NewSettingsService(settingsRepo, userRepo, cfg)
	authSvc := NewAuthService(userRepo, sessionRepo, settingsSvc, nil, cfg)
	adminSvc := NewAdminService(userRepo, sessionRepo, settingsSvc, &stubFileAdmin{}, nil, nil)
	audit := &mockAuditRecorder{}
	adminSvc.SetAuditRecorder(audit)

	admin := &models.User{Username: "rootadmin", Email: "root@example.com", Password: "h", Role: models.RoleAdmin, IsActive: true}
	fwdUser := &models.User{Username: "fwduser", Email: "fwd@example.com", Password: "!", HasLocalPassword: true, Role: models.RoleUser, IsActive: true}
	for _, u := range []*models.User{admin, fwdUser} {
		if err := userRepo.Create(u); err != nil {
			t.Fatalf("create %s: %v", u.Username, err)
		}
	}
	if err := userRepo.UpdateColumns(fwdUser.ID, map[string]any{"has_local_password": false}); err != nil {
		t.Fatalf("mark passwordless: %v", err)
	}
	reloadedFwd, err := userRepo.FindByID(fwdUser.ID)
	if err != nil || reloadedFwd == nil {
		t.Fatalf("FindByID(fwdUser): %v", err)
	}

	_, tok, err := authSvc.IssueSessionForUser(reloadedFwd, "ForwardAuth-UA", "10.0.0.5")
	if err != nil {
		t.Fatalf("IssueSessionForUser: %v", err)
	}
	claims, err := authSvc.ValidateSessionToken(ctx, tok)
	if err != nil {
		t.Fatalf("ValidateSessionToken: %v", err)
	}

	staleTS := time.Now().UTC().Add(-30 * time.Minute)
	if err := db.Model(&models.Session{}).Where("id = ?", claims.SessionID).Updates(map[string]any{
		"created_at":         staleTS,
		"step_up_verified_at": staleTS,
	}).Error; err != nil {
		t.Fatalf("age session: %v", err)
	}

	// 1. Stale passwordless ForwardAuth session is blocked before Admin unlock.
	if err := authSvc.ChangePasswordWithOptions(ctx, reloadedFwd.ID, claims.SessionID, &models.ChangePasswordRequest{
		NewPassword: "RecoveredLocalPW!2026",
	}, ChangePasswordOptions{}); !errors.Is(err, ErrStepUpReauthRequired) {
		t.Fatalf("expected ErrStepUpReauthRequired before admin unlock, got %v", err)
	}

	// Self-unlock and unlocking passworded users must be rejected.
	if _, err := adminSvc.GrantStepUpUnlock(ctx, admin.ID, admin.ID, 15*time.Minute); !errors.Is(err, ErrCannotUnlockSelf) {
		t.Fatalf("expected ErrCannotUnlockSelf on self-unlock, got %v", err)
	}
	otherPWHash := "hashed-pw"
	pwUser := &models.User{Username: "pwuser", Email: "pwuser@example.com", Password: otherPWHash, HasLocalPassword: true, Role: models.RoleUser, IsActive: true}
	if err := userRepo.Create(pwUser); err != nil {
		t.Fatalf("create pwUser: %v", err)
	}
	if _, err := adminSvc.GrantStepUpUnlock(ctx, admin.ID, pwUser.ID, 15*time.Minute); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput granting unlock to passworded user, got %v", err)
	}

	// 2. Admin grants a 15-minute temporary unlock window.
	unlockUntil, err := adminSvc.GrantStepUpUnlock(ctx, admin.ID, reloadedFwd.ID, 15*time.Minute)
	if err != nil {
		t.Fatalf("GrantStepUpUnlock: %v", err)
	}
	if !unlockUntil.After(time.Now().UTC()) {
		t.Fatalf("expected future unlockUntil, got %v", unlockUntil)
	}
	// General high-privilege step-up (admin/crypto/PAT/delete) MUST still reject StepUpUnlockUntil;
	// only factor-enrollment step-up honors the temporary unlock window.
	if err := authSvc.VerifyStepUpSessionContext(ctx, reloadedFwd.ID, claims.SessionID, "", ""); !errors.Is(err, ErrStepUpReauthRequired) {
		t.Fatalf("expected strict VerifyStepUpSessionContext to reject temporary unlock, got %v", err)
	}
	if err := authSvc.VerifyFactorEnrollmentStepUpSessionContext(ctx, reloadedFwd.ID, claims.SessionID, "", ""); err != nil {
		t.Fatalf("VerifyFactorEnrollmentStepUpSessionContext with active unlock: %v", err)
	}
	usersList, err := adminSvc.ListUsers()
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	var foundUnlock bool
	for _, u := range usersList {
		if u.ID == reloadedFwd.ID && u.StepUpUnlockUntil != nil {
			foundUnlock = true
		}
	}
	if !foundUnlock {
		t.Fatalf("expected ListUsers to expose active step_up_unlock_until for fwdUser")
	}

	// 3. Stale ForwardAuth session can now set a local password, and step_up_unlock_until clears afterward.
	if err := authSvc.ChangePasswordWithOptions(ctx, reloadedFwd.ID, claims.SessionID, &models.ChangePasswordRequest{
		NewPassword: "RecoveredLocalPW!2026",
	}, ChangePasswordOptions{}); err != nil {
		t.Fatalf("ChangePasswordWithOptions after unlock: %v", err)
	}
	afterSet, err := userRepo.FindByID(reloadedFwd.ID)
	if err != nil || !afterSet.HasLocalPassword || afterSet.StepUpUnlockUntil != nil {
		t.Fatalf("expected HasLocalPassword=true and StepUpUnlockUntil cleared, got %+v err=%v", afterSet, err)
	}
}

