package services

import (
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

