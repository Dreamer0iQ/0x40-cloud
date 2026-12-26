package repositories

import (
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func openUserRepoTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "user_repo.db")
	db, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("db.DB: %v", err)
	}
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := db.AutoMigrate(&models.User{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}
	return db
}

func TestUserRepository_UpdateColumnsPreservesConcurrentChanges(t *testing.T) {
	db := openUserRepoTestDB(t)
	repo := NewUserRepository(db)

	user := &models.User{
		Username:         "alice",
		Email:            "alice@example.com",
		Password:         "old-hash",
		HasLocalPassword: false,
		Role:             models.RoleUser,
		IsActive:         true,
		StorageLimit:     1024,
		TOTPSecret:       "enc-secret",
		TOTPEnabled:      true,
		BackupCodes:      `["code1","code2"]`,
	}
	if err := repo.CreatePasswordless(user); err != nil {
		t.Fatalf("CreatePasswordless: %v", err)
	}

	// Simulate an admin concurrently promoting, deactivating, and changing quota/backup codes.
	if err := repo.UpdateColumns(user.ID, map[string]any{
		"role":          models.RoleAdmin,
		"is_active":     false,
		"storage_limit": int64(999999),
		"backup_codes":  `["code2"]`,
	}); err != nil {
		t.Fatalf("UpdateColumns(admin changes): %v", err)
	}

	// Targeted password update must NOT clobber concurrent role/is_active/storage_limit/backup_codes.
	if err := repo.UpdateColumns(user.ID, map[string]any{
		"password":           "new-argon2id-hash",
		"has_local_password": true,
	}); err != nil {
		t.Fatalf("UpdateColumns(password): %v", err)
	}

	got, err := repo.FindByID(user.ID)
	if err != nil || got == nil {
		t.Fatalf("FindByID: got=%v err=%v", got, err)
	}
	if got.Password != "new-argon2id-hash" || !got.HasLocalPassword {
		t.Fatalf("expected updated password and has_local_password=true, got password=%q hasLocal=%v", got.Password, got.HasLocalPassword)
	}
	if got.Role != models.RoleAdmin || got.IsActive != false || got.StorageLimit != 999999 || got.BackupCodes != `["code2"]` {
		t.Fatalf("concurrent columns were clobbered: role=%q is_active=%v storage_limit=%d backup_codes=%q",
			got.Role, got.IsActive, got.StorageLimit, got.BackupCodes)
	}

	// Targeted 2FA disable must write empty strings / false without clobbering other columns.
	if err := repo.UpdateColumns(user.ID, map[string]any{
		"totp_secret":  "",
		"backup_codes": "",
		"totp_enabled": false,
	}); err != nil {
		t.Fatalf("UpdateColumns(disable 2fa): %v", err)
	}
	got2, err := repo.FindByID(user.ID)
	if err != nil || got2 == nil {
		t.Fatalf("FindByID after 2FA disable: got=%v err=%v", got2, err)
	}
	if got2.TOTPEnabled || got2.TOTPSecret != "" || got2.BackupCodes != "" {
		t.Fatalf("expected 2FA cleared, got enabled=%v secret=%q codes=%q", got2.TOTPEnabled, got2.TOTPSecret, got2.BackupCodes)
	}
	if got2.Role != models.RoleAdmin || got2.Password != "new-argon2id-hash" || got2.StorageLimit != 999999 {
		t.Fatalf("2FA UpdateColumns clobbered unrelated fields: %+v", got2)
	}

	// Targeted OIDC link must write oidc_issuer and oidc_subject cleanly.
	if err := repo.UpdateColumns(user.ID, map[string]any{
		"oidc_issuer":  "https://idp.example.com",
		"oidc_subject": "sub-123",
	}); err != nil {
		t.Fatalf("UpdateColumns(oidc): %v", err)
	}
	got3, err := repo.FindByOIDC("https://idp.example.com", "sub-123")
	if err != nil || got3 == nil || got3.ID != user.ID {
		t.Fatalf("FindByOIDC after UpdateColumns: got=%v err=%v", got3, err)
	}
}

func TestUserRepository_CreatePasswordlessSingleAtomicInsert(t *testing.T) {
	db := openUserRepoTestDB(t)
	repo := NewUserRepository(db)

	var insertCount atomic.Int64
	var updateCount atomic.Int64
	var lastInsertSQL atomic.Value
	if err := db.Callback().Create().After("gorm:create").Register("test:count_create", func(tx *gorm.DB) {
		insertCount.Add(1)
		if tx.Statement != nil {
			lastInsertSQL.Store(tx.Statement.SQL.String())
		}
	}); err != nil {
		t.Fatalf("register create callback: %v", err)
	}
	if err := db.Callback().Update().After("gorm:update").Register("test:count_update", func(tx *gorm.DB) {
		updateCount.Add(1)
	}); err != nil {
		t.Fatalf("register update callback: %v", err)
	}

	u1 := &models.User{
		Username:         "oidc_user_1",
		Email:            "oidc1@example.com",
		Password:         "random-argon2id",
		HasLocalPassword: false,
		Role:             models.RoleUser,
		IsActive:         true,
		OIDCIssuer:       "https://idp.example.com",
		OIDCSubject:      "sub-1",
	}
	if err := repo.CreatePasswordless(u1); err != nil {
		t.Fatalf("CreatePasswordless(u1): %v", err)
	}
	if insertCount.Load() != 1 || updateCount.Load() != 0 {
		t.Fatalf("expected exactly 1 INSERT and 0 UPDATEs, got inserts=%d updates=%d", insertCount.Load(), updateCount.Load())
	}
	sqlStr, _ := lastInsertSQL.Load().(string)
	if !strings.Contains(strings.ToLower(sqlStr), "has_local_password") {
		t.Fatalf("expected INSERT SQL to explicitly include has_local_password, got %q", sqlStr)
	}
	if u1.ID == 0 || u1.CreatedAt.IsZero() || u1.UpdatedAt.IsZero() {
		t.Fatalf("expected auto-increment ID and timestamps populated, got id=%d created=%v updated=%v", u1.ID, u1.CreatedAt, u1.UpdatedAt)
	}

	loaded1, err := repo.FindByID(u1.ID)
	if err != nil || loaded1 == nil {
		t.Fatalf("FindByID(u1): got=%v err=%v", loaded1, err)
	}
	if loaded1.HasLocalPassword {
		t.Fatalf("expected HasLocalPassword == false persisted atomically in DB, got true")
	}
	if loaded1.OIDCIssuer != "https://idp.example.com" || loaded1.OIDCSubject != "sub-1" || !loaded1.IsActive || loaded1.Role != models.RoleUser {
		t.Fatalf("unexpected persisted passwordless user: %+v", loaded1)
	}

	// Second CreatePasswordless must auto-increment ID cleanly (no ID=0 PK collision).
	u2 := &models.User{
		Username:         "forward_user_2",
		Email:            "fwd2@example.com",
		Password:         "random-argon2id-2",
		HasLocalPassword: false,
		Role:             models.RoleUser,
		IsActive:         true,
	}
	if err := repo.CreatePasswordless(u2); err != nil {
		t.Fatalf("CreatePasswordless(u2): %v", err)
	}
	if u2.ID <= u1.ID {
		t.Fatalf("expected u2.ID > u1.ID, got u1=%d u2=%d", u1.ID, u2.ID)
	}
	loaded2, err := repo.FindByID(u2.ID)
	if err != nil || loaded2 == nil || loaded2.HasLocalPassword {
		t.Fatalf("expected u2 HasLocalPassword == false, got %+v err=%v", loaded2, err)
	}
	if insertCount.Load() != 2 || updateCount.Load() != 0 {
		t.Fatalf("expected 2 INSERTs and 0 UPDATEs total, got inserts=%d updates=%d", insertCount.Load(), updateCount.Load())
	}

	// Regular Create with omitted HasLocalPassword still keeps GORM default:true for local users.
	localUser := &models.User{
		Username: "local_default",
		Email:    "local@example.com",
		Password: "local-password-hash",
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := repo.Create(localUser); err != nil {
		t.Fatalf("Create(localUser): %v", err)
	}
	loadedLocal, err := repo.FindByID(localUser.ID)
	if err != nil || loadedLocal == nil || !loadedLocal.HasLocalPassword {
		t.Fatalf("expected standard Create to preserve default HasLocalPassword=true, got %+v err=%v", loadedLocal, err)
	}
}
