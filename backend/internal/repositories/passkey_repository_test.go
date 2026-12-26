package repositories

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

func openPasskeyRepoTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "passkey_repo.db")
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
	if err := db.AutoMigrate(&models.User{}, &models.PasskeyCredential{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}
	return db
}

func TestPasskeyRepository_UpdateCredentialJSONAtomic(t *testing.T) {
	db := openPasskeyRepoTestDB(t)
	userRepo := NewUserRepository(db)
	pkRepo := NewPasskeyRepository(db)

	user := &models.User{
		Username: "pkuser",
		Email:    "pkuser@example.com",
		Password: "hash",
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := userRepo.Create(user); err != nil {
		t.Fatalf("create user: %v", err)
	}

	cred := &models.PasskeyCredential{
		ID:             uuid.New(),
		UserID:         user.ID,
		CredentialID:   "cred-atomic-1",
		Name:           "Platform Passkey",
		CredentialJSON: `{"v":0}`,
		SignCount:      0,
		CreatedAt:      time.Now().UTC(),
	}
	if err := pkRepo.Create(cred); err != nil {
		t.Fatalf("create passkey: %v", err)
	}

	now := time.Now().UTC()

	// 1. Zero-counter authenticator (0 -> 0) succeeds repeatedly.
	ok, err := pkRepo.UpdateCredentialJSONAtomic(cred.ID, 0, 0, `{"v":1}`, now)
	if err != nil || !ok {
		t.Fatalf("0 -> 0 atomic update: ok=%v err=%v", ok, err)
	}
	ok, err = pkRepo.UpdateCredentialJSONAtomic(cred.ID, 0, 0, `{"v":2}`, now.Add(time.Second))
	if err != nil || !ok {
		t.Fatalf("second 0 -> 0 atomic update: ok=%v err=%v", ok, err)
	}

	// 2. Advancing from 0 -> 1 succeeds.
	ok, err = pkRepo.UpdateCredentialJSONAtomic(cred.ID, 0, 1, `{"v":3}`, now.Add(2*time.Second))
	if err != nil || !ok {
		t.Fatalf("0 -> 1 atomic update: ok=%v err=%v", ok, err)
	}

	// 3. Replaying 0 -> 0 or 0 -> 1 or 1 -> 1 or 1 -> 0 MUST fail closed!
	for _, tc := range []struct {
		name string
		prev uint32
		next uint32
	}{
		{"zero replay after nonzero", 0, 0},
		{"stale prev 0 -> 1", 0, 1},
		{"stale prev 0 -> 5", 0, 5},
		{"equal 1 -> 1", 1, 1},
		{"downgrade 1 -> 0", 1, 0},
	} {
		ok, err := pkRepo.UpdateCredentialJSONAtomic(cred.ID, tc.prev, tc.next, `{"bad":true}`, now.Add(3*time.Second))
		if err != nil {
			t.Fatalf("%s: unexpected error %v", tc.name, err)
		}
		if ok {
			t.Fatalf("%s: expected CAS failure (ok=false), got ok=true", tc.name)
		}
	}

	// 4. Valid monotonic advance 1 -> 5 succeeds; downgrade 5 -> 4 fails.
	ok, err = pkRepo.UpdateCredentialJSONAtomic(cred.ID, 1, 5, `{"v":4}`, now.Add(4*time.Second))
	if err != nil || !ok {
		t.Fatalf("1 -> 5 atomic update: ok=%v err=%v", ok, err)
	}
	ok, err = pkRepo.UpdateCredentialJSONAtomic(cred.ID, 5, 4, `{"bad":true}`, now.Add(5*time.Second))
	if err != nil || ok {
		t.Fatalf("5 -> 4 downgrade should fail closed, got ok=%v err=%v", ok, err)
	}

	loaded, err := pkRepo.FindByCredentialID(cred.CredentialID)
	if err != nil || loaded == nil {
		t.Fatalf("FindByCredentialID: loaded=%v err=%v", loaded, err)
	}
	if loaded.SignCount != 5 || loaded.CredentialJSON != `{"v":4}` {
		t.Fatalf("unexpected final credential state: sign_count=%d json=%q", loaded.SignCount, loaded.CredentialJSON)
	}
}
