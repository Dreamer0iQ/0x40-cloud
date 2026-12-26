package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// listFinishHookBackend invokes onAfterList once src.List returns for triggerPrefix,
// simulating a concurrent user upload that arrives after the migration crawl passed that
// prefix and therefore is NOT in report.VerifiedSourceKeys.
type listFinishHookBackend struct {
	storage.Backend
	triggerPrefix string
	once          sync.Once
	onAfterList   func()
}

func (b *listFinishHookBackend) List(ctx context.Context, prefix string, fn func(storage.ObjectInfo) error) error {
	err := b.Backend.List(ctx, prefix, fn)
	if err == nil && prefix == b.triggerPrefix && b.onAfterList != nil {
		b.once.Do(b.onAfterList)
	}
	return err
}

func TestRunMigration_UpdateDBScopedToVerifiedKeysLeavesConcurrentUploadsUntouched(t *testing.T) {
	ctx := context.Background()
	srcLocal, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend(src): %v", err)
	}
	defer srcLocal.Close()
	dstLocal, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend(dst): %v", err)
	}
	defer dstLocal.Close()

	dbPath := filepath.Join(t.TempDir(), "concurrent-migrate.db")
	db, err := config.InitDatabase(&config.Config{
		Server: config.ServerConfig{Env: "test"},
		Database: config.DatabaseConfig{
			Driver:     "sqlite",
			SQLitePath: dbPath,
		},
	})
	if err != nil {
		t.Fatalf("InitDatabase(sqlite): %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("db.DB(): %v", err)
	}
	defer sqlDB.Close()

	u := &models.User{Username: "conc_u", Email: "conc@example.com", Password: "h", Role: models.RoleUser, IsActive: true}
	if err := db.Create(u).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	// Pre-migration objects on src (including one already verified on dst, one trashed, and one version).
	fCopied := &models.File{
		ID: uuid.New(), UserID: u.ID, Filename: "copied.bin", OriginalName: "copied.bin",
		ObjectKey: "users/1/copied.enc", VirtualPath: "/", StorageBackend: "local", Size: 64,
	}
	fSkipped := &models.File{
		ID: uuid.New(), UserID: u.ID, Filename: "skipped.bin", OriginalName: "skipped.bin",
		ObjectKey: "users/1/skipped.enc", VirtualPath: "/", StorageBackend: "local", Size: 64,
	}
	fTrashed := &models.File{
		ID: uuid.New(), UserID: u.ID, Filename: "trashed.bin", OriginalName: "trashed.bin",
		ObjectKey: "users/1/trashed.enc", VirtualPath: "/", StorageBackend: "local", Size: 32,
		DeletedAt: gorm.DeletedAt{Time: time.Now().UTC().Add(-time.Hour), Valid: true},
	}
	for _, f := range []*models.File{fCopied, fSkipped, fTrashed} {
		if err := db.Create(f).Error; err != nil {
			t.Fatalf("create file %s: %v", f.ObjectKey, err)
		}
	}
	vMigrated := &models.FileVersion{
		ID: uuid.New(), FileID: fCopied.ID, UserID: u.ID, VersionNumber: 1,
		ObjectKey: "users/1/copied-v1.enc", StorageBackend: "local", Size: 48,
	}
	if err := db.Create(vMigrated).Error; err != nil {
		t.Fatalf("create migrated version: %v", err)
	}

	mustPutObj(t, srcLocal, fCopied.ObjectKey, []byte("copied-ciphertext"))
	mustPutObj(t, srcLocal, fSkipped.ObjectKey, []byte("already-on-dst-ciphertext"))
	mustPutObj(t, dstLocal, fSkipped.ObjectKey, []byte("already-on-dst-ciphertext"))
	mustPutObj(t, srcLocal, fTrashed.ObjectKey, []byte("trashed-ciphertext"))
	mustPutObj(t, srcLocal, vMigrated.ObjectKey, []byte("version-ciphertext"))

	// Concurrent upload that arrives during migration AFTER src.List("users/") finished.
	fConcurrent := &models.File{
		ID: uuid.New(), UserID: u.ID, Filename: "live-upload.bin", OriginalName: "live-upload.bin",
		ObjectKey: "users/1/concurrent-new.enc", VirtualPath: "/", StorageBackend: "local", Size: 128,
	}
	vConcurrent := &models.FileVersion{
		ID: uuid.New(), FileID: fConcurrent.ID, UserID: u.ID, VersionNumber: 1,
		ObjectKey: "users/1/concurrent-new-v1.enc", StorageBackend: "local", Size: 128,
	}

	var hookErr error
	srcHook := &listFinishHookBackend{
		Backend:       srcLocal,
		triggerPrefix: "users/",
		onAfterList: func() {
			if err := srcLocal.Put(ctx, fConcurrent.ObjectKey, bytes.NewReader([]byte("concurrent-file-blob")), 20); err != nil {
				hookErr = err
				return
			}
			if err := srcLocal.Put(ctx, vConcurrent.ObjectKey, bytes.NewReader([]byte("concurrent-ver-blob")), 19); err != nil {
				hookErr = err
				return
			}
			if err := db.Create(fConcurrent).Error; err != nil {
				hookErr = err
				return
			}
			if err := db.Create(vConcurrent).Error; err != nil {
				hookErr = err
			}
		},
	}

	var filesUpdated, versionsUpdated int64
	report, err := runMigration(ctx, srcHook, dstLocal, storage.MigrateOptions{
		Concurrency:  2,
		DeleteSource: true,
	}, true, func(verifiedKeys []string) error {
		var uErr error
		filesUpdated, versionsUpdated, uErr = updateDatabaseBackendWithDB(db, "s3", verifiedKeys)
		return uErr
	})
	if hookErr != nil {
		t.Fatalf("concurrent upload simulation failed: %v", hookErr)
	}
	if err != nil {
		t.Fatalf("runMigration: %v", err)
	}
	if report.Copied != 3 || report.Skipped != 1 || report.Deleted != 4 || report.Failed != 0 {
		t.Fatalf("unexpected migration report: %+v", report)
	}
	if filesUpdated != 3 || versionsUpdated != 1 {
		t.Fatalf("scoped DB update = (files=%d, versions=%d), want (3, 1)", filesUpdated, versionsUpdated)
	}

	checkFileBackend := func(id uuid.UUID, want string) {
		t.Helper()
		var got models.File
		if err := db.Unscoped().Where("id = ?", id).First(&got).Error; err != nil {
			t.Fatalf("lookup file %s: %v", id, err)
		}
		if got.StorageBackend != want {
			t.Fatalf("file %s storage_backend = %q, want %q", got.ObjectKey, got.StorageBackend, want)
		}
	}
	checkVerBackend := func(id uuid.UUID, want string) {
		t.Helper()
		var got models.FileVersion
		if err := db.Where("id = ?", id).First(&got).Error; err != nil {
			t.Fatalf("lookup version %s: %v", id, err)
		}
		if got.StorageBackend != want {
			t.Fatalf("version %s storage_backend = %q, want %q", got.ObjectKey, got.StorageBackend, want)
		}
	}

	// All verified migrated rows (copied + skipped-verified + trashed + version) MUST point to "s3".
	checkFileBackend(fCopied.ID, "s3")
	checkFileBackend(fSkipped.ID, "s3")
	checkFileBackend(fTrashed.ID, "s3")
	checkVerBackend(vMigrated.ID, "s3")

	// Concurrently uploaded rows MUST stay on "local" and remain intact on src (zero split-brain!).
	checkFileBackend(fConcurrent.ID, "local")
	checkVerBackend(vConcurrent.ID, "local")
	if _, statErr := srcLocal.Stat(ctx, fConcurrent.ObjectKey); statErr != nil {
		t.Fatalf("concurrent file was unexpectedly removed from src: %v", statErr)
	}
	if _, statErr := dstLocal.Stat(ctx, fConcurrent.ObjectKey); !errors.Is(statErr, storage.ErrNotFound) {
		t.Fatalf("concurrent file should not exist on dst, got err=%v", statErr)
	}
}

func TestUpdateDatabaseBackendWithDB_EmptyKeysAndBatchedChunking(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "batched-migrate.db")
	db, err := config.InitDatabase(&config.Config{
		Server: config.ServerConfig{Env: "test"},
		Database: config.DatabaseConfig{
			Driver:     "sqlite",
			SQLitePath: dbPath,
		},
	})
	if err != nil {
		t.Fatalf("InitDatabase(sqlite): %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("db.DB(): %v", err)
	}
	defer sqlDB.Close()

	u := &models.User{Username: "batch_u", Email: "batch@example.com", Password: "h", Role: models.RoleUser, IsActive: true}
	if err := db.Create(u).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	// 1. Empty / blank verifiedKeys must be a graceful no-op (no invalid SQL IN ()).
	unmigrated := &models.File{
		ID: uuid.New(), UserID: u.ID, Filename: "keep.bin", OriginalName: "keep.bin",
		ObjectKey: "users/1/keep-local.enc", VirtualPath: "/", StorageBackend: "local", Size: 10,
	}
	if err := db.Create(unmigrated).Error; err != nil {
		t.Fatalf("create unmigrated file: %v", err)
	}

	for _, keys := range [][]string{nil, {}, {"", ""}} {
		fu, vu, err := updateDatabaseBackendWithDB(db, "s3", keys)
		if err != nil || fu != 0 || vu != 0 {
			t.Fatalf("empty verifiedKeys %v => (%d, %d, %v), want (0, 0, nil)", keys, fu, vu, err)
		}
	}

	// 2. >500 keys (1120 files + versions -> 3 chunks: 500 + 500 + 120) inside a single transaction.
	const totalMigrated = 1120
	files := make([]models.File, totalMigrated)
	versions := make([]models.FileVersion, totalMigrated)
	verifiedKeys := make([]string, 0, totalMigrated*2+2)
	for i := range totalMigrated {
		fKey := fmt.Sprintf("users/1/batch-file-%04d.enc", i)
		vKey := fmt.Sprintf("users/1/batch-ver-%04d.enc", i)
		fid := uuid.New()
		files[i] = models.File{
			ID: fid, UserID: u.ID, Filename: fmt.Sprintf("f%d.bin", i), OriginalName: fmt.Sprintf("f%d.bin", i),
			ObjectKey: fKey, VirtualPath: "/", StorageBackend: "local", Size: 10,
		}
		versions[i] = models.FileVersion{
			ID: uuid.New(), FileID: fid, UserID: u.ID, VersionNumber: 1,
			ObjectKey: vKey, StorageBackend: "local", Size: 10,
		}
		verifiedKeys = append(verifiedKeys, fKey, vKey)
	}
	// Include duplicates and an empty string to ensure deduplication & sanitization.
	verifiedKeys = append(verifiedKeys, files[0].ObjectKey, "")

	if err := db.CreateInBatches(files, 200).Error; err != nil {
		t.Fatalf("CreateInBatches(files): %v", err)
	}
	if err := db.CreateInBatches(versions, 200).Error; err != nil {
		t.Fatalf("CreateInBatches(versions): %v", err)
	}

	fu, vu, err := updateDatabaseBackendWithDB(db, "s3", verifiedKeys)
	if err != nil {
		t.Fatalf("batched updateDatabaseBackendWithDB: %v", err)
	}
	if fu != totalMigrated || vu != totalMigrated {
		t.Fatalf("batched update = (files=%d, versions=%d), want (%d, %d)", fu, vu, totalMigrated, totalMigrated)
	}

	var gotUnmigrated models.File
	if err := db.Where("id = ?", unmigrated.ID).First(&gotUnmigrated).Error; err != nil {
		t.Fatalf("lookup unmigrated: %v", err)
	}
	if gotUnmigrated.StorageBackend != "local" {
		t.Fatalf("unmigrated concurrent file storage_backend = %q, want local", gotUnmigrated.StorageBackend)
	}
}
