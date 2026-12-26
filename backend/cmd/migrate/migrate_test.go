package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

type spyBatchBackend struct {
	storage.Backend
	batchCalls atomic.Int32
	mu         sync.Mutex
	batchSizes []int
	deleted    []string
}

var _ storage.BatchDeleter = (*spyBatchBackend)(nil)

func (s *spyBatchBackend) DeleteBatch(ctx context.Context, keys []string) (int, error) {
	s.batchCalls.Add(1)
	s.mu.Lock()
	s.batchSizes = append(s.batchSizes, len(keys))
	s.mu.Unlock()

	n, err := storage.DeleteBatch(ctx, s.Backend, keys)
	s.mu.Lock()
	if err == nil {
		s.deleted = append(s.deleted, keys...)
	}
	s.mu.Unlock()
	return n, err
}

type failingPutBackend struct {
	storage.Backend
	failKey string
}

func (f *failingPutBackend) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	if key == f.failKey {
		return errors.New("simulated destination put error")
	}
	return f.Backend.Put(ctx, key, r, size)
}

func mustPutObj(t *testing.T, b storage.Backend, key string, payload []byte) {
	t.Helper()
	if err := b.Put(context.Background(), key, bytes.NewReader(payload), int64(len(payload))); err != nil {
		t.Fatalf("Put(%q): %v", key, err)
	}
}

func mustReadObj(t *testing.T, b storage.Backend, key string) []byte {
	t.Helper()
	rc, _, err := b.Get(context.Background(), key)
	if err != nil {
		t.Fatalf("Get(%q): %v", key, err)
	}
	defer rc.Close()
	data, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll(%q): %v", key, err)
	}
	return data
}

func TestRunMigration_UpdateDBRunsBeforeDeleteSourceViaDeleteBatch(t *testing.T) {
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

	objects := map[string][]byte{
		"users/1/a.enc":      []byte("ciphertext-alpha"),
		"users/2/b.enc":      bytes.Repeat([]byte("B"), 4096),
		"thumbs/1/t.enc":     []byte("thumb-ciphertext"),
		"_0x40/manifest.enc": []byte("manifest-ciphertext"),
	}
	for k, v := range objects {
		mustPutObj(t, srcLocal, k, v)
	}

	srcSpy := &spyBatchBackend{Backend: srcLocal}
	dbCalled := false
	var gotVerifiedKeys []string

	report, err := runMigration(ctx, srcSpy, dstLocal, storage.MigrateOptions{
		Concurrency:  4,
		DeleteSource: true,
	}, true, func(verifiedKeys []string) error {
		dbCalled = true
		gotVerifiedKeys = append([]string(nil), verifiedKeys...)
		// At the exact moment --update-db executes, ALL objects must ALREADY exist on dst
		// AND ZERO source objects may have been deleted yet.
		if srcSpy.batchCalls.Load() != 0 {
			return fmt.Errorf("DeleteBatch called prematurely before DB update (calls=%d)", srcSpy.batchCalls.Load())
		}
		for k, want := range objects {
			if _, statErr := srcLocal.Stat(ctx, k); statErr != nil {
				return fmt.Errorf("source object %q missing before DB update: %w", k, statErr)
			}
			got := mustReadObj(t, dstLocal, k)
			if !bytes.Equal(got, want) {
				return fmt.Errorf("destination object %q payload mismatch before DB update", k)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("runMigration: %v", err)
	}
	if !dbCalled {
		t.Fatalf("expected updateDBFn to be invoked")
	}
	if len(gotVerifiedKeys) != len(objects) {
		t.Fatalf("expected %d verifiedKeys passed to updateDBFn, got %v", len(objects), gotVerifiedKeys)
	}
	if report.Copied != int64(len(objects)) || report.Deleted != int64(len(objects)) || report.Failed != 0 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if srcSpy.batchCalls.Load() == 0 {
		t.Fatalf("expected post-DB source deletion to use storage.DeleteBatch")
	}
	for k, want := range objects {
		if _, statErr := srcLocal.Stat(ctx, k); !errors.Is(statErr, storage.ErrNotFound) {
			t.Fatalf("expected source object %q deleted after DB update, got err=%v", k, statErr)
		}
		if got := mustReadObj(t, dstLocal, k); !bytes.Equal(got, want) {
			t.Fatalf("destination object %q corrupted", k)
		}
	}
}

func TestRunMigration_UpdateDBFailurePreservesSourceObjects(t *testing.T) {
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

	mustPutObj(t, srcLocal, "users/1/keep.enc", []byte("must-survive"))
	srcSpy := &spyBatchBackend{Backend: srcLocal}

	dbErr := errors.New("database unreachable")
	report, err := runMigration(ctx, srcSpy, dstLocal, storage.MigrateOptions{
		Concurrency:  2,
		DeleteSource: true,
	}, true, func(_ []string) error {
		return dbErr
	})
	if !errors.Is(err, dbErr) {
		t.Fatalf("expected dbErr, got %v", err)
	}
	if report == nil || report.Deleted != 0 || srcSpy.batchCalls.Load() != 0 {
		t.Fatalf("expected 0 deletions when DB update fails, report=%+v batchCalls=%d", report, srcSpy.batchCalls.Load())
	}
	if _, statErr := srcLocal.Stat(ctx, "users/1/keep.enc"); statErr != nil {
		t.Fatalf("source object must be preserved when DB update fails: %v", statErr)
	}
}

func TestRunMigration_CopyFailureSkipsDBUpdateAndSourceDelete(t *testing.T) {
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

	mustPutObj(t, srcLocal, "users/1/ok.enc", []byte("ok"))
	mustPutObj(t, srcLocal, "users/1/fail.enc", []byte("fail"))

	srcSpy := &spyBatchBackend{Backend: srcLocal}
	dstFail := &failingPutBackend{Backend: dstLocal, failKey: "users/1/fail.enc"}
	dbCalled := false

	report, err := runMigration(ctx, srcSpy, dstFail, storage.MigrateOptions{
		Concurrency:  2,
		DeleteSource: true,
	}, true, func(_ []string) error {
		dbCalled = true
		return nil
	})
	if err == nil {
		t.Fatalf("expected error on copy failure")
	}
	if dbCalled {
		t.Fatalf("updateDBFn must not run when Pass 1 copy has failures")
	}
	if report == nil || report.Deleted != 0 || srcSpy.batchCalls.Load() != 0 {
		t.Fatalf("expected 0 deletions on copy failure, report=%+v", report)
	}
	for _, k := range []string{"users/1/ok.enc", "users/1/fail.enc"} {
		if _, statErr := srcLocal.Stat(ctx, k); statErr != nil {
			t.Fatalf("source object %q must remain intact: %v", k, statErr)
		}
	}
}

func TestRunMigration_DryRunNeverUpdatesDBOrDeletesSource(t *testing.T) {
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

	mustPutObj(t, srcLocal, "users/1/dry.enc", []byte("dry-run-data"))
	dbCalled := false

	report, err := runMigration(ctx, srcLocal, dstLocal, storage.MigrateOptions{
		Concurrency:  2,
		DryRun:       true,
		DeleteSource: true,
	}, true, func(_ []string) error {
		dbCalled = true
		return nil
	})
	if err != nil {
		t.Fatalf("runMigration(dry-run): %v", err)
	}
	if dbCalled {
		t.Fatalf("updateDBFn must not run in dry-run mode")
	}
	if report.Scanned != 1 || report.Copied != 0 || report.Deleted != 0 {
		t.Fatalf("unexpected dry-run report: %+v", report)
	}
	if _, statErr := dstLocal.Stat(ctx, "users/1/dry.enc"); !errors.Is(statErr, storage.ErrNotFound) {
		t.Fatalf("dst must not receive object during dry-run, err=%v", statErr)
	}
	if _, statErr := srcLocal.Stat(ctx, "users/1/dry.enc"); statErr != nil {
		t.Fatalf("src must retain object during dry-run: %v", statErr)
	}
}

func TestUpdateDatabaseBackendWithDB_SQLiteAndVerifiedKeyScoping(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "migrate.db")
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

	u := &models.User{Username: "mig_u", Email: "mig@example.com", Password: "h", Role: models.RoleUser, IsActive: true}
	if err := db.Create(u).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	f1 := &models.File{
		ID: uuid.New(), UserID: u.ID, Filename: "a.bin", OriginalName: "a.bin",
		ObjectKey: "users/1/a.enc", VirtualPath: "/", StorageBackend: "local", Size: 100,
	}
	f1Trash := &models.File{
		ID: uuid.New(), UserID: u.ID, Filename: "trash.bin", OriginalName: "trash.bin",
		ObjectKey: "users/1/trash.enc", VirtualPath: "/", StorageBackend: "local", Size: 50,
		DeletedAt: gorm.DeletedAt{Time: time.Now().UTC().Add(-time.Hour), Valid: true},
	}
	f2 := &models.File{
		ID: uuid.New(), UserID: u.ID, Filename: "b.bin", OriginalName: "b.bin",
		ObjectKey: "users/2/b.enc", VirtualPath: "/", StorageBackend: "local", Size: 200,
	}
	for _, f := range []*models.File{f1, f1Trash, f2} {
		if err := db.Create(f).Error; err != nil {
			t.Fatalf("create file %s: %v", f.ObjectKey, err)
		}
	}

	v1 := &models.FileVersion{
		ID: uuid.New(), FileID: f1.ID, UserID: u.ID, VersionNumber: 1,
		ObjectKey: "users/1/v1.enc", StorageBackend: "local", Size: 90,
	}
	v2 := &models.FileVersion{
		ID: uuid.New(), FileID: f2.ID, UserID: u.ID, VersionNumber: 1,
		ObjectKey: "users/2/v1.enc", StorageBackend: "local", Size: 190,
	}
	for _, v := range []*models.FileVersion{v1, v2} {
		if err := db.Create(v).Error; err != nil {
			t.Fatalf("create version %s: %v", v.ObjectKey, err)
		}
	}

	// Scoped verified-key update: must update ONLY verified active + trashed files and versions.
	filesUpdated, versionsUpdated, err := updateDatabaseBackendWithDB(db, "s3", []string{
		"users/1/a.enc",
		"users/1/trash.enc",
		"users/1/v1.enc",
	})
	if err != nil {
		t.Fatalf("updateDatabaseBackendWithDB(users/1/): %v", err)
	}
	if filesUpdated != 2 || versionsUpdated != 1 {
		t.Fatalf("scoped update = (files=%d, versions=%d), want (2, 1)", filesUpdated, versionsUpdated)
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

	checkFileBackend(f1.ID, "s3")
	checkFileBackend(f1Trash.ID, "s3")
	checkFileBackend(f2.ID, "local")
	checkVerBackend(v1.ID, "s3")
	checkVerBackend(v2.ID, "local")

	// Updating remaining verified keys; subsequent re-run with all keys is idempotent (0, 0).
	allKeys := []string{
		"users/1/a.enc",
		"users/1/trash.enc",
		"users/1/v1.enc",
		"users/2/b.enc",
		"users/2/v1.enc",
	}
	filesUpdated, versionsUpdated, err = updateDatabaseBackendWithDB(db, "s3", allKeys)
	if err != nil {
		t.Fatalf("updateDatabaseBackendWithDB(all): %v", err)
	}
	if filesUpdated != 1 || versionsUpdated != 1 {
		t.Fatalf("remaining update = (files=%d, versions=%d), want (1, 1)", filesUpdated, versionsUpdated)
	}
	checkFileBackend(f2.ID, "s3")
	checkVerBackend(v2.ID, "s3")

	filesUpdated, versionsUpdated, err = updateDatabaseBackendWithDB(db, "s3", allKeys)
	if err != nil || filesUpdated != 0 || versionsUpdated != 0 {
		t.Fatalf("idempotent re-run = (%d, %d, %v), want (0, 0, nil)", filesUpdated, versionsUpdated, err)
	}
}

func TestDeleteVerifiedSourceKeys_ChunksInto1000KeyBatches(t *testing.T) {
	ctx := context.Background()
	srcLocal, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	defer srcLocal.Close()

	srcSpy := &spyBatchBackend{Backend: srcLocal}
	keys := make([]string, 1050)
	for i := range keys {
		keys[i] = fmt.Sprintf("users/1/obj-%04d.enc", i)
	}
	// Delete on LocalBackend treats missing keys as idempotent no-op (deleted cleanly).
	var progressDeleted int
	deletedTotal, failedTotal, err := deleteVerifiedSourceKeys(ctx, srcSpy, keys, func(p storage.MigrateProgress) {
		if p.Action == "deleted" {
			progressDeleted++
		}
	})
	if err != nil || deletedTotal != 1050 || failedTotal != 0 || progressDeleted != 1050 {
		t.Fatalf("deleteVerifiedSourceKeys = (%d, %d, %v) progress=%d, want (1050, 0, nil)", deletedTotal, failedTotal, err, progressDeleted)
	}
	srcSpy.mu.Lock()
	sizes := append([]int(nil), srcSpy.batchSizes...)
	srcSpy.mu.Unlock()
	if len(sizes) != 2 || sizes[0] != 1000 || sizes[1] != 50 {
		t.Fatalf("expected chunk sizes [1000, 50], got %v", sizes)
	}
}
