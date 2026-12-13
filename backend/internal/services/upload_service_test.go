package services

import (
	"bytes"
	"context"
	"testing"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func TestUploadService_InMemoryFallbackChunkedUpload(t *testing.T) {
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

	user := &models.User{
		Username: "uploader",
		Email:    "uploader@example.com",
		Password: "hash",
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	backend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}

	fileRepo := repositories.NewFileRepository(db)
	starRepo := repositories.NewStarredFileRepository(db)
	starFolderRepo := repositories.NewStarredFolderRepository(db)
	userRepo := repositories.NewUserRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)

	cfg := &config.Config{
		Storage: config.StorageConfig{
			Limit:         100 * 1024 * 1024,
			MaxUploadSize: 50 * 1024 * 1024,
		},
	}
	settingsSvc := NewSettingsService(settingsRepo, userRepo, cfg)
	masterKey := makeTestMasterKey(0x55)

	fileSvc, err := NewFileService(fileRepo, starRepo, starFolderRepo, backend, masterKey, settingsSvc, nil)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}

	// nil redisClient -> AIO in-memory fallback!
	uploadSvc, err := NewUploadService(nil, fileSvc, settingsSvc, t.TempDir())
	if err != nil {
		t.Fatalf("NewUploadService(nil redis): %v", err)
	}

	// 2.5 MiB payload split into 3 chunks of 1 MiB.
	chunk0 := bytes.Repeat([]byte("A"), int(MinUploadChunkSize))
	chunk1 := bytes.Repeat([]byte("B"), int(MinUploadChunkSize))
	chunk2 := bytes.Repeat([]byte("C"), 512*1024)
	fullPayload := append(append(append([]byte{}, chunk0...), chunk1...), chunk2...)

	initRes, err := uploadSvc.InitUpload(ctx, user.ID, InitUploadRequest{
		Filename:    "archive.bin",
		Size:        int64(len(fullPayload)),
		MimeType:    "application/octet-stream",
		VirtualPath: "/Uploads/",
		ChunkSize:   MinUploadChunkSize,
	})
	if err != nil {
		t.Fatalf("InitUpload: %v", err)
	}
	if initRes.TotalChunks != 3 {
		t.Fatalf("TotalChunks = %d, want 3", initRes.TotalChunks)
	}

	// Upload chunks out of order: 2, 0, 1.
	if res, err := uploadSvc.UploadChunk(ctx, user.ID, initRes.UploadID, 2, bytes.NewReader(chunk2)); err != nil || res.UploadedCount != 1 {
		t.Fatalf("UploadChunk(2): res=%+v err=%v", res, err)
	}
	if res, err := uploadSvc.UploadChunk(ctx, user.ID, initRes.UploadID, 0, bytes.NewReader(chunk0)); err != nil || res.UploadedCount != 2 {
		t.Fatalf("UploadChunk(0): res=%+v err=%v", res, err)
	}

	status, err := uploadSvc.GetUploadStatus(ctx, user.ID, initRes.UploadID)
	if err != nil {
		t.Fatalf("GetUploadStatus: %v", err)
	}
	if len(status.UploadedChunks) != 2 || status.UploadedChunks[0] != 0 || status.UploadedChunks[1] != 2 {
		t.Fatalf("unexpected UploadedChunks: %v", status.UploadedChunks)
	}

	if res, err := uploadSvc.UploadChunk(ctx, user.ID, initRes.UploadID, 1, bytes.NewReader(chunk1)); err != nil || res.UploadedCount != 3 {
		t.Fatalf("UploadChunk(1): res=%+v err=%v", res, err)
	}

	fileModel, err := uploadSvc.CompleteUpload(ctx, user.ID, initRes.UploadID)
	if err != nil {
		t.Fatalf("CompleteUpload: %v", err)
	}
	if fileModel.Size != int64(len(fullPayload)) || fileModel.OriginalName != "archive.bin" {
		t.Fatalf("unexpected completed file: %+v", fileModel)
	}

	// Download and verify decrypted content matches fullPayload byte-for-byte.
	var gotBuf bytes.Buffer
	if err := fileSvc.StreamFile(ctx, fileModel, nil, &gotBuf); err != nil {
		t.Fatalf("StreamFile: %v", err)
	}
	if !bytes.Equal(gotBuf.Bytes(), fullPayload) {
		t.Fatalf("decrypted payload mismatch (got %d bytes, want %d bytes)", gotBuf.Len(), len(fullPayload))
	}

	// Session should be cleaned up after completion.
	if _, err := uploadSvc.GetUploadStatus(ctx, user.ID, initRes.UploadID); err != ErrUploadNotFound {
		t.Fatalf("expected ErrUploadNotFound after completion, got %v", err)
	}

	// Verify CancelUpload cleans up an active in-memory session.
	init2, err := uploadSvc.InitUpload(ctx, user.ID, InitUploadRequest{
		Filename: "cancel-me.txt",
		Size:     16,
	})
	if err != nil {
		t.Fatalf("InitUpload #2: %v", err)
	}
	if err := uploadSvc.CancelUpload(ctx, user.ID, init2.UploadID); err != nil {
		t.Fatalf("CancelUpload: %v", err)
	}
	if _, err := uploadSvc.GetUploadStatus(ctx, user.ID, init2.UploadID); err != ErrUploadNotFound {
		t.Fatalf("expected ErrUploadNotFound after cancel, got %v", err)
	}
}
