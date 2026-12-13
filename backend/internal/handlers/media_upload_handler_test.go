package handlers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func setupMediaAndUploadHandlerTest(t *testing.T) (*gin.Engine, *services.FileService, *models.User) {
	t.Helper()
	gin.SetMode(gin.TestMode)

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
		Username: "tester",
		Email:    "tester@example.com",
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
	settingsSvc := services.NewSettingsService(settingsRepo, userRepo, cfg)
	kek := bytes.Repeat([]byte{0x42}, 32)

	fileSvc, err := services.NewFileService(fileRepo, starRepo, starFolderRepo, backend, kek, settingsSvc, nil)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}
	uploadSvc, err := services.NewUploadService(nil, fileSvc, settingsSvc, t.TempDir())
	if err != nil {
		t.Fatalf("NewUploadService: %v", err)
	}

	fileHandler := NewFileHandler(fileSvc, nil)
	uploadHandler := NewUploadHandler(uploadSvc)

	r := gin.New()
	auth := func(c *gin.Context) {
		c.Set("user_id", user.ID)
		c.Next()
	}
	r.GET("/api/files/media", auth, fileHandler.GetMediaTimeline)
	r.POST("/api/uploads/init", auth, uploadHandler.InitUpload)
	return r, fileSvc, user
}

func TestFileHandler_GetMediaTimeline(t *testing.T) {
	r, fileSvc, user := setupMediaAndUploadHandlerTest(t)
	ctx := context.Background()

	pngBytes := []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D}
	mp4Bytes := []byte{0x00, 0x00, 0x00, 0x18, 'f', 't', 'y', 'p', 'm', 'p', '4', '2', 0x00, 0x00, 0x00, 0x00, 'm', 'p', '4', '2', 'i', 's', 'o', 'm'}

	if _, err := fileSvc.StoreFromReader(ctx, user.ID, "a.png", "/", "", int64(len(pngBytes)), "image/png", bytes.NewReader(pngBytes)); err != nil {
		t.Fatalf("store png: %v", err)
	}
	if _, err := fileSvc.StoreFromReader(ctx, user.ID, "b.mp4", "/", "", int64(len(mp4Bytes)), "video/mp4", bytes.NewReader(mp4Bytes)); err != nil {
		t.Fatalf("store mp4: %v", err)
	}
	if _, err := fileSvc.StoreFromReader(ctx, user.ID, "c.txt", "/", "", 4, "text/plain", bytes.NewReader([]byte("txt1"))); err != nil {
		t.Fatalf("store txt: %v", err)
	}

	// Page 1 (limit=1, type=all) -> 200 OK, total=2, has_more=true, next_cursor non-empty
	w1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodGet, "/api/files/media?type=all&limit=1", nil)
	r.ServeHTTP(w1, req1)
	if w1.Code != http.StatusOK {
		t.Fatalf("page 1 status=%d body=%s", w1.Code, w1.Body.String())
	}
	var resp1 models.MediaTimelineResponse
	if err := json.Unmarshal(w1.Body.Bytes(), &resp1); err != nil {
		t.Fatalf("decode page 1: %v", err)
	}
	if resp1.Total != 2 || len(resp1.Files) != 1 || !resp1.HasMore || resp1.NextCursor == "" {
		t.Fatalf("unexpected page 1 payload: %+v", resp1)
	}

	// Page 2 with cursor
	w2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/api/files/media?type=all&limit=1&cursor="+resp1.NextCursor, nil)
	r.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("page 2 status=%d body=%s", w2.Code, w2.Body.String())
	}
	var resp2 models.MediaTimelineResponse
	if err := json.Unmarshal(w2.Body.Bytes(), &resp2); err != nil {
		t.Fatalf("decode page 2: %v", err)
	}
	if len(resp2.Files) != 1 || resp2.HasMore || resp2.Files[0].ID == resp1.Files[0].ID {
		t.Fatalf("unexpected page 2 payload: %+v", resp2)
	}

	// Filter type=video -> only 1 item
	wv := httptest.NewRecorder()
	r.ServeHTTP(wv, httptest.NewRequest(http.MethodGet, "/api/files/media?type=video", nil))
	if wv.Code != http.StatusOK {
		t.Fatalf("video filter status=%d", wv.Code)
	}
	var respV models.MediaTimelineResponse
	_ = json.Unmarshal(wv.Body.Bytes(), &respV)
	if respV.Total != 1 || len(respV.Files) != 1 || respV.Files[0].OriginalName != "b.mp4" {
		t.Fatalf("unexpected video filter response: %+v", respV)
	}

	// Bad limit -> 400
	wb := httptest.NewRecorder()
	r.ServeHTTP(wb, httptest.NewRequest(http.MethodGet, "/api/files/media?limit=-5", nil))
	if wb.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on negative limit, got %d", wb.Code)
	}
}

func TestUploadHandler_InitUpload_DeduplicationReturns200(t *testing.T) {
	r, fileSvc, user := setupMediaAndUploadHandlerTest(t)
	ctx := context.Background()

	payload := []byte("hello world pre-upload dedup content")
	sum := sha256.Sum256(payload)
	shaHex := hex.EncodeToString(sum[:])

	if _, err := fileSvc.StoreFromReader(ctx, user.ID, "existing.txt", "/", "", int64(len(payload)), "text/plain", bytes.NewReader(payload)); err != nil {
		t.Fatalf("StoreFromReader: %v", err)
	}

	// 1. Matching SHA256 + size -> 200 OK with deduplicated=true and file populated
	body1, _ := json.Marshal(services.InitUploadRequest{
		Filename:    "instant-copy.txt",
		Size:        int64(len(payload)),
		MimeType:    "text/plain",
		VirtualPath: "/Dup/",
		SHA256:      shaHex,
	})
	w1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodPost, "/api/uploads/init", bytes.NewReader(body1))
	req1.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w1, req1)
	if w1.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on deduplicated init, got %d body=%s", w1.Code, w1.Body.String())
	}
	var status1 services.UploadStatusResponse
	if err := json.Unmarshal(w1.Body.Bytes(), &status1); err != nil {
		t.Fatalf("decode dedup response: %v", err)
	}
	if !status1.Deduplicated || status1.File == nil || status1.File.OriginalName != "instant-copy.txt" {
		t.Fatalf("unexpected dedup response: %+v", status1)
	}

	// 2. Non-matching upload -> 201 Created with upload_id
	body2, _ := json.Marshal(services.InitUploadRequest{
		Filename:    "fresh.txt",
		Size:        128,
		MimeType:    "text/plain",
		VirtualPath: "/",
	})
	w2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/api/uploads/init", bytes.NewReader(body2))
	req2.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w2, req2)
	if w2.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created on new upload init, got %d body=%s", w2.Code, w2.Body.String())
	}
}
