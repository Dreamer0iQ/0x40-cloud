package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

func TestDownloadFileAndVersionPreCheckMissingObjectReturnsJSON404(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open(sqlite): %v", err)
	}
	if err := db.AutoMigrate(&models.User{}, &models.File{}, &models.FileVersion{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}

	user := &models.User{
		Username: "dl_tester",
		Email:    "dl@example.com",
		Password: "hash",
	}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	backend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	kek, err := crypto.GenerateRandomKEK()
	if err != nil {
		t.Fatalf("GenerateRandomKEK: %v", err)
	}

	fileRepo := repositories.NewFileRepository(db)
	verRepo := repositories.NewFileVersionRepository(db)
	fileSvc, err := services.NewFileService(fileRepo, nil, nil, backend, kek, nil, nil)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}
	fileSvc.SetVersionRepository(verRepo)
	fileSvc.SetMaxVersionsProvider(func() int { return 5 })

	// Store v1 and overwrite with v2 so both active file and historical version exist.
	ctx := context.Background()
	f1, err := fileSvc.StoreFromReader(ctx, user.ID, "doc.txt", "/", "", 10, "text/plain", bytes.NewReader([]byte("0123456789")))
	if err != nil {
		t.Fatalf("StoreFromReader v1: %v", err)
	}
	v1Key := f1.ObjectKey

	f2, err := fileSvc.StoreFromReader(ctx, user.ID, "doc.txt", "/", "", 10, "text/plain", bytes.NewReader([]byte("abcdefghij")))
	if err != nil {
		t.Fatalf("StoreFromReader v2: %v", err)
	}
	_, versions, err := fileSvc.ListFileVersions(f2.ID, user.ID)
	if err != nil || len(versions) != 1 {
		t.Fatalf("ListFileVersions: len=%d err=%v", len(versions), err)
	}

	// Delete BOTH physical blobs from storage so downloads must fail BEFORE writing HTTP 200.
	if err := backend.Delete(ctx, f2.ObjectKey); err != nil {
		t.Fatalf("delete active blob: %v", err)
	}
	if err := backend.Delete(ctx, v1Key); err != nil {
		t.Fatalf("delete version blob: %v", err)
	}

	handler := NewFileHandler(fileSvc, nil)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("user_id", user.ID)
		c.Next()
	})
	r.GET("/api/files/:id/download", handler.DownloadFile)
	r.GET("/api/files/:id/versions/:version_id/download", handler.DownloadVersion)

	// 1. Missing active file object -> clean 404 JSON (not truncated 200 OK!).
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/files/"+f2.ID.String()+"/download", nil)
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("DownloadFile missing blob status = %d, want 404 (body=%q)", rec.Code, rec.Body.String())
	}
	var errBody map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &errBody); err != nil || errBody["error"] == nil {
		t.Fatalf("expected clean JSON error body for DownloadFile, got %q", rec.Body.String())
	}

	// 2. Missing active file with Range header -> clean 404 JSON (not truncated 206!).
	recRange := httptest.NewRecorder()
	reqRange := httptest.NewRequest(http.MethodGet, "/api/files/"+f2.ID.String()+"/download", nil)
	reqRange.Header.Set("Range", "bytes=0-4")
	r.ServeHTTP(recRange, reqRange)
	if recRange.Code != http.StatusNotFound {
		t.Fatalf("DownloadFile Range missing blob status = %d, want 404 (body=%q)", recRange.Code, recRange.Body.String())
	}

	// 3. Missing version blob -> clean 404 JSON (not truncated 200 OK!).
	recVer := httptest.NewRecorder()
	reqVer := httptest.NewRequest(http.MethodGet, "/api/files/"+f2.ID.String()+"/versions/"+versions[0].ID.String()+"/download", nil)
	r.ServeHTTP(recVer, reqVer)
	if recVer.Code != http.StatusNotFound {
		t.Fatalf("DownloadVersion missing blob status = %d, want 404 (body=%q)", recVer.Code, recVer.Body.String())
	}
	errBody = nil
	if err := json.Unmarshal(recVer.Body.Bytes(), &errBody); err != nil || errBody["error"] == nil {
		t.Fatalf("expected clean JSON error body for DownloadVersion, got %q", recVer.Body.String())
	}

	// 4. Missing E2EE raw blob -> clean 404 JSON.
	e2eeFile := &models.File{
		ID:            uuid.New(),
		UserID:        user.ID,
		Filename:      "secret.bin",
		OriginalName:  "secret.bin",
		ObjectKey:     "users/1/missing-e2ee.enc",
		VirtualPath:   "/",
		MimeType:      "application/octet-stream",
		Size:          32,
		EncryptedSize: 176,
		IsE2EE:        true,
	}
	if err := fileRepo.Create(e2eeFile); err != nil {
		t.Fatalf("create e2ee file: %v", err)
	}
	recE2EE := httptest.NewRecorder()
	reqE2EE := httptest.NewRequest(http.MethodGet, "/api/files/"+e2eeFile.ID.String()+"/download", nil)
	r.ServeHTTP(recE2EE, reqE2EE)
	if recE2EE.Code != http.StatusNotFound {
		t.Fatalf("DownloadFile E2EE missing blob status = %d, want 404 (body=%q)", recE2EE.Code, recE2EE.Body.String())
	}
}
