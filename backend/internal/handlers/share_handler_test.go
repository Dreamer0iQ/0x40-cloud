package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

type handlerFaultyStorage struct {
	storage.Backend
	failGet atomic.Pointer[error]
}

func (f *handlerFaultyStorage) setGetErr(err error) {
	if err == nil {
		f.failGet.Store(nil)
		return
	}
	f.failGet.Store(&err)
}

func (f *handlerFaultyStorage) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	if errPtr := f.failGet.Load(); errPtr != nil {
		return nil, 0, *errPtr
	}
	return f.Backend.Get(ctx, key)
}

func (f *handlerFaultyStorage) GetRange(ctx context.Context, key string, offset, length int64) (io.ReadCloser, error) {
	if errPtr := f.failGet.Load(); errPtr != nil {
		return nil, *errPtr
	}
	return f.Backend.GetRange(ctx, key, offset, length)
}

func makeHandlerUploadFileHeader(t *testing.T, filename string, data []byte) *multipart.FileHeader {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, err := mw.CreateFormFile("file", filename)
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	if _, err := part.Write(data); err != nil {
		t.Fatalf("part.Write: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("mw.Close: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if err := req.ParseMultipartForm(int64(len(data)) + 4096); err != nil {
		t.Fatalf("ParseMultipartForm: %v", err)
	}
	return req.MultipartForm.File["file"][0]
}

func setupShareHandlerTest(t *testing.T) (*gin.Engine, *gorm.DB, *handlerFaultyStorage, *services.FileService, *services.ShareService, *models.User) {
	t.Helper()
	gin.SetMode(gin.TestMode)

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	if err := db.AutoMigrate(&models.User{}, &models.File{}, &models.FileVersion{}, &models.StarredFile{}, &models.StarredFolder{}, &models.SharedFile{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}
	user := &models.User{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "hash",
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	localBackend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	faulty := &handlerFaultyStorage{Backend: localBackend}

	fileRepo := repositories.NewFileRepository(db)
	shareRepo := repositories.NewSharedFileRepository(db)
	kek := bytes.Repeat([]byte{0x5A}, 32)
	fileSvc, err := services.NewFileService(fileRepo, nil, nil, faulty, kek, nil, nil)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}
	shareSvc := services.NewShareService(shareRepo, fileRepo, fileSvc, "share-handler-jwt-secret")
	handler := NewShareHandler(shareSvc, "false")

	r := gin.New()
	r.POST("/api/public/share/:token/unlock", handler.UnlockShare)
	r.GET("/api/public/share/:token/preview", handler.PreviewSharedFile)
	r.GET("/api/public/share/:token/download", handler.DownloadSharedFile)

	return r, db, faulty, fileSvc, shareSvc, user
}

func TestShareHandler_PreflightBefore200AndBurnPreservation(t *testing.T) {
	ctx := context.Background()
	router, db, faulty, fileSvc, shareSvc, user := setupShareHandlerTest(t)
	shareRepo := repositories.NewSharedFileRepository(db)

	payload := []byte("confidential burn-after-read document contents")
	fh := makeHandlerUploadFileHeader(t, "report.txt", payload)
	uploaded, err := fileSvc.UploadFile(ctx, user.ID, fh)
	if err != nil {
		t.Fatalf("UploadFile: %v", err)
	}

	// 1. Preview preflight: missing blob returns clean 404 JSON (NEVER 200 OK),
	// and transient S3 error returns clean 500 JSON (NEVER 200 OK).
	allowPrev := true
	previewShare, err := shareSvc.CreateShareWithContext(ctx, user.ID, uploaded.ID, models.CreateShareRequest{
		AllowPreview: &allowPrev,
	})
	if err != nil {
		t.Fatalf("CreateShare(preview): %v", err)
	}

	faulty.setGetErr(storage.ErrNotFound)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/public/share/"+previewShare.Token+"/preview", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("PreviewSharedFile on missing blob: expected 404, got %d body=%s", rec.Code, rec.Body.String())
	}

	faulty.setGetErr(errors.New("s3 503 transient outage"))
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/public/share/"+previewShare.Token+"/preview", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("PreviewSharedFile on S3 error: expected 500, got %d body=%s", rec.Code, rec.Body.String())
	}
	var errBody map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &errBody); err != nil || errBody["error"] != "internal server error" {
		t.Fatalf("expected clean generic 500 JSON, got %q", rec.Body.String())
	}

	// 2. Download preflight on Burn-After-Read share: failing storage returns 500 JSON and
	// MUST preserve the burn-after-read share with Downloads == 0!
	burnShare, err := shareSvc.CreateShareWithContext(ctx, user.ID, uploaded.ID, models.CreateShareRequest{
		BurnAfterRead: true,
	})
	if err != nil {
		t.Fatalf("CreateShare(burn): %v", err)
	}

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/public/share/"+burnShare.Token+"/download", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("DownloadSharedFile on S3 error: expected 500, got %d body=%s", rec.Code, rec.Body.String())
	}

	persisted, err := shareRepo.GetByToken(burnShare.Token)
	if err != nil || persisted == nil || persisted.Downloads != 0 {
		t.Fatalf("burn-after-read share was damaged by failed storage preflight: share=%+v err=%v", persisted, err)
	}

	// 3. Once storage recovers, DownloadSharedFile returns 200 OK with full payload AND burns the share!
	faulty.setGetErr(nil)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/public/share/"+burnShare.Token+"/download", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("DownloadSharedFile(recovered): expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	if !bytes.Equal(rec.Body.Bytes(), payload) {
		t.Fatalf("DownloadSharedFile payload mismatch: got %q want %q", rec.Body.String(), string(payload))
	}

	// Subsequent download must return 404 (share burned).
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/public/share/"+burnShare.Token+"/download", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after burn-after-read download completed, got %d", rec.Code)
	}
}

func TestShareHandler_UnlockLockoutReturns429(t *testing.T) {
	ctx := context.Background()
	router, _, _, fileSvc, shareSvc, user := setupShareHandlerTest(t)

	fh := makeHandlerUploadFileHeader(t, "locked.txt", []byte("secret"))
	uploaded, err := fileSvc.UploadFile(ctx, user.ID, fh)
	if err != nil {
		t.Fatalf("UploadFile: %v", err)
	}
	share, err := shareSvc.CreateShareWithContext(ctx, user.ID, uploaded.ID, models.CreateShareRequest{
		Password: "RightPassword!2026",
	})
	if err != nil {
		t.Fatalf("CreateShare: %v", err)
	}

	for i := 1; i <= 19; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/public/share/"+share.Token+"/unlock", bytes.NewBufferString(`{"password":"wrong"}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i, rec.Code)
		}
	}

	// 20th wrong password triggers 429 Too Many Requests.
	req20 := httptest.NewRequest(http.MethodPost, "/api/public/share/"+share.Token+"/unlock", bytes.NewBufferString(`{"password":"wrong"}`))
	req20.Header.Set("Content-Type", "application/json")
	rec20 := httptest.NewRecorder()
	router.ServeHTTP(rec20, req20)
	if rec20.Code != http.StatusTooManyRequests {
		t.Fatalf("20th attempt: expected 429, got %d body=%s", rec20.Code, rec20.Body.String())
	}

	// Subsequent attempt even with the correct password returns 429 Too Many Requests.
	reqRight := httptest.NewRequest(http.MethodPost, "/api/public/share/"+share.Token+"/unlock", bytes.NewBufferString(`{"password":"RightPassword!2026"}`))
	reqRight.Header.Set("Content-Type", "application/json")
	recRight := httptest.NewRecorder()
	router.ServeHTTP(recRight, reqRight)
	if recRight.Code != http.StatusTooManyRequests {
		t.Fatalf("locked token with right password: expected 429, got %d", recRight.Code)
	}
}
