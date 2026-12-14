package handlers

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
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

type staticQuotaProvider struct {
	maxUpload int64
	limit     int64
}

func (q *staticQuotaProvider) GetUserStorageLimit(uint) int64 { return q.limit }
func (q *staticQuotaProvider) GetMaxUploadSize() int64        { return q.maxUpload }

func TestHandlers_SecurityHardening(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	if err := db.AutoMigrate(&models.User{}, &models.File{}, &models.FileVersion{}, &models.SharedFile{}, &models.DropBox{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}
	user := &models.User{Username: "sec_tester", Email: "sec@example.com", Password: "hash"}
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
	shareRepo := repositories.NewSharedFileRepository(db)
	dropBoxRepo := repositories.NewDropBoxRepository(db)
	quota := &staticQuotaProvider{maxUpload: 64 * 1024} // 64 KiB max upload

	fileSvc, err := services.NewFileService(fileRepo, nil, nil, backend, kek, quota, nil)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}
	shareSvc := services.NewShareService(shareRepo, fileRepo, fileSvc, "handler-test-secret")
	dropBoxSvc := services.NewDropBoxService(dropBoxRepo, fileSvc, quota, "handler-test-secret")

	fileHandler := NewFileHandler(fileSvc, nil)
	shareHandler := NewShareHandler(shareSvc, "never")
	dropBoxHandler := NewDropBoxHandler(dropBoxSvc, "never")

	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("user_id", user.ID)
		c.Set("username", user.Username)
		c.Next()
	})
	r.POST("/api/files/upload", fileHandler.Upload)
	r.GET("/api/files/:id/download", fileHandler.DownloadFile)
	r.POST("/api/files/batch", fileHandler.BatchAction)
	r.POST("/api/files/batch-download", fileHandler.BatchDownload)
	r.POST("/api/files/copy", fileHandler.CopyFiles)
	r.GET("/api/files/recent", fileHandler.GetRecentFiles)
	r.GET("/api/public/share/:token", shareHandler.GetSharedFile)
	r.GET("/api/public/drop/:token", dropBoxHandler.GetPublicDropBox)

	ctx := context.Background()

	// 1. SEC-10: Oversized multipart Upload returns 413 cleanly via MaxBytesReader.
	t.Run("SEC-10 oversized multipart upload returns 413", func(t *testing.T) {
		// maxUpload (64 KiB) + 4 MiB overhead = 4,259,840 B; send 4.5 MiB body.
		oversized := bytes.Repeat([]byte("A"), (4<<20)+512*1024)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/files/upload", bytes.NewReader(oversized))
		req.Header.Set("Content-Type", "multipart/form-data; boundary=testbound")
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413 (body=%q)", rec.Code, rec.Body.String())
		}
	})

	// 2. SEC-63: Compressed file returns Accept-Ranges: none; uncompressed returns Accept-Ranges: bytes.
	t.Run("SEC-63 Accept-Ranges none for compressed streams", func(t *testing.T) {
		// Compressible text >= 1024 bytes triggers adaptive Zstd compression.
		compressible := bytes.Repeat([]byte("hello world repeated line for zstd compression\n"), 80)
		compFile, err := fileSvc.StoreFromReader(ctx, user.ID, "notes.txt", "/", "", int64(len(compressible)), "text/plain", bytes.NewReader(compressible))
		if err != nil {
			t.Fatalf("StoreFromReader(comp): %v", err)
		}
		if !compFile.IsCompressed {
			t.Fatalf("expected notes.txt to be stored with IsCompressed=true")
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/files/"+compFile.ID.String()+"/download", nil)
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("compressed download status = %d, want 200", rec.Code)
		}
		if got := rec.Header().Get("Accept-Ranges"); got != "none" {
			t.Fatalf("Accept-Ranges for compressed file = %q, want %q", got, "none")
		}

		// Tiny binary file is not compressed -> Accept-Ranges: bytes.
		rawFile, err := fileSvc.StoreFromReader(ctx, user.ID, "tiny.bin", "/", "", 16, "application/octet-stream", bytes.NewReader([]byte("0123456789abcdef")))
		if err != nil {
			t.Fatalf("StoreFromReader(raw): %v", err)
		}
		recRaw := httptest.NewRecorder()
		reqRaw := httptest.NewRequest(http.MethodGet, "/api/files/"+rawFile.ID.String()+"/download", nil)
		r.ServeHTTP(recRaw, reqRaw)
		if got := recRaw.Header().Get("Accept-Ranges"); got != "bytes" {
			t.Fatalf("Accept-Ranges for uncompressed file = %q, want %q", got, "bytes")
		}
	})

	// 3. SEC-45: Legacy stored SVG record receives frame-ancestors 'none' sandbox CSP.
	t.Run("SEC-45 SVG CSP includes frame-ancestors none", func(t *testing.T) {
		svgFile, err := fileSvc.StoreFromReader(ctx, user.ID, "icon.txt", "/", "", 32, "text/plain", bytes.NewReader([]byte("<svg xmlns='http://www.w3.org/2000/svg'/>"[:32])))
		if err != nil {
			t.Fatalf("StoreFromReader: %v", err)
		}
		// Simulate legacy pre-SEC-01 database row with image/svg+xml MIME type.
		if err := db.Model(&models.File{}).Where("id = ?", svgFile.ID).Update("mime_type", "image/svg+xml").Error; err != nil {
			t.Fatalf("update svg mime: %v", err)
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/files/"+svgFile.ID.String()+"/download?inline=true", nil)
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("svg download status = %d, want 200", rec.Code)
		}
		wantCSP := "default-src 'none'; frame-ancestors 'none'; sandbox"
		if got := rec.Header().Get("Content-Security-Policy"); got != wantCSP {
			t.Fatalf("SVG CSP = %q, want %q", got, wantCSP)
		}
	})

	// 4. SEC-35: Batch endpoints reject > 500 file_ids.
	t.Run("SEC-35 batch endpoints reject >500 file_ids", func(t *testing.T) {
		ids := make([]string, services.MaxBatchFileIDs+1)
		for i := range ids {
			ids[i] = uuid.New().String()
		}
		for _, tc := range []struct {
			path string
			body map[string]any
		}{
			{"/api/files/batch-download", map[string]any{"file_ids": ids}},
			{"/api/files/copy", map[string]any{"file_ids": ids, "target_path": "/"}},
			{"/api/files/batch", map[string]any{"action": "delete", "file_ids": ids}},
		} {
			raw, _ := json.Marshal(tc.body)
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, tc.path, bytes.NewReader(raw))
			req.Header.Set("Content-Type", "application/json")
			r.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s with 501 IDs: status = %d, want 400 (body=%q)", tc.path, rec.Code, rec.Body.String())
			}
		}
	})

	// 5. SEC-38: Locked share and locked Drop-Box return ONLY minimal JSON keys.
	t.Run("SEC-38 locked share and dropbox return minimal JSON", func(t *testing.T) {
		secretPDF := []byte("%PDF-1.7 confidential")
		f, err := fileSvc.StoreFromReader(ctx, user.ID, "secret-salary.pdf", "/", "", int64(len(secretPDF)), "application/pdf", bytes.NewReader(secretPDF))
		if err != nil {
			t.Fatalf("store secret file: %v", err)
		}
		share, err := shareSvc.CreateShare(user.ID, f.ID, models.CreateShareRequest{Password: "TopSecret!"})
		if err != nil {
			t.Fatalf("CreateShare: %v", err)
		}
		recShare := httptest.NewRecorder()
		reqShare := httptest.NewRequest(http.MethodGet, "/api/public/share/"+share.Token, nil)
		r.ServeHTTP(recShare, reqShare)
		if recShare.Code != http.StatusOK {
			t.Fatalf("locked share status = %d, want 200", recShare.Code)
		}
		var shareBody map[string]any
		if err := json.Unmarshal(recShare.Body.Bytes(), &shareBody); err != nil {
			t.Fatalf("unmarshal locked share: %v", err)
		}
		for _, forbidden := range []string{"filename", "name", "size", "mime_type", "downloads", "limit", "is_zk", "sender_note"} {
			if _, exists := shareBody[forbidden]; exists {
				t.Fatalf("locked share response leaked key %q: %s", forbidden, recShare.Body.String())
			}
		}

		box, err := dropBoxSvc.CreateDropBox(user.ID, models.CreateDropBoxRequest{
			Title:       "Board Merger Docs",
			Description: "Confidential M&A",
			FolderPath:  "/Merger",
			Password:    "TopSecret!",
		})
		if err != nil {
			t.Fatalf("CreateDropBox: %v", err)
		}
		recBox := httptest.NewRecorder()
		reqBox := httptest.NewRequest(http.MethodGet, "/api/public/drop/"+box.Token, nil)
		r.ServeHTTP(recBox, reqBox)
		if recBox.Code != http.StatusOK {
			t.Fatalf("locked dropbox status = %d, want 200", recBox.Code)
		}
		var boxBody map[string]any
		if err := json.Unmarshal(recBox.Body.Bytes(), &boxBody); err != nil {
			t.Fatalf("unmarshal locked dropbox: %v", err)
		}
		for _, forbidden := range []string{"title", "description", "pq_public_key", "upload_count", "remaining_bytes", "max_file_size", "max_total_size"} {
			if _, exists := boxBody[forbidden]; exists {
				t.Fatalf("locked dropbox response leaked key %q: %s", forbidden, recBox.Body.String())
			}
		}
	})

	// 6. SEC-68: writeFileServiceError hides raw 500 error details.
	t.Run("SEC-68 500 responses do not leak internal error strings", func(t *testing.T) {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodGet, "/api/files/test", nil)
		writeFileServiceError(c, gorm.ErrInvalidDB)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
		if bytes.Contains(rec.Body.Bytes(), []byte(gorm.ErrInvalidDB.Error())) {
			t.Fatalf("500 response leaked raw error string: %s", rec.Body.String())
		}
	})
}

func TestDownloadFolderPreCheckReturnsJSONErrorsBefore200(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open(sqlite): %v", err)
	}
	if err := db.AutoMigrate(&models.User{}, &models.File{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}

	user := &models.User{Username: "zip_tester", Email: "zip@example.com", Password: "hash"}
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
	fileSvc, err := services.NewFileService(fileRepo, nil, nil, backend, kek, nil, nil)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}

	ctx := context.Background()
	if _, err := fileSvc.StoreFromReader(ctx, user.ID, "readme.txt", "/Project/Sub/", "", 11, "text/plain", bytes.NewReader([]byte("hello world"))); err != nil {
		t.Fatalf("StoreFromReader: %v", err)
	}
	// Seed an oversized folder metadata row exceeding MaxZipTotalBytes (10 GiB).
	if err := db.Create(&models.File{
		ID:            uuid.New(),
		UserID:        user.ID,
		Filename:      "giant.bin",
		OriginalName:  "giant.bin",
		ObjectKey:     "users/1/giant.enc",
		VirtualPath:   "/Huge/",
		MimeType:      "application/octet-stream",
		Size:          services.MaxZipTotalBytes + 1,
		EncryptedSize: services.MaxZipTotalBytes + 1024,
	}).Error; err != nil {
		t.Fatalf("create oversized file row: %v", err)
	}

	handler := NewFileHandler(fileSvc, nil)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("user_id", user.ID)
		c.Next()
	})
	r.GET("/api/files/download-folder", handler.DownloadFolder)

	// 1. Missing/empty folder -> 404 JSON (NEVER premature 200 application/zip!).
	rec404 := httptest.NewRecorder()
	req404 := httptest.NewRequest(http.MethodGet, "/api/files/download-folder?path=/DoesNotExist", nil)
	r.ServeHTTP(rec404, req404)
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("P0-2: missing folder status = %d, want 404 (body=%q)", rec404.Code, rec404.Body.String())
	}
	if ct := rec404.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("P0-2: missing folder Content-Type = %q, want application/json", ct)
	}

	// 2. Oversized folder (> MaxZipTotalBytes) -> 413 JSON (NEVER premature 200 0-byte zip!).
	rec413 := httptest.NewRecorder()
	req413 := httptest.NewRequest(http.MethodGet, "/api/files/download-folder?path=/Huge", nil)
	r.ServeHTTP(rec413, req413)
	if rec413.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("P0-2: oversized folder status = %d, want 413 (body=%q)", rec413.Code, rec413.Body.String())
	}
	if ct := rec413.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("P0-2: oversized folder Content-Type = %q, want application/json", ct)
	}

	// 3. Valid folder -> 200 application/zip with readable entry.
	recOK := httptest.NewRecorder()
	reqOK := httptest.NewRequest(http.MethodGet, "/api/files/download-folder?path=/Project", nil)
	r.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("valid folder status = %d, want 200 (body=%q)", recOK.Code, recOK.Body.String())
	}
	if ct := recOK.Header().Get("Content-Type"); ct != "application/zip" {
		t.Fatalf("valid folder Content-Type = %q, want application/zip", ct)
	}
	zr, err := zip.NewReader(bytes.NewReader(recOK.Body.Bytes()), int64(recOK.Body.Len()))
	if err != nil || len(zr.File) != 1 || zr.File[0].Name != "Sub/readme.txt" {
		t.Fatalf("expected readable ZIP containing Sub/readme.txt, got err=%v files=%+v", err, zr)
	}
}

func TestDownloadFileCompressedRangeReturns200FullBody(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open(sqlite): %v", err)
	}
	if err := db.AutoMigrate(&models.User{}, &models.File{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}
	user := &models.User{Username: "comp_range", Email: "cr@example.com", Password: "hash"}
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
	fileSvc, err := services.NewFileService(repositories.NewFileRepository(db), nil, nil, backend, kek, nil, nil)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}

	payload := bytes.Repeat([]byte("zstd compressible payload line for range security test\n"), 80)
	f, err := fileSvc.StoreFromReader(context.Background(), user.ID, "log.txt", "/", "", int64(len(payload)), "text/plain", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("StoreFromReader: %v", err)
	}
	if !f.IsCompressed {
		t.Fatalf("expected log.txt to be compressed")
	}

	handler := NewFileHandler(fileSvc, nil)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("user_id", user.ID)
		c.Next()
	})
	r.GET("/api/files/:id/download", handler.DownloadFile)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/files/"+f.ID.String()+"/download", nil)
	req.Header.Set("Range", "bytes=0-15")
	r.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("P1-7: compressed file Range request status = %d, want 200 OK", rec.Code)
	}
	if got := rec.Header().Get("Accept-Ranges"); got != "none" {
		t.Fatalf("Accept-Ranges = %q, want none", got)
	}
	if got := rec.Header().Get("Content-Range"); got != "" {
		t.Fatalf("expected empty Content-Range on 200 OK compressed download, got %q", got)
	}
	if !bytes.Equal(rec.Body.Bytes(), payload) {
		t.Fatalf("expected full uncompressed body (%d bytes), got %d bytes", len(payload), rec.Body.Len())
	}
}

type spyHealthStorageBackend struct {
	storage.Backend
	healthCalls atomic.Int32
	fail        atomic.Bool
}

func (s *spyHealthStorageBackend) HealthCheck(ctx context.Context) error {
	s.healthCalls.Add(1)
	if s.fail.Load() {
		return errors.New("storage unreachable")
	}
	return s.Backend.HealthCheck(ctx)
}

func TestHealthHandler_ReadyzStorageHealthCache(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open(sqlite): %v", err)
	}
	local, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	defer local.Close()

	spy := &spyHealthStorageBackend{Backend: local}
	h := NewHealthHandler(db, nil, spy, &config.Config{
		Storage: config.StorageConfig{Backend: "local"},
	})
	if h.storageHealthCacheTTL() != 5*time.Second {
		t.Fatalf("default storage health cache TTL = %v, want 5s", h.storageHealthCacheTTL())
	}
	// Shorten TTL in test to verify cache hit AND expiry cleanly.
	h.storageHealthTTL = 80 * time.Millisecond

	r := gin.New()
	r.GET("/readyz", h.Readyz)

	for i := 0; i < 5; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("probe %d: status=%d, want 200", i, rec.Code)
		}
	}
	if calls := spy.healthCalls.Load(); calls != 1 {
		t.Fatalf("expected 5 rapid /readyz probes to hit storageBackend.HealthCheck only ONCE, got %d", calls)
	}

	// After TTL elapses, next probe re-checks storage and reflects degraded state (503).
	time.Sleep(100 * time.Millisecond)
	spy.fail.Store(true)
	recFail := httptest.NewRecorder()
	r.ServeHTTP(recFail, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if recFail.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 after storage health failure post-TTL, got %d", recFail.Code)
	}
	if calls := spy.healthCalls.Load(); calls != 2 {
		t.Fatalf("expected exactly 2 HealthCheck calls after TTL expiry, got %d", calls)
	}
}

