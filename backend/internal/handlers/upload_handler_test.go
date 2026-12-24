package handlers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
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

func setupPreconditionAndPaginationRouter(t *testing.T) (*gin.Engine, *services.FileService, *models.User) {
	t.Helper()
	gin.SetMode(gin.TestMode)

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open(sqlite): %v", err)
	}
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = sqlDB.Close() })

	if err := config.RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}

	user := &models.User{
		Username: "precond_user",
		Email:    "precond@example.com",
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
	t.Cleanup(func() { _ = backend.Close() })

	fileRepo := repositories.NewFileRepository(db)
	verRepo := repositories.NewFileVersionRepository(db)
	starRepo := repositories.NewStarredFileRepository(db)
	starFolderRepo := repositories.NewStarredFolderRepository(db)
	userRepo := repositories.NewUserRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)
	cfg := &config.Config{
		Storage: config.StorageConfig{
			Limit:         200 * 1024 * 1024,
			MaxUploadSize: 100 * 1024 * 1024,
		},
	}
	settingsSvc := services.NewSettingsService(settingsRepo, userRepo, cfg)
	kek := bytes.Repeat([]byte{0x55}, 32)

	fileSvc, err := services.NewFileService(fileRepo, starRepo, starFolderRepo, backend, kek, settingsSvc, nil)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}
	fileSvc.SetVersionRepository(verRepo)
	fileSvc.SetMaxVersionsProvider(func() int { return 5 })

	uploadSvc, err := services.NewUploadService(nil, fileSvc, settingsSvc, t.TempDir())
	if err != nil {
		t.Fatalf("NewUploadService: %v", err)
	}

	fileHandler := NewFileHandler(fileSvc, nil)
	uploadHandler := NewUploadHandler(uploadSvc)

	r := gin.New()
	auth := func(c *gin.Context) {
		c.Set("user_id", user.ID)
		c.Set("username", user.Username)
		c.Next()
	}
	r.GET("/api/files", auth, fileHandler.GetUserFiles)
	r.POST("/api/files/upload", auth, fileHandler.Upload)
	r.PUT("/api/files/:id/content", auth, fileHandler.UpdateFileContent)
	r.DELETE("/api/files/:id", auth, fileHandler.DeleteFile)
	r.POST("/api/uploads/init", auth, uploadHandler.InitUpload)
	r.PUT("/api/uploads/:upload_id/chunk/:index", auth, uploadHandler.UploadChunk)
	r.POST("/api/uploads/:upload_id/complete", auth, uploadHandler.CompleteUpload)

	return r, fileSvc, user
}

func makeMultipartUploadRequest(t *testing.T, filename, virtualPath string, body []byte) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if virtualPath != "" {
		if err := mw.WriteField("virtual_path", virtualPath); err != nil {
			t.Fatalf("WriteField: %v", err)
		}
	}
	fw, err := mw.CreateFormFile("file", filename)
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	if _, err := fw.Write(body); err != nil {
		t.Fatalf("fw.Write: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("mw.Close: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/files/upload", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return req
}

func sha256HexBytes(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestFileAndUploadHandlers_PreconditionsAndEmptyQuotedIfMatch(t *testing.T) {
	r, _, _ := setupPreconditionAndPaginationRouter(t)

	v1 := []byte("version one payload")
	v1SHA := sha256HexBytes(v1)
	v2 := []byte("version two payload")
	v2SHA := sha256HexBytes(v2)
	wrongSHA := strings.Repeat("0", 64)

	// 1. Direct upload: empty-quoted If-Match / weak empty If-Match / empty X-Expected-SHA256 MUST fail closed with 412.
	for _, tc := range []struct {
		header string
		value  string
	}{
		{"If-Match", `""`},
		{"If-Match", `W/""`},
		{"If-Match", `w/"   "`},
		{"X-Expected-SHA256", `""`},
		{"X-Expected-SHA256", `W/""`},
	} {
		w := httptest.NewRecorder()
		req := makeMultipartUploadRequest(t, "note.txt", "/Docs/", v1)
		req.Header.Set(tc.header, tc.value)
		r.ServeHTTP(w, req)
		if w.Code != http.StatusPreconditionFailed {
			t.Fatalf("direct upload %s=%s status=%d, want 412 (body=%s)", tc.header, tc.value, w.Code, w.Body.String())
		}
	}

	// 2. Direct upload: If-None-Match: * succeeds when file does not exist (201), then fails with 412 on duplicate.
	wCreate := httptest.NewRecorder()
	reqCreate := makeMultipartUploadRequest(t, "note.txt", "/Docs/", v1)
	reqCreate.Header.Set("If-None-Match", "*")
	r.ServeHTTP(wCreate, reqCreate)
	if wCreate.Code != http.StatusCreated {
		t.Fatalf("direct upload If-None-Match:* create status=%d body=%s", wCreate.Code, wCreate.Body.String())
	}
	var created models.File
	if err := json.Unmarshal(wCreate.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created file: %v", err)
	}
	if created.SHA256 != v1SHA {
		t.Fatalf("created sha256=%s, want %s", created.SHA256, v1SHA)
	}

	wDup := httptest.NewRecorder()
	reqDup := makeMultipartUploadRequest(t, "note.txt", "/Docs/", v2)
	reqDup.Header.Set("If-None-Match", "*")
	r.ServeHTTP(wDup, reqDup)
	if wDup.Code != http.StatusPreconditionFailed {
		t.Fatalf("direct upload If-None-Match:* existing status=%d, want 412 (body=%s)", wDup.Code, wDup.Body.String())
	}

	// 3. Direct upload: mismatched If-Match -> 412; matching If-Match -> 201.
	wBadMatch := httptest.NewRecorder()
	reqBadMatch := makeMultipartUploadRequest(t, "note.txt", "/Docs/", v2)
	reqBadMatch.Header.Set("If-Match", `"`+wrongSHA+`"`)
	r.ServeHTTP(wBadMatch, reqBadMatch)
	if wBadMatch.Code != http.StatusPreconditionFailed {
		t.Fatalf("direct upload wrong If-Match status=%d, want 412", wBadMatch.Code)
	}

	wGoodMatch := httptest.NewRecorder()
	reqGoodMatch := makeMultipartUploadRequest(t, "note.txt", "/Docs/", v2)
	reqGoodMatch.Header.Set("If-Match", `"`+v1SHA+`"`)
	r.ServeHTTP(wGoodMatch, reqGoodMatch)
	if wGoodMatch.Code != http.StatusCreated {
		t.Fatalf("direct upload matching If-Match status=%d body=%s", wGoodMatch.Code, wGoodMatch.Body.String())
	}

	// 4. PUT /api/files/:id/content: If-Match: "" -> 412; wrong SHA -> 412; matching SHA -> 200.
	contentURL := fmt.Sprintf("/api/files/%s/content", created.ID)
	wEditEmpty := httptest.NewRecorder()
	reqEditEmpty := httptest.NewRequest(http.MethodPut, contentURL, strings.NewReader(`{"content":"edited"}`))
	reqEditEmpty.Header.Set("Content-Type", "application/json")
	reqEditEmpty.Header.Set("If-Match", `""`)
	r.ServeHTTP(wEditEmpty, reqEditEmpty)
	if wEditEmpty.Code != http.StatusPreconditionFailed {
		t.Fatalf("PUT /content If-Match:\"\" status=%d, want 412", wEditEmpty.Code)
	}

	wEditStale := httptest.NewRecorder()
	reqEditStale := httptest.NewRequest(http.MethodPut, contentURL, strings.NewReader(`{"content":"edited"}`))
	reqEditStale.Header.Set("Content-Type", "application/json")
	reqEditStale.Header.Set("If-Match", `"`+v1SHA+`"`)
	r.ServeHTTP(wEditStale, reqEditStale)
	if wEditStale.Code != http.StatusPreconditionFailed {
		t.Fatalf("PUT /content stale If-Match status=%d, want 412", wEditStale.Code)
	}

	v3 := []byte("version three edited via PUT")
	v3SHA := sha256HexBytes(v3)
	wEditOK := httptest.NewRecorder()
	reqEditOK := httptest.NewRequest(http.MethodPut, contentURL, bytes.NewReader(v3))
	reqEditOK.Header.Set("Content-Type", "text/plain")
	reqEditOK.Header.Set("If-Match", `"`+v2SHA+`"`)
	r.ServeHTTP(wEditOK, reqEditOK)
	if wEditOK.Code != http.StatusOK {
		t.Fatalf("PUT /content matching If-Match status=%d body=%s", wEditOK.Code, wEditOK.Body.String())
	}

	// 5. DELETE /api/files/:id: If-Match: "" -> 412; wrong SHA -> 412; matching SHA -> 200.
	deleteURL := fmt.Sprintf("/api/files/%s", created.ID)
	wDelEmpty := httptest.NewRecorder()
	reqDelEmpty := httptest.NewRequest(http.MethodDelete, deleteURL, nil)
	reqDelEmpty.Header.Set("If-Match", `""`)
	r.ServeHTTP(wDelEmpty, reqDelEmpty)
	if wDelEmpty.Code != http.StatusPreconditionFailed {
		t.Fatalf("DELETE If-Match:\"\" status=%d, want 412", wDelEmpty.Code)
	}

	wDelStale := httptest.NewRecorder()
	reqDelStale := httptest.NewRequest(http.MethodDelete, deleteURL, nil)
	reqDelStale.Header.Set("If-Match", `"`+v2SHA+`"`)
	r.ServeHTTP(wDelStale, reqDelStale)
	if wDelStale.Code != http.StatusPreconditionFailed {
		t.Fatalf("DELETE stale If-Match status=%d, want 412", wDelStale.Code)
	}

	wDelOK := httptest.NewRecorder()
	reqDelOK := httptest.NewRequest(http.MethodDelete, deleteURL, nil)
	reqDelOK.Header.Set("If-Match", `"`+v3SHA+`"`)
	r.ServeHTTP(wDelOK, reqDelOK)
	if wDelOK.Code != http.StatusOK {
		t.Fatalf("DELETE matching If-Match status=%d body=%s", wDelOK.Code, wDelOK.Body.String())
	}
}

func TestUploadHandler_ChunkedAndInstantDedupPreconditions(t *testing.T) {
	r, fileSvc, user := setupPreconditionAndPaginationRouter(t)
	ctx := context.Background()

	// Seed an existing target file AND a second file whose SHA-256 can trigger instant dedup.
	origPayload := []byte("original-chunked-target-content")
	origFile, err := fileSvc.StoreFromReader(ctx, user.ID, "target.bin", "/Sync/", "", int64(len(origPayload)), "application/octet-stream", bytes.NewReader(origPayload))
	if err != nil {
		t.Fatalf("seed target.bin: %v", err)
	}
	dedupSourcePayload := []byte("instant-dedup-source-bytes-payload")
	dedupSourceSHA := sha256HexBytes(dedupSourcePayload)
	if _, err := fileSvc.StoreFromReader(ctx, user.ID, "source.bin", "/Pool/", "", int64(len(dedupSourcePayload)), "application/octet-stream", bytes.NewReader(dedupSourcePayload)); err != nil {
		t.Fatalf("seed source.bin: %v", err)
	}
	wrongSHA := strings.Repeat("f", 64)

	postInit := func(reqBody services.InitUploadRequest, headers map[string]string) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(reqBody)
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/uploads/init", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		r.ServeHTTP(w, req)
		return w
	}

	// 1. Empty-quoted If-Match on InitUpload -> 412.
	wEmptyInit := postInit(services.InitUploadRequest{
		Filename:    "target.bin",
		Size:        128,
		VirtualPath: "/Sync/",
	}, map[string]string{"If-Match": `""`})
	if wEmptyInit.Code != http.StatusPreconditionFailed {
		t.Fatalf("InitUpload If-Match:\"\" status=%d, want 412 (body=%s)", wEmptyInit.Code, wEmptyInit.Body.String())
	}

	// 2. Instant SHA-256 dedup path MUST enforce preconditions (never clone/overwrite on mismatch!).
	wDedupConflict := postInit(services.InitUploadRequest{
		Filename:    "target.bin",
		Size:        int64(len(dedupSourcePayload)),
		MimeType:    "application/octet-stream",
		VirtualPath: "/Sync/",
		SHA256:      dedupSourceSHA,
	}, map[string]string{"If-None-Match": "*"})
	if wDedupConflict.Code != http.StatusPreconditionFailed {
		t.Fatalf("InitUpload dedup If-None-Match:* on existing file status=%d, want 412 (body=%s)", wDedupConflict.Code, wDedupConflict.Body.String())
	}

	wDedupWrongSHA := postInit(services.InitUploadRequest{
		Filename:    "target.bin",
		Size:        int64(len(dedupSourcePayload)),
		MimeType:    "application/octet-stream",
		VirtualPath: "/Sync/",
		SHA256:      dedupSourceSHA,
	}, map[string]string{"If-Match": `"` + wrongSHA + `"`})
	if wDedupWrongSHA.Code != http.StatusPreconditionFailed {
		t.Fatalf("InitUpload dedup wrong If-Match status=%d, want 412 (body=%s)", wDedupWrongSHA.Code, wDedupWrongSHA.Body.String())
	}

	// Verify target.bin was NOT overwritten by failed dedup attempts.
	reloaded, err := fileSvc.GetFileContext(ctx, origFile.ID, user.ID)
	if err != nil || reloaded.SHA256 != origFile.SHA256 {
		t.Fatalf("target.bin mutated after 412 dedup: got sha=%q want %q (err=%v)", reloaded.SHA256, origFile.SHA256, err)
	}

	// Matching If-Match on instant dedup succeeds with 200 OK and overwrites target.bin.
	wDedupOK := postInit(services.InitUploadRequest{
		Filename:    "target.bin",
		Size:        int64(len(dedupSourcePayload)),
		MimeType:    "application/octet-stream",
		VirtualPath: "/Sync/",
		SHA256:      dedupSourceSHA,
	}, map[string]string{"If-Match": `"` + origFile.SHA256 + `"`})
	if wDedupOK.Code != http.StatusOK {
		t.Fatalf("InitUpload dedup matching If-Match status=%d, want 200 (body=%s)", wDedupOK.Code, wDedupOK.Body.String())
	}
	var dedupResp services.UploadStatusResponse
	if err := json.Unmarshal(wDedupOK.Body.Bytes(), &dedupResp); err != nil {
		t.Fatalf("decode dedupResp: %v", err)
	}
	if !dedupResp.Deduplicated || dedupResp.File == nil || dedupResp.File.SHA256 != dedupSourceSHA {
		t.Fatalf("unexpected dedupResp: %+v", dedupResp)
	}

	// 3. Regular chunked upload: InitUpload with stale If-Match fails fast with 412.
	chunkPayload := bytes.Repeat([]byte("A"), 2048)
	wInitStale := postInit(services.InitUploadRequest{
		Filename:    "target.bin",
		Size:        int64(len(chunkPayload)),
		MimeType:    "application/octet-stream",
		VirtualPath: "/Sync/",
	}, map[string]string{"If-Match": `"` + origFile.SHA256 + `"`})
	if wInitStale.Code != http.StatusPreconditionFailed {
		t.Fatalf("InitUpload stale If-Match status=%d, want 412 (body=%s)", wInitStale.Code, wInitStale.Body.String())
	}

	// 4. Chunked upload initialized with matching If-Match, then file changes concurrently before CompleteUpload -> 412!
	wInitOK := postInit(services.InitUploadRequest{
		Filename:    "target.bin",
		Size:        int64(len(chunkPayload)),
		MimeType:    "application/octet-stream",
		VirtualPath: "/Sync/",
	}, map[string]string{"If-Match": `"` + dedupSourceSHA + `"`})
	if wInitOK.Code != http.StatusCreated {
		t.Fatalf("InitUpload matching If-Match status=%d, want 201 (body=%s)", wInitOK.Code, wInitOK.Body.String())
	}
	var initStatus services.UploadStatusResponse
	if err := json.Unmarshal(wInitOK.Body.Bytes(), &initStatus); err != nil {
		t.Fatalf("decode initStatus: %v", err)
	}

	// Upload chunk 0.
	wChunk := httptest.NewRecorder()
	reqChunk := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/uploads/%s/chunk/0", initStatus.UploadID), bytes.NewReader(chunkPayload))
	r.ServeHTTP(wChunk, reqChunk)
	if wChunk.Code != http.StatusOK {
		t.Fatalf("UploadChunk status=%d body=%s", wChunk.Code, wChunk.Body.String())
	}

	// Concurrent remote modification to target.bin before CompleteUpload!
	concurrentPayload := []byte("concurrent-remote-update")
	concurrentFile, err := fileSvc.StoreFromReader(ctx, user.ID, "target.bin", "/Sync/", "", int64(len(concurrentPayload)), "application/octet-stream", bytes.NewReader(concurrentPayload))
	if err != nil {
		t.Fatalf("concurrent StoreFromReader: %v", err)
	}

	// CompleteUpload WITHOUT headers MUST enforce the persisted session precondition from InitUpload -> 412!
	wCompPersisted := httptest.NewRecorder()
	r.ServeHTTP(wCompPersisted, httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/uploads/%s/complete", initStatus.UploadID), nil))
	if wCompPersisted.Code != http.StatusPreconditionFailed {
		t.Fatalf("CompleteUpload after concurrent change (persisted precondition) status=%d, want 412 (body=%s)", wCompPersisted.Code, wCompPersisted.Body.String())
	}

	// CompleteUpload with empty-quoted If-Match -> 412.
	wCompEmpty := httptest.NewRecorder()
	reqCompEmpty := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/uploads/%s/complete", initStatus.UploadID), nil)
	reqCompEmpty.Header.Set("If-Match", `""`)
	r.ServeHTTP(wCompEmpty, reqCompEmpty)
	if wCompEmpty.Code != http.StatusPreconditionFailed {
		t.Fatalf("CompleteUpload If-Match:\"\" status=%d, want 412", wCompEmpty.Code)
	}

	// CompleteUpload with mismatched explicit If-Match -> 412.
	wCompMismatch := httptest.NewRecorder()
	reqCompMismatch := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/uploads/%s/complete", initStatus.UploadID), nil)
	reqCompMismatch.Header.Set("If-Match", `"`+wrongSHA+`"`)
	r.ServeHTTP(wCompMismatch, reqCompMismatch)
	if wCompMismatch.Code != http.StatusPreconditionFailed {
		t.Fatalf("CompleteUpload mismatched If-Match status=%d, want 412", wCompMismatch.Code)
	}

	// CompleteUpload with matching explicit If-Match (current remote SHA) -> 201 Created!
	wCompOK := httptest.NewRecorder()
	reqCompOK := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/uploads/%s/complete", initStatus.UploadID), nil)
	reqCompOK.Header.Set("If-Match", `"`+concurrentFile.SHA256+`"`)
	r.ServeHTTP(wCompOK, reqCompOK)
	if wCompOK.Code != http.StatusCreated {
		t.Fatalf("CompleteUpload matching If-Match status=%d, want 201 (body=%s)", wCompOK.Code, wCompOK.Body.String())
	}
	var completedFile models.File
	if err := json.Unmarshal(wCompOK.Body.Bytes(), &completedFile); err != nil {
		t.Fatalf("decode completedFile: %v", err)
	}
	if completedFile.SHA256 != sha256HexBytes(chunkPayload) {
		t.Fatalf("completedFile sha256=%s, want %s", completedFile.SHA256, sha256HexBytes(chunkPayload))
	}
}

func TestFileHandler_GetUserFiles_PaginationHTTP(t *testing.T) {
	r, fileSvc, user := setupPreconditionAndPaginationRouter(t)
	ctx := context.Background()

	names := []string{"e.txt", "c.txt", "a.txt", "d.txt", "b.txt"}
	for _, name := range names {
		body := []byte("content-" + name)
		if _, err := fileSvc.StoreFromReader(ctx, user.ID, name, "/Pages/", "", int64(len(body)), "text/plain", bytes.NewReader(body)); err != nil {
			t.Fatalf("seed %s: %v", name, err)
		}
	}

	type pageResp struct {
		Files      []models.File `json:"files"`
		Total      int64         `json:"total"`
		Limit      int           `json:"limit"`
		Offset     int           `json:"offset"`
		HasMore    bool          `json:"has_more"`
		NextOffset int           `json:"next_offset"`
	}

	var collected []string
	offset := 0
	pages := 0
	for {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/files?limit=2&offset=%d", offset), nil)
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("GET /api/files?limit=2&offset=%d status=%d body=%s", offset, w.Code, w.Body.String())
		}
		var resp pageResp
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode page: %v", err)
		}
		if resp.Total != 5 || resp.Limit != 2 || resp.Offset != offset {
			t.Fatalf("unexpected page metadata: %+v", resp)
		}
		for _, f := range resp.Files {
			collected = append(collected, f.OriginalName)
		}
		pages++
		if !resp.HasMore {
			if resp.NextOffset != 5 {
				t.Fatalf("final page next_offset=%d, want 5", resp.NextOffset)
			}
			break
		}
		offset = resp.NextOffset
	}

	if pages != 3 {
		t.Fatalf("expected 3 pages for 5 items with limit=2, got %d", pages)
	}
	wantOrder := []string{"a.txt", "b.txt", "c.txt", "d.txt", "e.txt"}
	if strings.Join(collected, ",") != strings.Join(wantOrder, ",") {
		t.Fatalf("paginated order=%v, want %v", collected, wantOrder)
	}

	// Invalid limit/offset -> 400 Bad Request.
	for _, badQuery := range []string{"?limit=0", "?limit=-1", "?limit=abc", "?limit=2&offset=-5", "?limit=2&offset=nope"} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/files"+badQuery, nil))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("GET /api/files%s status=%d, want 400", badQuery, w.Code)
		}
	}

	// Legacy unpaginated GET /api/files still returns all 5 files.
	wAll := httptest.NewRecorder()
	r.ServeHTTP(wAll, httptest.NewRequest(http.MethodGet, "/api/files", nil))
	if wAll.Code != http.StatusOK {
		t.Fatalf("GET /api/files status=%d body=%s", wAll.Code, wAll.Body.String())
	}
	var allResp struct {
		Files []models.File `json:"files"`
	}
	if err := json.Unmarshal(wAll.Body.Bytes(), &allResp); err != nil {
		t.Fatalf("decode unpaginated response: %v", err)
	}
	if len(allResp.Files) != 5 {
		t.Fatalf("expected 5 files in unpaginated response, got %d", len(allResp.Files))
	}
}
