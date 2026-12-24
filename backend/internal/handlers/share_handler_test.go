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
	"net/url"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

type failingReadCloser struct {
	io.Closer
	err error
}

func (f *failingReadCloser) Read([]byte) (int, error) {
	return 0, f.err
}

type handlerFaultyStorage struct {
	storage.Backend
	failGet  atomic.Pointer[error]
	failRead atomic.Pointer[error]
}

func (f *handlerFaultyStorage) setGetErr(err error) {
	if err == nil {
		f.failGet.Store(nil)
		return
	}
	f.failGet.Store(&err)
}

func (f *handlerFaultyStorage) setReadErr(err error) {
	if err == nil {
		f.failRead.Store(nil)
		return
	}
	f.failRead.Store(&err)
}

func (f *handlerFaultyStorage) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	if errPtr := f.failGet.Load(); errPtr != nil {
		return nil, 0, *errPtr
	}
	rc, size, err := f.Backend.Get(ctx, key)
	if err != nil {
		return nil, 0, err
	}
	if readErrPtr := f.failRead.Load(); readErrPtr != nil {
		return &failingReadCloser{Closer: rc, err: *readErrPtr}, size, nil
	}
	return rc, size, nil
}

func (f *handlerFaultyStorage) GetRange(ctx context.Context, key string, offset, length int64) (io.ReadCloser, error) {
	if errPtr := f.failGet.Load(); errPtr != nil {
		return nil, *errPtr
	}
	rc, err := f.Backend.GetRange(ctx, key, offset, length)
	if err != nil {
		return nil, err
	}
	if readErrPtr := f.failRead.Load(); readErrPtr != nil {
		return &failingReadCloser{Closer: rc, err: *readErrPtr}, nil
	}
	return rc, nil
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
	shareSvc.SetDB(db)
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

// failingHTTPResponseWriter wraps httptest.ResponseRecorder and simulates a mid-stream
// network write failure after maxBytes bytes have been written.
type failingHTTPResponseWriter struct {
	*httptest.ResponseRecorder
	maxBytes int
	written  int
}

func (w *failingHTTPResponseWriter) Write(p []byte) (int, error) {
	if w.written >= w.maxBytes {
		return 0, errors.New("simulated mid-stream client disconnect")
	}
	remain := w.maxBytes - w.written
	if len(p) > remain {
		n, _ := w.ResponseRecorder.Write(p[:remain])
		w.written += n
		return n, errors.New("simulated mid-stream client disconnect")
	}
	n, err := w.ResponseRecorder.Write(p)
	w.written += n
	return n, err
}

func TestShareHandler_BurnAfterReadFirstByteBurnAndUpstreamFailurePreservation(t *testing.T) {
	ctx := context.Background()
	router, db, faulty, _, shareSvc, user := setupShareHandlerTest(t)
	shareRepo := repositories.NewSharedFileRepository(db)

	// (a) Mid-stream client disconnect AFTER >= 1 authenticated payload byte has been written
	// MUST STILL burn the share and delete the ZK ciphertext blob (closing the P1-1 interception bypass),
	// while still ignoring Range headers (200 OK + Accept-Ranges: none).
	zkPlain1 := bytes.Repeat([]byte("zk-burn-first-byte-disconnect-secret-"), 64) // ~2.3 KiB
	zkObjKey1 := "users/1/zk/" + uuid.New().String() + ".enc"
	zkCT1, _, _, err := crypto.EncryptZKBytes(zkObjKey1, zkPlain1)
	if err != nil {
		t.Fatalf("EncryptZKBytes(#1): %v", err)
	}
	zkShare1, err := shareSvc.CreateZKShare(ctx, user.ID, makeHandlerUploadFileHeader(t, "secret-zk-1.bin", zkCT1), "secret-zk-1.bin", "application/octet-stream", int64(len(zkPlain1)), zkObjKey1, models.CreateShareRequest{
		BurnAfterRead: true,
	})
	if err != nil {
		t.Fatalf("CreateZKShare(#1): %v", err)
	}

	failRec := &failingHTTPResponseWriter{
		ResponseRecorder: httptest.NewRecorder(),
		maxBytes:         32,
	}
	reqFail := httptest.NewRequest(http.MethodGet, "/api/public/share/"+zkShare1.Token+"/download", nil)
	reqFail.Header.Set("Range", "bytes=0-63")
	router.ServeHTTP(failRec, reqFail)

	if failRec.Code != http.StatusOK {
		t.Fatalf("Burn-After-Read with Range header must NEVER send 206; got status %d", failRec.Code)
	}
	if got := failRec.Header().Get("Accept-Ranges"); got != "none" {
		t.Fatalf("expected Accept-Ranges: none on Burn-After-Read share, got %q", got)
	}
	if failRec.Header().Get("Content-Range") != "" {
		t.Fatalf("expected empty Content-Range on Burn-After-Read share, got %q", failRec.Header().Get("Content-Range"))
	}
	if _, err := shareRepo.GetByToken(zkShare1.Token); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("expected Burn-After-Read ZK share to be BURNED after mid-stream client disconnect (>0 bytes written), got %v", err)
	}
	if _, statErr := faulty.Stat(ctx, zkShare1.ZKObjectKey); !errors.Is(statErr, storage.ErrNotFound) {
		t.Fatalf("expected burned ZK ciphertext blob to be DELETED after mid-stream client disconnect, got %v", statErr)
	}
	recGone1 := httptest.NewRecorder()
	router.ServeHTTP(recGone1, httptest.NewRequest(http.MethodGet, "/api/public/share/"+zkShare1.Token+"/download", nil))
	if recGone1.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after mid-stream burn-after-read disconnect, got %d", recGone1.Code)
	}

	// (b) Password-protected Burn-After-Read ZK share: upstream storage failure BEFORE any byte
	// is written (both preflight Get error AND post-preflight chunk-0 Read error) MUST preserve
	// the share, preserve the ZK blob, keep Downloads == 0, return 500 JSON, and NOT clear the unlock cookie!
	zkPlain2 := bytes.Repeat([]byte("zk-burn-upstream-pre-byte-failure-"), 64)
	zkObjKey2 := "users/1/zk/" + uuid.New().String() + ".enc"
	zkCT2, _, _, err := crypto.EncryptZKBytes(zkObjKey2, zkPlain2)
	if err != nil {
		t.Fatalf("EncryptZKBytes(#2): %v", err)
	}
	zkShare2, err := shareSvc.CreateZKShare(ctx, user.ID, makeHandlerUploadFileHeader(t, "secret-zk-2.bin", zkCT2), "secret-zk-2.bin", "application/octet-stream", int64(len(zkPlain2)), zkObjKey2, models.CreateShareRequest{
		BurnAfterRead: true,
		Password:      "BurnPass!2026",
	})
	if err != nil {
		t.Fatalf("CreateZKShare(#2): %v", err)
	}

	unlockReq := httptest.NewRequest(http.MethodPost, "/api/public/share/"+zkShare2.Token+"/unlock", bytes.NewBufferString(`{"password":"BurnPass!2026"}`))
	unlockReq.Header.Set("Content-Type", "application/json")
	unlockRec := httptest.NewRecorder()
	router.ServeHTTP(unlockRec, unlockReq)
	if unlockRec.Code != http.StatusOK {
		t.Fatalf("UnlockShare: expected 200, got %d body=%s", unlockRec.Code, unlockRec.Body.String())
	}
	var unlockCookie *http.Cookie
	for _, ck := range unlockRec.Result().Cookies() {
		if ck.Name == shareAccessCookieName(zkShare2.Token) {
			unlockCookie = ck
		}
	}
	if unlockCookie == nil {
		t.Fatalf("expected %s cookie from UnlockShare", shareAccessCookieName(zkShare2.Token))
	}

	// (b1) Upstream preflight Get() error before streaming starts.
	faulty.setGetErr(errors.New("s3 503 preflight error"))
	reqUpGet := httptest.NewRequest(http.MethodGet, "/api/public/share/"+zkShare2.Token+"/download", nil)
	reqUpGet.AddCookie(unlockCookie)
	recUpGet := httptest.NewRecorder()
	router.ServeHTTP(recUpGet, reqUpGet)
	faulty.setGetErr(nil)

	if recUpGet.Code != http.StatusInternalServerError {
		t.Fatalf("upstream Get error: expected 500, got %d body=%s", recUpGet.Code, recUpGet.Body.String())
	}
	if len(recUpGet.Result().Cookies()) != 0 {
		t.Fatalf("upstream Get error must NOT clear unlock cookie, got Set-Cookie=%v", recUpGet.Result().Cookies())
	}
	if persisted, err := shareRepo.GetByToken(zkShare2.Token); err != nil || persisted == nil || persisted.Downloads != 0 {
		t.Fatalf("upstream Get error damaged share: share=%+v err=%v", persisted, err)
	}
	if _, statErr := faulty.Stat(ctx, zkShare2.ZKObjectKey); statErr != nil {
		t.Fatalf("upstream Get error deleted ZK blob: %v", statErr)
	}

	// (b2) Upstream Read() failure during StreamTo BEFORE any byte is written to client.
	faulty.setReadErr(errors.New("simulated upstream chunk-0 read/AEAD failure"))
	reqUpRead := httptest.NewRequest(http.MethodGet, "/api/public/share/"+zkShare2.Token+"/download", nil)
	reqUpRead.AddCookie(unlockCookie)
	recUpRead := httptest.NewRecorder()
	router.ServeHTTP(recUpRead, reqUpRead)
	faulty.setReadErr(nil)

	if recUpRead.Code != http.StatusInternalServerError {
		t.Fatalf("upstream chunk-0 Read error: expected clean 500 JSON, got %d body=%s", recUpRead.Code, recUpRead.Body.String())
	}
	if len(recUpRead.Result().Cookies()) != 0 {
		t.Fatalf("upstream chunk-0 Read error must NOT clear unlock cookie, got Set-Cookie=%v", recUpRead.Result().Cookies())
	}
	if persisted, err := shareRepo.GetByToken(zkShare2.Token); err != nil || persisted == nil || persisted.Downloads != 0 {
		t.Fatalf("upstream chunk-0 Read error damaged share: share=%+v err=%v", persisted, err)
	}
	if _, statErr := faulty.Stat(ctx, zkShare2.ZKObjectKey); statErr != nil {
		t.Fatalf("upstream chunk-0 Read error deleted ZK blob: %v", statErr)
	}

	// (b3) Once storage recovers, the SAME unlock cookie still works, Range is ignored,
	// full ciphertext streams, the unlock cookie is cleared, and the share + ZK blob burn!
	recOK := httptest.NewRecorder()
	reqOK := httptest.NewRequest(http.MethodGet, "/api/public/share/"+zkShare2.Token+"/download", nil)
	reqOK.AddCookie(unlockCookie)
	reqOK.Header.Set("Range", "bytes=0-63")
	router.ServeHTTP(recOK, reqOK)

	if recOK.Code != http.StatusOK {
		t.Fatalf("recovered download: expected 200 OK, got %d body=%s", recOK.Code, recOK.Body.String())
	}
	if got := recOK.Header().Get("Accept-Ranges"); got != "none" {
		t.Fatalf("expected Accept-Ranges: none, got %q", got)
	}
	if !bytes.Equal(recOK.Body.Bytes(), zkCT2) {
		t.Fatalf("expected full %d-byte ZK ciphertext body, got %d bytes", len(zkCT2), recOK.Body.Len())
	}
	var clearedCookie *http.Cookie
	for _, ck := range recOK.Result().Cookies() {
		if ck.Name == shareAccessCookieName(zkShare2.Token) {
			clearedCookie = ck
		}
	}
	if clearedCookie == nil || clearedCookie.MaxAge >= 0 || clearedCookie.Path != shareAccessCookiePath(zkShare2.Token) {
		t.Fatalf("expected burn download to clear unlock cookie scoped to %q, got %+v", shareAccessCookiePath(zkShare2.Token), clearedCookie)
	}
	if _, err := shareRepo.GetByToken(zkShare2.Token); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("expected Burn-After-Read ZK share to be deleted after full download, got %v", err)
	}
	if _, statErr := faulty.Stat(ctx, zkShare2.ZKObjectKey); !errors.Is(statErr, storage.ErrNotFound) {
		t.Fatalf("expected burned ZK ciphertext blob to be deleted, got %v", statErr)
	}
}

func TestHandlers_UnlockCookiePathScopingAndDropBoxBusy503(t *testing.T) {
	ctx := context.Background()
	router, db, _, fileSvc, shareSvc, user := setupShareHandlerTest(t)
	if err := db.AutoMigrate(&models.DropBox{}); err != nil {
		t.Fatalf("AutoMigrate DropBox: %v", err)
	}

	// 1. Share unlock cookie MUST be scoped to /api/public/share/<token> (not "/").
	fh := makeHandlerUploadFileHeader(t, "scoped.txt", []byte("cookie-scope"))
	uploaded, err := fileSvc.UploadFile(ctx, user.ID, fh)
	if err != nil {
		t.Fatalf("UploadFile: %v", err)
	}
	share, err := shareSvc.CreateShareWithContext(ctx, user.ID, uploaded.ID, models.CreateShareRequest{
		Password: "UnlockShare!2026",
	})
	if err != nil {
		t.Fatalf("CreateShare: %v", err)
	}
	reqShareUnlock := httptest.NewRequest(http.MethodPost, "/api/public/share/"+share.Token+"/unlock", bytes.NewBufferString(`{"password":"UnlockShare!2026"}`))
	reqShareUnlock.Header.Set("Content-Type", "application/json")
	recShareUnlock := httptest.NewRecorder()
	router.ServeHTTP(recShareUnlock, reqShareUnlock)
	if recShareUnlock.Code != http.StatusOK {
		t.Fatalf("UnlockShare: expected 200, got %d body=%s", recShareUnlock.Code, recShareUnlock.Body.String())
	}
	var shareCookie *http.Cookie
	for _, ck := range recShareUnlock.Result().Cookies() {
		if ck.Name == shareAccessCookieName(share.Token) {
			shareCookie = ck
		}
	}
	wantSharePath := "/api/public/share/" + share.Token
	if shareCookie == nil || shareCookie.Path != wantSharePath {
		t.Fatalf("expected share unlock cookie Path=%q, got %+v", wantSharePath, shareCookie)
	}

	// 2. Drop-Box unlock cookie MUST be scoped to /api/public/drop/<token> (not "/").
	dbRepo := repositories.NewDropBoxRepository(db)
	dropSvc := services.NewDropBoxService(dbRepo, fileSvc, nil, "dropbox-handler-secret")
	dropHandler := NewDropBoxHandler(dropSvc, "false")
	router.POST("/api/public/drop/:token/unlock", dropHandler.UnlockDropBox)

	box, err := dropSvc.CreateDropBox(user.ID, models.CreateDropBoxRequest{
		Title:      "Scoped Drop",
		FolderPath: "/ScopedDrop",
		Password:   "UnlockDrop!2026",
	})
	if err != nil {
		t.Fatalf("CreateDropBox: %v", err)
	}
	reqDropUnlock := httptest.NewRequest(http.MethodPost, "/api/public/drop/"+box.Token+"/unlock", bytes.NewBufferString(`{"password":"UnlockDrop!2026"}`))
	reqDropUnlock.Header.Set("Content-Type", "application/json")
	recDropUnlock := httptest.NewRecorder()
	router.ServeHTTP(recDropUnlock, reqDropUnlock)
	if recDropUnlock.Code != http.StatusOK {
		t.Fatalf("UnlockDropBox: expected 200, got %d body=%s", recDropUnlock.Code, recDropUnlock.Body.String())
	}
	var dropCookie *http.Cookie
	for _, ck := range recDropUnlock.Result().Cookies() {
		if ck.Name == dropBoxAccessCookieName(box.Token) {
			dropCookie = ck
		}
	}
	wantDropPath := "/api/public/drop/" + box.Token
	if dropCookie == nil || dropCookie.Path != wantDropPath {
		t.Fatalf("expected drop-box unlock cookie Path=%q, got %+v", wantDropPath, dropCookie)
	}

	// 3. writeDropBoxError maps ErrDropBoxBusy -> HTTP 503 Service Unavailable.
	recBusy := httptest.NewRecorder()
	cBusy, _ := gin.CreateTestContext(recBusy)
	cBusy.Request = httptest.NewRequest(http.MethodPost, "/api/public/drop/tok/init", nil)
	writeDropBoxError(cBusy, services.ErrDropBoxBusy)
	if recBusy.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for ErrDropBoxBusy, got %d body=%s", recBusy.Code, recBusy.Body.String())
	}
}

func TestAuthHandler_ChangePasswordMandatory2FAStepUpHTTP(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	if err := db.AutoMigrate(&models.User{}, &models.Session{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}

	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	cfg := &config.Config{
		JWT: config.JWTConfig{
			Secret:     "auth-handler-2fa-stepup-secret",
			Expiration: "24h",
		},
		Storage: config.StorageConfig{
			EncryptionKeyBytes: bytes.Repeat([]byte{0x33}, 32),
		},
	}
	authSvc := services.NewAuthService(userRepo, sessionRepo, nil, nil, cfg)
	authHandler := NewAuthHandler(authSvc)

	pwHash, err := crypto.HashPassword("CurrentPass!2026")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	user := &models.User{
		Username: "bob2fa",
		Email:    "bob2fa@example.com",
		Password: pwHash,
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := userRepo.Create(user); err != nil {
		t.Fatalf("userRepo.Create: %v", err)
	}

	secret, _, err := authSvc.Setup2FA(user.ID)
	if err != nil {
		t.Fatalf("Setup2FA: %v", err)
	}
	initCode, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("totp.GenerateCode: %v", err)
	}
	backupCodes, err := authSvc.VerifyAndEnable2FA(user.ID, initCode)
	if err != nil || len(backupCodes) == 0 {
		t.Fatalf("VerifyAndEnable2FA: err=%v", err)
	}

	r := gin.New()
	r.POST("/api/auth/change-password", func(c *gin.Context) {
		c.Set("user_id", user.ID)
		c.Set("session_id", uuid.New())
		authHandler.ChangePassword(c)
	})

	// 1. Missing totp_code -> 403 Forbidden with clear message & requires_2fa=true.
	reqMissing := httptest.NewRequest(http.MethodPost, "/api/auth/change-password", bytes.NewBufferString(`{"current_password":"CurrentPass!2026","new_password":"NextPass!2026"}`))
	reqMissing.Header.Set("Content-Type", "application/json")
	recMissing := httptest.NewRecorder()
	r.ServeHTTP(recMissing, reqMissing)
	if recMissing.Code != http.StatusForbidden {
		t.Fatalf("missing totp_code: expected 403, got %d body=%s", recMissing.Code, recMissing.Body.String())
	}
	var missingBody map[string]any
	if err := json.Unmarshal(recMissing.Body.Bytes(), &missingBody); err != nil {
		t.Fatalf("unmarshal 403 body: %v", err)
	}
	if missingBody["error"] != "2FA code is required to change password" || missingBody["requires_2fa"] != true {
		t.Fatalf("unexpected 403 JSON body: %+v", missingBody)
	}

	// 2. Wrong totp_code -> 401 Unauthorized.
	reqWrong := httptest.NewRequest(http.MethodPost, "/api/auth/change-password", bytes.NewBufferString(`{"current_password":"CurrentPass!2026","new_password":"NextPass!2026","totp_code":"000000"}`))
	reqWrong.Header.Set("Content-Type", "application/json")
	recWrong := httptest.NewRecorder()
	r.ServeHTTP(recWrong, reqWrong)
	if recWrong.Code != http.StatusUnauthorized {
		t.Fatalf("wrong totp_code: expected 401, got %d body=%s", recWrong.Code, recWrong.Body.String())
	}

	// 3. Valid backup code -> 200 OK.
	payloadValid, _ := json.Marshal(map[string]any{
		"current_password": "CurrentPass!2026",
		"new_password":     "NextPass!2026",
		"totp_code":        backupCodes[0],
	})
	reqValid := httptest.NewRequest(http.MethodPost, "/api/auth/change-password", bytes.NewReader(payloadValid))
	reqValid.Header.Set("Content-Type", "application/json")
	recValid := httptest.NewRecorder()
	r.ServeHTTP(recValid, reqValid)
	if recValid.Code != http.StatusOK {
		t.Fatalf("valid backup code: expected 200, got %d body=%s", recValid.Code, recValid.Body.String())
	}
}

func TestOIDCHandler_FallbackRedirectAnchoredToAllowedOrigins(t *testing.T) {
	gin.SetMode(gin.TestMode)

	var discSrv *httptest.Server
	discSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 discSrv.URL,
			"authorization_endpoint": discSrv.URL + "/authorize",
			"token_endpoint":         discSrv.URL + "/token",
			"jwks_uri":               discSrv.URL + "/jwks",
		})
	}))
	defer discSrv.Close()

	oidcSvc := services.NewOIDCService(
		nil,
		nil,
		nil,
		"oidc-handler-anchor-secret",
		services.OIDCConfig{
			DisplayName: "AnchorIdP",
			IssuerURL:   discSrv.URL,
			ClientID:    "cid-anchor",
			// RedirectURL intentionally empty to exercise fallbackRedirect anchoring.
			HTTPClient: discSrv.Client(),
		},
		services.ForwardAuthConfig{},
	)

	h := NewOIDCHandler(oidcSvc, false, nil, "false", time.Hour)
	r := gin.New()
	r.GET("/api/auth/oidc/login", h.BeginOIDCLogin)

	// 1. No ALLOWED_ORIGINS configured + no OIDC_REDIRECT_URL -> MUST fail closed (400), never trust Host!
	reqNoOrigin := httptest.NewRequest(http.MethodGet, "http://evil.attacker.test/api/auth/oidc/login", nil)
	reqNoOrigin.Host = "evil.attacker.test"
	recNoOrigin := httptest.NewRecorder()
	r.ServeHTTP(recNoOrigin, reqNoOrigin)
	if recNoOrigin.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when neither OIDC_REDIRECT_URL nor ALLOWED_ORIGINS is configured, got %d body=%s", recNoOrigin.Code, recNoOrigin.Body.String())
	}

	// 2. Configure ALLOWED_ORIGINS: untrusted Host MUST fall back to first allowlisted origin,
	// while an allowlisted Host selects that exact allowlisted origin.
	h.SetAllowedOrigins([]string{"https://cloud.example.com", "https://alt.example.com"})

	reqSpoofed := httptest.NewRequest(http.MethodGet, "http://evil.attacker.test/api/auth/oidc/login", nil)
	reqSpoofed.Host = "evil.attacker.test"
	recSpoofed := httptest.NewRecorder()
	r.ServeHTTP(recSpoofed, reqSpoofed)
	if recSpoofed.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect with allowlisted fallback, got %d body=%s", recSpoofed.Code, recSpoofed.Body.String())
	}
	locSpoofed, err := url.Parse(recSpoofed.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse Location: %v", err)
	}
	if got := locSpoofed.Query().Get("redirect_uri"); got != "https://cloud.example.com/api/auth/oidc/callback" {
		t.Fatalf("spoofed Host must anchor to ALLOWED_ORIGINS[0], got redirect_uri=%q", got)
	}

	reqMatched := httptest.NewRequest(http.MethodGet, "https://alt.example.com/api/auth/oidc/login", nil)
	reqMatched.Host = "alt.example.com"
	recMatched := httptest.NewRecorder()
	r.ServeHTTP(recMatched, reqMatched)
	if recMatched.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect for allowlisted Host, got %d body=%s", recMatched.Code, recMatched.Body.String())
	}
	locMatched, err := url.Parse(recMatched.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse Location: %v", err)
	}
	if got := locMatched.Query().Get("redirect_uri"); got != "https://alt.example.com/api/auth/oidc/callback" {
		t.Fatalf("allowlisted Host must select matching ALLOWED_ORIGINS entry, got redirect_uri=%q", got)
	}
}

func TestShareHandler_BurnLeaseRedisOutageReturns503(t *testing.T) {
	ctx := context.Background()
	router, db, _, fileSvc, shareSvc, user := setupShareHandlerTest(t)
	shareRepo := repositories.NewSharedFileRepository(db)

	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	shareSvc.SetRedisClient(rdb)

	uploaded, err := fileSvc.UploadFile(ctx, user.ID, makeHandlerUploadFileHeader(t, "burn503.txt", []byte("redis-fail-closed-burn")))
	if err != nil {
		t.Fatalf("UploadFile: %v", err)
	}
	burnShare, err := shareSvc.CreateShareWithContext(ctx, user.ID, uploaded.ID, models.CreateShareRequest{
		BurnAfterRead: true,
	})
	if err != nil {
		t.Fatalf("CreateShare(burn): %v", err)
	}

	// Simulate Redis outage: Burn-After-Read download lease MUST fail closed with HTTP 503!
	mr.Close()
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/public/share/"+burnShare.Token+"/download", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 Service Unavailable on Redis burn-lease outage, got %d body=%s", rec.Code, rec.Body.String())
	}
	persisted, err := shareRepo.GetByToken(burnShare.Token)
	if err != nil || persisted == nil || persisted.Downloads != 0 {
		t.Fatalf("Redis outage 503 must preserve share intact, got share=%+v err=%v", persisted, err)
	}
}

func TestShareHandler_CompressedShareIgnoresOutOfBoundsRange(t *testing.T) {
	ctx := context.Background()
	router, _, _, fileSvc, shareSvc, user := setupShareHandlerTest(t)

	// Upload a compressible text file so FileService stores it with Zstd compression (IsCompressed == true).
	payload := bytes.Repeat([]byte("0x40-cloud-compressible-text-payload-for-range-test-0123456789\n"), 512)
	uploaded, err := fileSvc.UploadFile(ctx, user.ID, makeHandlerUploadFileHeader(t, "compressible.txt", payload))
	if err != nil {
		t.Fatalf("UploadFile: %v", err)
	}
	if !uploaded.IsCompressed {
		t.Fatalf("expected uploaded compressible.txt to have IsCompressed=true")
	}

	allowPrev := true
	share, err := shareSvc.CreateShareWithContext(ctx, user.ID, uploaded.ID, models.CreateShareRequest{
		AllowPreview: &allowPrev,
	})
	if err != nil {
		t.Fatalf("CreateShare: %v", err)
	}

	// Out-of-bounds Range on BOTH preview and download MUST ignore Range and return 200 OK full body (NOT 416!).
	for _, endpoint := range []string{"preview", "download"} {
		req := httptest.NewRequest(http.MethodGet, "/api/public/share/"+share.Token+"/"+endpoint, nil)
		req.Header.Set("Range", "bytes=9999999-10000000")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("%s on compressed share with out-of-bounds Range: expected 200 OK (not 416), got %d body=%s", endpoint, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("Accept-Ranges"); got != "none" {
			t.Fatalf("%s on compressed share: expected Accept-Ranges: none, got %q", endpoint, got)
		}
		if got := rec.Header().Get("Content-Range"); got != "" {
			t.Fatalf("%s on compressed share: expected empty Content-Range, got %q", endpoint, got)
		}
		if !bytes.Equal(rec.Body.Bytes(), payload) {
			t.Fatalf("%s on compressed share: payload mismatch got %d bytes want %d bytes", endpoint, rec.Body.Len(), len(payload))
		}
	}
}

func TestHandlers_OIDCAndPasskeyScopedCookiePaths(t *testing.T) {
	gin.SetMode(gin.TestMode)

	// 1. OIDC state cookie MUST be scoped to Path: "/api/auth/oidc" on both set and clear.
	var discSrv *httptest.Server
	discSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 discSrv.URL,
			"authorization_endpoint": discSrv.URL + "/authorize",
			"token_endpoint":         discSrv.URL + "/token",
			"jwks_uri":               discSrv.URL + "/jwks",
		})
	}))
	defer discSrv.Close()

	oidcSvc := services.NewOIDCService(
		nil,
		nil,
		nil,
		"oidc-cookie-scope-secret",
		services.OIDCConfig{
			DisplayName: "ScopeIdP",
			IssuerURL:   discSrv.URL,
			ClientID:    "cid-scope",
			RedirectURL: "https://cloud.example.com/api/auth/oidc/callback",
			HTTPClient:  discSrv.Client(),
		},
		services.ForwardAuthConfig{},
	)
	oidcHandler := NewOIDCHandler(oidcSvc, true, nil, "false", time.Hour)

	// 2. Passkey ceremony cookies MUST be scoped to Path: "/api/auth/passkeys" on both set and clear.
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	if err := db.AutoMigrate(&models.User{}, &models.PasskeyCredential{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}
	user := &models.User{
		Username: "passkeyuser",
		Email:    "passkeyuser@example.com",
		Password: "hash",
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	passkeySvc := services.NewPasskeyService(
		repositories.NewPasskeyRepository(db),
		repositories.NewUserRepository(db),
		nil,
		nil,
		services.PasskeyConfig{
			RPDisplayName:  "0x40 Cloud",
			RPID:           "cloud.example.com",
			RPOrigins:      []string{"https://cloud.example.com"},
			AllowedOrigins: []string{"https://cloud.example.com"},
		},
	)
	passkeyHandler := NewPasskeyHandler(passkeySvc, "false", time.Hour)

	r := gin.New()
	r.GET("/api/auth/oidc/login", oidcHandler.BeginOIDCLogin)
	r.GET("/api/auth/oidc/callback", oidcHandler.OIDCCallback)
	r.POST("/api/auth/passkeys/register/begin", func(c *gin.Context) {
		c.Set("user_id", user.ID)
		passkeyHandler.BeginRegistration(c)
	})
	r.POST("/api/auth/passkeys/register/finish", func(c *gin.Context) {
		c.Set("user_id", user.ID)
		passkeyHandler.FinishRegistration(c)
	})
	r.POST("/api/auth/passkeys/login/begin", passkeyHandler.BeginLogin)
	r.POST("/api/auth/passkeys/login/finish", passkeyHandler.FinishLogin)

	findCookie := func(rec *httptest.ResponseRecorder, name string) *http.Cookie {
		for _, ck := range rec.Result().Cookies() {
			if ck.Name == name {
				return ck
			}
		}
		return nil
	}

	// OIDC login sets oidc_state scoped to /api/auth/oidc.
	recOIDCLogin := httptest.NewRecorder()
	r.ServeHTTP(recOIDCLogin, httptest.NewRequest(http.MethodGet, "https://cloud.example.com/api/auth/oidc/login", nil))
	if recOIDCLogin.Code != http.StatusFound {
		t.Fatalf("BeginOIDCLogin: expected 302, got %d body=%s", recOIDCLogin.Code, recOIDCLogin.Body.String())
	}
	if ck := findCookie(recOIDCLogin, oidcStateCookieName); ck == nil || ck.Path != "/api/auth/oidc" || !ck.HttpOnly {
		t.Fatalf("expected oidc_state cookie Path=/api/auth/oidc HttpOnly=true, got %+v", ck)
	}

	// OIDC callback clears oidc_state with the matching Path=/api/auth/oidc.
	recOIDCCb := httptest.NewRecorder()
	r.ServeHTTP(recOIDCCb, httptest.NewRequest(http.MethodGet, "https://cloud.example.com/api/auth/oidc/callback?error=access_denied", nil))
	if ck := findCookie(recOIDCCb, oidcStateCookieName); ck == nil || ck.Path != "/api/auth/oidc" || ck.MaxAge >= 0 {
		t.Fatalf("expected cleared oidc_state cookie Path=/api/auth/oidc MaxAge<0, got %+v", ck)
	}

	// Passkey registration begin/finish set & clear passkey_reg_ceremony with Path=/api/auth/passkeys.
	reqRegBegin := httptest.NewRequest(http.MethodPost, "https://cloud.example.com/api/auth/passkeys/register/begin", nil)
	reqRegBegin.Header.Set("Origin", "https://cloud.example.com")
	recRegBegin := httptest.NewRecorder()
	r.ServeHTTP(recRegBegin, reqRegBegin)
	if recRegBegin.Code != http.StatusOK {
		t.Fatalf("BeginRegistration: expected 200, got %d body=%s", recRegBegin.Code, recRegBegin.Body.String())
	}
	if ck := findCookie(recRegBegin, passkeyRegCookieName); ck == nil || ck.Path != "/api/auth/passkeys" || !ck.HttpOnly {
		t.Fatalf("expected passkey_reg_ceremony cookie Path=/api/auth/passkeys HttpOnly=true, got %+v", ck)
	}

	reqRegFinish := httptest.NewRequest(http.MethodPost, "https://cloud.example.com/api/auth/passkeys/register/finish", bytes.NewBufferString(`{}`))
	recRegFinish := httptest.NewRecorder()
	r.ServeHTTP(recRegFinish, reqRegFinish)
	if ck := findCookie(recRegFinish, passkeyRegCookieName); ck == nil || ck.Path != "/api/auth/passkeys" || ck.MaxAge >= 0 {
		t.Fatalf("expected cleared passkey_reg_ceremony cookie Path=/api/auth/passkeys MaxAge<0, got %+v", ck)
	}

	// Passkey login begin/finish set & clear passkey_login_ceremony with Path=/api/auth/passkeys.
	reqLoginBegin := httptest.NewRequest(http.MethodPost, "https://cloud.example.com/api/auth/passkeys/login/begin", bytes.NewBufferString(`{}`))
	reqLoginBegin.Header.Set("Origin", "https://cloud.example.com")
	recLoginBegin := httptest.NewRecorder()
	r.ServeHTTP(recLoginBegin, reqLoginBegin)
	if recLoginBegin.Code != http.StatusOK {
		t.Fatalf("BeginLogin: expected 200, got %d body=%s", recLoginBegin.Code, recLoginBegin.Body.String())
	}
	if ck := findCookie(recLoginBegin, passkeyLoginCookieName); ck == nil || ck.Path != "/api/auth/passkeys" || !ck.HttpOnly {
		t.Fatalf("expected passkey_login_ceremony cookie Path=/api/auth/passkeys HttpOnly=true, got %+v", ck)
	}

	reqLoginFinish := httptest.NewRequest(http.MethodPost, "https://cloud.example.com/api/auth/passkeys/login/finish", bytes.NewBufferString(`{}`))
	recLoginFinish := httptest.NewRecorder()
	r.ServeHTTP(recLoginFinish, reqLoginFinish)
	if ck := findCookie(recLoginFinish, passkeyLoginCookieName); ck == nil || ck.Path != "/api/auth/passkeys" || ck.MaxAge >= 0 {
		t.Fatalf("expected cleared passkey_login_ceremony cookie Path=/api/auth/passkeys MaxAge<0, got %+v", ck)
	}
}

func TestPasskeyHandler_StepUpReAuth(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	if err := db.AutoMigrate(&models.User{}, &models.Session{}, &models.PasskeyCredential{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}

	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	passkeyRepo := repositories.NewPasskeyRepository(db)

	masterKey := bytes.Repeat([]byte{0x55}, 32)
	cfg := &config.Config{
		JWT:     config.JWTConfig{Secret: "passkey-stepup-handler-secret-32-chars!!", Expiration: "24h"},
		Storage: config.StorageConfig{EncryptionKeyBytes: masterKey},
	}
	authSvc := services.NewAuthService(userRepo, sessionRepo, nil, nil, cfg)
	passkeySvc := services.NewPasskeyService(passkeyRepo, userRepo, authSvc, nil, services.PasskeyConfig{
		RPDisplayName:  "0x40 Cloud",
		RPID:           "cloud.example.com",
		RPOrigins:      []string{"https://cloud.example.com"},
		AllowedOrigins: []string{"https://cloud.example.com"},
		DummyIDSecret:  masterKey,
	})
	passkeyHandler := NewPasskeyHandler(passkeySvc, "false", time.Hour)
	passkeyHandler.SetStepUpVerifier(authSvc.VerifyStepUpSessionContext)

	pwHash, err := crypto.HashPassword("PasskeySecret!2026")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	user := &models.User{
		Username: "pk_stepup",
		Email:    "pk_stepup@example.com",
		Password: pwHash,
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := userRepo.Create(user); err != nil {
		t.Fatalf("create user: %v", err)
	}

	// Enable 2FA on account to verify mandatory password + 2FA step-up.
	secret, _, err := authSvc.Setup2FA(user.ID)
	if err != nil {
		t.Fatalf("Setup2FA: %v", err)
	}
	initCode, err := totp.GenerateCode(secret, time.Now().Add(-30*time.Second))
	if err != nil {
		t.Fatalf("totp.GenerateCode: %v", err)
	}
	backupCodes, err := authSvc.VerifyAndEnable2FA(user.ID, initCode)
	if err != nil || len(backupCodes) < 4 {
		t.Fatalf("VerifyAndEnable2FA: err=%v codes=%d", err, len(backupCodes))
	}

	// Seed two passkey credentials to verify both DELETE JSON body and POST /revoke JSON body step-up.
	pk1 := &models.PasskeyCredential{
		ID:             uuid.New(),
		UserID:         user.ID,
		Name:           "YubiKey 1",
		CredentialID:   "cred-stepup-1",
		CredentialJSON: "{}",
	}
	pk2 := &models.PasskeyCredential{
		ID:             uuid.New(),
		UserID:         user.ID,
		Name:           "YubiKey 2",
		CredentialID:   "cred-stepup-2",
		CredentialJSON: "{}",
	}
	if err := passkeyRepo.Create(pk1); err != nil {
		t.Fatalf("create pk1: %v", err)
	}
	if err := passkeyRepo.Create(pk2); err != nil {
		t.Fatalf("create pk2: %v", err)
	}

	r := gin.New()
	r.POST("/api/auth/passkeys/register/begin", func(c *gin.Context) {
		c.Set("user_id", user.ID)
		passkeyHandler.BeginRegistration(c)
	})
	r.DELETE("/api/auth/passkeys/:id", func(c *gin.Context) {
		c.Set("user_id", user.ID)
		passkeyHandler.DeletePasskey(c)
	})
	r.POST("/api/auth/passkeys/:id/revoke", func(c *gin.Context) {
		c.Set("user_id", user.ID)
		passkeyHandler.DeletePasskey(c)
	})

	// 1. Stolen session calling BeginRegistration without credentials -> 401 and NO ceremony cookie!
	reqNoAuth := httptest.NewRequest(http.MethodPost, "https://cloud.example.com/api/auth/passkeys/register/begin", bytes.NewBufferString(`{}`))
	reqNoAuth.Header.Set("Content-Type", "application/json")
	reqNoAuth.Header.Set("Origin", "https://cloud.example.com")
	recNoAuth := httptest.NewRecorder()
	r.ServeHTTP(recNoAuth, reqNoAuth)
	if recNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("BeginRegistration without password: expected 401, got %d body=%s", recNoAuth.Code, recNoAuth.Body.String())
	}
	if len(recNoAuth.Result().Cookies()) != 0 {
		t.Fatalf("rejected BeginRegistration must not set ceremony cookie, got %+v", recNoAuth.Result().Cookies())
	}

	// 2. Valid password without totp_code -> 403 {"error":"2FA code is required","requires_2fa":true}.
	reqNo2FA := httptest.NewRequest(http.MethodPost, "https://cloud.example.com/api/auth/passkeys/register/begin", bytes.NewBufferString(`{"current_password":"PasskeySecret!2026"}`))
	reqNo2FA.Header.Set("Content-Type", "application/json")
	reqNo2FA.Header.Set("Origin", "https://cloud.example.com")
	recNo2FA := httptest.NewRecorder()
	r.ServeHTTP(recNo2FA, reqNo2FA)
	if recNo2FA.Code != http.StatusForbidden {
		t.Fatalf("BeginRegistration without 2FA code: expected 403, got %d body=%s", recNo2FA.Code, recNo2FA.Body.String())
	}
	var body403 map[string]any
	_ = json.Unmarshal(recNo2FA.Body.Bytes(), &body403)
	if body403["error"] != "2FA code is required" || body403["requires_2fa"] != true {
		t.Fatalf("unexpected 403 payload: %+v", body403)
	}

	// 3. Valid password + wrong totp_code -> 401.
	reqBad2FA := httptest.NewRequest(http.MethodPost, "https://cloud.example.com/api/auth/passkeys/register/begin", bytes.NewBufferString(`{"current_password":"PasskeySecret!2026","totp_code":"000000"}`))
	reqBad2FA.Header.Set("Content-Type", "application/json")
	reqBad2FA.Header.Set("Origin", "https://cloud.example.com")
	recBad2FA := httptest.NewRecorder()
	r.ServeHTTP(recBad2FA, reqBad2FA)
	if recBad2FA.Code != http.StatusUnauthorized {
		t.Fatalf("BeginRegistration wrong 2FA: expected 401, got %d body=%s", recBad2FA.Code, recBad2FA.Body.String())
	}

	// 4. Valid password + valid backup code -> 200 OK + ceremony cookie!
	validRegBody, _ := json.Marshal(map[string]string{
		"current_password": "PasskeySecret!2026",
		"totp_code":        backupCodes[0],
	})
	reqOK := httptest.NewRequest(http.MethodPost, "https://cloud.example.com/api/auth/passkeys/register/begin", bytes.NewReader(validRegBody))
	reqOK.Header.Set("Content-Type", "application/json")
	reqOK.Header.Set("Origin", "https://cloud.example.com")
	recOK := httptest.NewRecorder()
	r.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("BeginRegistration with valid step-up: expected 200, got %d body=%s", recOK.Code, recOK.Body.String())
	}

	// 5. DeletePasskey without credentials -> 401 and passkey remains intact!
	recDelNoAuth := httptest.NewRecorder()
	r.ServeHTTP(recDelNoAuth, httptest.NewRequest(http.MethodDelete, "/api/auth/passkeys/"+pk1.ID.String(), nil))
	if recDelNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("DeletePasskey without credentials: expected 401, got %d body=%s", recDelNoAuth.Code, recDelNoAuth.Body.String())
	}
	if list, err := passkeyRepo.ListByUserID(user.ID); err != nil || len(list) != 2 {
		t.Fatalf("passkeys must remain intact after rejected delete: len=%d err=%v", len(list), err)
	}

	// 6. DeletePasskey via JSON body {current_password, totp_code} -> 200 OK!
	delJSON, _ := json.Marshal(map[string]string{
		"current_password": "PasskeySecret!2026",
		"totp_code":        backupCodes[1],
	})
	reqDelJSON := httptest.NewRequest(http.MethodDelete, "/api/auth/passkeys/"+pk1.ID.String(), bytes.NewReader(delJSON))
	reqDelJSON.Header.Set("Content-Type", "application/json")
	recDelJSON := httptest.NewRecorder()
	r.ServeHTTP(recDelJSON, reqDelJSON)
	if recDelJSON.Code != http.StatusOK {
		t.Fatalf("DeletePasskey with JSON step-up: expected 200, got %d body=%s", recDelJSON.Code, recDelJSON.Body.String())
	}

	// 7a. X-Step-Up-Password / X-Step-Up-TOTP headers are no longer accepted -> 401!
	reqDelHdr := httptest.NewRequest(http.MethodDelete, "/api/auth/passkeys/"+pk2.ID.String(), nil)
	reqDelHdr.Header.Set("X-Step-Up-Password", "PasskeySecret!2026")
	reqDelHdr.Header.Set("X-Step-Up-TOTP", backupCodes[2])
	recDelHdr := httptest.NewRecorder()
	r.ServeHTTP(recDelHdr, reqDelHdr)
	if recDelHdr.Code != http.StatusUnauthorized {
		t.Fatalf("DeletePasskey with legacy headers must be rejected with 401, got %d body=%s", recDelHdr.Code, recDelHdr.Body.String())
	}

	// 7b. POST /api/auth/passkeys/:id/revoke with JSON body -> 200 OK!
	revokeJSON, _ := json.Marshal(map[string]string{
		"current_password": "PasskeySecret!2026",
		"totp_code":        backupCodes[2],
	})
	reqRevoke := httptest.NewRequest(http.MethodPost, "/api/auth/passkeys/"+pk2.ID.String()+"/revoke", bytes.NewReader(revokeJSON))
	reqRevoke.Header.Set("Content-Type", "application/json")
	recRevoke := httptest.NewRecorder()
	r.ServeHTTP(recRevoke, reqRevoke)
	if recRevoke.Code != http.StatusOK {
		t.Fatalf("POST /passkeys/:id/revoke with JSON step-up: expected 200, got %d body=%s", recRevoke.Code, recRevoke.Body.String())
	}

	// 8. 5 wrong step-up attempts trigger 429 Too Many Requests.
	for i := 1; i <= 5; i++ {
		reqWrong := httptest.NewRequest(http.MethodPost, "https://cloud.example.com/api/auth/passkeys/register/begin", bytes.NewBufferString(`{"current_password":"WrongPassword!"}`))
		reqWrong.Header.Set("Content-Type", "application/json")
		reqWrong.Header.Set("Origin", "https://cloud.example.com")
		recWrong := httptest.NewRecorder()
		r.ServeHTTP(recWrong, reqWrong)
		wantCode := http.StatusUnauthorized
		if i == 5 {
			wantCode = http.StatusTooManyRequests
		}
		if recWrong.Code != wantCode {
			t.Fatalf("step-up wrong attempt %d: expected %d, got %d body=%s", i, wantCode, recWrong.Code, recWrong.Body.String())
		}
	}
}

func TestTokenHandler_StepUpReAuth(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	if err := db.AutoMigrate(&models.User{}, &models.Session{}, &models.APIToken{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}

	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	tokenRepo := repositories.NewAPITokenRepository(db)

	masterKey := bytes.Repeat([]byte{0x66}, 32)
	cfg := &config.Config{
		JWT:     config.JWTConfig{Secret: "token-stepup-handler-secret-32-chars!!!!", Expiration: "24h"},
		Storage: config.StorageConfig{EncryptionKeyBytes: masterKey},
	}
	authSvc := services.NewAuthService(userRepo, sessionRepo, nil, nil, cfg)
	tokenSvc, err := services.NewTokenService(tokenRepo, userRepo, masterKey)
	if err != nil {
		t.Fatalf("NewTokenService: %v", err)
	}
	tokenHandler := NewTokenHandler(tokenSvc)
	tokenHandler.SetStepUpVerifier(authSvc.VerifyStepUpSessionContext)

	pwHash, err := crypto.HashPassword("TokenSecret!2026")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	user := &models.User{
		Username: "pat_stepup",
		Email:    "pat_stepup@example.com",
		Password: pwHash,
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := userRepo.Create(user); err != nil {
		t.Fatalf("create user: %v", err)
	}

	secret, _, err := authSvc.Setup2FA(user.ID)
	if err != nil {
		t.Fatalf("Setup2FA: %v", err)
	}
	initCode, err := totp.GenerateCode(secret, time.Now().Add(-30*time.Second))
	if err != nil {
		t.Fatalf("totp.GenerateCode: %v", err)
	}
	backupCodes, err := authSvc.VerifyAndEnable2FA(user.ID, initCode)
	if err != nil || len(backupCodes) == 0 {
		t.Fatalf("VerifyAndEnable2FA: err=%v", err)
	}

	r := gin.New()
	r.POST("/api/auth/tokens", func(c *gin.Context) {
		c.Set("user_id", user.ID)
		tokenHandler.CreateToken(c)
	})

	// 1. Stolen session attempting PAT creation without current_password -> 401 (zero tokens created!).
	reqNoPW := httptest.NewRequest(http.MethodPost, "/api/auth/tokens", bytes.NewBufferString(`{"name":"stolen-pat","scopes":["files:read"]}`))
	reqNoPW.Header.Set("Content-Type", "application/json")
	recNoPW := httptest.NewRecorder()
	r.ServeHTTP(recNoPW, reqNoPW)
	if recNoPW.Code != http.StatusUnauthorized {
		t.Fatalf("CreateToken without password: expected 401, got %d body=%s", recNoPW.Code, recNoPW.Body.String())
	}

	// 2. Valid password without 2FA code -> 403 {"error":"2FA code is required","requires_2fa":true}.
	reqNo2FA := httptest.NewRequest(http.MethodPost, "/api/auth/tokens", bytes.NewBufferString(`{"name":"stolen-pat","scopes":["files:read"],"current_password":"TokenSecret!2026"}`))
	reqNo2FA.Header.Set("Content-Type", "application/json")
	recNo2FA := httptest.NewRecorder()
	r.ServeHTTP(recNo2FA, reqNo2FA)
	if recNo2FA.Code != http.StatusForbidden {
		t.Fatalf("CreateToken without 2FA: expected 403, got %d body=%s", recNo2FA.Code, recNo2FA.Body.String())
	}
	var resp403 map[string]any
	_ = json.Unmarshal(recNo2FA.Body.Bytes(), &resp403)
	if resp403["error"] != "2FA code is required" || resp403["requires_2fa"] != true {
		t.Fatalf("unexpected 403 response: %+v", resp403)
	}

	// 3. Valid password + wrong 2FA code -> 401.
	reqBad2FA := httptest.NewRequest(http.MethodPost, "/api/auth/tokens", bytes.NewBufferString(`{"name":"stolen-pat","scopes":["files:read"],"current_password":"TokenSecret!2026","totp_code":"000000"}`))
	reqBad2FA.Header.Set("Content-Type", "application/json")
	recBad2FA := httptest.NewRecorder()
	r.ServeHTTP(recBad2FA, reqBad2FA)
	if recBad2FA.Code != http.StatusUnauthorized {
		t.Fatalf("CreateToken wrong 2FA: expected 401, got %d body=%s", recBad2FA.Code, recBad2FA.Body.String())
	}
	if tokens, err := tokenRepo.FindActiveByUserID(user.ID); err != nil || len(tokens) != 0 {
		t.Fatalf("no PAT should have been minted before valid step-up: count=%d err=%v", len(tokens), err)
	}

	// 4. Valid password + valid backup code -> 201 Created + raw_token returned!
	validPayload, _ := json.Marshal(map[string]any{
		"name":             "legit-cli",
		"scopes":           []string{models.ScopeFilesRead},
		"current_password": "TokenSecret!2026",
		"totp_code":        backupCodes[0],
	})
	reqOK := httptest.NewRequest(http.MethodPost, "/api/auth/tokens", bytes.NewReader(validPayload))
	reqOK.Header.Set("Content-Type", "application/json")
	recOK := httptest.NewRecorder()
	r.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusCreated {
		t.Fatalf("CreateToken with valid step-up: expected 201, got %d body=%s", recOK.Code, recOK.Body.String())
	}
	var created map[string]any
	_ = json.Unmarshal(recOK.Body.Bytes(), &created)
	if rawTok, _ := created["raw_token"].(string); rawTok == "" {
		t.Fatalf("expected raw_token in 201 response, got %+v", created)
	}
}

func TestAuthHandler_PerAccountLoginBackoffHTTP(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	if err := db.AutoMigrate(&models.User{}, &models.Session{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}

	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	cfg := &config.Config{
		Server:  config.ServerConfig{CookieSecure: "false"},
		JWT:     config.JWTConfig{Secret: "login-backoff-handler-secret-32-chars!!!", Expiration: "24h"},
		Storage: config.StorageConfig{EncryptionKeyBytes: bytes.Repeat([]byte{0x77}, 32)},
	}
	authSvc := services.NewAuthService(userRepo, sessionRepo, nil, nil, cfg)
	authHandler := NewAuthHandler(authSvc)

	pwHash, err := crypto.HashPassword("ValidLoginPass!2026")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if err := userRepo.Create(&models.User{
		Username: "backoff_user",
		Email:    "backoff_user@example.com",
		Password: pwHash,
		Role:     models.RoleUser,
		IsActive: true,
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}

	r := gin.New()
	r.POST("/api/auth/login", authHandler.Login)

	for i := 1; i <= 9; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"email":"backoff_user@example.com","password":"wrong"}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("login fail #%d: expected 401, got %d body=%s", i, rec.Code, rec.Body.String())
		}
	}

	// 10th failed login triggers HTTP 429 Too Many Requests.
	req10 := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"email":"backoff_user@example.com","password":"wrong"}`))
	req10.Header.Set("Content-Type", "application/json")
	rec10 := httptest.NewRecorder()
	r.ServeHTTP(rec10, req10)
	if rec10.Code != http.StatusTooManyRequests {
		t.Fatalf("10th failed login: expected 429, got %d body=%s", rec10.Code, rec10.Body.String())
	}

	// 11th attempt even with VALID password stays blocked with 429 Too Many Requests.
	req11 := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"email":"backoff_user@example.com","password":"ValidLoginPass!2026"}`))
	req11.Header.Set("Content-Type", "application/json")
	rec11 := httptest.NewRecorder()
	r.ServeHTTP(rec11, req11)
	if rec11.Code != http.StatusTooManyRequests {
		t.Fatalf("valid password during active login backoff: expected 429, got %d body=%s", rec11.Code, rec11.Body.String())
	}
}

type firstByteInspectResponseWriter struct {
	*httptest.ResponseRecorder
	onFirstWrite func(header http.Header)
	sawFirst     bool
}

func (w *firstByteInspectResponseWriter) Write(p []byte) (int, error) {
	if len(p) > 0 && !w.sawFirst {
		w.sawFirst = true
		if w.onFirstWrite != nil {
			w.onFirstWrite(w.Header())
		}
	}
	return w.ResponseRecorder.Write(p)
}

func TestShareHandler_AtomicFirstByteBurnBeforeClientWrite(t *testing.T) {
	ctx := context.Background()
	router, db, _, fileSvc, shareSvc, user := setupShareHandlerTest(t)
	shareRepo := repositories.NewSharedFileRepository(db)

	// 1. Password-protected Burn-After-Read file: DB row MUST ALREADY be burned AND unlock
	// cookie MUST ALREADY be cleared BEFORE byte 1 is written to http.ResponseWriter!
	payload := []byte("first-byte-atomic-burn-secret-payload-2026")
	uploaded, err := fileSvc.UploadFile(ctx, user.ID, makeHandlerUploadFileHeader(t, "atomic-burn.txt", payload))
	if err != nil {
		t.Fatalf("UploadFile: %v", err)
	}
	burnShare, err := shareSvc.CreateShareWithContext(ctx, user.ID, uploaded.ID, models.CreateShareRequest{
		Password:      "BurnPass!2026",
		BurnAfterRead: true,
	})
	if err != nil {
		t.Fatalf("CreateShare(burn): %v", err)
	}

	unlockReq := httptest.NewRequest(http.MethodPost, "/api/public/share/"+burnShare.Token+"/unlock", bytes.NewBufferString(`{"password":"BurnPass!2026"}`))
	unlockReq.Header.Set("Content-Type", "application/json")
	unlockRec := httptest.NewRecorder()
	router.ServeHTTP(unlockRec, unlockReq)
	if unlockRec.Code != http.StatusOK {
		t.Fatalf("UnlockShare: expected 200, got %d body=%s", unlockRec.Code, unlockRec.Body.String())
	}
	var unlockCookie *http.Cookie
	for _, ck := range unlockRec.Result().Cookies() {
		if ck.Name == shareAccessCookieName(burnShare.Token) {
			unlockCookie = ck
		}
	}
	if unlockCookie == nil {
		t.Fatalf("expected share unlock cookie")
	}

	var (
		burnedBeforeByte1  bool
		clearedBeforeByte1 bool
	)
	spyRec := &firstByteInspectResponseWriter{
		ResponseRecorder: httptest.NewRecorder(),
		onFirstWrite: func(hdr http.Header) {
			if _, lookupErr := shareRepo.GetByToken(burnShare.Token); errors.Is(lookupErr, gorm.ErrRecordNotFound) {
				burnedBeforeByte1 = true
			}
			for _, sc := range hdr.Values("Set-Cookie") {
				if len(sc) > 0 && bytes.Contains([]byte(sc), []byte(shareAccessCookieName(burnShare.Token)+"=;")) {
					clearedBeforeByte1 = true
				}
			}
		},
	}

	dlReq := httptest.NewRequest(http.MethodGet, "/api/public/share/"+burnShare.Token+"/download", nil)
	dlReq.AddCookie(unlockCookie)
	router.ServeHTTP(spyRec, dlReq)

	if spyRec.Code != http.StatusOK {
		t.Fatalf("DownloadSharedFile(burn): expected 200, got %d body=%s", spyRec.Code, spyRec.Body.String())
	}
	if !bytes.Equal(spyRec.Body.Bytes(), payload) {
		t.Fatalf("DownloadSharedFile(burn): payload mismatch got %q want %q", spyRec.Body.String(), string(payload))
	}
	if !burnedBeforeByte1 {
		t.Fatalf("P1-2 violation: share row was NOT burned synchronously before byte 1 reached c.Writer!")
	}
	if !clearedBeforeByte1 {
		t.Fatalf("P1-2 violation: unlock cookie was NOT cleared before byte 1 flushed headers!")
	}

	// 2. 0-byte empty Burn-After-Read file still burns cleanly via post-loop fallback.
	emptyUploaded, err := fileSvc.UploadFile(ctx, user.ID, makeHandlerUploadFileHeader(t, "empty.txt", nil))
	if err != nil {
		t.Fatalf("UploadFile(empty): %v", err)
	}
	emptyBurnShare, err := shareSvc.CreateShareWithContext(ctx, user.ID, emptyUploaded.ID, models.CreateShareRequest{
		BurnAfterRead: true,
	})
	if err != nil {
		t.Fatalf("CreateShare(empty burn): %v", err)
	}
	recEmpty := httptest.NewRecorder()
	router.ServeHTTP(recEmpty, httptest.NewRequest(http.MethodGet, "/api/public/share/"+emptyBurnShare.Token+"/download", nil))
	if recEmpty.Code != http.StatusOK || recEmpty.Body.Len() != 0 {
		t.Fatalf("DownloadSharedFile(0-byte burn): expected 200 empty body, got %d len=%d", recEmpty.Code, recEmpty.Body.Len())
	}
	if _, lookupErr := shareRepo.GetByToken(emptyBurnShare.Token); !errors.Is(lookupErr, gorm.ErrRecordNotFound) {
		t.Fatalf("expected 0-byte burn-after-read share to be deleted after download, got err=%v", lookupErr)
	}
}

type everyWriteInspectResponseWriter struct {
	*httptest.ResponseRecorder
	onWrite func(call int)
	calls   int
}

func (w *everyWriteInspectResponseWriter) Write(p []byte) (int, error) {
	if len(p) > 0 {
		w.calls++
		if w.onWrite != nil {
			w.onWrite(w.calls)
		}
	}
	return w.ResponseRecorder.Write(p)
}

func TestShareHandler_BurnAfterReadFailClosedOnFirstByteDBFailure(t *testing.T) {
	ctx := context.Background()

	t.Run("atomic_burn_db_failure_returns_503_with_zero_payload_bytes_and_intact_share", func(t *testing.T) {
		router, db, _, fileSvc, shareSvc, user := setupShareHandlerTest(t)
		shareRepo := repositories.NewSharedFileRepository(db)

		secretPayload := []byte("ULTRA-SECRET-BURN-AFTER-READ-PAYLOAD-MUST-NEVER-LEAK-1")
		uploaded, err := fileSvc.UploadFile(ctx, user.ID, makeHandlerUploadFileHeader(t, "secret1.txt", secretPayload))
		if err != nil {
			t.Fatalf("UploadFile: %v", err)
		}
		burnShare, err := shareSvc.CreateShareWithContext(ctx, user.ID, uploaded.ID, models.CreateShareRequest{
			Password:      "BurnFailClosed!1",
			BurnAfterRead: true,
		})
		if err != nil {
			t.Fatalf("CreateShare: %v", err)
		}

		unlockReq := httptest.NewRequest(http.MethodPost, "/api/public/share/"+burnShare.Token+"/unlock", bytes.NewBufferString(`{"password":"BurnFailClosed!1"}`))
		unlockReq.Header.Set("Content-Type", "application/json")
		unlockRec := httptest.NewRecorder()
		router.ServeHTTP(unlockRec, unlockReq)
		if unlockRec.Code != http.StatusOK {
			t.Fatalf("UnlockShare: expected 200, got %d", unlockRec.Code)
		}
		var unlockCookie *http.Cookie
		for _, ck := range unlockRec.Result().Cookies() {
			if ck.Name == shareAccessCookieName(burnShare.Token) {
				unlockCookie = ck
			}
		}
		if unlockCookie == nil {
			t.Fatalf("expected share unlock cookie")
		}

		var failDelete atomic.Bool
		failDelete.Store(true)
		if err := db.Callback().Delete().Before("gorm:delete").Register("test:fail_share_atomic_burn_delete", func(tx *gorm.DB) {
			if failDelete.Load() && tx.Statement != nil && tx.Statement.Table == "shared_files" {
				_ = tx.AddError(errors.New("simulated DB failure during AtomicConsumeAndBurnShare"))
			}
		}); err != nil {
			t.Fatalf("register delete callback: %v", err)
		}

		req := httptest.NewRequest(http.MethodGet, "/api/public/share/"+burnShare.Token+"/download", nil)
		req.AddCookie(unlockCookie)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 Service Unavailable on AtomicConsumeAndBurnShare DB failure, got %d body=%q", rec.Code, rec.Body.String())
		}
		if bytes.Contains(rec.Body.Bytes(), secretPayload) || bytes.Contains(rec.Body.Bytes(), []byte("ULTRA-SECRET")) {
			t.Fatalf("Security P1-1 violation: secret payload bytes leaked into response body: %q", rec.Body.String())
		}
		if rec.Header().Get("Content-Disposition") != "" {
			t.Fatalf("expected prepared download headers cleared on 503, got Content-Disposition=%q", rec.Header().Get("Content-Disposition"))
		}
		if len(rec.Result().Cookies()) != 0 {
			t.Fatalf("failed first-byte burn must NOT clear unlock cookie, got Set-Cookie=%v", rec.Result().Cookies())
		}
		var errJSON map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &errJSON); err != nil || errJSON["error"] == "" {
			t.Fatalf("expected clean JSON error body, got %q", rec.Body.String())
		}

		// Share row MUST remain intact with downloads == 0 after single-tx rollback, and succeed on retry!
		failDelete.Store(false)
		if persisted, err := shareRepo.GetByToken(burnShare.Token); err != nil || persisted == nil || persisted.Downloads != 0 {
			t.Fatalf("expected share intact with downloads=0 after failed atomic burn, got share=%+v err=%v", persisted, err)
		}
		retryReq := httptest.NewRequest(http.MethodGet, "/api/public/share/"+burnShare.Token+"/download", nil)
		retryReq.AddCookie(unlockCookie)
		retryRec := httptest.NewRecorder()
		router.ServeHTTP(retryRec, retryReq)
		if retryRec.Code != http.StatusOK || !bytes.Equal(retryRec.Body.Bytes(), secretPayload) {
			t.Fatalf("retry after DB recovery failed: code=%d body=%q", retryRec.Code, retryRec.Body.String())
		}
		if _, err := shareRepo.GetByToken(burnShare.Token); !errors.Is(err, gorm.ErrRecordNotFound) {
			t.Fatalf("expected share burned on retry, got err=%v", err)
		}
	})

	t.Run("zk_burn_delete_db_failure_returns_503_with_zero_payload_bytes", func(t *testing.T) {
		router, db, faulty, _, shareSvc, user := setupShareHandlerTest(t)

		zkPlain := bytes.Repeat([]byte("ULTRA-SECRET-ZK-BURN-PAYLOAD-NEVER-LEAK-"), 16)
		zkObjKey := "users/1/zk/" + uuid.New().String() + ".enc"
		zkCT, _, _, err := crypto.EncryptZKBytes(zkObjKey, zkPlain)
		if err != nil {
			t.Fatalf("EncryptZKBytes: %v", err)
		}
		zkShare, err := shareSvc.CreateZKShare(ctx, user.ID, makeHandlerUploadFileHeader(t, "zk-fail.bin", zkCT), "zk-fail.bin", "application/octet-stream", int64(len(zkPlain)), zkObjKey, models.CreateShareRequest{
			BurnAfterRead: true,
		})
		if err != nil {
			t.Fatalf("CreateZKShare: %v", err)
		}

		var failDelete atomic.Bool
		failDelete.Store(true)
		if err := db.Callback().Delete().Before("gorm:delete").Register("test:fail_share_burn_delete", func(tx *gorm.DB) {
			if failDelete.Load() && tx.Statement != nil && tx.Statement.Table == "shared_files" {
				_ = tx.AddError(errors.New("simulated DB failure during AtomicConsumeAndBurnShare"))
			}
		}); err != nil {
			t.Fatalf("register delete callback: %v", err)
		}

		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/public/share/"+zkShare.Token+"/download", nil))

		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 Service Unavailable on AtomicConsumeAndBurnShare DB failure, got %d body=%q", rec.Code, rec.Body.String())
		}
		if bytes.Contains(rec.Body.Bytes(), zkCT[:16]) {
			t.Fatalf("Security P1-1 violation: ZK ciphertext bytes leaked into response body on DB failure")
		}
		if rec.Header().Get("X-0x40-ZK") != "" || rec.Header().Get("Content-Disposition") != "" {
			t.Fatalf("expected prepared ZK headers cleared on 503, got X-0x40-ZK=%q Content-Disposition=%q", rec.Header().Get("X-0x40-ZK"), rec.Header().Get("Content-Disposition"))
		}
		var errJSON map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &errJSON); err != nil || errJSON["error"] == "" {
			t.Fatalf("expected clean JSON error body, got %q", rec.Body.String())
		}

		failDelete.Store(false)
		if _, statErr := faulty.Stat(ctx, zkShare.ZKObjectKey); statErr != nil {
			t.Fatalf("ZK blob should remain intact when atomic burn DB delete failed, stat err=%v", statErr)
		}
	})

	t.Run("zk_blob_remains_readable_during_stream_and_deleted_after_completion", func(t *testing.T) {
		router, db, faulty, _, shareSvc, user := setupShareHandlerTest(t)
		shareRepo := repositories.NewSharedFileRepository(db)

		zkPlain := bytes.Repeat([]byte("STREAM-SAFE-ZK-BURN-AFTER-READ-PAYLOAD-"), 3000) // ~117 KiB -> multi-chunk
		zkObjKey := "users/1/zk/" + uuid.New().String() + ".enc"
		zkCT, _, _, err := crypto.EncryptZKBytes(zkObjKey, zkPlain)
		if err != nil {
			t.Fatalf("EncryptZKBytes: %v", err)
		}
		zkShare, err := shareSvc.CreateZKShare(ctx, user.ID, makeHandlerUploadFileHeader(t, "zk-stream.bin", zkCT), "zk-stream.bin", "application/octet-stream", int64(len(zkPlain)), zkObjKey, models.CreateShareRequest{
			BurnAfterRead: true,
		})
		if err != nil {
			t.Fatalf("CreateZKShare: %v", err)
		}

		var (
			dbGoneEveryWrite    = true
			blobAliveEveryWrite = true
		)
		spy := &everyWriteInspectResponseWriter{
			ResponseRecorder: httptest.NewRecorder(),
			onWrite: func(_ int) {
				if _, lookupErr := shareRepo.GetByToken(zkShare.Token); !errors.Is(lookupErr, gorm.ErrRecordNotFound) {
					dbGoneEveryWrite = false
				}
				if _, statErr := faulty.Stat(ctx, zkShare.ZKObjectKey); statErr != nil {
					blobAliveEveryWrite = false
				}
			},
		}

		router.ServeHTTP(spy, httptest.NewRequest(http.MethodGet, "/api/public/share/"+zkShare.Token+"/download", nil))
		if spy.Code != http.StatusOK {
			t.Fatalf("DownloadSharedFile(ZK burn): expected 200, got %d body=%q", spy.Code, spy.Body.String())
		}
		if spy.calls < 2 {
			t.Fatalf("expected multi-chunk HTTP response (>=2 writes), got %d", spy.calls)
		}
		if !bytes.Equal(spy.Body.Bytes(), zkCT) {
			t.Fatalf("ZK download payload mismatch: got %d bytes want %d", spy.Body.Len(), len(zkCT))
		}
		if !dbGoneEveryWrite {
			t.Fatalf("burn-after-read DB row must already be deleted atomically before byte 1")
		}
		if !blobAliveEveryWrite {
			t.Fatalf("ZK storage object must remain readable throughout the entire download stream")
		}
		if _, statErr := faulty.Stat(ctx, zkShare.ZKObjectKey); !errors.Is(statErr, storage.ErrNotFound) {
			t.Fatalf("ZK storage object must be deleted immediately after stream completion, got err=%v", statErr)
		}
	})

	t.Run("zero_byte_burn_db_failure_returns_503", func(t *testing.T) {
		router, db, _, fileSvc, shareSvc, user := setupShareHandlerTest(t)

		emptyFile, err := fileSvc.UploadFile(ctx, user.ID, makeHandlerUploadFileHeader(t, "empty-fail.txt", nil))
		if err != nil {
			t.Fatalf("UploadFile(empty): %v", err)
		}
		emptyShare, err := shareSvc.CreateShareWithContext(ctx, user.ID, emptyFile.ID, models.CreateShareRequest{
			BurnAfterRead: true,
		})
		if err != nil {
			t.Fatalf("CreateShare(empty): %v", err)
		}

		if err := db.Callback().Delete().Before("gorm:delete").Register("test:fail_empty_burn_delete", func(tx *gorm.DB) {
			if tx.Statement != nil && tx.Statement.Table == "shared_files" {
				_ = tx.AddError(errors.New("simulated DB failure on 0-byte burn"))
			}
		}); err != nil {
			t.Fatalf("register delete callback: %v", err)
		}

		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/public/share/"+emptyShare.Token+"/download", nil))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 on 0-byte burn DB failure, got %d body=%q", rec.Code, rec.Body.String())
		}
	})
}

func makeRawMultipartUploadBody(t *testing.T, fieldName, filename string, data []byte, fields map[string]string) (*bytes.Buffer, string) {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, err := mw.CreateFormFile(fieldName, filename)
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	if _, err := part.Write(data); err != nil {
		t.Fatalf("part.Write: %v", err)
	}
	for k, v := range fields {
		if err := mw.WriteField(k, v); err != nil {
			t.Fatalf("WriteField(%s): %v", k, err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("mw.Close: %v", err)
	}
	return &body, mw.FormDataContentType()
}

func assertNoLeakedMultipartTempFiles(t *testing.T, tmpDir, label string) {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(tmpDir, "multipart-*"))
	if err != nil {
		t.Fatalf("%s: filepath.Glob: %v", label, err)
	}
	if len(matches) != 0 {
		t.Fatalf("%s: leaked %d multipart spill temp file(s): %v", label, len(matches), matches)
	}
}

func TestUploadHandlers_ZeroLeakedMultipartSpillFiles(t *testing.T) {
	gin.SetMode(gin.TestMode)

	// Isolate TMPDIR so every Go multipart spill file lands inside isolatedTmp.
	isolatedTmp := t.TempDir()
	t.Setenv("TMPDIR", isolatedTmp)

	_, db, _, fileSvc, shareSvc, user := setupShareHandlerTest(t)
	if err := db.AutoMigrate(&models.DropBox{}); err != nil {
		t.Fatalf("AutoMigrate DropBox: %v", err)
	}
	dropRepo := repositories.NewDropBoxRepository(db)
	dropSvc := services.NewDropBoxService(dropRepo, fileSvc, nil, "multipart-cleanup-test-secret-32chars!")
	dropHandler := NewDropBoxHandler(dropSvc, "false")
	shareHandler := NewShareHandler(shareSvc, "false")

	r := gin.New()
	// Force multipart bodies > 1 KiB to spill to disk in isolatedTmp (mirrors >32 MiB prod spill behavior).
	r.MaxMultipartMemory = 1024
	r.POST("/api/public/drop/:token/upload", dropHandler.UploadToDropBox)
	r.POST("/api/shares/zk", func(c *gin.Context) {
		c.Set("user_id", user.ID)
		shareHandler.CreateZKShare(c)
	})

	maxFile := int64(256 * 1024)
	maxTotal := int64(100 * 1024)
	box, err := dropSvc.CreateDropBox(user.ID, models.CreateDropBoxRequest{
		Title:        "Spill Cleanup Drop",
		FolderPath:   "/",
		MaxFileSize:  &maxFile,
		MaxTotalSize: &maxTotal,
	})
	if err != nil {
		t.Fatalf("CreateDropBox: %v", err)
	}

	// 1. Drop-Box success upload (64 KiB > 1 KiB MaxMultipartMemory -> spills to disk, cleaned on return).
	body1, ct1 := makeRawMultipartUploadBody(t, "file", "good.bin", bytes.Repeat([]byte("A"), 64*1024), nil)
	req1 := httptest.NewRequest(http.MethodPost, "/api/public/drop/"+box.Token+"/upload", body1)
	req1.Header.Set("Content-Type", ct1)
	rec1 := httptest.NewRecorder()
	r.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusCreated {
		t.Fatalf("DropBox success upload: expected 201, got %d body=%s", rec1.Code, rec1.Body.String())
	}
	assertNoLeakedMultipartTempFiles(t, isolatedTmp, "dropbox-success")

	// 2. Drop-Box quota rejection (second 64 KiB exceeds 100 KiB MaxTotalSize -> 413, spill cleaned on return!).
	body2, ct2 := makeRawMultipartUploadBody(t, "file", "quota-over.bin", bytes.Repeat([]byte("B"), 64*1024), nil)
	req2 := httptest.NewRequest(http.MethodPost, "/api/public/drop/"+box.Token+"/upload", body2)
	req2.Header.Set("Content-Type", ct2)
	rec2 := httptest.NewRecorder()
	r.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("DropBox quota rejection: expected 413, got %d body=%s", rec2.Code, rec2.Body.String())
	}
	assertNoLeakedMultipartTempFiles(t, isolatedTmp, "dropbox-quota-413")

	// 3. Drop-Box MaxBytesReader 413 rejection (> maxFile + 2 MiB -> cleaned on return!).
	body3, ct3 := makeRawMultipartUploadBody(t, "file", "huge.bin", bytes.Repeat([]byte("C"), int(maxFile)+int(dropBoxMultipartOverheadBytes)+4096), nil)
	req3 := httptest.NewRequest(http.MethodPost, "/api/public/drop/"+box.Token+"/upload", body3)
	req3.Header.Set("Content-Type", ct3)
	rec3 := httptest.NewRecorder()
	r.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("DropBox MaxBytesReader rejection: expected 413, got %d body=%s", rec3.Code, rec3.Body.String())
	}
	assertNoLeakedMultipartTempFiles(t, isolatedTmp, "dropbox-maxbytes-413")

	// 4. ZK Share success upload (64 KiB encrypted blob -> spills to disk, cleaned on return!).
	zkPlain := bytes.Repeat([]byte("Z"), 64*1024)
	zkObjKey := "users/1/zk/" + uuid.New().String() + ".enc"
	zkCT, _, _, err := crypto.EncryptZKBytes(zkObjKey, zkPlain)
	if err != nil {
		t.Fatalf("EncryptZKBytes: %v", err)
	}
	body4, ct4 := makeRawMultipartUploadBody(t, "file", "zk-good.enc", zkCT, map[string]string{
		"original_name": "zk-good.bin",
		"object_key":    zkObjKey,
	})
	req4 := httptest.NewRequest(http.MethodPost, "/api/shares/zk", body4)
	req4.Header.Set("Content-Type", ct4)
	rec4 := httptest.NewRecorder()
	r.ServeHTTP(rec4, req4)
	if rec4.Code != http.StatusCreated {
		t.Fatalf("CreateZKShare success: expected 201, got %d body=%s", rec4.Code, rec4.Body.String())
	}
	assertNoLeakedMultipartTempFiles(t, isolatedTmp, "zk-share-success")

	// 5. ZK Share error rejection (invalid 0X40V2 header on 64 KiB upload -> 400, spill cleaned on return!).
	body5, ct5 := makeRawMultipartUploadBody(t, "file", "zk-bad.enc", bytes.Repeat([]byte("X"), 64*1024), map[string]string{
		"original_name": "zk-bad.bin",
	})
	req5 := httptest.NewRequest(http.MethodPost, "/api/shares/zk", body5)
	req5.Header.Set("Content-Type", ct5)
	rec5 := httptest.NewRecorder()
	r.ServeHTTP(rec5, req5)
	if rec5.Code != http.StatusBadRequest {
		t.Fatalf("CreateZKShare invalid header: expected 400, got %d body=%s", rec5.Code, rec5.Body.String())
	}
	assertNoLeakedMultipartTempFiles(t, isolatedTmp, "zk-share-error-400")
}



