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
	"github.com/pquerna/otp/totp"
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

func TestShareHandler_BurnAfterReadZKRangeIgnoredAndMidStreamFailurePreservesBlob(t *testing.T) {
	ctx := context.Background()
	router, db, faulty, _, shareSvc, user := setupShareHandlerTest(t)
	shareRepo := repositories.NewSharedFileRepository(db)

	zkPlain := bytes.Repeat([]byte("zk-burn-after-read-handler-secret-"), 64) // ~2.2 KiB
	zkObjKey := "users/1/zk/" + uuid.New().String() + ".enc"
	zkCT, _, _, err := crypto.EncryptZKBytes(zkObjKey, zkPlain)
	if err != nil {
		t.Fatalf("EncryptZKBytes: %v", err)
	}
	zkFH := makeHandlerUploadFileHeader(t, "secret-zk.bin", zkCT)
	zkShare, err := shareSvc.CreateZKShare(ctx, user.ID, zkFH, "secret-zk.bin", "application/octet-stream", int64(len(zkPlain)), zkObjKey, models.CreateShareRequest{
		BurnAfterRead: true,
	})
	if err != nil {
		t.Fatalf("CreateZKShare(burn): %v", err)
	}

	// (b) Simulated mid-stream write failure on a Burn-After-Read ZK share MUST NOT burn
	// the share or delete the ZK ciphertext blob so the user can retry!
	failRec := &failingHTTPResponseWriter{
		ResponseRecorder: httptest.NewRecorder(),
		maxBytes:         32,
	}
	reqFail := httptest.NewRequest(http.MethodGet, "/api/public/share/"+zkShare.Token+"/download", nil)
	reqFail.Header.Set("Range", "bytes=0-63")
	router.ServeHTTP(failRec, reqFail)

	if failRec.Code != http.StatusOK {
		t.Fatalf("Burn-After-Read with Range header must NEVER send 206; got status %d", failRec.Code)
	}
	if got := failRec.Header().Get("Accept-Ranges"); got != "none" {
		t.Fatalf("expected Accept-Ranges: none on Burn-After-Read share, got %q", got)
	}

	// Share and ZK ciphertext blob MUST still be intact with Downloads == 0!
	persisted, err := shareRepo.GetByToken(zkShare.Token)
	if err != nil || persisted == nil || persisted.Downloads != 0 {
		t.Fatalf("mid-stream write error damaged burn-after-read ZK share: share=%+v err=%v", persisted, err)
	}
	if _, statErr := faulty.Stat(ctx, zkShare.ZKObjectKey); statErr != nil {
		t.Fatalf("mid-stream write error deleted ZK ciphertext blob: %v", statErr)
	}

	// (a) Retry with Range: bytes=0-63 on the Burn-After-Read ZK share MUST ignore Range,
	// return 200 OK with the FULL body and Accept-Ranges: none, and THEN burn cleanly!
	recOK := httptest.NewRecorder()
	reqRange := httptest.NewRequest(http.MethodGet, "/api/public/share/"+zkShare.Token+"/download", nil)
	reqRange.Header.Set("Range", "bytes=0-63")
	router.ServeHTTP(recOK, reqRange)

	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on Burn-After-Read ZK download with Range header, got %d", recOK.Code)
	}
	if got := recOK.Header().Get("Accept-Ranges"); got != "none" {
		t.Fatalf("expected Accept-Ranges: none, got %q", got)
	}
	if recOK.Header().Get("Content-Range") != "" {
		t.Fatalf("expected empty Content-Range on Burn-After-Read share, got %q", recOK.Header().Get("Content-Range"))
	}
	if !bytes.Equal(recOK.Body.Bytes(), zkCT) {
		t.Fatalf("expected full %d-byte ZK ciphertext body, got %d bytes", len(zkCT), recOK.Body.Len())
	}

	// Share MUST now be burned and ZK ciphertext blob MUST be deleted!
	if _, err := shareRepo.GetByToken(zkShare.Token); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("expected Burn-After-Read ZK share to be deleted after successful full download, got %v", err)
	}
	if _, statErr := faulty.Stat(ctx, zkShare.ZKObjectKey); !errors.Is(statErr, storage.ErrNotFound) {
		t.Fatalf("expected burned ZK ciphertext blob to be deleted, got %v", statErr)
	}

	// Subsequent download returns 404 Not Found.
	recGone := httptest.NewRecorder()
	router.ServeHTTP(recGone, httptest.NewRequest(http.MethodGet, "/api/public/share/"+zkShare.Token+"/download", nil))
	if recGone.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after burn-after-read ZK share completed, got %d", recGone.Code)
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

