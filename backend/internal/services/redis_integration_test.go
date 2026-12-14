package services_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/middleware"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

func newTestMiniRedis(t *testing.T) (*miniredis.Miniredis, *redis.Client) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	return mr, rdb
}

func newTestSQLiteDB(t *testing.T) (*gorm.DB, *models.User) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open(sqlite): %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("db.DB(): %v", err)
	}
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = sqlDB.Close() })

	if err := config.RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}
	u := &models.User{
		Username: "redis_u",
		Email:    "redis_u@example.com",
		Password: "hash",
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := db.Create(u).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	return db, u
}

type blockingPutBackend struct {
	storage.Backend
	mu        sync.Mutex
	block     bool
	enteredCh chan struct{}
	releaseCh chan struct{}
}

func (b *blockingPutBackend) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	b.mu.Lock()
	shouldBlock := b.block
	entered := b.enteredCh
	release := b.releaseCh
	b.mu.Unlock()

	if shouldBlock {
		select {
		case entered <- struct{}{}:
		default:
		}
		select {
		case <-release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return b.Backend.Put(ctx, key, r, size)
}

func TestRedisIntegration_RateLimitLuaScript(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mr, rdb := newTestMiniRedis(t)

	router := gin.New()
	router.GET("/ping", middleware.RateLimitMiddleware(rdb, "rl_integ", 3, 2*time.Second), func(c *gin.Context) {
		c.String(http.StatusOK, "pong")
	})

	for i := 1; i <= 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "/ping", nil)
		req.RemoteAddr = "198.51.100.10:12345"
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d: status=%d, want 200", i, rec.Code)
		}
	}

	// 4th request within window must trip Lua rate-limit script with 429 + Retry-After.
	req4 := httptest.NewRequest(http.MethodGet, "/ping", nil)
	req4.RemoteAddr = "198.51.100.10:12345"
	rec4 := httptest.NewRecorder()
	router.ServeHTTP(rec4, req4)
	if rec4.Code != http.StatusTooManyRequests {
		t.Fatalf("request 4: status=%d, want 429", rec4.Code)
	}
	if rec4.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429 response")
	}

	// Verify key has a bounded TTL in Redis and recovers cleanly after window expiration.
	keys := mr.Keys()
	if len(keys) != 1 {
		t.Fatalf("expected 1 rate-limit key in Redis, got %v", keys)
	}
	if ttl := mr.TTL(keys[0]); ttl <= 0 || ttl > 2*time.Second {
		t.Fatalf("unexpected rate-limit key TTL=%v", ttl)
	}

	mr.FastForward(3 * time.Second)
	req5 := httptest.NewRequest(http.MethodGet, "/ping", nil)
	req5.RemoteAddr = "198.51.100.10:12345"
	rec5 := httptest.NewRecorder()
	router.ServeHTTP(rec5, req5)
	if rec5.Code != http.StatusOK {
		t.Fatalf("post-window request 5: status=%d, want 200", rec5.Code)
	}
}

func TestRedisIntegration_UploadLockAcquireRenewReleaseAndDistributedQuota(t *testing.T) {
	ctx := context.Background()
	mr, rdb := newTestMiniRedis(t)
	db, user := newTestSQLiteDB(t)

	local, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	defer local.Close()
	blk := &blockingPutBackend{
		Backend:   local,
		enteredCh: make(chan struct{}, 1),
		releaseCh: make(chan struct{}),
	}

	fileRepo := repositories.NewFileRepository(db)
	starRepo := repositories.NewStarredFileRepository(db)
	starFolderRepo := repositories.NewStarredFolderRepository(db)
	userRepo := repositories.NewUserRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)

	cfg := &config.Config{
		Storage: config.StorageConfig{
			Limit:         4096, // 4 KiB tight quota to test distributed reservations + encrypted size billing
			MaxUploadSize: 1024 * 1024,
		},
	}
	settingsSvc := services.NewSettingsService(settingsRepo, userRepo, cfg)
	kek := bytes.Repeat([]byte{0x3A}, 32)

	// Two separate FileService instances sharing the same Redis client simulate 2 horizontal replicas.
	fileSvcA, err := services.NewFileService(fileRepo, starRepo, starFolderRepo, blk, kek, settingsSvc, nil)
	if err != nil {
		t.Fatalf("NewFileService A: %v", err)
	}
	fileSvcA.SetRedisClient(rdb)

	fileSvcB, err := services.NewFileService(fileRepo, starRepo, starFolderRepo, blk, kek, settingsSvc, nil)
	if err != nil {
		t.Fatalf("NewFileService B: %v", err)
	}
	fileSvcB.SetRedisClient(rdb)

	// 1. Cross-replica distributed quota lock & reservation (quotaReserveEntryScript + quotaSumActiveScript + quotaLockReleaseScript).
	releaseA, err := fileSvcA.ReserveUploadQuotaWithPending(user.ID, 3000, 0)
	if err != nil {
		t.Fatalf("Replica A ReserveUploadQuotaWithPending(3000): %v", err)
	}
	// Replica B must observe Replica A's Redis reservation and reject an overlapping 1500-byte upload.
	if err := fileSvcB.CheckUploadQuotaWithPending(user.ID, 1500, 0); !errors.Is(err, services.ErrQuotaExceeded) {
		t.Fatalf("Replica B CheckUploadQuotaWithPending(1500) = %v, want ErrQuotaExceeded", err)
	}
	releaseA()
	// After Replica A releases its reservation, Replica B must succeed.
	if err := fileSvcB.CheckUploadQuotaWithPending(user.ID, 1500, 0); err != nil {
		t.Fatalf("Replica B CheckUploadQuotaWithPending(1500) after release = %v, want nil", err)
	}

	// 2. UploadService init, chunk, foreign fencing token protection, and heartbeat TTL renewal!
	uploadSvc, err := services.NewUploadService(rdb, fileSvcA, settingsSvc, t.TempDir())
	if err != nil {
		t.Fatalf("NewUploadService: %v", err)
	}
	// Short completion lock TTL so the real heartbeat goroutine fires multiple Lua renewals during Put.
	uploadSvc.SetCompletionLockTTL(120 * time.Millisecond)

	payload := bytes.Repeat([]byte("U"), 512)
	initResp, err := uploadSvc.InitUpload(ctx, user.ID, services.InitUploadRequest{
		Filename:    "chunked.bin",
		Size:        int64(len(payload)),
		MimeType:    "application/octet-stream",
		VirtualPath: "/",
		ChunkSize:   int64(len(payload)),
	})
	if err != nil {
		t.Fatalf("InitUpload: %v", err)
	}

	// Verify pending hash in Redis records estimated encrypted size (> plaintext 512 bytes).
	pendingStr := mr.HGet(fmt.Sprintf("upload:user_sessions:%d", user.ID), initResp.UploadID)
	pendingBytes, err := strconv.ParseInt(pendingStr, 10, 64)
	if err != nil || pendingBytes <= int64(len(payload)) {
		t.Fatalf("expected billed encrypted size > %d in Redis user_sessions hash, got %q (err=%v)", len(payload), pendingStr, err)
	}

	if _, err := uploadSvc.UploadChunk(ctx, user.ID, initResp.UploadID, 0, bytes.NewReader(payload)); err != nil {
		t.Fatalf("UploadChunk(0): %v", err)
	}

	// Simulate another replica holding the completion lock with a foreign fencing token.
	lockKey := "upload:lock:" + initResp.UploadID
	const foreignToken = "other-replica-fencing-token"
	if err := mr.Set(lockKey, foreignToken); err != nil {
		t.Fatalf("mr.Set foreign lock: %v", err)
	}
	if _, err := uploadSvc.CompleteUpload(ctx, user.ID, initResp.UploadID); !errors.Is(err, services.ErrUploadInProgress) {
		t.Fatalf("CompleteUpload while foreign lock held = %v, want ErrUploadInProgress", err)
	}
	// Foreign fencing token MUST NOT be deleted or modified!
	if got, err := mr.Get(lockKey); err != nil || got != foreignToken {
		t.Fatalf("foreign fencing token was clobbered: got=%q err=%v", got, err)
	}
	mr.Del(lockKey)

	// Enable blocking storage Put so CompleteUpload stays in-flight past 2x lockTTL (240ms > 120ms),
	// verifying that the heartbeat goroutine invokes uploadLockRenewScript to keep the lock alive!
	blk.mu.Lock()
	blk.block = true
	blk.mu.Unlock()

	type completeRes struct {
		file *models.File
		err  error
	}
	resCh := make(chan completeRes, 1)
	go func() {
		f, cErr := uploadSvc.CompleteUpload(ctx, user.ID, initResp.UploadID)
		resCh <- completeRes{file: f, err: cErr}
	}()

	select {
	case <-blk.enteredCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for CompleteUpload to reach storage Put")
	}

	initialToken, err := mr.Get(lockKey)
	if err != nil || initialToken == "" {
		t.Fatalf("expected active completion lock token in Redis, got=%q err=%v", initialToken, err)
	}

	// Advance miniredis virtual clock by 90ms (leaving ~30ms of the 120ms lease), then wait
	// > hbInterval (40ms) for the real heartbeat goroutine to run uploadLockRenewScript.
	mr.FastForward(90 * time.Millisecond)
	deadline := time.Now().Add(2 * time.Second)
	renewed := false
	for time.Now().Before(deadline) {
		if ttl := mr.TTL(lockKey); ttl >= 80*time.Millisecond {
			renewed = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !renewed {
		t.Fatalf("expected heartbeat goroutine to renew %s TTL via uploadLockRenewScript, got ttl=%v", lockKey, mr.TTL(lockKey))
	}

	// Advance another 90ms (total 180ms > initial 120ms TTL): lock MUST still exist and block peers!
	mr.FastForward(90 * time.Millisecond)
	if !mr.Exists(lockKey) {
		t.Fatalf("completion lock expired despite heartbeat renewal")
	}
	if _, err := uploadSvc.CompleteUpload(ctx, user.ID, initResp.UploadID); !errors.Is(err, services.ErrUploadInProgress) {
		t.Fatalf("concurrent CompleteUpload during renewed lock = %v, want ErrUploadInProgress", err)
	}

	// Verify Lua fencing-token safety on renewal: if another replica owns the lock key with a
	// shorter TTL, the heartbeat goroutine MUST NOT extend the foreign token's TTL.
	const stolenToken = "fenced-other-replica"
	if err := mr.Set(lockKey, stolenToken); err != nil {
		t.Fatalf("mr.Set stolen lock: %v", err)
	}
	mr.SetTTL(lockKey, 25*time.Millisecond)
	time.Sleep(90 * time.Millisecond) // > 2 heartbeat intervals (40ms each)
	if ttl := mr.TTL(lockKey); ttl > 25*time.Millisecond {
		t.Fatalf("uploadLockRenewScript renewed foreign fencing token! ttl=%v", ttl)
	}
	// Restore original token so CompleteUpload finishes with normal fenced release.
	if err := mr.Set(lockKey, initialToken); err != nil {
		t.Fatalf("mr.Set restore token: %v", err)
	}
	mr.SetTTL(lockKey, 120*time.Millisecond)

	// Unblock storage Put and verify clean completion + Lua fencing-token lock release.
	close(blk.releaseCh)
	res := <-resCh
	if res.err != nil || res.file == nil {
		t.Fatalf("CompleteUpload failed: file=%v err=%v", res.file, res.err)
	}
	if mr.Exists(lockKey) {
		t.Fatalf("expected completion lock %s to be released after CompleteUpload", lockKey)
	}
	if mr.Exists("upload:session:" + initResp.UploadID) {
		t.Fatalf("expected upload session to be cleaned up after CompleteUpload")
	}
}

func TestRedisIntegration_UnlockLockoutLuaScript(t *testing.T) {
	ctx := context.Background()
	mr, rdb := newTestMiniRedis(t)
	db, user := newTestSQLiteDB(t)

	local, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	defer local.Close()

	fileRepo := repositories.NewFileRepository(db)
	shareRepo := repositories.NewSharedFileRepository(db)
	starRepo := repositories.NewStarredFileRepository(db)
	starFolderRepo := repositories.NewStarredFolderRepository(db)
	userRepo := repositories.NewUserRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)
	settingsSvc := services.NewSettingsService(settingsRepo, userRepo, &config.Config{
		Storage: config.StorageConfig{Limit: 10 << 20, MaxUploadSize: 10 << 20},
	})
	fileSvc, err := services.NewFileService(fileRepo, starRepo, starFolderRepo, local, bytes.Repeat([]byte{0x44}, 32), settingsSvc, nil)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}

	shareSvc := services.NewShareService(shareRepo, fileRepo, fileSvc, "test-jwt-secret-0123456789abcdef0123456789")
	shareSvc.SetRedisClient(rdb)

	// Use fast bcrypt cost-4 hash (accepted by VerifyPublicPasswordContext) so 20 failed
	// attempts exercise the real Redis Lua lockout script quickly and deterministically.
	pwHash, err := bcrypt.GenerateFromPassword([]byte("Correct-Share-Pass!"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt.GenerateFromPassword: %v", err)
	}
	f := &models.File{
		ID: uuid.New(), UserID: user.ID, Filename: "secret.txt", OriginalName: "secret.txt",
		ObjectKey: "users/1/secret.enc", VirtualPath: "/", MimeType: "text/plain", Size: 10,
	}
	if err := db.Create(f).Error; err != nil {
		t.Fatalf("create file: %v", err)
	}
	share := &models.SharedFile{
		Token:        "tok-lockout-redis",
		UserID:       user.ID,
		ShareType:    models.ShareTypeFile,
		FileID:       &f.ID,
		PasswordHash: string(pwHash),
		AllowPreview: true,
	}
	if err := db.Create(share).Error; err != nil {
		t.Fatalf("create share: %v", err)
	}

	// Attempts 1..19 fail with ErrShareInvalidPassword; attempt 20 trips lockout (ErrShareTooManyAttempts).
	for i := 1; i <= 19; i++ {
		if err := shareSvc.VerifySharePasswordContext(ctx, share.Token, "wrong-password"); !errors.Is(err, services.ErrShareInvalidPassword) {
			t.Fatalf("attempt %d: err=%v, want ErrShareInvalidPassword", i, err)
		}
	}
	if err := shareSvc.VerifySharePasswordContext(ctx, share.Token, "wrong-password"); !errors.Is(err, services.ErrShareTooManyAttempts) {
		t.Fatalf("attempt 20: err=%v, want ErrShareTooManyAttempts", err)
	}

	lockoutKey := "share:unlock:fail:" + share.Token
	if got, err := mr.Get(lockoutKey); err != nil || got != "20" {
		t.Fatalf("expected Redis lockout counter=20, got=%q err=%v", got, err)
	}
	if ttl := mr.TTL(lockoutKey); ttl <= 0 {
		t.Fatalf("expected positive lockout TTL in Redis, got %v", ttl)
	}

	// Even the CORRECT password must be rejected immediately while locked out!
	if err := shareSvc.VerifySharePasswordContext(ctx, share.Token, "Correct-Share-Pass!"); !errors.Is(err, services.ErrShareTooManyAttempts) {
		t.Fatalf("correct password during lockout: err=%v, want ErrShareTooManyAttempts", err)
	}

	// After 15-minute window elapses, valid password succeeds and clears counter cleanly.
	mr.FastForward(16 * time.Minute)
	if err := shareSvc.VerifySharePasswordContext(ctx, share.Token, "Correct-Share-Pass!"); err != nil {
		t.Fatalf("correct password after lockout expiry: %v", err)
	}
	if mr.Exists(lockoutKey) {
		t.Fatalf("expected lockout key cleared after successful unlock")
	}
}

func makeMultipartHeader(t *testing.T, filename string, content []byte) *multipart.FileHeader {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, err := mw.CreateFormFile("file", filename)
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	if _, err := part.Write(content); err != nil {
		t.Fatalf("part.Write: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("mw.Close: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if err := req.ParseMultipartForm(int64(len(content)) + 64*1024); err != nil {
		t.Fatalf("ParseMultipartForm: %v", err)
	}
	t.Cleanup(func() { _ = req.MultipartForm.RemoveAll() })
	headers := req.MultipartForm.File["file"]
	if len(headers) != 1 {
		t.Fatalf("expected 1 multipart file header, got %d", len(headers))
	}
	return headers[0]
}

func TestRedisIntegration_DropBoxPreEncryptNonceGetDel(t *testing.T) {
	ctx := context.Background()
	mr, rdb := newTestMiniRedis(t)
	db, user := newTestSQLiteDB(t)

	local, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	defer local.Close()

	fileRepo := repositories.NewFileRepository(db)
	starRepo := repositories.NewStarredFileRepository(db)
	starFolderRepo := repositories.NewStarredFolderRepository(db)
	dropBoxRepo := repositories.NewDropBoxRepository(db)
	userRepo := repositories.NewUserRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)
	settingsSvc := services.NewSettingsService(settingsRepo, userRepo, &config.Config{
		Storage: config.StorageConfig{Limit: 10 << 20, MaxUploadSize: 10 << 20},
	})
	fileSvc, err := services.NewFileService(fileRepo, starRepo, starFolderRepo, local, bytes.Repeat([]byte{0x55}, 32), settingsSvc, nil)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}

	dropSvc := services.NewDropBoxService(dropBoxRepo, fileSvc, settingsSvc, "dropbox-test-jwt-secret-0123456789abcdef")
	dropSvc.SetRedisClient(rdb)

	_, pub, err := crypto.GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	box, err := dropSvc.CreateDropBox(user.ID, models.CreateDropBoxRequest{
		Title:       "PQ Drop",
		FolderPath:  "/Drops/",
		PQPublicKey: pub.String(),
	})
	if err != nil {
		t.Fatalf("CreateDropBox: %v", err)
	}

	initResp, err := dropSvc.InitPreEncryptedUpload(box.Token, true)
	if err != nil {
		t.Fatalf("InitPreEncryptedUpload: %v", err)
	}

	// Verify nonce key was persisted in Redis with a positive TTL.
	var nonceKey string
	for _, k := range mr.Keys() {
		if strings.HasPrefix(k, "dropbox:preenc_nonce:") {
			nonceKey = k
			break
		}
	}
	if nonceKey == "" {
		t.Fatalf("expected dropbox:preenc_nonce:* key in Redis, got keys=%v", mr.Keys())
	}
	if ttl := mr.TTL(nonceKey); ttl <= 0 {
		t.Fatalf("expected positive TTL on %s, got %v", nonceKey, ttl)
	}

	// Build a valid PQ-encrypted 0X40V2 ciphertext bound to initResp.ObjectKey.
	plain := []byte("top-secret-pq-dropbox-payload")
	plainSum := sha256.Sum256(plain)
	plainSHA := hex.EncodeToString(plainSum[:])
	var ctBuf bytes.Buffer
	if _, _, err := crypto.EncryptStreamPQ(pub, initResp.ObjectKey, int64(len(plain)), bytes.NewReader(plain), &ctBuf); err != nil {
		t.Fatalf("EncryptStreamPQ: %v", err)
	}

	// First upload consumes the nonce atomically via Redis GETDEL and succeeds.
	fh1 := makeMultipartHeader(t, "secret.txt", ctBuf.Bytes())
	receipt, err := dropSvc.UploadPreEncryptedToDropBox(ctx, box.Token, true, initResp.UploadToken, fh1, "secret.txt", "text/plain", plainSHA, "Alice")
	if err != nil || receipt == nil {
		t.Fatalf("UploadPreEncryptedToDropBox(first): receipt=%v err=%v", receipt, err)
	}
	if mr.Exists(nonceKey) {
		t.Fatalf("expected Redis GETDEL to atomically remove nonce key %s", nonceKey)
	}

	// Replay with the exact same upload_token MUST be rejected!
	fh2 := makeMultipartHeader(t, "secret.txt", ctBuf.Bytes())
	if _, err := dropSvc.UploadPreEncryptedToDropBox(ctx, box.Token, true, initResp.UploadToken, fh2, "secret.txt", "text/plain", plainSHA, "Mallory"); !errors.Is(err, services.ErrInvalidInput) {
		t.Fatalf("replay UploadPreEncryptedToDropBox = %v, want ErrInvalidInput", err)
	}
}

func TestRedisIntegration_ActivityPipelineAndAsyncFlush(t *testing.T) {
	ctx := context.Background()
	mr, rdb := newTestMiniRedis(t)
	db, user := newTestSQLiteDB(t)

	fileRepo := repositories.NewFileRepository(db)
	actSvc := services.NewActivityService(rdb, fileRepo)

	// Create 25 files so we verify ZRemRangeByRank caps the sorted set at 20 items.
	files := make([]*models.File, 25)
	for i := 0; i < 25; i++ {
		f := &models.File{
			ID:           uuid.New(),
			UserID:       user.ID,
			Filename:     fmt.Sprintf("f-%02d.txt", i),
			OriginalName: fmt.Sprintf("f-%02d.txt", i),
			ObjectKey:    fmt.Sprintf("users/%d/f-%02d.enc", user.ID, i),
			VirtualPath:  "/",
			MimeType:     "text/plain",
			Size:         100,
		}
		if err := db.Create(f).Error; err != nil {
			t.Fatalf("create file %d: %v", i, err)
		}
		files[i] = f
	}

	// Record first 20 synchronously via Redis Pipeline, then 5 asynchronously via RecordActivityAsync.
	for i := 0; i < 20; i++ {
		if err := actSvc.RecordActivity(ctx, user.ID, files[i].ID, services.ActivityDownload); err != nil {
			t.Fatalf("RecordActivity(%d): %v", i, err)
		}
	}
	for i := 20; i < 25; i++ {
		actSvc.RecordActivityAsync(user.ID, files[i].ID, services.ActivityDownload)
	}
	closeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := actSvc.Close(closeCtx); err != nil {
		t.Fatalf("ActivityService.Close: %v", err)
	}

	key := fmt.Sprintf("user:%d:file_%s", user.ID, services.ActivityDownload)
	card, err := rdb.ZCard(ctx, key).Result()
	if err != nil {
		t.Fatalf("ZCard(%s): %v", key, err)
	}
	if card != 20 {
		t.Fatalf("ZCard(%s) = %d, want 20 (capped by Pipeline ZRemRangeByRank)", key, card)
	}
	if ttl := mr.TTL(key); ttl <= 0 {
		t.Fatalf("expected positive ActivityTTL on %s, got %v", key, ttl)
	}

	recent, err := actSvc.GetRecentActivity(ctx, user.ID, services.ActivityDownload, 10)
	if err != nil {
		t.Fatalf("GetRecentActivity: %v", err)
	}
	if len(recent) != 10 {
		t.Fatalf("GetRecentActivity(10) returned %d files, want 10", len(recent))
	}
}
