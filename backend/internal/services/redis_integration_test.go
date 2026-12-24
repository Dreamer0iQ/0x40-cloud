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
	"os"
	"path/filepath"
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
	dav "github.com/Dreamer0iQ/0x40-cloud/backend/internal/webdav"
	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

// newTestRedis connects to a real Redis 7 instance when TEST_REDIS_ADDR is set (e.g. in CI),
// flushing the DB before and after each test for isolation, and falls back to miniredis locally.
func newTestRedis(t *testing.T) (*miniredis.Miniredis, *redis.Client) {
	t.Helper()
	if addr := strings.TrimSpace(os.Getenv("TEST_REDIS_ADDR")); addr != "" {
		rdb := redis.NewClient(&redis.Options{Addr: addr})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := rdb.Ping(ctx).Err(); err != nil {
			_ = rdb.Close()
			t.Fatalf("connect TEST_REDIS_ADDR (%s): %v", addr, err)
		}
		if err := rdb.FlushDB(ctx).Err(); err != nil {
			_ = rdb.Close()
			t.Fatalf("FlushDB TEST_REDIS_ADDR (%s): %v", addr, err)
		}
		t.Cleanup(func() {
			cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = rdb.FlushDB(cleanCtx).Err()
			cleanCancel()
			_ = rdb.Close()
		})
		return nil, rdb
	}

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
	ctx := context.Background()
	gin.SetMode(gin.TestMode)
	mr, rdb := newTestRedis(t)

	const window = 400 * time.Millisecond
	router := gin.New()
	router.GET("/ping", middleware.RateLimitMiddleware(rdb, "rl_integ", 3, window), func(c *gin.Context) {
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
	keys, err := rdb.Keys(ctx, "*").Result()
	if err != nil {
		t.Fatalf("rdb.Keys: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("expected 1 rate-limit key in Redis, got %v", keys)
	}
	ttl, err := rdb.PTTL(ctx, keys[0]).Result()
	if err != nil || ttl <= 0 || ttl > window+50*time.Millisecond {
		t.Fatalf("unexpected rate-limit key PTTL=%v err=%v", ttl, err)
	}

	if mr != nil {
		mr.FastForward(window + 100*time.Millisecond)
	} else {
		time.Sleep(window + 100*time.Millisecond)
	}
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
	_, rdb := newTestRedis(t)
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
	uploadSvc.SetCompletionLockTTL(150 * time.Millisecond)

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
	pendingStr, err := rdb.HGet(ctx, fmt.Sprintf("upload:user_sessions:%d", user.ID), initResp.UploadID).Result()
	if err != nil {
		t.Fatalf("HGet user_sessions: %v", err)
	}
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
	if err := rdb.Set(ctx, lockKey, foreignToken, time.Minute).Err(); err != nil {
		t.Fatalf("Set foreign lock: %v", err)
	}
	if _, err := uploadSvc.CompleteUpload(ctx, user.ID, initResp.UploadID); !errors.Is(err, services.ErrUploadInProgress) {
		t.Fatalf("CompleteUpload while foreign lock held = %v, want ErrUploadInProgress", err)
	}
	// Foreign fencing token MUST NOT be deleted or modified!
	if got, err := rdb.Get(ctx, lockKey).Result(); err != nil || got != foreignToken {
		t.Fatalf("foreign fencing token was clobbered: got=%q err=%v", got, err)
	}
	_ = rdb.Del(ctx, lockKey).Err()

	// Enable blocking storage Put so CompleteUpload stays in-flight past 2x lockTTL (300ms > 150ms),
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

	initialToken, err := rdb.Get(ctx, lockKey).Result()
	if err != nil || initialToken == "" {
		t.Fatalf("expected active completion lock token in Redis, got=%q err=%v", initialToken, err)
	}

	// Verify cross-path handoff: while CompleteUpload is in flight, this session's pending hash
	// entry is 0 (handed off to FileService reservation) so it is NOT double-counted!
	inFlightPending, err := rdb.HGet(ctx, fmt.Sprintf("upload:user_sessions:%d", user.ID), initResp.UploadID).Result()
	if err != nil || inFlightPending != "0" {
		t.Fatalf("expected pending bytes handed off to 0 while CompleteUpload in flight, got %q (err=%v)", inFlightPending, err)
	}

	// Wait past 2x initial 150ms TTL using real wall-clock sleep (works on both real Redis 7 & miniredis):
	// heartbeat (every 50ms) MUST keep the lock alive and block peers!
	time.Sleep(320 * time.Millisecond)
	if exists, err := rdb.Exists(ctx, lockKey).Result(); err != nil || exists == 0 {
		t.Fatalf("completion lock expired despite heartbeat renewal (exists=%d err=%v)", exists, err)
	}
	if _, err := uploadSvc.CompleteUpload(ctx, user.ID, initResp.UploadID); !errors.Is(err, services.ErrUploadInProgress) {
		t.Fatalf("concurrent CompleteUpload during renewed lock = %v, want ErrUploadInProgress", err)
	}

	// Unblock storage Put and verify clean completion + Lua fencing-token lock release.
	close(blk.releaseCh)
	res := <-resCh
	if res.err != nil || res.file == nil {
		t.Fatalf("CompleteUpload failed: file=%v err=%v", res.file, res.err)
	}
	if exists, _ := rdb.Exists(ctx, lockKey).Result(); exists != 0 {
		t.Fatalf("expected completion lock %s to be released after CompleteUpload", lockKey)
	}
	if exists, _ := rdb.Exists(ctx, "upload:session:"+initResp.UploadID).Result(); exists != 0 {
		t.Fatalf("expected upload session to be cleaned up after CompleteUpload")
	}
}

func TestRedisIntegration_HeartbeatLockLossAbortsCompletionBeforeCleanup(t *testing.T) {
	ctx := context.Background()
	_, rdb := newTestRedis(t)
	db, user := newTestSQLiteDB(t)

	local, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	defer local.Close()
	blk := &blockingPutBackend{
		Backend:   local,
		block:     true,
		enteredCh: make(chan struct{}, 1),
		releaseCh: make(chan struct{}),
	}

	fileRepo := repositories.NewFileRepository(db)
	userRepo := repositories.NewUserRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)
	settingsSvc := services.NewSettingsService(settingsRepo, userRepo, &config.Config{
		Storage: config.StorageConfig{Limit: 10 << 20, MaxUploadSize: 10 << 20},
	})
	fileSvc, err := services.NewFileService(fileRepo, nil, nil, blk, bytes.Repeat([]byte{0x3B}, 32), settingsSvc, nil)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}
	fileSvc.SetRedisClient(rdb)

	uploadSvc, err := services.NewUploadService(rdb, fileSvc, settingsSvc, t.TempDir())
	if err != nil {
		t.Fatalf("NewUploadService: %v", err)
	}
	uploadSvc.SetCompletionLockTTL(120 * time.Millisecond)

	payload := bytes.Repeat([]byte("L"), 512)
	initResp, err := uploadSvc.InitUpload(ctx, user.ID, services.InitUploadRequest{
		Filename:    "lock-loss.bin",
		Size:        int64(len(payload)),
		MimeType:    "application/octet-stream",
		VirtualPath: "/",
		ChunkSize:   int64(len(payload)),
	})
	if err != nil {
		t.Fatalf("InitUpload: %v", err)
	}
	if _, err := uploadSvc.UploadChunk(ctx, user.ID, initResp.UploadID, 0, bytes.NewReader(payload)); err != nil {
		t.Fatalf("UploadChunk(0): %v", err)
	}

	resCh := make(chan error, 1)
	go func() {
		_, cErr := uploadSvc.CompleteUpload(ctx, user.ID, initResp.UploadID)
		resCh <- cErr
	}()

	select {
	case <-blk.enteredCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for CompleteUpload to enter storage Put")
	}

	// Simulate another replica stealing the completion lock key with a different fencing token.
	lockKey := "upload:lock:" + initResp.UploadID
	const stolenToken = "fenced-other-replica"
	if err := rdb.Set(ctx, lockKey, stolenToken, 5*time.Second).Err(); err != nil {
		t.Fatalf("Set stolen lock: %v", err)
	}

	// Heartbeat (every 40ms) MUST detect renewed == 0, immediately cancel workCtx (unblocking Put),
	// and abort CompleteUpload with ErrUploadLockLost WITHOUT calling cleanupSession or clobbering the stolen lock!
	select {
	case cErr := <-resCh:
		if !errors.Is(cErr, services.ErrUploadLockLost) {
			t.Fatalf("CompleteUpload after lock steal = %v, want ErrUploadLockLost", cErr)
		}
	case <-time.After(3 * time.Second):
		close(blk.releaseCh)
		t.Fatalf("CompleteUpload did not abort promptly on lock loss")
	}

	if got, err := rdb.Get(ctx, lockKey).Result(); err != nil || got != stolenToken {
		t.Fatalf("foreign fencing token was modified/deleted on lock loss: got=%q err=%v", got, err)
	}
	if exists, _ := rdb.Exists(ctx, "upload:session:"+initResp.UploadID).Result(); exists == 0 {
		t.Fatalf("upload session must NOT be cleaned up after ErrUploadLockLost")
	}
}

func TestRedisIntegration_FailClosedQuotaAndUploadInitLocks(t *testing.T) {
	ctx := context.Background()
	_, rdb := newTestRedis(t)
	db, user := newTestSQLiteDB(t)

	local, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	defer local.Close()

	fileRepo := repositories.NewFileRepository(db)
	userRepo := repositories.NewUserRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)
	settingsSvc := services.NewSettingsService(settingsRepo, userRepo, &config.Config{
		Storage: config.StorageConfig{Limit: 10 << 20, MaxUploadSize: 10 << 20},
	})
	fileSvc, err := services.NewFileService(fileRepo, nil, nil, local, bytes.Repeat([]byte{0x3C}, 32), settingsSvc, nil)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}
	fileSvc.SetRedisClient(rdb)
	fileSvc.SetQuotaLockWait(60 * time.Millisecond)

	// 1. Hold distributed quota lock from another replica -> FileService MUST fail closed with ErrQuotaBusy.
	quotaLockKey := fmt.Sprintf("quota:lock:%d", user.ID)
	if err := rdb.Set(ctx, quotaLockKey, "other-pod", 5*time.Second).Err(); err != nil {
		t.Fatalf("Set quota lock: %v", err)
	}
	if _, err := fileSvc.ReserveUploadQuotaWithPending(user.ID, 128, 0); !errors.Is(err, services.ErrQuotaBusy) {
		t.Fatalf("ReserveUploadQuotaWithPending while lock held = %v, want ErrQuotaBusy", err)
	}
	if err := fileSvc.CheckUploadQuotaWithPending(user.ID, 128, 0); !errors.Is(err, services.ErrQuotaBusy) {
		t.Fatalf("CheckUploadQuotaWithPending while lock held = %v, want ErrQuotaBusy", err)
	}
	// Peer's lock must remain intact.
	if got, _ := rdb.Get(ctx, quotaLockKey).Result(); got != "other-pod" {
		t.Fatalf("foreign quota lock clobbered: got %q", got)
	}
	_ = rdb.Del(ctx, quotaLockKey).Err()

	// 2. Hold distributed upload init lock from another replica -> UploadService.InitUpload MUST fail closed with ErrQuotaBusy.
	uploadSvc, err := services.NewUploadService(rdb, fileSvc, settingsSvc, t.TempDir())
	if err != nil {
		t.Fatalf("NewUploadService: %v", err)
	}
	uploadSvc.SetInitLockWait(60 * time.Millisecond)

	initLockKey := fmt.Sprintf("upload:init_lock:%d", user.ID)
	if err := rdb.Set(ctx, initLockKey, "other-pod", 5*time.Second).Err(); err != nil {
		t.Fatalf("Set init lock: %v", err)
	}
	if _, err := uploadSvc.InitUpload(ctx, user.ID, services.InitUploadRequest{
		Filename: "busy.bin",
		Size:     128,
	}); !errors.Is(err, services.ErrQuotaBusy) {
		t.Fatalf("InitUpload while init lock held = %v, want ErrQuotaBusy", err)
	}
	if got, _ := rdb.Get(ctx, initLockKey).Result(); got != "other-pod" {
		t.Fatalf("foreign init lock clobbered: got %q", got)
	}
	_ = rdb.Del(ctx, initLockKey).Err()
}

func TestRedisIntegration_JanitorDistributedLease(t *testing.T) {
	ctx := context.Background()
	_, rdb := newTestRedis(t)
	db, _ := newTestSQLiteDB(t)

	local, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	defer local.Close()

	fileRepo := repositories.NewFileRepository(db)
	versionRepo := repositories.NewFileVersionRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	tokenRepo := repositories.NewAPITokenRepository(db)

	janitorA := services.NewJanitorService(local, fileRepo, versionRepo, sessionRepo, tokenRepo, func() int { return 30 }, 24*time.Hour)
	janitorA.SetRedisClient(rdb)
	janitorA.SetLeaseTTL(5 * time.Second)
	janitorA.SetTempUploadDir(t.TempDir())

	// Simulate another pod holding janitor:run:lease.
	if err := rdb.Set(ctx, "janitor:run:lease", "peer-janitor-token", 10*time.Second).Err(); err != nil {
		t.Fatalf("Set janitor lease: %v", err)
	}

	// Live run MUST return ErrJanitorAlreadyRunning and leave peer lease untouched.
	if _, err := janitorA.Run(ctx, false); !errors.Is(err, services.ErrJanitorAlreadyRunning) {
		t.Fatalf("JanitorService.Run(live) while lease held = %v, want ErrJanitorAlreadyRunning", err)
	}
	if got, _ := rdb.Get(ctx, "janitor:run:lease").Result(); got != "peer-janitor-token" {
		t.Fatalf("peer janitor lease clobbered: got %q", got)
	}

	// Dry-run does not mutate state and still succeeds even while another lease is held.
	if rep, err := janitorA.Run(ctx, true); err != nil || !rep.DryRun {
		t.Fatalf("JanitorService.Run(dryRun) = (%+v, %v), want dryRun report", rep, err)
	}

	// Release peer lease: live run now acquires lease, executes cleanly, and releases lease via Lua fencing script.
	_ = rdb.Del(ctx, "janitor:run:lease").Err()
	if _, err := janitorA.Run(ctx, false); err != nil {
		t.Fatalf("JanitorService.Run(live) after lease free: %v", err)
	}
	if exists, _ := rdb.Exists(ctx, "janitor:run:lease").Result(); exists != 0 {
		t.Fatalf("expected janitor:run:lease to be released after Run completes")
	}
}

func TestRedisIntegration_WebDAVRedisLockSystemMultiReplica(t *testing.T) {
	_, rdb := newTestRedis(t)
	db, user := newTestSQLiteDB(t)

	local, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	defer local.Close()

	fileRepo := repositories.NewFileRepository(db)
	userRepo := repositories.NewUserRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)
	settingsSvc := services.NewSettingsService(settingsRepo, userRepo, &config.Config{
		Storage: config.StorageConfig{Limit: 10 << 20, MaxUploadSize: 10 << 20},
	})
	fileSvc, err := services.NewFileService(fileRepo, nil, nil, local, bytes.Repeat([]byte{0x3D}, 32), settingsSvc, nil)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}
	fileSvc.SetRedisClient(rdb)

	authFn := func(_ context.Context, username, password string) (uint, bool, error) {
		if username == "davuser" && password == "davpass" {
			return user.ID, true, nil
		}
		return 0, false, services.ErrAccessDenied
	}

	// Two separate WebDAV Handler instances sharing Redis simulate 2 replicas behind a load balancer.
	podA := dav.NewHandler(fileSvc, authFn, settingsSvc, rdb, t.TempDir())
	podB := dav.NewHandler(fileSvc, authFn, settingsSvc, rdb, t.TempDir())

	lockBody := `<?xml version="1.0" encoding="utf-8" ?>` +
		`<D:lockinfo xmlns:D='DAV:'><D:lockscope><D:exclusive/></D:lockscope>` +
		`<D:locktype><D:write/></D:locktype><D:owner><D:href>podA-client</D:href></D:owner></D:lockinfo>`

	// 1. LOCK /dav/shared.txt on Pod A.
	lockReq := httptest.NewRequest("LOCK", "/dav/shared.txt", strings.NewReader(lockBody))
	lockReq.SetBasicAuth("davuser", "davpass")
	lockReq.Header.Set("Depth", "0")
	lockReq.Header.Set("Timeout", "Second-600")
	lockRec := httptest.NewRecorder()
	podA.ServeHTTP(lockRec, lockReq)
	if lockRec.Code != http.StatusOK && lockRec.Code != http.StatusCreated {
		t.Fatalf("LOCK on Pod A: status=%d body=%s", lockRec.Code, lockRec.Body.String())
	}
	lockToken := strings.TrimSpace(lockRec.Header().Get("Lock-Token"))
	if lockToken == "" {
		t.Fatalf("expected Lock-Token header on LOCK response")
	}

	// 2. Lockless PUT to /dav/shared.txt on Pod B MUST fail with 423 Locked!
	blockedPut := httptest.NewRequest(http.MethodPut, "/dav/shared.txt", strings.NewReader("blocked-write"))
	blockedPut.SetBasicAuth("davuser", "davpass")
	blockedRec := httptest.NewRecorder()
	podB.ServeHTTP(blockedRec, blockedPut)
	if blockedRec.Code != http.StatusLocked {
		t.Fatalf("lockless PUT on Pod B: status=%d, want 423 Locked (body=%s)", blockedRec.Code, blockedRec.Body.String())
	}

	// 3. PUT with valid If: (<token>) header on Pod B MUST succeed!
	authedPut := httptest.NewRequest(http.MethodPut, "/dav/shared.txt", strings.NewReader("multi-replica-dav-ok"))
	authedPut.SetBasicAuth("davuser", "davpass")
	authedPut.Header.Set("If", "("+lockToken+")")
	authedRec := httptest.NewRecorder()
	podB.ServeHTTP(authedRec, authedPut)
	if authedRec.Code != http.StatusCreated && authedRec.Code != http.StatusNoContent {
		t.Fatalf("LOCK-authorized PUT on Pod B: status=%d body=%s", authedRec.Code, authedRec.Body.String())
	}

	// 4. UNLOCK on Pod B releases the distributed Redis lock!
	unlockReq := httptest.NewRequest("UNLOCK", "/dav/shared.txt", nil)
	unlockReq.SetBasicAuth("davuser", "davpass")
	unlockReq.Header.Set("Lock-Token", lockToken)
	unlockRec := httptest.NewRecorder()
	podB.ServeHTTP(unlockRec, unlockReq)
	if unlockRec.Code != http.StatusNoContent {
		t.Fatalf("UNLOCK on Pod B: status=%d, want 204 (body=%s)", unlockRec.Code, unlockRec.Body.String())
	}

	// 5. Subsequent lockless PUT on Pod A now succeeds!
	afterPut := httptest.NewRequest(http.MethodPut, "/dav/shared.txt", strings.NewReader("unlocked-update"))
	afterPut.SetBasicAuth("davuser", "davpass")
	afterRec := httptest.NewRecorder()
	podA.ServeHTTP(afterRec, afterPut)
	if afterRec.Code != http.StatusCreated && afterRec.Code != http.StatusNoContent {
		t.Fatalf("post-UNLOCK PUT on Pod A: status=%d body=%s", afterRec.Code, afterRec.Body.String())
	}
}

func TestRedisIntegration_SharedChunkStorageMultiReplicaUpload(t *testing.T) {
	ctx := context.Background()
	_, rdb := newTestRedis(t)
	db, user := newTestSQLiteDB(t)

	sharedStorage, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend(shared): %v", err)
	}
	defer sharedStorage.Close()

	fileRepo := repositories.NewFileRepository(db)
	userRepo := repositories.NewUserRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)
	settingsSvc := services.NewSettingsService(settingsRepo, userRepo, &config.Config{
		Storage: config.StorageConfig{Limit: 50 << 20, MaxUploadSize: 50 << 20},
	})
	kek := bytes.Repeat([]byte{0x3E}, 32)

	fileSvcA, err := services.NewFileService(fileRepo, nil, nil, sharedStorage, kek, settingsSvc, nil)
	if err != nil {
		t.Fatalf("NewFileService A: %v", err)
	}
	fileSvcA.SetRedisClient(rdb)

	fileSvcB, err := services.NewFileService(fileRepo, nil, nil, sharedStorage, kek, settingsSvc, nil)
	if err != nil {
		t.Fatalf("NewFileService B: %v", err)
	}
	fileSvcB.SetRedisClient(rdb)

	// Distinct local temp dirs simulate 2 pods without shared local disk, sharing only Redis + S3/object storage.
	uploadPodA, err := services.NewUploadService(rdb, fileSvcA, settingsSvc, t.TempDir())
	if err != nil {
		t.Fatalf("NewUploadService Pod A: %v", err)
	}
	uploadPodA.SetChunkStorage(sharedStorage)
	if err := uploadPodA.SetChunkEncryptionMasterKey(kek); err != nil {
		t.Fatalf("uploadPodA.SetChunkEncryptionMasterKey: %v", err)
	}

	uploadPodB, err := services.NewUploadService(rdb, fileSvcB, settingsSvc, t.TempDir())
	if err != nil {
		t.Fatalf("NewUploadService Pod B: %v", err)
	}
	uploadPodB.SetChunkStorage(sharedStorage)
	if err := uploadPodB.SetChunkEncryptionMasterKey(kek); err != nil {
		t.Fatalf("uploadPodB.SetChunkEncryptionMasterKey: %v", err)
	}

	chunk0 := bytes.Repeat([]byte("X"), int(services.MinUploadChunkSize))
	chunk1 := bytes.Repeat([]byte("Y"), 128*1024)
	fullPayload := append(append([]byte{}, chunk0...), chunk1...)

	// Pod A handles InitUpload + Chunk 0.
	initResp, err := uploadPodA.InitUpload(ctx, user.ID, services.InitUploadRequest{
		Filename:    "multi-pod.bin",
		Size:        int64(len(fullPayload)),
		MimeType:    "application/octet-stream",
		VirtualPath: "/",
		ChunkSize:   services.MinUploadChunkSize,
	})
	if err != nil {
		t.Fatalf("Pod A InitUpload: %v", err)
	}
	if _, err := uploadPodA.UploadChunk(ctx, user.ID, initResp.UploadID, 0, bytes.NewReader(chunk0)); err != nil {
		t.Fatalf("Pod A UploadChunk(0): %v", err)
	}

	// Pod B handles Chunk 1 + CompleteUpload!
	if _, err := uploadPodB.UploadChunk(ctx, user.ID, initResp.UploadID, 1, bytes.NewReader(chunk1)); err != nil {
		t.Fatalf("Pod B UploadChunk(1): %v", err)
	}
	fileModel, err := uploadPodB.CompleteUpload(ctx, user.ID, initResp.UploadID)
	if err != nil {
		t.Fatalf("Pod B CompleteUpload: %v", err)
	}

	var got bytes.Buffer
	if err := fileSvcA.StreamFile(ctx, fileModel, nil, &got); err != nil {
		t.Fatalf("StreamFile: %v", err)
	}
	if !bytes.Equal(got.Bytes(), fullPayload) {
		t.Fatalf("decrypted multi-replica payload mismatch: got %d bytes, want %d", got.Len(), len(fullPayload))
	}

	// Shared staged chunks under _0x40/upload-chunks/<uploadID>/ MUST be cleaned up!
	var remaining []string
	_ = sharedStorage.List(ctx, "_0x40/upload-chunks/"+initResp.UploadID+"/", func(obj storage.ObjectInfo) error {
		remaining = append(remaining, obj.Key)
		return nil
	})
	if len(remaining) != 0 {
		t.Fatalf("expected shared staged chunks cleaned up, remaining: %v", remaining)
	}
}

func TestRedisIntegration_UnlockLockoutLuaScript(t *testing.T) {
	ctx := context.Background()
	mr, rdb := newTestRedis(t)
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
	if got, err := rdb.Get(ctx, lockoutKey).Result(); err != nil || got != "20" {
		t.Fatalf("expected Redis lockout counter=20, got=%q err=%v", got, err)
	}
	if ttl, err := rdb.PTTL(ctx, lockoutKey).Result(); err != nil || ttl <= 0 {
		t.Fatalf("expected positive lockout TTL in Redis, got %v (err=%v)", ttl, err)
	}

	// Even the CORRECT password must be rejected immediately while locked out!
	if err := shareSvc.VerifySharePasswordContext(ctx, share.Token, "Correct-Share-Pass!"); !errors.Is(err, services.ErrShareTooManyAttempts) {
		t.Fatalf("correct password during lockout: err=%v, want ErrShareTooManyAttempts", err)
	}

	// After lockout window expires, valid password succeeds and clears counter cleanly.
	if mr != nil {
		mr.FastForward(16 * time.Minute)
	} else {
		_ = rdb.PExpire(ctx, lockoutKey, 50*time.Millisecond).Err()
		time.Sleep(80 * time.Millisecond)
	}
	if err := shareSvc.VerifySharePasswordContext(ctx, share.Token, "Correct-Share-Pass!"); err != nil {
		t.Fatalf("correct password after lockout expiry: %v", err)
	}
	if exists, _ := rdb.Exists(ctx, lockoutKey).Result(); exists != 0 {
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
	_, rdb := newTestRedis(t)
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
	keys, err := rdb.Keys(ctx, "dropbox:preenc_nonce:*").Result()
	if err != nil || len(keys) == 0 {
		t.Fatalf("expected dropbox:preenc_nonce:* key in Redis, got keys=%v err=%v", keys, err)
	}
	nonceKey := keys[0]
	if ttl, err := rdb.PTTL(ctx, nonceKey).Result(); err != nil || ttl <= 0 {
		t.Fatalf("expected positive TTL on %s, got %v (err=%v)", nonceKey, ttl, err)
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
	if exists, _ := rdb.Exists(ctx, nonceKey).Result(); exists != 0 {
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
	_, rdb := newTestRedis(t)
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
	if ttl, err := rdb.PTTL(ctx, key).Result(); err != nil || ttl <= 0 {
		t.Fatalf("expected positive ActivityTTL on %s, got %v (err=%v)", key, ttl, err)
	}

	recent, err := actSvc.GetRecentActivity(ctx, user.ID, services.ActivityDownload, 10)
	if err != nil {
		t.Fatalf("GetRecentActivity: %v", err)
	}
	if len(recent) != 10 {
		t.Fatalf("GetRecentActivity(10) returned %d files, want 10", len(recent))
	}
}

func TestRedisIntegration_FailClosedOnUnreachableRedis(t *testing.T) {
	ctx := context.Background()
	db, user := newTestSQLiteDB(t)

	local, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	defer local.Close()

	// Unreachable Redis client (connection refused immediately on port 1).
	deadRedis := redis.NewClient(&redis.Options{
		Addr:         "127.0.0.1:1",
		DialTimeout:  150 * time.Millisecond,
		ReadTimeout:  150 * time.Millisecond,
		WriteTimeout: 150 * time.Millisecond,
		MaxRetries:   0,
	})
	defer deadRedis.Close()

	fileRepo := repositories.NewFileRepository(db)
	userRepo := repositories.NewUserRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)
	settingsSvc := services.NewSettingsService(settingsRepo, userRepo, &config.Config{
		Storage: config.StorageConfig{Limit: 10 << 20, MaxUploadSize: 10 << 20},
	})
	fileSvc, err := services.NewFileService(fileRepo, nil, nil, local, bytes.Repeat([]byte{0x71}, 32), settingsSvc, nil)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}
	fileSvc.SetRedisClient(deadRedis)
	fileSvc.SetQuotaLockWait(200 * time.Millisecond)

	// FileService quota checks/reservations MUST fail closed with ErrQuotaBusy when Redis errors!
	if _, err := fileSvc.ReserveUploadQuotaWithPending(user.ID, 128, 0); !errors.Is(err, services.ErrQuotaBusy) {
		t.Fatalf("P1-4: ReserveUploadQuotaWithPending on dead Redis = %v, want ErrQuotaBusy", err)
	}
	if err := fileSvc.CheckUploadQuotaWithPending(user.ID, 128, 0); !errors.Is(err, services.ErrQuotaBusy) {
		t.Fatalf("P1-4: CheckUploadQuotaWithPending on dead Redis = %v, want ErrQuotaBusy", err)
	}

	// UploadService.InitUpload MUST fail closed with ErrQuotaBusy when Redis errors!
	uploadSvc, err := services.NewUploadService(deadRedis, fileSvc, settingsSvc, t.TempDir())
	if err != nil {
		t.Fatalf("NewUploadService: %v", err)
	}
	uploadSvc.SetInitLockWait(200 * time.Millisecond)

	if _, err := uploadSvc.InitUpload(ctx, user.ID, services.InitUploadRequest{
		Filename: "dead-redis.bin",
		Size:     128,
	}); !errors.Is(err, services.ErrQuotaBusy) {
		t.Fatalf("P1-4: InitUpload on dead Redis = %v, want ErrQuotaBusy", err)
	}
}

type blockingListBackend struct {
	storage.Backend
	enteredCh chan struct{}
	releaseCh chan struct{}
	once      sync.Once
}

func (b *blockingListBackend) List(ctx context.Context, prefix string, fn func(storage.ObjectInfo) error) error {
	b.once.Do(func() {
		close(b.enteredCh)
	})
	select {
	case <-b.releaseCh:
		return b.Backend.List(ctx, prefix, fn)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestRedisIntegration_JanitorLostLeaseCancelsRun(t *testing.T) {
	ctx := context.Background()
	_, rdb := newTestRedis(t)
	db, _ := newTestSQLiteDB(t)

	local, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	defer local.Close()

	blk := &blockingListBackend{
		Backend:   local,
		enteredCh: make(chan struct{}),
		releaseCh: make(chan struct{}),
	}

	fileRepo := repositories.NewFileRepository(db)
	versionRepo := repositories.NewFileVersionRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	tokenRepo := repositories.NewAPITokenRepository(db)

	janitor := services.NewJanitorService(blk, fileRepo, versionRepo, sessionRepo, tokenRepo, func() int { return 0 }, 24*time.Hour)
	janitor.SetRedisClient(rdb)
	janitor.SetLeaseTTL(120 * time.Millisecond)
	janitor.SetTempUploadDir(t.TempDir())

	errCh := make(chan error, 1)
	go func() {
		_, runErr := janitor.Run(ctx, false)
		errCh <- runErr
	}()

	select {
	case <-blk.enteredCh:
	case <-time.After(3 * time.Second):
		close(blk.releaseCh)
		t.Fatalf("timed out waiting for JanitorService.Run to enter List")
	}

	// Simulate another pod stealing janitor:run:lease while this run is in progress.
	const peerToken = "stolen-peer-janitor-token"
	if err := rdb.Set(ctx, "janitor:run:lease", peerToken, 5*time.Second).Err(); err != nil {
		close(blk.releaseCh)
		t.Fatalf("steal janitor lease: %v", err)
	}

	// Heartbeat (every 40ms) MUST detect renewed == 0, cancel runCtx immediately (unblocking List),
	// and abort Run with ErrJanitorLeaseLost WITHOUT clobbering the peer's lease token!
	select {
	case runErr := <-errCh:
		if !errors.Is(runErr, services.ErrJanitorLeaseLost) {
			t.Fatalf("P1-4: JanitorService.Run after lease theft = %v, want ErrJanitorLeaseLost", runErr)
		}
	case <-time.After(3 * time.Second):
		close(blk.releaseCh)
		t.Fatalf("P1-4: JanitorService.Run did not cancel promptly on lost distributed lease")
	}

	if got, err := rdb.Get(ctx, "janitor:run:lease").Result(); err != nil || got != peerToken {
		t.Fatalf("peer janitor lease token was modified/deleted after lost lease: got=%q err=%v", got, err)
	}
}

func TestRedisIntegration_JanitorSweepsAbandonedSharedChunksWithRedis(t *testing.T) {
	ctx := context.Background()
	_, rdb := newTestRedis(t)
	db, _ := newTestSQLiteDB(t)

	storageRoot := t.TempDir()
	local, err := storage.NewLocalBackend(storageRoot)
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	defer local.Close()

	staleTime := time.Now().UTC().Add(-30 * time.Hour)
	recentTime := time.Now().UTC().Add(-1 * time.Hour)

	abandonedID := uuid.NewString()
	liveID := uuid.NewString()
	recentID := uuid.NewString()

	abandonedKey := fmt.Sprintf("_0x40/upload-chunks/%s/0", abandonedID)
	liveKey := fmt.Sprintf("_0x40/upload-chunks/%s/0", liveID)
	recentKey := fmt.Sprintf("_0x40/upload-chunks/%s/0", recentID)

	putWithAge := func(key string, payload []byte, mod time.Time) {
		t.Helper()
		if err := local.Put(ctx, key, bytes.NewReader(payload), int64(len(payload))); err != nil {
			t.Fatalf("Put(%s): %v", key, err)
		}
		full := filepath.Join(storageRoot, filepath.FromSlash(key))
		if err := os.Chtimes(full, mod, mod); err != nil {
			t.Fatalf("Chtimes(%s): %v", key, err)
		}
	}

	abandonedData := bytes.Repeat([]byte("A"), 4096)
	putWithAge(abandonedKey, abandonedData, staleTime)
	putWithAge(liveKey, []byte("live-upload-chunk"), staleTime)
	putWithAge(recentKey, []byte("recent-upload-chunk"), recentTime)

	if err := rdb.Set(ctx, "upload:session:"+liveID, `{"upload_id":"`+liveID+`"}`, time.Hour).Err(); err != nil {
		t.Fatalf("Set live upload session in Redis: %v", err)
	}

	janitor := services.NewJanitorService(local, repositories.NewFileRepository(db), nil, nil, nil, func() int { return 0 }, 24*time.Hour)
	janitor.SetRedisClient(rdb)
	janitor.SetTempUploadDir(t.TempDir())

	rep, err := janitor.Run(ctx, false)
	if err != nil {
		t.Fatalf("JanitorService.Run: %v", err)
	}
	if rep.StaleUploadsDeleted != 1 || rep.BytesReclaimed != int64(len(abandonedData)) {
		t.Fatalf("unexpected janitor report: %+v (want StaleUploadsDeleted=1 BytesReclaimed=%d)", rep, len(abandonedData))
	}

	if _, err := local.Stat(ctx, abandonedKey); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("expected abandoned shared chunk %s deleted, got err=%v", abandonedKey, err)
	}
	if _, err := local.Stat(ctx, liveKey); err != nil {
		t.Fatalf("expected live-session shared chunk %s preserved, got err=%v", liveKey, err)
	}
	if _, err := local.Stat(ctx, recentKey); err != nil {
		t.Fatalf("expected recent shared chunk %s preserved, got err=%v", recentKey, err)
	}
}

func TestSettingsService_AutomaticTransactionViaSettingsRepoDB(t *testing.T) {
	db, _ := newTestSQLiteDB(t)

	settingsRepo := repositories.NewSettingsRepository(db)
	userRepo := repositories.NewUserRepository(db)
	// Deliberately do NOT call settingsSvc.SetDB(db): SettingsRepository.DB() enables automatic transactions!
	settingsSvc := services.NewSettingsService(settingsRepo, userRepo, &config.Config{
		Storage: config.StorageConfig{
			Limit:         10 << 20,
			MaxUploadSize: 5 << 20,
		},
	})

	newLimit := int64(25 << 20)
	newMaxUpload := int64(8 << 20)
	newRetention := 14
	newName := "0x40 TX Cloud"
	updated, err := settingsSvc.UpdateSettings(&models.UpdateSystemSettingsRequest{
		DefaultStorageLimit: &newLimit,
		MaxUploadSize:       &newMaxUpload,
		TrashRetentionDays:  &newRetention,
		InstanceName:        &newName,
	})
	if err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}
	if updated.DefaultStorageLimit != newLimit || updated.MaxUploadSize != newMaxUpload || updated.TrashRetentionDays != newRetention || updated.InstanceName != newName {
		t.Fatalf("unexpected updated settings: %+v", updated)
	}
}
