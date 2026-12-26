package services

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	appcrypto "github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/alicebob/miniredis/v2"
	"github.com/glebarez/sqlite"
	"github.com/redis/go-redis/v9"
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

func TestUploadService_CompleteLockFencingTokenPreventsStaleRelease(t *testing.T) {
	store := newMemUploadStore()
	uploadID := "11111111-2222-3333-4444-555555555555"

	// Worker A acquires lock with short TTL.
	if !store.acquireLockWithToken(uploadID, "token-A", 20*time.Millisecond) {
		t.Fatalf("worker A failed to acquire initial lock")
	}
	// Contention while valid fails.
	if store.acquireLockWithToken(uploadID, "token-B", time.Minute) {
		t.Fatalf("worker B must not steal active lock")
	}

	// Wait for Worker A's lock to expire, then Worker B acquires with token-B.
	time.Sleep(35 * time.Millisecond)
	if !store.acquireLockWithToken(uploadID, "token-B", time.Minute) {
		t.Fatalf("worker B failed to acquire expired lock")
	}

	// Worker A finishes late and calls deleteSession + releaseLockWithToken("token-A"):
	// neither may release Worker B's lock!
	store.deleteSession(uploadID)
	if released := store.releaseLockWithToken(uploadID, "token-A"); released {
		t.Fatalf("P1-12: stale token-A must NOT release worker B's lock")
	}
	if !store.isLocked(uploadID) {
		t.Fatalf("P1-12: worker B's lock was unexpectedly cleared")
	}

	// Worker B releases with its matching fencing token.
	if released := store.releaseLockWithToken(uploadID, "token-B"); !released {
		t.Fatalf("expected matching token-B to release lock")
	}
	if store.isLocked(uploadID) {
		t.Fatalf("expected lock released after matching token-B")
	}
}

type blockingReadBackend struct {
	storage.Backend
	once      sync.Once
	enteredCh chan struct{}
	releaseCh chan struct{}
}

func (b *blockingReadBackend) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	b.once.Do(func() {
		close(b.enteredCh)
		<-b.releaseCh
	})
	return b.Backend.Get(ctx, key)
}

func (b *blockingReadBackend) GetRange(ctx context.Context, key string, offset, length int64) (io.ReadCloser, error) {
	b.once.Do(func() {
		close(b.enteredCh)
		<-b.releaseCh
	})
	return b.Backend.GetRange(ctx, key, offset, length)
}

func TestUploadService_ConcurrentInitNotBlockedByDeduplication(t *testing.T) {
	ctx := context.Background()

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	if err := config.RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}

	user := &models.User{Username: "dedup_conc", Email: "dc@example.com", Password: "h", Role: models.RoleUser, IsActive: true}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	local, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	blocking := &blockingReadBackend{
		Backend:   local,
		enteredCh: make(chan struct{}),
		releaseCh: make(chan struct{}),
	}

	// Quota allows 2 copies (original ~1144B + dedup ~1144B = ~2288B) plus small 200B session,
	// but NOT a 2000B session while dedup is in flight!
	quota := &mockVersionQuotaProvider{userLimit: 2600, maxUploadSize: 10 << 20}
	fileRepo := repositories.NewFileRepository(db)
	fileSvc, err := NewFileService(fileRepo, nil, nil, blocking, makeTestMasterKey(0x61), quota, nil)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}
	uploadSvc, err := NewUploadService(nil, fileSvc, quota, t.TempDir())
	if err != nil {
		t.Fatalf("NewUploadService: %v", err)
	}

	// Seed an initial 1000-byte binary file.
	payload := bytes.Repeat([]byte{0xAB}, 1000)
	sum := sha256.Sum256(payload)
	shaHex := hex.EncodeToString(sum[:])
	if _, err := fileSvc.StoreFromReader(ctx, user.ID, "seed.bin", "/", "", int64(len(payload)), "application/octet-stream", bytes.NewReader(payload)); err != nil {
		t.Fatalf("StoreFromReader(seed): %v", err)
	}

	// Start Goroutine 1: SHA-256 dedup InitUpload that blocks inside storage read.
	type dedupRes struct {
		resp *UploadStatusResponse
		err  error
	}
	resCh := make(chan dedupRes, 1)
	go func() {
		resp, err := uploadSvc.InitUpload(ctx, user.ID, InitUploadRequest{
			Filename:    "dup.bin",
			Size:        int64(len(payload)),
			MimeType:    "application/octet-stream",
			VirtualPath: "/",
			SHA256:      shaHex,
		})
		resCh <- dedupRes{resp: resp, err: err}
	}()

	select {
	case <-blocking.enteredCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for deduplication read to start")
	}

	// While Goroutine 1 is blocked inside dedup copy, lockUserInit(user.ID) MUST be free:
	// 1. A small InitUpload for the SAME user succeeds immediately (not blocked by dedup!).
	doneCh := make(chan error, 1)
	go func() {
		_, err := uploadSvc.InitUpload(ctx, user.ID, InitUploadRequest{
			Filename: "small.bin",
			Size:     100,
		})
		doneCh <- err
	}()
	select {
	case err := <-doneCh:
		if err != nil {
			close(blocking.releaseCh)
			t.Fatalf("P1-12: concurrent small InitUpload failed while dedup active: %v", err)
		}
	case <-time.After(2 * time.Second):
		close(blocking.releaseCh)
		t.Fatalf("P1-12: concurrent InitUpload was blocked by in-flight deduplication!")
	}

	// 2. An InitUpload that would exceed quota (given Goroutine 1's reserved dedup bytes) MUST be rejected!
	if _, err := uploadSvc.InitUpload(ctx, user.ID, InitUploadRequest{
		Filename: "overflow.bin",
		Size:     1000,
	}); !errors.Is(err, ErrQuotaExceeded) {
		close(blocking.releaseCh)
		t.Fatalf("P1-12: expected ErrQuotaExceeded while dedup reservation is active, got %v", err)
	}

	close(blocking.releaseCh)
	d := <-resCh
	if d.err != nil || d.resp == nil || !d.resp.Deduplicated {
		t.Fatalf("expected deduplication to succeed after release, got resp=%+v err=%v", d.resp, d.err)
	}
}

type blockingPutTestBackend struct {
	storage.Backend
	enteredCh chan struct{}
	releaseCh chan struct{}
}

func (b *blockingPutTestBackend) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	select {
	case b.enteredCh <- struct{}{}:
	default:
	}
	select {
	case <-b.releaseCh:
	case <-ctx.Done():
		return ctx.Err()
	}
	return b.Backend.Put(ctx, key, r, size)
}

func TestUploadService_InMemoryHeartbeatLockLossAbortsCompletion(t *testing.T) {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	defer sqlDB.Close()
	if err := config.RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}
	user := &models.User{Username: "hbloss", Email: "hbloss@example.com", Password: "h", Role: models.RoleUser, IsActive: true}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	local, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	defer local.Close()
	blk := &blockingPutTestBackend{
		Backend:   local,
		enteredCh: make(chan struct{}, 1),
		releaseCh: make(chan struct{}),
	}

	quota := &mockVersionQuotaProvider{userLimit: 10 << 20, maxUploadSize: 10 << 20}
	fileSvc, err := NewFileService(repositories.NewFileRepository(db), nil, nil, blk, makeTestMasterKey(0x62), quota, nil)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}
	uploadSvc, err := NewUploadService(nil, fileSvc, quota, t.TempDir())
	if err != nil {
		t.Fatalf("NewUploadService: %v", err)
	}
	uploadSvc.SetCompletionLockTTL(90 * time.Millisecond)

	payload := bytes.Repeat([]byte("M"), 256)
	initRes, err := uploadSvc.InitUpload(ctx, user.ID, InitUploadRequest{
		Filename:  "inmem-loss.bin",
		Size:      int64(len(payload)),
		ChunkSize: int64(len(payload)),
	})
	if err != nil {
		t.Fatalf("InitUpload: %v", err)
	}
	if _, err := uploadSvc.UploadChunk(ctx, user.ID, initRes.UploadID, 0, bytes.NewReader(payload)); err != nil {
		t.Fatalf("UploadChunk: %v", err)
	}

	errCh := make(chan error, 1)
	go func() {
		_, cErr := uploadSvc.CompleteUpload(ctx, user.ID, initRes.UploadID)
		errCh <- cErr
	}()

	select {
	case <-blk.enteredCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for Put")
	}

	// Simulate lock theft in memStore.
	uploadSvc.memStore.mu.Lock()
	uploadSvc.memStore.locks[initRes.UploadID] = memUploadLock{
		token:     "stolen-inmem-token",
		expiresAt: time.Now().Add(time.Minute),
	}
	uploadSvc.memStore.mu.Unlock()

	select {
	case cErr := <-errCh:
		if !errors.Is(cErr, ErrUploadLockLost) {
			t.Fatalf("CompleteUpload after lock loss = %v, want ErrUploadLockLost", cErr)
		}
	case <-time.After(3 * time.Second):
		close(blk.releaseCh)
		t.Fatalf("CompleteUpload did not cancel promptly on lock loss")
	}

	// Session MUST still exist (cleanupSession was NOT called!) and foreign lock MUST remain intact.
	if _, err := uploadSvc.GetUploadStatus(ctx, user.ID, initRes.UploadID); err != nil {
		t.Fatalf("expected upload session preserved after ErrUploadLockLost, got %v", err)
	}
	if !uploadSvc.memStore.isLockedWithToken(initRes.UploadID, "stolen-inmem-token") {
		t.Fatalf("expected stolen token lock to remain untouched")
	}
}

func TestUploadService_CrossPathNoQuotaDoubleCounting(t *testing.T) {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	defer sqlDB.Close()
	if err := config.RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}
	user := &models.User{Username: "nodupq", Email: "nodupq@example.com", Password: "h", Role: models.RoleUser, IsActive: true}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	local, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	defer local.Close()
	blk := &blockingPutTestBackend{
		Backend:   local,
		enteredCh: make(chan struct{}, 1),
		releaseCh: make(chan struct{}),
	}

	// Tight quota: 1200 bytes. Upload 1 is 700B -> 844B billed.
	// While Upload 1 is completing, Upload 2 (200B -> 344B billed; total 1188B <= 1200B)
	// MUST succeed (proving zero double-counting of Upload 1's 844B!), while Upload 3
	// (400B -> 544B billed; total 1388B > 1200B) MUST fail with ErrQuotaExceeded!
	quota := &mockVersionQuotaProvider{userLimit: 1200, maxUploadSize: 10 << 20}
	fileSvc, err := NewFileService(repositories.NewFileRepository(db), nil, nil, blk, makeTestMasterKey(0x63), quota, nil)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}
	uploadSvc, err := NewUploadService(nil, fileSvc, quota, t.TempDir())
	if err != nil {
		t.Fatalf("NewUploadService: %v", err)
	}

	payload1 := bytes.Repeat([]byte("Q"), 700)
	init1, err := uploadSvc.InitUpload(ctx, user.ID, InitUploadRequest{
		Filename:  "first.bin",
		Size:      int64(len(payload1)),
		ChunkSize: int64(len(payload1)),
	})
	if err != nil {
		t.Fatalf("InitUpload #1: %v", err)
	}
	if _, err := uploadSvc.UploadChunk(ctx, user.ID, init1.UploadID, 0, bytes.NewReader(payload1)); err != nil {
		t.Fatalf("UploadChunk #1: %v", err)
	}

	done1 := make(chan error, 1)
	go func() {
		_, cErr := uploadSvc.CompleteUpload(ctx, user.ID, init1.UploadID)
		done1 <- cErr
	}()

	select {
	case <-blk.enteredCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for CompleteUpload #1 to enter Put")
	}

	// Upload #2 (200B -> 344B billed; 844 + 344 = 1188 <= 1200) succeeds with zero double-counting!
	if _, err := uploadSvc.InitUpload(ctx, user.ID, InitUploadRequest{
		Filename: "fits.bin",
		Size:     200,
	}); err != nil {
		close(blk.releaseCh)
		t.Fatalf("expected second InitUpload (200B) to succeed without double-counting, got %v", err)
	}

	// Upload #3 (100B -> 244B billed; 844 + 344 + 244 = 1432 > 1200) must fail with ErrQuotaExceeded!
	if _, err := uploadSvc.InitUpload(ctx, user.ID, InitUploadRequest{
		Filename: "overflow.bin",
		Size:     100,
	}); !errors.Is(err, ErrQuotaExceeded) {
		close(blk.releaseCh)
		t.Fatalf("expected third InitUpload (100B) to exceed quota, got %v", err)
	}

	close(blk.releaseCh)
	if err := <-done1; err != nil {
		t.Fatalf("CompleteUpload #1 failed: %v", err)
	}
}

type chunkListSpyBackend struct {
	storage.Backend
	statCalls atomic.Int64
	listCalls atomic.Int64
	getCalls  atomic.Int64
	putCalls  atomic.Int64
}

func (b *chunkListSpyBackend) Stat(ctx context.Context, key string) (int64, error) {
	b.statCalls.Add(1)
	return b.Backend.Stat(ctx, key)
}

func (b *chunkListSpyBackend) List(ctx context.Context, prefix string, fn func(storage.ObjectInfo) error) error {
	b.listCalls.Add(1)
	return b.Backend.List(ctx, prefix, fn)
}

func (b *chunkListSpyBackend) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	b.getCalls.Add(1)
	return b.Backend.Get(ctx, key)
}

func (b *chunkListSpyBackend) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	b.putCalls.Add(1)
	return b.Backend.Put(ctx, key, r, size)
}

func TestUploadService_SharedChunkCompleteUsesListNotStatAndPrefetches(t *testing.T) {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	defer sqlDB.Close()
	if err := config.RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}
	user := &models.User{Username: "listchunk", Email: "listchunk@example.com", Password: "h", Role: models.RoleUser, IsActive: true}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	local, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	defer local.Close()

	chunkSpy := &chunkListSpyBackend{Backend: local}
	quota := &mockVersionQuotaProvider{userLimit: 100 << 20, maxUploadSize: 100 << 20}
	fileSvc, err := NewFileService(repositories.NewFileRepository(db), nil, nil, local, makeTestMasterKey(0x64), quota, nil)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}
	uploadSvc, err := NewUploadService(nil, fileSvc, quota, t.TempDir())
	if err != nil {
		t.Fatalf("NewUploadService: %v", err)
	}
	uploadSvc.SetChunkStorage(chunkSpy)
	if err := uploadSvc.SetChunkEncryptionMasterKey(makeTestMasterKey(0x64)); err != nil {
		t.Fatalf("SetChunkEncryptionMasterKey: %v", err)
	}

	// 4 chunks (3 x 1 MiB + 1 x 256 KiB = 3.25 MiB) with distinct per-chunk bytes to verify exact ordering.
	c0 := bytes.Repeat([]byte{0x11}, int(MinUploadChunkSize))
	c1 := bytes.Repeat([]byte{0x22}, int(MinUploadChunkSize))
	c2 := bytes.Repeat([]byte{0x33}, int(MinUploadChunkSize))
	c3 := bytes.Repeat([]byte{0x44}, 256*1024)
	full := make([]byte, 0, len(c0)+len(c1)+len(c2)+len(c3))
	full = append(full, c0...)
	full = append(full, c1...)
	full = append(full, c2...)
	full = append(full, c3...)

	initRes, err := uploadSvc.InitUpload(ctx, user.ID, InitUploadRequest{
		Filename:    "four-chunks.bin",
		Size:        int64(len(full)),
		MimeType:    "application/octet-stream",
		VirtualPath: "/",
		ChunkSize:   MinUploadChunkSize,
	})
	if err != nil {
		t.Fatalf("InitUpload: %v", err)
	}
	if initRes.TotalChunks != 4 {
		t.Fatalf("TotalChunks = %d, want 4", initRes.TotalChunks)
	}

	// Upload chunks 0, 2, 3 first (missing chunk 1) -> CompleteUpload must fail with ErrUploadIncomplete using List (0 Stat calls!).
	for idx, data := range map[int][]byte{0: c0, 2: c2, 3: c3} {
		if _, err := uploadSvc.UploadChunk(ctx, user.ID, initRes.UploadID, idx, bytes.NewReader(data)); err != nil {
			t.Fatalf("UploadChunk(%d): %v", idx, err)
		}
	}
	if _, err := uploadSvc.CompleteUpload(ctx, user.ID, initRes.UploadID); !errors.Is(err, ErrUploadIncomplete) {
		t.Fatalf("CompleteUpload(missing chunk 1) = %v, want ErrUploadIncomplete", err)
	}
	if got := chunkSpy.statCalls.Load(); got != 0 {
		t.Fatalf("expected 0 Stat calls during incomplete verification, got %d", got)
	}

	// Upload a truncated chunk 1 -> must also fail with ErrUploadIncomplete (0 Stat calls!).
	if _, err := uploadSvc.UploadChunk(ctx, user.ID, initRes.UploadID, 1, bytes.NewReader(c1[:1024])); err != nil {
		t.Fatalf("UploadChunk(1 truncated): %v", err)
	}
	if _, err := uploadSvc.CompleteUpload(ctx, user.ID, initRes.UploadID); !errors.Is(err, ErrUploadIncomplete) {
		t.Fatalf("CompleteUpload(truncated chunk 1) = %v, want ErrUploadIncomplete", err)
	}
	if got := chunkSpy.statCalls.Load(); got != 0 {
		t.Fatalf("expected 0 Stat calls during size-mismatch verification, got %d", got)
	}

	// Overwrite chunk 1 with full data and complete -> MUST use List, 0 Stat calls, and stream all 4 chunks accurately!
	if _, err := uploadSvc.UploadChunk(ctx, user.ID, initRes.UploadID, 1, bytes.NewReader(c1)); err != nil {
		t.Fatalf("UploadChunk(1 full): %v", err)
	}
	chunkSpy.listCalls.Store(0)
	chunkSpy.statCalls.Store(0)
	chunkSpy.getCalls.Store(0)

	fileModel, err := uploadSvc.CompleteUpload(ctx, user.ID, initRes.UploadID)
	if err != nil {
		t.Fatalf("CompleteUpload: %v", err)
	}
	if got := chunkSpy.statCalls.Load(); got != 0 {
		t.Fatalf("P1-3: expected 0 Stat calls during shared-chunk CompleteUpload, got %d", got)
	}
	if got := chunkSpy.listCalls.Load(); got < 1 {
		t.Fatalf("P1-3: expected >= 1 List call during shared-chunk CompleteUpload, got %d", got)
	}
	if got := chunkSpy.getCalls.Load(); got != 4 {
		t.Fatalf("expected 4 chunk Get calls, got %d", got)
	}

	var decrypted bytes.Buffer
	if err := fileSvc.StreamFile(ctx, fileModel, nil, &decrypted); err != nil {
		t.Fatalf("StreamFile: %v", err)
	}
	if !bytes.Equal(decrypted.Bytes(), full) {
		t.Fatalf("decrypted content mismatch: got %d bytes, want %d", decrypted.Len(), len(full))
	}
}

type prefetchTrackingReadCloser struct {
	io.Reader
	openCount *atomic.Int32
	closed    atomic.Bool
}

func (r *prefetchTrackingReadCloser) Close() error {
	if r.closed.CompareAndSwap(false, true) {
		r.openCount.Add(-1)
	}
	return nil
}

type prefetchProbeBackend struct {
	storage.Backend
	chunks     map[string][]byte
	mu         sync.Mutex
	requested  []string
	openCount  atomic.Int32
	maxOpen    atomic.Int32
	chunk1Seen chan struct{}
	once1      sync.Once
}

func (b *prefetchProbeBackend) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	b.mu.Lock()
	b.requested = append(b.requested, key)
	data, ok := b.chunks[key]
	b.mu.Unlock()
	if !ok {
		return nil, 0, storage.ErrNotFound
	}
	if strings.HasSuffix(key, "/1") {
		b.once1.Do(func() { close(b.chunk1Seen) })
	}
	cur := b.openCount.Add(1)
	for {
		prev := b.maxOpen.Load()
		if cur <= prev || b.maxOpen.CompareAndSwap(prev, cur) {
			break
		}
	}
	return &prefetchTrackingReadCloser{Reader: bytes.NewReader(data), openCount: &b.openCount}, int64(len(data)), nil
}

func TestUploadService_BackendSequentialChunkReaderPrefetchAndCancel(t *testing.T) {
	uploadID := "22222222-3333-4444-5555-666666666666"
	stagingKey, err := appcrypto.DeriveSubkey(makeTestMasterKey(0x71), appcrypto.PurposeUploadChunkStaging)
	if err != nil {
		t.Fatalf("DeriveSubkey: %v", err)
	}
	encryptChunk := func(idx int, plain []byte) []byte {
		var buf bytes.Buffer
		objKey := uploadChunkObjectKey(uploadID, idx)
		if _, _, err := appcrypto.EncryptStream(stagingKey, objKey, int64(len(plain)), bytes.NewReader(plain), &buf); err != nil {
			t.Fatalf("EncryptStream(%d): %v", idx, err)
		}
		return buf.Bytes()
	}

	probe := &prefetchProbeBackend{
		chunks: map[string][]byte{
			uploadChunkObjectKey(uploadID, 0): encryptChunk(0, bytes.Repeat([]byte("0"), 4096)),
			uploadChunkObjectKey(uploadID, 1): encryptChunk(1, bytes.Repeat([]byte("1"), 4096)),
			uploadChunkObjectKey(uploadID, 2): encryptChunk(2, bytes.Repeat([]byte("2"), 4096)),
			uploadChunkObjectKey(uploadID, 3): encryptChunk(3, bytes.Repeat([]byte("3"), 4096)),
		},
		chunk1Seen: make(chan struct{}),
	}

	// 1. Verify chunk 1 is prefetched while chunk 0 is still open, and concurrency stays <= 2.
	r := newBackendSequentialChunkReader(context.Background(), probe, uploadID, 4, stagingKey)
	head := make([]byte, 16)
	if _, err := io.ReadFull(r, head); err != nil {
		t.Fatalf("ReadFull(head): %v", err)
	}
	select {
	case <-probe.chunk1Seen:
	case <-time.After(2 * time.Second):
		_ = r.Close()
		t.Fatalf("expected chunk 1 to be prefetched while chunk 0 is streaming")
	}

	// Close early mid-chunk-0: must cancel prefetch cleanly and close BOTH chunk 0 and prefetched chunk 1!
	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if open := probe.openCount.Load(); open != 0 {
		t.Fatalf("expected 0 leaked open chunk readers after Close(), got %d", open)
	}
	if maxOpen := probe.maxOpen.Load(); maxOpen > 2 {
		t.Fatalf("expected bounded 1-chunk read-ahead (<= 2 open readers), got maxOpen=%d", maxOpen)
	}

	// 2. Verify full read delivers all 4 chunks in exact order with 0 leaked readers and <= 2 open.
	probe2 := &prefetchProbeBackend{
		chunks:     probe.chunks,
		chunk1Seen: make(chan struct{}),
	}
	r2 := newBackendSequentialChunkReader(context.Background(), probe2, uploadID, 4, stagingKey)
	got, err := io.ReadAll(r2)
	if closeErr := r2.Close(); closeErr != nil {
		t.Fatalf("r2.Close: %v", closeErr)
	}
	if err != nil {
		t.Fatalf("io.ReadAll: %v", err)
	}
	want := append(append(append(
		bytes.Repeat([]byte("0"), 4096),
		bytes.Repeat([]byte("1"), 4096)...),
		bytes.Repeat([]byte("2"), 4096)...),
		bytes.Repeat([]byte("3"), 4096)...)
	if !bytes.Equal(got, want) {
		t.Fatalf("prefetched stream payload mismatch: got %d bytes, want %d", len(got), len(want))
	}
	if open := probe2.openCount.Load(); open != 0 {
		t.Fatalf("expected 0 open readers after full read, got %d", open)
	}
	if maxOpen := probe2.maxOpen.Load(); maxOpen > 2 {
		t.Fatalf("expected bounded maxOpen <= 2, got %d", maxOpen)
	}
}

type lockStealingListBackend struct {
	storage.Backend
	onList func()
	once   sync.Once
}

func (b *lockStealingListBackend) List(ctx context.Context, prefix string, fn func(storage.ObjectInfo) error) error {
	b.once.Do(func() {
		if b.onList != nil {
			b.onList()
		}
	})
	return b.Backend.List(ctx, prefix, fn)
}

func TestUploadService_PreStoreVerifyCompletionLockAbortsBeforePut(t *testing.T) {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	defer sqlDB.Close()
	if err := config.RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}
	user := &models.User{Username: "prestore", Email: "prestore@example.com", Password: "h", Role: models.RoleUser, IsActive: true}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	local, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	defer local.Close()
	putSpy := &chunkListSpyBackend{Backend: local}

	quota := &mockVersionQuotaProvider{userLimit: 10 << 20, maxUploadSize: 10 << 20}
	fileSvc, err := NewFileService(repositories.NewFileRepository(db), nil, nil, putSpy, makeTestMasterKey(0x65), quota, nil)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}
	uploadSvc, err := NewUploadService(nil, fileSvc, quota, t.TempDir())
	if err != nil {
		t.Fatalf("NewUploadService: %v", err)
	}
	// Long lockTTL so the heartbeat does not tick; the pre-store verifyCompletionLock MUST catch the theft!
	uploadSvc.SetCompletionLockTTL(10 * time.Minute)

	chunkLocal, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend(chunks): %v", err)
	}
	defer chunkLocal.Close()
	uploadSvc.SetChunkStorage(chunkLocal)
	if err := uploadSvc.SetChunkEncryptionMasterKey(makeTestMasterKey(0x65)); err != nil {
		t.Fatalf("SetChunkEncryptionMasterKey: %v", err)
	}

	payload := bytes.Repeat([]byte("P"), 256)
	initRes, err := uploadSvc.InitUpload(ctx, user.ID, InitUploadRequest{
		Filename:  "prestore-fenced.bin",
		Size:      int64(len(payload)),
		ChunkSize: int64(len(payload)),
	})
	if err != nil {
		t.Fatalf("InitUpload: %v", err)
	}
	if _, err := uploadSvc.UploadChunk(ctx, user.ID, initRes.UploadID, 0, bytes.NewReader(payload)); err != nil {
		t.Fatalf("UploadChunk: %v", err)
	}

	// Swap chunk storage to steal the completion lock right during CompleteUpload's List verification
	// (BEFORE storeFromReaderWithOptions is invoked).
	uploadSvc.SetChunkStorage(&lockStealingListBackend{
		Backend: chunkLocal,
		onList: func() {
			uploadSvc.memStore.mu.Lock()
			uploadSvc.memStore.locks[initRes.UploadID] = memUploadLock{
				token:     "stolen-before-store",
				expiresAt: time.Now().Add(time.Minute),
			}
			uploadSvc.memStore.mu.Unlock()
		},
	})

	putSpy.putCalls.Store(0)
	if _, err := uploadSvc.CompleteUpload(ctx, user.ID, initRes.UploadID); !errors.Is(err, ErrUploadLockLost) {
		t.Fatalf("CompleteUpload after pre-store lock theft = %v, want ErrUploadLockLost", err)
	}
	if got := putSpy.putCalls.Load(); got != 0 {
		t.Fatalf("P1-4: pre-store verifyCompletionLock must abort BEFORE storage Put, got %d Put calls", got)
	}
	var fileCount int64
	if err := db.Model(&models.File{}).Count(&fileCount).Error; err != nil {
		t.Fatalf("count files: %v", err)
	}
	if fileCount != 0 {
		t.Fatalf("P1-4: expected 0 DB file rows committed after pre-store lock loss, got %d", fileCount)
	}
}

type uploadRenewTestHook struct {
	failRenew       atomic.Bool
	hangRenew       atomic.Bool
	observedTimeout atomic.Int64
}

func (h *uploadRenewTestHook) DialHook(next redis.DialHook) redis.DialHook {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return next(ctx, network, addr)
	}
}

func (h *uploadRenewTestHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		name := strings.ToLower(cmd.Name())
		if name == "evalsha" || name == "eval" {
			args := cmd.Args()
			if len(args) >= 2 {
				arg1, _ := args[1].(string)
				if arg1 == uploadLockRenewScript.Hash() || strings.Contains(arg1, "PEXPIRE") {
					if dl, ok := ctx.Deadline(); ok {
						h.observedTimeout.Store(int64(time.Until(dl)))
					}
					if h.hangRenew.Load() {
						<-ctx.Done()
						cmd.SetErr(ctx.Err())
						return ctx.Err()
					}
					if h.failRenew.Load() {
						err := errors.New("simulated redis upload lock renewal error")
						cmd.SetErr(err)
						return err
					}
				}
			}
		}
		return next(ctx, cmd)
	}
}

func (h *uploadRenewTestHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		return next(ctx, cmds)
	}
}

type blockingPutCancelCaptureBackend struct {
	storage.Backend
	enteredCh chan struct{}
	cancelAt  atomic.Int64
	causeMu   sync.Mutex
	cause     error
}

func (b *blockingPutCancelCaptureBackend) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	select {
	case b.enteredCh <- struct{}{}:
	default:
	}
	<-ctx.Done()
	b.cancelAt.Store(time.Now().UnixNano())
	b.causeMu.Lock()
	b.cause = context.Cause(ctx)
	b.causeMu.Unlock()
	return ctx.Err()
}

func TestUploadService_CompleteUpload_PreExpiryLockCancellationOnRenewalFailure(t *testing.T) {
	const lockTTL = 360 * time.Millisecond

	cases := []struct {
		name      string
		hangRenew bool
	}{
		{name: "fast_renewal_error", hangRenew: false},
		{name: "hanging_renewal_rpc_clamped", hangRenew: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
			if err != nil {
				t.Fatalf("gorm.Open: %v", err)
			}
			sqlDB, _ := db.DB()
			sqlDB.SetMaxOpenConns(1)
			defer sqlDB.Close()
			if err := config.RunMigrations(db); err != nil {
				t.Fatalf("RunMigrations: %v", err)
			}
			user := &models.User{Username: "preexp", Email: "preexp@example.com", Password: "h", Role: models.RoleUser, IsActive: true}
			if err := db.Create(user).Error; err != nil {
				t.Fatalf("create user: %v", err)
			}

			mr := miniredis.RunT(t)
			rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
			t.Cleanup(func() { _ = rdb.Close() })
			hook := &uploadRenewTestHook{}
			rdb.AddHook(hook)

			local, err := storage.NewLocalBackend(t.TempDir())
			if err != nil {
				t.Fatalf("NewLocalBackend: %v", err)
			}
			defer local.Close()
			blk := &blockingPutCancelCaptureBackend{
				Backend:   local,
				enteredCh: make(chan struct{}, 1),
			}

			quota := &mockVersionQuotaProvider{userLimit: 10 << 20, maxUploadSize: 10 << 20}
			fileSvc, err := NewFileService(repositories.NewFileRepository(db), nil, nil, blk, makeTestMasterKey(0x66), quota, nil)
			if err != nil {
				t.Fatalf("NewFileService: %v", err)
			}
			fileSvc.SetRedisClient(rdb)

			uploadSvc, err := NewUploadService(rdb, fileSvc, quota, t.TempDir())
			if err != nil {
				t.Fatalf("NewUploadService: %v", err)
			}
			uploadSvc.SetCompletionLockTTL(lockTTL)

			payload := bytes.Repeat([]byte("P"), 256)
			initRes, err := uploadSvc.InitUpload(ctx, user.ID, InitUploadRequest{
				Filename:  "pre-expiry.bin",
				Size:      int64(len(payload)),
				ChunkSize: int64(len(payload)),
			})
			if err != nil {
				t.Fatalf("InitUpload: %v", err)
			}
			if _, err := uploadSvc.UploadChunk(ctx, user.ID, initRes.UploadID, 0, bytes.NewReader(payload)); err != nil {
				t.Fatalf("UploadChunk: %v", err)
			}

			start := time.Now()
			errCh := make(chan error, 1)
			go func() {
				_, cErr := uploadSvc.CompleteUpload(ctx, user.ID, initRes.UploadID)
				errCh <- cErr
			}()

			// Wait until CompleteUpload enters Put (after verifyCompletionLock succeeded), then inject renewal fault.
			select {
			case <-blk.enteredCh:
			case <-time.After(2 * time.Second):
				t.Fatalf("timed out waiting for CompleteUpload to enter storage Put")
			}
			faultStart := time.Now()
			if tc.hangRenew {
				hook.hangRenew.Store(true)
			} else {
				hook.failRenew.Store(true)
			}

			select {
			case cErr := <-errCh:
				if !errors.Is(cErr, ErrUploadLockLost) {
					t.Fatalf("CompleteUpload on renewal failure = %v, want ErrUploadLockLost", cErr)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("CompleteUpload did not abort promptly before lock expiry")
			}

			cancelNano := blk.cancelAt.Load()
			if cancelNano == 0 {
				t.Fatalf("expected blocking Put workCtx to be canceled")
			}
			cancelElapsed := time.Unix(0, cancelNano).Sub(faultStart)
			if cancelElapsed >= lockTTL {
				t.Fatalf("expected strict pre-expiry cancellation (< %v after fault), got %v (total %v)",
					lockTTL, cancelElapsed, time.Unix(0, cancelNano).Sub(start))
			}
			blk.causeMu.Lock()
			gotCause := blk.cause
			blk.causeMu.Unlock()
			if !errors.Is(gotCause, ErrUploadLockLost) {
				t.Fatalf("context.Cause(workCtx) = %v, want ErrUploadLockLost", gotCause)
			}
			if tc.hangRenew {
				obs := time.Duration(hook.observedTimeout.Load())
				if obs <= 0 || obs >= lockTTL {
					t.Fatalf("expected renewal RPC timeout clamped below lockTTL (%v), got %v", lockTTL, obs)
				}
			}
			if exists, _ := rdb.Exists(ctx, uploadSessionKey(initRes.UploadID)).Result(); exists == 0 {
				t.Fatalf("upload session must remain preserved after ErrUploadLockLost")
			}
		})
	}
}

func TestUploadService_SharedChunkStagingEncryptedFailClosedTamperAndSwap(t *testing.T) {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	defer sqlDB.Close()
	if err := config.RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}
	user := &models.User{Username: "encchunk", Email: "encchunk@example.com", Password: "h", Role: models.RoleUser, IsActive: true}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	objStore, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend(obj): %v", err)
	}
	defer objStore.Close()

	chunkStore, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend(chunks): %v", err)
	}
	defer chunkStore.Close()

	quota := &mockVersionQuotaProvider{userLimit: 100 << 20, maxUploadSize: 100 << 20}
	masterKey := makeTestMasterKey(0x7A)
	fileSvc, err := NewFileService(repositories.NewFileRepository(db), nil, nil, objStore, masterKey, quota, nil)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}
	uploadSvc, err := NewUploadService(nil, fileSvc, quota, t.TempDir())
	if err != nil {
		t.Fatalf("NewUploadService: %v", err)
	}
	uploadSvc.SetChunkStorage(chunkStore)

	// Two equal-sized 1 MiB chunks with distinct plaintext sentinels so we can test
	// both ciphertext confidentiality and cross-chunk swap AAD rejection!
	sentinel0 := []byte("TOP-SECRET-CHUNK-ZERO-PLAINTEXT-SENTINEL-0x40")
	sentinel1 := []byte("TOP-SECRET-CHUNK-ONE--PLAINTEXT-SENTINEL-0x40")
	chunk0 := bytes.Repeat([]byte("A"), int(MinUploadChunkSize))
	copy(chunk0, sentinel0)
	chunk1 := bytes.Repeat([]byte("B"), int(MinUploadChunkSize))
	copy(chunk1, sentinel1)
	fullPayload := append(append([]byte{}, chunk0...), chunk1...)

	initRes, err := uploadSvc.InitUpload(ctx, user.ID, InitUploadRequest{
		Filename:    "encrypted-staged.bin",
		Size:        int64(len(fullPayload)),
		MimeType:    "application/octet-stream",
		VirtualPath: "/",
		ChunkSize:   MinUploadChunkSize,
	})
	if err != nil {
		t.Fatalf("InitUpload: %v", err)
	}

	// 1. Fail-closed: WITHOUT SetChunkEncryptionMasterKey, UploadChunk MUST fail with
	//    ErrChunkEncryptionRequired and write ZERO objects to shared chunkStore!
	if _, err := uploadSvc.UploadChunk(ctx, user.ID, initRes.UploadID, 0, bytes.NewReader(chunk0)); !errors.Is(err, ErrChunkEncryptionRequired) {
		t.Fatalf("UploadChunk without staging key = %v, want ErrChunkEncryptionRequired", err)
	}
	var leakedKeys []string
	_ = chunkStore.List(ctx, uploadChunkObjectPrefix(initRes.UploadID), func(obj storage.ObjectInfo) error {
		leakedKeys = append(leakedKeys, obj.Key)
		return nil
	})
	if len(leakedKeys) != 0 {
		t.Fatalf("expected 0 staged objects when staging key is unset, got %v", leakedKeys)
	}

	// 2. Configure staging master key and upload both chunks.
	if err := uploadSvc.SetChunkEncryptionMasterKey(masterKey); err != nil {
		t.Fatalf("SetChunkEncryptionMasterKey: %v", err)
	}
	if _, err := uploadSvc.UploadChunk(ctx, user.ID, initRes.UploadID, 0, bytes.NewReader(chunk0)); err != nil {
		t.Fatalf("UploadChunk(0): %v", err)
	}
	if _, err := uploadSvc.UploadChunk(ctx, user.ID, initRes.UploadID, 1, bytes.NewReader(chunk1)); err != nil {
		t.Fatalf("UploadChunk(1): %v", err)
	}

	readRawChunk := func(idx int) []byte {
		t.Helper()
		rc, _, err := chunkStore.Get(ctx, uploadChunkObjectKey(initRes.UploadID, idx))
		if err != nil {
			t.Fatalf("chunkStore.Get(%d): %v", idx, err)
		}
		defer rc.Close()
		b, err := io.ReadAll(rc)
		if err != nil {
			t.Fatalf("io.ReadAll(%d): %v", idx, err)
		}
		return b
	}
	writeRawChunk := func(idx int, raw []byte) {
		t.Helper()
		if err := chunkStore.Put(ctx, uploadChunkObjectKey(initRes.UploadID, idx), bytes.NewReader(raw), int64(len(raw))); err != nil {
			t.Fatalf("chunkStore.Put(%d): %v", idx, err)
		}
	}

	raw0 := readRawChunk(0)
	raw1 := readRawChunk(1)

	// 3. Raw staged objects MUST be 0X40V2 ciphertext and MUST NOT contain plaintext!
	wantMagic := []byte{'0', 'X', '4', '0', 'V', '2', 0x00, 0x00}
	if !bytes.HasPrefix(raw0, wantMagic) || !bytes.HasPrefix(raw1, wantMagic) {
		t.Fatalf("expected staged chunks to carry 0X40V2 header magic")
	}
	if bytes.Contains(raw0, sentinel0) || bytes.Contains(raw0, bytes.Repeat([]byte("A"), 32)) {
		t.Fatalf("staged chunk 0 leaked plaintext into shared storage")
	}
	if bytes.Contains(raw1, sentinel1) || bytes.Contains(raw1, bytes.Repeat([]byte("B"), 32)) {
		t.Fatalf("staged chunk 1 leaked plaintext into shared storage")
	}

	// 4. Tampering a single ciphertext byte MUST cause CompleteUpload to fail authentication!
	tampered0 := append([]byte(nil), raw0...)
	tampered0[appcrypto.HeaderSize+32] ^= 0xFF
	writeRawChunk(0, tampered0)
	if _, err := uploadSvc.CompleteUpload(ctx, user.ID, initRes.UploadID); !errors.Is(err, appcrypto.ErrAuthFailed) {
		t.Fatalf("CompleteUpload with tampered chunk = %v, want appcrypto.ErrAuthFailed", err)
	}

	// 5. Swapping chunk 0 and chunk 1 (same encrypted size!) MUST fail AAD authentication!
	writeRawChunk(0, raw1)
	writeRawChunk(1, raw0)
	if _, err := uploadSvc.CompleteUpload(ctx, user.ID, initRes.UploadID); !errors.Is(err, appcrypto.ErrAuthFailed) {
		t.Fatalf("CompleteUpload with swapped chunk indices = %v, want appcrypto.ErrAuthFailed", err)
	}

	// 6. Restore authentic encrypted chunks -> CompleteUpload succeeds and yields exact original file!
	writeRawChunk(0, raw0)
	writeRawChunk(1, raw1)
	fileModel, err := uploadSvc.CompleteUpload(ctx, user.ID, initRes.UploadID)
	if err != nil {
		t.Fatalf("CompleteUpload(authentic): %v", err)
	}
	var assembled bytes.Buffer
	if err := fileSvc.StreamFile(ctx, fileModel, nil, &assembled); err != nil {
		t.Fatalf("StreamFile: %v", err)
	}
	if !bytes.Equal(assembled.Bytes(), fullPayload) {
		t.Fatalf("assembled file mismatch: got %d bytes, want %d bytes", assembled.Len(), len(fullPayload))
	}
}

func TestFileService_PreconditionsAndPagination(t *testing.T) {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	defer sqlDB.Close()
	if err := config.RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}

	user := &models.User{Username: "bisync_u", Email: "bisync_u@example.com", Password: "h", Role: models.RoleUser, IsActive: true}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	objStore, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	defer objStore.Close()

	quota := &mockVersionQuotaProvider{userLimit: 100 << 20, maxUploadSize: 100 << 20}
	fileRepo := repositories.NewFileRepository(db)
	verRepo := repositories.NewFileVersionRepository(db)
	fileSvc, err := NewFileService(fileRepo, nil, nil, objStore, makeTestMasterKey(0x88), quota, nil)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}
	fileSvc.SetVersionRepository(verRepo)
	fileSvc.SetMaxVersionsProvider(func() int { return 5 })

	// 1. If-None-Match: * succeeds on brand-new file and fails 412 when file already exists.
	v1Body := []byte("version-one-content")
	created, err := fileSvc.StoreFromReaderWithPrecondition(
		ctx, user.ID, "sync.txt", "/Sync/", "", int64(len(v1Body)), "text/plain",
		bytes.NewReader(v1Body), FilePrecondition{MustNotExist: true},
	)
	if err != nil {
		t.Fatalf("StoreFromReaderWithPrecondition(If-None-Match: * new): %v", err)
	}
	if _, err := fileSvc.StoreFromReaderWithPrecondition(
		ctx, user.ID, "sync.txt", "/Sync/", "", int64(len(v1Body)), "text/plain",
		bytes.NewReader([]byte("conflict-body-12345")), FilePrecondition{MustNotExist: true},
	); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("StoreFromReaderWithPrecondition(If-None-Match: * existing) = %v, want ErrPreconditionFailed", err)
	}

	// 2. If-Match with wrong SHA-256 fails with ErrPreconditionFailed; matching SHA succeeds (versioned overwrite).
	wrongSHA := strings.Repeat("0", 64)
	if _, err := fileSvc.StoreFromReaderWithPrecondition(
		ctx, user.ID, "sync.txt", "/Sync/", "", 10, "text/plain",
		bytes.NewReader([]byte("0123456789")), FilePrecondition{ExpectedSHA256: wrongSHA},
	); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("StoreFromReaderWithPrecondition(wrong If-Match) = %v, want ErrPreconditionFailed", err)
	}

	v2Body := []byte("version-two-updated")
	updated, err := fileSvc.StoreFromReaderWithPrecondition(
		ctx, user.ID, "sync.txt", "/Sync/", "", int64(len(v2Body)), "text/plain",
		bytes.NewReader(v2Body), FilePrecondition{ExpectedSHA256: created.SHA256},
	)
	if err != nil {
		t.Fatalf("StoreFromReaderWithPrecondition(matching If-Match): %v", err)
	}
	if updated.ID != created.ID {
		t.Fatalf("versioned overwrite changed File.ID: got %s, want %s", updated.ID, created.ID)
	}
	if updated.SHA256 == created.SHA256 {
		t.Fatalf("expected updated SHA-256 to change")
	}

	// 3. UpdateTextContentWithPrecondition rejects stale SHA and succeeds on current SHA.
	if _, err := fileSvc.UpdateTextContentWithPrecondition(
		ctx, user.ID, updated.ID, []byte("stale-edit"), FilePrecondition{ExpectedSHA256: created.SHA256},
	); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("UpdateTextContentWithPrecondition(stale) = %v, want ErrPreconditionFailed", err)
	}
	edited, err := fileSvc.UpdateTextContentWithPrecondition(
		ctx, user.ID, updated.ID, []byte("version-three-edited"), FilePrecondition{ExpectedSHA256: updated.SHA256},
	)
	if err != nil {
		t.Fatalf("UpdateTextContentWithPrecondition(matching): %v", err)
	}

	// 4. Non-versioned precondition overwrite & edit also enforce CAS cleanly.
	fileSvc.SetMaxVersionsProvider(func() int { return 0 })
	if _, err := fileSvc.StoreFromReaderWithPrecondition(
		ctx, user.ID, "sync.txt", "/Sync/", "", 4, "text/plain",
		bytes.NewReader([]byte("nope")), FilePrecondition{ExpectedSHA256: updated.SHA256},
	); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("non-versioned overwrite(stale) = %v, want ErrPreconditionFailed", err)
	}
	replaced, err := fileSvc.StoreFromReaderWithPrecondition(
		ctx, user.ID, "sync.txt", "/Sync/", "", 12, "text/plain",
		bytes.NewReader([]byte("v4-replaced!")), FilePrecondition{ExpectedSHA256: edited.SHA256},
	)
	if err != nil {
		t.Fatalf("non-versioned overwrite(matching): %v", err)
	}

	// 5. DeleteFileWithPrecondition rejects stale SHA and deletes on matching SHA.
	if err := fileSvc.DeleteFileWithPrecondition(ctx, replaced.ID, user.ID, FilePrecondition{ExpectedSHA256: wrongSHA}); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("DeleteFileWithPrecondition(wrong SHA) = %v, want ErrPreconditionFailed", err)
	}
	if _, err := fileSvc.GetFileContext(ctx, replaced.ID, user.ID); err != nil {
		t.Fatalf("file was unexpectedly deleted after failed precondition: %v", err)
	}
	if err := fileSvc.DeleteFileWithPrecondition(ctx, replaced.ID, user.ID, FilePrecondition{ExpectedSHA256: replaced.SHA256}); err != nil {
		t.Fatalf("DeleteFileWithPrecondition(matching SHA): %v", err)
	}
	if _, err := fileSvc.GetFileContext(ctx, replaced.ID, user.ID); !errors.Is(err, ErrFileNotFound) {
		t.Fatalf("expected file soft-deleted after matching DeleteFileWithPrecondition, got err=%v", err)
	}

	// 6. GetUserFilesPaginatedContext returns deterministic pages and validates bounds.
	for _, spec := range []struct{ dir, name string }{
		{"/b/", "2.txt"},
		{"/", "z.txt"},
		{"/a/", "1.txt"},
		{"/", "a.txt"},
	} {
		if _, err := fileSvc.StoreFromReader(ctx, user.ID, spec.name, spec.dir, "", 3, "text/plain", bytes.NewReader([]byte("abc"))); err != nil {
			t.Fatalf("seed %s%s: %v", spec.dir, spec.name, err)
		}
	}
	if _, _, err := fileSvc.GetUserFilesPaginatedContext(ctx, user.ID, 0, 0); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("limit=0: got %v, want ErrInvalidInput", err)
	}
	if _, _, err := fileSvc.GetUserFilesPaginatedContext(ctx, user.ID, MaxUserFilesPageLimit+1, 0); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("limit>2000: got %v, want ErrInvalidInput", err)
	}
	if _, _, err := fileSvc.GetUserFilesPaginatedContext(ctx, user.ID, 10, -1); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("offset<0: got %v, want ErrInvalidInput", err)
	}
	p1, total, err := fileSvc.GetUserFilesPaginatedContext(ctx, user.ID, 2, 0)
	if err != nil || total != 4 || len(p1) != 2 {
		t.Fatalf("page1: len=%d total=%d err=%v", len(p1), total, err)
	}
	p2, total2, err := fileSvc.GetUserFilesPaginatedContext(ctx, user.ID, 2, 2)
	if err != nil || total2 != 4 || len(p2) != 2 {
		t.Fatalf("page2: len=%d total=%d err=%v", len(p2), total2, err)
	}
	want := []string{"/a.txt", "/z.txt", "/a/1.txt", "/b/2.txt"}
	all := append(p1, p2...)
	for i, w := range want {
		if got := all[i].VirtualPath + all[i].OriginalName; got != w {
			t.Fatalf("paginated[%d] = %q, want %q", i, got, w)
		}
	}
}

func TestUploadService_EnsurePrivateTempUploadDirHardening(t *testing.T) {
	base := t.TempDir()

	// Helper stub FileService (NewUploadService only checks fileService != nil before validating tempUploadDir).
	stubFileSvc := &FileService{}

	// 1. Symlink pointing to an existing directory MUST be rejected (with and without trailing slash).
	realTarget := filepath.Join(base, "real-target")
	if err := os.Mkdir(realTarget, 0700); err != nil {
		t.Fatalf("mkdir realTarget: %v", err)
	}
	symlinkDir := filepath.Join(base, "link-to-dir")
	if err := os.Symlink(realTarget, symlinkDir); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	if _, err := NewUploadService(nil, stubFileSvc, nil, symlinkDir); err == nil {
		t.Fatalf("expected symlink tempUploadDir %q to be rejected", symlinkDir)
	}
	if _, err := NewUploadService(nil, stubFileSvc, nil, symlinkDir+string(os.PathSeparator)); err == nil {
		t.Fatalf("expected symlink tempUploadDir with trailing slash to be rejected")
	}

	// 2. Dangling symlink MUST be rejected.
	danglingLink := filepath.Join(base, "dangling-link")
	if err := os.Symlink(filepath.Join(base, "does-not-exist"), danglingLink); err != nil {
		t.Fatalf("symlink dangling: %v", err)
	}
	if _, err := NewUploadService(nil, stubFileSvc, nil, danglingLink); err == nil {
		t.Fatalf("expected dangling symlink tempUploadDir %q to be rejected", danglingLink)
	}

	// 3. Regular file at tempUploadDir MUST be rejected.
	regularFile := filepath.Join(base, "not-a-dir")
	if err := os.WriteFile(regularFile, []byte("x"), 0600); err != nil {
		t.Fatalf("write regular file: %v", err)
	}
	if _, err := NewUploadService(nil, stubFileSvc, nil, regularFile); err == nil {
		t.Fatalf("expected regular-file tempUploadDir %q to be rejected", regularFile)
	}

	// 4. Overly permissive directory owned by current UID MUST be tightened to 0700.
	looseDir := filepath.Join(base, "loose-perms")
	if err := os.Mkdir(looseDir, 0755); err != nil {
		t.Fatalf("mkdir looseDir: %v", err)
	}
	if err := os.Chmod(looseDir, 0777); err != nil {
		t.Fatalf("chmod looseDir 0777: %v", err)
	}
	svc, err := NewUploadService(nil, stubFileSvc, nil, looseDir)
	if err != nil {
		t.Fatalf("NewUploadService(owned loose dir): %v", err)
	}
	if svc.tempUploadDir != looseDir {
		t.Fatalf("tempUploadDir = %q, want %q", svc.tempUploadDir, looseDir)
	}
	info, err := os.Lstat(looseDir)
	if err != nil {
		t.Fatalf("Lstat(looseDir): %v", err)
	}
	if info.Mode().Perm() != 0700 {
		t.Fatalf("expected looseDir permissions tightened to 0700, got %04o", info.Mode().Perm())
	}

	// 5. Newly created non-existent directory succeeds with 0700 permissions.
	freshDir := filepath.Join(base, "nested", "fresh-uploads")
	if _, err := NewUploadService(nil, stubFileSvc, nil, freshDir); err != nil {
		t.Fatalf("NewUploadService(fresh dir): %v", err)
	}
	freshInfo, err := os.Lstat(freshDir)
	if err != nil {
		t.Fatalf("Lstat(freshDir): %v", err)
	}
	if freshInfo.Mode().Perm()&0077 != 0 {
		t.Fatalf("expected freshDir to have no group/other perms, got %04o", freshInfo.Mode().Perm())
	}

	// 6. Directory owned by another UID (e.g. root-owned /tmp when running unprivileged) MUST fail closed.
	if os.Geteuid() != 0 {
		if _, err := NewUploadService(nil, stubFileSvc, nil, os.TempDir()); err == nil {
			t.Fatalf("expected foreign-UID directory %q to be rejected when euid=%d", os.TempDir(), os.Geteuid())
		}
	}
}


