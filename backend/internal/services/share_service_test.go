package services

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/alicebob/miniredis/v2"
	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

type faultyStorageBackend struct {
	storage.Backend
	failGet atomic.Pointer[error]
}

func (f *faultyStorageBackend) setGetErr(err error) {
	if err == nil {
		f.failGet.Store(nil)
		return
	}
	f.failGet.Store(&err)
}

func (f *faultyStorageBackend) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	if errPtr := f.failGet.Load(); errPtr != nil {
		return nil, 0, *errPtr
	}
	return f.Backend.Get(ctx, key)
}

func (f *faultyStorageBackend) GetRange(ctx context.Context, key string, offset, length int64) (io.ReadCloser, error) {
	if errPtr := f.failGet.Load(); errPtr != nil {
		return nil, *errPtr
	}
	return f.Backend.GetRange(ctx, key, offset, length)
}

func setupTestShareEnv(t *testing.T, jwtSecret string) (*gorm.DB, *faultyStorageBackend, *FileService, *ShareService, *models.User) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	if err := db.AutoMigrate(&models.User{}, &models.File{}, &models.FileVersion{}, &models.StarredFile{}, &models.StarredFolder{}, &models.SharedFile{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}
	user := &models.User{
		Username: "sharetester",
		Email:    "sharetester@example.com",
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
	faulty := &faultyStorageBackend{Backend: localBackend}

	fileRepo := repositories.NewFileRepository(db)
	shareRepo := repositories.NewSharedFileRepository(db)
	kek := makeTestMasterKey(0x77)
	fileSvc, err := NewFileService(fileRepo, nil, nil, faulty, kek, nil, nil)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}
	shareSvc := NewShareService(shareRepo, fileRepo, fileSvc, jwtSecret)
	return db, faulty, fileSvc, shareSvc, user
}

func TestShareService_BurnAfterReadPreservedOnStorageFailure(t *testing.T) {
	ctx := context.Background()
	db, faulty, fileSvc, shareSvc, user := setupTestShareEnv(t, "share-burn-test-secret")
	shareRepo := repositories.NewSharedFileRepository(db)

	// 1. Standard file burn-after-read share.
	plaintext := []byte("top secret burn-after-read payload 2026")
	fh := makeMultipartFileHeader(t, "secret.txt", plaintext)
	uploaded, err := fileSvc.UploadFile(ctx, user.ID, fh)
	if err != nil {
		t.Fatalf("UploadFile: %v", err)
	}
	fileShare, err := shareSvc.CreateShareWithContext(ctx, user.ID, uploaded.ID, models.CreateShareRequest{
		BurnAfterRead: true,
	})
	if err != nil {
		t.Fatalf("CreateShare(burn): %v", err)
	}

	// Inject transient S3 error on storage Get.
	s3Err := errors.New("s3 503 slow down")
	faulty.setGetErr(s3Err)

	var out bytes.Buffer
	if err := shareSvc.StreamPublicShare(ctx, fileShare.Token, nil, true, nil, true, &out); err == nil {
		t.Fatalf("expected StreamPublicShare to fail when storage Get fails")
	}
	if out.Len() != 0 {
		t.Fatalf("expected 0 bytes written on preflight failure, got %d", out.Len())
	}

	// Burn-after-read share MUST still exist with Downloads == 0!
	stillThere, err := shareRepo.GetByToken(fileShare.Token)
	if err != nil || stillThere == nil {
		t.Fatalf("burn-after-read share was destroyed despite storage failure! err=%v", err)
	}
	if stillThere.Downloads != 0 {
		t.Fatalf("expected downloads=0 after failed preflight, got %d", stillThere.Downloads)
	}

	// Inject missing blob (storage.ErrNotFound) -> returns ErrFileNotFound and STILL preserves share.
	faulty.setGetErr(storage.ErrNotFound)
	if err := shareSvc.StreamPublicShare(ctx, fileShare.Token, nil, true, nil, true, &out); !errors.Is(err, ErrFileNotFound) {
		t.Fatalf("expected ErrFileNotFound on missing blob, got %v", err)
	}
	stillThere, err = shareRepo.GetByToken(fileShare.Token)
	if err != nil || stillThere == nil || stillThere.Downloads != 0 {
		t.Fatalf("burn-after-read share was mutated on ErrNotFound: share=%+v err=%v", stillThere, err)
	}

	// Recover storage -> download succeeds, delivers bytes, AND burns the share.
	faulty.setGetErr(nil)
	out.Reset()
	if err := shareSvc.StreamPublicShare(ctx, fileShare.Token, nil, true, nil, true, &out); err != nil {
		t.Fatalf("StreamPublicShare(recovered): %v", err)
	}
	if !bytes.Equal(out.Bytes(), plaintext) {
		t.Fatalf("downloaded bytes mismatch: got %q want %q", out.String(), string(plaintext))
	}
	if _, err := shareRepo.GetByToken(fileShare.Token); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("expected burn-after-read share to be burned after successful download, got err=%v", err)
	}

	// 2. Zero-Knowledge (ZK) burn-after-read share: Stat succeeds, Get fails -> MUST preserve share AND ZK ciphertext!
	zkPlain := []byte("zero-knowledge confidential document")
	zkObjKey := "users/1/zk/" + uuid.New().String() + ".enc"
	zkCT, _, _, err := crypto.EncryptZKBytes(zkObjKey, zkPlain)
	if err != nil {
		t.Fatalf("EncryptZKBytes: %v", err)
	}
	zkFH := makeMultipartFileHeader(t, "zk.bin", zkCT)
	zkShare, err := shareSvc.CreateZKShare(ctx, user.ID, zkFH, "zk.bin", "application/octet-stream", int64(len(zkPlain)), zkObjKey, models.CreateShareRequest{
		BurnAfterRead: true,
	})
	if err != nil {
		t.Fatalf("CreateZKShare(burn): %v", err)
	}

	// Stat still works on faultyStorageBackend, while Get fails!
	faulty.setGetErr(s3Err)
	out.Reset()
	if err := shareSvc.StreamPublicShare(ctx, zkShare.Token, nil, true, nil, true, &out); err == nil {
		t.Fatalf("expected ZK StreamPublicShare to fail when Get fails")
	}
	zkStillThere, err := shareRepo.GetByToken(zkShare.Token)
	if err != nil || zkStillThere == nil || zkStillThere.Downloads != 0 {
		t.Fatalf("ZK burn-after-read share was destroyed on Get failure: share=%+v err=%v", zkStillThere, err)
	}
	if _, statErr := faulty.Stat(ctx, zkShare.ZKObjectKey); statErr != nil {
		t.Fatalf("ZK ciphertext blob was deleted despite Get failure: %v", statErr)
	}

	// Recover storage -> ZK download delivers exact ciphertext AND burns share + deletes ZK blob.
	faulty.setGetErr(nil)
	out.Reset()
	if err := shareSvc.StreamPublicShare(ctx, zkShare.Token, nil, true, nil, true, &out); err != nil {
		t.Fatalf("ZK StreamPublicShare(recovered): %v", err)
	}
	if !bytes.Equal(out.Bytes(), zkCT) {
		t.Fatalf("ZK ciphertext mismatch")
	}
	if _, err := shareRepo.GetByToken(zkShare.Token); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("expected ZK burn share to be deleted after successful download, got %v", err)
	}
	if _, statErr := faulty.Stat(ctx, zkShare.ZKObjectKey); !errors.Is(statErr, storage.ErrNotFound) {
		t.Fatalf("expected burned ZK ciphertext blob to be deleted after successful download, got %v", statErr)
	}
}

func TestShareService_UnlockCookiePasswordBindingAndEphemeralKey(t *testing.T) {
	ctx := context.Background()
	db, _, fileSvc, shareSvc, user := setupTestShareEnv(t, "share-binding-secret")

	fh := makeMultipartFileHeader(t, "locked.txt", []byte("locked content"))
	uploaded, err := fileSvc.UploadFile(ctx, user.ID, fh)
	if err != nil {
		t.Fatalf("UploadFile: %v", err)
	}
	share, err := shareSvc.CreateShareWithContext(ctx, user.ID, uploaded.ID, models.CreateShareRequest{
		Password: "OldPassword!1",
	})
	if err != nil {
		t.Fatalf("CreateShare: %v", err)
	}

	oldCookie := shareSvc.SignShareAccess(share.Token)
	if !shareSvc.VerifyShareAccess(share.Token, oldCookie) {
		t.Fatalf("expected freshly signed share cookie to verify")
	}

	// Rotate the share's PasswordHash -> old 24h unlock cookie MUST be invalidated immediately!
	newHash, err := crypto.HashPassword("RotatedPassword!2")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if err := db.Model(&models.SharedFile{}).Where("token = ?", share.Token).Update("password_hash", newHash).Error; err != nil {
		t.Fatalf("update password_hash: %v", err)
	}

	if shareSvc.VerifyShareAccess(share.Token, oldCookie) {
		t.Fatalf("expected old share unlock cookie to be rejected after password rotation")
	}

	newCookie := shareSvc.SignShareAccess(share.Token)
	if !shareSvc.VerifyShareAccess(share.Token, newCookie) {
		t.Fatalf("expected new share unlock cookie signed under rotated password to verify")
	}

	// Empty jwtSecret MUST NOT derive deterministic unlock keys across instances.
	svcA := newShareServiceWithStores(nil, nil, nil, "")
	svcB := newShareServiceWithStores(nil, nil, nil, "")
	if svcA.SignShareAccess("tok-ephemeral") == svcB.SignShareAccess("tok-ephemeral") {
		t.Fatalf("empty jwtSecret produced deterministic identical share unlock cookies across instances")
	}
}

func TestShareService_PerTokenUnlockLockoutAndContextCancellation(t *testing.T) {
	ctx := context.Background()
	_, _, fileSvc, shareSvc, user := setupTestShareEnv(t, "share-lockout-secret")

	fh := makeMultipartFileHeader(t, "secret.txt", []byte("data"))
	uploaded, err := fileSvc.UploadFile(ctx, user.ID, fh)
	if err != nil {
		t.Fatalf("UploadFile: %v", err)
	}
	share1, err := shareSvc.CreateShareWithContext(ctx, user.ID, uploaded.ID, models.CreateShareRequest{
		Password: "CorrectPassword!1",
	})
	if err != nil {
		t.Fatalf("CreateShare(1): %v", err)
	}
	share2, err := shareSvc.CreateShareWithContext(ctx, user.ID, uploaded.ID, models.CreateShareRequest{
		Password: "OtherPassword!2",
	})
	if err != nil {
		t.Fatalf("CreateShare(2): %v", err)
	}

	// Canceled context must abort cleanly without counting toward lockout.
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if err := shareSvc.VerifySharePasswordContext(canceledCtx, share1.Token, "Wrong"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// 19 wrong attempts return ErrShareInvalidPassword; 20th triggers ErrShareTooManyAttempts.
	for i := 1; i <= publicUnlockMaxAttempts-1; i++ {
		if err := shareSvc.VerifySharePasswordContext(ctx, share1.Token, "wrong"); !errors.Is(err, ErrShareInvalidPassword) {
			t.Fatalf("attempt %d: expected ErrShareInvalidPassword, got %v", i, err)
		}
	}
	if err := shareSvc.VerifySharePasswordContext(ctx, share1.Token, "wrong"); !errors.Is(err, ErrShareTooManyAttempts) {
		t.Fatalf("20th attempt: expected ErrShareTooManyAttempts, got %v", err)
	}

	// Even the valid password is now blocked for share1.
	if err := shareSvc.VerifySharePasswordContext(ctx, share1.Token, "CorrectPassword!1"); !errors.Is(err, ErrShareTooManyAttempts) {
		t.Fatalf("expected locked share1 to reject valid password with ErrShareTooManyAttempts, got %v", err)
	}

	// Lockout is strictly per-token: share2 must still unlock normally!
	if err := shareSvc.VerifySharePasswordContext(ctx, share2.Token, "OtherPassword!2"); err != nil {
		t.Fatalf("expected share2 to remain unlocked by share1's lockout, got %v", err)
	}

	// Verify bounded in-memory map cap eviction on unlockAttemptTracker.
	tracker := newUnlockAttemptTracker(nil, "test:")
	tracker.maxEntries = 16
	for i := 0; i < 40; i++ {
		tracker.RecordFailure(ctx, uuid.New().String())
	}
	tracker.mu.Lock()
	gotLen := len(tracker.entries)
	tracker.mu.Unlock()
	if gotLen > 16 {
		t.Fatalf("unlockAttemptTracker exceeded bounded maxEntries=16: got %d", gotLen)
	}
}

type failingMidStreamWriter struct {
	limit   int
	written int
}

func (w *failingMidStreamWriter) Write(p []byte) (int, error) {
	if w.written >= w.limit {
		return 0, errors.New("simulated client disconnect mid-stream")
	}
	remain := w.limit - w.written
	if len(p) > remain {
		w.written += remain
		return remain, errors.New("simulated client disconnect mid-stream")
	}
	w.written += len(p)
	return len(p), nil
}

func TestShareService_BurnAfterReadFirstByteBurnAndLeaseHardening(t *testing.T) {
	ctx := context.Background()
	db, faulty, _, shareSvc, user := setupTestShareEnv(t, "share-burn-p0-secret")
	shareSvc.SetDB(db)
	shareRepo := repositories.NewSharedFileRepository(db)

	createBurnZK := func(name string) (*models.SharedFile, []byte) {
		t.Helper()
		zkPlain := bytes.Repeat([]byte("zero-knowledge-burn-after-read-payload-"), 64) // ~2.5 KiB
		zkObjKey := "users/1/zk/" + uuid.New().String() + ".enc"
		zkCT, _, _, err := crypto.EncryptZKBytes(zkObjKey, zkPlain)
		if err != nil {
			t.Fatalf("EncryptZKBytes: %v", err)
		}
		zkFH := makeMultipartFileHeader(t, name, zkCT)
		sh, err := shareSvc.CreateZKShare(ctx, user.ID, zkFH, name, "application/octet-stream", int64(len(zkPlain)), zkObjKey, models.CreateShareRequest{
			BurnAfterRead: true,
		})
		if err != nil {
			t.Fatalf("CreateZKShare(burn): %v", err)
		}
		return sh, zkCT
	}

	// 1. P1-1: Mid-stream client write error AFTER >0 bytes MUST STILL burn the share,
	// delete the ZK ciphertext blob, and consume the download slot (closing the disconnect bypass).
	zkShare1, _ := createBurnZK("burn-zk-midstream.bin")
	notifier := &captureNotifier{}
	shareSvc.SetNotifier(notifier)

	failW := &failingMidStreamWriter{limit: 32}
	err := shareSvc.StreamPublicShare(ctx, zkShare1.Token, nil, true, &utils.ByteRange{Start: 0, End: 63}, true, failW)
	if err == nil {
		t.Fatalf("expected StreamPublicShare to return mid-stream writer error")
	}
	if failW.written != 32 {
		t.Fatalf("expected 32 bytes written before disconnect, got %d", failW.written)
	}
	if _, err := shareRepo.GetByToken(zkShare1.Token); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("mid-stream disconnect after 32 bytes MUST burn share, got err=%v", err)
	}
	if _, statErr := faulty.Stat(ctx, zkShare1.ZKObjectKey); !errors.Is(statErr, storage.ErrNotFound) {
		t.Fatalf("mid-stream disconnect after 32 bytes MUST delete ZK blob, got err=%v", statErr)
	}
	alerts := notifier.list()
	if len(alerts) != 2 || alerts[0].event != "share.download" || alerts[1].event != "share.burned" {
		t.Fatalf("expected [share.download, share.burned] on mid-stream burn, got %+v", alerts)
	}

	// 2. Passing a partial ByteRange on a Burn-After-Read share MUST be completely ignored
	// (full body streamed), and concurrent burn lease rejects overlapping callers.
	zkShare2, zkCT2 := createBurnZK("burn-zk-full.bin")
	release, err := shareSvc.AcquireBurnDownloadLease(ctx, zkShare2.Token)
	if err != nil {
		t.Fatalf("AcquireBurnDownloadLease(#1): %v", err)
	}
	if _, err := shareSvc.AcquireBurnDownloadLease(ctx, zkShare2.Token); !errors.Is(err, ErrShareBurnInProgress) {
		t.Fatalf("expected ErrShareBurnInProgress while lease held, got %v", err)
	}
	release()

	var out bytes.Buffer
	if err := shareSvc.StreamPublicShare(ctx, zkShare2.Token, nil, true, &utils.ByteRange{Start: 0, End: 63}, true, &out); err != nil {
		t.Fatalf("StreamPublicShare(partial range ignored): %v", err)
	}
	if !bytes.Equal(out.Bytes(), zkCT2) {
		t.Fatalf("expected full %d-byte ZK ciphertext despite partial byteRange, got %d bytes", len(zkCT2), out.Len())
	}
	if _, err := shareRepo.GetByToken(zkShare2.Token); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("expected burn-after-read share to be burned after full-body stream, got err=%v", err)
	}
	if _, statErr := faulty.Stat(ctx, zkShare2.ZKObjectKey); !errors.Is(statErr, storage.ErrNotFound) {
		t.Fatalf("expected ZK ciphertext blob to be deleted after successful burn, got %v", statErr)
	}
}

func TestShareService_BurnLeaseRedisFailClosedHeartbeatAndSingleWinner(t *testing.T) {
	ctx := context.Background()
	db, _, fileSvc, shareSvc, user := setupTestShareEnv(t, "share-burn-redis-secret")
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	shareSvc.SetDB(db)

	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	shareSvc.SetRedisClient(rdb)
	shareSvc.SetBurnDownloadLeaseTTL(120 * time.Millisecond)

	// 1. Background lease-TTL heartbeat renews the Redis lease via Lua fencing-token check
	// and never extends a foreign token.
	const tok = "burn-heartbeat-token"
	release, err := shareSvc.AcquireBurnDownloadLease(ctx, tok)
	if err != nil {
		t.Fatalf("AcquireBurnDownloadLease: %v", err)
	}

	leaseKey := burnDownloadLeasePrefix + tok
	origToken, err := mr.Get(leaseKey)
	if err != nil || origToken == "" {
		t.Fatalf("expected active burn lease key in Redis, got=%q err=%v", origToken, err)
	}

	// Fast-forward 90ms (leaving ~30ms of 120ms TTL) and confirm heartbeat renews TTL back near 120ms.
	mr.FastForward(90 * time.Millisecond)
	deadline := time.Now().Add(2 * time.Second)
	renewed := false
	for time.Now().Before(deadline) {
		if ttl := mr.TTL(leaseKey); ttl >= 80*time.Millisecond {
			renewed = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !renewed {
		t.Fatalf("expected burn lease heartbeat to renew %s TTL, got ttl=%v", leaseKey, mr.TTL(leaseKey))
	}

	// Foreign fencing token protection: heartbeat must NOT renew a stolen token's TTL.
	if err := mr.Set(leaseKey, "foreign-burn-replica"); err != nil {
		t.Fatalf("mr.Set foreign: %v", err)
	}
	mr.SetTTL(leaseKey, 25*time.Millisecond)
	time.Sleep(90 * time.Millisecond)
	if ttl := mr.TTL(leaseKey); ttl > 25*time.Millisecond {
		t.Fatalf("burnDownloadLeaseRenewScript extended foreign fencing token! ttl=%v", ttl)
	}
	// Restore original token and verify release() stops heartbeat and removes key cleanly.
	if err := mr.Set(leaseKey, origToken); err != nil {
		t.Fatalf("mr.Set restore: %v", err)
	}
	mr.SetTTL(leaseKey, 120*time.Millisecond)
	release()
	if mr.Exists(leaseKey) {
		t.Fatalf("expected release() to delete Redis lease key %s", leaseKey)
	}

	// 2. Redis outage MUST fail closed with ErrShareBurnUnavailable (never degrade to local-only lock!).
	mr.Close()
	if _, err := shareSvc.AcquireBurnDownloadLease(ctx, "tok-redis-down"); !errors.Is(err, ErrShareBurnUnavailable) {
		t.Fatalf("AcquireBurnDownloadLease during Redis outage: got %v, want ErrShareBurnUnavailable", err)
	}

	// 3. Atomic single-winner BurnIfRequired: 8 concurrent callers fire share.burned strictly ONCE!
	fh := makeMultipartFileHeader(t, "single-winner.txt", []byte("one-winner-only"))
	uploaded, err := fileSvc.UploadFile(ctx, user.ID, fh)
	if err != nil {
		t.Fatalf("UploadFile: %v", err)
	}
	burnShare, err := shareSvc.CreateShareWithContext(ctx, user.ID, uploaded.ID, models.CreateShareRequest{
		BurnAfterRead: true,
	})
	if err != nil {
		t.Fatalf("CreateShare(burn): %v", err)
	}

	notifier := &captureNotifier{}
	shareSvc.SetNotifier(notifier)

	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_ = shareSvc.BurnIfRequired(burnShare.Token)
		}()
	}
	close(start)
	wg.Wait()

	burnedCount := 0
	for _, a := range notifier.list() {
		if a.event == "share.burned" {
			burnedCount++
		}
	}
	if burnedCount != 1 {
		t.Fatalf("expected strictly 1 share.burned notification across 8 concurrent BurnIfRequired calls, got %d", burnedCount)
	}
}

type fencingLossWriter struct {
	onFirstChunk func()
	fired        bool
	writes       int
	buf          bytes.Buffer
}

func (w *fencingLossWriter) Write(p []byte) (int, error) {
	w.writes++
	n, err := w.buf.Write(p)
	if !w.fired {
		w.fired = true
		if w.onFirstChunk != nil {
			w.onFirstChunk()
		}
	}
	return n, err
}

func TestRedisIntegration_ShareBurnLeaseFencingAndFailClosed(t *testing.T) {
	ctx := context.Background()

	var rdb *redis.Client
	if addr := strings.TrimSpace(os.Getenv("TEST_REDIS_ADDR")); addr != "" {
		rdb = redis.NewClient(&redis.Options{Addr: addr})
		pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		if err := rdb.Ping(pingCtx).Err(); err != nil {
			cancel()
			_ = rdb.Close()
			t.Fatalf("connect TEST_REDIS_ADDR (%s): %v", addr, err)
		}
		cancel()
		t.Cleanup(func() { _ = rdb.Close() })
	} else {
		mr := miniredis.RunT(t)
		rdb = redis.NewClient(&redis.Options{Addr: mr.Addr()})
		t.Cleanup(func() { _ = rdb.Close() })
	}

	db, _, fileSvc, replicaA, user := setupTestShareEnv(t, "share-burn-fencing-secret")
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	shareRepo := repositories.NewSharedFileRepository(db)
	fileRepo := repositories.NewFileRepository(db)

	replicaA.SetDB(db)
	replicaA.SetRedisClient(rdb)
	replicaA.SetBurnDownloadLeaseTTL(150 * time.Millisecond)

	replicaB := NewShareService(shareRepo, fileRepo, fileSvc, "share-burn-fencing-secret")
	replicaB.SetDB(db)
	replicaB.SetRedisClient(rdb)
	replicaB.SetBurnDownloadLeaseTTL(150 * time.Millisecond)

	// 1. Distributed mutual exclusion across two replicas on live Redis 7 / miniredis.
	tokMutex := "burn-mutex-" + uuid.NewString()
	t.Cleanup(func() { _ = rdb.Del(context.Background(), burnDownloadLeasePrefix+tokMutex).Err() })

	leaseCtxA, releaseA, err := replicaA.AcquireBurnDownloadLeaseWithContext(ctx, tokMutex)
	if err != nil {
		t.Fatalf("replicaA AcquireBurnDownloadLeaseWithContext: %v", err)
	}
	if leaseCtxA.Err() != nil {
		t.Fatalf("expected active leaseCtxA, got %v", leaseCtxA.Err())
	}
	if _, _, err := replicaB.AcquireBurnDownloadLeaseWithContext(ctx, tokMutex); !errors.Is(err, ErrShareBurnInProgress) {
		t.Fatalf("replicaB concurrent acquire: got %v, want ErrShareBurnInProgress", err)
	}
	releaseA()

	leaseCtxB, releaseB, err := replicaB.AcquireBurnDownloadLeaseWithContext(ctx, tokMutex)
	if err != nil {
		t.Fatalf("replicaB acquire after replicaA release: %v", err)
	}
	if leaseCtxB.Err() != nil {
		t.Fatalf("expected active leaseCtxB, got %v", leaseCtxB.Err())
	}
	releaseB()

	// 2. Fencing-loss cancellation: when renewed == 0 (foreign owner overwrites Redis key),
	// heartbeat cancels leaseCtx immediately, never extends foreign TTL, and release() keeps foreign key.
	tokFence := "burn-fence-" + uuid.NewString()
	fenceKey := burnDownloadLeasePrefix + tokFence
	t.Cleanup(func() { _ = rdb.Del(context.Background(), fenceKey).Err() })

	leaseCtxFence, releaseFence, err := replicaA.AcquireBurnDownloadLeaseWithContext(ctx, tokFence)
	if err != nil {
		t.Fatalf("AcquireBurnDownloadLeaseWithContext(fence): %v", err)
	}
	if err := rdb.Set(ctx, fenceKey, "foreign-replica-owner", 2*time.Second).Err(); err != nil {
		t.Fatalf("overwrite Redis lease key: %v", err)
	}

	select {
	case <-leaseCtxFence.Done():
	case <-time.After(2 * time.Second):
		releaseFence()
		t.Fatalf("expected leaseCtxFence to be canceled immediately when fencing token is lost (renewed == 0)")
	}
	if !errors.Is(context.Cause(leaseCtxFence), ErrShareBurnUnavailable) || !errors.Is(leaseCtxFence.Err(), context.Canceled) {
		t.Fatalf("unexpected fencing cancel cause=%v err=%v", context.Cause(leaseCtxFence), leaseCtxFence.Err())
	}
	releaseFence()
	gotOwner, err := rdb.Get(ctx, fenceKey).Result()
	if err != nil || gotOwner != "foreign-replica-owner" {
		t.Fatalf("releaseFence must not delete foreign replica lease: got=%q err=%v", gotOwner, err)
	}

	// 3. Active multi-chunk StreamPublicShare halts mid-stream if fencing token is lost!
	bigPayload := bytes.Repeat([]byte("FENCING-CANCEL-MULTI-CHUNK-PAYLOAD-0123456789abcdef\n"), 4096) // ~208 KiB (>3 chunks of 64 KiB)
	uploaded, err := fileSvc.UploadFile(ctx, user.ID, makeMultipartFileHeader(t, "multi-chunk.bin", bigPayload))
	if err != nil {
		t.Fatalf("UploadFile(multi-chunk): %v", err)
	}
	burnShare, err := replicaA.CreateShareWithContext(ctx, user.ID, uploaded.ID, models.CreateShareRequest{
		BurnAfterRead: true,
	})
	if err != nil {
		t.Fatalf("CreateShare(burn multi-chunk): %v", err)
	}
	t.Cleanup(func() { _ = rdb.Del(context.Background(), burnDownloadLeasePrefix+burnShare.Token).Err() })

	var firstChunkBurned bool
	fw := &fencingLossWriter{
		onFirstChunk: func() {
			// Verify true first-byte atomic burn: DB row is ALREADY gone when byte 1 hits dst.Write!
			if _, lookupErr := shareRepo.GetByToken(burnShare.Token); errors.Is(lookupErr, gorm.ErrRecordNotFound) {
				firstChunkBurned = true
			}
			// Simulate fencing loss right after chunk 0 and wait long enough for heartbeat (50ms) to cancel leaseCtx.
			_ = rdb.Set(context.Background(), burnDownloadLeasePrefix+burnShare.Token, "stolen-mid-stream", 2*time.Second).Err()
			time.Sleep(140 * time.Millisecond)
		},
	}
	streamErr := replicaA.StreamPublicShare(ctx, burnShare.Token, nil, true, nil, true, fw)
	if !firstChunkBurned {
		t.Fatalf("expected Burn-After-Read DB row to be deleted synchronously BEFORE byte 1 reached dst.Write")
	}
	if streamErr == nil || !errors.Is(streamErr, ErrShareBurnUnavailable) {
		t.Fatalf("expected StreamPublicShare to halt immediately on fencing loss with ErrShareBurnUnavailable, got %v", streamErr)
	}
	if fw.buf.Len() >= len(bigPayload) {
		t.Fatalf("expected StreamPublicShare to halt before streaming entire %d-byte payload, streamed %d bytes", len(bigPayload), fw.buf.Len())
	}

	// 4. Redis outage fails closed with ErrShareBurnUnavailable (HTTP 503) on acquire AND
	// cancels an active lease if Redis dies past expiry.
	deadRedis := redis.NewClient(&redis.Options{
		Addr:         "127.0.0.1:1",
		DialTimeout:  50 * time.Millisecond,
		ReadTimeout:  50 * time.Millisecond,
		WriteTimeout: 50 * time.Millisecond,
		MaxRetries:   0,
	})
	t.Cleanup(func() { _ = deadRedis.Close() })
	replicaDead := NewShareService(shareRepo, fileRepo, fileSvc, "share-burn-dead-secret")
	replicaDead.SetRedisClient(deadRedis)
	if _, _, err := replicaDead.AcquireBurnDownloadLeaseWithContext(ctx, "tok-outage-503"); !errors.Is(err, ErrShareBurnUnavailable) {
		t.Fatalf("AcquireBurnDownloadLeaseWithContext on Redis outage: got %v, want ErrShareBurnUnavailable", err)
	}

	mrDrop := miniredis.RunT(t)
	rdbDrop := redis.NewClient(&redis.Options{
		Addr:         mrDrop.Addr(),
		DialTimeout:  50 * time.Millisecond,
		ReadTimeout:  50 * time.Millisecond,
		WriteTimeout: 50 * time.Millisecond,
		MaxRetries:   0,
	})
	t.Cleanup(func() { _ = rdbDrop.Close() })
	replicaDrop := NewShareService(shareRepo, fileRepo, fileSvc, "share-burn-drop-secret")
	replicaDrop.SetRedisClient(rdbDrop)
	replicaDrop.SetBurnDownloadLeaseTTL(120 * time.Millisecond)

	leaseCtxDrop, releaseDrop, err := replicaDrop.AcquireBurnDownloadLeaseWithContext(ctx, "tok-mid-outage")
	if err != nil {
		t.Fatalf("AcquireBurnDownloadLeaseWithContext(mid-outage): %v", err)
	}
	mrDrop.Close()
	select {
	case <-leaseCtxDrop.Done():
	case <-time.After(2 * time.Second):
		releaseDrop()
		t.Fatalf("expected active leaseCtxDrop to be canceled once renewal fails past expiry during Redis outage")
	}
	if !errors.Is(context.Cause(leaseCtxDrop), ErrShareBurnUnavailable) {
		t.Fatalf("expected ErrShareBurnUnavailable cancel cause on outage expiry, got %v", context.Cause(leaseCtxDrop))
	}
	releaseDrop()
}

type writeCountingWriter struct {
	calls int
	buf   bytes.Buffer
}

func (w *writeCountingWriter) Write(p []byte) (int, error) {
	w.calls++
	return w.buf.Write(p)
}

type inspectDuringStreamWriter struct {
	buf     bytes.Buffer
	onWrite func(call int)
	calls   int
}

func (w *inspectDuringStreamWriter) Write(p []byte) (int, error) {
	w.calls++
	if w.onWrite != nil {
		w.onWrite(w.calls)
	}
	return w.buf.Write(p)
}

func TestShareService_BurnAfterReadFailClosedOnFirstByteDBFailure(t *testing.T) {
	ctx := context.Background()

	t.Run("atomic_burn_db_error_writes_zero_bytes_preserves_share_and_skips_notifications", func(t *testing.T) {
		db, _, fileSvc, shareSvc, user := setupTestShareEnv(t, "share-burn-failclosed-1")
		shareSvc.SetDB(db)
		shareRepo := repositories.NewSharedFileRepository(db)
		notifier := &captureNotifier{}
		shareSvc.SetNotifier(notifier)

		secret := []byte("top-secret-service-burn-payload-must-not-be-written")
		uploaded, err := fileSvc.UploadFile(ctx, user.ID, makeMultipartFileHeader(t, "secret.txt", secret))
		if err != nil {
			t.Fatalf("UploadFile: %v", err)
		}
		burnShare, err := shareSvc.CreateShareWithContext(ctx, user.ID, uploaded.ID, models.CreateShareRequest{
			BurnAfterRead: true,
		})
		if err != nil {
			t.Fatalf("CreateShare: %v", err)
		}

		var failDelete atomic.Bool
		failDelete.Store(true)
		if err := db.Callback().Delete().Before("gorm:delete").Register("test:fail_svc_atomic_burn_delete", func(tx *gorm.DB) {
			if failDelete.Load() && tx.Statement != nil && tx.Statement.Table == "shared_files" {
				_ = tx.AddError(errors.New("simulated DB failure in AtomicConsumeAndBurnShare"))
			}
		}); err != nil {
			t.Fatalf("register delete callback: %v", err)
		}

		dst := &writeCountingWriter{}
		err = shareSvc.StreamPublicShare(ctx, burnShare.Token, nil, true, nil, true, dst)
		if !errors.Is(err, ErrShareBurnUnavailable) {
			t.Fatalf("StreamPublicShare = %v, want ErrShareBurnUnavailable", err)
		}
		if dst.calls != 0 || dst.buf.Len() != 0 {
			t.Fatalf("Security P1-1 violation: dst received calls=%d bytes=%d despite AtomicConsumeAndBurnShare DB failure", dst.calls, dst.buf.Len())
		}
		if alerts := notifier.list(); len(alerts) != 0 {
			t.Fatalf("expected 0 notifications on failed atomic burn tx, got %+v", alerts)
		}

		// Share MUST remain completely intact with downloads == 0 and succeed once DB recovers!
		failDelete.Store(false)
		persisted, err := shareRepo.GetByToken(burnShare.Token)
		if err != nil || persisted == nil || persisted.Downloads != 0 {
			t.Fatalf("expected share intact with downloads=0 after failed atomic burn tx, got share=%+v err=%v", persisted, err)
		}

		var retryBuf bytes.Buffer
		if err := shareSvc.StreamPublicShare(ctx, burnShare.Token, nil, true, nil, true, &retryBuf); err != nil {
			t.Fatalf("StreamPublicShare(retry after DB recovery): %v", err)
		}
		if !bytes.Equal(retryBuf.Bytes(), secret) {
			t.Fatalf("retry payload mismatch: got %q want %q", retryBuf.String(), string(secret))
		}
		if _, err := shareRepo.GetByToken(burnShare.Token); !errors.Is(err, gorm.ErrRecordNotFound) {
			t.Fatalf("expected share burned on retry, got err=%v", err)
		}
		if alerts := notifier.list(); len(alerts) != 2 || alerts[0].event != "share.download" || alerts[1].event != "share.burned" {
			t.Fatalf("expected [share.download, share.burned] after successful commit, got %+v", alerts)
		}
	})

	t.Run("zk_blob_stays_readable_during_entire_stream_and_deleted_post_stream", func(t *testing.T) {
		db, faulty, _, shareSvc, user := setupTestShareEnv(t, "share-burn-zk-poststream")
		shareSvc.SetDB(db)
		shareRepo := repositories.NewSharedFileRepository(db)

		// Multi-chunk ZK payload (>96 KiB -> multiple io.Copy 32 KiB writes).
		zkPlain := bytes.Repeat([]byte("LARGE-ZK-BURN-AFTER-READ-STREAM-VERIFY-"), 3000)
		zkObjKey := "users/1/zk/" + uuid.New().String() + ".enc"
		zkCT, _, _, err := crypto.EncryptZKBytes(zkObjKey, zkPlain)
		if err != nil {
			t.Fatalf("EncryptZKBytes: %v", err)
		}
		zkShare, err := shareSvc.CreateZKShare(ctx, user.ID, makeMultipartFileHeader(t, "zk-stream.bin", zkCT), "zk-stream.bin", "application/octet-stream", int64(len(zkPlain)), zkObjKey, models.CreateShareRequest{
			BurnAfterRead: true,
		})
		if err != nil {
			t.Fatalf("CreateZKShare: %v", err)
		}

		var (
			dbGoneDuringEveryWrite   = true
			blobAliveDuringAllWrites = true
		)
		spy := &inspectDuringStreamWriter{
			onWrite: func(_ int) {
				if _, err := shareRepo.GetByToken(zkShare.Token); !errors.Is(err, gorm.ErrRecordNotFound) {
					dbGoneDuringEveryWrite = false
				}
				if _, statErr := faulty.Stat(ctx, zkShare.ZKObjectKey); statErr != nil {
					blobAliveDuringAllWrites = false
				}
			},
		}

		if err := shareSvc.StreamPublicShare(ctx, zkShare.Token, nil, true, nil, true, spy); err != nil {
			t.Fatalf("StreamPublicShare(ZK burn): %v", err)
		}
		if spy.calls < 2 {
			t.Fatalf("expected multi-chunk streaming (>=2 writes), got %d", spy.calls)
		}
		if !bytes.Equal(spy.buf.Bytes(), zkCT) {
			t.Fatalf("streamed ZK ciphertext mismatch: got %d bytes want %d", spy.buf.Len(), len(zkCT))
		}
		if !dbGoneDuringEveryWrite {
			t.Fatalf("burn-after-read DB row was NOT deleted atomically before byte 1")
		}
		if !blobAliveDuringAllWrites {
			t.Fatalf("ZK blob was prematurely deleted while download stream was still reading it")
		}
		if _, statErr := faulty.Stat(ctx, zkShare.ZKObjectKey); !errors.Is(statErr, storage.ErrNotFound) {
			t.Fatalf("expected ZK blob to be deleted immediately after stream completion, got err=%v", statErr)
		}
	})
}

type burnLeaseRenewTestHook struct {
	failRenew       atomic.Bool
	hangRenew       atomic.Bool
	observedTimeout atomic.Int64
}

func (h *burnLeaseRenewTestHook) DialHook(next redis.DialHook) redis.DialHook {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return next(ctx, network, addr)
	}
}

func (h *burnLeaseRenewTestHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		name := strings.ToLower(cmd.Name())
		if name == "evalsha" || name == "eval" {
			args := cmd.Args()
			if len(args) >= 2 {
				arg1, _ := args[1].(string)
				if arg1 == burnDownloadLeaseRenewScript.Hash() || strings.Contains(arg1, "PEXPIRE") {
					if dl, ok := ctx.Deadline(); ok {
						h.observedTimeout.Store(int64(time.Until(dl)))
					}
					if h.hangRenew.Load() {
						<-ctx.Done()
						cmd.SetErr(ctx.Err())
						return ctx.Err()
					}
					if h.failRenew.Load() {
						err := errors.New("simulated redis burn lease renewal failure")
						cmd.SetErr(err)
						return err
					}
				}
			}
		}
		return next(ctx, cmd)
	}
}

func (h *burnLeaseRenewTestHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		return next(ctx, cmds)
	}
}

func TestShareService_BurnLeasePreExpiryCancellationOnRenewalHangOrError(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name      string
		leaseTTL  time.Duration
		hangRenew bool
		maxObs    time.Duration
	}{
		{name: "renewal_error_pre_expiry", leaseTTL: 360 * time.Millisecond, hangRenew: false},
		{name: "hanging_renewal_rpc_clamped", leaseTTL: 360 * time.Millisecond, hangRenew: true, maxObs: 360 * time.Millisecond},
		// Short TTL where remaining budget < 50ms: verifies removal of the old 50ms callTimeout overshoot bug.
		{name: "short_ttl_no_50ms_overshoot", leaseTTL: 48 * time.Millisecond, hangRenew: true, maxObs: 45 * time.Millisecond},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mr := miniredis.RunT(t)
			rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
			t.Cleanup(func() { _ = rdb.Close() })

			hook := &burnLeaseRenewTestHook{}
			rdb.AddHook(hook)
			if tc.hangRenew {
				hook.hangRenew.Store(true)
			} else {
				hook.failRenew.Store(true)
			}

			svc := newShareServiceWithStores(nil, nil, nil, "burn-lease-fencing-secret")
			svc.SetRedisClient(rdb)
			svc.SetBurnDownloadLeaseTTL(tc.leaseTTL)

			start := time.Now()
			leaseCtx, release, err := svc.AcquireBurnDownloadLeaseWithContext(ctx, "tok-"+tc.name)
			if err != nil {
				t.Fatalf("AcquireBurnDownloadLeaseWithContext: %v", err)
			}
			defer release()

			select {
			case <-leaseCtx.Done():
			case <-time.After(2 * time.Second):
				t.Fatalf("leaseCtx did not cancel before leaseTTL (%v)", tc.leaseTTL)
			}
			elapsed := time.Since(start)
			if elapsed >= tc.leaseTTL {
				t.Fatalf("expected strict pre-expiry cancellation (< %v), got %v", tc.leaseTTL, elapsed)
			}
			cause := context.Cause(leaseCtx)
			if !errors.Is(cause, ErrBurnLeaseLost) || !errors.Is(cause, ErrShareBurnUnavailable) {
				t.Fatalf("context.Cause(leaseCtx) = %v, want ErrBurnLeaseLost (wrapping ErrShareBurnUnavailable)", cause)
			}
			if !errors.Is(leaseCtx.Err(), context.Canceled) {
				t.Fatalf("leaseCtx.Err() = %v, want context.Canceled", leaseCtx.Err())
			}
			if tc.hangRenew {
				obs := time.Duration(hook.observedTimeout.Load())
				if obs <= 0 || obs >= tc.maxObs {
					t.Fatalf("expected renewal RPC callTimeout strictly within (0, %v), got %v", tc.maxObs, obs)
				}
			}
		})
	}
}




