package services

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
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

func TestShareService_BurnAfterReadIgnoresRangeAndMidStreamFailurePreservesShare(t *testing.T) {
	ctx := context.Background()
	db, faulty, _, shareSvc, user := setupTestShareEnv(t, "share-burn-p0-secret")
	shareRepo := repositories.NewSharedFileRepository(db)

	zkPlain := bytes.Repeat([]byte("zero-knowledge-burn-after-read-payload-"), 64) // ~2.5 KiB
	zkObjKey := "users/1/zk/" + uuid.New().String() + ".enc"
	zkCT, _, _, err := crypto.EncryptZKBytes(zkObjKey, zkPlain)
	if err != nil {
		t.Fatalf("EncryptZKBytes: %v", err)
	}
	zkFH := makeMultipartFileHeader(t, "burn-zk.bin", zkCT)
	zkShare, err := shareSvc.CreateZKShare(ctx, user.ID, zkFH, "burn-zk.bin", "application/octet-stream", int64(len(zkPlain)), zkObjKey, models.CreateShareRequest{
		BurnAfterRead: true,
	})
	if err != nil {
		t.Fatalf("CreateZKShare(burn): %v", err)
	}

	// 1. Mid-stream write failure MUST NOT burn the share, consume its download slot,
	// or delete the ZK ciphertext blob so the user can retry cleanly.
	failW := &failingMidStreamWriter{limit: 32}
	err = shareSvc.StreamPublicShare(ctx, zkShare.Token, nil, true, &utils.ByteRange{Start: 0, End: 63}, true, failW)
	if err == nil {
		t.Fatalf("expected StreamPublicShare to return mid-stream writer error")
	}
	stillThere, err := shareRepo.GetByToken(zkShare.Token)
	if err != nil || stillThere == nil || stillThere.Downloads != 0 {
		t.Fatalf("mid-stream write failure damaged burn-after-read share: share=%+v err=%v", stillThere, err)
	}
	if _, statErr := faulty.Stat(ctx, zkShare.ZKObjectKey); statErr != nil {
		t.Fatalf("mid-stream write failure deleted ZK ciphertext blob: %v", statErr)
	}

	// 2. Concurrent burn-after-read download lease rejects overlapping callers and releases cleanly.
	release, err := shareSvc.AcquireBurnDownloadLease(ctx, zkShare.Token)
	if err != nil {
		t.Fatalf("AcquireBurnDownloadLease(#1): %v", err)
	}
	if _, err := shareSvc.AcquireBurnDownloadLease(ctx, zkShare.Token); !errors.Is(err, ErrShareBurnInProgress) {
		t.Fatalf("expected ErrShareBurnInProgress while lease held, got %v", err)
	}
	release()

	// 3. Passing a partial ByteRange on a Burn-After-Read share MUST be completely ignored
	// (full body streamed), and only AFTER full write succeeds is the share burned & ZK blob deleted!
	var out bytes.Buffer
	if err := shareSvc.StreamPublicShare(ctx, zkShare.Token, nil, true, &utils.ByteRange{Start: 0, End: 63}, true, &out); err != nil {
		t.Fatalf("StreamPublicShare(retry with partial range): %v", err)
	}
	if !bytes.Equal(out.Bytes(), zkCT) {
		t.Fatalf("expected full %d-byte ZK ciphertext despite partial byteRange, got %d bytes", len(zkCT), out.Len())
	}
	if _, err := shareRepo.GetByToken(zkShare.Token); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("expected burn-after-read share to be burned after successful full-body stream, got err=%v", err)
	}
	if _, statErr := faulty.Stat(ctx, zkShare.ZKObjectKey); !errors.Is(statErr, storage.ErrNotFound) {
		t.Fatalf("expected ZK ciphertext blob to be deleted after successful burn, got %v", statErr)
	}
}

