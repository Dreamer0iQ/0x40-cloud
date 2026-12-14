package services

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

type memShareStore struct {
	mu     sync.Mutex
	shares map[string]*models.SharedFile
	nextID uint
}

func newMemShareStore() *memShareStore {
	return &memShareStore{
		shares: make(map[string]*models.SharedFile),
		nextID: 1,
	}
}

func cloneShare(s *models.SharedFile) *models.SharedFile {
	cp := *s
	if s.FileID != nil {
		id := *s.FileID
		cp.FileID = &id
	}
	if s.Limit != nil {
		l := *s.Limit
		cp.Limit = &l
	}
	if s.ExpiresAt != nil {
		t := *s.ExpiresAt
		cp.ExpiresAt = &t
	}
	if s.File != nil {
		f := *s.File
		cp.File = &f
	}
	cp.HasPassword = cp.PasswordHash != ""
	return &cp
}

func (m *memShareStore) Create(share *models.SharedFile) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	share.ID = m.nextID
	m.nextID++
	if share.CreatedAt.IsZero() {
		share.CreatedAt = time.Now().UTC()
	}
	share.UpdatedAt = share.CreatedAt
	share.HasPassword = share.PasswordHash != ""
	m.shares[share.Token] = cloneShare(share)
	return nil
}

func (m *memShareStore) GetByToken(token string) (*models.SharedFile, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.shares[token]
	if !ok {
		return nil, gorm.ErrRecordNotFound
	}
	return cloneShare(s), nil
}

func (m *memShareStore) GetByUserID(userID uint) ([]models.SharedFile, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []models.SharedFile
	for _, s := range m.shares {
		if s.UserID == userID {
			out = append(out, *cloneShare(s))
		}
	}
	return out, nil
}

func (m *memShareStore) Delete(token string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.shares, token)
	return nil
}

func (m *memShareStore) TryIncrementDownloads(token string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.shares[token]
	if !ok {
		return false, nil
	}
	if s.ExpiresAt != nil && time.Now().After(*s.ExpiresAt) {
		return false, nil
	}
	if s.Limit != nil && s.Downloads >= *s.Limit {
		return false, nil
	}
	s.Downloads++
	return true, nil
}

func (m *memShareStore) DeleteIfBurnAfterRead(token string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.shares[token]; ok && s.BurnAfterRead {
		delete(m.shares, token)
	}
	return nil
}

func TestZKShareEndToEndUploadDownloadAndRevokeCleanup(t *testing.T) {
	ctx := context.Background()
	fileSvc, backend, _, fileRepo, _, _ := newTestFileServiceWithVersioning(t, 0)
	shareStore := newMemShareStore()
	shareSvc := newShareServiceWithStores(shareStore, fileRepo, fileSvc, "zk-share-jwt-secret")

	const userID uint = 42
	objectKey := "users/42/zk/" + uuid.New().String() + ".enc"

	// Multi-chunk plaintext (> 64 KiB) encrypted purely client-side with a fresh 256-bit #key= fragment.
	plaintext := make([]byte, 150*1024+13)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	ciphertext, keyB64, wantSHA, err := crypto.EncryptZKBytes(objectKey, plaintext)
	if err != nil {
		t.Fatalf("EncryptZKBytes: %v", err)
	}

	fh := makeMultipartFileHeader(t, "secret-notes.pdf.enc", ciphertext)
	share, err := shareSvc.CreateZKShare(
		ctx,
		userID,
		fh,
		"secret-notes.pdf",
		"application/pdf",
		int64(len(plaintext)),
		objectKey,
		models.CreateShareRequest{
			Password: "ZKPassword123!",
		},
	)
	if err != nil {
		t.Fatalf("CreateZKShare: %v", err)
	}

	if !share.IsZK || share.FileID != nil || share.ZKObjectKey != objectKey || share.ZKFileName != "secret-notes.pdf" || share.ZKSize != int64(len(plaintext)) {
		t.Fatalf("unexpected ZK share metadata: %+v", share)
	}
	if !share.AllowPreview {
		t.Fatalf("expected AllowPreview=true by default for non-burn ZK share")
	}
	mustObjectExists(t, backend, objectKey, true)

	// ShareListItem exposes IsZK & ZKObjectKey cleanly.
	item := share.ToListItem()
	if !item.IsZK || item.ZKObjectKey != objectKey || item.Name != "secret-notes.pdf" || item.Size != int64(len(plaintext)) {
		t.Fatalf("unexpected ShareListItem: %+v", item)
	}

	// Locked public info hides ZKObjectKey until unlocked.
	lockedInfo, err := shareSvc.GetPublicShareInfo(share.Token, false)
	if err != nil {
		t.Fatalf("GetPublicShareInfo(locked): %v", err)
	}
	if !lockedInfo.IsZK || !lockedInfo.Locked || lockedInfo.ZKObjectKey != "" || lockedInfo.Filename != "secret-notes.pdf" {
		t.Fatalf("unexpected locked ZK info: %+v", lockedInfo)
	}

	// Download blocked while locked.
	var blockedBuf bytes.Buffer
	if err := shareSvc.StreamPublicShare(ctx, share.Token, nil, false, nil, true, &blockedBuf); !errors.Is(err, ErrShareLocked) {
		t.Fatalf("expected ErrShareLocked while locked, got %v", err)
	}

	// Password verification works.
	if err := shareSvc.VerifySharePassword(share.Token, "wrong"); !errors.Is(err, ErrShareInvalidPassword) {
		t.Fatalf("expected ErrShareInvalidPassword, got %v", err)
	}
	if err := shareSvc.VerifySharePassword(share.Token, "ZKPassword123!"); err != nil {
		t.Fatalf("VerifySharePassword(valid): %v", err)
	}

	// Unlocked public info exposes is_zk, zk_object_key, filename, mime_type, size.
	info, err := shareSvc.GetPublicShareInfo(share.Token, true)
	if err != nil {
		t.Fatalf("GetPublicShareInfo(unlocked): %v", err)
	}
	if !info.IsZK || info.Locked || info.ZKObjectKey != objectKey || info.Filename != "secret-notes.pdf" || info.MimeType != "application/pdf" || info.Size != int64(len(plaintext)) {
		t.Fatalf("unexpected unlocked ZK info: %+v", info)
	}

	// Download streams untouched raw ciphertext that decrypts client-side with keyB64!
	var downloaded bytes.Buffer
	if err := shareSvc.StreamPublicShare(ctx, share.Token, nil, true, nil, true, &downloaded); err != nil {
		t.Fatalf("StreamPublicShare(download): %v", err)
	}
	if !bytes.Equal(downloaded.Bytes(), ciphertext) {
		t.Fatalf("downloaded ZK ciphertext differs from uploaded blob")
	}

	decrypted, gotSHA, err := crypto.DecryptZKBytes(keyB64, info.ZKObjectKey, downloaded.Bytes())
	if err != nil {
		t.Fatalf("DecryptZKBytes: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) || gotSHA != wantSHA {
		t.Fatalf("decrypted ZK plaintext mismatch")
	}

	// Preview also streams raw ciphertext when allow_preview=true.
	var previewBuf bytes.Buffer
	if err := shareSvc.StreamPublicShare(ctx, share.Token, nil, true, nil, false, &previewBuf); err != nil {
		t.Fatalf("StreamPublicShare(preview): %v", err)
	}
	if !bytes.Equal(previewBuf.Bytes(), ciphertext) {
		t.Fatalf("previewed ZK ciphertext differs from uploaded blob")
	}

	// Non-owner cannot revoke; owner revoke deletes BOTH share record AND stored ciphertext!
	if err := shareSvc.RevokeShare(999, share.Token); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("expected ErrAccessDenied for non-owner revoke, got %v", err)
	}
	if err := shareSvc.RevokeShare(userID, share.Token); err != nil {
		t.Fatalf("RevokeShare: %v", err)
	}
	mustObjectExists(t, backend, objectKey, false)
	if _, err := shareSvc.GetPublicShareInfo(share.Token, true); !errors.Is(err, ErrShareNotFound) {
		t.Fatalf("expected ErrShareNotFound after revoke, got %v", err)
	}
}

func TestZKShareBurnAfterReadDeletesShareAndBlob(t *testing.T) {
	ctx := context.Background()
	fileSvc, backend, _, fileRepo, _, _ := newTestFileServiceWithVersioning(t, 0)
	shareStore := newMemShareStore()
	shareSvc := newShareServiceWithStores(shareStore, fileRepo, fileSvc, "zk-burn-secret")

	const userID uint = 7
	objectKey := "users/7/zk/" + uuid.New().String() + ".enc"
	plaintext := []byte("top-secret burn-after-read zero-knowledge payload")
	ciphertext, keyB64, _, err := crypto.EncryptZKBytes(objectKey, plaintext)
	if err != nil {
		t.Fatalf("EncryptZKBytes: %v", err)
	}

	fh := makeMultipartFileHeader(t, "one-time.txt.enc", ciphertext)
	share, err := shareSvc.CreateZKShare(
		ctx,
		userID,
		fh,
		"one-time.txt",
		"text/plain",
		int64(len(plaintext)),
		objectKey,
		models.CreateShareRequest{
			BurnAfterRead: true,
		},
	)
	if err != nil {
		t.Fatalf("CreateZKShare(burn): %v", err)
	}
	if share.AllowPreview || share.Limit == nil || *share.Limit != 1 {
		t.Fatalf("burn-after-read must enforce limit=1 and allow_preview=false, got limit=%v preview=%v", share.Limit, share.AllowPreview)
	}
	mustObjectExists(t, backend, objectKey, true)

	// Preview must be forbidden for burn-after-read ZK shares.
	var prevBuf bytes.Buffer
	if err := shareSvc.StreamPublicShare(ctx, share.Token, nil, false, nil, false, &prevBuf); !errors.Is(err, ErrSharePreviewDisabled) {
		t.Fatalf("expected ErrSharePreviewDisabled on burn-after-read preview, got %v", err)
	}

	// First download succeeds, decrypts properly, and permanently burns both record & storage blob.
	var dlBuf bytes.Buffer
	if err := shareSvc.StreamPublicShare(ctx, share.Token, nil, false, nil, true, &dlBuf); err != nil {
		t.Fatalf("StreamPublicShare(burn download): %v", err)
	}
	dec, _, err := crypto.DecryptZKBytes(keyB64, share.ZKObjectKey, dlBuf.Bytes())
	if err != nil || !bytes.Equal(dec, plaintext) {
		t.Fatalf("failed to decrypt burned ZK share: err=%v", err)
	}

	// Both DB record and physical ciphertext must now be gone!
	mustObjectExists(t, backend, objectKey, false)
	if _, err := shareSvc.GetPublicShareInfo(share.Token, false); !errors.Is(err, ErrShareNotFound) {
		t.Fatalf("expected ErrShareNotFound after burn-after-read download, got %v", err)
	}
}

func TestZKShareValidationRejections(t *testing.T) {
	ctx := context.Background()
	fileSvc, _, _, fileRepo, _, _ := newTestFileServiceWithVersioning(t, 0)
	shareStore := newMemShareStore()
	shareSvc := newShareServiceWithStores(shareStore, fileRepo, fileSvc, "zk-validation-secret")

	const userID uint = 5
	validKey := "users/5/zk/" + uuid.New().String() + ".enc"
	plaintext := []byte("hello zero-knowledge world")
	validCT, _, _, err := crypto.EncryptZKBytes(validKey, plaintext)
	if err != nil {
		t.Fatalf("EncryptZKBytes: %v", err)
	}

	// 1. Cross-user, unscoped zk/, or traversal object_key must be rejected.
	for _, badKey := range []string{
		"zk/" + uuid.New().String() + ".enc",
		"users/6/zk/" + uuid.New().String() + ".enc",
		"users/5/" + uuid.New().String() + ".enc",
		"users/5/zk/../../evil.enc",
		"users/5/zk/not-a-uuid.enc",
	} {
		fh := makeMultipartFileHeader(t, "test.bin", validCT)
		if _, err := shareSvc.CreateZKShare(ctx, userID, fh, "test.bin", "application/octet-stream", int64(len(plaintext)), badKey, models.CreateShareRequest{}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("badKey=%q: expected ErrInvalidInput, got %v", badKey, err)
		}
	}

	// 2. Non-0X40V2 garbage payload must be rejected.
	badMagicFH := makeMultipartFileHeader(t, "garbage.bin", bytes.Repeat([]byte("X"), 256))
	if _, err := shareSvc.CreateZKShare(ctx, userID, badMagicFH, "garbage.bin", "application/octet-stream", 100, validKey, models.CreateShareRequest{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid 0X40V2 magic, got %v", err)
	}

	// 3. Truncated ciphertext must be rejected.
	truncatedFH := makeMultipartFileHeader(t, "trunc.bin", validCT[:len(validCT)-5])
	if _, err := shareSvc.CreateZKShare(ctx, userID, truncatedFH, "trunc.bin", "application/octet-stream", int64(len(plaintext)), validKey, models.CreateShareRequest{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for truncated ciphertext, got %v", err)
	}

	// 4. Mismatched plaintext_size must be rejected.
	mismatchFH := makeMultipartFileHeader(t, "mismatch.bin", validCT)
	if _, err := shareSvc.CreateZKShare(ctx, userID, mismatchFH, "mismatch.bin", "application/octet-stream", int64(len(plaintext))+10, validKey, models.CreateShareRequest{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for plaintext_size mismatch, got %v", err)
	}

	// 5. FlagCompressed on untrusted ZK upload must be rejected.
	compressedCT := append([]byte(nil), validCT...)
	compressedCT[14] = byte(crypto.FlagCompressed >> 8)
	compressedCT[15] = byte(crypto.FlagCompressed & 0xff)
	compressedFH := makeMultipartFileHeader(t, "comp.bin", compressedCT)
	if _, err := shareSvc.CreateZKShare(ctx, userID, compressedFH, "comp.bin", "application/octet-stream", int64(len(plaintext)), validKey, models.CreateShareRequest{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for FlagCompressed on ZK upload, got %v", err)
	}

	// 6. Non-DefaultChunkSize (e.g., 4096) on untrusted ZK upload must be rejected.
	smallChunkCT := append([]byte(nil), validCT...)
	smallChunkCT[10] = 0
	smallChunkCT[11] = 0
	smallChunkCT[12] = 0x10
	smallChunkCT[13] = 0x00 // 4096 != 65536
	smallChunkFH := makeMultipartFileHeader(t, "smallchunk.bin", smallChunkCT)
	if _, err := shareSvc.CreateZKShare(ctx, userID, smallChunkFH, "smallchunk.bin", "application/octet-stream", int64(len(plaintext)), validKey, models.CreateShareRequest{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for non-DefaultChunkSize on ZK upload, got %v", err)
	}

	// 7. Share access cookie verification enforces expiry and domain separation.
	validCookie := shareSvc.SignShareAccess("tok1")
	if !shareSvc.VerifyShareAccess("tok1", validCookie) {
		t.Fatalf("expected valid share access cookie to verify")
	}
	expiredCookie := shareSvc.signShareAccessAt("tok1", time.Now().UTC().Add(-time.Minute).Unix())
	if shareSvc.VerifyShareAccess("tok1", expiredCookie) {
		t.Fatalf("expected expired share access cookie to be rejected")
	}
}
