package services

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

type mockQuotaProvider struct {
	userLimit     int64
	maxUploadSize int64
}

func (m *mockQuotaProvider) GetUserStorageLimit(uint) int64 { return m.userLimit }
func (m *mockQuotaProvider) GetMaxUploadSize() int64        { return m.maxUploadSize }

type memDropBoxStore struct {
	mu     sync.Mutex
	boxes  map[string]*models.DropBox
	nextID uint
}

func newMemDropBoxStore() *memDropBoxStore {
	return &memDropBoxStore{
		boxes:  make(map[string]*models.DropBox),
		nextID: 1,
	}
}

func cloneBox(b *models.DropBox) *models.DropBox {
	cp := *b
	if b.MaxFiles != nil {
		v := *b.MaxFiles
		cp.MaxFiles = &v
	}
	if b.ExpiresAt != nil {
		t := *b.ExpiresAt
		cp.ExpiresAt = &t
	}
	cp.HasPassword = cp.PasswordHash != ""
	// Match GORM gorm:"-" behavior: transient fields are not loaded from DB.
	cp.IsPQEncrypted = false
	cp.PQFingerprint = ""
	return &cp
}

func (m *memDropBoxStore) Create(box *models.DropBox) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	box.ID = m.nextID
	m.nextID++
	if box.CreatedAt.IsZero() {
		box.CreatedAt = time.Now()
	}
	box.UpdatedAt = box.CreatedAt
	box.HasPassword = box.PasswordHash != ""
	m.boxes[box.Token] = cloneBox(box)
	return nil
}

func (m *memDropBoxStore) GetByToken(token string) (*models.DropBox, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.boxes[token]
	if !ok {
		return nil, gorm.ErrRecordNotFound
	}
	return cloneBox(b), nil
}

func (m *memDropBoxStore) GetByUserID(userID uint) ([]models.DropBox, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []models.DropBox
	for _, b := range m.boxes {
		if b.UserID == userID {
			out = append(out, *cloneBox(b))
		}
	}
	return out, nil
}

func (m *memDropBoxStore) Update(box *models.DropBox) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.boxes[box.Token]; !ok {
		return gorm.ErrRecordNotFound
	}
	box.UpdatedAt = time.Now()
	box.HasPassword = box.PasswordHash != ""
	m.boxes[box.Token] = cloneBox(box)
	return nil
}

func (m *memDropBoxStore) Delete(token string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.boxes, token)
	return nil
}

func (m *memDropBoxStore) TryReserveUpload(token string, fileSize int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.boxes[token]
	if !ok || !b.IsActive {
		return false, nil
	}
	if b.ExpiresAt != nil && time.Now().After(*b.ExpiresAt) {
		return false, nil
	}
	if b.MaxFiles != nil && b.UploadCount >= *b.MaxFiles {
		return false, nil
	}
	if b.MaxTotalSize > 0 && b.TotalUploadedBytes+fileSize > b.MaxTotalSize {
		return false, nil
	}
	b.UploadCount++
	b.TotalUploadedBytes += fileSize
	return true, nil
}

func (m *memDropBoxStore) ReleaseUploadReservation(token string, fileSize int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.boxes[token]
	if !ok {
		return nil
	}
	if b.UploadCount > 0 {
		b.UploadCount--
	}
	if b.TotalUploadedBytes >= fileSize {
		b.TotalUploadedBytes -= fileSize
	} else {
		b.TotalUploadedBytes = 0
	}
	return nil
}

type mockDropBoxUploader struct {
	mu               sync.Mutex
	createdFolders   []string
	lastUserID       uint
	lastFilename     string
	lastVirtualPath  string
	lastUsedPQ       bool
	lastPQPub        *crypto.HybridPublicKey
	regularCallCount int
	pqCallCount      int
	uploadErr        error
}

func (u *mockDropBoxUploader) CreateFolder(userID uint, virtualPath, folderName string) (*models.File, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.createdFolders = append(u.createdFolders, joinDirPath(virtualPath, folderName))
	return &models.File{ID: uuid.New(), UserID: userID, VirtualPath: virtualPath, OriginalName: folderName, MimeType: "inode/directory"}, nil
}

func (u *mockDropBoxUploader) UploadDropBoxFileWithPath(_ context.Context, userID uint, fh *multipart.FileHeader, virtualPath, _ string) (*models.File, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.lastUserID = userID
	u.lastFilename = fh.Filename
	u.lastVirtualPath = virtualPath
	u.lastUsedPQ = false
	u.lastPQPub = nil
	u.regularCallCount++
	if u.uploadErr != nil {
		return nil, u.uploadErr
	}
	return &models.File{
		ID:           uuid.New(),
		UserID:       userID,
		OriginalName: fh.Filename,
		VirtualPath:  virtualPath,
		MimeType:     "application/pdf",
		Size:         fh.Size,
		CreatedAt:    time.Now(),
	}, nil
}

func (u *mockDropBoxUploader) UploadPQFileWithPath(_ context.Context, userID uint, fh *multipart.FileHeader, virtualPath, _ string, recipientPub *crypto.HybridPublicKey) (*models.File, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.lastUserID = userID
	u.lastFilename = fh.Filename
	u.lastVirtualPath = virtualPath
	u.lastUsedPQ = true
	u.lastPQPub = recipientPub
	u.pqCallCount++
	if u.uploadErr != nil {
		return nil, u.uploadErr
	}
	return &models.File{
		ID:               uuid.New(),
		UserID:           userID,
		OriginalName:     fh.Filename,
		VirtualPath:      virtualPath,
		MimeType:         "application/pdf",
		Size:             fh.Size,
		IsE2EE:           true,
		PQKeyFingerprint: recipientPub.Fingerprint(),
		CreatedAt:        time.Now(),
	}, nil
}

func makeMultipartFileHeader(t *testing.T, filename string, content []byte) *multipart.FileHeader {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("file", filename)
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	if _, err := part.Write(content); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/upload", &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	if err := req.ParseMultipartForm(10 << 20); err != nil {
		t.Fatalf("ParseMultipartForm: %v", err)
	}
	_, hdr, err := req.FormFile("file")
	if err != nil {
		t.Fatalf("FormFile: %v", err)
	}
	return hdr
}

func TestDropBoxHMACAccessCookie(t *testing.T) {
	svc := NewDropBoxService(newMemDropBoxStore(), nil, nil, "super-secret-jwt-key-for-testing")
	otherSvc := NewDropBoxService(newMemDropBoxStore(), nil, nil, "different-secret-key")
	shareSvc := NewShareService(nil, nil, nil, "super-secret-jwt-key-for-testing")

	token := "abcdef0123456789abcdef0123456789"
	sig := svc.SignDropBoxAccess(token)
	if sig == "" {
		t.Fatalf("expected non-empty HMAC signature")
	}

	if !svc.VerifyDropBoxAccess(token, sig) {
		t.Fatalf("expected valid HMAC signature to verify")
	}
	if svc.VerifyDropBoxAccess("other-token", sig) {
		t.Fatalf("expected signature for another token to fail")
	}
	if svc.VerifyDropBoxAccess(token, sig+"00") {
		t.Fatalf("expected tampered signature to fail")
	}
	if svc.VerifyDropBoxAccess("", sig) || svc.VerifyDropBoxAccess(token, "") {
		t.Fatalf("expected empty token or cookie value to fail")
	}
	if otherSvc.VerifyDropBoxAccess(token, sig) {
		t.Fatalf("expected signature with different secret to fail")
	}

	// Domain separation: share access cookie MUST NOT unlock drop-box with identical token & secret.
	shareSig := shareSvc.SignShareAccess(token)
	if svc.VerifyDropBoxAccess(token, shareSig) {
		t.Fatalf("expected domain-separated share-access HMAC to be rejected by dropbox verifier")
	}
}

func TestBurnAfterReadShareConfigEnforcement(t *testing.T) {
	allowTrue := true
	allowFalse := false
	limitFive := 5
	limitZero := 0
	limitNeg := -2

	t.Run("burn_after_read forces limit=1 and allow_preview=false", func(t *testing.T) {
		limit, allowPreview, err := resolveShareOptions(&limitFive, &allowTrue, true)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if limit == nil || *limit != 1 {
			t.Fatalf("expected forced limit=1, got %v", limit)
		}
		if allowPreview {
			t.Fatalf("expected forced allow_preview=false")
		}
	})

	t.Run("burn_after_read overrides nil limit and default preview", func(t *testing.T) {
		limit, allowPreview, err := resolveShareOptions(nil, nil, true)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if limit == nil || *limit != 1 {
			t.Fatalf("expected forced limit=1, got %v", limit)
		}
		if allowPreview {
			t.Fatalf("expected forced allow_preview=false")
		}
	})

	t.Run("normal share preserves custom limit and preview setting", func(t *testing.T) {
		limit, allowPreview, err := resolveShareOptions(&limitFive, &allowFalse, false)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if limit == nil || *limit != 5 {
			t.Fatalf("expected limit=5, got %v", limit)
		}
		if allowPreview {
			t.Fatalf("expected allow_preview=false")
		}
	})

	t.Run("normal share defaults allow_preview=true and rejects non-positive limits", func(t *testing.T) {
		limit, allowPreview, err := resolveShareOptions(nil, nil, false)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if limit != nil || !allowPreview {
			t.Fatalf("expected nil limit and allow_preview=true, got limit=%v allowPreview=%v", limit, allowPreview)
		}

		if _, _, err := resolveShareOptions(&limitZero, nil, false); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for limit=0, got %v", err)
		}
		if _, _, err := resolveShareOptions(&limitNeg, nil, false); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for limit=-2, got %v", err)
		}
	})
}

func TestFormatDropBoxFilenameAndSenderSanitization(t *testing.T) {
	t.Run("plain filename without sender", func(t *testing.T) {
		got, err := FormatDropBoxFilename("signed-contract.pdf", "")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "signed-contract.pdf" {
			t.Fatalf("got %q, want %q", got, "signed-contract.pdf")
		}
	})

	t.Run("sender prefix sanitized cleanly", func(t *testing.T) {
		got, err := FormatDropBoxFilename("invoice.pdf", "  Alice / Bob\\Corp:\x00\n<Inc>  ")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if strings.ContainsAny(got, "/\\\x00\n<>:") {
			t.Fatalf("sanitized name still contains dangerous characters: %q", got)
		}
		if got != "Alice  BobCorpInc - invoice.pdf" {
			t.Fatalf("got %q, want %q", got, "Alice  BobCorpInc - invoice.pdf")
		}
	})

	t.Run("sender consisting only of traversal/separators ignored safely", func(t *testing.T) {
		for _, bad := range []string{"///", "..", ".", "\x00\r\n", `\\`} {
			got, err := FormatDropBoxFilename("doc.txt", bad)
			if err != nil {
				t.Fatalf("sender=%q unexpected error: %v", bad, err)
			}
			if got != "doc.txt" {
				t.Fatalf("sender=%q got %q, want %q", bad, got, "doc.txt")
			}
		}
	})

	t.Run("sender truncated to 40 runes", func(t *testing.T) {
		longSender := strings.Repeat("A", 80)
		cleanSender := SanitizeDropBoxSender(longSender)
		if utf8.RuneCountInString(cleanSender) != 40 {
			t.Fatalf("expected 40 runes, got %d", utf8.RuneCountInString(cleanSender))
		}
	})

	t.Run("combined sender + filename truncated to 200 runes preserving extension", func(t *testing.T) {
		longFile := strings.Repeat("x", 190) + ".pdf"
		got, err := FormatDropBoxFilename(longFile, "Acme Client")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if utf8.RuneCountInString(got) > 200 {
			t.Fatalf("expected <= 200 runes, got %d", utf8.RuneCountInString(got))
		}
		if !strings.HasSuffix(got, ".pdf") {
			t.Fatalf("expected .pdf extension preserved, got %q", got)
		}
	})

	t.Run("dangerous filename rejected", func(t *testing.T) {
		for _, bad := range []string{"", ".", "..", "../etc/passwd", "a/b.txt", "a\\b.txt", "bad\x00.txt"} {
			if _, err := FormatDropBoxFilename(bad, "Alice"); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("filename=%q expected ErrInvalidInput, got %v", bad, err)
			}
		}
	})
}

func TestDropBoxCreateValidationAndLifecycle(t *testing.T) {
	store := newMemDropBoxStore()
	uploader := &mockDropBoxUploader{}
	quota := &mockQuotaProvider{maxUploadSize: 50 * 1024 * 1024} // 50 MiB global cap
	svc := NewDropBoxService(store, uploader, quota, "test-secret")

	t.Run("rejects invalid inputs", func(t *testing.T) {
		badMaxFiles := 0
		negSize := int64(-10)

		cases := []models.CreateDropBoxRequest{
			{Title: "   ", FolderPath: "/"},
			{Title: strings.Repeat("t", 121), FolderPath: "/"},
			{Title: "Valid", Description: strings.Repeat("d", 501), FolderPath: "/"},
			{Title: "Valid", FolderPath: "/../../etc"},
			{Title: "Valid", FolderPath: "/", MaxFiles: &badMaxFiles},
			{Title: "Valid", FolderPath: "/", MaxFileSize: &negSize},
			{Title: "Valid", FolderPath: "/", MaxTotalSize: &negSize},
		}
		for i, tc := range cases {
			if _, err := svc.CreateDropBox(1, tc); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("case %d: expected ErrInvalidInput, got %v", i, err)
			}
		}
	})

	t.Run("creates dropbox with sanitized path, clamped size, Argon2id hash, and folder creation", func(t *testing.T) {
		reqSize := int64(200 * 1024 * 1024) // 200 MiB -> should clamp to 50 MiB global cap
		maxFiles := 2
		box, err := svc.CreateDropBox(7, models.CreateDropBoxRequest{
			Title:       "Client Docs",
			Description: "Upload signed PDFs",
			FolderPath:  "/Clients/Acme",
			Password:    "S3cretPass!",
			MaxFileSize: &reqSize,
			MaxFiles:    &maxFiles,
		})
		if err != nil {
			t.Fatalf("CreateDropBox failed: %v", err)
		}
		if len(box.Token) != 64 {
			t.Fatalf("expected 64-char hex token, got len=%d", len(box.Token))
		}
		if box.FolderPath != "/Clients/Acme/" {
			t.Fatalf("expected normalized folder_path /Clients/Acme/, got %q", box.FolderPath)
		}
		if box.MaxFileSize != 50*1024*1024 {
			t.Fatalf("expected MaxFileSize clamped to 50 MiB, got %d", box.MaxFileSize)
		}
		if box.MaxTotalSize != models.DefaultDropBoxMaxTotalSize {
			t.Fatalf("expected default MaxTotalSize 1 GiB, got %d", box.MaxTotalSize)
		}
		if !box.HasPassword || !box.IsActive {
			t.Fatalf("expected HasPassword=true and IsActive=true")
		}
		if !strings.HasPrefix(box.PasswordHash, "$argon2id$v=19$m=65536,t=3,p=1$") {
			t.Fatalf("expected Argon2id PHC hash prefix, got %q", box.PasswordHash)
		}
		if len(uploader.createdFolders) != 2 || uploader.createdFolders[0] != "/Clients/" || uploader.createdFolders[1] != "/Clients/Acme/" {
			t.Fatalf("expected nested folders created, got %v", uploader.createdFolders)
		}

		// Public info when locked must NOT leak title, description, quotas, folder_path, or password_hash (SEC-38)
		pubInfo, err := svc.GetPublicDropBoxInfo(box.Token, false)
		if err != nil {
			t.Fatalf("GetPublicDropBoxInfo: %v", err)
		}
		if !pubInfo.Locked || !pubInfo.HasPassword || pubInfo.Title != "" || pubInfo.Description != "" || pubInfo.RemainingBytes != 0 || pubInfo.MaxTotalSize != 0 || pubInfo.MaxFileSize != 0 || pubInfo.UploadCount != 0 {
			t.Fatalf("locked public info leaked metadata: %+v", pubInfo)
		}
		rawJSON, err := json.Marshal(pubInfo)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		if strings.Contains(string(rawJSON), "Clients") || strings.Contains(string(rawJSON), "folder_path") || strings.Contains(string(rawJSON), "password_hash") || strings.Contains(string(rawJSON), "Client Deliverables") {
			t.Fatalf("public info leaked sensitive fields: %s", string(rawJSON))
		}
		unlockedInfo, err := svc.GetPublicDropBoxInfo(box.Token, true)
		if err != nil {
			t.Fatalf("GetPublicDropBoxInfo(unlocked): %v", err)
		}
		if unlockedInfo.Locked || !unlockedInfo.HasPassword || unlockedInfo.RemainingBytes != box.MaxTotalSize || unlockedInfo.Title != box.Title {
			t.Fatalf("unexpected unlocked public info: %+v", unlockedInfo)
		}

		// Password verification
		if err := svc.VerifyDropBoxPassword(box.Token, "wrong"); !errors.Is(err, ErrDropBoxInvalidPassword) {
			t.Fatalf("expected ErrDropBoxInvalidPassword, got %v", err)
		}
		if err := svc.VerifyDropBoxPassword(box.Token, "S3cretPass!"); err != nil {
			t.Fatalf("expected valid password to pass, got %v", err)
		}

		// Upload rejected while locked
		fh := makeMultipartFileHeader(t, "contract.pdf", []byte("%PDF-1.4 hello"))
		if _, err := svc.UploadToDropBox(context.Background(), box.Token, false, fh, "Alice"); !errors.Is(err, ErrDropBoxLocked) {
			t.Fatalf("expected ErrDropBoxLocked when locked, got %v", err)
		}

		// Upload succeeds when unlocked and prefixes sender
		receipt, err := svc.UploadToDropBox(context.Background(), box.Token, true, fh, "Alice")
		if err != nil {
			t.Fatalf("UploadToDropBox failed: %v", err)
		}
		if receipt.OriginalName != "Alice - contract.pdf" {
			t.Fatalf("expected receipt original_name 'Alice - contract.pdf', got %q", receipt.OriginalName)
		}
		if uploader.lastUserID != 7 || uploader.lastVirtualPath != "/Clients/Acme/" {
			t.Fatalf("upload targeted wrong owner/folder: user=%d path=%q", uploader.lastUserID, uploader.lastVirtualPath)
		}

		// Upload failure rolls back reservation cleanly
		uploader.uploadErr = ErrQuotaExceeded
		fh2 := makeMultipartFileHeader(t, "second.pdf", []byte("%PDF-1.4 second"))
		if _, err := svc.UploadToDropBox(context.Background(), box.Token, true, fh2, ""); !errors.Is(err, ErrQuotaExceeded) {
			t.Fatalf("expected ErrQuotaExceeded, got %v", err)
		}
		stored, _ := store.GetByToken(box.Token)
		if stored.UploadCount != 1 || stored.TotalUploadedBytes != dropBoxBilledBytes(fh.Size) {
			t.Fatalf("reservation was not rolled back after failure: count=%d bytes=%d want=%d", stored.UploadCount, stored.TotalUploadedBytes, dropBoxBilledBytes(fh.Size))
		}

		// Upload 2nd file fills max_files=2 -> subsequent GetPublicDropBoxInfo returns ErrDropBoxLimitReached
		uploader.uploadErr = nil
		if _, err := svc.UploadToDropBox(context.Background(), box.Token, true, fh2, ""); err != nil {
			t.Fatalf("2nd UploadToDropBox failed: %v", err)
		}
		if _, err := svc.GetPublicDropBoxInfo(box.Token, true); !errors.Is(err, ErrDropBoxLimitReached) {
			t.Fatalf("expected ErrDropBoxLimitReached after 2/2 uploads, got %v", err)
		}

		// Owner isolation on toggle & delete
		if _, err := svc.ToggleDropBox(999, box.Token); !errors.Is(err, ErrAccessDenied) {
			t.Fatalf("expected ErrAccessDenied for non-owner toggle, got %v", err)
		}
		toggled, err := svc.ToggleDropBox(7, box.Token)
		if err != nil || toggled.IsActive {
			t.Fatalf("expected box paused after toggle, got active=%v err=%v", toggled != nil && toggled.IsActive, err)
		}
		if _, err := svc.GetPublicDropBoxInfo(box.Token, true); !errors.Is(err, ErrDropBoxInactive) {
			t.Fatalf("expected ErrDropBoxInactive when paused, got %v", err)
		}
		if err := svc.DeleteDropBox(999, box.Token); !errors.Is(err, ErrAccessDenied) {
			t.Fatalf("expected ErrAccessDenied for non-owner delete, got %v", err)
		}
		if err := svc.DeleteDropBox(7, box.Token); err != nil {
			t.Fatalf("DeleteDropBox failed: %v", err)
		}
		if _, err := svc.GetPublicDropBoxInfo(box.Token, true); !errors.Is(err, ErrDropBoxNotFound) {
			t.Fatalf("expected ErrDropBoxNotFound after delete, got %v", err)
		}
	})

	t.Run("expired dropbox returns ErrDropBoxExpired", func(t *testing.T) {
		past := time.Now().Add(-1 * time.Hour)
		box, err := svc.CreateDropBox(1, models.CreateDropBoxRequest{
			Title:      "Expired Drop",
			FolderPath: "/",
			ExpiresAt:  &past,
		})
		if err != nil {
			t.Fatalf("CreateDropBox: %v", err)
		}
		if _, err := svc.GetPublicDropBoxInfo(box.Token, false); !errors.Is(err, ErrDropBoxExpired) {
			t.Fatalf("expected ErrDropBoxExpired, got %v", err)
		}
	})

	t.Run("enforces max_file_size and remaining max_total_size", func(t *testing.T) {
		maxFile := int64(10 * 1024)
		maxTotal := int64(15 * 1024)
		box, err := svc.CreateDropBox(2, models.CreateDropBoxRequest{
			Title:        "Tight Quota Drop",
			FolderPath:   "/",
			MaxFileSize:  &maxFile,
			MaxTotalSize: &maxTotal,
		})
		if err != nil {
			t.Fatalf("CreateDropBox: %v", err)
		}

		// File exceeding max_file_size (12 KiB > 10 KiB)
		tooBig := makeMultipartFileHeader(t, "big.bin", bytes.Repeat([]byte("a"), 12*1024))
		if _, err := svc.UploadToDropBox(context.Background(), box.Token, false, tooBig, ""); !errors.Is(err, ErrFileTooLarge) {
			t.Fatalf("expected ErrFileTooLarge for >max_file_size, got %v", err)
		}

		// First upload of 8 KiB succeeds (remaining = 7 KiB)
		okFile := makeMultipartFileHeader(t, "ok.bin", bytes.Repeat([]byte("b"), 8*1024))
		if _, err := svc.UploadToDropBox(context.Background(), box.Token, false, okFile, ""); err != nil {
			t.Fatalf("expected 8 KiB upload to succeed, got %v", err)
		}

		// Second upload of 9 KiB fits max_file_size (<=10 KiB) but exceeds remaining max_total_size (8+9=17 > 15 KiB)
		exceedsRemaining := makeMultipartFileHeader(t, "nine.bin", bytes.Repeat([]byte("c"), 9*1024))
		if _, err := svc.UploadToDropBox(context.Background(), box.Token, false, exceedsRemaining, ""); !errors.Is(err, ErrFileTooLarge) {
			t.Fatalf("expected ErrFileTooLarge when exceeding remaining capacity, got %v", err)
		}

		// Smaller upload of 7 KiB still fits exactly (8+7=15 KiB)
		exactFit := makeMultipartFileHeader(t, "seven.bin", bytes.Repeat([]byte("d"), 7*1024))
		if _, err := svc.UploadToDropBox(context.Background(), box.Token, false, exactFit, ""); err != nil {
			t.Fatalf("expected 7 KiB upload to succeed, got %v", err)
		}
		if _, err := svc.GetPublicDropBoxInfo(box.Token, false); !errors.Is(err, ErrDropBoxLimitReached) {
			t.Fatalf("expected ErrDropBoxLimitReached once full, got %v", err)
		}
	})

	t.Run("atomic max_files=1 allows only one concurrent uploader", func(t *testing.T) {
		one := 1
		box, err := svc.CreateDropBox(3, models.CreateDropBoxRequest{
			Title:      "Single Slot Drop",
			FolderPath: "/",
			MaxFiles:   &one,
		})
		if err != nil {
			t.Fatalf("CreateDropBox: %v", err)
		}

		const workers = 8
		var wg sync.WaitGroup
		var mu sync.Mutex
		successes := 0

		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				fh := makeMultipartFileHeader(t, "race.txt", []byte("hello"))
				if _, err := svc.UploadToDropBox(context.Background(), box.Token, false, fh, "Tester"); err == nil {
					mu.Lock()
					successes++
					mu.Unlock()
				}
			}()
		}
		wg.Wait()

		if successes != 1 {
			t.Fatalf("expected exactly 1 concurrent upload to succeed for max_files=1, got %d", successes)
		}
	})

	t.Run("legacy bcrypt-hashed dropbox unlocks cleanly and rejects >1024B passwords on create", func(t *testing.T) {
		legacyHash, err := bcrypt.GenerateFromPassword([]byte("LegacySecret!"), bcrypt.MinCost)
		if err != nil {
			t.Fatalf("bcrypt.GenerateFromPassword: %v", err)
		}
		legacyBox := &models.DropBox{
			Token:        "legacy-bcrypt-dropbox-token-0123456789",
			UserID:       42,
			Title:        "Legacy Drop",
			FolderPath:   "/",
			PasswordHash: string(legacyHash),
			MaxFileSize:  models.DefaultDropBoxMaxFileSize,
			MaxTotalSize: models.DefaultDropBoxMaxTotalSize,
			IsActive:     true,
		}
		if err := store.Create(legacyBox); err != nil {
			t.Fatalf("store.Create: %v", err)
		}

		if err := svc.VerifyDropBoxPassword(legacyBox.Token, "wrong-password"); !errors.Is(err, ErrDropBoxInvalidPassword) {
			t.Fatalf("expected ErrDropBoxInvalidPassword for wrong legacy password, got %v", err)
		}
		if err := svc.VerifyDropBoxPassword(legacyBox.Token, "LegacySecret!"); err != nil {
			t.Fatalf("expected legacy bcrypt drop-box to unlock cleanly, got %v", err)
		}

		if _, err := svc.CreateDropBox(42, models.CreateDropBoxRequest{
			Title:      "Too Long Pass",
			FolderPath: "/",
			Password:   strings.Repeat("x", crypto.MaxPasswordBytes+1),
		}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for password > %d bytes, got %v", crypto.MaxPasswordBytes, err)
		}
	})

	t.Run("PQ Drop-Box creation, invalid key rejection, public info, and upload dispatch", func(t *testing.T) {
		// Reject malformed PQ public keys
		for _, badKey := range []string{
			"not-a-pq-key",
			"0x40_pqpub_invalid!base64",
			"0x40_pqpub_AAAA",
			"0x40_pqsec_AAAA",
		} {
			if _, err := svc.CreateDropBox(9, models.CreateDropBoxRequest{
				Title:       "Bad PQ Drop",
				FolderPath:  "/PQ",
				PQPublicKey: badKey,
			}); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("badKey=%q: expected ErrInvalidInput, got %v", badKey, err)
			}
		}

		priv, pub, err := crypto.GenerateHybridKeypair()
		if err != nil {
			t.Fatalf("GenerateHybridKeypair: %v", err)
		}
		defer priv.Zeroize()

		pqUploader := &mockDropBoxUploader{}
		pqSvc := NewDropBoxService(newMemDropBoxStore(), pqUploader, quota, "pq-test-secret")

		// Whitespace around key must be trimmed and stored canonically.
		box, err := pqSvc.CreateDropBox(9, models.CreateDropBoxRequest{
			Title:       "Quantum Safe Intake",
			Description: "Offline PQ encrypted uploads",
			FolderPath:  "/Intake/PQ",
			PQPublicKey: "  " + pub.String() + "\n",
		})
		if err != nil {
			t.Fatalf("CreateDropBox(PQ) failed: %v", err)
		}
		if box.PQPublicKey != pub.String() {
			t.Fatalf("expected canonical PQPublicKey, got %q", box.PQPublicKey)
		}
		if !box.IsPQEncrypted || box.PQFingerprint != pub.Fingerprint() {
			t.Fatalf("expected IsPQEncrypted=true and fingerprint=%q, got encrypted=%v fp=%q", pub.Fingerprint(), box.IsPQEncrypted, box.PQFingerprint)
		}

		// ListUserDropBoxes populates IsPQEncrypted and PQFingerprint from stored PQPublicKey.
		listed, err := pqSvc.ListUserDropBoxes(9)
		if err != nil || len(listed) != 1 {
			t.Fatalf("ListUserDropBoxes: len=%d err=%v", len(listed), err)
		}
		if !listed[0].IsPQEncrypted || listed[0].PQFingerprint != pub.Fingerprint() {
			t.Fatalf("ListUserDropBoxes missing PQ metadata: %+v", listed[0])
		}

		// ToggleDropBox populates PQ metadata (toggle off, then back on).
		toggled, err := pqSvc.ToggleDropBox(9, box.Token)
		if err != nil || toggled.IsActive || !toggled.IsPQEncrypted || toggled.PQFingerprint != pub.Fingerprint() {
			t.Fatalf("ToggleDropBox(off) unexpected result: %+v err=%v", toggled, err)
		}
		toggled, err = pqSvc.ToggleDropBox(9, box.Token)
		if err != nil || !toggled.IsActive || !toggled.IsPQEncrypted || toggled.PQFingerprint != pub.Fingerprint() {
			t.Fatalf("ToggleDropBox(on) unexpected result: %+v err=%v", toggled, err)
		}

		// GetPublicDropBoxInfo exposes IsPQEncrypted, PQPublicKey & PQFingerprint without leaking folder path.
		pubInfo, err := pqSvc.GetPublicDropBoxInfo(box.Token, false)
		if err != nil {
			t.Fatalf("GetPublicDropBoxInfo: %v", err)
		}
		if !pubInfo.IsPQEncrypted || pubInfo.PQFingerprint != pub.Fingerprint() || pubInfo.PQPublicKey != pub.String() {
			t.Fatalf("expected public info PQ fields set, got %+v", pubInfo)
		}

		// UploadToDropBox dispatches to UploadPQFileWithPath with parsed HybridPublicKey.
		fh := makeMultipartFileHeader(t, "secret.pdf", []byte("%PDF-1.7 classified"))
		receipt, err := pqSvc.UploadToDropBox(context.Background(), box.Token, false, fh, "Whistleblower")
		if err != nil {
			t.Fatalf("UploadToDropBox(PQ) failed: %v", err)
		}
		if receipt.OriginalName != "Whistleblower - secret.pdf" {
			t.Fatalf("unexpected receipt name: %q", receipt.OriginalName)
		}
		if !pqUploader.lastUsedPQ || pqUploader.pqCallCount != 1 || pqUploader.regularCallCount != 0 {
			t.Fatalf("expected PQ upload dispatch, got usedPQ=%v pqCalls=%d regularCalls=%d", pqUploader.lastUsedPQ, pqUploader.pqCallCount, pqUploader.regularCallCount)
		}
		if pqUploader.lastPQPub == nil || pqUploader.lastPQPub.Fingerprint() != pub.Fingerprint() {
			t.Fatalf("expected dispatched PQ pub fingerprint %q, got %v", pub.Fingerprint(), pqUploader.lastPQPub)
		}

		// Contrast: non-PQ Drop-Box dispatches to UploadDropBoxFileWithPath.
		regularBox, err := pqSvc.CreateDropBox(9, models.CreateDropBoxRequest{
			Title:      "Regular Intake",
			FolderPath: "/Intake/Regular",
		})
		if err != nil {
			t.Fatalf("CreateDropBox(regular) failed: %v", err)
		}
		if regularBox.IsPQEncrypted || regularBox.PQFingerprint != "" {
			t.Fatalf("expected non-PQ dropbox flags false/empty, got %+v", regularBox)
		}
		fhReg := makeMultipartFileHeader(t, "normal.pdf", []byte("%PDF-1.7 normal"))
		if _, err := pqSvc.UploadToDropBox(context.Background(), regularBox.Token, false, fhReg, ""); err != nil {
			t.Fatalf("UploadToDropBox(regular) failed: %v", err)
		}
		if pqUploader.lastUsedPQ || pqUploader.regularCallCount != 1 || pqUploader.pqCallCount != 1 {
			t.Fatalf("expected regular dropbox upload dispatch, got usedPQ=%v pqCalls=%d regularCalls=%d", pqUploader.lastUsedPQ, pqUploader.pqCallCount, pqUploader.regularCallCount)
		}
	})
}

func TestDropBoxPreEncryptedPQUpload(t *testing.T) {
	ctx := context.Background()
	fileSvc, backend, _, fileRepo, _, qp := newTestFileServiceWithVersioning(t, 0)
	store := newMemDropBoxStore()
	svc := NewDropBoxService(store, fileSvc, qp, "preenc-pq-dropbox-secret")

	priv, pub, err := crypto.GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	defer priv.Zeroize()

	otherPriv, otherPub, err := crypto.GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair(other): %v", err)
	}
	defer otherPriv.Zeroize()

	maxFile := int64(256 * 1024)
	box, err := svc.CreateDropBox(11, models.CreateDropBoxRequest{
		Title:       "Zero-Knowledge PQ Drop",
		FolderPath:  "/PQ/Incoming",
		Password:    "VaultDrop!99",
		MaxFileSize: &maxFile,
		PQPublicKey: pub.String(),
	})
	if err != nil {
		t.Fatalf("CreateDropBox: %v", err)
	}

	// 1. Locked box must refuse InitPreEncryptedUpload.
	if _, err := svc.InitPreEncryptedUpload(box.Token, false); !errors.Is(err, ErrDropBoxLocked) {
		t.Fatalf("expected ErrDropBoxLocked for locked box init, got %v", err)
	}

	// Non-PQ box must refuse InitPreEncryptedUpload.
	plainBox, err := svc.CreateDropBox(11, models.CreateDropBoxRequest{
		Title:      "Non-PQ Drop",
		FolderPath: "/Plain",
	})
	if err != nil {
		t.Fatalf("CreateDropBox(plain): %v", err)
	}
	if _, err := svc.InitPreEncryptedUpload(plainBox.Token, false); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for non-PQ box init, got %v", err)
	}

	// 2. Valid client-side EncryptStreamPQ upload & offline private-key decryption round-trip!
	initResp, err := svc.InitPreEncryptedUpload(box.Token, true)
	if err != nil {
		t.Fatalf("InitPreEncryptedUpload: %v", err)
	}
	if initResp.UploadToken == "" || !strings.HasPrefix(initResp.ObjectKey, "users/11/") || initResp.PQPublicKey != pub.String() || initResp.PQFingerprint != pub.Fingerprint() {
		t.Fatalf("unexpected DropBoxPreEncryptInit: %+v", initResp)
	}

	// Multi-chunk plaintext (> 64 KiB) encrypted strictly client-side with EncryptStreamPQ.
	plaintext := bytes.Repeat([]byte("browser-wasm-pq-e2ee-classified-"), 4096) // 128 KiB
	var ctBuf bytes.Buffer
	encSize, plainSHA, err := crypto.EncryptStreamPQ(pub, initResp.ObjectKey, int64(len(plaintext)), bytes.NewReader(plaintext), &ctBuf)
	if err != nil {
		t.Fatalf("EncryptStreamPQ: %v", err)
	}
	if int64(ctBuf.Len()) != encSize {
		t.Fatalf("encrypted buffer length mismatch: got %d, want %d", ctBuf.Len(), encSize)
	}

	fh := makeMultipartFileHeader(t, "encrypted.0x40", ctBuf.Bytes())
	receipt, err := svc.UploadPreEncryptedToDropBox(
		ctx,
		box.Token,
		true,
		initResp.UploadToken,
		fh,
		"whistleblower-dossier.pdf",
		"application/pdf",
		plainSHA,
		"Source A",
	)
	if err != nil {
		t.Fatalf("UploadPreEncryptedToDropBox: %v", err)
	}
	if receipt.OriginalName != "Source A - whistleblower-dossier.pdf" || receipt.Size != int64(len(plaintext)) || receipt.MimeType != "application/pdf" {
		t.Fatalf("unexpected pre-encrypted receipt: %+v", receipt)
	}

	// Verify persisted models.File metadata.
	savedFile, err := fileRepo.FindByID(receipt.ID)
	if err != nil {
		t.Fatalf("fileRepo.FindByID: %v", err)
	}
	if !savedFile.IsE2EE || savedFile.PQKeyFingerprint != pub.Fingerprint() || savedFile.ObjectKey != initResp.ObjectKey || savedFile.Size != int64(len(plaintext)) || savedFile.EncryptedSize != encSize || savedFile.SHA256 != "" {
		t.Fatalf("unexpected stored E2EE file metadata (File.SHA256 must remain empty for client-asserted pre-encrypted upload): %+v", savedFile)
	}
	if receipt.PlaintextSHA256Asserted != plainSHA || receipt.SHA256Source != "client_asserted" || receipt.CiphertextSHA256 == "" {
		t.Fatalf("unexpected pre-encrypted receipt hash provenance: %+v", receipt)
	}

	// Read raw ciphertext straight from storage and decrypt offline with recipient private key!
	rc, storedLen, err := backend.Get(ctx, initResp.ObjectKey)
	if err != nil {
		t.Fatalf("backend.Get: %v", err)
	}
	defer rc.Close()
	if storedLen != encSize {
		t.Fatalf("stored ciphertext length %d != %d", storedLen, encSize)
	}
	var decrypted bytes.Buffer
	if err := crypto.DecryptStreamPQ(priv, initResp.ObjectKey, rc, &decrypted); err != nil {
		t.Fatalf("DecryptStreamPQ: %v", err)
	}
	if !bytes.Equal(decrypted.Bytes(), plaintext) {
		t.Fatalf("decrypted pre-encrypted drop-box payload does not match original plaintext")
	}

	// 3. Tampered / mismatched recipient fingerprint MUST be rejected without consuming quota.
	initBadFP, err := svc.InitPreEncryptedUpload(box.Token, true)
	if err != nil {
		t.Fatalf("InitPreEncryptedUpload(badFP): %v", err)
	}
	var wrongFPBuf bytes.Buffer
	if _, _, err := crypto.EncryptStreamPQ(otherPub, initBadFP.ObjectKey, 32, bytes.NewReader(bytes.Repeat([]byte("Z"), 32)), &wrongFPBuf); err != nil {
		t.Fatalf("EncryptStreamPQ(otherPub): %v", err)
	}
	wrongFPFH := makeMultipartFileHeader(t, "wrong-fp.enc", wrongFPBuf.Bytes())
	if _, err := svc.UploadPreEncryptedToDropBox(ctx, box.Token, true, initBadFP.UploadToken, wrongFPFH, "wrong.bin", "application/octet-stream", "", ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for mismatched PQ fingerprint, got %v", err)
	}
	mustObjectExists(t, backend, initBadFP.ObjectKey, false)

	// 4. Truncated ciphertext MUST be rejected without storing object or consuming reservation.
	initTrunc, err := svc.InitPreEncryptedUpload(box.Token, true)
	if err != nil {
		t.Fatalf("InitPreEncryptedUpload(trunc): %v", err)
	}
	var truncSource bytes.Buffer
	if _, _, err := crypto.EncryptStreamPQ(pub, initTrunc.ObjectKey, 1024, bytes.NewReader(bytes.Repeat([]byte("T"), 1024)), &truncSource); err != nil {
		t.Fatalf("EncryptStreamPQ(trunc): %v", err)
	}
	truncatedBytes := truncSource.Bytes()[:truncSource.Len()-16]
	truncFH := makeMultipartFileHeader(t, "trunc.enc", truncatedBytes)
	if _, err := svc.UploadPreEncryptedToDropBox(ctx, box.Token, true, initTrunc.UploadToken, truncFH, "trunc.bin", "application/octet-stream", "", ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for truncated ciphertext, got %v", err)
	}
	mustObjectExists(t, backend, initTrunc.ObjectKey, false)

	// 5. Non-E2EE 0X40V2 stream (missing FlagE2EE|FlagExtHeader) MUST be rejected.
	initPlainV2, err := svc.InitPreEncryptedUpload(box.Token, true)
	if err != nil {
		t.Fatalf("InitPreEncryptedUpload(non-e2ee): %v", err)
	}
	var nonE2EEBuf bytes.Buffer
	testKEK := bytes.Repeat([]byte{0x42}, 32)
	if _, _, err := crypto.EncryptStream(testKEK, initPlainV2.ObjectKey, 64, bytes.NewReader(bytes.Repeat([]byte("N"), 64)), &nonE2EEBuf); err != nil {
		t.Fatalf("EncryptStream: %v", err)
	}
	nonE2EEFH := makeMultipartFileHeader(t, "none2ee.enc", nonE2EEBuf.Bytes())
	if _, err := svc.UploadPreEncryptedToDropBox(ctx, box.Token, true, initPlainV2.UploadToken, nonE2EEFH, "none2ee.bin", "application/octet-stream", "", ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for non-E2EE 0X40V2 upload, got %v", err)
	}

	// 6. Tampered upload_token MUST be rejected.
	if _, err := svc.UploadPreEncryptedToDropBox(ctx, box.Token, true, initResp.UploadToken+"ff", fh, "tampered.bin", "application/octet-stream", "", ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for tampered upload_token, got %v", err)
	}

	// 7. Plaintext exceeding box.MaxFileSize MUST be rejected with ErrFileTooLarge.
	initTooBig, err := svc.InitPreEncryptedUpload(box.Token, true)
	if err != nil {
		t.Fatalf("InitPreEncryptedUpload(tooBig): %v", err)
	}
	oversizePlain := make([]byte, maxFile+1)
	var bigCT bytes.Buffer
	if _, _, err := crypto.EncryptStreamPQ(pub, initTooBig.ObjectKey, int64(len(oversizePlain)), bytes.NewReader(oversizePlain), &bigCT); err != nil {
		t.Fatalf("EncryptStreamPQ(oversize): %v", err)
	}
	bigFH := makeMultipartFileHeader(t, "big.enc", bigCT.Bytes())
	if _, err := svc.UploadPreEncryptedToDropBox(ctx, box.Token, true, initTooBig.UploadToken, bigFH, "big.bin", "application/octet-stream", "", ""); !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("expected ErrFileTooLarge when plaintext exceeds box.MaxFileSize, got %v", err)
	}

	// 8. FlagCompressed on pre-encrypted drop-box upload MUST be rejected.
	initComp, err := svc.InitPreEncryptedUpload(box.Token, true)
	if err != nil {
		t.Fatalf("InitPreEncryptedUpload(comp): %v", err)
	}
	var compCT bytes.Buffer
	if _, _, err := crypto.EncryptStreamPQ(pub, initComp.ObjectKey, 64, bytes.NewReader(bytes.Repeat([]byte("C"), 64)), &compCT); err != nil {
		t.Fatalf("EncryptStreamPQ(comp): %v", err)
	}
	compBytes := append([]byte(nil), compCT.Bytes()...)
	compBytes[15] |= byte(crypto.FlagCompressed)
	compFH := makeMultipartFileHeader(t, "comp.enc", compBytes)
	if _, err := svc.UploadPreEncryptedToDropBox(ctx, box.Token, true, initComp.UploadToken, compFH, "comp.bin", "application/octet-stream", "", ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for FlagCompressed pre-encrypted upload, got %v", err)
	}

	// 9. Non-DefaultChunkSize on pre-encrypted drop-box upload MUST be rejected.
	smallChunkBytes := append([]byte(nil), compCT.Bytes()...)
	smallChunkBytes[10] = 0
	smallChunkBytes[11] = 0
	smallChunkBytes[12] = 0x10
	smallChunkBytes[13] = 0x00 // 4096 != DefaultChunkSize
	smallChunkFH := makeMultipartFileHeader(t, "smallchunk.enc", smallChunkBytes)
	if _, err := svc.UploadPreEncryptedToDropBox(ctx, box.Token, true, initComp.UploadToken, smallChunkFH, "smallchunk.bin", "application/octet-stream", "", ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for non-DefaultChunkSize pre-encrypted upload, got %v", err)
	}

	// 10. Expired drop-box access cookie MUST be rejected.
	expiredCookie := svc.signDropBoxAccessAt(box.Token, time.Now().UTC().Add(-time.Minute).Unix())
	if svc.VerifyDropBoxAccess(box.Token, expiredCookie) {
		t.Fatalf("expected expired drop-box access cookie to be rejected")
	}

	// Confirm drop-box counters only recorded the single valid upload billed against max(plaintext, ciphertext).
	afterBox, _ := store.GetByToken(box.Token)
	if afterBox.UploadCount != 1 || afterBox.TotalUploadedBytes != encSize {
		t.Fatalf("unexpected dropbox counters after rejected uploads: count=%d bytes=%d want=%d", afterBox.UploadCount, afterBox.TotalUploadedBytes, encSize)
	}
}

func TestDropBoxService_CryptographicReceiptAndNotification(t *testing.T) {
	store := newMemDropBoxStore()
	uploader := &mockDropBoxUploader{}
	svc := NewDropBoxService(store, uploader, &mockQuotaProvider{maxUploadSize: 50 << 20}, "receipt-signing-secret")
	notifier := &captureNotifier{}
	svc.SetNotifier(notifier)

	_, pub, err := crypto.GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}

	box, err := svc.CreateDropBox(11, models.CreateDropBoxRequest{
		Title:       "Tax Documents",
		Description: "Upload 2026 PDFs",
		FolderPath:  "/taxes",
		PQPublicKey: pub.String(),
	})
	if err != nil {
		t.Fatalf("CreateDropBox: %v", err)
	}

	fh := makeMultipartFileHeader(t, "w2.pdf", []byte("pdf-payload-bytes"))
	receipt, err := svc.UploadToDropBox(context.Background(), box.Token, true, fh, "Alice")
	if err != nil {
		t.Fatalf("UploadToDropBox: %v", err)
	}

	if !strings.HasPrefix(receipt.ReceiptID, "rcpt_") {
		t.Fatalf("expected rcpt_ prefix, got %q", receipt.ReceiptID)
	}
	if receipt.ReceivedAt.IsZero() {
		t.Fatalf("expected ReceivedAt to be populated")
	}
	if !receipt.IsPQEncrypted || receipt.PQFingerprint != pub.Fingerprint() {
		t.Fatalf("expected PQ metadata in receipt, got is_pq=%v fp=%q", receipt.IsPQEncrypted, receipt.PQFingerprint)
	}
	if receipt.ReceiptSignature == "" {
		t.Fatalf("expected non-empty ReceiptSignature")
	}
	if !svc.VerifyUploadReceipt(box.Token, receipt) {
		t.Fatalf("VerifyUploadReceipt failed for authentic receipt")
	}

	// Tampering with any bound field MUST invalidate signature.
	tampered := *receipt
	tampered.Size++
	if svc.VerifyUploadReceipt(box.Token, &tampered) {
		t.Fatalf("expected VerifyUploadReceipt to fail when Size is tampered")
	}

	// Check non-blocking notification was dispatched.
	alerts := notifier.list()
	if len(alerts) != 1 || alerts[0].event != "dropbox.upload" {
		t.Fatalf("expected 1 dropbox.upload notification, got %+v", alerts)
	}

	// Password-locked drop-box MUST NOT leak title/description via OG metadata.
	lockedBox, err := svc.CreateDropBox(11, models.CreateDropBoxRequest{
		Title:       "Secret M&A Deal",
		Description: "Confidential term sheets",
		FolderPath:  "/secret",
		Password:    "hunter2",
	})
	if err != nil {
		t.Fatalf("CreateDropBox locked: %v", err)
	}
	ogTitle, ogDesc, ok := svc.ResolveOGMetadata(lockedBox.Token)
	if !ok {
		t.Fatalf("expected OG metadata for locked drop-box")
	}
	if strings.Contains(ogTitle, "M&A") || strings.Contains(ogDesc, "Confidential") {
		t.Fatalf("locked drop-box OG leaked private metadata: title=%q desc=%q", ogTitle, ogDesc)
	}
}

func TestDropBoxService_SecurityHardening(t *testing.T) {
	ctx := context.Background()

	// 1. SEC-02: Shell metacharacters stripped from both sender and filename.
	gotName, err := FormatDropBoxFilename("pay$(id)`ls`;rm&|file'(1)!.pdf", "Bob$(whoami);`id`&'!")
	if err != nil {
		t.Fatalf("FormatDropBoxFilename: %v", err)
	}
	for _, forbidden := range []string{"$", "`", ";", "&", "|", "'", "(", ")", "!", "<", ">", ":"} {
		if strings.Contains(gotName, forbidden) {
			t.Fatalf("FormatDropBoxFilename leaked metacharacter %q in %q", forbidden, gotName)
		}
	}
	if !strings.HasSuffix(gotName, ".pdf") {
		t.Fatalf("expected .pdf suffix preserved, got %q", gotName)
	}

	// 2. SEC-15 + SEC-28 + SEC-36 + SEC-61 with real FileService + LocalBackend.
	fileSvc, backend, _, _, _, _ := newTestFileServiceWithVersioning(t, 0)
	store := newMemDropBoxStore()
	quota := &mockQuotaProvider{maxUploadSize: 50 << 20}
	svc := NewDropBoxService(store, fileSvc, quota, "sec-dropbox-jwt-secret")
	audit := &mockAuditRecorder{}
	svc.SetAuditRecorder(audit)

	_, pub, err := crypto.GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}

	actorCtx := WithAuditActor(ctx, AuditActor{UserID: 77, Username: "alice", IP: "10.0.0.1"})
	box, err := svc.CreateDropBoxWithContext(actorCtx, 77, models.CreateDropBoxRequest{
		Title:       "Secure Drop",
		FolderPath:  "/DropSec",
		PQPublicKey: pub.String(),
	})
	if err != nil {
		t.Fatalf("CreateDropBoxWithContext: %v", err)
	}
	if !audit.hasAction("dropbox.create") {
		t.Fatalf("expected dropbox.create audit event")
	}

	// SEC-15: Single-use upload_token resists concurrent replay AND never deletes the winner's object.
	initResp, err := svc.InitPreEncryptedUpload(box.Token, true)
	if err != nil {
		t.Fatalf("InitPreEncryptedUpload: %v", err)
	}
	plaintext := []byte("confidential whistleblower document")
	ct, shaHex, err := crypto.EncryptPQBytes(pub.String(), initResp.ObjectKey, plaintext)
	if err != nil {
		t.Fatalf("EncryptPQBytes: %v", err)
	}

	const racers = 8
	var (
		wg        sync.WaitGroup
		succeeded atomic.Int32
		rejected  atomic.Int32
	)
	start := make(chan struct{})
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fh := makeMultipartFileHeader(t, "leak.pdf.enc", ct)
			<-start
			_, upErr := svc.UploadPreEncryptedToDropBox(ctx, box.Token, true, initResp.UploadToken, fh, "leak.pdf", "application/pdf", shaHex, "Source")
			if upErr == nil {
				succeeded.Add(1)
			} else if errors.Is(upErr, ErrInvalidInput) {
				rejected.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if succeeded.Load() != 1 || rejected.Load() != racers-1 {
		t.Fatalf("single-use upload_token race: succeeded=%d rejected=%d, want 1 and %d", succeeded.Load(), rejected.Load(), racers-1)
	}
	// Winner's physical object MUST remain intact!
	mustObjectExists(t, backend, initResp.ObjectKey, true)

	// SEC-36: Extra/padded unknown TLV in PQ extended header MUST be rejected (must be exact 1138 bytes).
	initPad, err := svc.InitPreEncryptedUpload(box.Token, true)
	if err != nil {
		t.Fatalf("InitPreEncryptedUpload(pad): %v", err)
	}
	validCT, _, err := crypto.EncryptPQBytes(pub.String(), initPad.ObjectKey, []byte("abc"))
	if err != nil {
		t.Fatalf("EncryptPQBytes(pad): %v", err)
	}
	// Append a 12-byte unknown TLV (type=0x00FF, len=8, value=8 zeroes) into ExtHeaderBytes and update header ExtHeaderLen.
	extraTLV := make([]byte, 12)
	binary.BigEndian.PutUint16(extraTLV[0:2], 0x00FF)
	binary.BigEndian.PutUint16(extraTLV[2:4], 8)
	origExtLen := int(binary.BigEndian.Uint32(validCT[100:104]))
	paddedCT := make([]byte, 0, len(validCT)+len(extraTLV))
	paddedCT = append(paddedCT, validCT[:crypto.HeaderSize+origExtLen]...)
	paddedCT = append(paddedCT, extraTLV...)
	paddedCT = append(paddedCT, validCT[crypto.HeaderSize+origExtLen:]...)
	binary.BigEndian.PutUint32(paddedCT[100:104], uint32(origExtLen+len(extraTLV)))

	padFH := makeMultipartFileHeader(t, "padded.bin.enc", paddedCT)
	if _, err := svc.UploadPreEncryptedToDropBox(ctx, box.Token, true, initPad.UploadToken, padFH, "padded.bin", "application/octet-stream", "", ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for non-1138B PQ ExtHeaderLen, got %v", err)
	}

	// SEC-61: Domain-separated HKDF subkeys differ from each other and raw jwtSecret.
	kAccess := svc.deriveDropBoxSubkey(dropBoxAccessHKDFInfo)
	kPreEnc := svc.deriveDropBoxSubkey(dropBoxPreEncryptHKDFInfo)
	kReceipt := svc.deriveDropBoxSubkey(dropBoxReceiptHKDFInfo)
	if bytes.Equal(kAccess, kPreEnc) || bytes.Equal(kPreEnc, kReceipt) || bytes.Equal(kAccess, kReceipt) {
		t.Fatalf("HKDF DropBox subkeys must be domain-separated")
	}

	// SEC-28: DeleteDropBoxWithContext records dropbox.delete.
	if err := svc.DeleteDropBoxWithContext(actorCtx, 77, box.Token); err != nil {
		t.Fatalf("DeleteDropBoxWithContext: %v", err)
	}
	if !audit.hasAction("dropbox.delete") {
		t.Fatalf("expected dropbox.delete audit event")
	}
}

func TestDropBoxService_ReceiptCiphertextSHA_PQKeyCache_BindingAndLockout(t *testing.T) {
	ctx := context.Background()
	fileSvc, _, _, _, _, qp := newTestFileServiceWithVersioning(t, 0)
	store := newMemDropBoxStore()
	svc := NewDropBoxService(store, fileSvc, qp, "dropbox-v270-hardening-secret")

	priv, pub, err := crypto.GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	defer priv.Zeroize()

	// 1. Cached PQ public key parsing: repeated GetPublicDropBoxInfo must NOT re-parse/encapsulate.
	beforeOps := sharedPQPublicKeyCache.parseOps.Load()
	box, err := svc.CreateDropBox(11, models.CreateDropBoxRequest{
		Title:       "Cached PQ Drop",
		FolderPath:  "/CachedPQ",
		Password:    "InitialDropPass!1",
		PQPublicKey: pub.String(),
	})
	if err != nil {
		t.Fatalf("CreateDropBox: %v", err)
	}
	afterCreateOps := sharedPQPublicKeyCache.parseOps.Load()
	if afterCreateOps != beforeOps+1 {
		t.Fatalf("expected exactly 1 PQ parse on first key seen, got delta=%d", afterCreateOps-beforeOps)
	}
	for i := 0; i < 20; i++ {
		info, infoErr := svc.GetPublicDropBoxInfo(box.Token, true)
		if infoErr != nil || !info.IsPQEncrypted || info.PQFingerprint != pub.Fingerprint() {
			t.Fatalf("GetPublicDropBoxInfo(%d): info=%+v err=%v", i, info, infoErr)
		}
	}
	if gotOps := sharedPQPublicKeyCache.parseOps.Load(); gotOps != afterCreateOps {
		t.Fatalf("expected 0 additional PQ parses across 20 public GETs (cache hit), got %d", gotOps-afterCreateOps)
	}

	// 2. Server-verified ciphertext_sha256 + client-asserted plaintext_sha256 signed into ReceiptSignature.
	initResp, err := svc.InitPreEncryptedUpload(box.Token, true)
	if err != nil {
		t.Fatalf("InitPreEncryptedUpload: %v", err)
	}
	plain := []byte("verified ciphertext receipt payload")
	ct, clientPlainSHA, err := crypto.EncryptPQBytes(pub.String(), initResp.ObjectKey, plain)
	if err != nil {
		t.Fatalf("EncryptPQBytes: %v", err)
	}
	wantCipherSum := sha256.Sum256(ct)
	wantCipherHex := hex.EncodeToString(wantCipherSum[:])

	fh := makeMultipartFileHeader(t, "dossier.pdf.enc", ct)
	receipt, err := svc.UploadPreEncryptedToDropBox(ctx, box.Token, true, initResp.UploadToken, fh, "dossier.pdf", "application/pdf", clientPlainSHA, "Alice")
	if err != nil {
		t.Fatalf("UploadPreEncryptedToDropBox: %v", err)
	}
	if receipt.CiphertextSHA256 != wantCipherHex {
		t.Fatalf("expected server-verified ciphertext_sha256=%q, got %q", wantCipherHex, receipt.CiphertextSHA256)
	}
	if receipt.PlaintextSHA256Asserted != clientPlainSHA || receipt.SHA256Source != "client_asserted" {
		t.Fatalf("expected client_asserted plaintext_sha256 metadata, got asserted=%q source=%q", receipt.PlaintextSHA256Asserted, receipt.SHA256Source)
	}
	if !svc.VerifyUploadReceipt(box.Token, receipt) {
		t.Fatalf("expected authentic pre-encrypted receipt to verify")
	}

	// Tampering with CiphertextSHA256 or SHA256Source MUST invalidate signature!
	badCT := *receipt
	badCT.CiphertextSHA256 = strings.Repeat("0", 64)
	if svc.VerifyUploadReceipt(box.Token, &badCT) {
		t.Fatalf("expected receipt signature verification to reject tampered CiphertextSHA256")
	}
	badSrc := *receipt
	badSrc.SHA256Source = "server_verified"
	if svc.VerifyUploadReceipt(box.Token, &badSrc) {
		t.Fatalf("expected receipt signature verification to reject tampered SHA256Source")
	}

	// 3. Password-rotation invalidates previously issued 24h unlock cookies immediately!
	oldCookie := svc.SignDropBoxAccess(box.Token)
	if !svc.VerifyDropBoxAccess(box.Token, oldCookie) {
		t.Fatalf("expected freshly signed drop-box cookie to verify")
	}
	rotatedHash, err := crypto.HashPassword("RotatedDropPass!2")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	storedBox, _ := store.GetByToken(box.Token)
	storedBox.PasswordHash = rotatedHash
	if err := store.Update(storedBox); err != nil {
		t.Fatalf("store.Update: %v", err)
	}
	if svc.VerifyDropBoxAccess(box.Token, oldCookie) {
		t.Fatalf("expected old drop-box unlock cookie to be rejected after password rotation")
	}
	newCookie := svc.SignDropBoxAccess(box.Token)
	if !svc.VerifyDropBoxAccess(box.Token, newCookie) {
		t.Fatalf("expected newly signed drop-box cookie under rotated password to verify")
	}

	// 4. Empty jwtSecret MUST produce distinct non-deterministic ephemeral keys across instances.
	ephA := NewDropBoxService(newMemDropBoxStore(), nil, nil, "")
	ephB := NewDropBoxService(newMemDropBoxStore(), nil, nil, "")
	if ephA.SignDropBoxAccess("same-token") == ephB.SignDropBoxAccess("same-token") {
		t.Fatalf("empty jwtSecret produced deterministic identical drop-box unlock cookies across instances")
	}

	// 5. Per-token unlock lockout (20 failed attempts) + context cancellation.
	otherBox, err := svc.CreateDropBox(11, models.CreateDropBoxRequest{
		Title:      "Other Locked Drop",
		FolderPath: "/OtherDrop",
		Password:   "OtherPass!9",
	})
	if err != nil {
		t.Fatalf("CreateDropBox(other): %v", err)
	}

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if err := svc.VerifyDropBoxPasswordContext(canceledCtx, box.Token, "wrong"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	for i := 1; i <= publicUnlockMaxAttempts-1; i++ {
		if err := svc.VerifyDropBoxPasswordContext(ctx, box.Token, "wrong"); !errors.Is(err, ErrDropBoxInvalidPassword) {
			t.Fatalf("attempt %d: expected ErrDropBoxInvalidPassword, got %v", i, err)
		}
	}
	if err := svc.VerifyDropBoxPasswordContext(ctx, box.Token, "wrong"); !errors.Is(err, ErrDropBoxTooManyAttempts) {
		t.Fatalf("20th attempt: expected ErrDropBoxTooManyAttempts, got %v", err)
	}
	if err := svc.VerifyDropBoxPasswordContext(ctx, box.Token, "RotatedDropPass!2"); !errors.Is(err, ErrDropBoxTooManyAttempts) {
		t.Fatalf("expected locked drop-box to block even valid password with ErrDropBoxTooManyAttempts, got %v", err)
	}
	if err := svc.VerifyDropBoxPasswordContext(ctx, otherBox.Token, "OtherPass!9"); err != nil {
		t.Fatalf("expected separate drop-box token to remain unaffected by lockout, got %v", err)
	}
}

func TestDropBox_NonceSaturationFailClosedAndMasterKeyReceipts(t *testing.T) {
	ctx := context.Background()

	// 1. In-memory pre-encrypt nonce saturation MUST return ErrDropBoxBusy (503)
	// and MUST NOT evict unexpired legitimate senders' nonces.
	origLimit := maxDropBoxPreEncryptNoncesLimit
	maxDropBoxPreEncryptNoncesLimit = 4
	defer func() { maxDropBoxPreEncryptNoncesLimit = origLimit }()

	priv, pub, err := crypto.GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	defer priv.Zeroize()

	fileSvc, _, _, _, _, qp := newTestFileServiceWithVersioning(t, 0)
	store := newMemDropBoxStore()
	svc := NewDropBoxService(store, fileSvc, qp, "jwt-secret-v1")

	box, err := svc.CreateDropBox(21, models.CreateDropBoxRequest{
		Title:       "Busy PQ Drop",
		FolderPath:  "/BusyPQ",
		PQPublicKey: pub.String(),
	})
	if err != nil {
		t.Fatalf("CreateDropBox: %v", err)
	}

	var issuedTokens []*models.DropBoxPreEncryptInit
	for i := 0; i < 4; i++ {
		initResp, initErr := svc.InitPreEncryptedUpload(box.Token, true)
		if initErr != nil {
			t.Fatalf("InitPreEncryptedUpload(%d): %v", i, initErr)
		}
		issuedTokens = append(issuedTokens, initResp)
	}

	// 5th concurrent sender hits saturation -> ErrDropBoxBusy (never evict active nonces!).
	if _, err := svc.InitPreEncryptedUpload(box.Token, true); !errors.Is(err, ErrDropBoxBusy) {
		t.Fatalf("expected ErrDropBoxBusy at nonce saturation, got %v", err)
	}

	// First legitimate sender's nonce MUST still be intact and usable!
	plain := []byte("legitimate sender payload preserved under saturation")
	ct, plainSHA, err := crypto.EncryptPQBytes(pub.String(), issuedTokens[0].ObjectKey, plain)
	if err != nil {
		t.Fatalf("EncryptPQBytes: %v", err)
	}
	fh := makeMultipartFileHeader(t, "preserved.enc", ct)
	if _, err := svc.UploadPreEncryptedToDropBox(ctx, box.Token, true, issuedTokens[0].UploadToken, fh, "preserved.txt", "text/plain", plainSHA, "Sender1"); err != nil {
		t.Fatalf("first sender's unexpired nonce was evicted under saturation: %v", err)
	}

	// Now that 1 slot was consumed, a new InitPreEncryptedUpload succeeds again.
	if _, err := svc.InitPreEncryptedUpload(box.Token, true); err != nil {
		t.Fatalf("expected InitPreEncryptedUpload to succeed after slot freed, got %v", err)
	}

	// 2. Master-key-derived Drop-Box receipt signing survives JWT_SECRET rotation
	// AND ENCRYPTION_KEY rotation (both SetPreviousReceiptMasterKey & CryptoService fallback keys).
	masterKey1 := makeTestMasterKey(0x91)
	masterKey2 := makeTestMasterKey(0x92)

	uploader := &mockDropBoxUploader{}
	receiptStore := newMemDropBoxStore()
	svcV1 := NewDropBoxService(receiptStore, uploader, nil, "jwt-secret-before-rotation")
	svcV1.SetReceiptMasterKey(masterKey1)

	rBox, err := svcV1.CreateDropBox(22, models.CreateDropBoxRequest{
		Title:      "Receipt Durability Box",
		FolderPath: "/Receipts",
	})
	if err != nil {
		t.Fatalf("CreateDropBox(receipts): %v", err)
	}
	uploadFH := makeMultipartFileHeader(t, "contract.pdf", []byte("%PDF-1.7 durable receipt"))
	receipt, err := svcV1.UploadToDropBox(ctx, rBox.Token, false, uploadFH, "Client")
	if err != nil {
		t.Fatalf("UploadToDropBox: %v", err)
	}
	if !svcV1.VerifyUploadReceipt(rBox.Token, receipt) {
		t.Fatalf("receipt failed to verify on issuing service")
	}

	// Rotate JWT_SECRET completely while keeping masterKey1 -> receipt MUST still verify!
	svcRotatedJWT := NewDropBoxService(receiptStore, uploader, nil, "completely-different-jwt-secret-after-rotation")
	svcRotatedJWT.SetReceiptMasterKey(masterKey1)
	if !svcRotatedJWT.VerifyUploadReceipt(rBox.Token, receipt) {
		t.Fatalf("receipt was invalidated by JWT_SECRET rotation despite SetReceiptMasterKey!")
	}

	// A forged receipt signed with only the old jwtSecret MUST NOT verify when SetReceiptMasterKey is active.
	legacyOnlySvc := NewDropBoxService(receiptStore, uploader, nil, "jwt-secret-before-rotation")
	forged := *receipt
	forged.ReceiptSignature = legacyOnlySvc.signUploadReceipt(rBox.Token, &forged)
	if svcRotatedJWT.VerifyUploadReceipt(rBox.Token, &forged) {
		t.Fatalf("expected master-key receipt verification to reject jwtSecret-signed forgery")
	}

	// Rotate ENCRYPTION_KEY from masterKey1 -> masterKey2 with SetPreviousReceiptMasterKey(masterKey1).
	svcRotatedMaster := NewDropBoxService(receiptStore, uploader, nil, "jwt-secret-v3")
	svcRotatedMaster.SetReceiptMasterKey(masterKey2)
	if svcRotatedMaster.VerifyUploadReceipt(rBox.Token, receipt) {
		t.Fatalf("expected old masterKey1 receipt to fail before previous key is wired")
	}
	svcRotatedMaster.SetPreviousReceiptMasterKey(masterKey1)
	if !svcRotatedMaster.VerifyUploadReceipt(rBox.Token, receipt) {
		t.Fatalf("expected old masterKey1 receipt to verify after SetPreviousReceiptMasterKey(masterKey1)")
	}

	// End-to-end with CryptoService O(1) master key rotation + persisted legacy receipt keys!
	kStore := newMemEncryptionKeyStore()
	sStore := newMemCryptoSettingsStore()
	cryptoSvc := NewCryptoServiceWithStores(kStore, sStore, nil, nil)
	if _, _, err := cryptoSvc.BootstrapKeyRing(ctx, masterKey1, nil); err != nil {
		t.Fatalf("BootstrapKeyRing(masterKey1): %v", err)
	}
	if _, _, err := cryptoSvc.BootstrapKeyRing(ctx, masterKey2, masterKey1); err != nil {
		t.Fatalf("BootstrapKeyRing(masterKey2, prev=masterKey1): %v", err)
	}
	// Restart without ENCRYPTION_KEY_PREVIOUS -> CryptoService still loads persisted fallback receipt keys!
	cryptoSvcRestart := NewCryptoServiceWithStores(kStore, sStore, nil, nil)
	if _, _, err := cryptoSvcRestart.BootstrapKeyRing(ctx, masterKey2, nil); err != nil {
		t.Fatalf("BootstrapKeyRing(restart without prev): %v", err)
	}
	fallbackKeys := cryptoSvcRestart.FallbackDropBoxReceiptKeys()
	if len(fallbackKeys) == 0 {
		t.Fatalf("expected persisted FallbackDropBoxReceiptKeys after O(1) master key rotation")
	}
	svcFromCrypto := NewDropBoxService(receiptStore, uploader, nil, "jwt-secret-v4")
	svcFromCrypto.SetReceiptMasterKey(masterKey2)
	svcFromCrypto.SetFallbackReceiptKeys(fallbackKeys)
	if !svcFromCrypto.VerifyUploadReceipt(rBox.Token, receipt) {
		t.Fatalf("expected old receipt to verify via CryptoService.FallbackDropBoxReceiptKeys() after ENCRYPTION_KEY_PREVIOUS removal")
	}
}

func TestDropBox_HKDFv2AndLegacyJWTv1ReceiptFallback(t *testing.T) {
	ctx := context.Background()
	masterKey := makeTestMasterKey(0xA7)
	jwtSecret := "stable-jwt-secret-across-v27-to-v29-upgrade"

	uploader := &mockDropBoxUploader{}
	store := newMemDropBoxStore()

	// Pre-v2.8 deployment: only JWT_SECRET configured (no SetReceiptMasterKey -> dropbox-receipt-v1).
	legacySvc := NewDropBoxService(store, uploader, nil, jwtSecret)
	box, err := legacySvc.CreateDropBox(31, models.CreateDropBoxRequest{
		Title:      "Upgrade Compatibility Box",
		FolderPath: "/UpgradeReceipts",
	})
	if err != nil {
		t.Fatalf("CreateDropBox: %v", err)
	}
	legacyReceipt, err := legacySvc.UploadToDropBox(ctx, box.Token, false, makeMultipartFileHeader(t, "legacy.pdf", []byte("legacy-v1-receipt")), "LegacySender")
	if err != nil {
		t.Fatalf("UploadToDropBox(legacy): %v", err)
	}

	// v2.10.0 deployment: SetReceiptMasterKey uses crypto.DeriveDropBoxReceiptKey (dropbox-receipt-v2)
	// for signing and disables legacy JWT_SECRET-derived dropbox-receipt-v1 verification by default
	// until explicitly opted in via SetAllowLegacyV1ReceiptVerify(true).
	v210Svc := NewDropBoxService(store, uploader, nil, jwtSecret)
	v210Svc.SetReceiptMasterKey(masterKey)

	if v210Svc.VerifyUploadReceipt(box.Token, legacyReceipt) {
		t.Fatalf("expected pre-v2.8 dropbox-receipt-v1 receipt to be rejected by default once SetReceiptMasterKey is active")
	}

	v210Svc.SetAllowLegacyV1ReceiptVerify(true)
	if !v210Svc.VerifyUploadReceipt(box.Token, legacyReceipt) {
		t.Fatalf("expected pre-v2.8 dropbox-receipt-v1 receipt to verify when SetAllowLegacyV1ReceiptVerify(true) is enabled")
	}

	v210Svc.SetAllowLegacyV1ReceiptVerify(false)
	if v210Svc.VerifyUploadReceipt(box.Token, legacyReceipt) {
		t.Fatalf("expected legacy v1 receipt to be rejected again after SetAllowLegacyV1ReceiptVerify(false)")
	}

	// Newly issued receipts MUST be signed with HKDF dropbox-receipt-v2 derived from ENCRYPTION_KEY.
	v2Receipt, err := v210Svc.UploadToDropBox(ctx, box.Token, false, makeMultipartFileHeader(t, "modern.pdf", []byte("modern-v2-receipt")), "ModernSender")
	if err != nil {
		t.Fatalf("UploadToDropBox(v210): %v", err)
	}
	if !v210Svc.VerifyUploadReceipt(box.Token, v2Receipt) {
		t.Fatalf("expected newly issued v2 receipt to verify on issuing service")
	}
	if legacySvc.VerifyUploadReceipt(box.Token, v2Receipt) {
		t.Fatalf("expected newly issued v2 receipt to be distinct from legacy v1 signature")
	}

	// New v2 receipt survives JWT_SECRET rotation, while legacy v1 receipt requires matching JWT_SECRET even with opt-in.
	rotatedJWTSvc := NewDropBoxService(store, uploader, nil, "rotated-jwt-secret-different")
	rotatedJWTSvc.SetReceiptMasterKey(masterKey)
	rotatedJWTSvc.SetAllowLegacyV1ReceiptVerify(true)
	if !rotatedJWTSvc.VerifyUploadReceipt(box.Token, v2Receipt) {
		t.Fatalf("expected v2 receipt to survive JWT_SECRET rotation")
	}
	if rotatedJWTSvc.VerifyUploadReceipt(box.Token, legacyReceipt) {
		t.Fatalf("expected legacy v1 receipt signed with old JWT_SECRET to fail after JWT_SECRET rotation")
	}

	// Canonical JSON framing prevents '|' delimiter injection from shifting HMAC field boundaries.
	now := time.Now().UTC().Truncate(time.Second)
	id := uuid.New()
	r1 := &DropBoxReceipt{
		DropBoxUploadReceipt: models.DropBoxUploadReceipt{
			ID:           id,
			ReceiptID:    "rcpt_a|b",
			OriginalName: "c.txt",
			Size:         100,
			ReceivedAt:   now,
			SHA256:       "deadbeef",
		},
		SHA256Source: "server_verified",
	}
	r2 := &DropBoxReceipt{
		DropBoxUploadReceipt: models.DropBoxUploadReceipt{
			ID:           id,
			ReceiptID:    "rcpt_a",
			OriginalName: "c.txt",
			Size:         100,
			ReceivedAt:   now,
			SHA256:       "deadbeef",
		},
		SHA256Source: "server_verified",
	}
	if dropBoxReceiptPayload("tok", r1) == dropBoxReceiptPayload("b|tok", r2) {
		t.Fatalf("canonical JSON receipt payload collided across '|' field boundary shift")
	}
	r3 := *r2
	r3.OriginalName = "file|100"
	r3.SHA256 = "abc|def"
	r4 := *r2
	r4.OriginalName = "file"
	r4.SHA256 = "100|abc|def"
	if v210Svc.signUploadReceipt("tok", &r3) == v210Svc.signUploadReceipt("tok", &r4) {
		t.Fatalf("canonical JSON receipt HMAC collided across '|' in OriginalName/SHA256")
	}
}

func TestDropBox_LegacyV1PipeDelimitedReceiptsAndContextNonce(t *testing.T) {
	ctx := context.Background()
	masterKey := makeTestMasterKey(0xB8)
	jwtSecret := "legacy-pre-v28-jwt-secret-key-for-pipe-receipts"
	boxToken := "tok_legacy_pipe_box_0123456789"

	svc := NewDropBoxService(newMemDropBoxStore(), &mockDropBoxUploader{}, nil, jwtSecret)
	svc.SetReceiptMasterKey(masterKey)

	receivedAt := time.Date(2026, 5, 1, 12, 34, 56, 789000000, time.UTC)
	fileID := uuid.New()
	baseReceipt := DropBoxReceipt{
		DropBoxUploadReceipt: models.DropBoxUploadReceipt{
			ID:            fileID,
			ReceiptID:     "rcpt_" + uuid.New().String(),
			OriginalName:  "Alice - tax-return.pdf",
			Size:          4096,
			ReceivedAt:    receivedAt,
			SHA256:        strings.Repeat("a", 64),
			IsPQEncrypted: true,
			PQFingerprint: "deadbeef01234567",
		},
		CiphertextSHA256:        strings.Repeat("b", 64),
		PlaintextSHA256Asserted: strings.Repeat("a", 64),
		SHA256Source:            "client_asserted",
	}

	// Build exact pre-v2.7 (v2.6.0–v2.6.3) 9-field pipe-delimited "dropbox-receipt-v1:" payload.
	legacyV1Payload := fmt.Sprintf(
		"%s|%s|%s|%s|%d|%s|%s|%t|%s",
		baseReceipt.ReceiptID,
		boxToken,
		baseReceipt.ID.String(),
		baseReceipt.OriginalName,
		baseReceipt.Size,
		baseReceipt.ReceivedAt.UTC().Format(time.RFC3339Nano),
		baseReceipt.SHA256,
		baseReceipt.IsPQEncrypted,
		baseReceipt.PQFingerprint,
	)

	// 1. v2.6.2 HKDF-derived JWT_SECRET "dropbox-receipt-v1:" pipe-delimited receipt
	//    (authentic pre-v2.7 receipts never populated v2.7+ fields).
	hkdfKey := svc.deriveDropBoxSubkey(dropBoxReceiptHKDFInfo)
	macV262 := hmac.New(sha256.New, hkdfKey)
	macV262.Write([]byte("dropbox-receipt-v1:" + legacyV1Payload))
	receiptV262 := baseReceipt
	receiptV262.CiphertextSHA256 = ""
	receiptV262.PlaintextSHA256Asserted = ""
	receiptV262.SHA256Source = ""
	receiptV262.ReceiptSignature = hex.EncodeToString(macV262.Sum(nil))

	// 2. v2.6.0 raw JWT_SECRET "dropbox-receipt-v1:" pipe-delimited receipt.
	macV260 := hmac.New(sha256.New, []byte(jwtSecret))
	macV260.Write([]byte("dropbox-receipt-v1:" + legacyV1Payload))
	receiptV260 := baseReceipt
	receiptV260.CiphertextSHA256 = ""
	receiptV260.PlaintextSHA256Asserted = ""
	receiptV260.SHA256Source = ""
	receiptV260.ReceiptSignature = hex.EncodeToString(macV260.Sum(nil))

	// 3. v2.7.0 HKDF-derived JWT_SECRET 12-field pipe-delimited "dropbox-receipt-v2:" receipt.
	legacyV270Payload := fmt.Sprintf(
		"%s|%s|%s|%s|%d|%s|%s|%s|%s|%s|%t|%s",
		baseReceipt.ReceiptID,
		boxToken,
		baseReceipt.ID.String(),
		baseReceipt.OriginalName,
		baseReceipt.Size,
		baseReceipt.ReceivedAt.UTC().Format(time.RFC3339Nano),
		baseReceipt.SHA256,
		baseReceipt.CiphertextSHA256,
		baseReceipt.PlaintextSHA256Asserted,
		baseReceipt.SHA256Source,
		baseReceipt.IsPQEncrypted,
		baseReceipt.PQFingerprint,
	)
	macV270 := hmac.New(sha256.New, hkdfKey)
	macV270.Write([]byte("dropbox-receipt-v2:" + legacyV270Payload))
	receiptV270 := baseReceipt
	receiptV270.ReceiptSignature = hex.EncodeToString(macV270.Sum(nil))

	// Default (SetAllowLegacyV1ReceiptVerify(false)): ALL pre-v2.8 pipe-delimited receipts MUST FAIL!
	svc.SetAllowLegacyV1ReceiptVerify(false)
	for name, r := range map[string]*DropBoxReceipt{
		"v2.6.0-raw-jwt-v1":  &receiptV260,
		"v2.6.2-hkdf-jwt-v1": &receiptV262,
		"v2.7.0-pipe-v2":     &receiptV270,
	} {
		if svc.VerifyUploadReceipt(boxToken, r) {
			t.Fatalf("%s: expected legacy pipe-delimited receipt to FAIL when SetAllowLegacyV1ReceiptVerify(false)", name)
		}
	}

	// Explicit opt-in (SetAllowLegacyV1ReceiptVerify(true)): ALL three authentic pre-v2.8 receipts SUCCEED!
	svc.SetAllowLegacyV1ReceiptVerify(true)
	for name, r := range map[string]*DropBoxReceipt{
		"v2.6.0-raw-jwt-v1":  &receiptV260,
		"v2.6.2-hkdf-jwt-v1": &receiptV262,
		"v2.7.0-pipe-v2":     &receiptV270,
	} {
		if !svc.VerifyUploadReceipt(boxToken, r) {
			t.Fatalf("%s: expected legacy pipe-delimited receipt to SUCCEED when SetAllowLegacyV1ReceiptVerify(true)", name)
		}
		tampered := *r
		tampered.Size++
		if svc.VerifyUploadReceipt(boxToken, &tampered) {
			t.Fatalf("%s: expected tampered legacy receipt to FAIL verification", name)
		}
	}

	// After rotating JWT_SECRET, legacy v1 receipts MUST fail even with SetAllowLegacyV1ReceiptVerify(true).
	rotated := NewDropBoxService(newMemDropBoxStore(), &mockDropBoxUploader{}, nil, "different-jwt-secret")
	rotated.SetReceiptMasterKey(masterKey)
	rotated.SetAllowLegacyV1ReceiptVerify(true)
	if rotated.VerifyUploadReceipt(boxToken, &receiptV262) || rotated.VerifyUploadReceipt(boxToken, &receiptV260) || rotated.VerifyUploadReceipt(boxToken, &receiptV270) {
		t.Fatalf("expected legacy v1/v2.7 receipts to fail after JWT_SECRET rotation")
	}

	// InitPreEncryptedUploadWithContext propagates request context cleanly.
	_, pub, err := crypto.GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	pqBox, err := svc.CreateDropBox(55, models.CreateDropBoxRequest{
		Title:       "Ctx Nonce Box",
		FolderPath:  "/CtxNonce",
		PQPublicKey: pub.String(),
	})
	if err != nil {
		t.Fatalf("CreateDropBox: %v", err)
	}
	initResp, err := svc.InitPreEncryptedUploadWithContext(ctx, pqBox.Token, true)
	if err != nil || initResp == nil || initResp.UploadToken == "" {
		t.Fatalf("InitPreEncryptedUploadWithContext: resp=%+v err=%v", initResp, err)
	}
}

func TestDropBox_LegacyV1ReceiptHardening(t *testing.T) {
	masterKey := makeTestMasterKey(0xC4)
	jwtSecret := "legacy-v1-hardening-jwt-secret-key"
	boxToken := "tok_legacy_hardening_box_012345"

	svc := NewDropBoxService(newMemDropBoxStore(), &mockDropBoxUploader{}, nil, jwtSecret)
	svc.SetReceiptMasterKey(masterKey)
	svc.SetAllowLegacyV1ReceiptVerify(true)

	receivedAt := time.Date(2026, 6, 1, 9, 30, 0, 0, time.UTC)
	fileID := uuid.New()

	// 1. Valid legacy v1 receipt (with empty v2.7+ fields) verifies when allowLegacyV1=true.
	validV1 := DropBoxReceipt{
		DropBoxUploadReceipt: models.DropBoxUploadReceipt{
			ID:            fileID,
			ReceiptID:     "rcpt_" + uuid.New().String(),
			OriginalName:  "evidence.pdf",
			Size:          2048,
			ReceivedAt:    receivedAt,
			SHA256:        strings.Repeat("a", 64),
			IsPQEncrypted: true,
			PQFingerprint: "0123456789abcdef",
		},
	}
	hkdfKey := svc.deriveDropBoxSubkey(dropBoxReceiptHKDFInfo)
	v1Payload := dropBoxReceiptLegacyV1Payload(boxToken, &validV1)
	validV1.ReceiptSignature = computeDropBoxReceiptMACWithPrefix(hkdfKey, dropBoxReceiptLegacyV1Prefix, v1Payload)

	if !svc.VerifyUploadReceipt(boxToken, &validV1) {
		t.Fatalf("expected valid legacy v1 receipt (empty v2 fields) to verify when allowLegacyV1=true")
	}

	// 2. Injecting unauthenticated v2.7+ fields onto a valid legacy v1 receipt MUST be rejected.
	for name, mutate := range map[string]func(*DropBoxReceipt){
		"forged_sha256_source": func(r *DropBoxReceipt) {
			r.SHA256Source = "server_verified"
		},
		"forged_ciphertext_sha256": func(r *DropBoxReceipt) {
			r.CiphertextSHA256 = strings.Repeat("f", 64)
		},
		"forged_plaintext_sha256_asserted": func(r *DropBoxReceipt) {
			r.PlaintextSHA256Asserted = strings.Repeat("e", 64)
		},
	} {
		forged := validV1
		mutate(&forged)
		if svc.VerifyUploadReceipt(boxToken, &forged) {
			t.Fatalf("%s: expected legacy v1 receipt with unauthenticated v2.7+ field injection to be REJECTED", name)
		}
	}

	// 3. Pipe-character '|' smuggling in OriginalName on legacy v1 AND legacy pipe-v2 receipts MUST be rejected.
	pipeV1 := validV1
	pipeV1.OriginalName = "evil|9999|name.pdf"
	pipeV1.ReceiptSignature = computeDropBoxReceiptMACWithPrefix(hkdfKey, dropBoxReceiptLegacyV1Prefix, dropBoxReceiptLegacyV1Payload(boxToken, &pipeV1))
	if svc.VerifyUploadReceipt(boxToken, &pipeV1) {
		t.Fatalf("expected legacy v1 receipt with '|' in OriginalName to be REJECTED")
	}

	pipeV2 := DropBoxReceipt{
		DropBoxUploadReceipt: models.DropBoxUploadReceipt{
			ID:            fileID,
			ReceiptID:     "rcpt_" + uuid.New().String(),
			OriginalName:  "invoice|smuggled.pdf",
			Size:          1024,
			ReceivedAt:    receivedAt,
			SHA256:        strings.Repeat("b", 64),
			IsPQEncrypted: false,
		},
		CiphertextSHA256:        strings.Repeat("c", 64),
		PlaintextSHA256Asserted: strings.Repeat("b", 64),
		SHA256Source:            "client_asserted",
	}
	pipeV2.ReceiptSignature = computeDropBoxReceiptMACWithPrefix(hkdfKey, dropBoxReceiptMACPrefix, dropBoxReceiptLegacyPipeV2Payload(boxToken, &pipeV2))
	if svc.VerifyUploadReceipt(boxToken, &pipeV2) {
		t.Fatalf("expected legacy pipe-v2 receipt with '|' in OriginalName to be REJECTED")
	}

	// Verify modern canonical JSON receipts containing '|' in OriginalName remain fully supported.
	modernWithPipe := pipeV2
	modernWithPipe.ReceiptSignature = svc.signUploadReceipt(boxToken, &modernWithPipe)
	if !svc.VerifyUploadReceipt(boxToken, &modernWithPipe) {
		t.Fatalf("expected modern canonical JSON receipt with '|' in OriginalName to still verify")
	}
}

func TestDropBoxService_ZeroByteQuotaBypassAndUntrustedPlaintextSHA256(t *testing.T) {
	ctx := context.Background()
	fileSvc, backend, _, fileRepo, _, qp := newTestFileServiceWithVersioning(t, 0)
	store := newMemDropBoxStore()
	svc := NewDropBoxService(store, fileSvc, qp, "zero-byte-and-sha-test-secret")

	priv, pub, err := crypto.GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	defer priv.Zeroize()

	// 1. DefaultDropBoxMaxFiles (1000) is applied automatically when req.MaxFiles == nil.
	maxTotal := int64(12 * 1024) // 12 KiB = exactly 3 x 4096 B minimum-billed uploads
	box, err := svc.CreateDropBox(21, models.CreateDropBoxRequest{
		Title:        "Zero-Byte Hardened Box",
		FolderPath:   "/ZeroByte",
		MaxTotalSize: &maxTotal,
	})
	if err != nil {
		t.Fatalf("CreateDropBox: %v", err)
	}
	if box.MaxFiles == nil || *box.MaxFiles != DefaultDropBoxMaxFiles {
		t.Fatalf("expected default MaxFiles=%d when omitted, got %v", DefaultDropBoxMaxFiles, box.MaxFiles)
	}

	// 2. Three 0-byte uploads each bill dropBoxMinBilledBytes (4096 B), exhausting 12 KiB MaxTotalSize.
	for i := 1; i <= 3; i++ {
		zeroFH := makeMultipartFileHeader(t, "empty.txt", nil)
		if _, err := svc.UploadToDropBox(ctx, box.Token, false, zeroFH, ""); err != nil {
			t.Fatalf("0-byte upload #%d failed unexpectedly: %v", i, err)
		}
	}
	stored, _ := store.GetByToken(box.Token)
	if stored.UploadCount != 3 || stored.TotalUploadedBytes != 3*dropBoxMinBilledBytes {
		t.Fatalf("expected 3 uploads / %d billed bytes, got count=%d bytes=%d", 3*dropBoxMinBilledBytes, stored.UploadCount, stored.TotalUploadedBytes)
	}
	// 4th 0-byte upload MUST be blocked (cannot bypass MaxTotalSize infinitely!).
	zeroFH4 := makeMultipartFileHeader(t, "empty4.txt", nil)
	if _, err := svc.UploadToDropBox(ctx, box.Token, false, zeroFH4, ""); !errors.Is(err, ErrDropBoxLimitReached) && !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("expected 4th 0-byte upload to be rejected by quota, got %v", err)
	}

	// 3. Pre-encrypted PQ Drop-Box: bogus 64-hex AND malformed non-hex plaintext_sha256
	// must NOT block upload, must NOT poison File.SHA256, and must still decrypt cleanly!
	pqMaxTotal := int64(8 * 1024) // 8 KiB = 2 x 4096 B minimum-billed PQ uploads
	pqBox, err := svc.CreateDropBox(21, models.CreateDropBoxRequest{
		Title:        "PQ Untrusted SHA Box",
		FolderPath:   "/PQUntrusted",
		MaxTotalSize: &pqMaxTotal,
		PQPublicKey:  pub.String(),
	})
	if err != nil {
		t.Fatalf("CreateDropBox(PQ): %v", err)
	}

	cases := []struct {
		name           string
		submittedSHA   string
		wantAsserted   string
		wantSource     string
		plaintextBytes []byte
	}{
		{
			name:           "bogus_64hex_hash_does_not_poison_file_sha256",
			submittedSHA:   strings.Repeat("0", 64),
			wantAsserted:   strings.Repeat("0", 64),
			wantSource:     "client_asserted",
			plaintextBytes: []byte("real whistleblower payload"),
		},
		{
			name:           "malformed_nonhex_hash_ignored_and_0byte_billed_4096",
			submittedSHA:   "not-even-valid-hex!!!",
			wantAsserted:   "",
			wantSource:     "ciphertext_only",
			plaintextBytes: []byte{},
		},
	}

	for _, tc := range cases {
		initResp, err := svc.InitPreEncryptedUpload(pqBox.Token, true)
		if err != nil {
			t.Fatalf("%s: InitPreEncryptedUpload: %v", tc.name, err)
		}
		var ctBuf bytes.Buffer
		if _, _, err := crypto.EncryptStreamPQ(pub, initResp.ObjectKey, int64(len(tc.plaintextBytes)), bytes.NewReader(tc.plaintextBytes), &ctBuf); err != nil {
			t.Fatalf("%s: EncryptStreamPQ: %v", tc.name, err)
		}
		wantCTSum := sha256.Sum256(ctBuf.Bytes())
		wantCTHex := hex.EncodeToString(wantCTSum[:])

		fh := makeMultipartFileHeader(t, tc.name+".enc", ctBuf.Bytes())
		receipt, err := svc.UploadPreEncryptedToDropBox(ctx, pqBox.Token, true, initResp.UploadToken, fh, tc.name+".bin", "application/octet-stream", tc.submittedSHA, "")
		if err != nil {
			t.Fatalf("%s: UploadPreEncryptedToDropBox failed unexpectedly: %v", tc.name, err)
		}
		if receipt.CiphertextSHA256 != wantCTHex {
			t.Fatalf("%s: ciphertext_sha256=%q, want %q", tc.name, receipt.CiphertextSHA256, wantCTHex)
		}
		if receipt.PlaintextSHA256Asserted != tc.wantAsserted || receipt.SHA256Source != tc.wantSource {
			t.Fatalf("%s: asserted=%q source=%q, want %q / %q", tc.name, receipt.PlaintextSHA256Asserted, receipt.SHA256Source, tc.wantAsserted, tc.wantSource)
		}
		saved, err := fileRepo.FindByID(receipt.ID)
		if err != nil {
			t.Fatalf("%s: FindByID: %v", tc.name, err)
		}
		if saved.SHA256 != "" {
			t.Fatalf("%s: File.SHA256 must stay empty for untrusted pre-encrypted upload, got %q", tc.name, saved.SHA256)
		}

		// Offline PQ decryption succeeds cleanly!
		rc, _, err := backend.Get(ctx, initResp.ObjectKey)
		if err != nil {
			t.Fatalf("%s: backend.Get: %v", tc.name, err)
		}
		var dec bytes.Buffer
		if err := crypto.DecryptStreamPQ(priv, initResp.ObjectKey, rc, &dec); err != nil {
			_ = rc.Close()
			t.Fatalf("%s: DecryptStreamPQ: %v", tc.name, err)
		}
		_ = rc.Close()
		if !bytes.Equal(dec.Bytes(), tc.plaintextBytes) {
			t.Fatalf("%s: decrypted payload mismatch", tc.name)
		}
	}

	// Two small/0-byte pre-encrypted uploads exhausted the 8 KiB pqMaxTotal -> 3rd MUST fail!
	initResp3, err := svc.InitPreEncryptedUpload(pqBox.Token, true)
	if !errors.Is(err, ErrDropBoxLimitReached) {
		t.Fatalf("expected ErrDropBoxLimitReached after 2 x 4 KiB billed PQ uploads exhausted 8 KiB MaxTotalSize, got resp=%+v err=%v", initResp3, err)
	}
}




