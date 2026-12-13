package services

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"mime/multipart"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"gorm.io/gorm"
)

const (
	dropBoxMaxTitleRunes    = 120
	dropBoxMaxDescRunes     = 500
	dropBoxMaxSenderRunes   = 40
	dropBoxMaxCombinedRunes = 200
)

var (
	ErrDropBoxNotFound        = errors.New("drop-box not found")
	ErrDropBoxInactive        = errors.New("drop-box is currently paused")
	ErrDropBoxExpired         = errors.New("drop-box link has expired")
	ErrDropBoxLimitReached    = errors.New("drop-box upload limit reached")
	ErrDropBoxLocked          = errors.New("password required to access this drop-box")
	ErrDropBoxInvalidPassword = errors.New("invalid drop-box password")
)

// DropBoxStore defines persistence operations required by DropBoxService.
type DropBoxStore interface {
	Create(box *models.DropBox) error
	GetByToken(token string) (*models.DropBox, error)
	GetByUserID(userID uint) ([]models.DropBox, error)
	Update(box *models.DropBox) error
	Delete(token string) error
	TryReserveUpload(token string, fileSize int64) (bool, error)
	ReleaseUploadReservation(token string, fileSize int64) error
}

// DropBoxFileUploader defines the file service operations required by DropBoxService.
type DropBoxFileUploader interface {
	UploadDropBoxFileWithPath(ctx context.Context, userID uint, fileHeader *multipart.FileHeader, virtualPath, folderName string) (*models.File, error)
	UploadPQFileWithPath(ctx context.Context, userID uint, fileHeader *multipart.FileHeader, virtualPath, folderName string, recipientPub *crypto.HybridPublicKey) (*models.File, error)
	CreateFolder(userID uint, virtualPath, folderName string) (*models.File, error)
}

// Compile-time interface satisfaction checks.
var (
	_ DropBoxStore        = (*repositories.DropBoxRepository)(nil)
	_ DropBoxFileUploader = (*FileService)(nil)
)

type DropBoxService struct {
	repo          DropBoxStore
	fileService   DropBoxFileUploader
	quotaProvider QuotaProvider
	jwtSecret     string
}

func NewDropBoxService(
	repo DropBoxStore,
	fileService DropBoxFileUploader,
	quotaProvider QuotaProvider,
	jwtSecret string,
) *DropBoxService {
	return &DropBoxService{
		repo:          repo,
		fileService:   fileService,
		quotaProvider: quotaProvider,
		jwtSecret:     jwtSecret,
	}
}

func (s *DropBoxService) CreateDropBox(userID uint, req models.CreateDropBoxRequest) (*models.DropBox, error) {
	title := strings.TrimSpace(req.Title)
	if title == "" {
		return nil, fmt.Errorf("%w: title is required", ErrInvalidInput)
	}
	if utf8.RuneCountInString(title) > dropBoxMaxTitleRunes {
		return nil, fmt.Errorf("%w: title must be at most %d characters", ErrInvalidInput, dropBoxMaxTitleRunes)
	}

	description := strings.TrimSpace(req.Description)
	if utf8.RuneCountInString(description) > dropBoxMaxDescRunes {
		return nil, fmt.Errorf("%w: description must be at most %d characters", ErrInvalidInput, dropBoxMaxDescRunes)
	}

	rawPath := strings.TrimSpace(req.FolderPath)
	if rawPath == "" {
		rawPath = "/"
	}
	cleanPath, err := utils.SanitizePath(rawPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	cleanPath = normalizeDirPath(cleanPath)

	maxFileSize := models.DefaultDropBoxMaxFileSize
	if req.MaxFileSize != nil {
		if *req.MaxFileSize < 0 {
			return nil, fmt.Errorf("%w: max_file_size must be positive", ErrInvalidInput)
		}
		if *req.MaxFileSize > 0 {
			maxFileSize = *req.MaxFileSize
		}
	}
	if s.quotaProvider != nil {
		if globalMax := s.quotaProvider.GetMaxUploadSize(); globalMax > 0 && maxFileSize > globalMax {
			maxFileSize = globalMax
		}
	}

	maxTotalSize := models.DefaultDropBoxMaxTotalSize
	if req.MaxTotalSize != nil {
		if *req.MaxTotalSize < 0 {
			return nil, fmt.Errorf("%w: max_total_size must be positive", ErrInvalidInput)
		}
		if *req.MaxTotalSize > 0 {
			maxTotalSize = *req.MaxTotalSize
		}
	}
	if maxTotalSize > 0 && maxFileSize > maxTotalSize {
		maxFileSize = maxTotalSize
	}

	var maxFiles *int
	if req.MaxFiles != nil {
		if *req.MaxFiles <= 0 {
			return nil, fmt.Errorf("%w: max_files must be positive", ErrInvalidInput)
		}
		v := *req.MaxFiles
		maxFiles = &v
	}

	var pqPublicKey, pqFingerprint string
	var isPQEncrypted bool
	if trimmedPQKey := strings.TrimSpace(req.PQPublicKey); trimmedPQKey != "" {
		pub, parseErr := crypto.ParseHybridPublicKey(trimmedPQKey)
		if parseErr != nil {
			return nil, fmt.Errorf("%w: invalid pq_public_key: %v", ErrInvalidInput, parseErr)
		}
		pqPublicKey = pub.String()
		pqFingerprint = pub.Fingerprint()
		isPQEncrypted = true
	}

	passwordHash, err := hashDropBoxPassword(req.Password)
	if err != nil {
		return nil, err
	}

	if err := s.ensureFolderExists(userID, cleanPath); err != nil {
		return nil, err
	}

	token, err := generateToken(32)
	if err != nil {
		return nil, fmt.Errorf("failed to generate drop-box token: %w", err)
	}

	box := &models.DropBox{
		Token:              token,
		UserID:             userID,
		Title:              title,
		Description:        description,
		FolderPath:         cleanPath,
		PasswordHash:       passwordHash,
		HasPassword:        passwordHash != "",
		MaxFileSize:        maxFileSize,
		MaxTotalSize:       maxTotalSize,
		MaxFiles:           maxFiles,
		UploadCount:        0,
		TotalUploadedBytes: 0,
		IsActive:           true,
		ExpiresAt:          req.ExpiresAt,
		PQPublicKey:        pqPublicKey,
		IsPQEncrypted:      isPQEncrypted,
		PQFingerprint:      pqFingerprint,
	}

	if err := s.repo.Create(box); err != nil {
		return nil, fmt.Errorf("failed to create drop-box: %w", err)
	}
	enrichDropBoxPQFields(box)

	return box, nil
}

func enrichDropBoxPQFields(box *models.DropBox) {
	if box == nil {
		return
	}
	trimmed := strings.TrimSpace(box.PQPublicKey)
	if trimmed == "" {
		box.IsPQEncrypted = false
		box.PQFingerprint = ""
		return
	}
	box.IsPQEncrypted = true
	if pub, err := crypto.ParseHybridPublicKey(trimmed); err == nil {
		box.PQFingerprint = pub.Fingerprint()
	}
}

func (s *DropBoxService) ensureFolderExists(userID uint, folderPath string) error {
	if s.fileService == nil || folderPath == "/" {
		return nil
	}
	trimmed := strings.Trim(folderPath, "/")
	if trimmed == "" {
		return nil
	}
	parent := "/"
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" {
			continue
		}
		if _, err := s.fileService.CreateFolder(userID, parent, seg); err != nil && !errors.Is(err, ErrFolderExists) {
			return fmt.Errorf("failed to ensure drop-box folder %s: %w", folderPath, err)
		}
		parent = joinDirPath(parent, seg)
	}
	return nil
}

func (s *DropBoxService) ListUserDropBoxes(userID uint) ([]models.DropBox, error) {
	boxes, err := s.repo.GetByUserID(userID)
	if err != nil {
		return nil, err
	}
	if boxes == nil {
		return []models.DropBox{}, nil
	}
	for i := range boxes {
		enrichDropBoxPQFields(&boxes[i])
	}
	return boxes, nil
}

func (s *DropBoxService) ToggleDropBox(userID uint, token string) (*models.DropBox, error) {
	box, err := s.repo.GetByToken(token)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrDropBoxNotFound
		}
		return nil, err
	}
	if box.UserID != userID {
		return nil, ErrAccessDenied
	}

	box.IsActive = !box.IsActive
	if err := s.repo.Update(box); err != nil {
		return nil, fmt.Errorf("failed to toggle drop-box: %w", err)
	}
	enrichDropBoxPQFields(box)
	return box, nil
}

func (s *DropBoxService) DeleteDropBox(userID uint, token string) error {
	box, err := s.repo.GetByToken(token)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrDropBoxNotFound
		}
		return err
	}
	if box.UserID != userID {
		return ErrAccessDenied
	}
	return s.repo.Delete(token)
}

// SignDropBoxAccess computes an HMAC-SHA256 cookie value proving the caller unlocked token.
func (s *DropBoxService) SignDropBoxAccess(token string) string {
	mac := hmac.New(sha256.New, []byte(s.jwtSecret))
	mac.Write([]byte("dropbox-access:" + token))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyDropBoxAccess verifies an HMAC-SHA256 drop-box unlock cookie in constant time.
func (s *DropBoxService) VerifyDropBoxAccess(token, cookieVal string) bool {
	if token == "" || cookieVal == "" {
		return false
	}
	expected := s.SignDropBoxAccess(token)
	return hmac.Equal([]byte(expected), []byte(cookieVal))
}

func (s *DropBoxService) loadActiveDropBox(token string) (*models.DropBox, error) {
	box, err := s.repo.GetByToken(token)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrDropBoxNotFound
		}
		return nil, fmt.Errorf("failed to lookup drop-box: %w", err)
	}

	if !box.IsActive {
		return nil, ErrDropBoxInactive
	}
	if box.ExpiresAt != nil && time.Now().After(*box.ExpiresAt) {
		return nil, ErrDropBoxExpired
	}
	if box.MaxFiles != nil && box.UploadCount >= *box.MaxFiles {
		return nil, ErrDropBoxLimitReached
	}
	if box.MaxTotalSize > 0 && box.TotalUploadedBytes >= box.MaxTotalSize {
		return nil, ErrDropBoxLimitReached
	}

	return box, nil
}

// GetPublicDropBoxInfo returns sanitized metadata safe for unauthenticated public clients.
// It never exposes FolderPath, PasswordHash, UserID, or owner details.
func (s *DropBoxService) GetPublicDropBoxInfo(token string, unlocked bool) (*models.PublicDropBoxInfo, error) {
	box, err := s.loadActiveDropBox(token)
	if err != nil {
		return nil, err
	}
	enrichDropBoxPQFields(box)

	hasPassword := box.PasswordHash != ""
	locked := hasPassword && !unlocked

	var remainingBytes int64
	if box.MaxTotalSize > 0 {
		remainingBytes = box.MaxTotalSize - box.TotalUploadedBytes
		if remainingBytes < 0 {
			remainingBytes = 0
		}
	}

	return &models.PublicDropBoxInfo{
		Token:          box.Token,
		Title:          box.Title,
		Description:    box.Description,
		HasPassword:    hasPassword,
		Locked:         locked,
		IsPQEncrypted:  box.IsPQEncrypted,
		PQFingerprint:  box.PQFingerprint,
		MaxFileSize:    box.MaxFileSize,
		MaxTotalSize:   box.MaxTotalSize,
		RemainingBytes: remainingBytes,
		MaxFiles:       box.MaxFiles,
		UploadCount:    box.UploadCount,
		ExpiresAt:      box.ExpiresAt,
		CreatedAt:      box.CreatedAt,
	}, nil
}

// VerifyDropBoxPassword validates a password against the drop-box Argon2id (or legacy bcrypt) hash.
func (s *DropBoxService) VerifyDropBoxPassword(token, password string) error {
	box, err := s.loadActiveDropBox(token)
	if err != nil {
		return err
	}
	if box.PasswordHash == "" {
		return nil
	}
	ok, _, err := crypto.VerifyPassword(box.PasswordHash, password)
	if err != nil || !ok {
		return ErrDropBoxInvalidPassword
	}
	return nil
}

// PreflightUpload validates that a drop-box is active, unlocked, and within limits before
// parsing a potentially large multipart upload body.
func (s *DropBoxService) PreflightUpload(token string, unlocked bool) (*models.DropBox, error) {
	box, err := s.loadActiveDropBox(token)
	if err != nil {
		return nil, err
	}
	if box.PasswordHash != "" && !unlocked {
		return nil, ErrDropBoxLocked
	}
	return box, nil
}

// UploadToDropBox enforces access, file size, atomic quota reservation, filename sanitization,
// on-the-fly encryption into the owner's target folder (using offline PQ KEM when configured),
// and rollback on failure.
func (s *DropBoxService) UploadToDropBox(
	ctx context.Context,
	token string,
	unlocked bool,
	fileHeader *multipart.FileHeader,
	senderName string,
) (*models.DropBoxUploadReceipt, error) {
	if fileHeader == nil {
		return nil, fmt.Errorf("%w: file is required", ErrInvalidInput)
	}
	if fileHeader.Size < 0 {
		return nil, fmt.Errorf("%w: negative file size", ErrInvalidInput)
	}

	box, err := s.PreflightUpload(token, unlocked)
	if err != nil {
		return nil, err
	}

	if box.MaxFileSize > 0 && fileHeader.Size > box.MaxFileSize {
		return nil, fmt.Errorf("%w: max file size for this drop-box is %d bytes", ErrFileTooLarge, box.MaxFileSize)
	}

	var recipientPub *crypto.HybridPublicKey
	if trimmedPQKey := strings.TrimSpace(box.PQPublicKey); trimmedPQKey != "" {
		recipientPub, err = crypto.ParseHybridPublicKey(trimmedPQKey)
		if err != nil {
			return nil, fmt.Errorf("drop-box has invalid pq_public_key: %w", err)
		}
	}

	finalName, err := FormatDropBoxFilename(fileHeader.Filename, senderName)
	if err != nil {
		return nil, err
	}

	reserved, err := s.repo.TryReserveUpload(token, fileHeader.Size)
	if err != nil {
		return nil, fmt.Errorf("failed to reserve drop-box upload slot: %w", err)
	}
	if !reserved {
		return nil, s.classifyReservationFailure(token, fileHeader.Size)
	}

	headerCopy := *fileHeader
	headerCopy.Filename = finalName

	var uploaded *models.File
	if recipientPub != nil {
		uploaded, err = s.fileService.UploadPQFileWithPath(ctx, box.UserID, &headerCopy, box.FolderPath, "", recipientPub)
	} else {
		uploaded, err = s.fileService.UploadDropBoxFileWithPath(ctx, box.UserID, &headerCopy, box.FolderPath, "")
	}
	if err != nil {
		if relErr := s.repo.ReleaseUploadReservation(token, fileHeader.Size); relErr != nil {
			log.Printf("Warning: failed to release drop-box %s upload reservation: %v", token, relErr)
		}
		return nil, err
	}

	return &models.DropBoxUploadReceipt{
		ID:           uploaded.ID,
		OriginalName: uploaded.OriginalName,
		Size:         uploaded.Size,
		MimeType:     uploaded.MimeType,
		CreatedAt:    uploaded.CreatedAt,
	}, nil
}

func (s *DropBoxService) classifyReservationFailure(token string, fileSize int64) error {
	box, err := s.repo.GetByToken(token)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrDropBoxNotFound
		}
		return ErrDropBoxLimitReached
	}
	if !box.IsActive {
		return ErrDropBoxInactive
	}
	if box.ExpiresAt != nil && time.Now().After(*box.ExpiresAt) {
		return ErrDropBoxExpired
	}
	if box.MaxFiles != nil && box.UploadCount >= *box.MaxFiles {
		return ErrDropBoxLimitReached
	}
	if box.MaxTotalSize > 0 && box.TotalUploadedBytes >= box.MaxTotalSize {
		return ErrDropBoxLimitReached
	}
	if box.MaxTotalSize > 0 && box.TotalUploadedBytes+fileSize > box.MaxTotalSize {
		return fmt.Errorf("%w: file exceeds remaining drop-box capacity", ErrFileTooLarge)
	}
	return ErrDropBoxLimitReached
}

// SanitizeDropBoxSender strips control characters, path separators, and unsafe filename characters,
// returning a trimmed sender name of at most 40 runes (or "" if nothing safe remains).
func SanitizeDropBoxSender(sender string) string {
	valid := strings.ToValidUTF8(sender, "")
	var b strings.Builder
	b.Grow(len(valid))
	for _, r := range valid {
		if r < 0x20 || r == 0x7f {
			continue
		}
		if r == '/' || r == '\\' || strings.ContainsRune(`<>:"|?*`, r) {
			continue
		}
		b.WriteRune(r)
	}
	cleaned := strings.TrimSpace(b.String())
	if cleaned == "" || cleaned == "." || cleaned == ".." {
		return ""
	}
	cleaned = truncateRunes(cleaned, dropBoxMaxSenderRunes)
	cleaned = strings.TrimSpace(cleaned)
	if cleaned == "." || cleaned == ".." {
		return ""
	}
	return cleaned
}

// FormatDropBoxFilename sanitizes originalName and optionally prefixes a sanitized senderName
// ("<Sender> - <filename>"), safely truncating prefixed names to 200 runes while preserving extension.
func FormatDropBoxFilename(originalName, senderName string) (string, error) {
	cleanFilename, err := utils.SanitizeFilename(originalName)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	cleanSender := SanitizeDropBoxSender(senderName)
	if cleanSender == "" {
		return cleanFilename, nil
	}

	combined := cleanSender + " - " + cleanFilename
	if utf8.RuneCountInString(combined) > dropBoxMaxCombinedRunes {
		ext := filepath.Ext(cleanFilename)
		extRunes := utf8.RuneCountInString(ext)
		if ext != "" && extRunes < 32 && extRunes < dropBoxMaxCombinedRunes-1 {
			stem := strings.TrimSuffix(combined, ext)
			stem = strings.TrimSpace(truncateRunes(stem, dropBoxMaxCombinedRunes-extRunes))
			if stem == "" {
				stem = "file"
			}
			combined = stem + ext
		} else {
			combined = strings.TrimSpace(truncateRunes(combined, dropBoxMaxCombinedRunes))
		}
	}

	finalName, err := utils.SanitizeFilename(combined)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return finalName, nil
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	count := 0
	for i := range s {
		if count == maxRunes {
			return s[:i]
		}
		count++
	}
	return s
}

func hashDropBoxPassword(password string) (string, error) {
	if password == "" {
		return "", nil
	}
	hash, err := crypto.HashPassword(password)
	if err != nil {
		if errors.Is(err, crypto.ErrPasswordTooLong) {
			return "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		return "", fmt.Errorf("failed to hash drop-box password: %w", err)
	}
	return hash, nil
}
