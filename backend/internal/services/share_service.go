package services

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

var (
	ErrShareNotFound        = errors.New("share not found")
	ErrShareExpired         = errors.New("share link has expired")
	ErrShareLimitReached    = errors.New("download limit reached")
	ErrShareLocked          = errors.New("password required to access this share")
	ErrShareInvalidPassword = errors.New("invalid share password")
	ErrSharePreviewDisabled = errors.New("preview is disabled for this share")
)

// PublicShareTarget describes the resolved target for a public share download or preview request.
type PublicShareTarget struct {
	Share      *models.SharedFile
	File       *models.File
	IsZip      bool
	FolderName string
}

type ShareService struct {
	repo        *repositories.SharedFileRepository
	fileRepo    *repositories.FileRepository
	fileService *FileService
	jwtSecret   string
}

func NewShareService(
	repo *repositories.SharedFileRepository,
	fileRepo *repositories.FileRepository,
	fileService *FileService,
	jwtSecret string,
) *ShareService {
	return &ShareService{
		repo:        repo,
		fileRepo:    fileRepo,
		fileService: fileService,
		jwtSecret:   jwtSecret,
	}
}

func resolveShareOptions(reqLimit *int, reqAllowPreview *bool, burnAfterRead bool) (*int, bool, error) {
	if burnAfterRead {
		one := 1
		return &one, false, nil
	}
	if reqLimit != nil && *reqLimit <= 0 {
		return nil, false, fmt.Errorf("%w: download limit must be positive", ErrInvalidInput)
	}
	var limitCopy *int
	if reqLimit != nil {
		v := *reqLimit
		limitCopy = &v
	}
	allowPreview := true
	if reqAllowPreview != nil {
		allowPreview = *reqAllowPreview
	}
	return limitCopy, allowPreview, nil
}

func (s *ShareService) CreateShare(userID uint, fileID uuid.UUID, req models.CreateShareRequest) (*models.SharedFile, error) {
	file, err := s.fileRepo.FindByID(fileID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrFileNotFound
		}
		return nil, fmt.Errorf("failed to find file: %w", err)
	}
	if file.UserID != userID {
		return nil, ErrAccessDenied
	}

	// If an explicit folder marker UUID is passed, create a folder share seamlessly.
	if file.MimeType == "inode/directory" {
		return s.CreateFolderShare(userID, models.CreateFolderShareRequest{
			Path:          joinDirPath(file.VirtualPath, file.OriginalName),
			Password:      req.Password,
			Limit:         req.Limit,
			ExpiresAt:     req.ExpiresAt,
			AllowPreview:  req.AllowPreview,
			BurnAfterRead: req.BurnAfterRead,
		})
	}
	if file.IsE2EE {
		return nil, fmt.Errorf("%w: offline PQ-encrypted files cannot be shared via web links", ErrInvalidInput)
	}

	limit, allowPreview, err := resolveShareOptions(req.Limit, req.AllowPreview, req.BurnAfterRead)
	if err != nil {
		return nil, err
	}

	passwordHash, err := hashOptionalPassword(req.Password)
	if err != nil {
		return nil, err
	}

	token, err := generateToken(32)
	if err != nil {
		return nil, err
	}

	fileIDCopy := file.ID
	share := &models.SharedFile{
		Token:         token,
		UserID:        userID,
		ShareType:     models.ShareTypeFile,
		FileID:        &fileIDCopy,
		PasswordHash:  passwordHash,
		HasPassword:   passwordHash != "",
		AllowPreview:  allowPreview,
		BurnAfterRead: req.BurnAfterRead,
		Limit:         limit,
		ExpiresAt:     req.ExpiresAt,
		File:          file,
	}

	if err := s.repo.Create(share); err != nil {
		return nil, fmt.Errorf("failed to create share: %w", err)
	}

	return share, nil
}

func (s *ShareService) CreateFolderShare(userID uint, req models.CreateFolderShareRequest) (*models.SharedFile, error) {
	parentPath, folderName, folderPrefix, err := splitFolderPath(req.Path)
	if err != nil {
		return nil, err
	}

	exists, err := s.fileRepo.FolderExists(userID, parentPath, folderName, folderPrefix)
	if err != nil {
		return nil, fmt.Errorf("failed to check folder: %w", err)
	}
	if !exists {
		return nil, ErrFolderNotFound
	}

	limit, allowPreview, err := resolveShareOptions(req.Limit, req.AllowPreview, req.BurnAfterRead)
	if err != nil {
		return nil, err
	}

	passwordHash, err := hashOptionalPassword(req.Password)
	if err != nil {
		return nil, err
	}

	token, err := generateToken(32)
	if err != nil {
		return nil, err
	}

	share := &models.SharedFile{
		Token:         token,
		UserID:        userID,
		ShareType:     models.ShareTypeFolder,
		FileID:        nil,
		FolderPath:    folderPrefix,
		FolderName:    folderName,
		PasswordHash:  passwordHash,
		HasPassword:   passwordHash != "",
		AllowPreview:  allowPreview,
		BurnAfterRead: req.BurnAfterRead,
		Limit:         limit,
		ExpiresAt:     req.ExpiresAt,
	}

	if err := s.repo.Create(share); err != nil {
		return nil, fmt.Errorf("failed to create folder share: %w", err)
	}

	return share, nil
}

// SignShareAccess computes an HMAC-SHA256 cookie value proving the caller unlocked token.
func (s *ShareService) SignShareAccess(token string) string {
	mac := hmac.New(sha256.New, []byte(s.jwtSecret))
	mac.Write([]byte("share-access:" + token))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyShareAccess verifies an HMAC-SHA256 share unlock cookie in constant time.
func (s *ShareService) VerifyShareAccess(token, cookieVal string) bool {
	if token == "" || cookieVal == "" {
		return false
	}
	expected := s.SignShareAccess(token)
	return hmac.Equal([]byte(expected), []byte(cookieVal))
}

func (s *ShareService) loadActiveShare(token string) (*models.SharedFile, error) {
	share, err := s.repo.GetByToken(token)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrShareNotFound
		}
		return nil, fmt.Errorf("failed to lookup share: %w", err)
	}

	if share.ExpiresAt != nil && time.Now().After(*share.ExpiresAt) {
		return nil, ErrShareExpired
	}
	if share.Limit != nil && share.Downloads >= *share.Limit {
		return nil, ErrShareLimitReached
	}

	shareType := share.ShareType
	if shareType == "" {
		shareType = models.ShareTypeFile
		share.ShareType = shareType
	}

	if shareType == models.ShareTypeFile && share.File == nil {
		return nil, ErrFileNotFound
	}

	return share, nil
}

// GetPublicShareInfo returns sanitized metadata safe for unauthenticated public clients.
// It never exposes ObjectKey, PasswordHash, internal FolderPath, or owner Email.
func (s *ShareService) GetPublicShareInfo(token string, unlocked bool) (*models.PublicShareInfo, error) {
	share, err := s.loadActiveShare(token)
	if err != nil {
		return nil, err
	}

	hasPassword := share.PasswordHash != ""
	locked := hasPassword && !unlocked

	info := &models.PublicShareInfo{
		Token:         share.Token,
		ShareType:     share.ShareType,
		HasPassword:   hasPassword,
		Locked:        locked,
		AllowPreview:  share.AllowPreview,
		BurnAfterRead: share.BurnAfterRead,
		Downloads:     share.Downloads,
		Limit:         share.Limit,
		ExpiresAt:     share.ExpiresAt,
		CreatedAt:     share.CreatedAt,
	}

	if share.ShareType == models.ShareTypeFile {
		info.Name = share.File.OriginalName
		info.Size = share.File.Size
		info.MimeType = share.File.MimeType
		if !locked {
			info.File = &models.PublicFileMeta{
				ID:           share.File.ID,
				OriginalName: share.File.OriginalName,
				VirtualPath:  "/",
				MimeType:     share.File.MimeType,
				Size:         share.File.Size,
				HasThumbnail: share.File.HasThumbnail,
				CreatedAt:    share.File.CreatedAt,
			}
		}
		return info, nil
	}

	// Folder share
	folderPrefix := normalizeDirPath(share.FolderPath)
	folderName := share.FolderName
	if folderName == "" {
		folderName = path.Base(strings.TrimSuffix(folderPrefix, "/"))
	}
	info.Name = folderName
	info.MimeType = "inode/directory"

	allFiles, err := s.fileRepo.FindAllRecursively(share.UserID, folderPrefix)
	if err != nil {
		return nil, fmt.Errorf("failed to list shared folder contents: %w", err)
	}

	var totalSize int64
	publicFiles := make([]models.PublicFileMeta, 0, len(allFiles))
	for _, f := range allFiles {
		if f.MimeType == "inode/directory" {
			continue
		}
		totalSize += f.Size
		if !locked {
			relPath := "/" + strings.TrimPrefix(normalizeDirPath(f.VirtualPath), folderPrefix)
			publicFiles = append(publicFiles, models.PublicFileMeta{
				ID:           f.ID,
				OriginalName: f.OriginalName,
				VirtualPath:  relPath,
				MimeType:     f.MimeType,
				Size:         f.Size,
				HasThumbnail: f.HasThumbnail,
				CreatedAt:    f.CreatedAt,
			})
		}
	}

	info.Size = totalSize
	if !locked {
		info.Files = publicFiles
	}

	return info, nil
}

// VerifySharePassword checks password against the share's Argon2id (or legacy bcrypt) hash.
func (s *ShareService) VerifySharePassword(token, password string) error {
	share, err := s.loadActiveShare(token)
	if err != nil {
		return err
	}
	if share.PasswordHash == "" {
		return nil
	}
	ok, _, err := crypto.VerifyPassword(share.PasswordHash, password)
	if err != nil || !ok {
		return ErrShareInvalidPassword
	}
	return nil
}

// ResolvePublicShareTarget validates share access (active, unlocked, preview permission)
// and resolves the target file or folder ZIP before HTTP headers are written.
func (s *ShareService) ResolvePublicShareTarget(token string, fileID *uuid.UUID, unlocked bool, isDownload bool) (*PublicShareTarget, error) {
	share, err := s.loadActiveShare(token)
	if err != nil {
		return nil, err
	}

	if share.PasswordHash != "" && !unlocked {
		return nil, ErrShareLocked
	}
	if !isDownload && (!share.AllowPreview || share.BurnAfterRead) {
		return nil, ErrSharePreviewDisabled
	}

	if share.ShareType == models.ShareTypeFile {
		if fileID != nil && *fileID != share.File.ID {
			return nil, ErrFileNotFound
		}
		if share.File.IsE2EE {
			return nil, fmt.Errorf("%w: offline PQ-encrypted files cannot be shared via web links", ErrInvalidInput)
		}
		return &PublicShareTarget{
			Share: share,
			File:  share.File,
			IsZip: false,
		}, nil
	}

	// Folder share
	folderPrefix := normalizeDirPath(share.FolderPath)
	if fileID != nil {
		file, err := s.fileRepo.FindByID(*fileID)
		if err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil, ErrFileNotFound
			}
			return nil, fmt.Errorf("failed to find shared file: %w", err)
		}
		if file.UserID != share.UserID || file.MimeType == "inode/directory" {
			return nil, ErrFileNotFound
		}
		if !strings.HasPrefix(normalizeDirPath(file.VirtualPath), folderPrefix) {
			return nil, ErrFileNotFound
		}
		if file.IsE2EE {
			return nil, fmt.Errorf("%w: offline PQ-encrypted files cannot be shared via web links", ErrInvalidInput)
		}
		return &PublicShareTarget{
			Share: share,
			File:  file,
			IsZip: false,
		}, nil
	}

	if !isDownload {
		return nil, fmt.Errorf("%w: file_id is required to preview a file inside a shared folder", ErrInvalidInput)
	}

	folderName := share.FolderName
	if folderName == "" {
		folderName = path.Base(strings.TrimSuffix(folderPrefix, "/"))
	}
	return &PublicShareTarget{
		Share:      share,
		IsZip:      true,
		FolderName: folderName,
	}, nil
}

// ConsumeDownloadSlot atomically increments the share download counter while enforcing
// both limit and expiration in a single SQL statement.
func (s *ShareService) ConsumeDownloadSlot(token string) error {
	ok, err := s.repo.TryIncrementDownloads(token)
	if err != nil {
		return fmt.Errorf("failed to increment share downloads: %w", err)
	}
	if !ok {
		share, lookupErr := s.repo.GetByToken(token)
		if lookupErr == nil && share.ExpiresAt != nil && time.Now().After(*share.ExpiresAt) {
			return ErrShareExpired
		}
		return ErrShareLimitReached
	}
	return nil
}

// BurnIfRequired permanently deletes a Burn-After-Read share record once its download completes.
func (s *ShareService) BurnIfRequired(token string) error {
	if token == "" {
		return nil
	}
	return s.repo.DeleteIfBurnAfterRead(token)
}

// StreamTarget writes the resolved target file (with optional byteRange) or folder ZIP to dst.
func (s *ShareService) StreamTarget(ctx context.Context, target *PublicShareTarget, byteRange *utils.ByteRange, dst io.Writer) error {
	if target == nil {
		return ErrShareNotFound
	}
	if target.IsZip {
		return s.fileService.DownloadFolderAsZip(ctx, target.Share.FolderPath, target.Share.UserID, dst)
	}
	return s.fileService.StreamFile(ctx, target.File, byteRange, dst)
}

// StreamPublicShare enforces share rules, atomically increments downloads when isDownload is true,
// and streams either a single file (with Range support) or a recursive folder ZIP to dst.
func (s *ShareService) StreamPublicShare(
	ctx context.Context,
	token string,
	fileID *uuid.UUID,
	unlocked bool,
	byteRange *utils.ByteRange,
	isDownload bool,
	dst io.Writer,
) error {
	target, err := s.ResolvePublicShareTarget(token, fileID, unlocked, isDownload)
	if err != nil {
		return err
	}

	if isDownload {
		if err := s.ConsumeDownloadSlot(token); err != nil {
			return err
		}
		if target.Share != nil && target.Share.BurnAfterRead {
			defer func() {
				_ = s.BurnIfRequired(token)
			}()
		}
	}

	return s.StreamTarget(ctx, target, byteRange, dst)
}

func (s *ShareService) ListUserShares(userID uint) ([]models.SharedFile, error) {
	shares, err := s.repo.GetByUserID(userID)
	if err != nil {
		return nil, err
	}
	if shares == nil {
		return []models.SharedFile{}, nil
	}
	return shares, nil
}

func (s *ShareService) RevokeShare(userID uint, token string) error {
	share, err := s.repo.GetByToken(token)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrShareNotFound
		}
		return err
	}

	if share.UserID != userID {
		return ErrAccessDenied
	}

	return s.repo.Delete(token)
}

func hashOptionalPassword(password string) (string, error) {
	if password == "" {
		return "", nil
	}
	hash, err := crypto.HashPassword(password)
	if err != nil {
		if errors.Is(err, crypto.ErrPasswordTooLong) {
			return "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		return "", fmt.Errorf("failed to hash share password: %w", err)
	}
	return hash, nil
}

func generateToken(length int) (string, error) {
	b := make([]byte, length)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
