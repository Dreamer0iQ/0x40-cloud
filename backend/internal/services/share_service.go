package services

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"path"
	"strconv"
	"strings"
	"sync"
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
	Share           *models.SharedFile
	File            *models.File
	IsZip           bool
	IsZK            bool
	ZKObjectKey     string
	ZKCiphertextLen int64
	FolderName      string
}

// ShareStore defines persistence operations required by ShareService.
type ShareStore interface {
	Create(share *models.SharedFile) error
	GetByToken(token string) (*models.SharedFile, error)
	GetByUserID(userID uint) ([]models.SharedFile, error)
	Delete(token string) error
	TryIncrementDownloads(token string) (bool, error)
	DeleteIfBurnAfterRead(token string) error
}

// ShareFileStore defines file metadata lookup operations required by ShareService.
type ShareFileStore interface {
	FindByID(id uuid.UUID) (*models.File, error)
	FolderExists(userID uint, parentPath, folderName, folderPrefix string) (bool, error)
	FindAllRecursively(userID uint, virtualPathPrefix string) ([]models.File, error)
}

// ShareFileService defines streaming and ZK raw-ciphertext operations required by ShareService.
type ShareFileService interface {
	StreamFile(ctx context.Context, file *models.File, byteRange *utils.ByteRange, dst io.Writer) error
	DownloadFolderAsZip(ctx context.Context, folderPath string, userID uint, dst io.Writer) error
	StoreRawCiphertext(ctx context.Context, userID uint, objectKey string, plaintextSize int64, encryptedSize int64, r io.Reader) error
	StatRawObjectKey(ctx context.Context, objectKey string) (int64, error)
	StreamRawObjectKey(ctx context.Context, objectKey string, byteRange *utils.ByteRange, dst io.Writer) error
	DeleteRawObjectKey(ctx context.Context, objectKey string) error
}

const shareMaxSenderNoteRunes = 500

// BrandingProvider supplies public instance branding metadata.
type BrandingProvider interface {
	GetPublicBranding() models.PublicBrandingDTO
}

// ShareThumbnailService is an optional extension of ShareFileService for serving
// decrypted JPEG thumbnails of shared images.
type ShareThumbnailService interface {
	GetThumbnailBytes(ctx context.Context, fileID uuid.UUID, userID uint) ([]byte, error)
}

var (
	_ ShareStore            = (*repositories.SharedFileRepository)(nil)
	_ ShareFileStore        = (*repositories.FileRepository)(nil)
	_ ShareFileService      = (*FileService)(nil)
	_ ShareThumbnailService = (*FileService)(nil)
	_ BrandingProvider      = (*SettingsService)(nil)
)

type ShareService struct {
	repo             ShareStore
	fileRepo         ShareFileStore
	fileService      ShareFileService
	jwtSecret        string
	brandingProvider BrandingProvider
	notifier         Notifier
	auditRecorder    AuditRecorder

	zkKeyLocksMu sync.Mutex
	zkKeyLocks   map[string]*fileLockEntry
}

func NewShareService(
	repo *repositories.SharedFileRepository,
	fileRepo *repositories.FileRepository,
	fileService *FileService,
	jwtSecret string,
) *ShareService {
	var (
		sRepo ShareStore
		fRepo ShareFileStore
		fSvc  ShareFileService
	)
	if repo != nil {
		sRepo = repo
	}
	if fileRepo != nil {
		fRepo = fileRepo
	}
	if fileService != nil {
		fSvc = fileService
	}
	return newShareServiceWithStores(sRepo, fRepo, fSvc, jwtSecret)
}

func newShareServiceWithStores(
	repo ShareStore,
	fileRepo ShareFileStore,
	fileService ShareFileService,
	jwtSecret string,
) *ShareService {
	return &ShareService{
		repo:        repo,
		fileRepo:    fileRepo,
		fileService: fileService,
		jwtSecret:   jwtSecret,
	}
}

// SetBrandingProvider attaches an optional branding provider for public share pages.
func (s *ShareService) SetBrandingProvider(provider BrandingProvider) {
	s.brandingProvider = provider
}

// SetNotifier attaches an optional non-blocking notifier for share download/burn alerts.
func (s *ShareService) SetNotifier(notifier Notifier) {
	s.notifier = notifier
}

// SetAuditRecorder attaches an optional tamper-evident audit recorder (SEC-28).
func (s *ShareService) SetAuditRecorder(recorder AuditRecorder) {
	s.auditRecorder = recorder
}

func (s *ShareService) recordAudit(ctx context.Context, fallbackUserID uint, action, target string, metadata map[string]any) {
	if s.auditRecorder == nil {
		return
	}
	actor := auditActorFromContext(ctx)
	actorID := actor.UserID
	if actorID == 0 {
		actorID = fallbackUserID
	}
	s.auditRecorder.Record(actorID, actor.Username, action, target, actor.IP, metadata)
}

func (s *ShareService) lockZKObjectKey(objectKey string) func() {
	s.zkKeyLocksMu.Lock()
	if s.zkKeyLocks == nil {
		s.zkKeyLocks = make(map[string]*fileLockEntry)
	}
	entry, ok := s.zkKeyLocks[objectKey]
	if !ok {
		entry = &fileLockEntry{}
		s.zkKeyLocks[objectKey] = entry
	}
	entry.refs++
	s.zkKeyLocksMu.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		s.zkKeyLocksMu.Lock()
		entry.refs--
		if entry.refs == 0 && s.zkKeyLocks[objectKey] == entry {
			delete(s.zkKeyLocks, objectKey)
		}
		s.zkKeyLocksMu.Unlock()
	}
}

func (s *ShareService) getBranding() models.PublicBrandingDTO {
	if s.brandingProvider != nil {
		b := s.brandingProvider.GetPublicBranding()
		if strings.TrimSpace(b.InstanceName) != "" {
			return b
		}
		b.InstanceName = models.DefaultInstanceName
		return b
	}
	return models.PublicBrandingDTO{InstanceName: models.DefaultInstanceName}
}

func sanitizeSenderNote(raw string) string {
	clean := strings.TrimSpace(strings.ToValidUTF8(raw, ""))
	if clean == "" {
		return ""
	}
	return strings.TrimSpace(truncateRunes(clean, shareMaxSenderNoteRunes))
}

func shareDisplayName(share *models.SharedFile) string {
	if share == nil {
		return "Shared item"
	}
	switch {
	case share.IsZK && share.ZKFileName != "":
		return share.ZKFileName
	case share.ShareType == models.ShareTypeFolder:
		if share.FolderName != "" {
			return share.FolderName
		}
		return path.Base(strings.TrimSuffix(normalizeDirPath(share.FolderPath), "/"))
	case share.File != nil && share.File.OriginalName != "":
		return share.File.OriginalName
	default:
		return "Shared item"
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
		// SEC-34: Disable inline preview when a download limit is enforced so callers cannot
		// bypass the download quota via unlimited /preview requests.
		return limitCopy, false, nil
	}
	allowPreview := true
	if reqAllowPreview != nil {
		allowPreview = *reqAllowPreview
	}
	return limitCopy, allowPreview, nil
}

func (s *ShareService) CreateShare(userID uint, fileID uuid.UUID, req models.CreateShareRequest) (*models.SharedFile, error) {
	return s.CreateShareWithContext(context.Background(), userID, fileID, req)
}

func (s *ShareService) CreateShareWithContext(ctx context.Context, userID uint, fileID uuid.UUID, req models.CreateShareRequest) (*models.SharedFile, error) {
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
		return s.CreateFolderShareWithContext(ctx, userID, models.CreateFolderShareRequest{
			Path:          joinDirPath(file.VirtualPath, file.OriginalName),
			Password:      req.Password,
			Limit:         req.Limit,
			ExpiresAt:     req.ExpiresAt,
			AllowPreview:  req.AllowPreview,
			BurnAfterRead: req.BurnAfterRead,
			SenderNote:    req.SenderNote,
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
		SenderNote:    sanitizeSenderNote(req.SenderNote),
		Limit:         limit,
		ExpiresAt:     req.ExpiresAt,
		File:          file,
	}

	if err := s.repo.Create(share); err != nil {
		return nil, fmt.Errorf("failed to create share: %w", err)
	}

	s.recordAudit(ctx, userID, "share.create", file.ID.String(), map[string]any{
		"share_type":      share.ShareType,
		"has_password":    share.HasPassword,
		"burn_after_read": share.BurnAfterRead,
		"allow_preview":   share.AllowPreview,
		"is_zk":           false,
	})

	return share, nil
}

func (s *ShareService) CreateFolderShare(userID uint, req models.CreateFolderShareRequest) (*models.SharedFile, error) {
	return s.CreateFolderShareWithContext(context.Background(), userID, req)
}

func (s *ShareService) CreateFolderShareWithContext(ctx context.Context, userID uint, req models.CreateFolderShareRequest) (*models.SharedFile, error) {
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
		SenderNote:    sanitizeSenderNote(req.SenderNote),
		Limit:         limit,
		ExpiresAt:     req.ExpiresAt,
	}

	if err := s.repo.Create(share); err != nil {
		return nil, fmt.Errorf("failed to create folder share: %w", err)
	}

	s.recordAudit(ctx, userID, "share.create", share.FolderPath, map[string]any{
		"share_type":      share.ShareType,
		"has_password":    share.HasPassword,
		"burn_after_read": share.BurnAfterRead,
		"allow_preview":   share.AllowPreview,
		"is_zk":           false,
	})

	return share, nil
}

// CreateZKShare validates and stores a client-encrypted 0X40V2 ciphertext blob for a
// Zero-Knowledge `#key=` share link. The server verifies the 0X40V2 header magic, requires
// Flags==0 and ExtHeaderLen==0 (SEC-36, SEC-60), verifies exact ciphertext byte length,
// enforces user quota, guards objectKey with a per-key lock (SEC-15), and never sees the
// decryption key (which stays exclusively in the client URL fragment).
func (s *ShareService) CreateZKShare(
	ctx context.Context,
	userID uint,
	fileHeader *multipart.FileHeader,
	originalName string,
	mimeType string,
	plaintextSize int64,
	objectKey string,
	req models.CreateShareRequest,
) (*models.SharedFile, error) {
	if fileHeader == nil {
		return nil, fmt.Errorf("%w: file is required", ErrInvalidInput)
	}
	if fileHeader.Size < crypto.HeaderSize {
		return nil, fmt.Errorf("%w: ciphertext shorter than 0X40V2 header", ErrInvalidInput)
	}
	if plaintextSize < 0 {
		return nil, fmt.Errorf("%w: negative plaintext size", ErrInvalidInput)
	}
	if s.fileService == nil {
		return nil, errors.New("share service: file service is not configured")
	}

	rawName := strings.TrimSpace(originalName)
	if rawName == "" {
		rawName = fileHeader.Filename
	}
	cleanName, err := utils.SanitizeFilename(rawName)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	safeMime := utils.DetectSafeMimeType(nil, cleanName, mimeType)

	resolvedObjectKey, err := resolveZKObjectKey(userID, objectKey)
	if err != nil {
		return nil, err
	}

	limit, allowPreview, err := resolveShareOptions(req.Limit, req.AllowPreview, req.BurnAfterRead)
	if err != nil {
		return nil, err
	}

	passwordHash, err := hashOptionalPassword(req.Password)
	if err != nil {
		return nil, err
	}

	rc, err := fileHeader.Open()
	if err != nil {
		return nil, fmt.Errorf("failed to open uploaded ZK ciphertext: %w", err)
	}
	defer rc.Close()

	inspected, err := crypto.InspectStreamHeader(rc)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid 0X40V2 header: %v", ErrInvalidInput, err)
	}
	hdr := inspected.Header
	// SEC-36, SEC-60: Reject any non-zero flags (including FlagCompressed, FlagE2EE, FlagExtHeader)
	// and any extended header bytes on #key= ZK shares.
	if hdr.Flags != 0 || hdr.ExtHeaderLen != 0 {
		return nil, fmt.Errorf("%w: ZK share stream must have Flags=0 and ExtHeaderLen=0", ErrInvalidInput)
	}
	if hdr.ChunkSize != crypto.DefaultChunkSize {
		return nil, fmt.Errorf("%w: ZK upload chunk size must be %d bytes", ErrInvalidInput, crypto.DefaultChunkSize)
	}
	headerPlaintextSize := int64(hdr.PlaintextSize)
	if plaintextSize > 0 && plaintextSize != headerPlaintextSize {
		return nil, fmt.Errorf("%w: plaintext_size %d does not match 0X40V2 header (%d)", ErrInvalidInput, plaintextSize, headerPlaintextSize)
	}

	expectedCiphertextLen := crypto.EncryptedSizeWithExt(headerPlaintextSize, hdr.ChunkSize, hdr.ExtHeaderLen)
	if fileHeader.Size != expectedCiphertextLen {
		return nil, fmt.Errorf("%w: ciphertext size mismatch (got %d bytes, expected %d bytes)", ErrInvalidInput, fileHeader.Size, expectedCiphertextLen)
	}

	token, err := generateToken(32)
	if err != nil {
		return nil, err
	}

	fullCiphertext := io.MultiReader(
		bytes.NewReader(inspected.RawHeader[:]),
		bytes.NewReader(inspected.ExtHeaderBytes),
		rc,
	)

	// SEC-15: Serialize StoreRawCiphertext + DB Create per ZK objectKey so concurrent requests
	// for the same key cannot race or delete an existing winner's ciphertext blob.
	unlockKey := s.lockZKObjectKey(resolvedObjectKey)
	defer unlockKey()

	if err := s.fileService.StoreRawCiphertext(ctx, userID, resolvedObjectKey, headerPlaintextSize, expectedCiphertextLen, fullCiphertext); err != nil {
		return nil, err
	}

	// SEC-36: Bill MAX(headerPlaintextSize, expectedCiphertextLen) in ZKSize.
	zkBilledSize := headerPlaintextSize
	if expectedCiphertextLen > zkBilledSize {
		zkBilledSize = expectedCiphertextLen
	}

	share := &models.SharedFile{
		Token:         token,
		UserID:        userID,
		ShareType:     models.ShareTypeFile,
		FileID:        nil,
		PasswordHash:  passwordHash,
		HasPassword:   passwordHash != "",
		AllowPreview:  allowPreview,
		BurnAfterRead: req.BurnAfterRead,
		SenderNote:    sanitizeSenderNote(req.SenderNote),
		Limit:         limit,
		ExpiresAt:     req.ExpiresAt,
		IsZK:          true,
		ZKObjectKey:   resolvedObjectKey,
		ZKFileName:    cleanName,
		ZKMimeType:    safeMime,
		ZKSize:        zkBilledSize,
	}

	if err := s.repo.Create(share); err != nil {
		// SEC-15: Never delete resolvedObjectKey on unique constraint conflict because
		// another committed share owns that key.
		if !isUniqueConstraintError(err) {
			if delErr := s.fileService.DeleteRawObjectKey(context.Background(), resolvedObjectKey); delErr != nil {
				log.Printf("Warning: failed to clean up ZK object %s after DB error: %v", resolvedObjectKey, delErr)
			}
		}
		return nil, fmt.Errorf("failed to create ZK share: %w", err)
	}

	s.recordAudit(ctx, userID, "share.create", resolvedObjectKey, map[string]any{
		"share_type":      share.ShareType,
		"has_password":    share.HasPassword,
		"burn_after_read": share.BurnAfterRead,
		"allow_preview":   share.AllowPreview,
		"is_zk":           true,
		"zk_size":         share.ZKSize,
	})

	return share, nil
}

func resolveZKObjectKey(userID uint, requested string) (string, error) {
	trimmed := strings.TrimSpace(requested)
	userPrefix := fmt.Sprintf("users/%d/zk/", userID)
	if trimmed == "" {
		return userPrefix + uuid.New().String() + ".enc", nil
	}

	if !strings.HasPrefix(trimmed, userPrefix) || !strings.HasSuffix(trimmed, ".enc") {
		return "", fmt.Errorf("%w: object_key must be under %s<uuid>.enc", ErrInvalidInput, userPrefix)
	}
	idPart := strings.TrimSuffix(strings.TrimPrefix(trimmed, userPrefix), ".enc")

	if idPart == "" || strings.ContainsAny(idPart, "/\\.") {
		return "", fmt.Errorf("%w: invalid object_key UUID segment", ErrInvalidInput)
	}
	if parsed, err := uuid.Parse(idPart); err != nil || parsed == uuid.Nil {
		return "", fmt.Errorf("%w: invalid object_key UUID", ErrInvalidInput)
	}
	return trimmed, nil
}

const (
	shareAccessCookieTTL = 24 * time.Hour
	shareAccessHKDFSalt  = "0x40-cloud-v2-hkdf-salt"
	shareAccessHKDFInfo  = "share-access-v1"
)

func (s *ShareService) shareAccessSubkey() []byte {
	key, err := hkdf.Key(sha256.New, []byte(s.jwtSecret), []byte(shareAccessHKDFSalt), shareAccessHKDFInfo, 32)
	if err != nil {
		sum := sha256.Sum256([]byte(shareAccessHKDFInfo + ":" + s.jwtSecret))
		return sum[:]
	}
	return key
}

func (s *ShareService) signShareAccessAt(token string, expUnix int64) string {
	mac := hmac.New(sha256.New, s.shareAccessSubkey())
	mac.Write([]byte(fmt.Sprintf("%s|%d", token, expUnix)))
	return fmt.Sprintf("%d.%s", expUnix, hex.EncodeToString(mac.Sum(nil)))
}

// SignShareAccess computes a domain-separated, time-bounded (24h) HMAC-SHA256 cookie value
// proving the caller unlocked token.
func (s *ShareService) SignShareAccess(token string) string {
	return s.signShareAccessAt(token, time.Now().UTC().Add(shareAccessCookieTTL).Unix())
}

// VerifyShareAccess verifies a domain-separated, time-bounded HMAC-SHA256 share unlock cookie
// in constant time.
func (s *ShareService) VerifyShareAccess(token, cookieVal string) bool {
	if token == "" || cookieVal == "" {
		return false
	}
	expStr, sigHex, ok := strings.Cut(cookieVal, ".")
	if !ok || expStr == "" || sigHex == "" || strings.Contains(sigHex, ".") {
		return false
	}
	expUnix, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || time.Now().UTC().Unix() > expUnix {
		return false
	}
	expected := s.signShareAccessAt(token, expUnix)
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

	if share.IsZK {
		if strings.TrimSpace(share.ZKObjectKey) == "" {
			return nil, ErrFileNotFound
		}
		return share, nil
	}

	if shareType == models.ShareTypeFile && share.File == nil {
		return nil, ErrFileNotFound
	}

	return share, nil
}

// GetPublicShareInfo returns sanitized metadata safe for unauthenticated public clients.
// It never exposes ObjectKey (except ZKObjectKey for unlocked ZK shares), PasswordHash,
// internal FolderPath, or owner Email. When locked == true, all private metadata (filename,
// size, mime_type, downloads, limit, expires_at, created_at, sender_note, is_zk) is withheld
// and folder contents are NOT queried (SEC-38).
func (s *ShareService) GetPublicShareInfo(token string, unlocked bool) (*models.PublicShareInfo, error) {
	share, err := s.loadActiveShare(token)
	if err != nil {
		return nil, err
	}

	hasPassword := share.PasswordHash != ""
	locked := hasPassword && !unlocked
	branding := s.getBranding()

	if locked {
		return &models.PublicShareInfo{
			Token:           share.Token,
			ShareType:       share.ShareType,
			HasPassword:     true,
			Locked:          true,
			InstanceName:    branding.InstanceName,
			InstanceTagline: branding.InstanceTagline,
		}, nil
	}

	info := &models.PublicShareInfo{
		Token:           share.Token,
		ShareType:       share.ShareType,
		HasPassword:     hasPassword,
		Locked:          false,
		AllowPreview:    share.AllowPreview,
		BurnAfterRead:   share.BurnAfterRead,
		InstanceName:    branding.InstanceName,
		InstanceTagline: branding.InstanceTagline,
		IsZK:            share.IsZK,
		Downloads:       share.Downloads,
		Limit:           share.Limit,
		ExpiresAt:       share.ExpiresAt,
		CreatedAt:       share.CreatedAt,
	}
	if share.SenderNote != "" {
		info.SenderNote = share.SenderNote
	}

	if share.IsZK {
		info.Name = share.ZKFileName
		info.Filename = share.ZKFileName
		info.Size = share.ZKSize
		info.MimeType = share.ZKMimeType
		info.ZKObjectKey = share.ZKObjectKey
		return info, nil
	}

	if share.ShareType == models.ShareTypeFile {
		info.Name = share.File.OriginalName
		info.Filename = share.File.OriginalName
		info.Size = share.File.Size
		info.MimeType = share.File.MimeType
		info.File = &models.PublicFileMeta{
			ID:           share.File.ID,
			OriginalName: share.File.OriginalName,
			VirtualPath:  "/",
			MimeType:     share.File.MimeType,
			Size:         share.File.Size,
			HasThumbnail: share.File.HasThumbnail,
			CreatedAt:    share.File.CreatedAt,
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

	info.Size = totalSize
	info.Files = publicFiles

	return info, nil
}

// ResolveOGMetadata returns safe OpenGraph title/description for a public share token.
// For password-protected shares, it NEVER leaks filenames or sender notes.
func (s *ShareService) ResolveOGMetadata(token string) (title, description string, ok bool) {
	share, err := s.loadActiveShare(token)
	if err != nil {
		return "", "", false
	}
	branding := s.getBranding()
	instanceName := branding.InstanceName

	if share.PasswordHash != "" {
		return fmt.Sprintf("Protected Share · %s", instanceName),
			fmt.Sprintf("Password-protected encrypted share on %s.", instanceName),
			true
	}

	name := shareDisplayName(share)
	title = fmt.Sprintf("%s · %s", name, instanceName)
	if note := strings.TrimSpace(share.SenderNote); note != "" {
		description = note
	} else if share.IsZK {
		description = fmt.Sprintf("Zero-knowledge end-to-end encrypted file shared via %s.", instanceName)
	} else if share.ShareType == models.ShareTypeFolder {
		description = fmt.Sprintf("Encrypted folder shared via %s.", instanceName)
	} else {
		description = fmt.Sprintf("Encrypted file shared via %s.", instanceName)
	}
	return title, description, true
}

// GetSharedFileThumbnail validates public share access (active, unlocked, allow_preview, and
// verifies fileID matches the shared file or belongs to the shared folder) and returns the
// decrypted JPEG thumbnail bytes.
func (s *ShareService) GetSharedFileThumbnail(ctx context.Context, token string, fileID uuid.UUID, unlocked bool) ([]byte, error) {
	target, err := s.ResolvePublicShareTarget(token, &fileID, unlocked, false)
	if err != nil {
		return nil, err
	}
	if target.IsZK || target.IsZip || target.File == nil {
		return nil, ErrThumbnailNotFound
	}
	thumbSvc, ok := s.fileService.(ShareThumbnailService)
	if !ok || thumbSvc == nil {
		return nil, ErrThumbnailNotFound
	}
	return thumbSvc.GetThumbnailBytes(ctx, target.File.ID, target.File.UserID)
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
// and resolves the target file, ZK ciphertext blob, or folder ZIP before HTTP headers are written.
func (s *ShareService) ResolvePublicShareTarget(token string, fileID *uuid.UUID, unlocked bool, isDownload bool) (*PublicShareTarget, error) {
	share, err := s.loadActiveShare(token)
	if err != nil {
		return nil, err
	}

	if share.PasswordHash != "" && !unlocked {
		return nil, ErrShareLocked
	}
	// SEC-34: Also deny preview whenever a positive download limit is set on the share.
	if !isDownload && (!share.AllowPreview || share.BurnAfterRead || (share.Limit != nil && *share.Limit > 0)) {
		return nil, ErrSharePreviewDisabled
	}

	if share.IsZK {
		if fileID != nil {
			return nil, ErrFileNotFound
		}
		if s.fileService == nil {
			return nil, ErrFileNotFound
		}
		ctLen, statErr := s.fileService.StatRawObjectKey(context.Background(), share.ZKObjectKey)
		if statErr != nil {
			return nil, statErr
		}
		return &PublicShareTarget{
			Share:           share,
			IsZK:            true,
			ZKObjectKey:     share.ZKObjectKey,
			ZKCiphertextLen: ctLen,
		}, nil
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

	if s.notifier != nil {
		if share, lookupErr := s.repo.GetByToken(token); lookupErr == nil && share != nil {
			name := shareDisplayName(share)
			s.notifier.Notify(
				"share.download",
				"Shared link downloaded",
				fmt.Sprintf("%q was downloaded (%d total downloads).", name, share.Downloads),
				map[string]any{
					"share_type":      share.ShareType,
					"name":            name,
					"downloads":       share.Downloads,
					"burn_after_read": share.BurnAfterRead,
					"is_zk":           share.IsZK,
				},
			)
		}
	}
	return nil
}

// BurnIfRequired permanently deletes a Burn-After-Read share record (and its stored ZK
// ciphertext object, if applicable) once its download completes.
func (s *ShareService) BurnIfRequired(token string) error {
	if token == "" {
		return nil
	}
	var (
		zkKeyToDelete string
		burnedShare   *models.SharedFile
	)
	if share, err := s.repo.GetByToken(token); err == nil && share != nil && share.BurnAfterRead {
		burnedShare = share
		if share.IsZK {
			zkKeyToDelete = share.ZKObjectKey
		}
	}
	if err := s.repo.DeleteIfBurnAfterRead(token); err != nil {
		return err
	}
	if zkKeyToDelete != "" && s.fileService != nil {
		if delErr := s.fileService.DeleteRawObjectKey(context.Background(), zkKeyToDelete); delErr != nil {
			log.Printf("Warning: failed to delete burned ZK object %s: %v", zkKeyToDelete, delErr)
		}
	}
	if burnedShare != nil && s.notifier != nil {
		name := shareDisplayName(burnedShare)
		s.notifier.Notify(
			"share.burned",
			"Burn-after-read share destroyed",
			fmt.Sprintf("Share %q self-destructed after download.", name),
			map[string]any{
				"share_type": burnedShare.ShareType,
				"name":       name,
				"is_zk":      burnedShare.IsZK,
			},
		)
	}
	return nil
}

// StreamTarget writes the resolved target file (with optional byteRange), raw ZK ciphertext
// object, or folder ZIP to dst.
func (s *ShareService) StreamTarget(ctx context.Context, target *PublicShareTarget, byteRange *utils.ByteRange, dst io.Writer) error {
	if target == nil {
		return ErrShareNotFound
	}
	if target.IsZK {
		return s.fileService.StreamRawObjectKey(ctx, target.ZKObjectKey, byteRange, dst)
	}
	if target.IsZip {
		return s.fileService.DownloadFolderAsZip(ctx, target.Share.FolderPath, target.Share.UserID, dst)
	}
	return s.fileService.StreamFile(ctx, target.File, byteRange, dst)
}

// StreamPublicShare enforces share rules, atomically increments downloads when isDownload is true,
// and streams either a single file (with Range support), a raw ZK ciphertext blob, or a
// recursive folder ZIP to dst.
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
	return s.RevokeShareWithContext(context.Background(), userID, token)
}

func (s *ShareService) RevokeShareWithContext(ctx context.Context, userID uint, token string) error {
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

	if err := s.repo.Delete(token); err != nil {
		return err
	}

	if share.IsZK && share.ZKObjectKey != "" && s.fileService != nil {
		if delErr := s.fileService.DeleteRawObjectKey(context.Background(), share.ZKObjectKey); delErr != nil {
			log.Printf("Warning: failed to clean up revoked ZK object %s: %v", share.ZKObjectKey, delErr)
		}
	}

	target := share.FolderPath
	if share.IsZK {
		target = share.ZKObjectKey
	} else if share.FileID != nil {
		target = share.FileID.String()
	}
	s.recordAudit(ctx, userID, "share.revoke", target, map[string]any{
		"share_id":   share.ID,
		"share_type": share.ShareType,
		"is_zk":      share.IsZK,
	})

	return nil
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
