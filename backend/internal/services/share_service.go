package services

import (
	"archive/zip"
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
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

var (
	ErrShareNotFound        = errors.New("share not found")
	ErrShareExpired         = errors.New("share link has expired")
	ErrShareLimitReached    = errors.New("download limit reached")
	ErrShareLocked          = errors.New("password required to access this share")
	ErrShareInvalidPassword = errors.New("invalid share password")
	ErrShareTooManyAttempts = errors.New("too many failed unlock attempts, please try again later")
	ErrSharePreviewDisabled = errors.New("preview is disabled for this share")
	ErrShareBurnInProgress  = errors.New("burn-after-read download is already in progress")
	ErrShareBurnUnavailable = errors.New("burn-after-read download coordination is temporarily unavailable, please retry")
	ErrBurnLeaseLost        = fmt.Errorf("%w: distributed lease lost", ErrShareBurnUnavailable)
)

// PublicShareTarget describes the resolved target for a public share download or preview request.
type PublicShareTarget struct {
	Share           *models.SharedFile
	File            *models.File
	IsZip           bool
	IsZK            bool
	BurnAfterRead   bool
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

// AtomicBurnShareStore is an optional extension of ShareStore that atomically deletes
// a burn-after-read share and reports whether a row was actually removed (RowsAffected == 1).
type AtomicBurnShareStore interface {
	DeleteIfBurnAfterReadAtomic(token string) (bool, error)
}

// AtomicConsumeAndBurnShareStore is an optional extension of ShareStore that validates
// and deletes a burn-after-read share inside ONE atomic DB transaction.
type AtomicConsumeAndBurnShareStore interface {
	AtomicConsumeAndBurnShare(token string) (*models.SharedFile, error)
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

// SharePreparedStreamService is an optional extension of ShareFileService that opens
// and authenticates a file's storage stream BEFORE HTTP 200/206 headers or burn-after-read
// mutations occur (P0-2).
type SharePreparedStreamService interface {
	PrepareFileStream(ctx context.Context, file *models.File, byteRange *utils.ByteRange) (*PreparedStream, error)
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

// ShareUserStore checks whether a share's owning account is still active.
type ShareUserStore interface {
	FindByID(id uint) (*models.User, error)
}

var (
	_ ShareStore                     = (*repositories.SharedFileRepository)(nil)
	_ AtomicConsumeAndBurnShareStore = (*repositories.SharedFileRepository)(nil)
	_ ShareFileStore                 = (*repositories.FileRepository)(nil)
	_ ShareUserStore                 = (*repositories.UserRepository)(nil)
	_ ShareFileService               = (*FileService)(nil)
	_ SharePreparedStreamService     = (*FileService)(nil)
	_ ShareThumbnailService          = (*FileService)(nil)
	_ BrandingProvider               = (*SettingsService)(nil)
)

type ShareService struct {
	repo             ShareStore
	fileRepo         ShareFileStore
	userRepo         ShareUserStore
	fileService      ShareFileService
	jwtSecret        string
	accessHMACKey    []byte
	unlockAttempts   *unlockAttemptTracker
	brandingProvider BrandingProvider
	notifier         Notifier
	auditRecorder    AuditRecorder

	burnLeaseMu  sync.Mutex
	burnInFlight map[string]struct{}
	burnLeaseTTL time.Duration
	redisClient  *redis.Client
	db           *gorm.DB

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
		repo:           repo,
		fileRepo:       fileRepo,
		fileService:    fileService,
		jwtSecret:      jwtSecret,
		accessHMACKey:  deriveOrGenerateAccessKey(jwtSecret, shareAccessHKDFSalt, shareAccessHKDFInfo),
		unlockAttempts: newUnlockAttemptTracker(nil, "share:unlock:fail:"),
		burnInFlight:   make(map[string]struct{}),
		burnLeaseTTL:   burnDownloadLeaseTTL,
	}
}

// SetDB attaches the underlying *gorm.DB so BurnIfRequired enforces atomic RowsAffected == 1
// single-winner semantics across replicas before deleting ZK blobs or firing notifications.
func (s *ShareService) SetDB(db *gorm.DB) {
	s.burnLeaseMu.Lock()
	s.db = db
	s.burnLeaseMu.Unlock()
}

// SetBurnDownloadLeaseTTL overrides the burn-after-read distributed lease TTL (default 15m;
// heartbeat renews every ttl/3). Primarily intended for tuning or testing.
func (s *ShareService) SetBurnDownloadLeaseTTL(ttl time.Duration) {
	if ttl <= 0 {
		return
	}
	s.burnLeaseMu.Lock()
	s.burnLeaseTTL = ttl
	s.burnLeaseMu.Unlock()
}

// SetRedisClient attaches an optional Redis client for distributed per-token unlock lockout
// and burn-after-read in-flight download coordination.
func (s *ShareService) SetRedisClient(client *redis.Client) {
	s.burnLeaseMu.Lock()
	s.redisClient = client
	s.burnLeaseMu.Unlock()
	if s.unlockAttempts == nil {
		s.unlockAttempts = newUnlockAttemptTracker(client, "share:unlock:fail:")
		return
	}
	s.unlockAttempts.SetRedisClient(client)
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

// SetUserRepository attaches a user store so public share access fails closed whenever
// the owning user account is deactivated or deleted.
func (s *ShareService) SetUserRepository(repo ShareUserStore) {
	s.userRepo = repo
}

func (s *ShareService) isOwnerActive(userID uint) (bool, error) {
	if userID == 0 {
		return false, nil
	}
	if s.userRepo != nil {
		u, err := s.userRepo.FindByID(userID)
		if err != nil {
			return false, err
		}
		return u != nil && u.IsActive, nil
	}
	s.burnLeaseMu.Lock()
	db := s.db
	s.burnLeaseMu.Unlock()
	if db != nil {
		var row struct {
			IsActive bool `gorm:"column:is_active"`
		}
		err := db.Table("users").Select("is_active").Where("id = ? AND deleted_at IS NULL", userID).Take(&row).Error
		if err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return false, nil
			}
			return false, err
		}
		return row.IsActive, nil
	}
	return true, nil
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

// deriveOrGenerateAccessKey derives a 32-byte domain-separated HKDF subkey from jwtSecret,
// or generates a fresh ephemeral 32-byte CSPRNG key when jwtSecret is empty so unlock/state
// cookies can never be forged with a deterministic zero-secret key (P0-2).
func deriveOrGenerateAccessKey(jwtSecret, salt, info string) []byte {
	if strings.TrimSpace(jwtSecret) != "" {
		if key, err := hkdf.Key(sha256.New, []byte(jwtSecret), []byte(salt), info, 32); err == nil {
			return key
		}
		sum := sha256.Sum256([]byte(info + ":" + jwtSecret))
		return sum[:]
	}
	ephemeral := make([]byte, 32)
	if _, err := rand.Read(ephemeral); err != nil {
		panic("failed to generate ephemeral access HMAC key: " + err.Error())
	}
	return ephemeral
}

// passwordHashBinding returns a short 16-hex-char SHA-256 digest prefix of passwordHash
// (or empty string when passwordHash is empty). Because all Argon2id PHC strings share an
// identical parameter prefix, hashing the stored PasswordHash ensures any password rotation
// immediately changes the binding and invalidates previously issued 24h unlock cookies.
func passwordHashBinding(passwordHash string) string {
	if passwordHash == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(passwordHash))
	return hex.EncodeToString(sum[:8])
}

func (s *ShareService) shareAccessSubkey() []byte {
	s.zkKeyLocksMu.Lock()
	defer s.zkKeyLocksMu.Unlock()
	if len(s.accessHMACKey) == 0 {
		s.accessHMACKey = deriveOrGenerateAccessKey(s.jwtSecret, shareAccessHKDFSalt, shareAccessHKDFInfo)
	}
	return s.accessHMACKey
}

func (s *ShareService) sharePasswordBinding(token string) (string, error) {
	if s.repo == nil {
		return "", nil
	}
	share, err := s.repo.GetByToken(token)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return "", nil
		}
		return "", err
	}
	if share == nil {
		return "", nil
	}
	return passwordHashBinding(share.PasswordHash), nil
}

func (s *ShareService) signShareAccessWithBinding(token, pwBinding string, expUnix int64) string {
	mac := hmac.New(sha256.New, s.shareAccessSubkey())
	mac.Write([]byte(fmt.Sprintf("%s|%s|%d", token, pwBinding, expUnix)))
	return fmt.Sprintf("%d.%s", expUnix, hex.EncodeToString(mac.Sum(nil)))
}

func (s *ShareService) signShareAccessAt(token string, expUnix int64) string {
	pwBinding, _ := s.sharePasswordBinding(token)
	return s.signShareAccessWithBinding(token, pwBinding, expUnix)
}

// SignShareAccess computes a domain-separated, time-bounded (24h) HMAC-SHA256 cookie value
// proving the caller unlocked token under its current PasswordHash.
func (s *ShareService) SignShareAccess(token string) string {
	return s.signShareAccessAt(token, time.Now().UTC().Add(shareAccessCookieTTL).Unix())
}

// VerifyShareAccess verifies a domain-separated, time-bounded HMAC-SHA256 share unlock cookie
// bound to the share's current PasswordHash in constant time.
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
	pwBinding, err := s.sharePasswordBinding(token)
	if err != nil {
		return false
	}
	expected := s.signShareAccessWithBinding(token, pwBinding, expUnix)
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

	active, ownerErr := s.isOwnerActive(share.UserID)
	if ownerErr != nil {
		return nil, fmt.Errorf("failed to check share owner status: %w", ownerErr)
	}
	if !active {
		return nil, ErrShareNotFound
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
	return s.VerifySharePasswordContext(context.Background(), token, password)
}

// VerifySharePasswordContext checks password against the share's Argon2id (or legacy bcrypt)
// hash using the dedicated public Argon2id semaphore pool, honoring ctx cancellation, and
// enforcing a per-token brute-force lockout (P1-4).
func (s *ShareService) VerifySharePasswordContext(ctx context.Context, token, password string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	share, err := s.loadActiveShare(token)
	if err != nil {
		return err
	}
	if share.PasswordHash == "" {
		return nil
	}
	if s.unlockAttempts != nil && s.unlockAttempts.IsLocked(ctx, token) {
		return ErrShareTooManyAttempts
	}

	ok, _, err := crypto.VerifyPublicPasswordContext(ctx, share.PasswordHash, password)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		if s.unlockAttempts != nil && s.unlockAttempts.RecordFailure(ctx, token) {
			return ErrShareTooManyAttempts
		}
		return ErrShareInvalidPassword
	}
	if !ok {
		if s.unlockAttempts != nil && s.unlockAttempts.RecordFailure(ctx, token) {
			return ErrShareTooManyAttempts
		}
		return ErrShareInvalidPassword
	}
	if s.unlockAttempts != nil {
		s.unlockAttempts.Clear(ctx, token)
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
			BurnAfterRead:   share.BurnAfterRead,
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
			Share:         share,
			File:          share.File,
			IsZip:         false,
			BurnAfterRead: share.BurnAfterRead,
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
			Share:         share,
			File:          file,
			IsZip:         false,
			BurnAfterRead: share.BurnAfterRead,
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
		Share:         share,
		IsZip:         true,
		BurnAfterRead: share.BurnAfterRead,
		FolderName:    folderName,
	}, nil
}

const (
	burnDownloadLeasePrefix = "share:burn:inflight:"
	burnDownloadLeaseTTL    = 15 * time.Minute
)

var (
	burnDownloadLeaseReleaseScript = redis.NewScript(`
if redis.call("GET", KEYS[1]) == ARGV[1] then
	return redis.call("DEL", KEYS[1])
end
return 0
`)

	burnDownloadLeaseRenewScript = redis.NewScript(`
if redis.call("GET", KEYS[1]) == ARGV[1] then
	return redis.call("PEXPIRE", KEYS[1], tonumber(ARGV[2]))
end
return 0
`)
)

// AcquireBurnDownloadLease serializes concurrent downloads of a Burn-After-Read share so
// two callers cannot stream the same one-time payload simultaneously (P0 / P1-1).
// Prefer AcquireBurnDownloadLeaseWithContext so callers also cancel streaming immediately
// if the Redis fencing token is lost or expires during a Redis outage (P1-2).
func (s *ShareService) AcquireBurnDownloadLease(ctx context.Context, token string) (func(), error) {
	_, release, err := s.AcquireBurnDownloadLeaseWithContext(ctx, token)
	return release, err
}

// AcquireBurnDownloadLeaseWithContext serializes concurrent downloads of a Burn-After-Read share
// and returns a derived leaseCtx that is canceled immediately if the Redis lease fencing token
// is lost (renewed == 0) or renewal fails past lease expiry (P1-2).
// When Redis is configured, initial acquisition failures fail closed with ErrShareBurnUnavailable (503).
func (s *ShareService) AcquireBurnDownloadLeaseWithContext(ctx context.Context, token string) (context.Context, func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if token == "" {
		return ctx, func() {}, nil
	}

	s.burnLeaseMu.Lock()
	if s.burnInFlight == nil {
		s.burnInFlight = make(map[string]struct{})
	}
	if _, busy := s.burnInFlight[token]; busy {
		s.burnLeaseMu.Unlock()
		return nil, nil, ErrShareBurnInProgress
	}
	s.burnInFlight[token] = struct{}{}
	rdb := s.redisClient
	leaseTTL := s.burnLeaseTTL
	s.burnLeaseMu.Unlock()
	if leaseTTL <= 0 {
		leaseTTL = burnDownloadLeaseTTL
	}

	leaseCtx, leaseCancel := context.WithCancelCause(ctx)

	var (
		redisKey string
		leaseVal string
		hbCancel context.CancelFunc
		hbDone   chan struct{}
	)
	if rdb != nil {
		raw := make([]byte, 16)
		if _, err := rand.Read(raw); err == nil {
			leaseVal = hex.EncodeToString(raw)
		} else {
			leaseVal = fmt.Sprintf("%d", time.Now().UnixNano())
		}
		redisKey = burnDownloadLeasePrefix + token
		acquireStart := time.Now()
		acquired, err := rdb.SetNX(ctx, redisKey, leaseVal, leaseTTL).Result()
		if err != nil {
			// P1-1: Fail closed when distributed Redis lease coordination is unavailable
			// rather than silently degrading to local-only locking across replicas.
			leaseCancel(nil)
			s.burnLeaseMu.Lock()
			delete(s.burnInFlight, token)
			s.burnLeaseMu.Unlock()
			return nil, nil, fmt.Errorf("%w: %v", ErrShareBurnUnavailable, err)
		}
		if !acquired {
			leaseCancel(nil)
			s.burnLeaseMu.Lock()
			delete(s.burnInFlight, token)
			s.burnLeaseMu.Unlock()
			return nil, nil, ErrShareBurnInProgress
		}

		// Background lease-TTL heartbeat so >15m burn-after-read downloads keep strict
		// distributed mutual exclusion via Lua fencing-token check until release().
		// Track conservative expiresAt (acquireStart/reqStart + leaseTTL) with a dedicated
		// pre-expiry deadlineTimer so leaseCtx ALWAYS cancels with ErrBurnLeaseLost strictly
		// before Redis TTL expiry if fencing is lost (renewed == 0), renewal fails, or Redis stalls.
		var hbCtx context.Context
		hbCtx, hbCancel = context.WithCancel(context.Background())
		hbDone = make(chan struct{})
		hbInterval := leaseTTL / 3
		if hbInterval < 10*time.Millisecond {
			hbInterval = 10 * time.Millisecond
		}
		preExpiryMargin := leaseTTL / 4
		if preExpiryMargin > 30*time.Second {
			preExpiryMargin = 30 * time.Second
		}
		if preExpiryMargin < time.Millisecond {
			preExpiryMargin = time.Millisecond
		}
		ttlMs := leaseTTL.Milliseconds()
		if ttlMs < 1 {
			ttlMs = 1
		}
		leaseExpiresAt := acquireStart.Add(leaseTTL)
		go func(key, val string, interval, ttl, margin time.Duration, ms int64, expiresAt time.Time) {
			defer close(hbDone)
			cancelOnLoss := func(msg string) {
				if hbCtx.Err() != nil {
					return
				}
				log.Printf("%s", msg)
				leaseCancel(ErrBurnLeaseLost)
			}
			deadlineWait := time.Until(expiresAt) - margin
			if deadlineWait <= 0 {
				cancelOnLoss(fmt.Sprintf("Error: burn download lease for %s expired before heartbeat start; canceling stream", token))
				return
			}
			deadlineTimer := time.NewTimer(deadlineWait)
			defer deadlineTimer.Stop()
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			ttlMsArg := strconv.FormatInt(ms, 10)
			for {
				select {
				case <-hbCtx.Done():
					return
				case <-leaseCtx.Done():
					return
				case <-deadlineTimer.C:
					cancelOnLoss(fmt.Sprintf("Error: burn download lease for %s approaching expiry; canceling stream", token))
					return
				case <-ticker.C:
					if hbCtx.Err() != nil {
						return
					}
					rem := time.Until(expiresAt)
					if rem <= margin {
						cancelOnLoss(fmt.Sprintf("Error: burn download lease for %s approaching expiry; canceling stream", token))
						return
					}
					callTimeout := 5 * time.Second
					if budget := rem - margin; budget < callTimeout {
						callTimeout = budget
					}
					reqStart := time.Now()
					rCtx, rCancel := context.WithTimeout(hbCtx, callTimeout)
					renewed, renewErr := burnDownloadLeaseRenewScript.Run(rCtx, rdb, []string{key}, val, ttlMsArg).Int64()
					rCancel()
					if hbCtx.Err() != nil {
						return
					}
					if renewErr != nil {
						log.Printf("Warning: failed to renew burn download lease for %s: %v", token, renewErr)
						if time.Until(expiresAt) <= margin {
							cancelOnLoss(fmt.Sprintf("Error: burn download lease for %s approaching expiry during Redis outage; canceling stream", token))
							return
						}
						continue
					}
					if renewed == 0 {
						cancelOnLoss(fmt.Sprintf("Error: burn download lease fencing token lost for %s; canceling stream", token))
						return
					}
					expiresAt = reqStart.Add(ttl)
					nextWait := time.Until(expiresAt) - margin
					if nextWait <= 0 {
						cancelOnLoss(fmt.Sprintf("Error: burn download lease renewal for %s exceeded lease lifetime; canceling stream", token))
						return
					}
					deadlineTimer.Reset(nextWait)
				}
			}
		}(redisKey, leaseVal, hbInterval, leaseTTL, preExpiryMargin, ttlMs, leaseExpiresAt)
	}

	var once sync.Once
	return leaseCtx, func() {
		once.Do(func() {
			if hbCancel != nil {
				hbCancel()
				<-hbDone
			}
			leaseCancel(nil)
			if rdb != nil && redisKey != "" {
				relCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_ = burnDownloadLeaseReleaseScript.Run(relCtx, rdb, []string{redisKey}, leaseVal).Err()
			}
			s.burnLeaseMu.Lock()
			delete(s.burnInFlight, token)
			s.burnLeaseMu.Unlock()
		})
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
// ciphertext object, if applicable) with single-winner semantics (RowsAffected == 1) so
// share.burned notifications and ZK blob deletions fire strictly once.
func (s *ShareService) BurnIfRequired(token string) error {
	if token == "" {
		return nil
	}
	var (
		zkKeyToDelete string
		burnedShare   *models.SharedFile
		deleted       bool
	)

	s.burnLeaseMu.Lock()
	db := s.db
	s.burnLeaseMu.Unlock()

	if db != nil {
		if s.repo != nil {
			if share, err := s.repo.GetByToken(token); err == nil && share != nil && share.BurnAfterRead {
				burnedShare = share
				if share.IsZK {
					zkKeyToDelete = share.ZKObjectKey
				}
			}
		} else {
			var sh models.SharedFile
			if err := db.Preload("File").Where("token = ?", token).First(&sh).Error; err == nil && sh.BurnAfterRead {
				burnedShare = &sh
				if sh.IsZK {
					zkKeyToDelete = sh.ZKObjectKey
				}
			}
		}
		res := db.Where("token = ? AND burn_after_read = ?", token, true).Delete(&models.SharedFile{})
		if res.Error != nil {
			return res.Error
		}
		deleted = res.RowsAffected == 1
	} else if atomicStore, ok := s.repo.(AtomicBurnShareStore); ok {
		if share, err := s.repo.GetByToken(token); err == nil && share != nil && share.BurnAfterRead {
			burnedShare = share
			if share.IsZK {
				zkKeyToDelete = share.ZKObjectKey
			}
		}
		var err error
		deleted, err = atomicStore.DeleteIfBurnAfterReadAtomic(token)
		if err != nil {
			return err
		}
	} else if s.repo != nil {
		unlock := s.lockZKObjectKey("burn:" + token)
		share, err := s.repo.GetByToken(token)
		if err != nil {
			unlock()
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil
			}
			return err
		}
		if share != nil && share.BurnAfterRead {
			burnedShare = share
			if share.IsZK {
				zkKeyToDelete = share.ZKObjectKey
			}
			if err := s.repo.DeleteIfBurnAfterRead(token); err != nil {
				unlock()
				return err
			}
			deleted = true
		}
		unlock()
	}

	if !deleted {
		return nil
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

// AtomicConsumeAndBurnShare validates (exists, burn_after_read, not expired, within limit)
// and deletes a burn-after-read share inside ONE atomic DB transaction (RowsAffected == 1).
//
// It intentionally does NOT delete any Zero-Knowledge storage blob while streaming is still
// in progress; instead it returns zkObjectKey so the caller deletes the blob in a defer
// AFTER streaming completes (closing both mid-stream S3 deletion races and replay attacks).
// "share.download" and "share.burned" notifications fire ONLY after the atomic DB commit succeeds.
func (s *ShareService) AtomicConsumeAndBurnShare(token string) (zkObjectKey string, err error) {
	if token == "" {
		return "", ErrShareNotFound
	}

	s.burnLeaseMu.Lock()
	db := s.db
	s.burnLeaseMu.Unlock()

	var burnedShare *models.SharedFile
	switch {
	case db != nil:
		burnedShare, err = repositories.NewSharedFileRepository(db).AtomicConsumeAndBurnShare(token)
	case s.repo != nil:
		if atomicStore, ok := s.repo.(AtomicConsumeAndBurnShareStore); ok {
			burnedShare, err = atomicStore.AtomicConsumeAndBurnShare(token)
		} else {
			// Fallback for in-memory mock ShareStore implementations in unit tests.
			unlock := s.lockZKObjectKey("burn:" + token)
			share, lookupErr := s.repo.GetByToken(token)
			if lookupErr != nil {
				unlock()
				if errors.Is(lookupErr, gorm.ErrRecordNotFound) {
					return "", ErrShareNotFound
				}
				return "", fmt.Errorf("%w: %w", ErrShareBurnUnavailable, lookupErr)
			}
			if share == nil {
				unlock()
				return "", ErrShareNotFound
			}
			if !share.BurnAfterRead {
				unlock()
				return "", fmt.Errorf("%w: share is not burn-after-read", ErrInvalidInput)
			}
			if share.ExpiresAt != nil && !time.Now().Before(*share.ExpiresAt) {
				unlock()
				return "", ErrShareExpired
			}
			if share.Limit != nil && share.Downloads >= *share.Limit {
				unlock()
				return "", ErrShareLimitReached
			}
			okInc, incErr := s.repo.TryIncrementDownloads(token)
			if incErr != nil {
				unlock()
				return "", fmt.Errorf("%w: %w", ErrShareBurnUnavailable, incErr)
			}
			if !okInc {
				unlock()
				return "", ErrShareLimitReached
			}
			if delErr := s.repo.DeleteIfBurnAfterRead(token); delErr != nil {
				unlock()
				return "", fmt.Errorf("%w: %w", ErrShareBurnUnavailable, delErr)
			}
			burnedShare = share
			unlock()
		}
	default:
		return "", ErrShareNotFound
	}

	if err != nil {
		switch {
		case errors.Is(err, repositories.ErrShareNotFound), errors.Is(err, gorm.ErrRecordNotFound):
			return "", ErrShareNotFound
		case errors.Is(err, repositories.ErrShareExpired):
			return "", ErrShareExpired
		case errors.Is(err, repositories.ErrShareLimitReached):
			return "", ErrShareLimitReached
		case errors.Is(err, repositories.ErrShareNotBurnAfterRead):
			return "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
		default:
			return "", fmt.Errorf("%w: %w", ErrShareBurnUnavailable, err)
		}
	}

	if burnedShare != nil && burnedShare.IsZK {
		zkObjectKey = strings.TrimSpace(burnedShare.ZKObjectKey)
	}

	// Fire notifications strictly AFTER the atomic DB commit succeeded.
	if burnedShare != nil && s.notifier != nil {
		name := shareDisplayName(burnedShare)
		downloads := burnedShare.Downloads + 1
		s.notifier.Notify(
			"share.download",
			"Shared link downloaded",
			fmt.Sprintf("%q was downloaded (%d total downloads).", name, downloads),
			map[string]any{
				"share_type":      burnedShare.ShareType,
				"name":            name,
				"downloads":       downloads,
				"burn_after_read": burnedShare.BurnAfterRead,
				"is_zk":           burnedShare.IsZK,
			},
		)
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

	return zkObjectKey, nil
}

// CleanupBurnedZKObject deletes a burned Zero-Knowledge share's ciphertext blob from
// storage AFTER streaming has completed (so up-to-128 MiB downloads never fail mid-stream
// because their object was removed on byte 1).
func (s *ShareService) CleanupBurnedZKObject(ctx context.Context, zkObjectKey string) {
	zkObjectKey = strings.TrimSpace(zkObjectKey)
	if zkObjectKey == "" || s.fileService == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if delErr := s.fileService.DeleteRawObjectKey(ctx, zkObjectKey); delErr != nil {
		log.Printf("Warning: failed to delete burned ZK object %s after stream completion: %v", zkObjectKey, delErr)
	}
}

// PreparePublicShareStream opens and authenticates the underlying storage stream (or validates
// and pre-opens the first entry of a folder ZIP) BEFORE HTTP 200/206 headers are committed
// and BEFORE burn-after-read download slots or destructive burn callbacks are armed (P0-2).
func (s *ShareService) PreparePublicShareStream(
	ctx context.Context,
	target *PublicShareTarget,
	byteRange *utils.ByteRange,
) (*PreparedStream, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if target == nil {
		return nil, ErrShareNotFound
	}
	if s.fileService == nil {
		return nil, ErrFileNotFound
	}
	if target.BurnAfterRead || (target.Share != nil && target.Share.BurnAfterRead) {
		byteRange = nil
	}

	if target.IsZK {
		if strings.TrimSpace(target.ZKObjectKey) == "" {
			return nil, ErrFileNotFound
		}
		if fs, ok := s.fileService.(*FileService); ok && fs != nil {
			var (
				rc  io.ReadCloser
				err error
			)
			if byteRange != nil {
				if byteRange.Start < 0 || byteRange.End < byteRange.Start || byteRange.End >= target.ZKCiphertextLen {
					return nil, fmt.Errorf("%w: byte range %d-%d out of bounds for size %d", ErrInvalidInput, byteRange.Start, byteRange.End, target.ZKCiphertextLen)
				}
				length := byteRange.End - byteRange.Start + 1
				rc, err = fs.storageBackend.GetRange(ctx, target.ZKObjectKey, byteRange.Start, length)
			} else {
				rc, _, err = fs.storageBackend.Get(ctx, target.ZKObjectKey)
			}
			if err != nil {
				if errors.Is(err, storage.ErrNotFound) {
					return nil, ErrFileNotFound
				}
				return nil, fmt.Errorf("failed to open raw ciphertext object: %w", err)
			}
			return &PreparedStream{
				isRange: byteRange != nil,
				streamFn: func(dst io.Writer) error {
					if dst == nil {
						return fmt.Errorf("%w: destination writer is nil", ErrInvalidInput)
					}
					if _, copyErr := io.Copy(dst, &ctxCheckReader{ctx: ctx, r: rc}); copyErr != nil {
						return fmt.Errorf("failed to stream raw ciphertext object: %w", copyErr)
					}
					return nil
				},
				closeFn: func() {
					_ = rc.Close()
				},
			}, nil
		}

		// Fallback for mock ShareFileService implementations: verify object reachability via Stat.
		if _, err := s.fileService.StatRawObjectKey(ctx, target.ZKObjectKey); err != nil {
			return nil, err
		}
		return &PreparedStream{
			isRange: byteRange != nil,
			streamFn: func(dst io.Writer) error {
				return s.fileService.StreamRawObjectKey(ctx, target.ZKObjectKey, byteRange, dst)
			},
		}, nil
	}

	if target.IsZip {
		if target.Share == nil {
			return nil, ErrShareNotFound
		}
		if fs, ok := s.fileService.(*FileService); ok && fs != nil {
			preparedZip, err := fs.PrepareFolderZip(ctx, target.Share.UserID, target.Share.FolderPath)
			if err != nil {
				return nil, err
			}
			// Pre-open and authenticate the first archive entry's storage stream so missing blobs
			// or storage outages fail cleanly before 200 OK or burn-after-read destruction.
			firstPrepared, err := fs.PrepareFileStream(ctx, &preparedZip.entries[0].file, nil)
			if err != nil {
				return nil, err
			}
			return &PreparedStream{
				streamFn: func(dst io.Writer) error {
					zipWriter := zip.NewWriter(dst)
					for i, entry := range preparedZip.entries {
						if err := ctx.Err(); err != nil {
							if cause := context.Cause(ctx); cause != nil {
								return cause
							}
							return err
						}
						if entry.file.IsE2EE || entry.file.MimeType == "inode/directory" || entry.file.ObjectKey == "" {
							continue
						}
						hdr := &zip.FileHeader{
							Name:     entry.zipPath,
							Method:   zipMethodForFilename(entry.file.OriginalName),
							Modified: entry.file.UpdatedAt,
						}
						zipFile, createErr := zipWriter.CreateHeader(hdr)
						if createErr != nil {
							return fmt.Errorf("failed to create zip entry %s: %w", entry.zipPath, createErr)
						}
						if i == 0 {
							streamErr := firstPrepared.StreamTo(zipFile)
							firstPrepared.Close()
							if streamErr != nil {
								return fmt.Errorf("failed to stream file %s into zip: %w", entry.file.OriginalName, streamErr)
							}
							continue
						}
						if streamErr := fs.StreamFile(ctx, &entry.file, nil, zipFile); streamErr != nil {
							return fmt.Errorf("failed to stream file %s into zip: %w", entry.file.OriginalName, streamErr)
						}
					}
					if closeErr := zipWriter.Close(); closeErr != nil {
						return fmt.Errorf("failed to finalize zip archive: %w", closeErr)
					}
					return nil
				},
				closeFn: func() {
					firstPrepared.Close()
				},
			}, nil
		}

		// Fallback for mock ShareFileService implementations.
		if s.fileRepo != nil {
			files, err := s.fileRepo.FindAllRecursively(target.Share.UserID, normalizeDirPath(target.Share.FolderPath))
			if err != nil {
				return nil, fmt.Errorf("failed to list folder files: %w", err)
			}
			if len(files) == 0 {
				return nil, ErrFolderNotFound
			}
			hasDownloadable := false
			for _, f := range files {
				if f.MimeType != "inode/directory" && !f.IsE2EE && f.ObjectKey != "" {
					hasDownloadable = true
					break
				}
			}
			if !hasDownloadable {
				return nil, ErrFileNotFound
			}
		}
		return &PreparedStream{
			streamFn: func(dst io.Writer) error {
				return s.fileService.DownloadFolderAsZip(ctx, target.Share.FolderPath, target.Share.UserID, dst)
			},
		}, nil
	}

	if prepSvc, ok := s.fileService.(SharePreparedStreamService); ok && prepSvc != nil {
		return prepSvc.PrepareFileStream(ctx, target.File, byteRange)
	}

	compressed := target.File != nil && target.File.IsCompressed
	return &PreparedStream{
		compressed: compressed,
		isRange:    byteRange != nil && !compressed,
		streamFn: func(dst io.Writer) error {
			return s.fileService.StreamFile(ctx, target.File, byteRange, dst)
		},
	}, nil
}

// StreamTarget writes the resolved target file (with optional byteRange), raw ZK ciphertext
// object, or folder ZIP to dst.
func (s *ShareService) StreamTarget(ctx context.Context, target *PublicShareTarget, byteRange *utils.ByteRange, dst io.Writer) error {
	prepared, err := s.PreparePublicShareStream(ctx, target, byteRange)
	if err != nil {
		return err
	}
	defer prepared.Close()
	return prepared.StreamTo(dst)
}

type ctxCheckReader struct {
	ctx context.Context
	r   io.Reader
}

func (cr *ctxCheckReader) Read(p []byte) (int, error) {
	if cr.ctx != nil {
		if err := cr.ctx.Err(); err != nil {
			if cause := context.Cause(cr.ctx); cause != nil {
				return 0, cause
			}
			return 0, err
		}
	}
	return cr.r.Read(p)
}

type shareDownstreamTracker struct {
	ctx           context.Context
	dst           io.Writer
	onFirstWrite  func() error
	firstWritten  bool
	firstWriteErr error
	writtenBytes  int64
	writeErr      error
}

func (w *shareDownstreamTracker) Write(p []byte) (int, error) {
	if w.ctx != nil {
		if err := w.ctx.Err(); err != nil {
			if cause := context.Cause(w.ctx); cause != nil {
				return 0, cause
			}
			return 0, err
		}
	}
	if w.firstWriteErr != nil {
		return 0, w.firstWriteErr
	}
	if len(p) > 0 && !w.firstWritten {
		if w.onFirstWrite != nil {
			if err := w.onFirstWrite(); err != nil {
				w.firstWriteErr = err
				return 0, err
			}
		}
		w.firstWritten = true
	}
	n, err := w.dst.Write(p)
	if n > 0 {
		w.writtenBytes += int64(n)
	}
	if err != nil && w.writeErr == nil {
		w.writeErr = err
	}
	return n, err
}

// StreamPublicShare enforces share rules, pre-opens storage BEFORE consuming a download slot
// or arming burn-after-read destruction (P0), ignores byte ranges on burn-after-read shares,
// cancels streaming immediately if the Redis burn lease fencing token is lost, preserves the
// share if upstream fails before any byte is written, and atomically consumes/burns synchronously
// on the first authenticated payload byte BEFORE writing byte 1 to dst — failing closed with
// ZERO bytes written if ConsumeDownloadSlot or BurnIfRequired returns an error (Security P1-1).
func (s *ShareService) StreamPublicShare(
	ctx context.Context,
	token string,
	fileID *uuid.UUID,
	unlocked bool,
	byteRange *utils.ByteRange,
	isDownload bool,
	dst io.Writer,
) error {
	if ctx == nil {
		ctx = context.Background()
	}
	target, err := s.ResolvePublicShareTarget(token, fileID, unlocked, isDownload)
	if err != nil {
		return err
	}

	isBurn := target.BurnAfterRead || (target.Share != nil && target.Share.BurnAfterRead)
	if isBurn {
		byteRange = nil
	}

	streamCtx := ctx
	if isDownload && isBurn {
		leaseCtx, releaseBurn, leaseErr := s.AcquireBurnDownloadLeaseWithContext(ctx, token)
		if leaseErr != nil {
			return leaseErr
		}
		defer releaseBurn()
		streamCtx = leaseCtx

		target, err = s.ResolvePublicShareTarget(token, fileID, unlocked, isDownload)
		if err != nil {
			return err
		}
	}

	// Defer post-stream ZK blob cleanup BEFORE prepared.Close() so LIFO order guarantees:
	// 1. prepared.Close() finishes reading & closes the storage stream,
	// 2. CleanupBurnedZKObject deletes the ZK blob after streaming completes,
	// 3. releaseBurn() releases the burn lease.
	var burnedZKObjectKey string
	defer func() {
		if burnedZKObjectKey != "" {
			s.CleanupBurnedZKObject(context.Background(), burnedZKObjectKey)
		}
	}()

	prepared, err := s.PreparePublicShareStream(streamCtx, target, byteRange)
	if err != nil {
		return err
	}
	defer prepared.Close()

	if isDownload && !isBurn {
		if err := s.ConsumeDownloadSlot(token); err != nil {
			return err
		}
	}

	var (
		burnedOnce sync.Once
		burnErr    error
	)
	burnNow := func() error {
		burnedOnce.Do(func() {
			zkKey, bErr := s.AtomicConsumeAndBurnShare(token)
			if bErr != nil {
				burnErr = bErr
				return
			}
			burnedZKObjectKey = zkKey
		})
		return burnErr
	}

	tracker := &shareDownstreamTracker{
		ctx: streamCtx,
		dst: dst,
	}
	if isDownload && isBurn {
		tracker.onFirstWrite = burnNow
	}

	streamErr := prepared.StreamTo(tracker)
	if tracker.firstWriteErr != nil {
		return tracker.firstWriteErr
	}

	if isDownload && isBurn && (streamErr == nil || tracker.writtenBytes > 0 || tracker.firstWritten) {
		// Handles 0-byte empty files where Write was never called; no-op when already burned in onFirstWrite.
		if bErr := burnNow(); bErr != nil && streamErr == nil {
			return bErr
		}
	}
	return streamErr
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

const (
	publicUnlockMaxAttempts   = 20
	publicUnlockLockoutWindow = 15 * time.Minute
	publicUnlockMaxMapEntries = 50_000
)

var publicUnlockIncrScript = redis.NewScript(`
local current = redis.call("INCR", KEYS[1])
if current == 1 then
	redis.call("PEXPIRE", KEYS[1], ARGV[1])
end
return current
`)

type unlockAttemptEntry struct {
	count     int
	expiresAt time.Time
}

// unlockAttemptTracker enforces per-token brute-force lockouts (default: 20 failed unlock
// attempts per 15 minutes) backed by Redis when available, with a fail-closed bounded
// in-memory fallback capped at 50,000 entries (P1-4).
type unlockAttemptTracker struct {
	mu          sync.Mutex
	redisClient *redis.Client
	keyPrefix   string
	maxAttempts int
	window      time.Duration
	maxEntries  int
	entries     map[string]unlockAttemptEntry
}

func newUnlockAttemptTracker(redisClient *redis.Client, keyPrefix string) *unlockAttemptTracker {
	return &unlockAttemptTracker{
		redisClient: redisClient,
		keyPrefix:   keyPrefix,
		maxAttempts: publicUnlockMaxAttempts,
		window:      publicUnlockLockoutWindow,
		maxEntries:  publicUnlockMaxMapEntries,
		entries:     make(map[string]unlockAttemptEntry),
	}
}

func (t *unlockAttemptTracker) SetRedisClient(client *redis.Client) {
	t.mu.Lock()
	t.redisClient = client
	t.mu.Unlock()
}

func (t *unlockAttemptTracker) redisKey(token string) string {
	return t.keyPrefix + token
}

func (t *unlockAttemptTracker) IsLocked(ctx context.Context, token string) bool {
	if t == nil || token == "" {
		return false
	}
	t.mu.Lock()
	rc := t.redisClient
	maxAttempts := t.maxAttempts
	t.mu.Unlock()
	if maxAttempts <= 0 {
		maxAttempts = publicUnlockMaxAttempts
	}

	if rc != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		if val, err := rc.Get(ctx, t.redisKey(token)).Int(); err == nil {
			return val >= maxAttempts
		} else if errors.Is(err, redis.Nil) {
			return false
		}
		// Fall through to local map if Redis is unreachable (fail-closed fallback).
	}

	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	entry, ok := t.entries[token]
	if !ok {
		return false
	}
	if !now.Before(entry.expiresAt) {
		delete(t.entries, token)
		return false
	}
	return entry.count >= maxAttempts
}

func (t *unlockAttemptTracker) RecordFailure(ctx context.Context, token string) bool {
	if t == nil || token == "" {
		return false
	}
	t.mu.Lock()
	rc := t.redisClient
	maxAttempts := t.maxAttempts
	window := t.window
	t.mu.Unlock()
	if maxAttempts <= 0 {
		maxAttempts = publicUnlockMaxAttempts
	}
	if window <= 0 {
		window = publicUnlockLockoutWindow
	}

	if rc != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		if count, err := publicUnlockIncrScript.Run(ctx, rc, []string{t.redisKey(token)}, window.Milliseconds()).Int(); err == nil {
			return count >= maxAttempts
		}
		// Fall through to local map if Redis is unreachable.
	}

	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.entries == nil {
		t.entries = make(map[string]unlockAttemptEntry)
	}
	limit := t.maxEntries
	if limit <= 0 {
		limit = publicUnlockMaxMapEntries
	}
	entry, exists := t.entries[token]
	if !exists || !now.Before(entry.expiresAt) {
		if len(t.entries) >= limit {
			t.pruneLocked(now, limit)
		}
		entry = unlockAttemptEntry{
			count:     1,
			expiresAt: now.Add(window),
		}
	} else {
		entry.count++
	}
	t.entries[token] = entry
	return entry.count >= maxAttempts
}

func (t *unlockAttemptTracker) Clear(ctx context.Context, token string) {
	if t == nil || token == "" {
		return
	}
	t.mu.Lock()
	rc := t.redisClient
	delete(t.entries, token)
	t.mu.Unlock()

	if rc != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		_ = rc.Del(ctx, t.redisKey(token)).Err()
	}
}

func (t *unlockAttemptTracker) pruneLocked(now time.Time, limit int) {
	for k, v := range t.entries {
		if !now.Before(v.expiresAt) {
			delete(t.entries, k)
		}
	}
	for len(t.entries) >= limit {
		var oldestKey string
		var oldestExp time.Time
		first := true
		for k, v := range t.entries {
			if first || v.expiresAt.Before(oldestExp) {
				oldestKey = k
				oldestExp = v.expiresAt
				first = false
			}
		}
		if first {
			break
		}
		delete(t.entries, oldestKey)
	}
}

