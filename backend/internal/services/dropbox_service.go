package services

import (
	"bytes"
	"container/list"
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

const (
	// DefaultDropBoxMaxFiles bounds the maximum number of uploads per Drop-Box when the
	// creator leaves max_files unspecified, preventing unbounded 0-byte spam.
	DefaultDropBoxMaxFiles = 1000

	dropBoxMinBilledBytes      int64 = 4096 // 4 KiB minimum billed size per Drop-Box upload against MaxTotalSize
	dropBoxMaxTitleRunes             = 120
	dropBoxMaxDescRunes              = 500
	dropBoxMaxSenderRunes            = 40
	dropBoxMaxCombinedRunes          = 200
	dropBoxPreEncryptTokenTTL        = 15 * time.Minute
	dropBoxPreEncryptMACPrefix       = "dropbox-preenc-v1:"
	maxDropBoxPreEncryptNonces       = 50_000
	dropBoxPQKeyCacheMaxSize         = 1024
	dropBoxShellUnsafeRunes          = "<>:\"|?*$`;&()'!"
)

// maxDropBoxPreEncryptNoncesLimit is a package variable so unit tests can exercise
// in-memory nonce saturation fail-closed behavior without allocating 50,000 entries.
var maxDropBoxPreEncryptNoncesLimit = maxDropBoxPreEncryptNonces

var (
	ErrDropBoxNotFound        = errors.New("drop-box not found")
	ErrDropBoxInactive        = errors.New("drop-box is currently paused")
	ErrDropBoxExpired         = errors.New("drop-box link has expired")
	ErrDropBoxLimitReached    = errors.New("drop-box upload limit reached")
	ErrDropBoxLocked          = errors.New("password required to access this drop-box")
	ErrDropBoxInvalidPassword = errors.New("invalid drop-box password")
	ErrDropBoxTooManyAttempts = errors.New("too many failed unlock attempts, please try again later")
	ErrDropBoxBusy            = errors.New("drop-box upload service is temporarily busy, please retry shortly")
)

// DropBoxReceipt wraps models.DropBoxUploadReceipt with server-verified ciphertext
// SHA-256 integrity metadata and explicit provenance labeling for client-asserted
// plaintext digests on zero-knowledge pre-encrypted uploads (P2).
type DropBoxReceipt struct {
	models.DropBoxUploadReceipt
	CiphertextSHA256        string `json:"ciphertext_sha256,omitempty"`
	PlaintextSHA256Asserted string `json:"plaintext_sha256_asserted,omitempty"`
	SHA256Source            string `json:"sha256_source,omitempty"`
}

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

// DropBoxPreEncryptedUploader is an optional extension of DropBoxFileUploader implemented
// by FileService for storing client-side pre-encrypted PQ 0X40V2 ciphertext streams.
type DropBoxPreEncryptedUploader interface {
	StorePreEncryptedPQFromReader(
		ctx context.Context,
		userID uint,
		fileID uuid.UUID,
		objectKey string,
		originalName string,
		virtualPath string,
		clientMime string,
		plaintextSize int64,
		encryptedSize int64,
		plaintextSHA256 string,
		pqKeyFingerprint string,
		ciphertextReader io.Reader,
	) (*models.File, error)
}

// DropBoxUserStore checks whether a drop-box owner account is active.
type DropBoxUserStore interface {
	FindByID(id uint) (*models.User, error)
}

// Compile-time interface satisfaction checks.
var (
	_ DropBoxStore                = (*repositories.DropBoxRepository)(nil)
	_ DropBoxUserStore            = (*repositories.UserRepository)(nil)
	_ DropBoxFileUploader         = (*FileService)(nil)
	_ DropBoxPreEncryptedUploader = (*FileService)(nil)
)

type pqPublicKeyCacheEntry struct {
	key string
	pub *crypto.HybridPublicKey
}

type pqPublicKeyLRUCache struct {
	mu       sync.Mutex
	maxSize  int
	items    map[string]*list.Element
	order    *list.List
	parseOps atomic.Int64
}

func newPQPublicKeyLRUCache(maxSize int) *pqPublicKeyLRUCache {
	if maxSize <= 0 {
		maxSize = dropBoxPQKeyCacheMaxSize
	}
	return &pqPublicKeyLRUCache{
		maxSize: maxSize,
		items:   make(map[string]*list.Element, maxSize),
		order:   list.New(),
	}
}

func (c *pqPublicKeyLRUCache) parseOrGet(raw string) (*crypto.HybridPublicKey, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("empty PQ public key")
	}

	c.mu.Lock()
	if el, ok := c.items[trimmed]; ok {
		c.order.MoveToFront(el)
		pub := el.Value.(*pqPublicKeyCacheEntry).pub
		c.mu.Unlock()
		return pub, nil
	}
	c.mu.Unlock()

	// Parse and validate outside the cache lock; never cache invalid keys.
	c.parseOps.Add(1)
	pub, err := crypto.ParseHybridPublicKey(trimmed)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[trimmed]; ok {
		c.order.MoveToFront(el)
		return el.Value.(*pqPublicKeyCacheEntry).pub, nil
	}
	if c.order.Len() >= c.maxSize {
		if back := c.order.Back(); back != nil {
			evicted := back.Value.(*pqPublicKeyCacheEntry)
			delete(c.items, evicted.key)
			c.order.Remove(back)
		}
	}
	el := c.order.PushFront(&pqPublicKeyCacheEntry{key: trimmed, pub: pub})
	c.items[trimmed] = el
	return pub, nil
}

var sharedPQPublicKeyCache = newPQPublicKeyLRUCache(dropBoxPQKeyCacheMaxSize)

func parseCachedHybridPublicKey(raw string) (*crypto.HybridPublicKey, error) {
	return sharedPQPublicKeyCache.parseOrGet(raw)
}

type DropBoxService struct {
	repo            DropBoxStore
	userRepo        DropBoxUserStore
	db              *gorm.DB
	fileService     DropBoxFileUploader
	quotaProvider   QuotaProvider
	jwtSecret       string
	ephemeralSecret []byte
	unlockAttempts  *unlockAttemptTracker
	notifier        Notifier
	auditRecorder   AuditRecorder
	redis           *redis.Client

	receiptKeyMu               sync.RWMutex
	receiptKey                 []byte
	fallbackReceiptKeys        [][]byte
	allowLegacyV1ReceiptVerify bool

	preEncMu     sync.Mutex
	preEncNonces map[string]time.Time
}

func NewDropBoxService(
	repo DropBoxStore,
	fileService DropBoxFileUploader,
	quotaProvider QuotaProvider,
	jwtSecret string,
) *DropBoxService {
	var ephemeral []byte
	if strings.TrimSpace(jwtSecret) == "" {
		ephemeral = make([]byte, 32)
		if _, err := rand.Read(ephemeral); err != nil {
			panic("dropbox service: failed to generate ephemeral HMAC secret: " + err.Error())
		}
	}
	return &DropBoxService{
		repo:            repo,
		fileService:     fileService,
		quotaProvider:   quotaProvider,
		jwtSecret:       jwtSecret,
		ephemeralSecret: ephemeral,
		unlockAttempts:  newUnlockAttemptTracker(nil, "dropbox:unlock:fail:"),
		preEncNonces:    make(map[string]time.Time),
	}
}

func deriveDropBoxReceiptMasterKey(masterKey []byte) ([]byte, error) {
	if len(masterKey) == 0 {
		return nil, nil
	}
	return crypto.DeriveDropBoxReceiptKey(masterKey)
}

// SetReceiptMasterKey derives the Drop-Box delivery receipt HMAC key via
// crypto.DeriveDropBoxReceiptKey(masterKey) ("dropbox-receipt-v2") so rotating JWT_SECRET no longer
// invalidates previously issued receipts. Pass nil/empty to revert to legacy jwtSecret fallback.
func (s *DropBoxService) SetReceiptMasterKey(masterKey []byte) {
	derived, err := deriveDropBoxReceiptMasterKey(masterKey)
	if err != nil {
		log.Printf("Warning: failed to derive drop-box receipt key from master key: %v", err)
		return
	}
	s.receiptKeyMu.Lock()
	if len(s.receiptKey) > 0 {
		clear(s.receiptKey)
	}
	s.receiptKey = derived
	s.receiptKeyMu.Unlock()
}

// SetAllowLegacyV1ReceiptVerify controls whether VerifyUploadReceipt accepts legacy
// JWT_SECRET-derived dropbox-receipt-v1 signatures when SetReceiptMasterKey is configured.
// Defaults to false once SetReceiptMasterKey is active so JWT_SECRET-signed tokens cannot
// verify as delivery receipts unless explicitly opted in for pre-v2.8 migration windows.
func (s *DropBoxService) SetAllowLegacyV1ReceiptVerify(allow bool) {
	s.receiptKeyMu.Lock()
	s.allowLegacyV1ReceiptVerify = allow
	s.receiptKeyMu.Unlock()
}

// SetPreviousReceiptMasterKey adds a fallback receipt verification key derived from a previous
// ENCRYPTION_KEY so receipts issued prior to a master key rotation continue to verify.
func (s *DropBoxService) SetPreviousReceiptMasterKey(prevMasterKey []byte) {
	derived, err := deriveDropBoxReceiptMasterKey(prevMasterKey)
	if err != nil || len(derived) == 0 {
		return
	}
	s.AddFallbackReceiptKeys([][]byte{derived})
	clear(derived)
}

// SetFallbackReceiptKeys replaces the list of pre-derived fallback receipt verification keys
// (e.g., from CryptoService.FallbackDropBoxReceiptKeys).
func (s *DropBoxService) SetFallbackReceiptKeys(keys [][]byte) {
	s.receiptKeyMu.Lock()
	defer s.receiptKeyMu.Unlock()
	for _, old := range s.fallbackReceiptKeys {
		clear(old)
	}
	s.fallbackReceiptKeys = nil
	s.appendFallbackReceiptKeysLocked(keys)
}

// AddFallbackReceiptKeys appends pre-derived fallback receipt verification keys without
// replacing existing fallback entries (deduplicated).
func (s *DropBoxService) AddFallbackReceiptKeys(keys [][]byte) {
	if len(keys) == 0 {
		return
	}
	s.receiptKeyMu.Lock()
	defer s.receiptKeyMu.Unlock()
	s.appendFallbackReceiptKeysLocked(keys)
}

func (s *DropBoxService) appendFallbackReceiptKeysLocked(keys [][]byte) {
	for _, k := range keys {
		if len(k) == 0 {
			continue
		}
		if len(s.receiptKey) > 0 && bytes.Equal(s.receiptKey, k) {
			continue
		}
		dup := false
		for _, existing := range s.fallbackReceiptKeys {
			if bytes.Equal(existing, k) {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		cp := make([]byte, len(k))
		copy(cp, k)
		s.fallbackReceiptKeys = append(s.fallbackReceiptKeys, cp)
	}
}

// SetNotifier attaches an optional non-blocking notifier for drop-box upload alerts.
func (s *DropBoxService) SetNotifier(notifier Notifier) {
	s.notifier = notifier
}

// SetAuditRecorder attaches an optional tamper-evident audit recorder (SEC-28).
func (s *DropBoxService) SetAuditRecorder(recorder AuditRecorder) {
	s.auditRecorder = recorder
}

// SetUserRepository attaches a user store so public drop-box access fails closed whenever
// the owning user account is deactivated or deleted.
func (s *DropBoxService) SetUserRepository(repo DropBoxUserStore) {
	s.userRepo = repo
}

// SetDB attaches the underlying *gorm.DB as a fallback owner status lookup when userRepo is unset.
func (s *DropBoxService) SetDB(db *gorm.DB) {
	s.db = db
}

func (s *DropBoxService) isOwnerActive(userID uint) (bool, error) {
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
	if s.db != nil {
		var row struct {
			IsActive bool `gorm:"column:is_active"`
		}
		err := s.db.Table("users").Select("is_active").Where("id = ? AND deleted_at IS NULL", userID).Take(&row).Error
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

// SetRedisClient attaches an optional Redis client so single-use Drop-Box pre-encrypt
// nonces and per-token unlock lockouts are enforced atomically across replicas (SEC-15, P1-4).
func (s *DropBoxService) SetRedisClient(client *redis.Client) {
	s.preEncMu.Lock()
	s.redis = client
	s.preEncMu.Unlock()
	if s.unlockAttempts != nil {
		s.unlockAttempts.SetRedisClient(client)
	}
}

func (s *DropBoxService) recordAudit(ctx context.Context, fallbackUserID uint, action, target string, metadata map[string]any) {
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

func dropBoxPreEncNonceKey(nonceID string) string {
	return "dropbox:preenc_nonce:" + nonceID
}

func (s *DropBoxService) registerPreEncryptNonce(ctx context.Context, nonceID string) error {
	s.preEncMu.Lock()
	rdb := s.redis
	s.preEncMu.Unlock()

	if rdb != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		if err := rdb.Set(ctx, dropBoxPreEncNonceKey(nonceID), "1", dropBoxPreEncryptTokenTTL).Err(); err != nil {
			return fmt.Errorf("failed to register drop-box upload token: %w", err)
		}
		return nil
	}

	now := time.Now()
	s.preEncMu.Lock()
	defer s.preEncMu.Unlock()
	if s.preEncNonces == nil {
		s.preEncNonces = make(map[string]time.Time)
	}
	limit := maxDropBoxPreEncryptNoncesLimit
	if limit <= 0 {
		limit = maxDropBoxPreEncryptNonces
	}
	if len(s.preEncNonces) >= limit {
		for k, exp := range s.preEncNonces {
			if !now.Before(exp) {
				delete(s.preEncNonces, k)
			}
		}
		// P2: Fail closed with ErrDropBoxBusy (503) rather than evicting unexpired
		// legitimate senders' pre-encrypt nonces under saturation.
		if len(s.preEncNonces) >= limit {
			return ErrDropBoxBusy
		}
	}
	s.preEncNonces[nonceID] = now.Add(dropBoxPreEncryptTokenTTL)
	return nil
}

func (s *DropBoxService) consumePreEncryptNonce(ctx context.Context, nonceID string) error {
	s.preEncMu.Lock()
	rdb := s.redis
	s.preEncMu.Unlock()

	if rdb != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		val, err := rdb.GetDel(ctx, dropBoxPreEncNonceKey(nonceID)).Result()
		if err != nil {
			if errors.Is(err, redis.Nil) {
				return fmt.Errorf("%w: upload_token has already been used or expired", ErrInvalidInput)
			}
			return fmt.Errorf("failed to consume drop-box upload token: %w", err)
		}
		if val == "" {
			return fmt.Errorf("%w: upload_token has already been used or expired", ErrInvalidInput)
		}
		return nil
	}

	now := time.Now()
	s.preEncMu.Lock()
	defer s.preEncMu.Unlock()
	if s.preEncNonces == nil {
		return fmt.Errorf("%w: upload_token has already been used or expired", ErrInvalidInput)
	}
	exp, ok := s.preEncNonces[nonceID]
	delete(s.preEncNonces, nonceID)
	if !ok || !now.Before(exp) {
		return fmt.Errorf("%w: upload_token has already been used or expired", ErrInvalidInput)
	}
	return nil
}

// ResolveOGMetadata returns safe OpenGraph title/description for a public drop-box token.
// For password-protected drop-boxes, it NEVER leaks private titles or descriptions.
func (s *DropBoxService) ResolveOGMetadata(token string) (title, description string, ok bool) {
	box, err := s.loadActiveDropBox(token)
	if err != nil {
		return "", "", false
	}
	if box.PasswordHash != "" {
		return "Protected File Request", "Password-protected encrypted file request.", true
	}
	title = strings.TrimSpace(box.Title)
	if title == "" {
		title = "Encrypted File Request"
	}
	description = strings.TrimSpace(box.Description)
	if description == "" {
		description = "Encrypted write-only file request."
	}
	return title, description, true
}

func (s *DropBoxService) CreateDropBox(userID uint, req models.CreateDropBoxRequest) (*models.DropBox, error) {
	return s.CreateDropBoxWithContext(context.Background(), userID, req)
}

func (s *DropBoxService) CreateDropBoxWithContext(ctx context.Context, userID uint, req models.CreateDropBoxRequest) (*models.DropBox, error) {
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

	defaultMaxFiles := DefaultDropBoxMaxFiles
	maxFiles := &defaultMaxFiles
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
		pub, parseErr := parseCachedHybridPublicKey(trimmedPQKey)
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

	s.recordAudit(ctx, userID, "dropbox.create", box.FolderPath, map[string]any{
		"has_password":    box.HasPassword,
		"is_pq_encrypted": box.IsPQEncrypted,
		"max_file_size":   box.MaxFileSize,
		"max_total_size":  box.MaxTotalSize,
	})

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
	if pub, err := parseCachedHybridPublicKey(trimmed); err == nil {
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
	return s.DeleteDropBoxWithContext(context.Background(), userID, token)
}

func (s *DropBoxService) DeleteDropBoxWithContext(ctx context.Context, userID uint, token string) error {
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
	if err := s.repo.Delete(token); err != nil {
		return err
	}
	s.recordAudit(ctx, userID, "dropbox.delete", box.FolderPath, map[string]any{
		"dropbox_id": box.ID,
		"title":      box.Title,
	})
	return nil
}

const (
	dropBoxAccessCookieTTL    = 24 * time.Hour
	dropBoxAccessHKDFSalt     = "0x40-cloud-v2-hkdf-salt"
	dropBoxAccessHKDFInfo     = "dropbox-access-v1"
	dropBoxPreEncryptHKDFInfo = "dropbox-preenc-v1"
	dropBoxReceiptHKDFInfo    = "dropbox-receipt-v1"
)

// keyMaterial returns the HMAC/HKDF root secret, falling back to the per-instance
// ephemeral 32-byte CSPRNG key whenever jwtSecret is empty (never deterministic).
func (s *DropBoxService) keyMaterial() []byte {
	if strings.TrimSpace(s.jwtSecret) != "" {
		return []byte(s.jwtSecret)
	}
	s.preEncMu.Lock()
	defer s.preEncMu.Unlock()
	if len(s.ephemeralSecret) == 0 {
		s.ephemeralSecret = make([]byte, 32)
		if _, err := rand.Read(s.ephemeralSecret); err != nil {
			panic("dropbox service: failed to generate ephemeral HMAC secret: " + err.Error())
		}
	}
	return s.ephemeralSecret
}

// deriveDropBoxSubkey derives a domain-separated 32-byte HKDF-SHA256 subkey from jwtSecret (SEC-61).
func (s *DropBoxService) deriveDropBoxSubkey(info string) []byte {
	secret := s.keyMaterial()
	key, err := hkdf.Key(sha256.New, secret, []byte(dropBoxAccessHKDFSalt), info, 32)
	if err != nil {
		sum := sha256.Sum256(append([]byte(info+":"), secret...))
		return sum[:]
	}
	return key
}

func (s *DropBoxService) dropBoxAccessSubkey() []byte {
	return s.deriveDropBoxSubkey(dropBoxAccessHKDFInfo)
}

func (s *DropBoxService) dropBoxPasswordBinding(token string) (string, error) {
	if s.repo == nil {
		return "", nil
	}
	box, err := s.repo.GetByToken(token)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return "", nil
		}
		return "", err
	}
	if box == nil {
		return "", nil
	}
	return passwordHashBinding(box.PasswordHash), nil
}

func (s *DropBoxService) signDropBoxAccessWithBinding(token, pwBinding string, expUnix int64) string {
	mac := hmac.New(sha256.New, s.dropBoxAccessSubkey())
	mac.Write([]byte(fmt.Sprintf("%s|%s|%d", token, pwBinding, expUnix)))
	return fmt.Sprintf("%d.%s", expUnix, hex.EncodeToString(mac.Sum(nil)))
}

func (s *DropBoxService) signDropBoxAccessAt(token string, expUnix int64) string {
	pwBinding, _ := s.dropBoxPasswordBinding(token)
	return s.signDropBoxAccessWithBinding(token, pwBinding, expUnix)
}

// SignDropBoxAccess computes a domain-separated, time-bounded (24h) HMAC-SHA256 cookie value
// proving the caller unlocked token under its current PasswordHash.
func (s *DropBoxService) SignDropBoxAccess(token string) string {
	return s.signDropBoxAccessAt(token, time.Now().UTC().Add(dropBoxAccessCookieTTL).Unix())
}

// VerifyDropBoxAccess verifies a domain-separated, time-bounded HMAC-SHA256 drop-box unlock
// cookie bound to the drop-box's current PasswordHash in constant time.
func (s *DropBoxService) VerifyDropBoxAccess(token, cookieVal string) bool {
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
	pwBinding, err := s.dropBoxPasswordBinding(token)
	if err != nil {
		return false
	}
	expected := s.signDropBoxAccessWithBinding(token, pwBinding, expUnix)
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

	active, ownerErr := s.isOwnerActive(box.UserID)
	if ownerErr != nil {
		return nil, fmt.Errorf("failed to check drop-box owner status: %w", ownerErr)
	}
	if !active {
		return nil, ErrDropBoxInactive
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
// When locked == true, all private metadata (title, description, PQ key, quotas, counts)
// is withheld until the caller unlocks the Drop-Box (SEC-38).
func (s *DropBoxService) GetPublicDropBoxInfo(token string, unlocked bool) (*models.PublicDropBoxInfo, error) {
	box, err := s.loadActiveDropBox(token)
	if err != nil {
		return nil, err
	}

	hasPassword := box.PasswordHash != ""
	locked := hasPassword && !unlocked
	if locked {
		return &models.PublicDropBoxInfo{
			Token:       box.Token,
			HasPassword: true,
			Locked:      true,
		}, nil
	}

	enrichDropBoxPQFields(box)

	var remainingBytes int64
	if box.MaxTotalSize > 0 {
		remainingBytes = box.MaxTotalSize - box.TotalUploadedBytes
		if remainingBytes < 0 {
			remainingBytes = 0
		}
	}

	pqPublicKey := ""
	if box.IsPQEncrypted {
		pqPublicKey = box.PQPublicKey
	}

	return &models.PublicDropBoxInfo{
		Token:          box.Token,
		Title:          box.Title,
		Description:    box.Description,
		HasPassword:    hasPassword,
		Locked:         false,
		IsPQEncrypted:  box.IsPQEncrypted,
		PQPublicKey:    pqPublicKey,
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
	return s.VerifyDropBoxPasswordContext(context.Background(), token, password)
}

// VerifyDropBoxPasswordContext validates a password against the drop-box Argon2id (or legacy bcrypt)
// hash using the dedicated public Argon2id semaphore pool, honoring ctx cancellation, and
// enforcing a per-token brute-force lockout (P1-4).
func (s *DropBoxService) VerifyDropBoxPasswordContext(ctx context.Context, token, password string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	box, err := s.loadActiveDropBox(token)
	if err != nil {
		return err
	}
	if box.PasswordHash == "" {
		return nil
	}
	if s.unlockAttempts != nil && s.unlockAttempts.IsLocked(ctx, token) {
		return ErrDropBoxTooManyAttempts
	}

	ok, _, err := crypto.VerifyPublicPasswordContext(ctx, box.PasswordHash, password)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		if s.unlockAttempts != nil && s.unlockAttempts.RecordFailure(ctx, token) {
			return ErrDropBoxTooManyAttempts
		}
		return ErrDropBoxInvalidPassword
	}
	if !ok {
		if s.unlockAttempts != nil && s.unlockAttempts.RecordFailure(ctx, token) {
			return ErrDropBoxTooManyAttempts
		}
		return ErrDropBoxInvalidPassword
	}
	if s.unlockAttempts != nil {
		s.unlockAttempts.Clear(ctx, token)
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

// InitPreEncryptedUpload pre-allocates a file UUID and objectKey for true client-side
// browser WASM post-quantum encryption, returning a single-use HKDF-HMAC-SHA256 upload_token
// binding (token | fileUUID | objectKey | exp) with a 15-minute TTL (SEC-15, SEC-61).
func (s *DropBoxService) InitPreEncryptedUpload(token string, unlocked bool) (*models.DropBoxPreEncryptInit, error) {
	return s.InitPreEncryptedUploadWithContext(context.Background(), token, unlocked)
}

// InitPreEncryptedUploadWithContext is the context-aware variant of InitPreEncryptedUpload,
// propagating ctx to Redis/nonce registration.
func (s *DropBoxService) InitPreEncryptedUploadWithContext(ctx context.Context, token string, unlocked bool) (*models.DropBoxPreEncryptInit, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	box, err := s.PreflightUpload(token, unlocked)
	if err != nil {
		return nil, err
	}
	enrichDropBoxPQFields(box)
	if !box.IsPQEncrypted || strings.TrimSpace(box.PQPublicKey) == "" || box.PQFingerprint == "" {
		return nil, fmt.Errorf("%w: drop-box is not configured for post-quantum encryption", ErrInvalidInput)
	}

	fileUUID := uuid.New()
	objectKey := fmt.Sprintf("users/%d/%s.enc", box.UserID, fileUUID.String())
	if err := s.registerPreEncryptNonce(ctx, fileUUID.String()); err != nil {
		return nil, err
	}

	exp := time.Now().Add(dropBoxPreEncryptTokenTTL).Unix()
	uploadToken := s.signPreEncryptToken(box.Token, fileUUID, objectKey, exp)

	return &models.DropBoxPreEncryptInit{
		UploadToken:   uploadToken,
		ObjectKey:     objectKey,
		PQPublicKey:   box.PQPublicKey,
		PQFingerprint: box.PQFingerprint,
	}, nil
}

func (s *DropBoxService) signPreEncryptToken(token string, fileUUID uuid.UUID, objectKey string, expUnix int64) string {
	payload := fmt.Sprintf("%s|%s|%s|%d", token, fileUUID.String(), objectKey, expUnix)
	mac := hmac.New(sha256.New, s.deriveDropBoxSubkey(dropBoxPreEncryptHKDFInfo))
	mac.Write([]byte(dropBoxPreEncryptMACPrefix + payload))
	sig := hex.EncodeToString(mac.Sum(nil))
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + sig
}

func (s *DropBoxService) verifyPreEncryptToken(expectedToken string, userID uint, uploadToken string) (uuid.UUID, string, error) {
	trimmed := strings.TrimSpace(uploadToken)
	if trimmed == "" {
		return uuid.Nil, "", fmt.Errorf("%w: upload_token is required", ErrInvalidInput)
	}
	parts := strings.Split(trimmed, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return uuid.Nil, "", fmt.Errorf("%w: malformed upload_token", ErrInvalidInput)
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return uuid.Nil, "", fmt.Errorf("%w: invalid upload_token encoding", ErrInvalidInput)
	}
	payload := string(payloadBytes)

	mac := hmac.New(sha256.New, s.deriveDropBoxSubkey(dropBoxPreEncryptHKDFInfo))
	mac.Write([]byte(dropBoxPreEncryptMACPrefix + payload))
	expectedSig := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expectedSig), []byte(parts[1])) {
		return uuid.Nil, "", fmt.Errorf("%w: invalid upload_token signature", ErrInvalidInput)
	}

	fields := strings.Split(payload, "|")
	if len(fields) != 4 {
		return uuid.Nil, "", fmt.Errorf("%w: malformed upload_token payload", ErrInvalidInput)
	}
	tok, uuidStr, objectKey, expStr := fields[0], fields[1], fields[2], fields[3]
	if tok != expectedToken {
		return uuid.Nil, "", fmt.Errorf("%w: upload_token does not match drop-box", ErrInvalidInput)
	}
	expUnix, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || time.Now().Unix() > expUnix {
		return uuid.Nil, "", fmt.Errorf("%w: upload_token has expired", ErrInvalidInput)
	}
	fileUUID, err := uuid.Parse(uuidStr)
	if err != nil || fileUUID == uuid.Nil {
		return uuid.Nil, "", fmt.Errorf("%w: invalid file UUID in upload_token", ErrInvalidInput)
	}
	wantKey := fmt.Sprintf("users/%d/%s.enc", userID, fileUUID.String())
	if objectKey != wantKey {
		return uuid.Nil, "", fmt.Errorf("%w: upload_token object_key mismatch", ErrInvalidInput)
	}
	return fileUUID, objectKey, nil
}

// UploadPreEncryptedToDropBox validates a client-side PQ-encrypted 0X40V2 ciphertext upload
// without ever seeing plaintext, verifies the single-use HMAC upload_token, header flags, exact
// 1138-byte Hybrid KEM + recipient fingerprint TLV entries, and exact ciphertext byte length,
// enforces Drop-Box & owner storage quotas against MAX(plaintextSize, encryptedSize), and persists
// the raw ciphertext untouched.
func (s *DropBoxService) UploadPreEncryptedToDropBox(
	ctx context.Context,
	token string,
	unlocked bool,
	uploadToken string,
	fileHeader *multipart.FileHeader,
	originalFilename string,
	originalMime string,
	plaintextSHA256 string,
	senderName string,
) (*DropBoxReceipt, error) {
	if fileHeader == nil {
		return nil, fmt.Errorf("%w: file is required", ErrInvalidInput)
	}
	if fileHeader.Size < crypto.HeaderSize {
		return nil, fmt.Errorf("%w: ciphertext shorter than 0X40V2 header", ErrInvalidInput)
	}

	box, err := s.PreflightUpload(token, unlocked)
	if err != nil {
		return nil, err
	}
	enrichDropBoxPQFields(box)
	if !box.IsPQEncrypted || strings.TrimSpace(box.PQPublicKey) == "" || box.PQFingerprint == "" {
		return nil, fmt.Errorf("%w: drop-box is not configured for post-quantum encryption", ErrInvalidInput)
	}

	fileUUID, objectKey, err := s.verifyPreEncryptToken(box.Token, box.UserID, uploadToken)
	if err != nil {
		return nil, err
	}

	preEncUploader, ok := s.fileService.(DropBoxPreEncryptedUploader)
	if !ok || preEncUploader == nil {
		return nil, errors.New("pre-encrypted drop-box uploads are not supported by configured file service")
	}

	rc, err := fileHeader.Open()
	if err != nil {
		return nil, fmt.Errorf("failed to open uploaded ciphertext: %w", err)
	}
	defer rc.Close()

	inspected, err := crypto.InspectStreamHeader(rc)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid 0X40V2 header: %v", ErrInvalidInput, err)
	}
	hdr := inspected.Header
	if hdr.Flags&crypto.FlagE2EE == 0 || hdr.Flags&crypto.FlagExtHeader == 0 {
		return nil, fmt.Errorf("%w: pre-encrypted upload must set FlagE2EE and FlagExtHeader", ErrInvalidInput)
	}
	if hdr.Flags&crypto.FlagCompressed != 0 {
		return nil, fmt.Errorf("%w: FlagCompressed is not permitted on pre-encrypted drop-box uploads", ErrInvalidInput)
	}
	if hdr.Flags&^(crypto.FlagE2EE|crypto.FlagExtHeader) != 0 {
		return nil, fmt.Errorf("%w: unsupported header flags on pre-encrypted drop-box upload", ErrInvalidInput)
	}
	if hdr.ChunkSize != crypto.DefaultChunkSize {
		return nil, fmt.Errorf("%w: pre-encrypted drop-box upload chunk size must be %d bytes", ErrInvalidInput, crypto.DefaultChunkSize)
	}
	// SEC-36: Enforce exact canonical PQ TLV header length (1138 bytes: 1 HybridKEM + 1 8-byte RecipientFP, zero padding/unknown TLVs).
	if hdr.ExtHeaderLen != pqStreamExtHeaderLen || len(inspected.TLVEntries) != 2 {
		return nil, fmt.Errorf("%w: invalid PQ extended header length %d (expected exact %d bytes with 2 TLV entries)", ErrInvalidInput, hdr.ExtHeaderLen, pqStreamExtHeaderLen)
	}
	if !inspected.HasHybridKEM {
		return nil, fmt.Errorf("%w: missing hybrid PQ KEM TLV entry in extended header", ErrInvalidInput)
	}
	if inspected.RecipientFP == "" || !strings.EqualFold(inspected.RecipientFP, box.PQFingerprint) {
		return nil, fmt.Errorf("%w: recipient key fingerprint mismatch (got %q, expected %q)", ErrInvalidInput, inspected.RecipientFP, box.PQFingerprint)
	}

	plaintextSize := int64(hdr.PlaintextSize)
	expectedCiphertextLen := crypto.EncryptedSizeWithExt(plaintextSize, hdr.ChunkSize, hdr.ExtHeaderLen)
	if fileHeader.Size != expectedCiphertextLen {
		return nil, fmt.Errorf("%w: ciphertext size mismatch (got %d bytes, expected %d bytes)", ErrInvalidInput, fileHeader.Size, expectedCiphertextLen)
	}

	effectiveSize := plaintextSize
	if expectedCiphertextLen > effectiveSize {
		effectiveSize = expectedCiphertextLen
	}
	if box.MaxFileSize > 0 && effectiveSize > box.MaxFileSize {
		return nil, fmt.Errorf("%w: max file size for this drop-box is %d bytes", ErrFileTooLarge, box.MaxFileSize)
	}
	billedSize := dropBoxBilledBytes(effectiveSize)

	rawName := strings.TrimSpace(originalFilename)
	if rawName == "" {
		rawName = fileHeader.Filename
	}
	finalName, err := FormatDropBoxFilename(rawName, senderName)
	if err != nil {
		return nil, err
	}

	// Untrusted client-asserted plaintext_sha256 must never block upload or poison File.SHA256;
	// retain it only in the receipt's plaintext_sha256_asserted field if syntactically valid hex.
	cleanAssertedPlainSHA := sanitizeOptionalSHA256Hex(plaintextSHA256)

	// SEC-15: Atomically consume the single-use upload_token nonce BEFORE reserving quota or writing storage.
	if err := s.consumePreEncryptNonce(ctx, fileUUID.String()); err != nil {
		return nil, err
	}

	reserved, err := s.repo.TryReserveUpload(token, billedSize)
	if err != nil {
		return nil, fmt.Errorf("failed to reserve drop-box upload slot: %w", err)
	}
	if !reserved {
		return nil, s.classifyReservationFailure(token, billedSize)
	}

	// P2: Stream the exact full 0X40V2 ciphertext through SHA-256 so the cryptographic
	// receipt carries a server-verified ciphertext_sha256 alongside any client-asserted plaintext_sha256.
	ctHasher := sha256.New()
	fullCiphertext := io.TeeReader(
		io.MultiReader(
			bytes.NewReader(inspected.RawHeader[:]),
			bytes.NewReader(inspected.ExtHeaderBytes),
			rc,
		),
		ctHasher,
	)

	uploaded, err := preEncUploader.StorePreEncryptedPQFromReader(
		ctx,
		box.UserID,
		fileUUID,
		objectKey,
		finalName,
		box.FolderPath,
		originalMime,
		plaintextSize,
		expectedCiphertextLen,
		cleanAssertedPlainSHA,
		box.PQFingerprint,
		fullCiphertext,
	)
	if err != nil {
		if relErr := s.repo.ReleaseUploadReservation(token, billedSize); relErr != nil {
			log.Printf("Warning: failed to release drop-box %s upload reservation: %v", token, relErr)
		}
		return nil, err
	}

	ciphertextSHA := hex.EncodeToString(ctHasher.Sum(nil))
	receipt := s.buildUploadReceipt(box, uploaded, cleanAssertedPlainSHA, ciphertextSHA, true, true, box.PQFingerprint)
	s.notifyUpload(box, receipt)
	return receipt, nil
}

func dropBoxBilledBytes(effectiveSize int64) int64 {
	if effectiveSize < dropBoxMinBilledBytes {
		return dropBoxMinBilledBytes
	}
	return effectiveSize
}

func sanitizeOptionalSHA256Hex(raw string) string {
	clean := strings.ToLower(strings.TrimSpace(raw))
	if len(clean) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(clean); err != nil {
		return ""
	}
	return clean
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
) (*DropBoxReceipt, error) {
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
		recipientPub, err = parseCachedHybridPublicKey(trimmedPQKey)
		if err != nil {
			return nil, fmt.Errorf("drop-box has invalid pq_public_key: %w", err)
		}
	}

	finalName, err := FormatDropBoxFilename(fileHeader.Filename, senderName)
	if err != nil {
		return nil, err
	}

	billedSize := dropBoxBilledBytes(fileHeader.Size)
	reserved, err := s.repo.TryReserveUpload(token, billedSize)
	if err != nil {
		return nil, fmt.Errorf("failed to reserve drop-box upload slot: %w", err)
	}
	if !reserved {
		return nil, s.classifyReservationFailure(token, billedSize)
	}

	headerCopy := *fileHeader
	headerCopy.Filename = finalName

	var uploaded *models.File
	var pqFP string
	if recipientPub != nil {
		pqFP = recipientPub.Fingerprint()
		uploaded, err = s.fileService.UploadPQFileWithPath(ctx, box.UserID, &headerCopy, box.FolderPath, "", recipientPub)
	} else {
		uploaded, err = s.fileService.UploadDropBoxFileWithPath(ctx, box.UserID, &headerCopy, box.FolderPath, "")
	}
	if err != nil {
		if relErr := s.repo.ReleaseUploadReservation(token, billedSize); relErr != nil {
			log.Printf("Warning: failed to release drop-box %s upload reservation: %v", token, relErr)
		}
		return nil, err
	}

	receipt := s.buildUploadReceipt(box, uploaded, uploaded.SHA256, "", false, recipientPub != nil, pqFP)
	s.notifyUpload(box, receipt)
	return receipt, nil
}

const (
	dropBoxReceiptMACPrefix      = "dropbox-receipt-v2:"
	dropBoxReceiptLegacyV1Prefix = "dropbox-receipt-v1:"
)

type canonicalDropBoxReceiptPayload struct {
	ReceiptID               string `json:"receipt_id"`
	BoxToken                string `json:"box_token"`
	FileID                  string `json:"file_id"`
	OriginalName            string `json:"original_name"`
	Size                    int64  `json:"size"`
	ReceivedAt              string `json:"received_at"`
	SHA256                  string `json:"sha256"`
	CiphertextSHA256        string `json:"ciphertext_sha256"`
	PlaintextSHA256Asserted string `json:"plaintext_sha256_asserted"`
	SHA256Source            string `json:"sha256_source"`
	IsPQEncrypted           bool   `json:"is_pq_encrypted"`
	PQFingerprint           string `json:"pq_fingerprint"`
}

// dropBoxReceiptPayload produces a canonical JSON representation of all receipt fields so
// delimiter characters (such as '|') in OriginalName or other strings can never shift HMAC
// field boundaries.
func dropBoxReceiptPayload(boxToken string, r *DropBoxReceipt) string {
	raw, _ := json.Marshal(canonicalDropBoxReceiptPayload{
		ReceiptID:               r.ReceiptID,
		BoxToken:                boxToken,
		FileID:                  r.ID.String(),
		OriginalName:            r.OriginalName,
		Size:                    r.Size,
		ReceivedAt:              r.ReceivedAt.UTC().Format(time.RFC3339Nano),
		SHA256:                  r.SHA256,
		CiphertextSHA256:        r.CiphertextSHA256,
		PlaintextSHA256Asserted: r.PlaintextSHA256Asserted,
		SHA256Source:            r.SHA256Source,
		IsPQEncrypted:           r.IsPQEncrypted,
		PQFingerprint:           r.PQFingerprint,
	})
	return string(raw)
}

func containsPipeChar(fields ...string) bool {
	for _, f := range fields {
		if strings.ContainsRune(f, '|') {
			return true
		}
	}
	return false
}

// dropBoxReceiptLegacyV1Payload produces the exact pre-v2.7 (v2.6.0–v2.6.3) 9-field
// pipe-delimited payload signed with "dropbox-receipt-v1:".
func dropBoxReceiptLegacyV1Payload(boxToken string, r *DropBoxReceipt) string {
	return fmt.Sprintf(
		"%s|%s|%s|%s|%d|%s|%s|%t|%s",
		r.ReceiptID,
		boxToken,
		r.ID.String(),
		r.OriginalName,
		r.Size,
		r.ReceivedAt.UTC().Format(time.RFC3339Nano),
		r.SHA256,
		r.IsPQEncrypted,
		r.PQFingerprint,
	)
}

// dropBoxReceiptLegacyPipeV2Payload produces the exact v2.7.0–v2.9.0 12-field
// pipe-delimited payload signed with "dropbox-receipt-v2:".
func dropBoxReceiptLegacyPipeV2Payload(boxToken string, r *DropBoxReceipt) string {
	return fmt.Sprintf(
		"%s|%s|%s|%s|%d|%s|%s|%s|%s|%s|%t|%s",
		r.ReceiptID,
		boxToken,
		r.ID.String(),
		r.OriginalName,
		r.Size,
		r.ReceivedAt.UTC().Format(time.RFC3339Nano),
		r.SHA256,
		r.CiphertextSHA256,
		r.PlaintextSHA256Asserted,
		r.SHA256Source,
		r.IsPQEncrypted,
		r.PQFingerprint,
	)
}

func computeDropBoxReceiptMACWithPrefix(key []byte, prefix, payload string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(prefix + payload))
	return hex.EncodeToString(mac.Sum(nil))
}

func computeDropBoxReceiptMAC(key []byte, payload string) string {
	return computeDropBoxReceiptMACWithPrefix(key, dropBoxReceiptMACPrefix, payload)
}

func (s *DropBoxService) signUploadReceipt(boxToken string, r *DropBoxReceipt) string {
	payload := dropBoxReceiptPayload(boxToken, r)

	s.receiptKeyMu.RLock()
	var primary []byte
	if len(s.receiptKey) > 0 {
		primary = make([]byte, len(s.receiptKey))
		copy(primary, s.receiptKey)
	}
	s.receiptKeyMu.RUnlock()

	if len(primary) == 0 {
		primary = s.deriveDropBoxSubkey(dropBoxReceiptHKDFInfo)
	}
	defer clear(primary)
	return computeDropBoxReceiptMAC(primary, payload)
}

// VerifyUploadReceipt verifies the HMAC-SHA256 cryptographic delivery receipt signature in
// constant time against the primary receipt key (master-key-derived dropbox-receipt-v2 when
// SetReceiptMasterKey is configured) and any configured ENCRYPTION_KEY rotation fallback keys.
// Once SetReceiptMasterKey is configured, legacy JWT_SECRET-derived keys and pre-v2.10
// pipe-delimited receipt formats (v2.6.0–v2.6.3 dropbox-receipt-v1 and v2.7.0–v2.9.0
// pipe-delimited dropbox-receipt-v2) are disabled by default unless explicitly opted in via
// SetAllowLegacyV1ReceiptVerify(true) (DROPBOX_ALLOW_LEGACY_V1_RECEIPTS=true).
func (s *DropBoxService) VerifyUploadReceipt(boxToken string, receipt *DropBoxReceipt) bool {
	if receipt == nil || receipt.ReceiptID == "" || receipt.ReceiptSignature == "" {
		return false
	}
	payload := dropBoxReceiptPayload(boxToken, receipt)

	s.receiptKeyMu.RLock()
	hasMasterKey := len(s.receiptKey) > 0
	allowLegacyV1 := s.allowLegacyV1ReceiptVerify
	candidates := make([][]byte, 0, 2+len(s.fallbackReceiptKeys))
	if hasMasterKey {
		cp := make([]byte, len(s.receiptKey))
		copy(cp, s.receiptKey)
		candidates = append(candidates, cp)
	}
	for _, fb := range s.fallbackReceiptKeys {
		if len(fb) == 0 {
			continue
		}
		cp := make([]byte, len(fb))
		copy(cp, fb)
		candidates = append(candidates, cp)
	}
	s.receiptKeyMu.RUnlock()

	hasJWTSecret := strings.TrimSpace(s.jwtSecret) != ""
	var legacyV1Subkey []byte
	if !hasMasterKey || (allowLegacyV1 && hasJWTSecret) {
		legacyV1Subkey = s.deriveDropBoxSubkey(dropBoxReceiptHKDFInfo)
		dup := false
		for _, existing := range candidates {
			if bytes.Equal(existing, legacyV1Subkey) {
				dup = true
				break
			}
		}
		if !dup {
			cp := make([]byte, len(legacyV1Subkey))
			copy(cp, legacyV1Subkey)
			candidates = append(candidates, cp)
		}
	}
	defer func() {
		clear(legacyV1Subkey)
		for _, k := range candidates {
			clear(k)
		}
	}()

	got := []byte(receipt.ReceiptSignature)
	for _, key := range candidates {
		expected := computeDropBoxReceiptMAC(key, payload)
		if hmac.Equal([]byte(expected), got) {
			return true
		}
	}

	if !allowLegacyV1 {
		return false
	}

	// Legacy migration fallback (explicit opt-in via DROPBOX_ALLOW_LEGACY_V1_RECEIPTS=true).
	// Reject legacy pipe-delimited verification if ANY variable string field contains '|'
	// so delimiter characters can never smuggle or shift HMAC field boundaries.
	if containsPipeChar(
		boxToken,
		receipt.ReceiptID,
		receipt.OriginalName,
		receipt.SHA256,
		receipt.CiphertextSHA256,
		receipt.PlaintextSHA256Asserted,
		receipt.SHA256Source,
		receipt.PQFingerprint,
	) {
		return false
	}

	// 1. v2.7.0–v2.9.0 12-field pipe-delimited "dropbox-receipt-v2:" receipts.
	legacyPipeV2 := dropBoxReceiptLegacyPipeV2Payload(boxToken, receipt)
	for _, key := range candidates {
		expected := computeDropBoxReceiptMACWithPrefix(key, dropBoxReceiptMACPrefix, legacyPipeV2)
		if hmac.Equal([]byte(expected), got) {
			return true
		}
	}

	// 2. Pre-v2.7 (v2.6.0–v2.6.3) 9-field pipe-delimited "dropbox-receipt-v1:" receipts
	//    signed under the JWT_SECRET HKDF subkey (v2.6.2+) or raw JWT_SECRET (v2.6.0–v2.6.1).
	//    Only allow a v1 match when all v2.7+ fields that v1 never authenticated are empty,
	//    preventing forgery of sha256_source ("server_verified") or ciphertext_sha256.
	if hasJWTSecret &&
		receipt.CiphertextSHA256 == "" &&
		receipt.PlaintextSHA256Asserted == "" &&
		receipt.SHA256Source == "" {
		legacyV1Payload := dropBoxReceiptLegacyV1Payload(boxToken, receipt)
		if len(legacyV1Subkey) > 0 {
			expected := computeDropBoxReceiptMACWithPrefix(legacyV1Subkey, dropBoxReceiptLegacyV1Prefix, legacyV1Payload)
			if hmac.Equal([]byte(expected), got) {
				return true
			}
		}
		expectedRaw := computeDropBoxReceiptMACWithPrefix([]byte(s.jwtSecret), dropBoxReceiptLegacyV1Prefix, legacyV1Payload)
		if hmac.Equal([]byte(expectedRaw), got) {
			return true
		}
	}

	return false
}

func (s *DropBoxService) buildUploadReceipt(
	box *models.DropBox,
	uploaded *models.File,
	sha256Hex string,
	ciphertextSHA256 string,
	isPreEncrypted bool,
	isPQ bool,
	pqFingerprint string,
) *DropBoxReceipt {
	receivedAt := uploaded.CreatedAt.UTC()
	if receivedAt.IsZero() {
		receivedAt = time.Now().UTC()
	}

	sha := strings.ToLower(strings.TrimSpace(sha256Hex))
	if sha == "" {
		sha = strings.ToLower(strings.TrimSpace(uploaded.SHA256))
	}
	ctSHA := strings.ToLower(strings.TrimSpace(ciphertextSHA256))

	var (
		assertedPlainSHA string
		shaSource        string
	)
	if isPreEncrypted {
		assertedPlainSHA = sha
		if sha != "" {
			shaSource = "client_asserted"
		} else {
			shaSource = "ciphertext_only"
		}
	} else {
		shaSource = "server_verified"
	}

	fp := strings.TrimSpace(pqFingerprint)
	if fp == "" {
		fp = strings.TrimSpace(uploaded.PQKeyFingerprint)
	}
	if fp == "" && box != nil {
		fp = strings.TrimSpace(box.PQFingerprint)
	}
	pqEnabled := isPQ || uploaded.IsE2EE || (box != nil && box.IsPQEncrypted)

	boxToken := ""
	if box != nil {
		boxToken = box.Token
	}

	receipt := &DropBoxReceipt{
		DropBoxUploadReceipt: models.DropBoxUploadReceipt{
			ID:            uploaded.ID,
			ReceiptID:     "rcpt_" + uuid.New().String(),
			OriginalName:  uploaded.OriginalName,
			Size:          uploaded.Size,
			MimeType:      uploaded.MimeType,
			CreatedAt:     uploaded.CreatedAt,
			ReceivedAt:    receivedAt,
			SHA256:        sha,
			IsPQEncrypted: pqEnabled,
			PQFingerprint: fp,
		},
		CiphertextSHA256:        ctSHA,
		PlaintextSHA256Asserted: assertedPlainSHA,
		SHA256Source:            shaSource,
	}
	receipt.ReceiptSignature = s.signUploadReceipt(boxToken, receipt)
	return receipt
}

func (s *DropBoxService) notifyUpload(box *models.DropBox, receipt *DropBoxReceipt) {
	if s.notifier == nil || box == nil || receipt == nil {
		return
	}
	s.notifier.Notify(
		"dropbox.upload",
		fmt.Sprintf("New upload to Drop-Box %q", box.Title),
		fmt.Sprintf("File %q (%d bytes) was uploaded to Drop-Box %q.", receipt.OriginalName, receipt.Size, box.Title),
		map[string]any{
			"dropbox_title":   box.Title,
			"filename":        receipt.OriginalName,
			"size":            receipt.Size,
			"receipt_id":      receipt.ReceiptID,
			"is_pq_encrypted": receipt.IsPQEncrypted,
		},
	)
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

func stripDropBoxShellUnsafeRunes(input string) string {
	valid := strings.ToValidUTF8(input, "")
	var b strings.Builder
	b.Grow(len(valid))
	for _, r := range valid {
		if r < 0x20 || r == 0x7f {
			continue
		}
		if r == '/' || r == '\\' || strings.ContainsRune(dropBoxShellUnsafeRunes, r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// SanitizeDropBoxSender strips control characters, path separators, and shell/filename
// metacharacters (SEC-02), returning a trimmed sender name of at most 40 runes (or "" if empty).
func SanitizeDropBoxSender(sender string) string {
	cleaned := strings.TrimSpace(stripDropBoxShellUnsafeRunes(sender))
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

// FormatDropBoxFilename sanitizes originalName (stripping shell metacharacters per SEC-02)
// and optionally prefixes a sanitized senderName ("<Sender> - <filename>"), safely truncating
// prefixed names to 200 runes while preserving extension.
func FormatDropBoxFilename(originalName, senderName string) (string, error) {
	cleanFilename, err := utils.SanitizeFilename(originalName)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	cleanFilename = strings.TrimSpace(stripDropBoxShellUnsafeRunes(cleanFilename))
	cleanFilename, err = utils.SanitizeFilename(cleanFilename)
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
