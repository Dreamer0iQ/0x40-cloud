package services

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/exif"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var (
	ErrFileNotFound      = errors.New("file not found")
	ErrVersionNotFound   = errors.New("file version not found")
	ErrAccessDenied      = errors.New("access denied")
	ErrFileTooLarge      = errors.New("file exceeds maximum upload size")
	ErrQuotaExceeded     = errors.New("storage quota exceeded")
	ErrFolderExists      = errors.New("folder already exists")
	ErrFolderNotFound    = errors.New("folder not found")
	ErrInvalidInput      = errors.New("invalid input")
	ErrThumbnailNotFound = errors.New("thumbnail not found")
)

const (
	syncThumbnailSizeThreshold = 5 * 1024 * 1024 // <= 5 MiB generated inline with short timeout
	exifUploadPeekBytes        = 256 * 1024      // 256 KiB header peek for EXIF parsing on image uploads

	// MaxBatchFileIDs caps file_ids array size for batch download, copy, and batch actions (SEC-35).
	MaxBatchFileIDs = 500
	// MaxZipEntries caps total files streamed into a single ZIP archive (SEC-35).
	MaxZipEntries = 5_000
	// MaxZipTotalBytes caps total uncompressed bytes streamed into a single ZIP archive (10 GiB) (SEC-35).
	MaxZipTotalBytes int64 = 10 << 30

	// pqStreamExtHeaderLen is the exact encoded TLV length written by crypto.EncryptStreamPQ:
	// TLVTypeHybridKEM (4 + 1122) + TLVTypeRecipientFP (4 + 8) = 1138 bytes.
	pqStreamExtHeaderLen uint32 = 4 + crypto.HybridKEMCiphertextSize + 4 + 8
)

// VersionSettingsProvider supplies runtime copy-on-write file versioning limits.
// SettingsService satisfies this interface alongside QuotaProvider.
type VersionSettingsProvider interface {
	GetMaxVersionsPerFile() int
}

// StoreOptions controls optional overwrite/versioning behavior during file ingestion.
type StoreOptions struct {
	CreateVersionOnOverwrite bool
	SkipQuotaReservation     bool
}

type fileRepositoryStore interface {
	Create(file *models.File) error
	FindByID(id uuid.UUID) (*models.File, error)
	FindByIDUnscoped(id uuid.UUID) (*models.File, error)
	FindByUserID(userID uint) ([]models.File, error)
	FindAllByUserIDUnscoped(userID uint) ([]models.File, error)
	FindByIDs(fileIDs []uuid.UUID, userID uint) ([]models.File, error)
	FindByIDsUnscoped(fileIDs []uuid.UUID, userID uint) ([]models.File, error)
	FindRecentByUserID(userID uint, limit int) ([]models.File, error)
	Update(file *models.File) error
	UpdateThumbnail(fileID uuid.UUID, thumbnailKey string) error
	Delete(id uuid.UUID) error
	DeleteBatch(ids []uuid.UUID, userID uint) (int64, error)
	RestoreBatch(ids []uuid.UUID, userID uint) (int64, error)
	MoveBatch(ids []uuid.UUID, userID uint, newPath string) (int64, error)
	FindByUserIDAndPath(userID uint, virtualPath string) ([]models.File, error)
	FindExistingRegularFile(userID uint, virtualPath, originalName string) (*models.File, error)
	FindExactMatchBySHA256AndSize(userID uint, sha256Hex string, size int64) (*models.File, error)
	FindMediaTimeline(userID uint, mediaType string, cursorTime *time.Time, cursorID *uuid.UUID, limit int) ([]models.File, int64, error)
	FolderExists(userID uint, parentPath, folderName, folderPrefix string) (bool, error)
	FindDeletedByUserID(userID uint) ([]models.File, error)
	Restore(id uuid.UUID) error
	DeletePermanently(id uuid.UUID) error
	EmptyTrash(userID uint) ([]models.File, error)
	DeleteAllByUserIDUnscoped(userID uint) error
	FindImagesByUserID(userID uint, limit int) ([]models.File, error)
	SearchByName(userID uint, query string, limit int) ([]models.File, error)
	FindDuplicateFiles(userID uint) ([]models.File, error)
	FindAllRecursively(userID uint, virtualPathPrefix string) ([]models.File, error)
	SoftDeleteFolderRecursively(userID uint, virtualPathPrefix, parentPath, folderName string) (int64, error)
	RenameFolderPaths(userID uint, oldPrefix, newPrefix, parentPath, oldFolderName, newFolderName string) error
	MoveFolderPaths(userID uint, oldPrefix, newPrefix, oldParentPath, newParentPath, folderName string) error
	GetStorageStats(userID uint) (*models.StorageStats, error)
	GetGlobalFileStats() (totalFiles int64, totalUsed int64, err error)
	GetAllUsersStorageUsage() ([]repositories.UserStorageUsageRow, error)
}

type fileVersionStore interface {
	Create(v *models.FileVersion) error
	NextVersionNumber(fileID uuid.UUID) (int, error)
	FindByFileID(fileID uuid.UUID) ([]models.FileVersion, error)
	FindByID(id uuid.UUID) (*models.FileVersion, error)
	Delete(id uuid.UUID) error
	DeleteByFileID(fileID uuid.UUID) ([]models.FileVersion, error)
	PruneOldest(fileID uuid.UUID, keep int) ([]models.FileVersion, error)
	FindAll() ([]models.FileVersion, error)
	GetTotalSizeByUserID(userID uint) (int64, error)
}

type atomicFileVersionDeleter interface {
	DeleteVersionForFile(fileID, versionID uuid.UUID, userID uint) (*models.FileVersion, bool, error)
}

type atomicUserDataDeleter interface {
	DeleteAllUserDataAndAccountUnscoped(userID uint) ([]string, error)
}

type gormDBProvider interface {
	DB() *gorm.DB
}

type fileLockEntry struct {
	mu   sync.Mutex
	refs int
}

// Compile-time interface satisfaction checks.
var (
	_ FileAdminProvider        = (*FileService)(nil)
	_ fileRepositoryStore      = (*repositories.FileRepository)(nil)
	_ fileVersionStore         = (*repositories.FileVersionRepository)(nil)
	_ atomicFileVersionDeleter = (*repositories.FileVersionRepository)(nil)
	_ atomicUserDataDeleter    = (*repositories.FileRepository)(nil)
	_ gormDBProvider           = (*repositories.FileRepository)(nil)
)

type FileService struct {
	mu                  sync.RWMutex
	fileRepo            fileRepositoryStore
	versionRepo         fileVersionStore
	starredRepo         *repositories.StarredFileRepository
	starredFolderRepo   *repositories.StarredFolderRepository
	storageBackend      storage.Backend
	keyRing             *crypto.KeyRing
	headerCache         *crypto.HeaderCache
	quotaProvider       QuotaProvider
	maxVersionsProvider func() int
	thumbnailService    *ThumbnailService

	fileLocksMu sync.Mutex
	fileLocks   map[uuid.UUID]*fileLockEntry

	keyLocksMu sync.Mutex
	keyLocks   map[string]*fileLockEntry

	quotaLocksMu  sync.Mutex
	quotaLocks    map[uint]*fileLockEntry
	quotaReserved map[uint]int64
}

func (s *FileService) lockFileVersion(fileID uuid.UUID) func() {
	s.fileLocksMu.Lock()
	if s.fileLocks == nil {
		s.fileLocks = make(map[uuid.UUID]*fileLockEntry)
	}
	entry, ok := s.fileLocks[fileID]
	if !ok {
		entry = &fileLockEntry{}
		s.fileLocks[fileID] = entry
	}
	entry.refs++
	s.fileLocksMu.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		s.fileLocksMu.Lock()
		entry.refs--
		if entry.refs == 0 && s.fileLocks[fileID] == entry {
			delete(s.fileLocks, fileID)
		}
		s.fileLocksMu.Unlock()
	}
}

func (s *FileService) lockObjectKey(objectKey string) func() {
	s.keyLocksMu.Lock()
	if s.keyLocks == nil {
		s.keyLocks = make(map[string]*fileLockEntry)
	}
	entry, ok := s.keyLocks[objectKey]
	if !ok {
		entry = &fileLockEntry{}
		s.keyLocks[objectKey] = entry
	}
	entry.refs++
	s.keyLocksMu.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		s.keyLocksMu.Lock()
		entry.refs--
		if entry.refs == 0 && s.keyLocks[objectKey] == entry {
			delete(s.keyLocks, objectKey)
		}
		s.keyLocksMu.Unlock()
	}
}

// lockUserQuota acquires a per-user mutex serializing quota checks and in-flight
// byte reservations across concurrent uploads, copies, deduplication, and edits (SEC-12).
func (s *FileService) lockUserQuota(userID uint) func() {
	s.quotaLocksMu.Lock()
	if s.quotaLocks == nil {
		s.quotaLocks = make(map[uint]*fileLockEntry)
	}
	entry, ok := s.quotaLocks[userID]
	if !ok {
		entry = &fileLockEntry{}
		s.quotaLocks[userID] = entry
	}
	entry.refs++
	s.quotaLocksMu.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		s.quotaLocksMu.Lock()
		entry.refs--
		if entry.refs == 0 && s.quotaLocks[userID] == entry {
			delete(s.quotaLocks, userID)
		}
		s.quotaLocksMu.Unlock()
	}
}

func (s *FileService) getReservedQuota(userID uint) int64 {
	s.quotaLocksMu.Lock()
	defer s.quotaLocksMu.Unlock()
	if s.quotaReserved == nil {
		return 0
	}
	return s.quotaReserved[userID]
}

func (s *FileService) addReservedQuota(userID uint, delta int64) {
	if delta == 0 {
		return
	}
	s.quotaLocksMu.Lock()
	defer s.quotaLocksMu.Unlock()
	if s.quotaReserved == nil {
		s.quotaReserved = make(map[uint]int64)
	}
	next := s.quotaReserved[userID] + delta
	if next <= 0 {
		delete(s.quotaReserved, userID)
	} else {
		s.quotaReserved[userID] = next
	}
}

// reserveUserQuota atomically verifies user quota (accounting for currently stored bytes
// plus all in-flight reservations) and reserves `size` bytes until the returned release callback
// is invoked post-commit or on rollback (SEC-12).
func (s *FileService) reserveUserQuota(userID uint, size int64, reclaimedBytes int64) (func(), error) {
	return s.reserveUserQuotaBytes(userID, size, reclaimedBytes, true)
}

func (s *FileService) reserveUserQuotaBytes(userID uint, size int64, reclaimedBytes int64, checkMaxUpload bool) (func(), error) {
	if size < 0 {
		return func() {}, fmt.Errorf("%w: negative file size", ErrInvalidInput)
	}
	if checkMaxUpload {
		if maxUpload := s.getMaxUploadSize(); maxUpload > 0 && size > maxUpload {
			return func() {}, fmt.Errorf("%w: max size is %d bytes", ErrFileTooLarge, maxUpload)
		}
	}

	unlock := s.lockUserQuota(userID)
	defer unlock()

	if limit := s.getUserStorageLimit(userID); limit > 0 {
		stats, err := s.fileRepo.GetStorageStats(userID)
		if err != nil {
			return func() {}, fmt.Errorf("failed to check storage quota: %w", err)
		}
		netUsed := stats.TotalUsed + stats.TrashSize + stats.VersionsSize + s.getReservedQuota(userID) - reclaimedBytes
		if netUsed < 0 {
			netUsed = 0
		}
		if netUsed+size > limit {
			return func() {}, ErrQuotaExceeded
		}
	}

	if size == 0 {
		return func() {}, nil
	}
	s.addReservedQuota(userID, size)
	var once sync.Once
	return func() {
		once.Do(func() {
			u := s.lockUserQuota(userID)
			s.addReservedQuota(userID, -size)
			u()
		})
	}, nil
}

// CheckUploadQuotaWithPending verifies whether adding size + pendingBytes fits within
// userID's storage quota under the per-user quota lock (SEC-12).
func (s *FileService) CheckUploadQuotaWithPending(userID uint, size int64, pendingBytes int64) error {
	if size < 0 {
		return fmt.Errorf("%w: negative file size", ErrInvalidInput)
	}
	if maxUpload := s.getMaxUploadSize(); maxUpload > 0 && size > maxUpload {
		return fmt.Errorf("%w: max size is %d bytes", ErrFileTooLarge, maxUpload)
	}
	unlock := s.lockUserQuota(userID)
	defer unlock()

	if limit := s.getUserStorageLimit(userID); limit > 0 {
		stats, err := s.fileRepo.GetStorageStats(userID)
		if err != nil {
			return fmt.Errorf("failed to check storage quota: %w", err)
		}
		if pendingBytes < 0 {
			pendingBytes = 0
		}
		if stats.TotalUsed+stats.TrashSize+stats.VersionsSize+s.getReservedQuota(userID)+pendingBytes+size > limit {
			return ErrQuotaExceeded
		}
	}
	return nil
}

func isUniqueConstraintError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint") ||
		strings.Contains(msg, "duplicate key") ||
		strings.Contains(msg, "unique failed") ||
		strings.Contains(msg, "primary key") ||
		strings.Contains(msg, "23505")
}

func (s *FileService) versionGormDB(versionRepo fileVersionStore) *gorm.DB {
	prov, ok := s.fileRepo.(gormDBProvider)
	if !ok || prov == nil {
		return nil
	}
	if _, ok := versionRepo.(*repositories.FileVersionRepository); !ok {
		return nil
	}
	return prov.DB()
}

func loadFileForVersionUpdate(tx *gorm.DB, txFileRepo fileRepositoryStore, fileID uuid.UUID) (*models.File, error) {
	if tx != nil && tx.Dialector != nil && tx.Dialector.Name() == "postgres" {
		var file models.File
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&file, "id = ?", fileID).Error; err != nil {
			return nil, err
		}
		return &file, nil
	}
	return txFileRepo.FindByID(fileID)
}

func NewFileService(
	fileRepo *repositories.FileRepository,
	starredRepo *repositories.StarredFileRepository,
	starredFolderRepo *repositories.StarredFolderRepository,
	storageBackend storage.Backend,
	kek []byte,
	quotaProvider QuotaProvider,
	thumbnailService *ThumbnailService,
) (*FileService, error) {
	if storageBackend == nil {
		return nil, errors.New("file service: storage backend is nil")
	}
	if len(kek) != 32 {
		return nil, fmt.Errorf("file service: encryption key must be exactly 32 bytes, got %d", len(kek))
	}
	kr, err := crypto.NewKeyRing(0, kek)
	if err != nil {
		return nil, fmt.Errorf("file service: failed to initialize keyring: %w", err)
	}

	var repo fileRepositoryStore
	if fileRepo != nil {
		repo = fileRepo
	}

	return &FileService{
		fileRepo:          repo,
		starredRepo:       starredRepo,
		starredFolderRepo: starredFolderRepo,
		storageBackend:    storageBackend,
		keyRing:           kr,
		headerCache:       crypto.NewHeaderCache(crypto.DefaultHeaderCacheCapacity),
		quotaProvider:     quotaProvider,
		thumbnailService:  thumbnailService,
	}, nil
}

// SetKeyRing replaces the active multi-epoch KeyRing used for stream encryption and decryption.
func (s *FileService) SetKeyRing(kr *crypto.KeyRing) {
	if kr == nil {
		return
	}
	s.mu.Lock()
	s.keyRing = kr
	s.mu.Unlock()
}

// SetVersionRepository enables copy-on-write file versioning backed by repo.
func (s *FileService) SetVersionRepository(repo *repositories.FileVersionRepository) {
	s.mu.Lock()
	if repo == nil {
		s.versionRepo = nil
	} else {
		s.versionRepo = repo
	}
	s.mu.Unlock()
}

// SetMaxVersionsProvider installs an optional custom provider for the per-file version cap.
// When unset, FileService checks whether quotaProvider implements VersionSettingsProvider.
func (s *FileService) SetMaxVersionsProvider(fn func() int) {
	s.mu.Lock()
	s.maxVersionsProvider = fn
	s.mu.Unlock()
}

func (s *FileService) getKeyRing() *crypto.KeyRing {
	s.mu.RLock()
	kr := s.keyRing
	s.mu.RUnlock()
	return kr
}

func (s *FileService) getVersionRepo() fileVersionStore {
	s.mu.RLock()
	vr := s.versionRepo
	s.mu.RUnlock()
	return vr
}

func (s *FileService) getMaxVersionsPerFile() int {
	s.mu.RLock()
	fn := s.maxVersionsProvider
	s.mu.RUnlock()
	if fn != nil {
		v := fn()
		if v < 0 {
			return 0
		}
		return v
	}
	if vp, ok := s.quotaProvider.(VersionSettingsProvider); ok {
		v := vp.GetMaxVersionsPerFile()
		if v < 0 {
			return 0
		}
		return v
	}
	return 0
}

func normalizeDirPath(p string) string {
	if p == "" || p == "/" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	return p
}

func joinDirPath(parentPath, folderName string) string {
	parentPath = normalizeDirPath(parentPath)
	return parentPath + strings.Trim(folderName, "/") + "/"
}

func splitFolderPath(inputPath string) (parentPath, folderName, folderPrefix string, err error) {
	cleaned, err := utils.SanitizePath(inputPath)
	if err != nil {
		return "", "", "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if cleaned == "/" {
		return "", "", "", fmt.Errorf("%w: root folder cannot be targeted", ErrInvalidInput)
	}

	trimmed := strings.TrimSuffix(cleaned, "/")
	lastSlash := strings.LastIndex(trimmed, "/")
	if lastSlash < 0 {
		return "", "", "", fmt.Errorf("%w: invalid folder path", ErrInvalidInput)
	}

	parentPath = trimmed[:lastSlash+1]
	folderName = trimmed[lastSlash+1:]
	if folderName == "" {
		return "", "", "", fmt.Errorf("%w: invalid folder name", ErrInvalidInput)
	}

	return normalizeDirPath(parentPath), folderName, normalizeDirPath(cleaned), nil
}

func (s *FileService) getUserStorageLimit(userID uint) int64 {
	if s.quotaProvider == nil {
		return 0
	}
	return s.quotaProvider.GetUserStorageLimit(userID)
}

func (s *FileService) getMaxUploadSize() int64 {
	if s.quotaProvider == nil {
		return 0
	}
	return s.quotaProvider.GetMaxUploadSize()
}

// GetMaxUploadSize returns the configured global maximum upload size in bytes (0 means unlimited).
func (s *FileService) GetMaxUploadSize() int64 {
	return s.getMaxUploadSize()
}

// StorageBackend returns the underlying object storage backend.
func (s *FileService) StorageBackend() storage.Backend {
	return s.storageBackend
}

// CheckUploadQuota validates that a file of size bytes fits within max upload size and user quota,
// accounting for concurrent in-flight quota reservations (SEC-12).
func (s *FileService) CheckUploadQuota(userID uint, size int64) error {
	return s.CheckUploadQuotaWithPending(userID, size, 0)
}

// StoreFromReader validates inputs and quota, sniffs a safe MIME type, streams encryption
// into storage.Backend using v2 envelope AES-256-GCM with the active KeyRing KEK, persists
// metadata (creating a CoW version snapshot when overwriting an existing non-E2EE file if
// versioning is enabled), and triggers thumbnails.
func (s *FileService) StoreFromReader(
	ctx context.Context,
	userID uint,
	originalName string,
	virtualPath string,
	folderName string,
	size int64,
	clientMime string,
	src io.Reader,
) (*models.File, error) {
	return s.storeFromReaderWithOptions(
		ctx,
		userID,
		originalName,
		virtualPath,
		folderName,
		size,
		clientMime,
		src,
		StoreOptions{CreateVersionOnOverwrite: true},
	)
}

type cappedBuffer struct {
	max int
	buf bytes.Buffer
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if c == nil || len(p) == 0 {
		return len(p), nil
	}
	remain := c.max - c.buf.Len()
	if remain > 0 {
		toCopy := len(p)
		if toCopy > remain {
			toCopy = remain
		}
		_, _ = c.buf.Write(p[:toCopy])
	}
	return len(p), nil
}

func (c *cappedBuffer) Bytes() []byte {
	if c == nil {
		return nil
	}
	return c.buf.Bytes()
}

func parseEXIFIfImage(mimeType string, peek []byte) *exif.Metadata {
	if len(peek) == 0 || !strings.HasPrefix(strings.ToLower(strings.TrimSpace(mimeType)), "image/") {
		return nil
	}
	meta, err := exif.Parse(bytes.NewReader(peek))
	if err != nil {
		return nil
	}
	return meta
}

func applyEXIFToFile(file *models.File, meta *exif.Metadata) {
	if file == nil {
		return
	}
	file.TakenAt = nil
	file.CameraMake = ""
	file.CameraModel = ""
	file.MediaWidth = 0
	file.MediaHeight = 0
	file.Orientation = 0
	file.GPSLat = nil
	file.GPSLon = nil
	if meta == nil {
		return
	}
	if meta.TakenAt != nil {
		t := meta.TakenAt.UTC()
		file.TakenAt = &t
	}
	file.CameraMake = meta.CameraMake
	file.CameraModel = meta.CameraModel
	file.MediaWidth = meta.Width
	file.MediaHeight = meta.Height
	file.Orientation = meta.Orientation
	if meta.GPSLat != nil {
		v := *meta.GPSLat
		file.GPSLat = &v
	}
	if meta.GPSLon != nil {
		v := *meta.GPSLon
		file.GPSLon = &v
	}
}

func adaptivePutSize(mimeType, filename string, plaintextSize int64) int64 {
	if crypto.ShouldCompressMIME(mimeType, filename) && plaintextSize >= 1024 && plaintextSize <= 32*1024*1024 {
		return -1
	}
	return crypto.EncryptedSize(plaintextSize, crypto.DefaultChunkSize)
}

func (s *FileService) storeFromReaderWithOptions(
	ctx context.Context,
	userID uint,
	originalName string,
	virtualPath string,
	folderName string,
	size int64,
	clientMime string,
	src io.Reader,
	opts StoreOptions,
) (*models.File, error) {
	cleanName, err := utils.SanitizeFilename(originalName)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	cleanPath, err := utils.SanitizePath(virtualPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	cleanPath = normalizeDirPath(cleanPath)

	cleanFolderName := strings.TrimSpace(folderName)
	if cleanFolderName != "" {
		if sanitizedFolder, fnErr := utils.SanitizeFilename(cleanFolderName); fnErr == nil {
			cleanFolderName = sanitizedFolder
		} else {
			cleanFolderName = ""
		}
	}

	if size < 0 {
		return nil, fmt.Errorf("%w: negative file size", ErrInvalidInput)
	}
	if !opts.SkipQuotaReservation {
		releaseQuota, quotaErr := s.reserveUserQuota(userID, size, 0)
		if quotaErr != nil {
			return nil, quotaErr
		}
		defer releaseQuota()
	}

	var sample []byte
	var plainReader io.Reader
	if size > 0 {
		if src == nil {
			return nil, fmt.Errorf("%w: empty upload stream", ErrInvalidInput)
		}
		sniffSize := int64(512)
		if size < sniffSize {
			sniffSize = size
		}
		sample = make([]byte, sniffSize)
		n, readErr := io.ReadFull(src, sample)
		if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("failed to read upload header: %w", readErr)
		}
		sample = sample[:n]
		plainReader = io.MultiReader(bytes.NewReader(sample), src)
	} else {
		plainReader = bytes.NewReader(nil)
	}

	mimeType := utils.DetectSafeMimeType(sample, cleanName, clientMime)

	var exifBuf *cappedBuffer
	if size > 0 && strings.HasPrefix(strings.ToLower(mimeType), "image/") {
		exifBuf = &cappedBuffer{max: exifUploadPeekBytes}
		plainReader = io.TeeReader(plainReader, exifBuf)
	}

	fileID := uuid.New()
	objectKey := fmt.Sprintf("users/%d/%s.enc", userID, fileID.String())
	putSize := adaptivePutSize(mimeType, cleanName, size)
	keyRing := s.getKeyRing()

	pr, pw := io.Pipe()
	type encryptResult struct {
		encSize    int64
		sha256     string
		compressed bool
		err        error
	}
	resCh := make(chan encryptResult, 1)
	go func() {
		encSize, shaHex, compressed, encErr := crypto.EncryptStreamAdaptiveWithKeyRing(keyRing, objectKey, mimeType, cleanName, size, plainReader, pw)
		_ = pw.CloseWithError(encErr)
		resCh <- encryptResult{encSize: encSize, sha256: shaHex, compressed: compressed, err: encErr}
	}()

	putErr := s.storageBackend.Put(ctx, objectKey, pr, putSize)
	_ = pr.Close()
	encRes := <-resCh

	if putErr != nil {
		s.headerCache.Delete(objectKey)
		_ = s.storageBackend.Delete(context.Background(), objectKey)
		return nil, fmt.Errorf("failed to store encrypted file: %w", putErr)
	}
	if encRes.err != nil {
		s.headerCache.Delete(objectKey)
		_ = s.storageBackend.Delete(context.Background(), objectKey)
		return nil, fmt.Errorf("failed to encrypt file: %w", encRes.err)
	}

	exifMeta := parseEXIFIfImage(mimeType, exifBuf.Bytes())

	versionRepo := s.getVersionRepo()
	maxVersions := s.getMaxVersionsPerFile()
	if opts.CreateVersionOnOverwrite && versionRepo != nil && maxVersions > 0 {
		existing, findErr := s.fileRepo.FindExistingRegularFile(userID, cleanPath, cleanName)
		if findErr != nil && !errors.Is(findErr, gorm.ErrRecordNotFound) {
			s.headerCache.Delete(objectKey)
			_ = s.storageBackend.Delete(context.Background(), objectKey)
			return nil, fmt.Errorf("failed to check existing file for versioning: %w", findErr)
		}
		if existing != nil && !existing.IsE2EE && existing.ObjectKey != "" {
			return s.applyVersionedOverwrite(
				ctx,
				versionRepo,
				existing,
				objectKey,
				encRes.sha256,
				mimeType,
				size,
				encRes.encSize,
				encRes.compressed,
				exifMeta,
				maxVersions,
				true,
			)
		}
	}

	fileModel := &models.File{
		ID:             fileID,
		UserID:         userID,
		Filename:       fileID.String() + filepath.Ext(cleanName),
		OriginalName:   cleanName,
		ObjectKey:      objectKey,
		StorageBackend: s.storageBackend.Name(),
		VirtualPath:    cleanPath,
		FolderName:     cleanFolderName,
		SHA256:         encRes.sha256,
		MimeType:       mimeType,
		Size:           size,
		EncryptedSize:  encRes.encSize,
		IsCompressed:   encRes.compressed,
		HasThumbnail:   false,
		ThumbnailKey:   "",
	}
	applyEXIFToFile(fileModel, exifMeta)

	if err := s.fileRepo.Create(fileModel); err != nil {
		s.headerCache.Delete(objectKey)
		_ = s.storageBackend.Delete(context.Background(), objectKey)
		return nil, fmt.Errorf("failed to save file metadata: %w", err)
	}

	s.triggerThumbnailGeneration(ctx, fileModel)

	return fileModel, nil
}

// applyVersionedOverwrite updates existing in-place to point at newObjectKey while snapshotting
// the previous object into file_versions (or deduplicating if content is identical).
// File.ID, stars, and shares are preserved intact.
// Serialized per-file and executed inside a DB transaction when backed by GORM so concurrent
// overwrites cannot alias two rows onto one ObjectKey or collide on VersionNumber.
func (s *FileService) applyVersionedOverwrite(
	ctx context.Context,
	versionRepo fileVersionStore,
	existing *models.File,
	newObjectKey string,
	newSHA256 string,
	newMimeType string,
	newSize int64,
	newEncSize int64,
	newCompressed bool,
	exifMeta *exif.Metadata,
	maxVersions int,
	syncThumb bool,
) (*models.File, error) {
	unlock := s.lockFileVersion(existing.ID)
	defer unlock()

	var (
		updated     *models.File
		deduped     bool
		prunedToDel []models.FileVersion
	)

	runOverwrite := func(tx *gorm.DB, activeFileRepo fileRepositoryStore, activeVerRepo fileVersionStore) error {
		current, err := loadFileForVersionUpdate(tx, activeFileRepo, existing.ID)
		if err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrFileNotFound
			}
			return fmt.Errorf("failed to reload file for versioned overwrite: %w", err)
		}

		// Identical content: discard newly uploaded duplicate blob and touch UpdatedAt.
		if current.SHA256 == newSHA256 && current.Size == newSize {
			current.UpdatedAt = time.Now().UTC()
			if err := activeFileRepo.Update(current); err != nil {
				return fmt.Errorf("failed to update file timestamp: %w", err)
			}
			updated = current
			deduped = true
			return nil
		}

		nextVer, err := activeVerRepo.NextVersionNumber(current.ID)
		if err != nil {
			return fmt.Errorf("failed to allocate next file version number: %w", err)
		}

		snapshot := &models.FileVersion{
			ID:             uuid.New(),
			FileID:         current.ID,
			UserID:         current.UserID,
			VersionNumber:  nextVer,
			ObjectKey:      current.ObjectKey,
			StorageBackend: current.StorageBackend,
			SHA256:         current.SHA256,
			MimeType:       current.MimeType,
			Size:           current.Size,
			EncryptedSize:  current.EncryptedSize,
			ThumbnailKey:   current.ThumbnailKey,
			CreatedAt:      time.Now().UTC(),
		}
		if err := activeVerRepo.Create(snapshot); err != nil {
			return fmt.Errorf("failed to snapshot previous file version: %w", err)
		}

		prevFile := *current
		current.ObjectKey = newObjectKey
		current.StorageBackend = s.storageBackend.Name()
		current.SHA256 = newSHA256
		current.MimeType = newMimeType
		current.Size = newSize
		current.EncryptedSize = newEncSize
		current.IsCompressed = newCompressed
		current.HasThumbnail = false
		current.ThumbnailKey = ""
		current.UpdatedAt = time.Now().UTC()
		applyEXIFToFile(current, exifMeta)

		if err := activeFileRepo.Update(current); err != nil {
			*current = prevFile
			if tx == nil {
				_ = activeVerRepo.Delete(snapshot.ID)
			}
			return fmt.Errorf("failed to update file metadata for new version: %w", err)
		}

		if maxVersions > 0 {
			pruned, pruneErr := activeVerRepo.PruneOldest(current.ID, maxVersions)
			if pruneErr != nil {
				log.Printf("Warning: failed to prune old versions for file %s: %v", current.ID, pruneErr)
			} else if len(pruned) > 0 {
				prunedToDel = pruned
			}
		}

		updated = current
		return nil
	}

	var txErr error
	if db := s.versionGormDB(versionRepo); db != nil {
		txErr = db.Transaction(func(tx *gorm.DB) error {
			return runOverwrite(tx, repositories.NewFileRepository(tx), repositories.NewFileVersionRepository(tx))
		})
	} else {
		txErr = runOverwrite(nil, s.fileRepo, versionRepo)
	}

	if txErr != nil {
		s.headerCache.Delete(newObjectKey)
		_ = s.storageBackend.Delete(context.Background(), newObjectKey)
		return nil, txErr
	}

	if deduped {
		s.headerCache.Delete(newObjectKey)
		_ = s.storageBackend.Delete(context.Background(), newObjectKey)
		*existing = *updated
		return existing, nil
	}

	if len(prunedToDel) > 0 {
		s.deleteVersionPhysicalObjects(context.Background(), prunedToDel)
	}

	*existing = *updated
	if syncThumb {
		s.triggerThumbnailGeneration(ctx, existing)
	} else {
		s.triggerAsyncThumbnailGeneration(existing)
	}

	return existing, nil
}

// StorePQFromReader encrypts a file stream to an offline hybrid post-quantum public key
// (X25519 + ML-KEM-768) so the server can never decrypt the stored ciphertext.
// Offline-key files never overwrite existing files and never trigger thumbnail generation.
func (s *FileService) StorePQFromReader(
	ctx context.Context,
	userID uint,
	originalName string,
	virtualPath string,
	folderName string,
	size int64,
	clientMime string,
	src io.Reader,
	recipientPub *crypto.HybridPublicKey,
) (*models.File, error) {
	if recipientPub == nil || recipientPub.Fingerprint() == "" {
		return nil, fmt.Errorf("%w: valid post-quantum public key is required", ErrInvalidInput)
	}

	cleanName, err := utils.SanitizeFilename(originalName)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	cleanPath, err := utils.SanitizePath(virtualPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	cleanPath = normalizeDirPath(cleanPath)

	cleanFolderName := strings.TrimSpace(folderName)
	if cleanFolderName != "" {
		if sanitizedFolder, fnErr := utils.SanitizeFilename(cleanFolderName); fnErr == nil {
			cleanFolderName = sanitizedFolder
		} else {
			cleanFolderName = ""
		}
	}

	if size < 0 {
		return nil, fmt.Errorf("%w: negative file size", ErrInvalidInput)
	}
	if maxUpload := s.getMaxUploadSize(); maxUpload > 0 && size > maxUpload {
		return nil, fmt.Errorf("%w: max size is %d bytes", ErrFileTooLarge, maxUpload)
	}
	expectedEncSize := crypto.EncryptedSizeWithExt(size, crypto.DefaultChunkSize, pqStreamExtHeaderLen)
	billedSize := size
	if expectedEncSize > billedSize {
		billedSize = expectedEncSize
	}
	releaseQuota, err := s.reserveUserQuotaBytes(userID, billedSize, 0, false)
	if err != nil {
		return nil, err
	}
	defer releaseQuota()

	var sample []byte
	var plainReader io.Reader
	if size > 0 {
		if src == nil {
			return nil, fmt.Errorf("%w: empty upload stream", ErrInvalidInput)
		}
		sniffSize := int64(512)
		if size < sniffSize {
			sniffSize = size
		}
		sample = make([]byte, sniffSize)
		n, readErr := io.ReadFull(src, sample)
		if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("failed to read upload header: %w", readErr)
		}
		sample = sample[:n]
		plainReader = io.MultiReader(bytes.NewReader(sample), src)
	} else {
		plainReader = bytes.NewReader(nil)
	}

	mimeType := utils.DetectSafeMimeType(sample, cleanName, clientMime)

	fileID := uuid.New()
	objectKey := fmt.Sprintf("users/%d/%s.enc", userID, fileID.String())

	pr, pw := io.Pipe()
	type encryptResult struct {
		encSize int64
		sha256  string
		err     error
	}
	resCh := make(chan encryptResult, 1)
	go func() {
		encSize, shaHex, encErr := crypto.EncryptStreamPQ(recipientPub, objectKey, size, plainReader, pw)
		_ = pw.CloseWithError(encErr)
		resCh <- encryptResult{encSize: encSize, sha256: shaHex, err: encErr}
	}()

	putErr := s.storageBackend.Put(ctx, objectKey, pr, expectedEncSize)
	_ = pr.Close()
	encRes := <-resCh

	if putErr != nil {
		_ = s.storageBackend.Delete(context.Background(), objectKey)
		return nil, fmt.Errorf("failed to store post-quantum encrypted file: %w", putErr)
	}
	if encRes.err != nil {
		_ = s.storageBackend.Delete(context.Background(), objectKey)
		return nil, fmt.Errorf("failed to encrypt post-quantum file: %w", encRes.err)
	}

	fileModel := &models.File{
		ID:               fileID,
		UserID:           userID,
		Filename:         fileID.String() + filepath.Ext(cleanName),
		OriginalName:     cleanName,
		ObjectKey:        objectKey,
		StorageBackend:   s.storageBackend.Name(),
		VirtualPath:      cleanPath,
		FolderName:       cleanFolderName,
		SHA256:           encRes.sha256,
		MimeType:         mimeType,
		Size:             size,
		EncryptedSize:    encRes.encSize,
		HasThumbnail:     false,
		ThumbnailKey:     "",
		IsE2EE:           true,
		PQKeyFingerprint: recipientPub.Fingerprint(),
	}

	if err := s.fileRepo.Create(fileModel); err != nil {
		_ = s.storageBackend.Delete(context.Background(), objectKey)
		return nil, fmt.Errorf("failed to save post-quantum file metadata: %w", err)
	}

	return fileModel, nil
}

func (s *FileService) triggerThumbnailGeneration(ctx context.Context, file *models.File) {
	if s.thumbnailService == nil || file == nil || file.IsE2EE || !s.thumbnailService.IsSupportedImageMime(file.MimeType) || file.Size <= 0 {
		return
	}

	if file.Size <= syncThumbnailSizeThreshold {
		thumbCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		thumbKey, err := s.thumbnailService.GenerateForFile(thumbCtx, file)
		if err != nil {
			log.Printf("Warning: thumbnail generation failed for file %s: %v", file.ID, err)
			return
		}
		if err := s.fileRepo.UpdateThumbnail(file.ID, thumbKey); err != nil {
			log.Printf("Warning: failed to persist thumbnail metadata for file %s: %v", file.ID, err)
			return
		}
		file.HasThumbnail = true
		file.ThumbnailKey = thumbKey
		return
	}

	fileCopy := *file
	go func() {
		bgCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		thumbKey, err := s.thumbnailService.GenerateForFile(bgCtx, &fileCopy)
		if err != nil {
			log.Printf("Warning: async thumbnail generation failed for file %s: %v", fileCopy.ID, err)
			return
		}
		if err := s.fileRepo.UpdateThumbnail(fileCopy.ID, thumbKey); err != nil {
			log.Printf("Warning: failed to persist async thumbnail metadata for file %s: %v", fileCopy.ID, err)
		}
	}()
}

func (s *FileService) triggerAsyncThumbnailGeneration(file *models.File) {
	if s.thumbnailService == nil || file == nil || file.IsE2EE || !s.thumbnailService.IsSupportedImageMime(file.MimeType) || file.Size <= 0 {
		return
	}
	fileCopy := *file
	go func() {
		bgCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		thumbKey, err := s.thumbnailService.GenerateForFile(bgCtx, &fileCopy)
		if err != nil {
			log.Printf("Warning: async thumbnail generation failed for file %s: %v", fileCopy.ID, err)
			return
		}
		if err := s.fileRepo.UpdateThumbnail(fileCopy.ID, thumbKey); err != nil {
			log.Printf("Warning: failed to persist async thumbnail metadata for file %s: %v", fileCopy.ID, err)
		}
	}()
}

// FindByFullPath resolves a virtual path (e.g. "/", "/Docs", "/Docs/report.pdf") to its
// file or folder record. For "/", it returns (nil, true, nil).
func (s *FileService) FindByFullPath(userID uint, fullPath string) (*models.File, bool, error) {
	cleaned, err := utils.SanitizePath(fullPath)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if cleaned == "/" {
		return nil, true, nil
	}

	parentDir, baseName := path.Split(cleaned)
	if baseName == "" {
		return nil, false, fmt.Errorf("%w: invalid path", ErrInvalidInput)
	}

	entries, err := s.fileRepo.FindByUserIDAndPath(userID, normalizeDirPath(parentDir))
	if err != nil {
		return nil, false, fmt.Errorf("failed to lookup path %q: %w", cleaned, err)
	}

	var matchedFile *models.File
	for i := range entries {
		if entries[i].OriginalName != baseName {
			continue
		}
		if entries[i].MimeType == "inode/directory" {
			cp := entries[i]
			return &cp, true, nil
		}
		if matchedFile == nil || entries[i].UpdatedAt.After(matchedFile.UpdatedAt) {
			cp := entries[i]
			matchedFile = &cp
		}
	}
	if matchedFile != nil {
		return matchedFile, false, nil
	}
	return nil, false, ErrFileNotFound
}

// MoveFolder moves an explicit or implicit virtual folder and all of its descendants to newParentPath.
func (s *FileService) MoveFolder(userID uint, folderPath, newParentPath string) (string, error) {
	oldParent, folderName, oldPrefix, err := splitFolderPath(folderPath)
	if err != nil {
		return "", err
	}

	cleanNewParent, err := utils.SanitizePath(newParentPath)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	cleanNewParent = normalizeDirPath(cleanNewParent)

	newPrefix := joinDirPath(cleanNewParent, folderName)
	if oldParent == cleanNewParent {
		return newPrefix, nil
	}
	if strings.HasPrefix(cleanNewParent, oldPrefix) {
		return "", fmt.Errorf("%w: cannot move a folder into itself", ErrInvalidInput)
	}

	exists, err := s.fileRepo.FolderExists(userID, oldParent, folderName, oldPrefix)
	if err != nil {
		return "", fmt.Errorf("failed to check source folder existence: %w", err)
	}
	if !exists {
		return "", ErrFolderNotFound
	}

	targetExists, err := s.fileRepo.FolderExists(userID, cleanNewParent, folderName, newPrefix)
	if err != nil {
		return "", fmt.Errorf("failed to check target folder collision: %w", err)
	}
	if targetExists {
		return "", ErrFolderExists
	}

	if err := s.fileRepo.MoveFolderPaths(userID, oldPrefix, newPrefix, oldParent, cleanNewParent, folderName); err != nil {
		return "", fmt.Errorf("failed to move folder: %w", err)
	}

	return newPrefix, nil
}

// AtomicMoveRenameFile atomically soft-deletes an optional destination file and updates
// srcID's VirtualPath and OriginalName in a single database transaction (SEC-68).
func (s *FileService) AtomicMoveRenameFile(userID uint, srcID uuid.UUID, dstParentDir, dstName string, overwriteID *uuid.UUID) error {
	cleanPath, err := utils.SanitizePath(dstParentDir)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	cleanPath = normalizeDirPath(cleanPath)

	cleanName, err := utils.SanitizeFilename(dstName)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	run := func(repo fileRepositoryStore) error {
		src, err := repo.FindByID(srcID)
		if err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrFileNotFound
			}
			return fmt.Errorf("failed to lookup source file: %w", err)
		}
		if src.UserID != userID {
			return ErrAccessDenied
		}
		if src.MimeType == "inode/directory" {
			return fmt.Errorf("%w: use MoveFolder/RenameFolder for directories", ErrInvalidInput)
		}

		if overwriteID != nil && *overwriteID != srcID {
			dst, dstErr := repo.FindByID(*overwriteID)
			if dstErr != nil && !errors.Is(dstErr, gorm.ErrRecordNotFound) {
				return fmt.Errorf("failed to lookup overwrite target: %w", dstErr)
			}
			if dst != nil {
				if dst.UserID != userID {
					return ErrAccessDenied
				}
				if dst.MimeType == "inode/directory" {
					return fmt.Errorf("%w: cannot overwrite directory with a file", ErrInvalidInput)
				}
				if err := repo.Delete(dst.ID); err != nil {
					return fmt.Errorf("failed to remove overwritten destination file: %w", err)
				}
			}
		}

		src.VirtualPath = cleanPath
		src.OriginalName = cleanName
		src.UpdatedAt = time.Now().UTC()
		if err := repo.Update(src); err != nil {
			return fmt.Errorf("failed to move/rename file: %w", err)
		}
		return nil
	}

	if prov, ok := s.fileRepo.(gormDBProvider); ok && prov != nil && prov.DB() != nil {
		return prov.DB().Transaction(func(tx *gorm.DB) error {
			return run(repositories.NewFileRepository(tx))
		})
	}
	return run(s.fileRepo)
}

// ReplaceOrUploadStream encrypts and stores a file stream at fullVirtualDir/filename using
// 0X40V2 envelope AES-256-GCM encryption with the active KeyRing KEK. When CoW versioning is
// enabled and an existing non-E2EE file is present, the existing file record (and its File.ID,
// stars, and shares) is updated in-place while snapshotting its previous object into file_versions.
// When versioning is disabled, the old DB record(s) and encrypted storage object(s) are replaced
// and cleaned up after the new file is persisted.
func (s *FileService) ReplaceOrUploadStream(
	ctx context.Context,
	userID uint,
	fullVirtualDir string,
	filename string,
	size int64,
	src io.ReadSeeker,
) (*models.File, error) {
	cleanName, err := utils.SanitizeFilename(filename)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	cleanPath, err := utils.SanitizePath(fullVirtualDir)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	cleanPath = normalizeDirPath(cleanPath)

	if size < 0 {
		return nil, fmt.Errorf("%w: negative file size", ErrInvalidInput)
	}
	if size > 0 && src == nil {
		return nil, fmt.Errorf("%w: empty upload stream", ErrInvalidInput)
	}

	entries, err := s.fileRepo.FindByUserIDAndPath(userID, cleanPath)
	if err != nil {
		return nil, fmt.Errorf("failed to check existing files at %q: %w", cleanPath, err)
	}

	var existingFiles []models.File
	for _, entry := range entries {
		if entry.OriginalName != cleanName {
			continue
		}
		if entry.MimeType == "inode/directory" {
			return nil, fmt.Errorf("%w: cannot overwrite directory %q with a file", ErrInvalidInput, cleanName)
		}
		existingFiles = append(existingFiles, entry)
	}

	// Ensure existingFiles[0] is deterministically the most recently updated matching file.
	if len(existingFiles) > 1 {
		sort.SliceStable(existingFiles, func(i, j int) bool {
			if !existingFiles[i].UpdatedAt.Equal(existingFiles[j].UpdatedAt) {
				return existingFiles[i].UpdatedAt.After(existingFiles[j].UpdatedAt)
			}
			return existingFiles[i].CreatedAt.After(existingFiles[j].CreatedAt)
		})
	}

	versionRepo := s.getVersionRepo()
	maxVersions := s.getMaxVersionsPerFile()
	useVersioning := versionRepo != nil && maxVersions > 0 && len(existingFiles) > 0 && !existingFiles[0].IsE2EE && existingFiles[0].ObjectKey != ""

	var reclaimedBytes int64
	if useVersioning {
		// existingFiles[0] is snapshotted into file_versions rather than freed; only extra legacy duplicates are reclaimed.
		for _, dup := range existingFiles[1:] {
			reclaimedBytes += dup.Size
		}
	} else {
		for _, old := range existingFiles {
			reclaimedBytes += old.Size
		}
	}

	releaseQuota, err := s.reserveUserQuota(userID, size, reclaimedBytes)
	if err != nil {
		return nil, err
	}
	defer releaseQuota()

	var sample []byte
	var plainReader io.Reader
	if size > 0 {
		if _, err := src.Seek(0, io.SeekStart); err != nil {
			return nil, fmt.Errorf("failed to seek upload stream: %w", err)
		}
		sniffSize := int64(512)
		if size < sniffSize {
			sniffSize = size
		}
		sample = make([]byte, sniffSize)
		n, readErr := io.ReadFull(src, sample)
		if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("failed to read upload header: %w", readErr)
		}
		sample = sample[:n]
		if _, err := src.Seek(0, io.SeekStart); err != nil {
			return nil, fmt.Errorf("failed to rewind upload stream: %w", err)
		}
		plainReader = src
	} else {
		plainReader = bytes.NewReader(nil)
	}

	mimeType := utils.DetectSafeMimeType(sample, cleanName, "")

	var exifBuf *cappedBuffer
	if size > 0 && strings.HasPrefix(strings.ToLower(mimeType), "image/") {
		exifBuf = &cappedBuffer{max: exifUploadPeekBytes}
		plainReader = io.TeeReader(plainReader, exifBuf)
	}

	fileID := uuid.New()
	objectKey := fmt.Sprintf("users/%d/%s.enc", userID, fileID.String())
	putSize := adaptivePutSize(mimeType, cleanName, size)
	keyRing := s.getKeyRing()

	pr, pw := io.Pipe()
	type encryptResult struct {
		encSize    int64
		sha256     string
		compressed bool
		err        error
	}
	resCh := make(chan encryptResult, 1)
	go func() {
		encSize, shaHex, compressed, encErr := crypto.EncryptStreamAdaptiveWithKeyRing(keyRing, objectKey, mimeType, cleanName, size, plainReader, pw)
		_ = pw.CloseWithError(encErr)
		resCh <- encryptResult{encSize: encSize, sha256: shaHex, compressed: compressed, err: encErr}
	}()

	putErr := s.storageBackend.Put(ctx, objectKey, pr, putSize)
	_ = pr.Close()
	encRes := <-resCh

	if putErr != nil {
		s.headerCache.Delete(objectKey)
		_ = s.storageBackend.Delete(context.Background(), objectKey)
		return nil, fmt.Errorf("failed to store encrypted file: %w", putErr)
	}
	if encRes.err != nil {
		s.headerCache.Delete(objectKey)
		_ = s.storageBackend.Delete(context.Background(), objectKey)
		return nil, fmt.Errorf("failed to encrypt file: %w", encRes.err)
	}

	exifMeta := parseEXIFIfImage(mimeType, exifBuf.Bytes())

	if useVersioning {
		target := existingFiles[0]
		updated, err := s.applyVersionedOverwrite(
			ctx,
			versionRepo,
			&target,
			objectKey,
			encRes.sha256,
			mimeType,
			size,
			encRes.encSize,
			encRes.compressed,
			exifMeta,
			maxVersions,
			false,
		)
		if err != nil {
			return nil, err
		}

		// Clean up any extra legacy duplicate rows beyond the primary file.
		if len(existingFiles) > 1 {
			s.permanentlyDeleteReplacedFiles(context.Background(), existingFiles[1:])
		}
		return updated, nil
	}

	fileModel := &models.File{
		ID:             fileID,
		UserID:         userID,
		Filename:       fileID.String() + filepath.Ext(cleanName),
		OriginalName:   cleanName,
		ObjectKey:      objectKey,
		StorageBackend: s.storageBackend.Name(),
		VirtualPath:    cleanPath,
		FolderName:     "",
		SHA256:         encRes.sha256,
		MimeType:       mimeType,
		Size:           size,
		EncryptedSize:  encRes.encSize,
		IsCompressed:   encRes.compressed,
		HasThumbnail:   false,
		ThumbnailKey:   "",
	}
	applyEXIFToFile(fileModel, exifMeta)

	if err := s.fileRepo.Create(fileModel); err != nil {
		s.headerCache.Delete(objectKey)
		_ = s.storageBackend.Delete(context.Background(), objectKey)
		return nil, fmt.Errorf("failed to save file metadata: %w", err)
	}

	if len(existingFiles) > 0 {
		s.permanentlyDeleteReplacedFiles(context.Background(), existingFiles)
	}

	s.triggerAsyncThumbnailGeneration(fileModel)

	return fileModel, nil
}

func (s *FileService) permanentlyDeleteReplacedFiles(ctx context.Context, files []models.File) {
	versionRepo := s.getVersionRepo()
	replaced := make([]models.File, 0, len(files))
	var replacedVersions []models.FileVersion
	for _, oldFile := range files {
		var versions []models.FileVersion
		if versionRepo != nil {
			if vers, err := versionRepo.FindByFileID(oldFile.ID); err == nil {
				versions = vers
			}
		}
		if err := s.fileRepo.DeletePermanently(oldFile.ID); err != nil {
			log.Printf("Warning: failed to remove replaced file record %s: %v", oldFile.ID, err)
			continue
		}
		replaced = append(replaced, oldFile)
		replacedVersions = append(replacedVersions, versions...)
	}
	if len(replaced) > 0 {
		s.deletePhysicalObjects(ctx, replaced)
	}
	if len(replacedVersions) > 0 {
		s.deleteVersionPhysicalObjects(ctx, replacedVersions)
	}
}

func (s *FileService) UploadFile(ctx context.Context, userID uint, fileHeader *multipart.FileHeader) (*models.File, error) {
	return s.UploadFileWithPath(ctx, userID, fileHeader, "/", "")
}

func (s *FileService) UploadFileWithPath(ctx context.Context, userID uint, fileHeader *multipart.FileHeader, virtualPath, folderName string) (*models.File, error) {
	if fileHeader == nil {
		return nil, fmt.Errorf("%w: file is required", ErrInvalidInput)
	}
	file, err := fileHeader.Open()
	if err != nil {
		return nil, fmt.Errorf("failed to open uploaded file: %w", err)
	}
	defer file.Close()

	return s.StoreFromReader(
		ctx,
		userID,
		fileHeader.Filename,
		virtualPath,
		folderName,
		fileHeader.Size,
		fileHeader.Header.Get("Content-Type"),
		file,
	)
}

// UploadDropBoxFileWithPath stores a file uploaded through an anonymous Drop-Box with
// CreateVersionOnOverwrite explicitly disabled so anonymous uploaders can never overwrite
// or replace an owner's existing file.
func (s *FileService) UploadDropBoxFileWithPath(ctx context.Context, userID uint, fileHeader *multipart.FileHeader, virtualPath, folderName string) (*models.File, error) {
	if fileHeader == nil {
		return nil, fmt.Errorf("%w: file is required", ErrInvalidInput)
	}
	file, err := fileHeader.Open()
	if err != nil {
		return nil, fmt.Errorf("failed to open uploaded file: %w", err)
	}
	defer file.Close()

	return s.storeFromReaderWithOptions(
		ctx,
		userID,
		fileHeader.Filename,
		virtualPath,
		folderName,
		fileHeader.Size,
		fileHeader.Header.Get("Content-Type"),
		file,
		StoreOptions{CreateVersionOnOverwrite: false},
	)
}

// UploadPQFileWithPath encrypts an uploaded multipart file to an offline hybrid post-quantum
// public key (X25519 + ML-KEM-768) without overwriting existing files or generating thumbnails.
func (s *FileService) UploadPQFileWithPath(ctx context.Context, userID uint, fileHeader *multipart.FileHeader, virtualPath, folderName string, recipientPub *crypto.HybridPublicKey) (*models.File, error) {
	if fileHeader == nil {
		return nil, fmt.Errorf("%w: file is required", ErrInvalidInput)
	}
	file, err := fileHeader.Open()
	if err != nil {
		return nil, fmt.Errorf("failed to open uploaded file: %w", err)
	}
	defer file.Close()

	return s.StorePQFromReader(
		ctx,
		userID,
		fileHeader.Filename,
		virtualPath,
		folderName,
		fileHeader.Size,
		fileHeader.Header.Get("Content-Type"),
		file,
		recipientPub,
	)
}

// CreateFolder creates a DB-only folder marker without touching physical/object storage.
func (s *FileService) CreateFolder(userID uint, virtualPath, folderName string) (*models.File, error) {
	cleanPath, err := utils.SanitizePath(virtualPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	cleanPath = normalizeDirPath(cleanPath)

	cleanName, err := utils.SanitizeFilename(folderName)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	folderPrefix := joinDirPath(cleanPath, cleanName)
	if _, err := utils.SanitizePath(folderPrefix); err != nil {
		return nil, fmt.Errorf("%w: invalid folder name characters", ErrInvalidInput)
	}
	exists, err := s.fileRepo.FolderExists(userID, cleanPath, cleanName, folderPrefix)
	if err != nil {
		return nil, fmt.Errorf("failed to check existing folder: %w", err)
	}
	if exists {
		return nil, ErrFolderExists
	}

	fileID := uuid.New()
	fileModel := &models.File{
		ID:             fileID,
		UserID:         userID,
		Filename:       fileID.String(),
		OriginalName:   cleanName,
		ObjectKey:      "",
		StorageBackend: s.storageBackend.Name(),
		VirtualPath:    cleanPath,
		FolderName:     cleanName,
		SHA256:         "",
		MimeType:       "inode/directory",
		Size:           0,
		EncryptedSize:  0,
	}

	if err := s.fileRepo.Create(fileModel); err != nil {
		return nil, fmt.Errorf("failed to create folder record: %w", err)
	}

	return fileModel, nil
}

func (s *FileService) GetFile(fileID uuid.UUID, userID uint) (*models.File, error) {
	file, err := s.fileRepo.FindByID(fileID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrFileNotFound
		}
		return nil, fmt.Errorf("failed to lookup file: %w", err)
	}

	if file.UserID != userID {
		return nil, ErrAccessDenied
	}

	return file, nil
}

type rangeSliceWriter struct {
	dst       io.Writer
	skip      int64
	remaining int64
}

func (w *rangeSliceWriter) Write(p []byte) (int, error) {
	origLen := len(p)
	if w.skip > 0 {
		if int64(len(p)) <= w.skip {
			w.skip -= int64(len(p))
			return origLen, nil
		}
		p = p[w.skip:]
		w.skip = 0
	}
	if w.remaining > 0 && len(p) > 0 {
		toWrite := p
		if int64(len(toWrite)) > w.remaining {
			toWrite = toWrite[:w.remaining]
		}
		for len(toWrite) > 0 {
			n, err := w.dst.Write(toWrite)
			if err != nil {
				return 0, err
			}
			if n <= 0 {
				return 0, io.ErrShortWrite
			}
			toWrite = toWrite[n:]
			w.remaining -= int64(n)
		}
	}
	return origLen, nil
}

// PreparedStream holds an opened and header-authenticated storage stream so HTTP handlers
// can surface missing/corrupt storage errors as clean JSON responses BEFORE writing HTTP 200/206 headers.
type PreparedStream struct {
	streamFn   func(dst io.Writer) error
	closeFn    func()
	compressed bool
}

// IsCompressed reports whether the underlying 0X40V2 stream carries FlagCompressed (SEC-63).
func (p *PreparedStream) IsCompressed() bool {
	return p != nil && p.compressed
}

// StreamTo copies or decrypts the prepared stream into dst.
func (p *PreparedStream) StreamTo(dst io.Writer) error {
	if p == nil || p.streamFn == nil {
		return nil
	}
	return p.streamFn(dst)
}

// Close releases the underlying storage reader and zeroizes any unwrapped DEK.
func (p *PreparedStream) Close() {
	if p != nil && p.closeFn != nil {
		fn := p.closeFn
		p.closeFn = nil
		fn()
	}
}

// PrepareFileStream opens the storage object and authenticates the 0X40V2 header & DEK
// BEFORE returning, enabling handlers to return 404/500 JSON before committing HTTP 200/206 headers.
func (s *FileService) PrepareFileStream(ctx context.Context, file *models.File, byteRange *utils.ByteRange) (*PreparedStream, error) {
	if file == nil || file.MimeType == "inode/directory" || file.ObjectKey == "" {
		return nil, fmt.Errorf("%w: cannot stream directory or empty object key", ErrInvalidInput)
	}
	if file.IsE2EE {
		return nil, crypto.ErrE2EEFile
	}

	keyRing := s.getKeyRing()

	if byteRange == nil {
		rc, _, err := s.storageBackend.Get(ctx, file.ObjectKey)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				return nil, ErrFileNotFound
			}
			return nil, fmt.Errorf("failed to open encrypted object: %w", err)
		}

		var headerBytes [crypto.HeaderSize]byte
		if _, err := io.ReadFull(rc, headerBytes[:]); err != nil {
			_ = rc.Close()
			return nil, fmt.Errorf("failed to decrypt file stream: read header: %w", err)
		}

		header, err := crypto.ParseHeaderMetadata(headerBytes[:])
		if err != nil {
			_ = rc.Close()
			return nil, fmt.Errorf("failed to decrypt file stream: %w", err)
		}
		if header.Flags&crypto.FlagE2EE != 0 {
			_ = rc.Close()
			return nil, crypto.ErrE2EEFile
		}

		var extHeaderBytes []byte
		if header.ExtHeaderLen > 0 {
			extHeaderBytes = make([]byte, header.ExtHeaderLen)
			if _, err := io.ReadFull(rc, extHeaderBytes); err != nil {
				_ = rc.Close()
				return nil, fmt.Errorf("failed to decrypt file stream: read extended header: %w", err)
			}
		}

		dek, err := crypto.UnwrapDEKWithKeyRing(keyRing, file.ObjectKey, header, extHeaderBytes)
		if err != nil {
			_ = rc.Close()
			if errors.Is(err, crypto.ErrE2EEFile) {
				return nil, crypto.ErrE2EEFile
			}
			return nil, fmt.Errorf("failed to decrypt file stream: %w", err)
		}

		s.headerCache.Put(file.ObjectKey, *header, extHeaderBytes)
		objectKey := file.ObjectKey

		return &PreparedStream{
			compressed: header.Flags&crypto.FlagCompressed != 0,
			streamFn: func(dst io.Writer) error {
				if err := crypto.DecryptChunksWithDEK(header, dek, objectKey, rc, dst); err != nil {
					return fmt.Errorf("failed to decrypt file stream: %w", err)
				}
				return nil
			},
			closeFn: func() {
				clear(dek)
				_ = rc.Close()
			},
		}, nil
	}

	if byteRange.Start < 0 || byteRange.End < byteRange.Start || byteRange.End >= file.Size {
		return nil, fmt.Errorf("%w: byte range %d-%d out of bounds for size %d", ErrInvalidInput, byteRange.Start, byteRange.End, file.Size)
	}

	var (
		header *crypto.StreamHeader
		dek    []byte
	)

	if cached, ok := s.headerCache.Get(file.ObjectKey); ok {
		hdrCopy := cached.Header
		if hdrCopy.Flags&crypto.FlagE2EE != 0 {
			return nil, crypto.ErrE2EEFile
		}
		unwrapped, unwrapErr := crypto.UnwrapDEKWithKeyRing(keyRing, file.ObjectKey, &hdrCopy, cached.RawExt)
		if unwrapErr == nil {
			header = &hdrCopy
			dek = unwrapped
		} else if errors.Is(unwrapErr, crypto.ErrE2EEFile) {
			return nil, crypto.ErrE2EEFile
		} else if errors.Is(unwrapErr, crypto.ErrAuthFailed) {
			// Evict stale cached header and re-fetch from storage.
			s.headerCache.Delete(file.ObjectKey)
		} else {
			return nil, fmt.Errorf("failed to authenticate stream header: %w", unwrapErr)
		}
	}

	if header == nil {
		headerRC, err := s.storageBackend.GetRange(ctx, file.ObjectKey, 0, crypto.HeaderSize)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				return nil, ErrFileNotFound
			}
			return nil, fmt.Errorf("failed to read encrypted header: %w", err)
		}
		headerBytes := make([]byte, crypto.HeaderSize)
		_, readErr := io.ReadFull(headerRC, headerBytes)
		_ = headerRC.Close()
		if readErr != nil {
			return nil, fmt.Errorf("failed to read full encrypted header: %w", readErr)
		}

		flags := binary.BigEndian.Uint16(headerBytes[14:16])
		if flags&crypto.FlagE2EE != 0 {
			return nil, crypto.ErrE2EEFile
		}

		var extHeaderBytes []byte
		if flags&crypto.FlagExtHeader != 0 {
			if extLen := binary.BigEndian.Uint32(headerBytes[100:104]); extLen > 0 && extLen <= crypto.MaxExtHeaderSize {
				extRC, extErr := s.storageBackend.GetRange(ctx, file.ObjectKey, crypto.HeaderSize, int64(extLen))
				if extErr != nil {
					if errors.Is(extErr, storage.ErrNotFound) {
						return nil, ErrFileNotFound
					}
					return nil, fmt.Errorf("failed to read extended stream header: %w", extErr)
				}
				extHeaderBytes = make([]byte, extLen)
				_, extReadErr := io.ReadFull(extRC, extHeaderBytes)
				_ = extRC.Close()
				if extReadErr != nil {
					return nil, fmt.Errorf("failed to read full extended stream header: %w", extReadErr)
				}
			}
		}

		var errAuth error
		header, dek, errAuth = crypto.ReadHeaderWithKeyRing(keyRing, file.ObjectKey, headerBytes, extHeaderBytes)
		if errAuth != nil {
			if errors.Is(errAuth, crypto.ErrE2EEFile) {
				return nil, crypto.ErrE2EEFile
			}
			return nil, fmt.Errorf("failed to authenticate stream header: %w", errAuth)
		}
		s.headerCache.Put(file.ObjectKey, *header, extHeaderBytes)
	}

	plainLen := byteRange.End - byteRange.Start + 1
	rangeStart := byteRange.Start
	objectKey := file.ObjectKey

	if header.Flags&crypto.FlagCompressed != 0 {
		payloadOffset := int64(crypto.HeaderSize) + int64(header.ExtHeaderLen)
		totalEnc := crypto.EncryptedSizeWithExt(int64(header.PlaintextSize), header.ChunkSize, header.ExtHeaderLen)
		payloadLen := totalEnc - payloadOffset

		cipherRC, err := s.storageBackend.GetRange(ctx, objectKey, payloadOffset, payloadLen)
		if err != nil {
			clear(dek)
			if errors.Is(err, storage.ErrNotFound) {
				return nil, ErrFileNotFound
			}
			return nil, fmt.Errorf("failed to read compressed encrypted stream: %w", err)
		}

		return &PreparedStream{
			compressed: true,
			streamFn: func(dst io.Writer) error {
				sw := &rangeSliceWriter{
					dst:       dst,
					skip:      rangeStart,
					remaining: plainLen,
				}
				if err := crypto.DecryptChunksWithDEK(header, dek, objectKey, cipherRC, sw); err != nil {
					return fmt.Errorf("failed to decrypt compressed range: %w", err)
				}
				if sw.remaining != 0 {
					return fmt.Errorf("%w: decompressed stream shorter than requested range (%d bytes remaining)", ErrInvalidInput, sw.remaining)
				}
				return nil
			},
			closeFn: func() {
				clear(dek)
				_ = cipherRC.Close()
			},
		}, nil
	}

	cipherOffset, cipherLength, startChunk, endChunk, skipFirst := crypto.CipherRangeForPlainRange(header, byteRange.Start, byteRange.End)

	cipherRC, err := s.storageBackend.GetRange(ctx, objectKey, cipherOffset, cipherLength)
	if err != nil {
		clear(dek)
		if errors.Is(err, storage.ErrNotFound) {
			return nil, ErrFileNotFound
		}
		return nil, fmt.Errorf("failed to read encrypted range: %w", err)
	}

	return &PreparedStream{
		compressed: false,
		streamFn: func(dst io.Writer) error {
			if err := crypto.DecryptChunkRange(header, dek, objectKey, startChunk, endChunk, skipFirst, plainLen, cipherRC, dst); err != nil {
				return fmt.Errorf("failed to decrypt chunk range: %w", err)
			}
			return nil
		},
		closeFn: func() {
			clear(dek)
			_ = cipherRC.Close()
		},
	}, nil
}

// StreamFile streams decrypted plaintext for either a full object (byteRange == nil)
// or an inclusive plaintext byte range (HTTP 206 Partial Content) across Local and S3 backends.
// Uses HeaderCache to avoid repeated 128-byte header round-trips on Range 206 requests and
// transparently decompresses FlagCompressed streams (including slicing compressed ranges).
// Offline E2EE/PQ files cannot be decrypted by the server and immediately return crypto.ErrE2EEFile.
func (s *FileService) StreamFile(ctx context.Context, file *models.File, byteRange *utils.ByteRange, dst io.Writer) error {
	prepared, err := s.PrepareFileStream(ctx, file, byteRange)
	if err != nil {
		return err
	}
	defer prepared.Close()
	return prepared.StreamTo(dst)
}

// PrepareRawObjectStream opens the raw encrypted 0X40V2 ciphertext object BEFORE HTTP headers
// are written so missing storage objects return clean 404 errors.
func (s *FileService) PrepareRawObjectStream(ctx context.Context, file *models.File) (*PreparedStream, error) {
	if file == nil || file.MimeType == "inode/directory" || file.ObjectKey == "" {
		return nil, fmt.Errorf("%w: cannot stream directory or empty object key", ErrInvalidInput)
	}

	rc, _, err := s.storageBackend.Get(ctx, file.ObjectKey)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, ErrFileNotFound
		}
		return nil, fmt.Errorf("failed to open raw encrypted object: %w", err)
	}

	return &PreparedStream{
		streamFn: func(dst io.Writer) error {
			if dst == nil {
				return fmt.Errorf("%w: destination writer is nil", ErrInvalidInput)
			}
			if _, err := io.Copy(dst, rc); err != nil {
				return fmt.Errorf("failed to stream raw encrypted object: %w", err)
			}
			return nil
		},
		closeFn: func() {
			_ = rc.Close()
		},
	}, nil
}

// StreamRawObject streams the raw encrypted 0X40V2 ciphertext object directly from storage
// without server-side decryption (used when an authenticated owner downloads an IsE2EE file
// for local offline decryption via `0x40 decrypt`).
func (s *FileService) StreamRawObject(ctx context.Context, file *models.File, dst io.Writer) error {
	if dst == nil {
		return fmt.Errorf("%w: destination writer is nil", ErrInvalidInput)
	}
	prepared, err := s.PrepareRawObjectStream(ctx, file)
	if err != nil {
		return err
	}
	defer prepared.Close()
	return prepared.StreamTo(dst)
}

// --- Copy-on-Write File Versioning Operations ---

// ListFileVersions verifies ownership of fileID and returns the current File metadata
// along with all retained historical FileVersion snapshots (newest first).
func (s *FileService) ListFileVersions(fileID uuid.UUID, userID uint) (*models.File, []models.FileVersion, error) {
	file, err := s.GetFile(fileID, userID)
	if err != nil {
		return nil, nil, err
	}
	if file.MimeType == "inode/directory" {
		return nil, nil, fmt.Errorf("%w: folders do not have version history", ErrInvalidInput)
	}

	versionRepo := s.getVersionRepo()
	if versionRepo == nil {
		return file, []models.FileVersion{}, nil
	}

	versions, err := versionRepo.FindByFileID(file.ID)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to list file versions: %w", err)
	}
	if versions == nil {
		versions = []models.FileVersion{}
	}
	return file, versions, nil
}

// GetFileVersion verifies ownership of fileID and versionID and ensures versionID belongs to fileID.
func (s *FileService) GetFileVersion(fileID, versionID uuid.UUID, userID uint) (*models.File, *models.FileVersion, error) {
	file, err := s.GetFile(fileID, userID)
	if err != nil {
		return nil, nil, err
	}
	if file.MimeType == "inode/directory" {
		return nil, nil, fmt.Errorf("%w: folders do not have version history", ErrInvalidInput)
	}

	versionRepo := s.getVersionRepo()
	if versionRepo == nil {
		return nil, nil, ErrVersionNotFound
	}

	version, err := versionRepo.FindByID(versionID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, ErrVersionNotFound
		}
		return nil, nil, fmt.Errorf("failed to lookup file version: %w", err)
	}
	if version.UserID != userID {
		return nil, nil, ErrAccessDenied
	}
	if version.FileID != file.ID {
		return nil, nil, ErrVersionNotFound
	}

	return file, version, nil
}

// PrepareVersionStream opens a historical FileVersion object and authenticates its 0X40V2 header
// and DEK BEFORE HTTP response headers are committed.
func (s *FileService) PrepareVersionStream(ctx context.Context, version *models.FileVersion) (*PreparedStream, error) {
	if version == nil || version.ObjectKey == "" {
		return nil, fmt.Errorf("%w: invalid file version", ErrInvalidInput)
	}

	rc, _, err := s.storageBackend.Get(ctx, version.ObjectKey)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, ErrVersionNotFound
		}
		return nil, fmt.Errorf("failed to open encrypted version object: %w", err)
	}

	var headerBytes [crypto.HeaderSize]byte
	if _, err := io.ReadFull(rc, headerBytes[:]); err != nil {
		_ = rc.Close()
		return nil, fmt.Errorf("failed to decrypt file version stream: read header: %w", err)
	}

	header, err := crypto.ParseHeaderMetadata(headerBytes[:])
	if err != nil {
		_ = rc.Close()
		return nil, fmt.Errorf("failed to decrypt file version stream: %w", err)
	}
	if header.Flags&crypto.FlagE2EE != 0 {
		_ = rc.Close()
		return nil, crypto.ErrE2EEFile
	}

	var extHeaderBytes []byte
	if header.ExtHeaderLen > 0 {
		extHeaderBytes = make([]byte, header.ExtHeaderLen)
		if _, err := io.ReadFull(rc, extHeaderBytes); err != nil {
			_ = rc.Close()
			return nil, fmt.Errorf("failed to decrypt file version stream: read extended header: %w", err)
		}
	}

	dek, err := crypto.UnwrapDEKWithKeyRing(s.getKeyRing(), version.ObjectKey, header, extHeaderBytes)
	if err != nil {
		_ = rc.Close()
		if errors.Is(err, crypto.ErrE2EEFile) {
			return nil, crypto.ErrE2EEFile
		}
		return nil, fmt.Errorf("failed to decrypt file version stream: %w", err)
	}

	objectKey := version.ObjectKey
	return &PreparedStream{
		streamFn: func(dst io.Writer) error {
			if dst == nil {
				return fmt.Errorf("%w: destination writer is nil", ErrInvalidInput)
			}
			if err := crypto.DecryptChunksWithDEK(header, dek, objectKey, rc, dst); err != nil {
				return fmt.Errorf("failed to decrypt file version stream: %w", err)
			}
			return nil
		},
		closeFn: func() {
			clear(dek)
			_ = rc.Close()
		},
	}, nil
}

// StreamFileVersion decrypts a historical FileVersion object using the multi-epoch KeyRing and writes plaintext to dst.
func (s *FileService) StreamFileVersion(ctx context.Context, version *models.FileVersion, dst io.Writer) error {
	if dst == nil {
		return fmt.Errorf("%w: destination writer is nil", ErrInvalidInput)
	}
	prepared, err := s.PrepareVersionStream(ctx, version)
	if err != nil {
		return err
	}
	defer prepared.Close()
	return prepared.StreamTo(dst)
}

// RestoreFileVersion performs an O(1) copy-on-write pointer swap promoting versionID to the
// active file while snapshotting the previous active state into a new FileVersion record.
// Strictly one DB record owns each physical ObjectKey at all times.
func (s *FileService) RestoreFileVersion(ctx context.Context, fileID, versionID uuid.UUID, userID uint) (*models.File, error) {
	unlock := s.lockFileVersion(fileID)
	defer unlock()

	versionRepo := s.getVersionRepo()
	if versionRepo == nil {
		// Validate file ownership/errors first for consistent error codes.
		if _, _, err := s.GetFileVersion(fileID, versionID, userID); err != nil {
			return nil, err
		}
		return nil, ErrVersionNotFound
	}

	var (
		restored    *models.File
		prunedToDel []models.FileVersion
	)
	maxVersions := s.getMaxVersionsPerFile()

	runRestore := func(tx *gorm.DB, activeFileRepo fileRepositoryStore, activeVerRepo fileVersionStore) error {
		file, err := loadFileForVersionUpdate(tx, activeFileRepo, fileID)
		if err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrFileNotFound
			}
			return fmt.Errorf("failed to lookup file: %w", err)
		}
		if file.UserID != userID {
			return ErrAccessDenied
		}
		if file.MimeType == "inode/directory" {
			return fmt.Errorf("%w: folders do not have version history", ErrInvalidInput)
		}
		if file.IsE2EE {
			return fmt.Errorf("%w: offline PQ-encrypted files do not support version restore", ErrInvalidInput)
		}

		version, err := activeVerRepo.FindByID(versionID)
		if err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrVersionNotFound
			}
			return fmt.Errorf("failed to lookup file version: %w", err)
		}
		if version.UserID != userID {
			return ErrAccessDenied
		}
		if version.FileID != file.ID {
			return ErrVersionNotFound
		}

		nextVer, err := activeVerRepo.NextVersionNumber(file.ID)
		if err != nil {
			return fmt.Errorf("failed to allocate version number for restore snapshot: %w", err)
		}

		currentSnapshot := &models.FileVersion{
			ID:             uuid.New(),
			FileID:         file.ID,
			UserID:         file.UserID,
			VersionNumber:  nextVer,
			ObjectKey:      file.ObjectKey,
			StorageBackend: file.StorageBackend,
			SHA256:         file.SHA256,
			MimeType:       file.MimeType,
			Size:           file.Size,
			EncryptedSize:  file.EncryptedSize,
			ThumbnailKey:   file.ThumbnailKey,
			CreatedAt:      time.Now().UTC(),
		}
		if err := activeVerRepo.Create(currentSnapshot); err != nil {
			return fmt.Errorf("failed to snapshot current version before restore: %w", err)
		}

		prevFile := *file
		file.ObjectKey = version.ObjectKey
		file.StorageBackend = version.StorageBackend
		file.SHA256 = version.SHA256
		file.MimeType = version.MimeType
		file.Size = version.Size
		file.EncryptedSize = version.EncryptedSize
		file.ThumbnailKey = version.ThumbnailKey
		file.HasThumbnail = version.ThumbnailKey != ""
		file.UpdatedAt = time.Now().UTC()

		if err := activeFileRepo.Update(file); err != nil {
			*file = prevFile
			if tx == nil {
				_ = activeVerRepo.Delete(currentSnapshot.ID)
			}
			return fmt.Errorf("failed to promote restored version: %w", err)
		}

		if err := activeVerRepo.Delete(version.ID); err != nil {
			if tx == nil {
				// Roll back to guarantee strictly 1 DB owner per physical ObjectKey.
				*file = prevFile
				_ = activeFileRepo.Update(file)
				_ = activeVerRepo.Delete(currentSnapshot.ID)
			}
			return fmt.Errorf("failed to remove promoted version row: %w", err)
		}

		if maxVersions > 0 {
			pruned, pruneErr := activeVerRepo.PruneOldest(file.ID, maxVersions)
			if pruneErr != nil {
				log.Printf("Warning: failed to prune versions after restore for file %s: %v", file.ID, pruneErr)
			} else if len(pruned) > 0 {
				prunedToDel = pruned
			}
		}

		restored = file
		return nil
	}

	var txErr error
	if db := s.versionGormDB(versionRepo); db != nil {
		txErr = db.Transaction(func(tx *gorm.DB) error {
			return runRestore(tx, repositories.NewFileRepository(tx), repositories.NewFileVersionRepository(tx))
		})
	} else {
		txErr = runRestore(nil, s.fileRepo, versionRepo)
	}
	if txErr != nil {
		return nil, txErr
	}

	if len(prunedToDel) > 0 {
		s.deleteVersionPhysicalObjects(ctx, prunedToDel)
	}

	if !restored.HasThumbnail {
		s.triggerAsyncThumbnailGeneration(restored)
	}

	return restored, nil
}

// DeleteFileVersion permanently removes a historical version DB record and its physical storage objects.
// Serialized with RestoreFileVersion, applyVersionedOverwrite, and DeleteFilePermanently so a version
// promoted to active concurrently can never have its physical object deleted (SEC-16).
func (s *FileService) DeleteFileVersion(ctx context.Context, fileID, versionID uuid.UUID, userID uint) error {
	unlock := s.lockFileVersion(fileID)

	file, err := s.GetFile(fileID, userID)
	if err != nil {
		unlock()
		return err
	}
	if file.MimeType == "inode/directory" {
		unlock()
		return fmt.Errorf("%w: folders do not have version history", ErrInvalidInput)
	}

	versionRepo := s.getVersionRepo()
	if versionRepo == nil {
		unlock()
		return ErrVersionNotFound
	}

	var deletedVersion *models.FileVersion
	if atomicRepo, ok := versionRepo.(atomicFileVersionDeleter); ok {
		ver, removed, delErr := atomicRepo.DeleteVersionForFile(file.ID, versionID, userID)
		unlock()
		if delErr != nil {
			if errors.Is(delErr, gorm.ErrRecordNotFound) {
				return ErrVersionNotFound
			}
			return fmt.Errorf("failed to delete file version: %w", delErr)
		}
		if !removed || ver == nil {
			return ErrVersionNotFound
		}
		deletedVersion = ver
	} else {
		_, version, lookupErr := s.GetFileVersion(fileID, versionID, userID)
		if lookupErr != nil {
			unlock()
			return lookupErr
		}
		if delErr := versionRepo.Delete(version.ID); delErr != nil {
			unlock()
			return fmt.Errorf("failed to delete file version: %w", delErr)
		}
		unlock()
		deletedVersion = version
	}

	s.deleteVersionPhysicalObjects(ctx, []models.FileVersion{*deletedVersion})
	return nil
}

// GetThumbnail decrypts and writes the thumbnail for fileID to dst, generating on demand
// if the image has not yet had a thumbnail persisted.
func (s *FileService) GetThumbnail(ctx context.Context, fileID uuid.UUID, userID uint, dst io.Writer) error {
	if s.thumbnailService == nil {
		return ErrThumbnailNotFound
	}
	file, err := s.GetFile(fileID, userID)
	if err != nil {
		return err
	}
	if file.IsE2EE {
		return ErrThumbnailNotFound
	}

	if !file.HasThumbnail || file.ThumbnailKey == "" {
		if !s.thumbnailService.IsSupportedImageMime(file.MimeType) {
			return ErrThumbnailNotFound
		}
		thumbKey, genErr := s.thumbnailService.GenerateForFile(ctx, file)
		if genErr != nil {
			return ErrThumbnailNotFound
		}
		if updateErr := s.fileRepo.UpdateThumbnail(file.ID, thumbKey); updateErr != nil {
			log.Printf("Warning: failed to persist on-demand thumbnail for file %s: %v", file.ID, updateErr)
		}
		file.HasThumbnail = true
		file.ThumbnailKey = thumbKey
	}

	return s.thumbnailService.GetThumbnail(ctx, file, dst)
}

// GetThumbnailBytes buffers the decrypted JPEG thumbnail so handlers can set Content-Length
// and cleanly return JSON errors if generation/lookup fails.
func (s *FileService) GetThumbnailBytes(ctx context.Context, fileID uuid.UUID, userID uint) ([]byte, error) {
	var buf bytes.Buffer
	if err := s.GetThumbnail(ctx, fileID, userID, &buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (s *FileService) GetUserFiles(userID uint) ([]models.File, error) {
	files, err := s.fileRepo.FindByUserID(userID)
	if err != nil {
		return nil, err
	}
	return s.EnrichFilesWithStarred(files, userID)
}

func (s *FileService) GetRecentFiles(userID uint, limit int) ([]models.File, error) {
	files, err := s.fileRepo.FindRecentByUserID(userID, limit)
	if err != nil {
		return nil, err
	}
	return s.EnrichFilesWithStarred(files, userID)
}

func (s *FileService) GetFilesByPath(userID uint, virtualPath string) ([]models.File, error) {
	cleanPath, err := utils.SanitizePath(virtualPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	files, err := s.fileRepo.FindByUserIDAndPath(userID, normalizeDirPath(cleanPath))
	if err != nil {
		return nil, err
	}
	return s.EnrichFilesWithStarred(files, userID)
}

func (s *FileService) SearchFiles(userID uint, query string, limit int) ([]models.File, error) {
	query = strings.TrimSpace(query)
	if query == "" {
		return []models.File{}, nil
	}
	limit = repositories.NormalizeSearchLimit(limit)
	files, err := s.fileRepo.SearchByName(userID, query, limit)
	if err != nil {
		return nil, err
	}
	return s.EnrichFilesWithStarred(files, userID)
}

func (s *FileService) GetImages(userID uint, limit int) ([]models.File, error) {
	images, err := s.fileRepo.FindImagesByUserID(userID, limit)
	if err != nil {
		return nil, err
	}
	return s.EnrichFilesWithStarred(images, userID)
}

func encodeMediaTimelineCursor(t time.Time, id uuid.UUID) string {
	raw := t.UTC().Format(time.RFC3339Nano) + "|" + id.String()
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

func decodeMediaTimelineCursor(cursor string) (*time.Time, *uuid.UUID, error) {
	cursor = strings.TrimSpace(cursor)
	if cursor == "" {
		return nil, nil, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		raw, err = base64.URLEncoding.DecodeString(cursor)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: invalid cursor encoding", ErrInvalidInput)
		}
	}
	parts := strings.Split(string(raw), "|")
	if len(parts) != 2 {
		return nil, nil, fmt.Errorf("%w: invalid cursor format", ErrInvalidInput)
	}
	ts, err := time.Parse(time.RFC3339Nano, parts[0])
	if err != nil {
		return nil, nil, fmt.Errorf("%w: invalid cursor timestamp", ErrInvalidInput)
	}
	id, err := uuid.Parse(parts[1])
	if err != nil {
		return nil, nil, fmt.Errorf("%w: invalid cursor id", ErrInvalidInput)
	}
	utc := ts.UTC()
	return &utc, &id, nil
}

// GetMediaTimeline returns cursor-paginated images and/or videos for userID sorted by
// COALESCE(taken_at, created_at) DESC, id DESC with no total item ceiling.
func (s *FileService) GetMediaTimeline(userID uint, mediaType, cursor string, limit int) (*models.MediaTimelineResponse, error) {
	normalizedType := strings.ToLower(strings.TrimSpace(mediaType))
	switch normalizedType {
	case "", "all":
		normalizedType = "all"
	case "image", "images":
		normalizedType = "image"
	case "video", "videos":
		normalizedType = "video"
	default:
		return nil, fmt.Errorf("%w: invalid media type %q", ErrInvalidInput, mediaType)
	}

	if limit <= 0 {
		limit = 60
	}
	if limit > 200 {
		limit = 200
	}

	cursorTime, cursorID, err := decodeMediaTimelineCursor(cursor)
	if err != nil {
		return nil, err
	}

	files, total, err := s.fileRepo.FindMediaTimeline(userID, normalizedType, cursorTime, cursorID, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch media timeline: %w", err)
	}

	files, err = s.EnrichFilesWithStarred(files, userID)
	if err != nil {
		return nil, err
	}
	if files == nil {
		files = []models.File{}
	}

	var (
		hasMore    bool
		nextCursor string
	)
	if len(files) == limit {
		last := files[len(files)-1]
		lastTime := last.CreatedAt.UTC()
		if last.TakenAt != nil {
			lastTime = last.TakenAt.UTC()
		}
		lastID := last.ID
		if cursorTime == nil {
			hasMore = total > int64(len(files))
		} else {
			peek, _, peekErr := s.fileRepo.FindMediaTimeline(userID, normalizedType, &lastTime, &lastID, 1)
			hasMore = peekErr == nil && len(peek) > 0
		}
		if hasMore {
			nextCursor = encodeMediaTimelineCursor(lastTime, lastID)
		}
	}

	return &models.MediaTimelineResponse{
		Files:      files,
		NextCursor: nextCursor,
		HasMore:    hasMore,
		Total:      total,
	}, nil
}

// DeduplicateUploadBySHA256 checks whether userID already owns a non-deleted, non-E2EE
// regular file matching sha256Hex and size. When found, it performs a fast server-side
// CoW encrypted stream copy under a brand-new ObjectKey (preserving unique per-object
// 0X40V2 header & chunk AADs) and returns (file, true, nil), allowing callers to skip
// all client chunk transfers.
func (s *FileService) DeduplicateUploadBySHA256(
	ctx context.Context,
	userID uint,
	sha256Hex string,
	size int64,
	originalName string,
	mimeType string,
	virtualPath string,
	folderName string,
) (*models.File, bool, error) {
	cleanSHA := strings.ToLower(strings.TrimSpace(sha256Hex))
	if cleanSHA == "" || size <= 0 || len(cleanSHA) != 64 {
		return nil, false, nil
	}
	if _, err := hex.DecodeString(cleanSHA); err != nil {
		return nil, false, nil
	}

	cleanName, err := utils.SanitizeFilename(originalName)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	cleanPath, err := utils.SanitizePath(virtualPath)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	cleanPath = normalizeDirPath(cleanPath)

	if err := s.CheckUploadQuota(userID, size); err != nil {
		return nil, false, err
	}

	existing, err := s.fileRepo.FindExactMatchBySHA256AndSize(userID, cleanSHA, size)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("failed to check deduplication match: %w", err)
	}
	if existing == nil || existing.IsE2EE || existing.ObjectKey == "" || existing.Size != size {
		return nil, false, nil
	}

	if _, statErr := s.storageBackend.Stat(ctx, existing.ObjectKey); statErr != nil {
		if errors.Is(statErr, storage.ErrNotFound) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("failed to verify deduplication source object: %w", statErr)
	}

	// Track any pre-existing file at the destination path so rollback never deletes it (SEC-68).
	preExisting, _ := s.fileRepo.FindExistingRegularFile(userID, cleanPath, cleanName)

	effectiveMime := strings.TrimSpace(mimeType)
	if effectiveMime == "" {
		effectiveMime = existing.MimeType
	}

	copyCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	pr, pw := io.Pipe()
	streamErrCh := make(chan error, 1)
	go func() {
		streamErr := s.StreamFile(copyCtx, existing, nil, pw)
		_ = pw.CloseWithError(streamErr)
		streamErrCh <- streamErr
	}()

	copied, storeErr := s.storeFromReaderWithOptions(
		copyCtx,
		userID,
		cleanName,
		cleanPath,
		folderName,
		size,
		effectiveMime,
		pr,
		StoreOptions{CreateVersionOnOverwrite: true},
	)
	_ = pr.Close()
	cancel()
	streamErr := <-streamErrCh

	if storeErr != nil {
		return nil, false, storeErr
	}
	isNewlyCreated := copied.ID != existing.ID && (preExisting == nil || copied.ID != preExisting.ID)
	if streamErr != nil {
		if isNewlyCreated {
			_ = s.fileRepo.DeletePermanently(copied.ID)
			s.deletePhysicalObjects(context.Background(), []models.File{*copied})
		}
		return nil, false, fmt.Errorf("failed to stream deduplication source %s: %w", existing.ID, streamErr)
	}

	if copied.SHA256 != cleanSHA {
		if isNewlyCreated {
			_ = s.fileRepo.DeletePermanently(copied.ID)
			s.deletePhysicalObjects(context.Background(), []models.File{*copied})
		}
		return nil, false, nil
	}

	return copied, true, nil
}

type zipEntry struct {
	file    models.File
	zipPath string
}

// PreparedBatchZip holds deduplicated, limit-checked ZIP entries resolved once before streaming (SEC-35).
type PreparedBatchZip struct {
	service *FileService
	entries []zipEntry
}

// WriteTo streams the prepared ZIP archive entries into dst.
func (p *PreparedBatchZip) WriteTo(ctx context.Context, dst io.Writer) error {
	if p == nil || p.service == nil {
		return ErrFileNotFound
	}
	return p.service.writeZipEntries(ctx, p.entries, dst)
}

func sanitizeZipEntryPath(entryPath string) string {
	cleaned := strings.TrimPrefix(path.Clean("/"+entryPath), "/")
	if cleaned == "" || cleaned == "." {
		return "file"
	}
	return cleaned
}

func deduplicateZipPath(used map[string]int, candidate string) string {
	candidate = sanitizeZipEntryPath(candidate)
	if count, exists := used[candidate]; !exists {
		used[candidate] = 1
		return candidate
	} else {
		dir := path.Dir(candidate)
		base := path.Base(candidate)
		ext := path.Ext(base)
		stem := strings.TrimSuffix(base, ext)
		for {
			count++
			newName := fmt.Sprintf("%s (%d)%s", stem, count, ext)
			var next string
			if dir == "." || dir == "" {
				next = newName
			} else {
				next = path.Join(dir, newName)
			}
			if _, taken := used[next]; !taken {
				used[candidate] = count
				used[next] = 1
				return next
			}
		}
	}
}

func zipMethodForFilename(name string) uint16 {
	switch strings.ToLower(filepath.Ext(strings.TrimSpace(name))) {
	case ".jpg", ".jpeg", ".png", ".webp", ".mp4", ".mov", ".mkv", ".webm", ".zip", ".gz", ".zst", ".7z", ".mp3", ".pdf":
		return zip.Store
	default:
		return zip.Deflate
	}
}

func (s *FileService) writeZipEntries(ctx context.Context, entries []zipEntry, dst io.Writer) error {
	zipWriter := zip.NewWriter(dst)
	for _, entry := range entries {
		if entry.file.IsE2EE || entry.file.MimeType == "inode/directory" || entry.file.ObjectKey == "" {
			continue
		}
		hdr := &zip.FileHeader{
			Name:     entry.zipPath,
			Method:   zipMethodForFilename(entry.file.OriginalName),
			Modified: entry.file.UpdatedAt,
		}
		zipFile, err := zipWriter.CreateHeader(hdr)
		if err != nil {
			_ = zipWriter.Close()
			return fmt.Errorf("failed to create zip entry %s: %w", entry.zipPath, err)
		}
		if err := s.StreamFile(ctx, &entry.file, nil, zipFile); err != nil {
			_ = zipWriter.Close()
			return fmt.Errorf("failed to stream file %s into zip: %w", entry.file.OriginalName, err)
		}
	}
	if err := zipWriter.Close(); err != nil {
		return fmt.Errorf("failed to finalize zip archive: %w", err)
	}
	return nil
}

// DownloadFolderAsZip recursively streams all files under virtualPath into a ZIP archive,
// preserving relative subfolder hierarchy. Offline E2EE files are skipped gracefully.
func (s *FileService) DownloadFolderAsZip(ctx context.Context, virtualPath string, userID uint, w io.Writer) error {
	cleanPath, err := utils.SanitizePath(virtualPath)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	prefix := normalizeDirPath(cleanPath)

	files, err := s.fileRepo.FindAllRecursively(userID, prefix)
	if err != nil {
		return fmt.Errorf("failed to list folder files: %w", err)
	}

	used := make(map[string]int)
	seenFileIDs := make(map[uuid.UUID]struct{}, len(files))
	entries := make([]zipEntry, 0, len(files))
	var totalBytes int64
	for _, file := range files {
		if file.MimeType == "inode/directory" || file.ObjectKey == "" || file.IsE2EE {
			continue
		}
		if _, dup := seenFileIDs[file.ID]; dup {
			continue
		}
		seenFileIDs[file.ID] = struct{}{}
		if len(entries) >= MaxZipEntries {
			return fmt.Errorf("%w: archive exceeds maximum of %d files", ErrInvalidInput, MaxZipEntries)
		}
		if file.Size > 0 {
			totalBytes += file.Size
			if totalBytes > MaxZipTotalBytes {
				return fmt.Errorf("%w: archive exceeds maximum uncompressed size (%d bytes)", ErrFileTooLarge, MaxZipTotalBytes)
			}
		}
		relDir := strings.TrimPrefix(normalizeDirPath(file.VirtualPath), prefix)
		relPath := path.Join(relDir, file.OriginalName)
		entries = append(entries, zipEntry{
			file:    file,
			zipPath: deduplicateZipPath(used, relPath),
		})
	}

	return s.writeZipEntries(ctx, entries, w)
}

func (s *FileService) DeleteFile(fileID uuid.UUID, userID uint) error {
	file, err := s.GetFile(fileID, userID)
	if err != nil {
		return err
	}

	if file.MimeType == "inode/directory" {
		return s.DeleteFolder(joinDirPath(file.VirtualPath, file.OriginalName), userID)
	}

	if err := s.fileRepo.Delete(fileID); err != nil {
		return fmt.Errorf("failed to delete file metadata: %w", err)
	}
	return nil
}

// DeleteFolder recursively soft-deletes all files, nested subfolders, and the folder marker.
func (s *FileService) DeleteFolder(virtualPath string, userID uint) error {
	parentPath, folderName, folderPrefix, err := splitFolderPath(virtualPath)
	if err != nil {
		return err
	}

	if _, err := s.fileRepo.SoftDeleteFolderRecursively(userID, folderPrefix, parentPath, folderName); err != nil {
		return fmt.Errorf("failed to delete folder: %w", err)
	}
	return nil
}

func (s *FileService) GetDeletedFiles(userID uint) ([]models.File, error) {
	return s.fileRepo.FindDeletedByUserID(userID)
}

func (s *FileService) RestoreFile(fileID uuid.UUID, userID uint) error {
	file, err := s.fileRepo.FindByIDUnscoped(fileID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrFileNotFound
		}
		return fmt.Errorf("failed to lookup file: %w", err)
	}
	if file.UserID != userID {
		return ErrAccessDenied
	}

	if err := s.fileRepo.Restore(fileID); err != nil {
		return fmt.Errorf("failed to restore file: %w", err)
	}
	return nil
}

func collectFileAndVersionKeys(files []models.File, versions []models.FileVersion) []string {
	keys := make([]string, 0, len(files)*2+len(versions)*2)
	for _, f := range files {
		if f.ObjectKey != "" {
			keys = append(keys, f.ObjectKey)
		}
		if f.ThumbnailKey != "" {
			keys = append(keys, f.ThumbnailKey)
		}
	}
	for _, v := range versions {
		if v.ObjectKey != "" {
			keys = append(keys, v.ObjectKey)
		}
		if v.ThumbnailKey != "" {
			keys = append(keys, v.ThumbnailKey)
		}
	}
	return keys
}

func (s *FileService) deleteStorageKeys(ctx context.Context, keys []string) {
	if len(keys) == 0 {
		return
	}
	seen := make(map[string]struct{}, len(keys))
	cleanKeys := make([]string, 0, len(keys))
	for _, k := range keys {
		if k == "" {
			continue
		}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		s.headerCache.Delete(k)
		cleanKeys = append(cleanKeys, k)
	}
	if len(cleanKeys) == 0 {
		return
	}
	if _, err := storage.DeleteBatch(ctx, s.storageBackend, cleanKeys); err != nil {
		log.Printf("Warning: failed to batch delete %d storage objects: %v", len(cleanKeys), err)
	}
}

func (s *FileService) deletePhysicalObjects(ctx context.Context, files []models.File) {
	s.deleteStorageKeys(ctx, collectFileAndVersionKeys(files, nil))
}

func (s *FileService) deleteVersionPhysicalObjects(ctx context.Context, versions []models.FileVersion) {
	s.deleteStorageKeys(ctx, collectFileAndVersionKeys(nil, versions))
}

func (s *FileService) DeleteFilePermanently(ctx context.Context, fileID uuid.UUID, userID uint) error {
	// Serialize permanent deletion with concurrent version operations and in-place edits (SEC-16).
	unlock := s.lockFileVersion(fileID)

	file, err := s.fileRepo.FindByIDUnscoped(fileID)
	if err != nil {
		unlock()
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrFileNotFound
		}
		return fmt.Errorf("failed to lookup file: %w", err)
	}
	if file.UserID != userID {
		unlock()
		return ErrAccessDenied
	}

	var versions []models.FileVersion
	if versionRepo := s.getVersionRepo(); versionRepo != nil {
		vers, verErr := versionRepo.FindByFileID(fileID)
		if verErr != nil {
			log.Printf("Warning: failed to list versions before permanent delete of file %s: %v", fileID, verErr)
		} else {
			versions = vers
		}
	}

	if err := s.fileRepo.DeletePermanently(fileID); err != nil {
		unlock()
		return fmt.Errorf("failed to delete file permanently: %w", err)
	}
	unlock()

	s.deleteStorageKeys(ctx, collectFileAndVersionKeys([]models.File{*file}, versions))
	return nil
}

func (s *FileService) EmptyTrash(ctx context.Context, userID uint) (int64, error) {
	var versionsByFile map[uuid.UUID][]models.FileVersion
	if versionRepo := s.getVersionRepo(); versionRepo != nil {
		trashed, listErr := s.fileRepo.FindDeletedByUserID(userID)
		if listErr != nil {
			log.Printf("Warning: failed to list trashed files before emptying trash for user %d: %v", userID, listErr)
		} else if len(trashed) > 0 {
			versionsByFile = make(map[uuid.UUID][]models.FileVersion, len(trashed))
			for _, f := range trashed {
				if vers, verErr := versionRepo.FindByFileID(f.ID); verErr != nil {
					log.Printf("Warning: failed to list versions for trashed file %s: %v", f.ID, verErr)
				} else if len(vers) > 0 {
					versionsByFile[f.ID] = vers
				}
			}
		}
	}

	deletedFiles, err := s.fileRepo.EmptyTrash(userID)
	if err != nil {
		return 0, fmt.Errorf("failed to empty trash: %w", err)
	}

	var versionsToDelete []models.FileVersion
	if len(versionsByFile) > 0 {
		for _, f := range deletedFiles {
			if vers, ok := versionsByFile[f.ID]; ok {
				versionsToDelete = append(versionsToDelete, vers...)
			}
		}
	}
	s.deleteStorageKeys(ctx, collectFileAndVersionKeys(deletedFiles, versionsToDelete))
	return int64(len(deletedFiles)), nil
}

// BatchAction performs bulk delete, restore, permanent_delete, or move operations on fileIDs.
func (s *FileService) BatchAction(ctx context.Context, userID uint, action string, fileIDs []uuid.UUID, targetPath string) (int64, error) {
	if len(fileIDs) == 0 {
		return 0, fmt.Errorf("%w: file_ids cannot be empty", ErrInvalidInput)
	}
	if len(fileIDs) > MaxBatchFileIDs {
		return 0, fmt.Errorf("%w: cannot process more than %d items at once", ErrInvalidInput, MaxBatchFileIDs)
	}

	uniqueIDs := deduplicateUUIDs(fileIDs)

	switch action {
	case "delete":
		files, err := s.fileRepo.FindByIDs(uniqueIDs, userID)
		if err != nil {
			return 0, fmt.Errorf("failed to fetch files for batch delete: %w", err)
		}
		regularIDs := make([]uuid.UUID, 0, len(files))
		var affected int64
		for _, f := range files {
			if f.MimeType == "inode/directory" {
				parentPath, folderName, folderPrefix, splitErr := splitFolderPath(joinDirPath(f.VirtualPath, f.OriginalName))
				if splitErr != nil {
					continue
				}
				n, delErr := s.fileRepo.SoftDeleteFolderRecursively(userID, folderPrefix, parentPath, folderName)
				if delErr != nil {
					return affected, fmt.Errorf("failed to delete folder %s: %w", f.OriginalName, delErr)
				}
				affected += n
			} else {
				regularIDs = append(regularIDs, f.ID)
			}
		}
		if len(regularIDs) > 0 {
			n, err := s.fileRepo.DeleteBatch(regularIDs, userID)
			if err != nil {
				return affected, fmt.Errorf("failed to batch delete files: %w", err)
			}
			affected += n
		}
		return affected, nil

	case "restore":
		affected, err := s.fileRepo.RestoreBatch(uniqueIDs, userID)
		if err != nil {
			return 0, fmt.Errorf("failed to batch restore files: %w", err)
		}
		return affected, nil

	case "permanent_delete":
		files, err := s.fileRepo.FindByIDsUnscoped(uniqueIDs, userID)
		if err != nil {
			return 0, fmt.Errorf("failed to fetch files for permanent delete: %w", err)
		}
		versionRepo := s.getVersionRepo()
		var affected int64
		deleted := make([]models.File, 0, len(files))
		var deletedVersions []models.FileVersion
		for _, f := range files {
			unlock := s.lockFileVersion(f.ID)
			var vers []models.FileVersion
			if versionRepo != nil {
				if v, verErr := versionRepo.FindByFileID(f.ID); verErr != nil {
					log.Printf("Warning: failed to list versions before batch permanent delete of file %s: %v", f.ID, verErr)
				} else {
					vers = v
				}
			}
			if err := s.fileRepo.DeletePermanently(f.ID); err != nil {
				unlock()
				s.deleteStorageKeys(ctx, collectFileAndVersionKeys(deleted, deletedVersions))
				return affected, fmt.Errorf("failed to permanently delete file %s: %w", f.ID, err)
			}
			unlock()
			deleted = append(deleted, f)
			deletedVersions = append(deletedVersions, vers...)
			affected++
		}
		s.deleteStorageKeys(ctx, collectFileAndVersionKeys(deleted, deletedVersions))
		return affected, nil

	case "move":
		cleanPath, err := utils.SanitizePath(targetPath)
		if err != nil {
			return 0, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		cleanPath = normalizeDirPath(cleanPath)

		files, err := s.fileRepo.FindByIDs(uniqueIDs, userID)
		if err != nil {
			return 0, fmt.Errorf("failed to fetch files for batch move: %w", err)
		}
		regularIDs := make([]uuid.UUID, 0, len(files))
		var affected int64
		for _, f := range files {
			if f.MimeType == "inode/directory" {
				if _, moveErr := s.MoveFile(f.ID, userID, cleanPath); moveErr != nil {
					return affected, moveErr
				}
				affected++
			} else {
				regularIDs = append(regularIDs, f.ID)
			}
		}
		if len(regularIDs) > 0 {
			n, err := s.fileRepo.MoveBatch(regularIDs, userID, cleanPath)
			if err != nil {
				return affected, fmt.Errorf("failed to batch move files: %w", err)
			}
			affected += n
		}
		return affected, nil

	default:
		return 0, fmt.Errorf("%w: unsupported batch action %q", ErrInvalidInput, action)
	}
}

func (s *FileService) collectBatchZipEntries(userID uint, fileIDs []uuid.UUID) ([]zipEntry, error) {
	if len(fileIDs) == 0 {
		return nil, fmt.Errorf("%w: file_ids cannot be empty", ErrInvalidInput)
	}
	if len(fileIDs) > MaxBatchFileIDs {
		return nil, fmt.Errorf("%w: cannot download more than %d items at once", ErrInvalidInput, MaxBatchFileIDs)
	}

	uniqueIDs := deduplicateUUIDs(fileIDs)
	files, err := s.fileRepo.FindByIDs(uniqueIDs, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to lookup batch download files: %w", err)
	}
	if len(files) == 0 {
		return nil, ErrFileNotFound
	}

	used := make(map[string]int)
	seenFileIDs := make(map[uuid.UUID]struct{}, len(files))
	entries := make([]zipEntry, 0, len(files))
	var totalBytes int64

	appendFile := func(file models.File, zipPath string) error {
		if _, dup := seenFileIDs[file.ID]; dup {
			return nil
		}
		seenFileIDs[file.ID] = struct{}{}
		if len(entries) >= MaxZipEntries {
			return fmt.Errorf("%w: archive exceeds maximum of %d files", ErrInvalidInput, MaxZipEntries)
		}
		if file.Size > 0 {
			totalBytes += file.Size
			if totalBytes > MaxZipTotalBytes {
				return fmt.Errorf("%w: archive exceeds maximum uncompressed size (%d bytes)", ErrFileTooLarge, MaxZipTotalBytes)
			}
		}
		entries = append(entries, zipEntry{
			file:    file,
			zipPath: deduplicateZipPath(used, zipPath),
		})
		return nil
	}

	for _, f := range files {
		if f.MimeType == "inode/directory" {
			prefix := joinDirPath(f.VirtualPath, f.OriginalName)
			children, childErr := s.fileRepo.FindAllRecursively(userID, prefix)
			if childErr != nil {
				return nil, fmt.Errorf("failed to list folder %s: %w", f.OriginalName, childErr)
			}
			for _, child := range children {
				if child.MimeType == "inode/directory" || child.ObjectKey == "" || child.IsE2EE {
					continue
				}
				relDir := strings.TrimPrefix(normalizeDirPath(child.VirtualPath), prefix)
				relPath := path.Join(f.OriginalName, relDir, child.OriginalName)
				if err := appendFile(child, relPath); err != nil {
					return nil, err
				}
			}
			continue
		}
		if f.ObjectKey == "" || f.IsE2EE {
			continue
		}
		if err := appendFile(f, f.OriginalName); err != nil {
			return nil, err
		}
	}

	if len(entries) == 0 {
		return nil, ErrFileNotFound
	}
	return entries, nil
}

// PrepareBatchZip resolves, deduplicates, and validates batch ZIP entries once before streaming (SEC-35).
func (s *FileService) PrepareBatchZip(userID uint, fileIDs []uuid.UUID) (*PreparedBatchZip, error) {
	entries, err := s.collectBatchZipEntries(userID, fileIDs)
	if err != nil {
		return nil, err
	}
	return &PreparedBatchZip{
		service: s,
		entries: entries,
	}, nil
}

// HasBatchDownloadFiles verifies at least one downloadable file exists for fileIDs before streaming.
func (s *FileService) HasBatchDownloadFiles(userID uint, fileIDs []uuid.UUID) error {
	_, err := s.collectBatchZipEntries(userID, fileIDs)
	return err
}

// DownloadBatchAsZip streams the selected files (and any selected folders recursively) into dst as a ZIP.
func (s *FileService) DownloadBatchAsZip(ctx context.Context, userID uint, fileIDs []uuid.UUID, dst io.Writer) error {
	prepared, err := s.PrepareBatchZip(userID, fileIDs)
	if err != nil {
		return err
	}
	return prepared.WriteTo(ctx, dst)
}

func (s *FileService) GetStorageStats(ctx context.Context, userID uint) (*models.StorageStats, error) {
	stats, err := s.fileRepo.GetStorageStats(userID)
	if err != nil {
		return nil, err
	}

	stats.Limit = s.getUserStorageLimit(userID)
	stats.StorageBackend = s.storageBackend.Name()

	if total, free, available := s.storageBackend.DiskUsage(ctx); available {
		stats.PhysicalTotal = total
		stats.PhysicalFree = free
	}

	return stats, nil
}

// --- FileAdminProvider implementation ---

func (s *FileService) GetGlobalFileStats() (totalFiles int64, totalUsed int64, err error) {
	return s.fileRepo.GetGlobalFileStats()
}

func (s *FileService) GetAllUsersStorageUsage() (map[uint]UserStorageUsage, error) {
	rows, err := s.fileRepo.GetAllUsersStorageUsage()
	if err != nil {
		return nil, err
	}
	usage := make(map[uint]UserStorageUsage, len(rows))
	for _, row := range rows {
		usage[row.UserID] = UserStorageUsage{
			UsedBytes: row.UsedBytes,
			FileCount: row.FileCount,
		}
	}
	return usage, nil
}

func (s *FileService) DeleteAllUserFilesPermanently(ctx context.Context, userID uint) error {
	files, err := s.fileRepo.FindAllByUserIDUnscoped(userID)
	if err != nil {
		return fmt.Errorf("failed to list user files for cleanup: %w", err)
	}

	var allVersions []models.FileVersion
	if versionRepo := s.getVersionRepo(); versionRepo != nil {
		for _, f := range files {
			if vers, verErr := versionRepo.FindByFileID(f.ID); verErr != nil {
				log.Printf("Warning: failed to list versions for user %d file %s: %v", userID, f.ID, verErr)
			} else if len(vers) > 0 {
				allVersions = append(allVersions, vers...)
			}
		}
	}

	if err := s.fileRepo.DeleteAllByUserIDUnscoped(userID); err != nil {
		return fmt.Errorf("failed to delete user file records: %w", err)
	}

	s.deleteStorageKeys(ctx, collectFileAndVersionKeys(files, allVersions))
	return nil
}

// DeleteAllUserDataAndAccount atomically deletes all user-owned database records
// (passkeys, API tokens, sessions, shares, drop-boxes, stars, versions, files) AND
// the user row itself inside a single DB transaction, and deletes collected physical
// storage objects ONLY after the DB transaction commits (SEC-05).
func (s *FileService) DeleteAllUserDataAndAccount(ctx context.Context, userID uint) error {
	if atomicRepo, ok := s.fileRepo.(atomicUserDataDeleter); ok {
		keys, err := atomicRepo.DeleteAllUserDataAndAccountUnscoped(userID)
		if err != nil {
			return fmt.Errorf("failed to delete user data and account atomically: %w", err)
		}
		s.deleteStorageKeys(ctx, keys)
		return nil
	}
	return s.DeleteAllUserFilesPermanently(ctx, userID)
}

func deduplicateUUIDs(ids []uuid.UUID) []uuid.UUID {
	seen := make(map[uuid.UUID]struct{}, len(ids))
	result := make([]uuid.UUID, 0, len(ids))
	for _, id := range ids {
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		result = append(result, id)
	}
	return result
}
