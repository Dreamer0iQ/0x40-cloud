package services

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/google/uuid"
	"gorm.io/gorm"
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
