package services

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"sort"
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
	ErrFileNotFound       = errors.New("file not found")
	ErrVersionNotFound    = errors.New("file version not found")
	ErrAccessDenied       = errors.New("access denied")
	ErrFileTooLarge       = errors.New("file exceeds maximum upload size")
	ErrQuotaExceeded      = errors.New("storage quota exceeded")
	ErrQuotaBusy          = errors.New("storage quota lock busy; please retry")
	ErrFolderExists       = errors.New("folder already exists")
	ErrFolderNotFound     = errors.New("folder not found")
	ErrPathConflict       = repositories.ErrPathConflict
	ErrInvalidInput       = errors.New("invalid input")
	ErrThumbnailNotFound  = errors.New("thumbnail not found")
	ErrPreconditionFailed = errors.New("precondition failed: remote file changed")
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
	// MaxUserFilesPageLimit caps ?limit= on paginated GET /api/files requests.
	MaxUserFilesPageLimit = 2000

	// pqStreamExtHeaderLen is the exact encoded TLV length written by crypto.EncryptStreamPQ:
	// TLVTypeHybridKEM (4 + 1122) + TLVTypeRecipientFP (4 + 8) = 1138 bytes.
	pqStreamExtHeaderLen uint32 = 4 + crypto.HybridKEMCiphertextSize + 4 + 8
)

// VersionSettingsProvider supplies runtime copy-on-write file versioning limits.
// SettingsService satisfies this interface alongside QuotaProvider.
type VersionSettingsProvider interface {
	GetMaxVersionsPerFile() int
}

// FilePrecondition expresses optional HTTP optimistic-concurrency preconditions
// (If-Match, X-Expected-SHA256, If-None-Match: *) checked before overwriting,
// editing, or deleting a file.
type FilePrecondition struct {
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
	MustExist      bool   `json:"must_exist,omitempty"`
	MustNotExist   bool   `json:"must_not_exist,omitempty"`
	Conflict       bool   `json:"conflict,omitempty"`
}

// IsZero reports whether no precondition headers were supplied.
func (p FilePrecondition) IsZero() bool {
	return p.ExpectedSHA256 == "" && !p.MustExist && !p.MustNotExist && !p.Conflict
}

// Check verifies whether existing (nil if no active file exists at the target) satisfies p.
func (p FilePrecondition) Check(existing *models.File) error {
	if p.Conflict {
		return ErrPreconditionFailed
	}
	if p.IsZero() {
		return nil
	}
	if p.MustNotExist {
		if existing != nil {
			return ErrPreconditionFailed
		}
		return nil
	}
	if existing == nil {
		if p.MustExist || p.ExpectedSHA256 != "" {
			return ErrPreconditionFailed
		}
		return nil
	}
	if p.ExpectedSHA256 != "" {
		if !strings.EqualFold(strings.TrimSpace(existing.SHA256), strings.TrimSpace(p.ExpectedSHA256)) {
			return ErrPreconditionFailed
		}
	}
	return nil
}

// StoreOptions controls optional overwrite/versioning/precondition behavior during file ingestion.
type StoreOptions struct {
	CreateVersionOnOverwrite bool
	SkipQuotaReservation     bool
	Precondition             FilePrecondition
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

type atomicPermanentDeleter interface {
	DeletePermanentlyWithVersions(ctx context.Context, userID uint, fileIDs []uuid.UUID) (int64, []string, error)
}

type contextAwareFileRepo interface {
	WithContext(ctx context.Context) *repositories.FileRepository
}

type contextAwareVersionRepo interface {
	WithContext(ctx context.Context) *repositories.FileVersionRepository
}

type pointLookupFileRepo interface {
	FindActiveByDirAndName(ctx context.Context, userID uint, dir, name string) ([]models.File, error)
	HasActiveSubtree(ctx context.Context, userID uint, dirPrefix string) (bool, error)
}

type pathConflictValidator interface {
	ValidateRegularFilePath(ctx context.Context, userID uint, dir, name string) error
	ValidateFolderPath(ctx context.Context, userID uint, parentDir, folderName string) error
}

type mediaTimelinePager interface {
	FindMediaTimelinePage(ctx context.Context, userID uint, mediaType string, cursorTime *time.Time, cursorID *uuid.UUID, limit int) ([]models.File, int64, bool, error)
}

type paginatedFileRepo interface {
	FindByUserIDPaginated(userID uint, limit, offset int) ([]models.File, int64, error)
}

type deletedFolderExpander interface {
	ExpandDeletedFolderIDs(ctx context.Context, userID uint, ids []uuid.UUID) ([]uuid.UUID, error)
}

type recursiveFolderRestorer interface {
	RestoreWithFolders(ctx context.Context, userID uint, ids []uuid.UUID) (int64, error)
}

type atomicTrashEmptier interface {
	EmptyTrashWithKeys(ctx context.Context, userID uint) (int64, []string, error)
}

type gormDBProvider interface {
	DB() *gorm.DB
}

type guardedThumbnailUpdater interface {
	UpdateThumbnailIfObjectKeyMatches(fileID uuid.UUID, expectedObjectKey, thumbnailKey string) (bool, error)
}

type strictQuotaProvider interface {
	GetUserStorageLimitWithError(userID uint) (int64, error)
}

type fileLockEntry struct {
	mu   sync.Mutex
	refs int
}

const (
	defaultQuotaReservationTTL = 15 * time.Minute
	defaultQuotaLockTTL        = 15 * time.Second
	defaultQuotaLockWait       = 3 * time.Second
)

var (
	quotaSumActiveScript = redis.NewScript(`
local key = KEYS[1]
local nowMs = tonumber(ARGV[1])
local all = redis.call("HGETALL", key)
local total = 0
local expired = {}
for i = 1, #all, 2 do
	local field = all[i]
	local val = all[i + 1]
	local sep = string.find(val, ":", 1, true)
	if not sep then
		table.insert(expired, field)
	else
		local bytes = tonumber(string.sub(val, 1, sep - 1))
		local expMs = tonumber(string.sub(val, sep + 1))
		if not bytes or not expMs or expMs <= nowMs then
			table.insert(expired, field)
		elseif bytes > 0 then
			total = total + bytes
		end
	end
end
for i = 1, #expired do
	redis.call("HDEL", key, expired[i])
end
return total
`)

	quotaReserveEntryScript = redis.NewScript(`
redis.call("HSET", KEYS[1], ARGV[1], ARGV[2])
redis.call("PEXPIRE", KEYS[1], tonumber(ARGV[3]))
return 1
`)

	quotaLockReleaseScript = redis.NewScript(`
if redis.call("GET", KEYS[1]) == ARGV[1] then
	return redis.call("DEL", KEYS[1])
end
return 0
`)
)

func quotaLockKey(userID uint) string     { return fmt.Sprintf("quota:lock:%d", userID) }
func quotaReservedKey(userID uint) string { return fmt.Sprintf("quota:reserved:%d", userID) }

// Compile-time interface satisfaction checks.
var (
	_ FileAdminProvider        = (*FileService)(nil)
	_ fileRepositoryStore      = (*repositories.FileRepository)(nil)
	_ fileVersionStore         = (*repositories.FileVersionRepository)(nil)
	_ atomicFileVersionDeleter = (*repositories.FileVersionRepository)(nil)
	_ atomicUserDataDeleter    = (*repositories.FileRepository)(nil)
	_ atomicPermanentDeleter   = (*repositories.FileRepository)(nil)
	_ contextAwareFileRepo     = (*repositories.FileRepository)(nil)
	_ contextAwareVersionRepo  = (*repositories.FileVersionRepository)(nil)
	_ pointLookupFileRepo      = (*repositories.FileRepository)(nil)
	_ pathConflictValidator    = (*repositories.FileRepository)(nil)
	_ deletedFolderExpander    = (*repositories.FileRepository)(nil)
	_ recursiveFolderRestorer  = (*repositories.FileRepository)(nil)
	_ mediaTimelinePager       = (*repositories.FileRepository)(nil)
	_ paginatedFileRepo        = (*repositories.FileRepository)(nil)
	_ atomicTrashEmptier       = (*repositories.FileRepository)(nil)
	_ gormDBProvider           = (*repositories.FileRepository)(nil)
	_ guardedThumbnailUpdater  = (*repositories.FileRepository)(nil)
	_ strictQuotaProvider      = (*SettingsService)(nil)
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
	redisClient         *redis.Client
	quotaReservationTTL time.Duration
	quotaLockWait       time.Duration
	baseCtx             context.Context

	fileLocksMu sync.Mutex
	fileLocks   map[uuid.UUID]*fileLockEntry

	keyLocksMu sync.Mutex
	keyLocks   map[string]*fileLockEntry

	nsLocksMu sync.Mutex
	nsLocks   map[uint]*fileLockEntry

	quotaLocksMu  sync.Mutex
	quotaLocks    map[uint]*fileLockEntry
	quotaReserved map[uint]int64

	bgWG sync.WaitGroup
}

func (s *FileService) lockUserNamespace(userID uint) func() {
	s.nsLocksMu.Lock()
	if s.nsLocks == nil {
		s.nsLocks = make(map[uint]*fileLockEntry)
	}
	entry, ok := s.nsLocks[userID]
	if !ok {
		entry = &fileLockEntry{}
		s.nsLocks[userID] = entry
	}
	entry.refs++
	s.nsLocksMu.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		s.nsLocksMu.Lock()
		entry.refs--
		if entry.refs == 0 && s.nsLocks[userID] == entry {
			delete(s.nsLocks, userID)
		}
		s.nsLocksMu.Unlock()
	}
}

func (s *FileService) runNamespaceTx(ctx context.Context, userID uint, fn func(repo fileRepositoryStore) error) error {
	if prov, ok := s.fileRepo.(gormDBProvider); ok && prov != nil && prov.DB() != nil {
		db := prov.DB()
		if ctx != nil {
			db = db.WithContext(ctx)
		}
		return db.Transaction(func(tx *gorm.DB) error {
			if err := repositories.AcquireUserNamespaceLockTx(tx, userID); err != nil {
				return err
			}
			return fn(repositories.NewFileRepository(tx))
		})
	}
	return fn(s.repoFor(ctx))
}

func (s *FileService) withUserNamespaceTx(ctx context.Context, userID uint, fn func(repo fileRepositoryStore) error) error {
	unlock := s.lockUserNamespace(userID)
	defer unlock()
	return s.runNamespaceTx(ctx, userID, fn)
}

func (s *FileService) validateRegularFilePath(ctx context.Context, repo fileRepositoryStore, userID uint, dir, name string) error {
	dir = normalizeDirPath(dir)
	if v, ok := repo.(pathConflictValidator); ok && v != nil {
		return v.ValidateRegularFilePath(ctx, userID, dir, name)
	}
	// Fallback validation for in-memory mock repositories.
	trimmed := strings.Trim(dir, "/")
	if trimmed != "" {
		parent := "/"
		for _, seg := range strings.Split(trimmed, "/") {
			if seg == "" {
				continue
			}
			entries, err := repo.FindByUserIDAndPath(userID, parent)
			if err != nil {
				return err
			}
			for _, e := range entries {
				if e.OriginalName == seg && e.MimeType != "inode/directory" {
					return fmt.Errorf("%w: parent path %q conflicts with existing regular file %q", ErrPathConflict, dir, parent+seg)
				}
			}
			parent = parent + seg + "/"
		}
	}
	entries, err := repo.FindByUserIDAndPath(userID, dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.OriginalName == name && e.MimeType == "inode/directory" {
			return fmt.Errorf("%w: %q conflicts with an existing folder at %q", ErrPathConflict, name, dir)
		}
	}
	if pl, ok := repo.(pointLookupFileRepo); ok {
		if hasSub, err := pl.HasActiveSubtree(ctx, userID, joinDirPath(dir, name)); err != nil {
			return err
		} else if hasSub {
			return fmt.Errorf("%w: %q conflicts with an existing folder at %q", ErrPathConflict, name, dir)
		}
	}
	return nil
}

func (s *FileService) validateFolderPath(ctx context.Context, repo fileRepositoryStore, userID uint, parentDir, folderName string) error {
	parentDir = normalizeDirPath(parentDir)
	if v, ok := repo.(pathConflictValidator); ok && v != nil {
		return v.ValidateFolderPath(ctx, userID, parentDir, folderName)
	}
	trimmed := strings.Trim(parentDir, "/")
	if trimmed != "" {
		parent := "/"
		for _, seg := range strings.Split(trimmed, "/") {
			if seg == "" {
				continue
			}
			entries, err := repo.FindByUserIDAndPath(userID, parent)
			if err != nil {
				return err
			}
			for _, e := range entries {
				if e.OriginalName == seg && e.MimeType != "inode/directory" {
					return fmt.Errorf("%w: parent path %q conflicts with existing regular file %q", ErrPathConflict, parentDir, parent+seg)
				}
			}
			parent = parent + seg + "/"
		}
	}
	entries, err := repo.FindByUserIDAndPath(userID, parentDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.OriginalName == folderName && e.MimeType != "inode/directory" {
			return fmt.Errorf("%w: folder %q conflicts with an existing regular file at %q", ErrPathConflict, folderName, parentDir)
		}
	}
	return nil
}

// ValidateRegularFilePath checks whether a regular file can be created/updated at (virtualPath, filename)
// without conflicting with an existing folder or an existing ancestor regular file.
func (s *FileService) ValidateRegularFilePath(ctx context.Context, userID uint, virtualPath, filename string) error {
	cleanName, err := utils.SanitizeFilename(filename)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	cleanPath, err := utils.SanitizePath(virtualPath)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	cleanPath = normalizeDirPath(cleanPath)
	return s.validateRegularFilePath(ctx, s.repoFor(ctx), userID, cleanPath, cleanName)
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

// SetRedisClient attaches an optional Redis client so per-user quota locking and
// in-flight byte reservations coordinate across horizontally scaled replicas.
// When unset (all-in-one mode), FileService uses local in-memory locks and counters.
func (s *FileService) SetRedisClient(client *redis.Client) {
	s.mu.Lock()
	s.redisClient = client
	s.mu.Unlock()
}

// SetBaseContext configures the cancellable parent context inherited by asynchronous
// background tasks (such as async thumbnail generation) during graceful shutdown.
func (s *FileService) SetBaseContext(ctx context.Context) {
	s.mu.Lock()
	s.baseCtx = ctx
	s.mu.Unlock()
}

func (s *FileService) baseContext() context.Context {
	s.mu.RLock()
	ctx := s.baseCtx
	s.mu.RUnlock()
	if ctx != nil {
		return ctx
	}
	return context.Background()
}

// SetQuotaLockWait overrides the maximum duration lockUserQuota waits to acquire
// the distributed Redis quota lock before failing closed with ErrQuotaBusy.
func (s *FileService) SetQuotaLockWait(wait time.Duration) {
	if wait <= 0 {
		return
	}
	s.mu.Lock()
	s.quotaLockWait = wait
	s.mu.Unlock()
}

func (s *FileService) getQuotaLockWait() time.Duration {
	s.mu.RLock()
	wait := s.quotaLockWait
	s.mu.RUnlock()
	if wait > 0 {
		return wait
	}
	return defaultQuotaLockWait
}

func (s *FileService) getRedisClient() *redis.Client {
	s.mu.RLock()
	rc := s.redisClient
	s.mu.RUnlock()
	return rc
}

func (s *FileService) getQuotaReservationTTL() time.Duration {
	s.mu.RLock()
	ttl := s.quotaReservationTTL
	s.mu.RUnlock()
	if ttl <= 0 {
		return defaultQuotaReservationTTL
	}
	return ttl
}

// lockUserQuota acquires a per-user mutex (plus a distributed Redis mutex when
// Redis is configured) serializing quota checks and in-flight byte reservations
// across concurrent uploads, copies, deduplication, and edits (SEC-12, P1-2, P1-6).
// Fails closed with ErrQuotaBusy on distributed lock contention timeout or Redis error.
func (s *FileService) lockUserQuota(userID uint) (func(), error) {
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
	releaseLocal := func() {
		entry.mu.Unlock()
		s.quotaLocksMu.Lock()
		entry.refs--
		if entry.refs == 0 && s.quotaLocks[userID] == entry {
			delete(s.quotaLocks, userID)
		}
		s.quotaLocksMu.Unlock()
	}

	var (
		rc          = s.getRedisClient()
		lockKey     string
		lockToken   string
		redisLocked bool
	)
	if rc != nil {
		lockKey = quotaLockKey(userID)
		lockToken = uuid.NewString()
		deadline := time.Now().Add(s.getQuotaLockWait())
		for {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			acquired, err := rc.SetNX(ctx, lockKey, lockToken, defaultQuotaLockTTL).Result()
			cancel()
			if err != nil {
				log.Printf("Warning: distributed quota lock unavailable for user %d (failing closed): %v", userID, err)
				releaseLocal()
				return nil, fmt.Errorf("%w: distributed quota lock unavailable", ErrQuotaBusy)
			}
			if acquired {
				redisLocked = true
				break
			}
			if time.Now().After(deadline) {
				releaseLocal()
				return nil, ErrQuotaBusy
			}
			time.Sleep(15 * time.Millisecond)
		}
	}

	return func() {
		if redisLocked && rc != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_, _ = quotaLockReleaseScript.Run(ctx, rc, []string{lockKey}, lockToken).Result()
			cancel()
		}
		releaseLocal()
	}, nil
}

func (s *FileService) getLocalReservedQuota(userID uint) int64 {
	s.quotaLocksMu.Lock()
	defer s.quotaLocksMu.Unlock()
	if s.quotaReserved == nil {
		return 0
	}
	return s.quotaReserved[userID]
}

// GetReservedQuota returns the total in-flight quota bytes currently reserved for userID
// across local and distributed (Redis) uploads so gateways such as WebDAV account for
// concurrent in-flight uploads before spilling data to temporary disk.
func (s *FileService) GetReservedQuota(userID uint) int64 {
	reserved, err := s.getReservedQuota(userID)
	if err != nil {
		return s.getLocalReservedQuota(userID)
	}
	return reserved
}

func (s *FileService) getReservedQuota(userID uint) (int64, error) {
	localReserved := s.getLocalReservedQuota(userID)
	if rc := s.getRedisClient(); rc != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		res, err := quotaSumActiveScript.Run(ctx, rc, []string{quotaReservedKey(userID)}, strconv.FormatInt(time.Now().UnixMilli(), 10)).Int64()
		cancel()
		if err != nil {
			log.Printf("Warning: failed to read distributed quota reservations for user %d (failing closed): %v", userID, err)
			return 0, fmt.Errorf("%w: distributed quota reservation read failed", ErrQuotaBusy)
		}
		return res + localReserved, nil
	}
	return localReserved, nil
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

func (s *FileService) trackQuotaReservation(userID uint, bytes int64) (func(), error) {
	if bytes <= 0 {
		return func() {}, nil
	}
	if rc := s.getRedisClient(); rc != nil {
		resID := uuid.NewString()
		ttl := s.getQuotaReservationTTL()
		expMs := time.Now().Add(ttl).UnixMilli()
		ttlMs := ttl.Milliseconds()
		if ttlMs < 1000 {
			ttlMs = 1000
		}
		val := fmt.Sprintf("%d:%d", bytes, expMs)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, err := quotaReserveEntryScript.Run(ctx, rc, []string{quotaReservedKey(userID)}, resID, val, strconv.FormatInt(ttlMs, 10)).Result()
		cancel()
		if err != nil {
			log.Printf("Warning: failed to persist distributed quota reservation for user %d (failing closed): %v", userID, err)
			return func() {}, fmt.Errorf("%w: distributed quota reservation write failed", ErrQuotaBusy)
		}
		var once sync.Once
		return func() {
			once.Do(func() {
				relCtx, relCancel := context.WithTimeout(context.Background(), 2*time.Second)
				_ = rc.HDel(relCtx, quotaReservedKey(userID), resID).Err()
				relCancel()
			})
		}, nil
	}

	s.addReservedQuota(userID, bytes)
	var once sync.Once
	return func() {
		once.Do(func() {
			s.addReservedQuota(userID, -bytes)
		})
	}, nil
}

// estimatedBilledEncryptedSize returns the upper-bound billed byte size for a standard
// 0X40V2 encrypted stream (128-byte header + plaintext + 16-byte GCM tag per chunk),
// always >= plaintextSize so quota reservations match GetStorageStats's billedSizeExpr (P1-10).
func estimatedBilledEncryptedSize(plaintextSize int64) int64 {
	if plaintextSize < 0 {
		return 0
	}
	encSize := crypto.EncryptedSize(plaintextSize, crypto.DefaultChunkSize)
	if encSize > plaintextSize {
		return encSize
	}
	return plaintextSize
}

func (s *FileService) repoFor(ctx context.Context) fileRepositoryStore {
	if ctx != nil {
		if cr, ok := s.fileRepo.(contextAwareFileRepo); ok {
			return cr.WithContext(ctx)
		}
	}
	return s.fileRepo
}

func (s *FileService) versionRepoFor(ctx context.Context) fileVersionStore {
	vr := s.getVersionRepo()
	if vr != nil && ctx != nil {
		if cr, ok := vr.(contextAwareVersionRepo); ok {
			return cr.WithContext(ctx)
		}
	}
	return vr
}

func (s *FileService) starredRepoFor(ctx context.Context) *repositories.StarredFileRepository {
	if s.starredRepo == nil {
		return nil
	}
	if ctx != nil {
		return s.starredRepo.WithContext(ctx)
	}
	return s.starredRepo
}

func (s *FileService) starredFolderRepoFor(ctx context.Context) *repositories.StarredFolderRepository {
	if s.starredFolderRepo == nil {
		return nil
	}
	if ctx != nil {
		return s.starredFolderRepo.WithContext(ctx)
	}
	return s.starredFolderRepo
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

	unlock, lockErr := s.lockUserQuota(userID)
	if lockErr != nil {
		return func() {}, lockErr
	}
	defer unlock()

	limit, err := s.getUserStorageLimitStrict(userID)
	if err != nil {
		return func() {}, fmt.Errorf("failed to check storage quota limit: %w", err)
	}
	if limit > 0 {
		stats, err := s.fileRepo.GetStorageStats(userID)
		if err != nil {
			return func() {}, fmt.Errorf("failed to check storage quota: %w", err)
		}
		reserved, err := s.getReservedQuota(userID)
		if err != nil {
			return func() {}, err
		}
		netUsed := stats.TotalUsed + stats.TrashSize + stats.VersionsSize + reserved - reclaimedBytes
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
	return s.trackQuotaReservation(userID, size)
}

// ReserveUploadQuotaWithPending atomically verifies max upload size (against plaintext size)
// and user storage quota (against stored + in-flight reserved + pendingBytes + estimated
// encrypted size) and reserves the estimated encrypted bytes until the returned callback is
// invoked (P1-12).
func (s *FileService) ReserveUploadQuotaWithPending(userID uint, size int64, pendingBytes int64) (func(), error) {
	if size < 0 {
		return func() {}, fmt.Errorf("%w: negative file size", ErrInvalidInput)
	}
	if maxUpload := s.getMaxUploadSize(); maxUpload > 0 && size > maxUpload {
		return func() {}, fmt.Errorf("%w: max size is %d bytes", ErrFileTooLarge, maxUpload)
	}
	billedSize := estimatedBilledEncryptedSize(size)

	unlock, lockErr := s.lockUserQuota(userID)
	if lockErr != nil {
		return func() {}, lockErr
	}
	defer unlock()

	limit, err := s.getUserStorageLimitStrict(userID)
	if err != nil {
		return func() {}, fmt.Errorf("failed to check storage quota limit: %w", err)
	}
	if limit > 0 {
		stats, err := s.fileRepo.GetStorageStats(userID)
		if err != nil {
			return func() {}, fmt.Errorf("failed to check storage quota: %w", err)
		}
		if pendingBytes < 0 {
			pendingBytes = 0
		}
		reserved, err := s.getReservedQuota(userID)
		if err != nil {
			return func() {}, err
		}
		if stats.TotalUsed+stats.TrashSize+stats.VersionsSize+reserved+pendingBytes+billedSize > limit {
			return func() {}, ErrQuotaExceeded
		}
	}

	if billedSize == 0 {
		return func() {}, nil
	}
	return s.trackQuotaReservation(userID, billedSize)
}

// CheckUploadQuotaWithPending verifies whether adding the estimated billed encrypted size
// of a file (plus pendingBytes) fits within userID's storage quota under the per-user quota
// lock (SEC-12, P1-6). Max upload size continues to be checked against plaintext size.
func (s *FileService) CheckUploadQuotaWithPending(userID uint, size int64, pendingBytes int64) error {
	if size < 0 {
		return fmt.Errorf("%w: negative file size", ErrInvalidInput)
	}
	if maxUpload := s.getMaxUploadSize(); maxUpload > 0 && size > maxUpload {
		return fmt.Errorf("%w: max size is %d bytes", ErrFileTooLarge, maxUpload)
	}
	billedSize := estimatedBilledEncryptedSize(size)

	unlock, lockErr := s.lockUserQuota(userID)
	if lockErr != nil {
		return lockErr
	}
	defer unlock()

	limit, err := s.getUserStorageLimitStrict(userID)
	if err != nil {
		return fmt.Errorf("failed to check storage quota limit: %w", err)
	}
	if limit > 0 {
		stats, err := s.fileRepo.GetStorageStats(userID)
		if err != nil {
			return fmt.Errorf("failed to check storage quota: %w", err)
		}
		if pendingBytes < 0 {
			pendingBytes = 0
		}
		reserved, err := s.getReservedQuota(userID)
		if err != nil {
			return err
		}
		if stats.TotalUsed+stats.TrashSize+stats.VersionsSize+reserved+pendingBytes+billedSize > limit {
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

func (s *FileService) getUserStorageLimitStrict(userID uint) (int64, error) {
	if s.quotaProvider == nil {
		return 0, nil
	}
	if sp, ok := s.quotaProvider.(strictQuotaProvider); ok {
		return sp.GetUserStorageLimitWithError(userID)
	}
	return s.quotaProvider.GetUserStorageLimit(userID), nil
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

// IsVersioningEnabled reports whether copy-on-write file versioning is currently active.
func (s *FileService) IsVersioningEnabled() bool {
	return s.getVersionRepo() != nil && s.getMaxVersionsPerFile() > 0
}

// WaitBackgroundTasks blocks until all tracked asynchronous FileService goroutines
// (such as background thumbnail generation) AND ThumbnailService in-flight singleflight
// generation goroutines exit or ctx expires (P1-3).
func (s *FileService) WaitBackgroundTasks(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		s.bgWG.Wait()
		close(done)
	}()
	if ctx == nil {
		<-done
	} else {
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if s.thumbnailService != nil {
		return s.thumbnailService.WaitBackgroundTasks(ctx)
	}
	return nil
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

// persistThumbnailIfCurrent writes thumbKey to the file record ONLY if the file's
// object_key still matches expectedObjectKey (P1-2). If the file was overwritten or
// deleted concurrently (or the DB write fails), the orphaned thumbKey is removed
// from object storage immediately so stale async thumbnails can never overwrite a
// newer version's thumbnail_key or leak unreferenced objects.
func (s *FileService) persistThumbnailIfCurrent(ctx context.Context, fileID uuid.UUID, expectedObjectKey, thumbKey string) (bool, error) {
	cleanupOrphan := func() {
		if thumbKey == "" {
			return
		}
		delCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		s.deleteStorageKeys(delCtx, []string{thumbKey})
	}

	repo := s.repoFor(ctx)
	if guarded, ok := repo.(guardedThumbnailUpdater); ok && expectedObjectKey != "" {
		matched, err := guarded.UpdateThumbnailIfObjectKeyMatches(fileID, expectedObjectKey, thumbKey)
		if err != nil {
			cleanupOrphan()
			return false, err
		}
		if !matched {
			cleanupOrphan()
			return false, nil
		}
		return true, nil
	}

	if err := repo.UpdateThumbnail(fileID, thumbKey); err != nil {
		cleanupOrphan()
		return false, err
	}
	return true, nil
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
		matched, err := s.persistThumbnailIfCurrent(thumbCtx, file.ID, file.ObjectKey, thumbKey)
		if err != nil {
			log.Printf("Warning: failed to persist thumbnail metadata for file %s: %v", file.ID, err)
			return
		}
		if !matched {
			return
		}
		file.HasThumbnail = true
		file.ThumbnailKey = thumbKey
		return
	}

	s.triggerAsyncThumbnailGeneration(file)
}

func (s *FileService) triggerAsyncThumbnailGeneration(file *models.File) {
	if s.thumbnailService == nil || file == nil || file.IsE2EE || !s.thumbnailService.IsSupportedImageMime(file.MimeType) || file.Size <= 0 {
		return
	}
	parentCtx := s.baseContext()
	if parentCtx.Err() != nil {
		return
	}
	fileCopy := *file
	s.bgWG.Add(1)
	go func() {
		defer s.bgWG.Done()
		bgCtx, cancel := context.WithTimeout(parentCtx, 60*time.Second)
		defer cancel()
		thumbKey, err := s.thumbnailService.GenerateForFile(bgCtx, &fileCopy)
		if err != nil {
			if !errors.Is(err, context.Canceled) {
				log.Printf("Warning: async thumbnail generation failed for file %s: %v", fileCopy.ID, err)
			}
			return
		}
		if _, err := s.persistThumbnailIfCurrent(bgCtx, fileCopy.ID, fileCopy.ObjectKey, thumbKey); err != nil {
			log.Printf("Warning: failed to persist async thumbnail metadata for file %s: %v", fileCopy.ID, err)
		}
	}()
}

func (s *FileService) GetFile(fileID uuid.UUID, userID uint) (*models.File, error) {
	return s.GetFileContext(context.Background(), fileID, userID)
}

func (s *FileService) GetFileContext(ctx context.Context, fileID uuid.UUID, userID uint) (*models.File, error) {
	file, err := s.repoFor(ctx).FindByID(fileID)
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

// GetUserFilesPaginatedContext returns a deterministically ordered page of active files
// owned by userID (virtual_path ASC, original_name ASC, id ASC) enriched with starred status,
// along with the total active file count.
func (s *FileService) GetUserFilesPaginatedContext(ctx context.Context, userID uint, limit, offset int) ([]models.File, int64, error) {
	if limit < 1 || limit > MaxUserFilesPageLimit {
		return nil, 0, fmt.Errorf("%w: limit must be between 1 and %d", ErrInvalidInput, MaxUserFilesPageLimit)
	}
	if offset < 0 {
		return nil, 0, fmt.Errorf("%w: offset must be >= 0", ErrInvalidInput)
	}

	repo := s.repoFor(ctx)
	var (
		files []models.File
		total int64
		err   error
	)
	if pager, ok := repo.(paginatedFileRepo); ok {
		files, total, err = pager.FindByUserIDPaginated(userID, limit, offset)
		if err != nil {
			return nil, 0, err
		}
	} else {
		all, findErr := repo.FindByUserID(userID)
		if findErr != nil {
			return nil, 0, findErr
		}
		sort.Slice(all, func(i, j int) bool {
			if all[i].VirtualPath != all[j].VirtualPath {
				return all[i].VirtualPath < all[j].VirtualPath
			}
			if all[i].OriginalName != all[j].OriginalName {
				return all[i].OriginalName < all[j].OriginalName
			}
			return all[i].ID.String() < all[j].ID.String()
		})
		total = int64(len(all))
		if offset >= len(all) {
			files = []models.File{}
		} else {
			end := offset + limit
			if end > len(all) {
				end = len(all)
			}
			files = all[offset:end]
		}
	}

	files, err = s.EnrichFilesWithStarredContext(ctx, files, userID)
	if err != nil {
		return nil, 0, err
	}
	if files == nil {
		files = []models.File{}
	}
	return files, total, nil
}

// GetThumbnail decrypts and writes the thumbnail for fileID to dst, generating on demand
// if the image has not yet had a thumbnail persisted.
func (s *FileService) GetThumbnail(ctx context.Context, fileID uuid.UUID, userID uint, dst io.Writer) error {
	if s.thumbnailService == nil {
		return ErrThumbnailNotFound
	}
	file, err := s.GetFileContext(ctx, fileID, userID)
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
		matched, updateErr := s.persistThumbnailIfCurrent(ctx, file.ID, file.ObjectKey, thumbKey)
		if updateErr != nil {
			log.Printf("Warning: failed to persist on-demand thumbnail for file %s: %v", file.ID, updateErr)
			return ErrThumbnailNotFound
		}
		if !matched {
			// File was concurrently overwritten (or deleted); reload latest version once.
			reloaded, reloadErr := s.GetFileContext(ctx, fileID, userID)
			if reloadErr != nil {
				return reloadErr
			}
			if reloaded.IsE2EE {
				return ErrThumbnailNotFound
			}
			if reloaded.HasThumbnail && reloaded.ThumbnailKey != "" {
				return s.thumbnailService.GetThumbnail(ctx, reloaded, dst)
			}
			if !s.thumbnailService.IsSupportedImageMime(reloaded.MimeType) {
				return ErrThumbnailNotFound
			}
			retryKey, retryGenErr := s.thumbnailService.GenerateForFile(ctx, reloaded)
			if retryGenErr != nil {
				return ErrThumbnailNotFound
			}
			retryMatched, retryUpdateErr := s.persistThumbnailIfCurrent(ctx, reloaded.ID, reloaded.ObjectKey, retryKey)
			if retryUpdateErr != nil || !retryMatched {
				return ErrThumbnailNotFound
			}
			reloaded.HasThumbnail = true
			reloaded.ThumbnailKey = retryKey
			return s.thumbnailService.GetThumbnail(ctx, reloaded, dst)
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
	stats, err := s.repoFor(ctx).GetStorageStats(userID)
	if err != nil {
		return nil, err
	}

	limit, err := s.getUserStorageLimitStrict(userID)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve user storage quota: %w", err)
	}
	stats.Limit = limit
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
	repo := s.repoFor(ctx)
	files, err := repo.FindAllByUserIDUnscoped(userID)
	if err != nil {
		return fmt.Errorf("failed to list user files for cleanup: %w", err)
	}

	var allVersions []models.FileVersion
	if versionRepo := s.versionRepoFor(ctx); versionRepo != nil {
		for _, f := range files {
			if vers, verErr := versionRepo.FindByFileID(f.ID); verErr != nil {
				log.Printf("Warning: failed to list versions for user %d file %s: %v", userID, f.ID, verErr)
			} else if len(vers) > 0 {
				allVersions = append(allVersions, vers...)
			}
		}
	}

	if err := repo.DeleteAllByUserIDUnscoped(userID); err != nil {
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
	if atomicRepo, ok := s.repoFor(ctx).(atomicUserDataDeleter); ok {
		keys, err := atomicRepo.DeleteAllUserDataAndAccountUnscoped(userID)
		if err != nil {
			if errors.Is(err, repositories.ErrCannotDeleteLastAdmin) {
				return ErrCannotDeleteLastAdmin
			}
			return fmt.Errorf("failed to delete user data and account atomically: %w", err)
		}
		s.deleteStorageKeys(ctx, keys)
		return nil
	}
	return s.DeleteAllUserFilesPermanently(ctx, userID)
}
