package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	appcrypto "github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const (
	DefaultUploadChunkSize             int64 = 5 * 1024 * 1024  // 5 MiB
	MinUploadChunkSize                 int64 = 1 * 1024 * 1024  // 1 MiB
	MaxUploadChunkSize                 int64 = 20 * 1024 * 1024 // 20 MiB
	UploadSessionTTL                         = 24 * time.Hour
	MaxUploadChunks                          = 100_000
	MaxConcurrentUploadSessionsPerUser       = 16
	MaxMemUploadStoreEntries                 = 50_000
	defaultUploadLockTTL                     = 10 * time.Minute
	defaultUploadInitLockTTL                 = 15 * time.Second
	defaultUploadInitLockWait                = 3 * time.Second
	uploadChunkStoragePrefix                 = "_0x40/upload-chunks"
)

var (
	ErrUploadNotFound          = errors.New("upload session not found")
	ErrUploadInProgress        = errors.New("upload completion already in progress")
	ErrUploadIncomplete        = errors.New("upload is missing chunks or size mismatch")
	ErrUploadLockLost          = errors.New("upload completion lock lost")
	ErrChunkEncryptionRequired = errors.New("upload chunk encryption key is required for shared chunk storage")
)

type InitUploadRequest struct {
	Filename     string           `json:"filename" binding:"required"`
	Size         int64            `json:"size"`
	MimeType     string           `json:"mime_type"`
	VirtualPath  string           `json:"virtual_path"`
	FolderName   string           `json:"folder_name"`
	ChunkSize    int64            `json:"chunk_size"`
	SHA256       string           `json:"sha256,omitempty"`
	Precondition FilePrecondition `json:"-"`
}

type UploadSession struct {
	UploadID     string           `json:"upload_id"`
	UserID       uint             `json:"user_id"`
	Filename     string           `json:"filename"`
	Size         int64            `json:"size"`
	MimeType     string           `json:"mime_type"`
	VirtualPath  string           `json:"virtual_path"`
	FolderName   string           `json:"folder_name"`
	ChunkSize    int64            `json:"chunk_size"`
	TotalChunks  int              `json:"total_chunks"`
	Precondition FilePrecondition `json:"precondition,omitempty"`
	CreatedAt    time.Time        `json:"created_at"`
}

type UploadStatusResponse struct {
	UploadID       string       `json:"upload_id"`
	ChunkSize      int64        `json:"chunk_size"`
	TotalChunks    int          `json:"total_chunks"`
	UploadedChunks []int        `json:"uploaded_chunks"`
	Deduplicated   bool         `json:"deduplicated,omitempty"`
	File           *models.File `json:"file,omitempty"`
}

type ChunkUploadResponse struct {
	ChunkIndex    int `json:"chunk_index"`
	UploadedCount int `json:"uploaded_count"`
	TotalChunks   int `json:"total_chunks"`
}

var (
	uploadLockReleaseScript = redis.NewScript(`
if redis.call("GET", KEYS[1]) == ARGV[1] then
	return redis.call("DEL", KEYS[1])
end
return 0
`)

	uploadLockRenewScript = redis.NewScript(`
if redis.call("GET", KEYS[1]) == ARGV[1] then
	return redis.call("PEXPIRE", KEYS[1], tonumber(ARGV[2]))
end
return 0
`)

	uploadPendingRestoreScript = redis.NewScript(`
if redis.call("EXISTS", KEYS[1]) == 1 then
	redis.call("HSET", KEYS[2], ARGV[1], ARGV[2])
	return 1
end
return 0
`)
)

type memUploadSession struct {
	userID    uint
	size      int64
	payload   []byte
	chunks    map[int]struct{}
	expiresAt time.Time
}

type memUploadLock struct {
	token     string
	expiresAt time.Time
}

type memUploadStore struct {
	mu       sync.Mutex
	sessions map[string]*memUploadSession
	locks    map[string]memUploadLock
}

func newMemUploadStore() *memUploadStore {
	return &memUploadStore{
		sessions: make(map[string]*memUploadSession),
		locks:    make(map[string]memUploadLock),
	}
}

func (m *memUploadStore) gcLocked(now time.Time) {
	for id, sess := range m.sessions {
		if !now.Before(sess.expiresAt) {
			delete(m.sessions, id)
		}
	}
	for id, lk := range m.locks {
		if !now.Before(lk.expiresAt) {
			delete(m.locks, id)
		}
	}
}

func (m *memUploadStore) userPendingStats(userID uint) (int, int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.gcLocked(time.Now())
	var (
		count int
		bytes int64
	)
	for _, sess := range m.sessions {
		if sess.userID == userID {
			count++
			if sess.size > 0 {
				bytes += sess.size
			}
		}
	}
	return count, bytes
}

func (m *memUploadStore) setSession(uploadID string, userID uint, size int64, payload []byte, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	m.gcLocked(now)
	if _, exists := m.sessions[uploadID]; !exists && len(m.sessions) >= MaxMemUploadStoreEntries {
		return fmt.Errorf("%w: upload session capacity reached", ErrInvalidInput)
	}
	cp := make([]byte, len(payload))
	copy(cp, payload)
	m.sessions[uploadID] = &memUploadSession{
		userID:    userID,
		size:      size,
		payload:   cp,
		chunks:    make(map[int]struct{}),
		expiresAt: now.Add(ttl),
	}
	return nil
}

func (m *memUploadStore) getSession(uploadID string) ([]byte, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessions[uploadID]
	if !ok {
		return nil, false
	}
	if !time.Now().Before(sess.expiresAt) {
		delete(m.sessions, uploadID)
		return nil, false
	}
	cp := make([]byte, len(sess.payload))
	copy(cp, sess.payload)
	return cp, true
}

func (m *memUploadStore) addChunk(uploadID string, chunkIndex int, ttl time.Duration) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessions[uploadID]
	if !ok {
		return 0
	}
	sess.chunks[chunkIndex] = struct{}{}
	sess.expiresAt = time.Now().Add(ttl)
	return len(sess.chunks)
}

func (m *memUploadStore) getChunks(uploadID string) []int {
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessions[uploadID]
	if !ok || !time.Now().Before(sess.expiresAt) {
		return []int{}
	}
	out := make([]int, 0, len(sess.chunks))
	for idx := range sess.chunks {
		out = append(out, idx)
	}
	sort.Ints(out)
	return out
}

func (m *memUploadStore) acquireLock(uploadID string, ttl time.Duration) bool {
	return m.acquireLockWithToken(uploadID, "default", ttl)
}

func (m *memUploadStore) acquireLockWithToken(uploadID, token string, ttl time.Duration) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if lk, ok := m.locks[uploadID]; ok && now.Before(lk.expiresAt) {
		return false
	}
	m.locks[uploadID] = memUploadLock{
		token:     token,
		expiresAt: now.Add(ttl),
	}
	return true
}

func (m *memUploadStore) isLocked(uploadID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	lk, ok := m.locks[uploadID]
	if !ok {
		return false
	}
	if !time.Now().Before(lk.expiresAt) {
		delete(m.locks, uploadID)
		return false
	}
	return true
}

func (m *memUploadStore) releaseLock(uploadID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.locks, uploadID)
}

func (m *memUploadStore) releaseLockWithToken(uploadID, token string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	lk, ok := m.locks[uploadID]
	if !ok || lk.token != token {
		return false
	}
	delete(m.locks, uploadID)
	return true
}

func (m *memUploadStore) renewLockWithToken(uploadID, token string, ttl time.Duration) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	lk, ok := m.locks[uploadID]
	if !ok || lk.token != token || !time.Now().Before(lk.expiresAt) {
		return false
	}
	lk.expiresAt = time.Now().Add(ttl)
	m.locks[uploadID] = lk
	return true
}

func (m *memUploadStore) isLockedWithToken(uploadID, token string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	lk, ok := m.locks[uploadID]
	if !ok || lk.token != token || !time.Now().Before(lk.expiresAt) {
		return false
	}
	return true
}

func (m *memUploadStore) setSessionPendingSize(uploadID string, size int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessions[uploadID]
	if !ok || !time.Now().Before(sess.expiresAt) {
		return false
	}
	sess.size = size
	return true
}

func (m *memUploadStore) deleteSession(uploadID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, uploadID)
}

type UploadService struct {
	redis           *redis.Client
	memStore        *memUploadStore
	fileService     *FileService
	quotaProvider   QuotaProvider
	tempUploadDir   string
	lockTTL         time.Duration
	initLockWait    time.Duration
	chunkStorage    storage.Backend
	chunkStagingKey []byte

	userInitMu    sync.Mutex
	userInitLocks map[uint]*fileLockEntry
}

// ensurePrivateTempUploadDir validates that dir is a real directory (not a symlink or
// non-directory), owned by the effective UID, and restricted to owner-only permissions (0700).
// Checks os.Lstat both before and after os.MkdirAll and after any os.Chmod tightening.
func ensurePrivateTempUploadDir(dir string) error {
	cleanDir := filepath.Clean(dir)
	if cleanDir == "" || cleanDir == "." {
		return errors.New("temp upload dir is empty")
	}

	if info, err := os.Lstat(cleanDir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("temp upload dir %q must not be a symlink", cleanDir)
		}
		if !info.IsDir() {
			return fmt.Errorf("temp upload dir %q exists and is not a directory", cleanDir)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("failed to stat temp upload dir %q: %w", cleanDir, err)
	}

	if err := os.MkdirAll(cleanDir, 0700); err != nil {
		return fmt.Errorf("failed to create temp upload dir %q: %w", cleanDir, err)
	}

	verifyDir := func() (os.FileInfo, error) {
		info, err := os.Lstat(cleanDir)
		if err != nil {
			return nil, fmt.Errorf("failed to verify temp upload dir %q: %w", cleanDir, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("temp upload dir %q must not be a symlink", cleanDir)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("temp upload dir %q is not a directory", cleanDir)
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			euid := uint32(os.Geteuid())
			if st.Uid != euid {
				return nil, fmt.Errorf("temp upload dir %q is owned by uid %d, expected %d", cleanDir, st.Uid, euid)
			}
		}
		return info, nil
	}

	info, err := verifyDir()
	if err != nil {
		return err
	}

	if info.Mode().Perm()&0077 != 0 {
		if err := os.Chmod(cleanDir, 0700); err != nil {
			return fmt.Errorf("failed to tighten permissions on temp upload dir %q: %w", cleanDir, err)
		}
		info, err = verifyDir()
		if err != nil {
			return err
		}
		if info.Mode().Perm()&0077 != 0 {
			return fmt.Errorf("temp upload dir %q permissions %04o remain overly permissive", cleanDir, info.Mode().Perm())
		}
	}
	return nil
}

func NewUploadService(
	redisClient *redis.Client,
	fileService *FileService,
	quotaProvider QuotaProvider,
	tempUploadDir string,
) (*UploadService, error) {
	if fileService == nil {
		return nil, errors.New("upload service: file service is nil")
	}
	tempUploadDir = strings.TrimSpace(tempUploadDir)
	if tempUploadDir == "" {
		tempUploadDir = filepath.Join(os.TempDir(), fmt.Sprintf("0x40-uploads-%d", os.Getuid()))
	}
	tempUploadDir = filepath.Clean(tempUploadDir)
	if err := ensurePrivateTempUploadDir(tempUploadDir); err != nil {
		return nil, fmt.Errorf("upload service: %w", err)
	}

	var mem *memUploadStore
	if redisClient == nil {
		mem = newMemUploadStore()
	}

	return &UploadService{
		redis:         redisClient,
		memStore:      mem,
		fileService:   fileService,
		quotaProvider: quotaProvider,
		tempUploadDir: tempUploadDir,
		lockTTL:       defaultUploadLockTTL,
		initLockWait:  defaultUploadInitLockWait,
	}, nil
}

// SetCompletionLockTTL overrides the completion lock lease duration (used for tuning or testing).
func (s *UploadService) SetCompletionLockTTL(ttl time.Duration) {
	if ttl <= 0 {
		return
	}
	s.userInitMu.Lock()
	s.lockTTL = ttl
	s.userInitMu.Unlock()
}

func (s *UploadService) completionLockTTL() time.Duration {
	s.userInitMu.Lock()
	ttl := s.lockTTL
	s.userInitMu.Unlock()
	if ttl > 0 {
		return ttl
	}
	return defaultUploadLockTTL
}

// SetInitLockWait overrides the distributed upload-init lock acquisition wait timeout (used for tuning or testing).
func (s *UploadService) SetInitLockWait(d time.Duration) {
	if d <= 0 {
		return
	}
	s.userInitMu.Lock()
	s.initLockWait = d
	s.userInitMu.Unlock()
}

func (s *UploadService) getInitLockWait() time.Duration {
	s.userInitMu.Lock()
	wait := s.initLockWait
	s.userInitMu.Unlock()
	if wait > 0 {
		return wait
	}
	return defaultUploadInitLockWait
}

// SetChunkStorage configures an optional shared storage.Backend (e.g. S3) for staging
// resumable upload chunks under _0x40/upload-chunks/<uploadID>/<index> across replicas.
// Passing nil restores the fast local tempUploadDir default for single-node deployments.
// When a non-nil backend is set, SetChunkEncryptionMasterKey must also be configured or
// chunk staging fails closed with ErrChunkEncryptionRequired.
func (s *UploadService) SetChunkStorage(backend storage.Backend) {
	s.userInitMu.Lock()
	s.chunkStorage = backend
	s.userInitMu.Unlock()
}

func (s *UploadService) getChunkStorage() storage.Backend {
	s.userInitMu.Lock()
	b := s.chunkStorage
	s.userInitMu.Unlock()
	return b
}

// SetChunkEncryptionMasterKey derives the 32-byte HKDF-SHA256 staging key
// (crypto.PurposeUploadChunkStaging) used to encrypt every resumable upload chunk before
// writing it to shared chunkStorage (e.g. S3) and decrypt it on the fly during CompleteUpload.
func (s *UploadService) SetChunkEncryptionMasterKey(masterKey []byte) error {
	derived, err := appcrypto.DeriveSubkey(masterKey, appcrypto.PurposeUploadChunkStaging)
	if err != nil {
		s.userInitMu.Lock()
		if len(s.chunkStagingKey) > 0 {
			clear(s.chunkStagingKey)
		}
		s.chunkStagingKey = nil
		s.userInitMu.Unlock()
		return err
	}
	s.userInitMu.Lock()
	if len(s.chunkStagingKey) > 0 {
		clear(s.chunkStagingKey)
	}
	s.chunkStagingKey = derived
	s.userInitMu.Unlock()
	return nil
}

func (s *UploadService) getChunkStagingKey() ([]byte, bool) {
	s.userInitMu.Lock()
	defer s.userInitMu.Unlock()
	if len(s.chunkStagingKey) != 32 {
		return nil, false
	}
	cp := make([]byte, len(s.chunkStagingKey))
	copy(cp, s.chunkStagingKey)
	return cp, true
}

func uploadSessionKey(uploadID string) string  { return "upload:session:" + uploadID }
func uploadChunksKey(uploadID string) string   { return "upload:chunks:" + uploadID }
func uploadLockKey(uploadID string) string     { return "upload:lock:" + uploadID }
func uploadUserSessionsKey(userID uint) string { return fmt.Sprintf("upload:user_sessions:%d", userID) }
func uploadInitLockKey(userID uint) string     { return fmt.Sprintf("upload:init_lock:%d", userID) }

func uploadChunkObjectKey(uploadID string, chunkIndex int) string {
	return fmt.Sprintf("%s/%s/%d", uploadChunkStoragePrefix, uploadID, chunkIndex)
}

func uploadChunkObjectPrefix(uploadID string) string {
	return fmt.Sprintf("%s/%s/", uploadChunkStoragePrefix, uploadID)
}

func (s *UploadService) chunkStoragePrefix(uploadID string) string {
	return uploadChunkObjectPrefix(uploadID)
}

func expectedUploadChunkSize(session *UploadSession, chunkIndex int) int64 {
	if session.Size == 0 {
		return 0
	}
	if chunkIndex < session.TotalChunks-1 {
		return session.ChunkSize
	}
	return session.Size - int64(chunkIndex)*session.ChunkSize
}

func (s *UploadService) lockUserInit(ctx context.Context, userID uint) (func(), error) {
	s.userInitMu.Lock()
	if s.userInitLocks == nil {
		s.userInitLocks = make(map[uint]*fileLockEntry)
	}
	entry, ok := s.userInitLocks[userID]
	if !ok {
		entry = &fileLockEntry{}
		s.userInitLocks[userID] = entry
	}
	entry.refs++
	s.userInitMu.Unlock()

	entry.mu.Lock()
	releaseLocal := func() {
		entry.mu.Unlock()
		s.userInitMu.Lock()
		entry.refs--
		if entry.refs == 0 && s.userInitLocks[userID] == entry {
			delete(s.userInitLocks, userID)
		}
		s.userInitMu.Unlock()
	}

	var (
		lockKey     string
		lockToken   string
		redisLocked bool
	)
	if s.redis != nil {
		lockKey = uploadInitLockKey(userID)
		lockToken = uuid.NewString()
		deadline := time.Now().Add(s.getInitLockWait())
		parentCtx := ctx
		if parentCtx == nil {
			parentCtx = context.Background()
		}
		for {
			if ctx != nil && ctx.Err() != nil {
				releaseLocal()
				return nil, ctx.Err()
			}
			rCtx, rCancel := context.WithTimeout(parentCtx, 2*time.Second)
			acquired, err := s.redis.SetNX(rCtx, lockKey, lockToken, defaultUploadInitLockTTL).Result()
			rCancel()
			if err != nil {
				releaseLocal()
				if ctx != nil && ctx.Err() != nil {
					return nil, ctx.Err()
				}
				log.Printf("Warning: distributed upload init lock unavailable for user %d (failing closed): %v", userID, err)
				return nil, fmt.Errorf("%w: distributed upload init lock unavailable", ErrQuotaBusy)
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
		if redisLocked && s.redis != nil {
			rCtx, rCancel := context.WithTimeout(context.Background(), 2*time.Second)
			_, _ = uploadLockReleaseScript.Run(rCtx, s.redis, []string{lockKey}, lockToken).Result()
			rCancel()
		}
		releaseLocal()
	}, nil
}

func (s *UploadService) getUserPendingUploads(ctx context.Context, userID uint) (int, int64, error) {
	if s.redis == nil {
		cnt, pending := s.memStore.userPendingStats(userID)
		return cnt, pending, nil
	}

	hashKey := uploadUserSessionsKey(userID)
	entries, err := s.redis.HGetAll(ctx, hashKey).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return 0, 0, nil
		}
		return 0, 0, fmt.Errorf("failed to inspect active upload sessions: %w", err)
	}
	if len(entries) == 0 {
		return 0, 0, nil
	}

	ids := make([]string, 0, len(entries))
	pipe := s.redis.Pipeline()
	existsCmds := make([]*redis.IntCmd, 0, len(entries))
	for id := range entries {
		ids = append(ids, id)
		existsCmds = append(existsCmds, pipe.Exists(ctx, uploadSessionKey(id)))
	}
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, redis.Nil) {
		return 0, 0, fmt.Errorf("failed to verify active upload sessions: %w", err)
	}

	var (
		activeCount  int
		pendingBytes int64
		staleIDs     []string
	)
	for i, id := range ids {
		if existsCmds[i].Val() == 0 {
			staleIDs = append(staleIDs, id)
			continue
		}
		activeCount++
		if sz, parseErr := strconv.ParseInt(entries[id], 10, 64); parseErr == nil && sz > 0 {
			pendingBytes += sz
		}
	}
	if len(staleIDs) > 0 {
		_ = s.redis.HDel(ctx, hashKey, staleIDs...).Err()
	}
	return activeCount, pendingBytes, nil
}

func (s *UploadService) isUploadLocked(ctx context.Context, uploadID string) (bool, error) {
	if s.redis != nil {
		n, err := s.redis.Exists(ctx, uploadLockKey(uploadID)).Result()
		if err != nil {
			return false, fmt.Errorf("failed to check upload completion lock: %w", err)
		}
		return n > 0, nil
	}
	return s.memStore.isLocked(uploadID), nil
}

func (s *UploadService) sessionDir(uploadID string) string {
	return filepath.Join(s.tempUploadDir, uploadID)
}

func (s *UploadService) validateUploadID(uploadID string) error {
	if _, err := uuid.Parse(uploadID); err != nil {
		return fmt.Errorf("%w: invalid upload_id", ErrInvalidInput)
	}
	return nil
}

func (s *UploadService) loadSession(ctx context.Context, userID uint, uploadID string) (*UploadSession, error) {
	if err := s.validateUploadID(uploadID); err != nil {
		return nil, err
	}

	var (
		raw []byte
		err error
	)
	if s.redis != nil {
		raw, err = s.redis.Get(ctx, uploadSessionKey(uploadID)).Bytes()
		if err != nil {
			if errors.Is(err, redis.Nil) {
				return nil, ErrUploadNotFound
			}
			return nil, fmt.Errorf("failed to load upload session: %w", err)
		}
	} else {
		var ok bool
		raw, ok = s.memStore.getSession(uploadID)
		if !ok {
			return nil, ErrUploadNotFound
		}
	}

	var session UploadSession
	if err := json.Unmarshal(raw, &session); err != nil {
		return nil, fmt.Errorf("failed to decode upload session: %w", err)
	}

	if session.UserID != userID {
		return nil, ErrAccessDenied
	}

	return &session, nil
}

// InitUpload creates a new resumable chunked upload session in Redis (or in-memory store) and prepares its temp directory.
func (s *UploadService) InitUpload(ctx context.Context, userID uint, req InitUploadRequest) (*UploadStatusResponse, error) {
	cleanName, err := utils.SanitizeFilename(req.Filename)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	cleanPath, err := utils.SanitizePath(req.VirtualPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	cleanPath = normalizeDirPath(cleanPath)

	if s.fileService != nil {
		if err := s.fileService.ValidateRegularFilePath(ctx, userID, cleanPath, cleanName); err != nil {
			return nil, err
		}
	}

	if !req.Precondition.IsZero() {
		if err := s.fileService.CheckUploadPrecondition(ctx, userID, cleanPath, cleanName, req.Precondition); err != nil {
			return nil, err
		}
	}

	// P1-12: Reserve quota atomically under lockUserInit, then RELEASE lockUserInit before
	// performing potentially multi-GB server-side SHA-256 CoW deduplication so other
	// concurrent InitUpload requests for the same user are never blocked.
	if req.SHA256 != "" && req.Size > 0 {
		unlockInit, lockErr := s.lockUserInit(ctx, userID)
		if lockErr != nil {
			return nil, lockErr
		}
		_, pendingBytes, err := s.getUserPendingUploads(ctx, userID)
		if err != nil {
			unlockInit()
			return nil, err
		}
		releaseQuota, err := s.fileService.ReserveUploadQuotaWithPending(userID, req.Size, pendingBytes)
		unlockInit()
		if err != nil {
			return nil, err
		}

		dedupFile, matched, dedupErr := s.fileService.DeduplicateUploadBySHA256WithOptions(
			ctx,
			userID,
			req.SHA256,
			req.Size,
			cleanName,
			req.MimeType,
			cleanPath,
			req.FolderName,
			StoreOptions{
				CreateVersionOnOverwrite: true,
				SkipQuotaReservation:     true,
				Precondition:             req.Precondition,
			},
		)
		releaseQuota()
		if dedupErr != nil {
			return nil, dedupErr
		}
		if matched && dedupFile != nil {
			return &UploadStatusResponse{
				UploadedChunks: []int{},
				Deduplicated:   true,
				File:           dedupFile,
			}, nil
		}
	}

	unlockUser, lockErr := s.lockUserInit(ctx, userID)
	if lockErr != nil {
		return nil, lockErr
	}
	defer unlockUser()

	activeSessions, pendingBytes, err := s.getUserPendingUploads(ctx, userID)
	if err != nil {
		return nil, err
	}
	if err := s.fileService.CheckUploadQuotaWithPending(userID, req.Size, pendingBytes); err != nil {
		return nil, err
	}

	if activeSessions >= MaxConcurrentUploadSessionsPerUser {
		return nil, fmt.Errorf("%w: maximum concurrent upload sessions (%d) reached", ErrInvalidInput, MaxConcurrentUploadSessionsPerUser)
	}

	chunkSize := req.ChunkSize
	if chunkSize <= 0 {
		chunkSize = DefaultUploadChunkSize
	}
	if chunkSize < MinUploadChunkSize {
		chunkSize = MinUploadChunkSize
	}
	if chunkSize > MaxUploadChunkSize {
		chunkSize = MaxUploadChunkSize
	}

	totalChunks := 1
	if req.Size > 0 {
		totalChunks = int((req.Size + chunkSize - 1) / chunkSize)
	}
	if totalChunks > MaxUploadChunks {
		return nil, fmt.Errorf("%w: too many chunks (%d)", ErrInvalidInput, totalChunks)
	}

	uploadID := uuid.New().String()
	session := UploadSession{
		UploadID:     uploadID,
		UserID:       userID,
		Filename:     cleanName,
		Size:         req.Size,
		MimeType:     req.MimeType,
		VirtualPath:  cleanPath,
		FolderName:   req.FolderName,
		ChunkSize:    chunkSize,
		TotalChunks:  totalChunks,
		Precondition: req.Precondition,
		CreatedAt:    time.Now().UTC(),
	}

	cs := s.getChunkStorage()
	dir := s.sessionDir(uploadID)
	if cs == nil {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, fmt.Errorf("failed to create upload session directory: %w", err)
		}
	}

	payload, err := json.Marshal(session)
	if err != nil {
		if cs == nil {
			_ = os.RemoveAll(dir)
		}
		return nil, fmt.Errorf("failed to serialize upload session: %w", err)
	}

	billedPendingBytes := estimatedBilledEncryptedSize(req.Size)
	if s.redis != nil {
		pipe := s.redis.Pipeline()
		pipe.Set(ctx, uploadSessionKey(uploadID), payload, UploadSessionTTL)
		pipe.HSet(ctx, uploadUserSessionsKey(userID), uploadID, strconv.FormatInt(billedPendingBytes, 10))
		pipe.Expire(ctx, uploadUserSessionsKey(userID), UploadSessionTTL)
		if _, err := pipe.Exec(ctx); err != nil {
			if cs == nil {
				_ = os.RemoveAll(dir)
			}
			return nil, fmt.Errorf("failed to persist upload session: %w", err)
		}
	} else {
		if err := s.memStore.setSession(uploadID, userID, billedPendingBytes, payload, UploadSessionTTL); err != nil {
			if cs == nil {
				_ = os.RemoveAll(dir)
			}
			return nil, err
		}
	}

	return &UploadStatusResponse{
		UploadID:       uploadID,
		ChunkSize:      chunkSize,
		TotalChunks:    totalChunks,
		UploadedChunks: []int{},
	}, nil
}

// UploadChunk validates ownership, completion lock, index bounds, and size limit,
// then atomically writes the chunk to local temp storage or shared chunkStorage (SEC-40).
func (s *UploadService) UploadChunk(ctx context.Context, userID uint, uploadID string, chunkIndex int, body io.Reader) (*ChunkUploadResponse, error) {
	session, err := s.loadSession(ctx, userID, uploadID)
	if err != nil {
		return nil, err
	}

	locked, err := s.isUploadLocked(ctx, uploadID)
	if err != nil {
		return nil, err
	}
	if locked {
		return nil, ErrUploadInProgress
	}

	if chunkIndex < 0 || chunkIndex >= session.TotalChunks {
		return nil, fmt.Errorf("%w: chunk index %d out of range [0, %d)", ErrInvalidInput, chunkIndex, session.TotalChunks)
	}

	var maxAllowed int64
	if session.Size == 0 {
		maxAllowed = 0
	} else if chunkIndex < session.TotalChunks-1 {
		maxAllowed = session.ChunkSize
	} else {
		maxAllowed = session.Size - int64(chunkIndex)*session.ChunkSize
	}

	cs := s.getChunkStorage()
	var stagingKey []byte
	if cs != nil {
		var ok bool
		stagingKey, ok = s.getChunkStagingKey()
		if !ok {
			return nil, ErrChunkEncryptionRequired
		}
		defer clear(stagingKey)
	}
	stageDir := s.tempUploadDir
	var finalPath string
	if cs == nil {
		dir := s.sessionDir(uploadID)
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, fmt.Errorf("failed to ensure upload directory: %w", err)
		}
		stageDir = dir
		finalPath = filepath.Join(dir, fmt.Sprintf("chunk_%d", chunkIndex))
	} else if err := os.MkdirAll(stageDir, 0700); err != nil {
		return nil, fmt.Errorf("failed to ensure upload temp directory: %w", err)
	}

	f, err := os.CreateTemp(stageDir, fmt.Sprintf("chunk_%d-*.part", chunkIndex))
	if err != nil {
		return nil, fmt.Errorf("failed to create chunk file: %w", err)
	}
	partPath := f.Name()
	_ = f.Chmod(0600)

	var written int64
	if body != nil {
		written, err = io.Copy(f, io.LimitReader(body, maxAllowed+1))
	}
	if err != nil {
		_ = f.Close()
		_ = os.Remove(partPath)
		return nil, fmt.Errorf("failed to write chunk %d: %w", chunkIndex, err)
	}

	if written > maxAllowed {
		_ = f.Close()
		_ = os.Remove(partPath)
		return nil, fmt.Errorf("%w: chunk %d exceeds allowed size %d bytes", ErrInvalidInput, chunkIndex, maxAllowed)
	}

	// Re-verify completion has not started before committing chunk (SEC-40).
	locked, err = s.isUploadLocked(ctx, uploadID)
	if err != nil {
		_ = f.Close()
		_ = os.Remove(partPath)
		return nil, err
	}
	if locked {
		_ = f.Close()
		_ = os.Remove(partPath)
		return nil, ErrUploadInProgress
	}

	if cs != nil {
		if _, seekErr := f.Seek(0, io.SeekStart); seekErr != nil {
			_ = f.Close()
			_ = os.Remove(partPath)
			return nil, fmt.Errorf("failed to rewind chunk %d: %w", chunkIndex, seekErr)
		}
		objKey := uploadChunkObjectKey(uploadID, chunkIndex)
		encSize := appcrypto.EncryptedSize(written, appcrypto.DefaultChunkSize)
		pr, pw := io.Pipe()
		encErrCh := make(chan error, 1)
		go func() {
			_, _, encErr := appcrypto.EncryptStream(stagingKey, objKey, written, f, pw)
			_ = pw.CloseWithError(encErr)
			encErrCh <- encErr
		}()
		putErr := cs.Put(ctx, objKey, pr, encSize)
		_ = pr.Close()
		encErr := <-encErrCh
		_ = f.Close()
		_ = os.Remove(partPath)
		if putErr != nil {
			return nil, fmt.Errorf("failed to stage chunk %d in shared storage: %w", chunkIndex, putErr)
		}
		if encErr != nil {
			_ = cs.Delete(context.Background(), objKey)
			return nil, fmt.Errorf("failed to encrypt staged chunk %d: %w", chunkIndex, encErr)
		}
	} else {
		if closeErr := f.Close(); closeErr != nil {
			_ = os.Remove(partPath)
			return nil, fmt.Errorf("failed to close chunk %d: %w", chunkIndex, closeErr)
		}
		if err := os.Rename(partPath, finalPath); err != nil {
			_ = os.Remove(partPath)
			return nil, fmt.Errorf("failed to finalize chunk %d: %w", chunkIndex, err)
		}
	}

	var uploadedCount int
	if s.redis != nil {
		chunksKey := uploadChunksKey(uploadID)
		pipe := s.redis.Pipeline()
		pipe.SAdd(ctx, chunksKey, chunkIndex)
		pipe.Expire(ctx, chunksKey, UploadSessionTTL)
		pipe.Expire(ctx, uploadSessionKey(uploadID), UploadSessionTTL)
		pipe.Expire(ctx, uploadUserSessionsKey(userID), UploadSessionTTL)
		countCmd := pipe.SCard(ctx, chunksKey)
		if _, err := pipe.Exec(ctx); err != nil {
			return nil, fmt.Errorf("failed to record chunk %d in redis: %w", chunkIndex, err)
		}
		uploadedCount = int(countCmd.Val())
	} else {
		uploadedCount = s.memStore.addChunk(uploadID, chunkIndex, UploadSessionTTL)
	}

	return &ChunkUploadResponse{
		ChunkIndex:    chunkIndex,
		UploadedCount: uploadedCount,
		TotalChunks:   session.TotalChunks,
	}, nil
}

// GetUploadStatus returns current chunked upload progress for resumable uploads.
func (s *UploadService) GetUploadStatus(ctx context.Context, userID uint, uploadID string) (*UploadStatusResponse, error) {
	session, err := s.loadSession(ctx, userID, uploadID)
	if err != nil {
		return nil, err
	}

	var uploaded []int
	if s.redis != nil {
		members, err := s.redis.SMembers(ctx, uploadChunksKey(uploadID)).Result()
		if err != nil && !errors.Is(err, redis.Nil) {
			return nil, fmt.Errorf("failed to get uploaded chunks: %w", err)
		}

		uploaded = make([]int, 0, len(members))
		for _, m := range members {
			if idx, parseErr := strconv.Atoi(m); parseErr == nil {
				uploaded = append(uploaded, idx)
			}
		}
		sort.Ints(uploaded)
	} else {
		uploaded = s.memStore.getChunks(uploadID)
	}

	return &UploadStatusResponse{
		UploadID:       session.UploadID,
		ChunkSize:      session.ChunkSize,
		TotalChunks:    session.TotalChunks,
		UploadedChunks: uploaded,
	}, nil
}

func (s *UploadService) setSessionPendingBytes(ctx context.Context, userID uint, uploadID string, bytes int64) {
	if s.redis != nil {
		_ = s.redis.HSet(ctx, uploadUserSessionsKey(userID), uploadID, strconv.FormatInt(bytes, 10)).Err()
		return
	}
	if s.memStore != nil {
		s.memStore.setSessionPendingSize(uploadID, bytes)
	}
}

func (s *UploadService) restoreSessionPendingBytes(userID uint, uploadID string, bytes int64) {
	if s.redis != nil {
		rCtx, rCancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, _ = uploadPendingRestoreScript.Run(
			rCtx,
			s.redis,
			[]string{uploadSessionKey(uploadID), uploadUserSessionsKey(userID)},
			uploadID,
			strconv.FormatInt(bytes, 10),
		).Result()
		rCancel()
		return
	}
	if s.memStore != nil {
		s.memStore.setSessionPendingSize(uploadID, bytes)
	}
}

func (s *UploadService) verifyCompletionLock(lockKey, uploadID, lockToken string, lockTTL time.Duration) bool {
	if s.redis != nil {
		ttlMs := lockTTL.Milliseconds()
		if ttlMs < 1 {
			ttlMs = 1
		}
		rCtx, rCancel := context.WithTimeout(context.Background(), 2*time.Second)
		renewed, err := uploadLockRenewScript.Run(rCtx, s.redis, []string{lockKey}, lockToken, strconv.FormatInt(ttlMs, 10)).Int64()
		rCancel()
		return err == nil && renewed > 0
	}
	if s.memStore != nil {
		return s.memStore.isLockedWithToken(uploadID, lockToken)
	}
	return true
}

// CompleteUpload verifies all chunks and total byte size, streams encryption directly
// into storage.Backend using one file descriptor at a time, persists the file record,
// triggers thumbnail generation, and cleans up temporary chunks and session state.
func (s *UploadService) CompleteUpload(ctx context.Context, userID uint, uploadID string) (*models.File, error) {
	return s.CompleteUploadWithPrecondition(ctx, userID, uploadID, FilePrecondition{})
}

// CompleteUploadWithPrecondition is the optimistic-concurrency counterpart of CompleteUpload,
// enforcing precond (or the precondition persisted during InitUpload when precond is empty)
// atomically when committing the assembled file, returning ErrPreconditionFailed on mismatch.
func (s *UploadService) CompleteUploadWithPrecondition(
	ctx context.Context,
	userID uint,
	uploadID string,
	precond FilePrecondition,
) (*models.File, error) {
	session, err := s.loadSession(ctx, userID, uploadID)
	if err != nil {
		return nil, err
	}

	effPrecond := session.Precondition
	if !precond.IsZero() {
		effPrecond = precond
	}
	if effPrecond.Conflict {
		return nil, ErrPreconditionFailed
	}

	lockToken := uuid.NewString()
	lockTTL := s.completionLockTTL()
	lockKey := uploadLockKey(uploadID)
	acquireStart := time.Now()
	if s.redis != nil {
		locked, err := s.redis.SetNX(ctx, lockKey, lockToken, lockTTL).Result()
		if err != nil {
			return nil, fmt.Errorf("failed to acquire upload lock: %w", err)
		}
		if !locked {
			return nil, ErrUploadInProgress
		}
	} else {
		if !s.memStore.acquireLockWithToken(uploadID, lockToken, lockTTL) {
			return nil, ErrUploadInProgress
		}
	}

	// P1-1: Renew the completion lock every lockTTL/3 with a fencing-token check so
	// multi-GB encryption + S3 uploads exceeding 10 minutes never lose mutual exclusion.
	// Track conservative expiresAt (reqStart + lockTTL) and cancel workCtx via CancelCause
	// strictly before expiry whenever renewed == 0 or time.Until(expiresAt) <= hbInterval/2.
	workCtx, workCancel := context.WithCancelCause(ctx)
	defer workCancel(nil)

	var lockLost atomic.Bool
	isLockLost := func() bool {
		return lockLost.Load() || errors.Is(context.Cause(workCtx), ErrUploadLockLost)
	}

	hbCtx, hbCancel := context.WithCancel(context.Background())
	hbDone := make(chan struct{})
	hbInterval := lockTTL / 3
	if hbInterval < 10*time.Millisecond {
		hbInterval = 10 * time.Millisecond
	}
	preExpiryMargin := hbInterval / 2
	if preExpiryMargin < time.Millisecond {
		preExpiryMargin = time.Millisecond
	}
	ttlMs := lockTTL.Milliseconds()
	if ttlMs < 1 {
		ttlMs = 1
	}
	lockExpiresAt := acquireStart.Add(lockTTL)
	go func(expiresAt time.Time) {
		defer close(hbDone)
		cancelOnLoss := func(msg string) {
			if hbCtx.Err() != nil {
				return
			}
			log.Printf("%s", msg)
			lockLost.Store(true)
			workCancel(ErrUploadLockLost)
		}
		deadlineWait := time.Until(expiresAt) - preExpiryMargin
		if deadlineWait <= 0 {
			cancelOnLoss(fmt.Sprintf("Warning: upload completion lock expired before heartbeat start for %s; cancelling completion", uploadID))
			return
		}
		deadlineTimer := time.NewTimer(deadlineWait)
		defer deadlineTimer.Stop()
		ticker := time.NewTicker(hbInterval)
		defer ticker.Stop()
		ttlMsArg := strconv.FormatInt(ttlMs, 10)
		for {
			select {
			case <-hbCtx.Done():
				return
			case <-workCtx.Done():
				return
			case <-deadlineTimer.C:
				cancelOnLoss(fmt.Sprintf("Warning: upload completion lock approaching expiry for %s; cancelling completion", uploadID))
				return
			case <-ticker.C:
				if hbCtx.Err() != nil {
					return
				}
				rem := time.Until(expiresAt)
				if rem <= preExpiryMargin {
					cancelOnLoss(fmt.Sprintf("Warning: upload completion lock approaching expiry for %s; cancelling completion", uploadID))
					return
				}
				reqStart := time.Now()
				if s.redis != nil {
					callTimeout := 5 * time.Second
					if budget := rem - preExpiryMargin; budget < callTimeout {
						callTimeout = budget
					}
					if callTimeout < time.Millisecond {
						callTimeout = time.Millisecond
					}
					rCtx, rCancel := context.WithTimeout(hbCtx, callTimeout)
					renewed, renewErr := uploadLockRenewScript.Run(rCtx, s.redis, []string{lockKey}, lockToken, ttlMsArg).Int64()
					rCancel()
					if hbCtx.Err() != nil {
						return
					}
					if renewErr != nil {
						log.Printf("Warning: failed to renew upload completion lock for %s: %v", uploadID, renewErr)
						if time.Until(expiresAt) <= preExpiryMargin {
							cancelOnLoss(fmt.Sprintf("Warning: upload completion lock approaching expiry during Redis outage for %s; cancelling completion", uploadID))
							return
						}
						continue
					}
					if renewed == 0 {
						cancelOnLoss(fmt.Sprintf("Warning: upload completion lock lost for %s; cancelling completion", uploadID))
						return
					}
				} else if s.memStore != nil {
					if !s.memStore.renewLockWithToken(uploadID, lockToken, lockTTL) {
						cancelOnLoss(fmt.Sprintf("Warning: in-memory upload completion lock lost for %s; cancelling completion", uploadID))
						return
					}
				}
				expiresAt = reqStart.Add(lockTTL)
				nextWait := time.Until(expiresAt) - preExpiryMargin
				if nextWait <= 0 {
					cancelOnLoss(fmt.Sprintf("Warning: upload completion lock renewal exceeded lock lifetime for %s; cancelling completion", uploadID))
					return
				}
				deadlineTimer.Reset(nextWait)
			}
		}
	}(lockExpiresAt)

	var stopHBOnce sync.Once
	stopHeartbeat := func() {
		stopHBOnce.Do(func() {
			hbCancel()
			<-hbDone
		})
	}
	defer func() {
		stopHeartbeat()
		if s.redis != nil {
			relCtx, relCancel := context.WithTimeout(context.Background(), 5*time.Second)
			_, _ = uploadLockReleaseScript.Run(relCtx, s.redis, []string{lockKey}, lockToken).Result()
			relCancel()
		} else if s.memStore != nil {
			s.memStore.releaseLockWithToken(uploadID, lockToken)
		}
	}()

	cs := s.getChunkStorage()
	var (
		totalBytes  int64
		chunkReader io.ReadCloser
	)
	if cs != nil {
		stagingKey, ok := s.getChunkStagingKey()
		if !ok {
			return nil, ErrChunkEncryptionRequired
		}
		defer clear(stagingKey)

		prefix := s.chunkStoragePrefix(uploadID)
		chunkSizes := make(map[int]int64, session.TotalChunks)
		listErr := cs.List(workCtx, prefix, func(obj storage.ObjectInfo) error {
			if err := workCtx.Err(); err != nil {
				return err
			}
			if !strings.HasPrefix(obj.Key, prefix) {
				return nil
			}
			rel := strings.TrimPrefix(obj.Key, prefix)
			if strings.Contains(rel, "/") {
				return nil
			}
			idx, parseErr := strconv.Atoi(rel)
			if parseErr != nil || idx < 0 || idx >= session.TotalChunks {
				return nil
			}
			chunkSizes[idx] = obj.Size
			return nil
		})
		if listErr != nil {
			if isLockLost() {
				return nil, ErrUploadLockLost
			}
			return nil, fmt.Errorf("failed to list staged chunks: %w", listErr)
		}
		for i := 0; i < session.TotalChunks; i++ {
			chunkObjSize, ok := chunkSizes[i]
			if !ok {
				return nil, fmt.Errorf("%w: missing chunk %d", ErrUploadIncomplete, i)
			}
			expectedPlain := expectedUploadChunkSize(session, i)
			expectedEnc := appcrypto.EncryptedSize(expectedPlain, appcrypto.DefaultChunkSize)
			if chunkObjSize != expectedEnc {
				return nil, fmt.Errorf("%w: chunk %d size %d bytes, expected %d bytes", ErrUploadIncomplete, i, chunkObjSize, expectedEnc)
			}
			totalBytes += expectedPlain
		}
		if totalBytes != session.Size {
			return nil, fmt.Errorf("%w: uploaded %d bytes, expected %d bytes", ErrUploadIncomplete, totalBytes, session.Size)
		}
		chunkReader = newBackendSequentialChunkReader(workCtx, cs, uploadID, session.TotalChunks, stagingKey)
	} else {
		dir := s.sessionDir(uploadID)
		for i := 0; i < session.TotalChunks; i++ {
			chunkPath := filepath.Join(dir, fmt.Sprintf("chunk_%d", i))
			info, statErr := os.Stat(chunkPath)
			if statErr != nil {
				if os.IsNotExist(statErr) {
					return nil, fmt.Errorf("%w: missing chunk %d", ErrUploadIncomplete, i)
				}
				return nil, fmt.Errorf("failed to stat chunk %d: %w", i, statErr)
			}
			totalBytes += info.Size()
		}
		if totalBytes != session.Size {
			return nil, fmt.Errorf("%w: uploaded %d bytes, expected %d bytes", ErrUploadIncomplete, totalBytes, session.Size)
		}
		chunkReader = &sequentialChunkReader{
			ctx:         workCtx,
			dir:         dir,
			totalChunks: session.TotalChunks,
		}
	}
	defer chunkReader.Close()

	// P1-2: Atomically hand off this session's pending quota entry into FileService's
	// in-flight quota reservation so StoreFromReader never double-counts the session.
	unlockInit, lockErr := s.lockUserInit(workCtx, userID)
	if lockErr != nil {
		if isLockLost() {
			return nil, ErrUploadLockLost
		}
		return nil, lockErr
	}
	sessionBilled := estimatedBilledEncryptedSize(session.Size)
	_, pendingBytes, err := s.getUserPendingUploads(workCtx, userID)
	if err != nil {
		unlockInit()
		if isLockLost() {
			return nil, ErrUploadLockLost
		}
		return nil, err
	}
	otherPending := pendingBytes - sessionBilled
	if otherPending < 0 {
		otherPending = 0
	}
	releaseQuota, err := s.fileService.ReserveUploadQuotaWithPending(userID, session.Size, otherPending)
	if err != nil {
		unlockInit()
		if isLockLost() {
			return nil, ErrUploadLockLost
		}
		return nil, err
	}
	s.setSessionPendingBytes(workCtx, userID, uploadID, 0)
	unlockInit()

	restorePending := true
	defer func() {
		if restorePending {
			s.restoreSessionPendingBytes(userID, uploadID, sessionBilled)
		}
		releaseQuota()
	}()

	// P1-4: Verify completion lock ownership right BEFORE streaming/committing to storage & DB;
	// during storeFromReaderWithOptions, the active heartbeat cancels workCtx immediately if lost.
	if isLockLost() || !s.verifyCompletionLock(lockKey, uploadID, lockToken, lockTTL) {
		return nil, ErrUploadLockLost
	}

	fileModel, err := s.fileService.storeFromReaderWithOptions(
		workCtx,
		userID,
		session.Filename,
		session.VirtualPath,
		session.FolderName,
		session.Size,
		session.MimeType,
		chunkReader,
		StoreOptions{
			CreateVersionOnOverwrite: true,
			SkipQuotaReservation:     true,
			Precondition:             effPrecond,
		},
	)
	if err != nil {
		if isLockLost() {
			return nil, ErrUploadLockLost
		}
		return nil, err
	}

	stopHeartbeat()
	if isLockLost() {
		return nil, ErrUploadLockLost
	}

	restorePending = false
	cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cleanupCancel()
	s.cleanupSession(cleanupCtx, session.UserID, uploadID)
	return fileModel, nil
}

// CancelUpload removes the session's temporary chunks and session metadata unless completion is active (SEC-40).
func (s *UploadService) CancelUpload(ctx context.Context, userID uint, uploadID string) error {
	session, err := s.loadSession(ctx, userID, uploadID)
	if err != nil {
		return err
	}
	locked, err := s.isUploadLocked(ctx, uploadID)
	if err != nil {
		return err
	}
	if locked {
		return ErrUploadInProgress
	}
	s.cleanupSession(ctx, session.UserID, uploadID)
	return nil
}

func (s *UploadService) cleanupSession(ctx context.Context, userID uint, uploadID string) {
	if err := os.RemoveAll(s.sessionDir(uploadID)); err != nil && !os.IsNotExist(err) {
		log.Printf("Warning: failed to remove temp upload dir for %s: %v", uploadID, err)
	}
	if cs := s.getChunkStorage(); cs != nil {
		var keys []string
		listErr := cs.List(ctx, uploadChunkObjectPrefix(uploadID), func(obj storage.ObjectInfo) error {
			keys = append(keys, obj.Key)
			return nil
		})
		if listErr != nil {
			log.Printf("Warning: failed to list shared upload chunks for %s: %v", uploadID, listErr)
		} else if len(keys) > 0 {
			if _, err := storage.DeleteBatch(ctx, cs, keys); err != nil {
				log.Printf("Warning: failed to remove shared upload chunks for %s: %v", uploadID, err)
			}
		}
	}
	if s.redis != nil {
		pipe := s.redis.Pipeline()
		// P1-12: Never blindly delete uploadLockKey here; CompleteUpload's defer releases
		// the lock atomically only if its fencing token still matches.
		pipe.Del(ctx, uploadSessionKey(uploadID), uploadChunksKey(uploadID))
		if userID > 0 {
			pipe.HDel(ctx, uploadUserSessionsKey(userID), uploadID)
		}
		if _, err := pipe.Exec(ctx); err != nil {
			log.Printf("Warning: failed to clean up redis keys for upload %s: %v", uploadID, err)
		}
	} else if s.memStore != nil {
		s.memStore.deleteSession(uploadID)
	}
}

// sequentialChunkReader streams chunk_0..chunk_{N-1} sequentially using at most one open FD.
type sequentialChunkReader struct {
	ctx         context.Context
	dir         string
	totalChunks int
	currentIdx  int
	currentFile *os.File
}

func (r *sequentialChunkReader) Read(p []byte) (int, error) {
	for {
		if r.ctx != nil {
			if err := r.ctx.Err(); err != nil {
				return 0, err
			}
		}
		if r.currentFile == nil {
			if r.currentIdx >= r.totalChunks {
				return 0, io.EOF
			}
			f, err := os.Open(filepath.Join(r.dir, fmt.Sprintf("chunk_%d", r.currentIdx)))
			if err != nil {
				return 0, err
			}
			r.currentFile = f
		}

		n, err := r.currentFile.Read(p)
		if n > 0 {
			if errors.Is(err, io.EOF) {
				_ = r.currentFile.Close()
				r.currentFile = nil
				r.currentIdx++
				return n, nil
			}
			return n, err
		}
		if errors.Is(err, io.EOF) {
			_ = r.currentFile.Close()
			r.currentFile = nil
			r.currentIdx++
			continue
		}
		return 0, err
	}
}

func (r *sequentialChunkReader) Close() error {
	if r.currentFile != nil {
		err := r.currentFile.Close()
		r.currentFile = nil
		return err
	}
	return nil
}

type prefetchedChunk struct {
	idx int
	rc  io.ReadCloser
	err error
}

type decryptingChunkReadCloser struct {
	pr        *io.PipeReader
	done      chan struct{}
	closeOnce sync.Once
}

func newDecryptingChunkReadCloser(rawRC io.ReadCloser, stagingKey []byte, objKey string) *decryptingChunkReadCloser {
	pr, pw := io.Pipe()
	done := make(chan struct{})
	keyCopy := make([]byte, len(stagingKey))
	copy(keyCopy, stagingKey)
	go func() {
		defer close(done)
		defer clear(keyCopy)
		defer func() { _ = rawRC.Close() }()
		err := appcrypto.DecryptStream(keyCopy, objKey, rawRC, pw)
		_ = pw.CloseWithError(err)
	}()
	return &decryptingChunkReadCloser{
		pr:   pr,
		done: done,
	}
}

func (d *decryptingChunkReadCloser) Read(p []byte) (int, error) {
	return d.pr.Read(p)
}

func (d *decryptingChunkReadCloser) Close() error {
	var err error
	d.closeOnce.Do(func() {
		err = d.pr.CloseWithError(io.ErrClosedPipe)
		<-d.done
	})
	return err
}

// backendSequentialChunkReader streams staged encrypted chunks _0x40/upload-chunks/<uploadID>/<index>
// sequentially from a shared storage.Backend, decrypting each chunk on the fly via
// appcrypto.DecryptStream with its uploadChunkObjectKey bound as AAD, with bounded 1-chunk
// read-ahead prefetching (strictly capping concurrent open readers to 2) and clean cancel/close.
type backendSequentialChunkReader struct {
	ctx         context.Context
	backend     storage.Backend
	uploadID    string
	totalChunks int
	stagingKey  []byte

	prefetchCtx context.Context
	cancel      context.CancelFunc
	prefetched  chan prefetchedChunk
	done        chan struct{}
	started     bool
	currentRC   io.ReadCloser
	closeOnce   sync.Once
}

func newBackendSequentialChunkReader(
	ctx context.Context,
	backend storage.Backend,
	uploadID string,
	totalChunks int,
	stagingKey []byte,
) *backendSequentialChunkReader {
	var keyCopy []byte
	if len(stagingKey) > 0 {
		keyCopy = make([]byte, len(stagingKey))
		copy(keyCopy, stagingKey)
	}
	return &backendSequentialChunkReader{
		ctx:         ctx,
		backend:     backend,
		uploadID:    uploadID,
		totalChunks: totalChunks,
		stagingKey:  keyCopy,
	}
}

func (r *backendSequentialChunkReader) start() {
	if r.started {
		return
	}
	r.started = true

	parentCtx := r.ctx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	pCtx, cancel := context.WithCancel(parentCtx)
	r.prefetchCtx = pCtx
	r.cancel = cancel
	// Unbuffered channel guarantees strictly bounded 1-chunk read-ahead:
	// chunk i+1 is fetched in parallel while chunk i streams, and chunk i+2
	// is never opened until chunk i+1 is handed off to Read().
	r.prefetched = make(chan prefetchedChunk)
	r.done = make(chan struct{})

	go func() {
		defer close(r.done)
		defer close(r.prefetched)
		for idx := 0; idx < r.totalChunks; idx++ {
			if pCtx.Err() != nil {
				return
			}
			rc, _, err := r.backend.Get(pCtx, uploadChunkObjectKey(r.uploadID, idx))
			if err != nil {
				select {
				case r.prefetched <- prefetchedChunk{idx: idx, err: err}:
				case <-pCtx.Done():
				}
				return
			}
			select {
			case r.prefetched <- prefetchedChunk{idx: idx, rc: rc}:
			case <-pCtx.Done():
				_ = rc.Close()
				return
			}
		}
	}()
}

func (r *backendSequentialChunkReader) Read(p []byte) (int, error) {
	for {
		if r.ctx != nil {
			if err := r.ctx.Err(); err != nil {
				return 0, err
			}
		}
		if r.prefetchCtx != nil {
			if err := r.prefetchCtx.Err(); err != nil {
				return 0, err
			}
		}
		if r.currentRC == nil {
			if r.totalChunks <= 0 {
				return 0, io.EOF
			}
			if len(r.stagingKey) != 32 {
				return 0, ErrChunkEncryptionRequired
			}
			r.start()
			select {
			case item, ok := <-r.prefetched:
				if !ok {
					if err := r.prefetchCtx.Err(); err != nil {
						return 0, err
					}
					return 0, io.EOF
				}
				if item.err != nil {
					return 0, item.err
				}
				objKey := uploadChunkObjectKey(r.uploadID, item.idx)
				r.currentRC = newDecryptingChunkReadCloser(item.rc, r.stagingKey, objKey)
			case <-r.prefetchCtx.Done():
				return 0, r.prefetchCtx.Err()
			}
		}

		n, err := r.currentRC.Read(p)
		if n > 0 {
			if errors.Is(err, io.EOF) {
				_ = r.currentRC.Close()
				r.currentRC = nil
				return n, nil
			}
			return n, err
		}
		if errors.Is(err, io.EOF) {
			_ = r.currentRC.Close()
			r.currentRC = nil
			continue
		}
		return 0, err
	}
}

func (r *backendSequentialChunkReader) Close() error {
	var closeErr error
	r.closeOnce.Do(func() {
		if r.cancel != nil {
			r.cancel()
		}
		if r.currentRC != nil {
			closeErr = r.currentRC.Close()
			r.currentRC = nil
		}
		if r.done != nil {
			<-r.done
		}
		if len(r.stagingKey) > 0 {
			clear(r.stagingKey)
		}
	})
	return closeErr
}
