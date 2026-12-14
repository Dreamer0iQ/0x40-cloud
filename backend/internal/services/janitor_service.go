package services

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const (
	defaultOrphanGracePeriod = 24 * time.Hour
	defaultStaleUploadAge    = 24 * time.Hour
	defaultTempUploadDir     = "/tmp/0x40-uploads"
	reservedSystemPrefix     = "_0x40/"
	defaultJanitorBatchSize  = 500
	defaultJanitorLeaseTTL   = 15 * time.Minute
	janitorLeaseKey          = "janitor:run:lease"
)

var (
	// ErrJanitorAlreadyRunning is returned when another replica already holds the
	// distributed Redis lease for a live JanitorService.Run cycle.
	ErrJanitorAlreadyRunning = errors.New("janitor: another run is already in progress")
	// ErrJanitorLeaseLost is returned when the distributed Redis lease held by a live
	// JanitorService.Run cycle is lost or fails renewal past its TTL.
	ErrJanitorLeaseLost = errors.New("janitor: distributed lease lost")

	janitorLeaseReleaseScript = redis.NewScript(`
if redis.call("GET", KEYS[1]) == ARGV[1] then
	return redis.call("DEL", KEYS[1])
end
return 0
`)

	janitorLeaseRenewScript = redis.NewScript(`
if redis.call("GET", KEYS[1]) == ARGV[1] then
	return redis.call("PEXPIRE", KEYS[1], tonumber(ARGV[2]))
end
return 0
`)
)

// JanitorFileStore defines file repository operations required by JanitorService.
type JanitorFileStore interface {
	FindTrashedOlderThan(cutoff time.Time) ([]models.File, error)
	DeleteTrashedPermanently(ctx context.Context, id uuid.UUID, cutoff time.Time) (bool, error)
	ListAllReferencedKeys() (map[string]struct{}, error)
}

// JanitorVersionStore defines file-version lookup operations required by JanitorService.
type JanitorVersionStore interface {
	FindByFileID(fileID uuid.UUID) ([]models.FileVersion, error)
}

// JanitorSessionStore defines expired session cleanup operations required by JanitorService.
type JanitorSessionStore interface {
	DeleteExpired() (int64, error)
}

// JanitorTokenStore defines expired API token cleanup operations required by JanitorService.
type JanitorTokenStore interface {
	DeleteExpired() (int64, error)
}

type contextAwareExpiredCleaner interface {
	DeleteExpiredContext(ctx context.Context) (int64, error)
}

// JanitorShareStore defines expired/exhausted share cleanup operations required by JanitorService (SEC-39).
type JanitorShareStore interface {
	FindExpiredOrExhaustedShares(now time.Time) ([]models.SharedFile, error)
	DeleteExpiredOrExhaustedZKShares(now time.Time) (int64, []string, error)
}

type contextAwareShareStore interface {
	WithContext(ctx context.Context) *repositories.SharedFileRepository
}

type sizedZKShareCleaner interface {
	DeleteExpiredOrExhaustedZKSharesWithSizes(ctx context.Context, now time.Time) (int64, []repositories.DeletedZKBlob, error)
}

type batchedTrashedFinder interface {
	FindTrashedOlderThanBatch(ctx context.Context, cutoff time.Time, afterDeletedAt *time.Time, afterID *uuid.UUID, limit int) ([]models.File, error)
}

type versionCollectingTrashDeleter interface {
	DeleteTrashedPermanentlyWithVersions(ctx context.Context, id uuid.UUID, cutoff time.Time) (bool, []models.FileVersion, error)
}

type batchVersionFinder interface {
	FindByFileIDs(fileIDs []uuid.UUID) (map[uuid.UUID][]models.FileVersion, error)
}

type chunkedReferencedKeyFinder interface {
	FindExistingReferencedKeys(ctx context.Context, candidateKeys []string) (map[string]struct{}, error)
}

type staleTempFileSweeper interface {
	SweepStaleTempFiles(ctx context.Context, maxAge time.Duration) (int, int64, error)
}

type purgeTarget struct {
	key       string
	knownSize int64
}

// Compile-time interface satisfaction checks.
var (
	_ JanitorFileStore              = (*repositories.FileRepository)(nil)
	_ JanitorVersionStore           = (*repositories.FileVersionRepository)(nil)
	_ JanitorSessionStore           = (*repositories.SessionRepository)(nil)
	_ JanitorTokenStore             = (*repositories.APITokenRepository)(nil)
	_ contextAwareExpiredCleaner    = (*repositories.SessionRepository)(nil)
	_ contextAwareExpiredCleaner    = (*repositories.APITokenRepository)(nil)
	_ JanitorShareStore             = (*repositories.SharedFileRepository)(nil)
	_ contextAwareShareStore        = (*repositories.SharedFileRepository)(nil)
	_ sizedZKShareCleaner           = (*repositories.SharedFileRepository)(nil)
	_ batchedTrashedFinder          = (*repositories.FileRepository)(nil)
	_ versionCollectingTrashDeleter = (*repositories.FileRepository)(nil)
	_ batchVersionFinder            = (*repositories.FileVersionRepository)(nil)
	_ chunkedReferencedKeyFinder    = (*repositories.FileRepository)(nil)
	_ staleTempFileSweeper          = (*storage.LocalBackend)(nil)
)

// JanitorReport summarizes the actions (or dry-run scan findings) of a janitor pass.
type JanitorReport struct {
	DryRun                 bool      `json:"dry_run"`
	TrashedPurged          int       `json:"trashed_purged"`
	OrphansFound           int       `json:"orphans_found"`
	OrphansDeleted         int       `json:"orphans_deleted"`
	BytesReclaimed         int64     `json:"bytes_reclaimed"`
	ExpiredSharesDeleted   int64     `json:"expired_shares_deleted"`
	ExpiredTokensDeleted   int64     `json:"expired_tokens_deleted"`
	ExpiredSessionsDeleted int64     `json:"expired_sessions_deleted"`
	StaleUploadsDeleted    int       `json:"stale_uploads_deleted,omitempty"`
	DurationMs             int64     `json:"duration_ms"`
	RanAt                  time.Time `json:"ran_at"`
}

// JanitorService performs trash auto-purge, expired/exhausted share cleanup, orphaned storage
// object garbage collection, expired session/token cleanup, and stale abandoned upload sweeping.
type JanitorService struct {
	storageBackend    storage.Backend
	fileStore         JanitorFileStore
	versionStore      JanitorVersionStore
	sessionStore      JanitorSessionStore
	tokenStore        JanitorTokenStore
	shareStore        JanitorShareStore
	auditRecorder     AuditRecorder
	redisClient       *redis.Client
	leaseTTL          time.Duration
	getRetentionDays  func() int
	orphanGracePeriod time.Duration
	tempUploadDir     string
	nowFunc           func() time.Time
	batchSize         int

	mu sync.Mutex
}

func NewJanitorService(
	storageBackend storage.Backend,
	fileRepo *repositories.FileRepository,
	versionRepo *repositories.FileVersionRepository,
	sessionRepo *repositories.SessionRepository,
	tokenRepo *repositories.APITokenRepository,
	getRetentionDays func() int,
	orphanGracePeriod time.Duration,
) *JanitorService {
	var fStore JanitorFileStore
	if fileRepo != nil {
		fStore = fileRepo
	}
	var vStore JanitorVersionStore
	if versionRepo != nil {
		vStore = versionRepo
	}
	var sStore JanitorSessionStore
	if sessionRepo != nil {
		sStore = sessionRepo
	}
	var tStore JanitorTokenStore
	if tokenRepo != nil {
		tStore = tokenRepo
	}
	svc := NewJanitorServiceWithStores(
		storageBackend,
		fStore,
		vStore,
		sStore,
		tStore,
		getRetentionDays,
		orphanGracePeriod,
	)
	svc.tempUploadDir = defaultTempUploadDir
	return svc
}

// NewJanitorServiceWithStores constructs a JanitorService backed by custom store interfaces.
func NewJanitorServiceWithStores(
	storageBackend storage.Backend,
	fileStore JanitorFileStore,
	versionStore JanitorVersionStore,
	sessionStore JanitorSessionStore,
	tokenStore JanitorTokenStore,
	getRetentionDays func() int,
	orphanGracePeriod time.Duration,
) *JanitorService {
	if orphanGracePeriod <= 0 {
		orphanGracePeriod = defaultOrphanGracePeriod
	}
	return &JanitorService{
		storageBackend:    storageBackend,
		fileStore:         fileStore,
		versionStore:      versionStore,
		sessionStore:      sessionStore,
		tokenStore:        tokenStore,
		leaseTTL:          defaultJanitorLeaseTTL,
		getRetentionDays:  getRetentionDays,
		orphanGracePeriod: orphanGracePeriod,
		nowFunc:           time.Now,
		batchSize:         defaultJanitorBatchSize,
	}
}

// SetTempUploadDir configures the directory scanned for abandoned chunked upload sessions
// and orphaned multipart spill files during janitor runs.
func (s *JanitorService) SetTempUploadDir(dir string) {
	s.mu.Lock()
	s.tempUploadDir = strings.TrimSpace(dir)
	s.mu.Unlock()
}

// SetRedisClient attaches an optional Redis client so live JanitorService.Run cycles
// acquire a distributed lease preventing overlapping runs across multiple replicas.
func (s *JanitorService) SetRedisClient(client *redis.Client) {
	s.mu.Lock()
	s.redisClient = client
	s.mu.Unlock()
}

// SetLeaseTTL overrides the distributed janitor Redis lease duration (used for tuning/testing).
func (s *JanitorService) SetLeaseTTL(ttl time.Duration) {
	if ttl <= 0 {
		return
	}
	s.mu.Lock()
	s.leaseTTL = ttl
	s.mu.Unlock()
}

// SetShareStore attaches a share repository for purging expired and download-exhausted
// shares (including Zero-Knowledge ciphertext blobs) before orphan GC (SEC-39).
func (s *JanitorService) SetShareStore(store JanitorShareStore) {
	s.mu.Lock()
	s.shareStore = store
	s.mu.Unlock()
}

// SetAuditRecorder attaches an optional tamper-evident audit recorder (SEC-28).
func (s *JanitorService) SetAuditRecorder(recorder AuditRecorder) {
	s.mu.Lock()
	s.auditRecorder = recorder
	s.mu.Unlock()
}

// SweepOrphanedMultipartSpills removes regular (non-symlink) Go net/http multipart-*
// temporary spill files and orphaned S3 chunk_*.part staging files in tempUploadDir whose
// age is >= maxAge (or all of them when maxAge <= 0, intended for crash-recovery cleanup at server startup).
func (s *JanitorService) SweepOrphanedMultipartSpills(maxAge time.Duration) (int, int64) {
	s.mu.Lock()
	dir := s.tempUploadDir
	now := s.now().UTC()
	s.mu.Unlock()
	if dir == "" {
		return 0, 0
	}
	count, bytes, _ := sweepMultipartSpills(context.Background(), dir, now, maxAge)
	return count, bytes
}

func (s *JanitorService) effectiveLeaseTTL() time.Duration {
	if s.leaseTTL > 0 {
		return s.leaseTTL
	}
	return defaultJanitorLeaseTTL
}

func (s *JanitorService) now() time.Time {
	if s.nowFunc != nil {
		return s.nowFunc()
	}
	return time.Now()
}

func (s *JanitorService) effectiveBatchSize() int {
	if s.batchSize > 0 {
		return s.batchSize
	}
	return defaultJanitorBatchSize
}

func (s *JanitorService) purgeTrashedBatch(
	ctx context.Context,
	fileStore JanitorFileStore,
	versionStore JanitorVersionStore,
	batch []models.File,
	cutoff time.Time,
	dryRun bool,
	report *JanitorReport,
) error {
	if len(batch) == 0 {
		return nil
	}
	if dryRun {
		// SEC-68: Report eligible trashed files in dry-run preview without deleting anything.
		report.TrashedPurged += len(batch)
		return nil
	}

	var versionsByFile map[uuid.UUID][]models.FileVersion
	if versionStore != nil {
		if bf, ok := versionStore.(batchVersionFinder); ok {
			fileIDs := make([]uuid.UUID, 0, len(batch))
			for _, f := range batch {
				fileIDs = append(fileIDs, f.ID)
			}
			var err error
			versionsByFile, err = bf.FindByFileIDs(fileIDs)
			if err != nil {
				return fmt.Errorf("janitor: batch load versions for %d trashed files: %w", len(fileIDs), err)
			}
		}
	}

	atomicDeleter, hasAtomicVersions := fileStore.(versionCollectingTrashDeleter)

	var purgeTargets []purgeTarget
	purgeSeen := make(map[string]struct{}, len(batch)*2)
	for _, f := range batch {
		if err := ctx.Err(); err != nil {
			return err
		}

		var versions []models.FileVersion
		if versionsByFile != nil {
			versions = versionsByFile[f.ID]
		} else if versionStore != nil && !hasAtomicVersions {
			var err error
			versions, err = versionStore.FindByFileID(f.ID)
			if err != nil {
				return fmt.Errorf("janitor: load versions for trashed file %s: %w", f.ID, err)
			}
		}

		var (
			deleted    bool
			txVersions []models.FileVersion
			err        error
		)
		if hasAtomicVersions {
			deleted, txVersions, err = atomicDeleter.DeleteTrashedPermanentlyWithVersions(ctx, f.ID, cutoff)
		} else {
			deleted, err = fileStore.DeleteTrashedPermanently(ctx, f.ID, cutoff)
		}
		if err != nil {
			return fmt.Errorf("janitor: permanently delete trashed file %s: %w", f.ID, err)
		}
		if !deleted {
			// P0-1 / P1-4: File was restored, re-trashed after cutoff, or already deleted concurrently.
			continue
		}

		report.TrashedPurged++

		if s.storageBackend != nil {
			combinedVersions := versions
			if len(txVersions) > 0 {
				combinedVersions = append(append([]models.FileVersion(nil), versions...), txVersions...)
			}
			for _, target := range collectFilePurgeTargets(f, combinedVersions) {
				if _, dup := purgeSeen[target.key]; dup {
					continue
				}
				purgeSeen[target.key] = struct{}{}
				purgeTargets = append(purgeTargets, target)
			}
		}
	}

	if s.storageBackend != nil && len(purgeTargets) > 0 {
		reclaimed, err := s.batchDeleteAndMeasure(ctx, purgeTargets)
		if err != nil {
			return err
		}
		report.BytesReclaimed += reclaimed
	}
	return nil
}

func (s *JanitorService) flushOrphanBatch(
	ctx context.Context,
	chunkedFinder chunkedReferencedKeyFinder,
	candidates []storage.ObjectInfo,
	dryRun bool,
	report *JanitorReport,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(candidates) == 0 {
		return nil
	}
	keys := make([]string, 0, len(candidates))
	for _, obj := range candidates {
		keys = append(keys, obj.Key)
	}
	referenced, err := chunkedFinder.FindExistingReferencedKeys(ctx, keys)
	if err != nil {
		return fmt.Errorf("janitor: check referenced storage keys: %w", err)
	}

	validOrphans := make([]storage.ObjectInfo, 0, len(candidates))
	orphanKeys := make([]string, 0, len(candidates))
	var totalOrphanBytes int64
	for _, obj := range candidates {
		if err := ctx.Err(); err != nil {
			return err
		}
		if isReservedSystemKey(obj.Key) {
			continue
		}
		if _, ok := referenced[obj.Key]; ok {
			continue
		}
		validOrphans = append(validOrphans, obj)
		orphanKeys = append(orphanKeys, obj.Key)
		if obj.Size > 0 {
			totalOrphanBytes += obj.Size
		}
	}

	report.OrphansFound += len(validOrphans)
	if !dryRun && len(orphanKeys) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		deletedCount, delErr := storage.DeleteBatch(ctx, s.storageBackend, orphanKeys)
		if delErr != nil {
			if err := ctx.Err(); err != nil {
				return err
			}
			log.Printf("Warning: janitor batch delete of %d orphaned objects reported errors: %v", len(orphanKeys), delErr)
			report.OrphansDeleted += deletedCount
			for _, obj := range validOrphans {
				if err := ctx.Err(); err != nil {
					return err
				}
				if _, statErr := s.storageBackend.Stat(ctx, obj.Key); errors.Is(statErr, storage.ErrNotFound) {
					if obj.Size > 0 {
						report.BytesReclaimed += obj.Size
					}
				}
			}
		} else {
			report.OrphansDeleted += deletedCount
			report.BytesReclaimed += totalOrphanBytes
		}
	}
	return nil
}

// Run executes a single serialized janitor cycle:
//  1. Trash auto-purge (files soft-deleted longer than trash_retention_days, cursor-batched)
//  1b. Expired / download-exhausted shares & ZK ciphertext cleanup (SEC-39)
//  2. Orphaned storage object GC across users/ and thumbs/ (chunked DB lookup, preserving _0x40/ and grace period)
//  3. Expired session & API token DB cleanup
//  4. Stale abandoned local chunked/WebDAV upload staging cleanup
//  5. Stale abandoned shared-storage chunk objects under _0x40/upload-chunks/ cleanup
//  6. Stale crashed local storage .tmp-* staging files under users/ and thumbs/ cleanup
func (s *JanitorService) Run(ctx context.Context, dryRun bool) (*JanitorReport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	runCtx, runCancel := context.WithCancelCause(ctx)
	defer runCancel(nil)

	var (
		leaseLost     atomic.Bool
		stopHBOnce    sync.Once
		stopHeartbeat = func() {}
	)
	checkLeaseErr := func(err error) error {
		if leaseLost.Load() || errors.Is(context.Cause(runCtx), ErrJanitorLeaseLost) {
			return ErrJanitorLeaseLost
		}
		return err
	}

	if s.redisClient != nil && !dryRun {
		leaseToken := uuid.NewString()
		leaseTTL := s.effectiveLeaseTTL()
		acquireStart := time.Now()
		acquired, err := s.redisClient.SetNX(runCtx, janitorLeaseKey, leaseToken, leaseTTL).Result()
		if err != nil {
			return nil, fmt.Errorf("janitor: acquire distributed lease: %w", err)
		}
		if !acquired {
			return nil, ErrJanitorAlreadyRunning
		}

		hbCtx, hbCancel := context.WithCancel(context.Background())
		hbDone := make(chan struct{})
		hbInterval := leaseTTL / 3
		if hbInterval < 10*time.Millisecond {
			hbInterval = 10 * time.Millisecond
		}
		preExpiryMargin := hbInterval / 2
		if preExpiryMargin < time.Millisecond {
			preExpiryMargin = time.Millisecond
		}
		ttlMs := leaseTTL.Milliseconds()
		if ttlMs < 1 {
			ttlMs = 1
		}
		ttlMsArg := strconv.FormatInt(ttlMs, 10)
		leaseExpiresAt := acquireStart.Add(leaseTTL)
		rc := s.redisClient
		go func(expiresAt time.Time) {
			defer close(hbDone)
			cancelOnLoss := func(msg string) {
				if hbCtx.Err() != nil {
					return
				}
				log.Printf("%s", msg)
				leaseLost.Store(true)
				runCancel(ErrJanitorLeaseLost)
			}
			deadlineWait := time.Until(expiresAt) - preExpiryMargin
			if deadlineWait <= 0 {
				cancelOnLoss("Warning: janitor distributed lease expired before heartbeat start; cancelling active run")
				return
			}
			deadlineTimer := time.NewTimer(deadlineWait)
			defer deadlineTimer.Stop()
			ticker := time.NewTicker(hbInterval)
			defer ticker.Stop()
			for {
				select {
				case <-hbCtx.Done():
					return
				case <-runCtx.Done():
					return
				case <-deadlineTimer.C:
					cancelOnLoss("Warning: janitor distributed lease approaching expiry; cancelling active run")
					return
				case <-ticker.C:
					if hbCtx.Err() != nil {
						return
					}
					rem := time.Until(expiresAt)
					if rem <= preExpiryMargin {
						cancelOnLoss("Warning: janitor distributed lease approaching expiry; cancelling active run")
						return
					}
					callTimeout := 5 * time.Second
					if budget := rem - preExpiryMargin; budget < callTimeout {
						callTimeout = budget
					}
					if callTimeout < time.Millisecond {
						callTimeout = time.Millisecond
					}
					reqStart := time.Now()
					rCtx, rCancel := context.WithTimeout(hbCtx, callTimeout)
					renewed, renewErr := janitorLeaseRenewScript.Run(rCtx, rc, []string{janitorLeaseKey}, leaseToken, ttlMsArg).Int64()
					rCancel()
					if hbCtx.Err() != nil {
						return
					}
					if renewErr != nil {
						log.Printf("Warning: failed to renew janitor distributed lease: %v", renewErr)
						if time.Until(expiresAt) <= preExpiryMargin {
							cancelOnLoss("Warning: janitor distributed lease approaching expiry during Redis outage; cancelling active run")
							return
						}
						continue
					}
					if renewed == 0 {
						cancelOnLoss("Warning: janitor distributed lease lost; cancelling active run")
						return
					}
					expiresAt = reqStart.Add(leaseTTL)
					nextWait := time.Until(expiresAt) - preExpiryMargin
					if nextWait <= 0 {
						cancelOnLoss("Warning: janitor distributed lease renewal exceeded lease lifetime; cancelling active run")
						return
					}
					deadlineTimer.Reset(nextWait)
				}
			}
		}(leaseExpiresAt)
		stopHeartbeat = func() {
			stopHBOnce.Do(func() {
				hbCancel()
				<-hbDone
			})
		}
		defer func() {
			stopHeartbeat()
			relCtx, relCancel := context.WithTimeout(context.Background(), 5*time.Second)
			_, _ = janitorLeaseReleaseScript.Run(relCtx, rc, []string{janitorLeaseKey}, leaseToken).Result()
			relCancel()
		}()
	}

	startMono := time.Now()
	now := s.now().UTC()
	report := &JanitorReport{
		DryRun: dryRun,
		RanAt:  now,
	}

	fileStore := s.fileStore
	if cr, ok := fileStore.(contextAwareFileRepo); ok {
		fileStore = cr.WithContext(runCtx)
	}
	versionStore := s.versionStore
	if cr, ok := versionStore.(contextAwareVersionRepo); ok {
		versionStore = cr.WithContext(runCtx)
	}
	shareStore := s.shareStore
	if cr, ok := shareStore.(contextAwareShareStore); ok {
		shareStore = cr.WithContext(runCtx)
	}

	batchSize := s.effectiveBatchSize()

	// Step 1: Trash Auto-Purge (bounded cursor batches + batch version lookup + cutoff guard)
	retentionDays := 0
	if s.getRetentionDays != nil {
		retentionDays = s.getRetentionDays()
	}
	if retentionDays > 0 && fileStore != nil {
		cutoff := now.Add(-time.Duration(retentionDays) * 24 * time.Hour)
		if batchedFinder, ok := fileStore.(batchedTrashedFinder); ok {
			var (
				afterDeletedAt *time.Time
				afterID        *uuid.UUID
			)
			for {
				if err := runCtx.Err(); err != nil {
					return nil, checkLeaseErr(err)
				}
				batch, err := batchedFinder.FindTrashedOlderThanBatch(runCtx, cutoff, afterDeletedAt, afterID, batchSize)
				if err != nil {
					return nil, checkLeaseErr(fmt.Errorf("janitor: find trashed files older than %d days: %w", retentionDays, err))
				}
				if len(batch) == 0 {
					break
				}
				if err := s.purgeTrashedBatch(runCtx, fileStore, versionStore, batch, cutoff, dryRun, report); err != nil {
					return nil, checkLeaseErr(err)
				}
				if len(batch) < batchSize {
					break
				}
				last := batch[len(batch)-1]
				if !last.DeletedAt.Valid {
					break
				}
				lastDelAt := last.DeletedAt.Time
				lastID := last.ID
				afterDeletedAt = &lastDelAt
				afterID = &lastID
			}
		} else {
			expiredFiles, err := fileStore.FindTrashedOlderThan(cutoff)
			if err != nil {
				return nil, checkLeaseErr(fmt.Errorf("janitor: find trashed files older than %d days: %w", retentionDays, err))
			}
			for start := 0; start < len(expiredFiles); start += batchSize {
				end := start + batchSize
				if end > len(expiredFiles) {
					end = len(expiredFiles)
				}
				if err := s.purgeTrashedBatch(runCtx, fileStore, versionStore, expiredFiles[start:end], cutoff, dryRun, report); err != nil {
					return nil, checkLeaseErr(err)
				}
			}
		}
	}

	// Step 1b: Expired & download-exhausted shares cleanup (including ZK ciphertext blobs) BEFORE Orphan GC (SEC-39).
	if shareStore != nil {
		if err := runCtx.Err(); err != nil {
			return nil, checkLeaseErr(err)
		}
		if dryRun {
			expiredShares, err := shareStore.FindExpiredOrExhaustedShares(now)
			if err != nil {
				return nil, checkLeaseErr(fmt.Errorf("janitor: find expired shares: %w", err))
			}
			report.ExpiredSharesDeleted = int64(len(expiredShares))
		} else {
			var (
				deletedShares int64
				zkTargets     []purgeTarget
				err           error
			)
			if sizedCleaner, ok := shareStore.(sizedZKShareCleaner); ok {
				var blobs []repositories.DeletedZKBlob
				deletedShares, blobs, err = sizedCleaner.DeleteExpiredOrExhaustedZKSharesWithSizes(runCtx, now)
				if err == nil && len(blobs) > 0 {
					zkTargets = make([]purgeTarget, 0, len(blobs))
					for _, b := range blobs {
						zkTargets = append(zkTargets, purgeTarget{
							key:       b.ObjectKey,
							knownSize: b.Size,
						})
					}
				}
			} else {
				var zkKeys []string
				deletedShares, zkKeys, err = shareStore.DeleteExpiredOrExhaustedZKShares(now)
				if err == nil && len(zkKeys) > 0 {
					zkTargets = make([]purgeTarget, 0, len(zkKeys))
					for _, k := range zkKeys {
						zkTargets = append(zkTargets, purgeTarget{key: k})
					}
				}
			}
			if err != nil {
				return nil, checkLeaseErr(fmt.Errorf("janitor: delete expired shares: %w", err))
			}
			report.ExpiredSharesDeleted = deletedShares
			if s.storageBackend != nil && len(zkTargets) > 0 {
				reclaimed, err := s.batchDeleteAndMeasure(runCtx, zkTargets)
				if err != nil {
					return nil, checkLeaseErr(err)
				}
				report.BytesReclaimed += reclaimed
			}
		}
	}

	// Step 2: Orphaned Object GC (users/ and thumbs/ only; strictly never _0x40/)
	if s.storageBackend != nil && fileStore != nil {
		if chunkedFinder, ok := fileStore.(chunkedReferencedKeyFinder); ok {
			candidateBatch := make([]storage.ObjectInfo, 0, batchSize)
			for _, prefix := range []string{"users/", "thumbs/"} {
				if err := runCtx.Err(); err != nil {
					return nil, checkLeaseErr(err)
				}
				err := s.storageBackend.List(runCtx, prefix, func(obj storage.ObjectInfo) error {
					if err := runCtx.Err(); err != nil {
						return err
					}
					if isReservedSystemKey(obj.Key) {
						return nil
					}
					if obj.LastModified.IsZero() {
						return nil
					}
					if now.Sub(obj.LastModified) < s.orphanGracePeriod {
						return nil
					}
					candidateBatch = append(candidateBatch, obj)
					if len(candidateBatch) >= batchSize {
						if flushErr := s.flushOrphanBatch(runCtx, chunkedFinder, candidateBatch, dryRun, report); flushErr != nil {
							return flushErr
						}
						candidateBatch = candidateBatch[:0]
					}
					return nil
				})
				if err != nil {
					return nil, checkLeaseErr(fmt.Errorf("janitor: list storage prefix %q: %w", prefix, err))
				}
			}
			if len(candidateBatch) > 0 {
				if err := s.flushOrphanBatch(runCtx, chunkedFinder, candidateBatch, dryRun, report); err != nil {
					return nil, checkLeaseErr(err)
				}
			}
		} else {
			if err := runCtx.Err(); err != nil {
				return nil, checkLeaseErr(err)
			}
			referenced, err := fileStore.ListAllReferencedKeys()
			if err != nil {
				return nil, checkLeaseErr(fmt.Errorf("janitor: list referenced storage keys: %w", err))
			}

			var candidates []storage.ObjectInfo
			for _, prefix := range []string{"users/", "thumbs/"} {
				if err := runCtx.Err(); err != nil {
					return nil, checkLeaseErr(err)
				}
				err := s.storageBackend.List(runCtx, prefix, func(obj storage.ObjectInfo) error {
					if err := runCtx.Err(); err != nil {
						return err
					}
					if isReservedSystemKey(obj.Key) {
						return nil
					}
					if _, ok := referenced[obj.Key]; ok {
						return nil
					}
					if obj.LastModified.IsZero() {
						return nil
					}
					if now.Sub(obj.LastModified) < s.orphanGracePeriod {
						return nil
					}
					candidates = append(candidates, obj)
					return nil
				})
				if err != nil {
					return nil, checkLeaseErr(fmt.Errorf("janitor: list storage prefix %q: %w", prefix, err))
				}
			}

			validCandidates := make([]storage.ObjectInfo, 0, len(candidates))
			orphanKeys := make([]string, 0, len(candidates))
			var totalOrphanBytes int64
			for _, obj := range candidates {
				if err := runCtx.Err(); err != nil {
					return nil, checkLeaseErr(err)
				}
				if isReservedSystemKey(obj.Key) {
					continue
				}
				validCandidates = append(validCandidates, obj)
				orphanKeys = append(orphanKeys, obj.Key)
				if obj.Size > 0 {
					totalOrphanBytes += obj.Size
				}
			}

			report.OrphansFound += len(validCandidates)
			if !dryRun && len(orphanKeys) > 0 {
				deletedCount, delErr := storage.DeleteBatch(runCtx, s.storageBackend, orphanKeys)
				if delErr != nil {
					if runCtx.Err() != nil {
						return nil, checkLeaseErr(runCtx.Err())
					}
					log.Printf("Warning: janitor batch delete of %d orphaned objects reported errors: %v", len(orphanKeys), delErr)
					report.OrphansDeleted += deletedCount
					for _, obj := range validCandidates {
						if _, statErr := s.storageBackend.Stat(runCtx, obj.Key); errors.Is(statErr, storage.ErrNotFound) {
							if obj.Size > 0 {
								report.BytesReclaimed += obj.Size
							}
						}
					}
				} else {
					report.OrphansDeleted += deletedCount
					report.BytesReclaimed += totalOrphanBytes
				}
			}
		}
	}

	// Step 3: Expired Sessions & API Tokens cleanup
	if !dryRun {
		if s.sessionStore != nil {
			if err := runCtx.Err(); err != nil {
				return nil, checkLeaseErr(err)
			}
			var (
				deleted int64
				err     error
			)
			if cleaner, ok := s.sessionStore.(contextAwareExpiredCleaner); ok {
				deleted, err = cleaner.DeleteExpiredContext(runCtx)
			} else {
				deleted, err = s.sessionStore.DeleteExpired()
			}
			if err != nil {
				return nil, checkLeaseErr(fmt.Errorf("janitor: delete expired sessions: %w", err))
			}
			report.ExpiredSessionsDeleted = deleted
		}
		if s.tokenStore != nil {
			if err := runCtx.Err(); err != nil {
				return nil, checkLeaseErr(err)
			}
			var (
				deleted int64
				err     error
			)
			if cleaner, ok := s.tokenStore.(contextAwareExpiredCleaner); ok {
				deleted, err = cleaner.DeleteExpiredContext(runCtx)
			} else {
				deleted, err = s.tokenStore.DeleteExpired()
			}
			if err != nil {
				return nil, checkLeaseErr(fmt.Errorf("janitor: delete expired API tokens: %w", err))
			}
			report.ExpiredTokensDeleted = deleted
		}
	}

	// Step 4: Sweep stale abandoned local chunked/WebDAV upload staging older than 24h (live runs only).
	if !dryRun && s.tempUploadDir != "" {
		sweptCount, sweptBytes, err := s.sweepStaleUploadDirs(runCtx, now)
		if err != nil {
			return nil, checkLeaseErr(err)
		}
		if sweptCount > 0 {
			report.StaleUploadsDeleted += sweptCount
			report.BytesReclaimed += sweptBytes
			log.Printf("Janitor: swept %d stale abandoned upload session directories (%d bytes) under %s",
				sweptCount, sweptBytes, s.tempUploadDir)
		}
	}

	// Step 5: Sweep stale abandoned shared-storage chunk objects under _0x40/upload-chunks/ (live runs only).
	if !dryRun && s.storageBackend != nil {
		sweptChunks, sweptChunkBytes, err := s.sweepStaleSharedChunks(runCtx, now)
		if err != nil {
			return nil, checkLeaseErr(err)
		}
		if sweptChunks > 0 {
			report.StaleUploadsDeleted += sweptChunks
			report.BytesReclaimed += sweptChunkBytes
			log.Printf("Janitor: swept %d stale shared upload chunk objects (%d bytes) under %s/",
				sweptChunks, sweptChunkBytes, uploadChunkStoragePrefix)
		}
	}

	// Step 6: Sweep stale crashed LocalBackend .tmp-* staging files under users/ and thumbs/ (live runs only).
	if !dryRun && s.storageBackend != nil {
		if sweeper, ok := s.storageBackend.(staleTempFileSweeper); ok {
			sweptTmp, sweptTmpBytes, err := sweeper.SweepStaleTempFiles(runCtx, defaultStaleUploadAge)
			if err != nil {
				return nil, checkLeaseErr(err)
			}
			if sweptTmp > 0 {
				report.StaleUploadsDeleted += sweptTmp
				report.BytesReclaimed += sweptTmpBytes
				log.Printf("Janitor: swept %d stale local storage .tmp-* staging files (%d bytes)",
					sweptTmp, sweptTmpBytes)
			}
		}
	}

	stopHeartbeat()
	if leaseLost.Load() {
		return nil, ErrJanitorLeaseLost
	}

	report.DurationMs = time.Since(startMono).Milliseconds()

	// SEC-28: Record tamper-evident audit event for janitor run.
	if s.auditRecorder != nil {
		actor := auditActorFromContext(ctx)
		s.auditRecorder.Record(actor.UserID, actor.Username, "admin.janitor.run", "janitor", actor.IP, map[string]any{
			"dry_run":                  report.DryRun,
			"trashed_purged":           report.TrashedPurged,
			"expired_shares_deleted":   report.ExpiredSharesDeleted,
			"orphans_found":            report.OrphansFound,
			"orphans_deleted":          report.OrphansDeleted,
			"bytes_reclaimed":          report.BytesReclaimed,
			"expired_sessions_deleted": report.ExpiredSessionsDeleted,
			"expired_tokens_deleted":   report.ExpiredTokensDeleted,
			"stale_uploads_deleted":    report.StaleUploadsDeleted,
			"duration_ms":              report.DurationMs,
		})
	}

	return report, nil
}

// sweepStaleSharedChunks lists _0x40/upload-chunks/ and deletes staged chunk objects older
// than defaultStaleUploadAge (24h) whose uploadID no longer has a live Redis session or
// active completion lock, preventing permanent object leaks on shared S3 storage.
func (s *JanitorService) sweepStaleSharedChunks(ctx context.Context, now time.Time) (int, int64, error) {
	if s.storageBackend == nil {
		return 0, 0, nil
	}
	const sharedChunkPrefix = uploadChunkStoragePrefix + "/"

	batchSize := s.effectiveBatchSize()
	liveSessionCache := make(map[string]bool)
	batch := make([]storage.ObjectInfo, 0, batchSize)

	var (
		sweptCount int
		sweptBytes int64
	)

	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		keys := make([]string, 0, len(batch))
		var batchBytes int64
		for _, obj := range batch {
			keys = append(keys, obj.Key)
			if obj.Size > 0 {
				batchBytes += obj.Size
			}
		}
		deletedCount, delErr := storage.DeleteBatch(ctx, s.storageBackend, keys)
		if delErr != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			log.Printf("Warning: janitor batch delete of %d stale shared upload chunks reported errors: %v", len(keys), delErr)
			sweptCount += deletedCount
			for _, obj := range batch {
				if obj.Size > 0 {
					if _, statErr := s.storageBackend.Stat(ctx, obj.Key); errors.Is(statErr, storage.ErrNotFound) {
						sweptBytes += obj.Size
					}
				}
			}
		} else {
			sweptCount += deletedCount
			sweptBytes += batchBytes
		}
		batch = batch[:0]
		return nil
	}

	err := s.storageBackend.List(ctx, sharedChunkPrefix, func(obj storage.ObjectInfo) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Defense in depth: strictly restrict sweeping to _0x40/upload-chunks/<uploadID>/<chunkIdx>
		// so _0x40/manifest.enc or other reserved system objects are never touched.
		if !strings.HasPrefix(obj.Key, sharedChunkPrefix) {
			return nil
		}
		rel := strings.TrimPrefix(obj.Key, sharedChunkPrefix)
		uploadID, chunkPart, hasSlash := strings.Cut(rel, "/")
		if !hasSlash || uploadID == "" || chunkPart == "" || strings.Contains(chunkPart, "/") {
			return nil
		}
		if obj.LastModified.IsZero() || now.Sub(obj.LastModified) < defaultStaleUploadAge {
			return nil
		}

		if s.redisClient != nil {
			live, cached := liveSessionCache[uploadID]
			if !cached {
				rCtx, rCancel := context.WithTimeout(ctx, 3*time.Second)
				exists, rErr := s.redisClient.Exists(rCtx, uploadSessionKey(uploadID), uploadLockKey(uploadID)).Result()
				rCancel()
				if rErr != nil {
					if ctx.Err() != nil {
						return ctx.Err()
					}
					// Fail safe: preserve staged chunks if Redis session liveness cannot be verified.
					log.Printf("Warning: janitor could not check Redis upload session %s, preserving chunks: %v", uploadID, rErr)
					live = true
				} else {
					live = exists > 0
				}
				liveSessionCache[uploadID] = live
			}
			if live {
				return nil
			}
		}

		batch = append(batch, obj)
		if len(batch) >= batchSize {
			return flush()
		}
		return nil
	})
	if err != nil {
		return sweptCount, sweptBytes, fmt.Errorf("janitor: list shared upload chunks %q: %w", sharedChunkPrefix, err)
	}
	if err := flush(); err != nil {
		return sweptCount, sweptBytes, err
	}
	return sweptCount, sweptBytes, nil
}

func (s *JanitorService) sweepStaleUploadDirs(ctx context.Context, now time.Time) (int, int64, error) {
	entries, err := os.ReadDir(s.tempUploadDir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, 0, nil
		}
		log.Printf("Warning: janitor could not scan temp upload dir %q: %v", s.tempUploadDir, err)
		return 0, 0, nil
	}

	var (
		sweptCount int
		sweptBytes int64
	)

	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return sweptCount, sweptBytes, err
		}
		// Never follow symlinks.
		if entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := entry.Name()
		if !entry.IsDir() {
			// Sweep orphaned Go net/http multipart-* spill files and S3 chunk_*.part staging files older than defaultStaleUploadAge.
			if isOrphanedTempUploadFile(name) {
				if sz, removed := removeMultipartSpillIfEligible(filepath.Join(s.tempUploadDir, name), now, defaultStaleUploadAge); removed {
					sweptCount++
					sweptBytes += sz
				}
			}
			continue
		}
		if strings.HasPrefix(name, ".") {
			continue
		}
		if name == "webdav" {
			davCount, davBytes, davErr := s.sweepStaleWebDAVFiles(ctx, filepath.Join(s.tempUploadDir, name), now)
			sweptCount += davCount
			sweptBytes += davBytes
			if davErr != nil {
				return sweptCount, sweptBytes, davErr
			}
			continue
		}

		sessionPath := filepath.Join(s.tempUploadDir, name)
		latestMod, totalBytes, ok := inspectUploadSessionDir(sessionPath)
		if !ok || latestMod.IsZero() {
			continue
		}
		if now.Sub(latestMod) < defaultStaleUploadAge {
			continue
		}

		if err := os.RemoveAll(sessionPath); err != nil {
			log.Printf("Warning: janitor failed to remove stale upload dir %q: %v", sessionPath, err)
			continue
		}
		sweptCount++
		sweptBytes += totalBytes
	}

	return sweptCount, sweptBytes, nil
}

func isOrphanedTempUploadFile(name string) bool {
	return strings.HasPrefix(name, "multipart-") ||
		(strings.HasPrefix(name, "chunk_") && strings.HasSuffix(name, ".part"))
}

func sweepMultipartSpills(ctx context.Context, dir string, now time.Time, maxAge time.Duration) (int, int64, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, 0, nil
		}
		log.Printf("Warning: janitor could not scan multipart spill dir %q: %v", dir, err)
		return 0, 0, nil
	}

	var (
		sweptCount int
		sweptBytes int64
	)
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return sweptCount, sweptBytes, err
		}
		if entry.Type()&os.ModeSymlink != 0 || entry.IsDir() {
			continue
		}
		if !isOrphanedTempUploadFile(entry.Name()) {
			continue
		}
		if sz, removed := removeMultipartSpillIfEligible(filepath.Join(dir, entry.Name()), now, maxAge); removed {
			sweptCount++
			sweptBytes += sz
		}
	}
	return sweptCount, sweptBytes, nil
}

func removeMultipartSpillIfEligible(filePath string, now time.Time, maxAge time.Duration) (int64, bool) {
	fi, statErr := os.Lstat(filePath)
	if statErr != nil || fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return 0, false
	}
	if maxAge > 0 && now.Sub(fi.ModTime().UTC()) < maxAge {
		return 0, false
	}
	size := fi.Size()
	if err := os.Remove(filePath); err != nil {
		if !os.IsNotExist(err) {
			log.Printf("Warning: janitor failed to remove orphaned temp upload file %q: %v", filePath, err)
		}
		return 0, false
	}
	if size < 0 {
		size = 0
	}
	return size, true
}

// sweepStaleWebDAVFiles removes stale `dav-upload-*` temporary staging files older than 24h
// inside the webdav staging directory while preserving the webdav directory itself.
func (s *JanitorService) sweepStaleWebDAVFiles(ctx context.Context, webdavDir string, now time.Time) (int, int64, error) {
	entries, err := os.ReadDir(webdavDir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, 0, nil
		}
		log.Printf("Warning: janitor could not scan webdav upload dir %q: %v", webdavDir, err)
		return 0, 0, nil
	}

	var (
		sweptCount int
		sweptBytes int64
	)
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return sweptCount, sweptBytes, err
		}
		if entry.Type()&os.ModeSymlink != 0 || entry.IsDir() {
			continue
		}
		if !strings.HasPrefix(entry.Name(), "dav-upload-") {
			continue
		}
		filePath := filepath.Join(webdavDir, entry.Name())
		fi, statErr := os.Lstat(filePath)
		if statErr != nil || fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if now.Sub(fi.ModTime().UTC()) < defaultStaleUploadAge {
			continue
		}
		size := fi.Size()
		if err := os.Remove(filePath); err != nil {
			if !os.IsNotExist(err) {
				log.Printf("Warning: janitor failed to remove stale webdav upload file %q: %v", filePath, err)
			}
			continue
		}
		sweptCount++
		if size > 0 {
			sweptBytes += size
		}
	}
	return sweptCount, sweptBytes, nil
}

// inspectUploadSessionDir returns the most recent modification time across dir and its
// immediate/nested files along with total byte size, ensuring active uploads receiving
// chunks are never evicted prematurely.
func inspectUploadSessionDir(dir string) (latestMod time.Time, totalBytes int64, ok bool) {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return time.Time{}, 0, false
	}
	latestMod = info.ModTime().UTC()

	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		fi, statErr := d.Info()
		if statErr != nil {
			return nil
		}
		if mt := fi.ModTime().UTC(); mt.After(latestMod) {
			latestMod = mt
		}
		if !d.IsDir() && fi.Size() > 0 {
			totalBytes += fi.Size()
		}
		return nil
	})
	return latestMod, totalBytes, true
}

// batchDeleteAndMeasure deletes purged objects in batches while skipping redundant
// storageBackend.Stat (S3 HeadObject) calls whenever knownSize > 0 is already available
// from the database (P1-11).
func (s *JanitorService) batchDeleteAndMeasure(ctx context.Context, targets []purgeTarget) (int64, error) {
	if len(targets) == 0 {
		return 0, nil
	}

	type measuredKey struct {
		key  string
		size int64
	}
	seen := make(map[string]struct{}, len(targets))
	toDelete := make([]string, 0, len(targets))
	measured := make([]measuredKey, 0, len(targets))
	var totalBytes int64

	for _, t := range targets {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		key := strings.TrimSpace(t.key)
		if key == "" || isReservedSystemKey(key) {
			continue
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}

		size := t.knownSize
		if size <= 0 {
			stSize, statErr := s.storageBackend.Stat(ctx, key)
			if statErr != nil && errors.Is(statErr, storage.ErrNotFound) {
				continue
			}
			if statErr != nil || stSize < 0 {
				size = 0
			} else {
				size = stSize
			}
		}
		toDelete = append(toDelete, key)
		measured = append(measured, measuredKey{key: key, size: size})
		totalBytes += size
	}

	if len(toDelete) == 0 {
		return 0, nil
	}

	if _, err := storage.DeleteBatch(ctx, s.storageBackend, toDelete); err != nil {
		log.Printf("Warning: janitor batch delete of %d purged objects reported errors: %v", len(toDelete), err)
		var reclaimed int64
		for _, m := range measured {
			if m.size <= 0 {
				continue
			}
			if _, statErr := s.storageBackend.Stat(ctx, m.key); errors.Is(statErr, storage.ErrNotFound) {
				reclaimed += m.size
			}
		}
		return reclaimed, nil
	}
	return totalBytes, nil
}

func collectFilePurgeTargets(f models.File, versions []models.FileVersion) []purgeTarget {
	seen := make(map[string]struct{}, 2+len(versions)*2)
	targets := make([]purgeTarget, 0, 2+len(versions)*2)
	add := func(k string, knownSize int64) {
		k = strings.TrimSpace(k)
		if k == "" || isReservedSystemKey(k) {
			return
		}
		if _, exists := seen[k]; exists {
			return
		}
		seen[k] = struct{}{}
		if knownSize < 0 {
			knownSize = 0
		}
		targets = append(targets, purgeTarget{key: k, knownSize: knownSize})
	}

	add(f.ObjectKey, f.EncryptedSize)
	add(f.ThumbnailKey, 0)
	for _, v := range versions {
		add(v.ObjectKey, v.EncryptedSize)
		add(v.ThumbnailKey, 0)
	}
	return targets
}

func isReservedSystemKey(key string) bool {
	return strings.HasPrefix(key, reservedSystemPrefix) || key == ManifestObjectKey
}
