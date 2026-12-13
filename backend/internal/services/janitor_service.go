package services

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/google/uuid"
)

const (
	defaultOrphanGracePeriod = 24 * time.Hour
	reservedSystemPrefix     = "_0x40/"
)

// JanitorFileStore defines file repository operations required by JanitorService.
type JanitorFileStore interface {
	FindTrashedOlderThan(cutoff time.Time) ([]models.File, error)
	DeletePermanently(id uuid.UUID) error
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

// Compile-time interface satisfaction checks.
var (
	_ JanitorFileStore    = (*repositories.FileRepository)(nil)
	_ JanitorVersionStore = (*repositories.FileVersionRepository)(nil)
	_ JanitorSessionStore = (*repositories.SessionRepository)(nil)
	_ JanitorTokenStore   = (*repositories.APITokenRepository)(nil)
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
	DurationMs             int64     `json:"duration_ms"`
	RanAt                  time.Time `json:"ran_at"`
}

// JanitorService performs trash auto-purge, orphaned storage object garbage collection,
// and expired session/token cleanup.
type JanitorService struct {
	storageBackend    storage.Backend
	fileStore         JanitorFileStore
	versionStore      JanitorVersionStore
	sessionStore      JanitorSessionStore
	tokenStore        JanitorTokenStore
	getRetentionDays  func() int
	orphanGracePeriod time.Duration
	nowFunc           func() time.Time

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
	return NewJanitorServiceWithStores(
		storageBackend,
		fStore,
		vStore,
		sStore,
		tStore,
		getRetentionDays,
		orphanGracePeriod,
	)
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
		getRetentionDays:  getRetentionDays,
		orphanGracePeriod: orphanGracePeriod,
		nowFunc:           time.Now,
	}
}

func (s *JanitorService) now() time.Time {
	if s.nowFunc != nil {
		return s.nowFunc()
	}
	return time.Now()
}

// Run executes a single serialized janitor cycle:
//  1. Trash auto-purge (files soft-deleted longer than trash_retention_days)
//  2. Orphaned storage object GC across users/ and thumbs/ (strictly preserving _0x40/ and grace period)
//  3. Expired session & API token DB cleanup
func (s *JanitorService) Run(ctx context.Context, dryRun bool) (*JanitorReport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	startMono := time.Now()
	now := s.now().UTC()
	report := &JanitorReport{
		DryRun: dryRun,
		RanAt:  now,
	}

	// Step 1: Trash Auto-Purge
	retentionDays := 0
	if s.getRetentionDays != nil {
		retentionDays = s.getRetentionDays()
	}
	if retentionDays > 0 && s.fileStore != nil {
		cutoff := now.Add(-time.Duration(retentionDays) * 24 * time.Hour)
		expiredFiles, err := s.fileStore.FindTrashedOlderThan(cutoff)
		if err != nil {
			return nil, fmt.Errorf("janitor: find trashed files older than %d days: %w", retentionDays, err)
		}

		for _, f := range expiredFiles {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if dryRun {
				continue
			}

			var versions []models.FileVersion
			if s.versionStore != nil {
				versions, err = s.versionStore.FindByFileID(f.ID)
				if err != nil {
					return nil, fmt.Errorf("janitor: load versions for trashed file %s: %w", f.ID, err)
				}
			}

			if err := s.fileStore.DeletePermanently(f.ID); err != nil {
				return nil, fmt.Errorf("janitor: permanently delete trashed file %s: %w", f.ID, err)
			}

			report.TrashedPurged++

			if s.storageBackend != nil {
				keysToDelete := collectFilePhysicalKeys(f, versions)
				for _, key := range keysToDelete {
					if err := ctx.Err(); err != nil {
						return nil, err
					}
					reclaimed := s.deleteObjectAndMeasure(ctx, key)
					report.BytesReclaimed += reclaimed
				}
			}
		}
	}

	// Step 2: Orphaned Object GC (users/ and thumbs/ only; strictly never _0x40/)
	if s.storageBackend != nil && s.fileStore != nil {
		referenced, err := s.fileStore.ListAllReferencedKeys()
		if err != nil {
			return nil, fmt.Errorf("janitor: list referenced storage keys: %w", err)
		}

		var candidates []storage.ObjectInfo
		for _, prefix := range []string{"users/", "thumbs/"} {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			err := s.storageBackend.List(ctx, prefix, func(obj storage.ObjectInfo) error {
				if err := ctx.Err(); err != nil {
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
				return nil, fmt.Errorf("janitor: list storage prefix %q: %w", prefix, err)
			}
		}

		for _, obj := range candidates {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if isReservedSystemKey(obj.Key) {
				continue
			}
			report.OrphansFound++
			if dryRun {
				continue
			}
			if err := s.storageBackend.Delete(ctx, obj.Key); err != nil {
				log.Printf("Warning: janitor failed to delete orphaned object %q: %v", obj.Key, err)
				continue
			}
			report.OrphansDeleted++
			report.BytesReclaimed += obj.Size
		}
	}

	// Step 3: Expired Sessions & API Tokens cleanup
	if !dryRun {
		if s.sessionStore != nil {
			deleted, err := s.sessionStore.DeleteExpired()
			if err != nil {
				return nil, fmt.Errorf("janitor: delete expired sessions: %w", err)
			}
			report.ExpiredSessionsDeleted = deleted
		}
		if s.tokenStore != nil {
			deleted, err := s.tokenStore.DeleteExpired()
			if err != nil {
				return nil, fmt.Errorf("janitor: delete expired API tokens: %w", err)
			}
			report.ExpiredTokensDeleted = deleted
		}
	}

	report.DurationMs = time.Since(startMono).Milliseconds()
	return report, nil
}

func (s *JanitorService) deleteObjectAndMeasure(ctx context.Context, key string) int64 {
	if key == "" || isReservedSystemKey(key) {
		return 0
	}
	size, statErr := s.storageBackend.Stat(ctx, key)
	if statErr != nil && errors.Is(statErr, storage.ErrNotFound) {
		return 0
	}
	if err := s.storageBackend.Delete(ctx, key); err != nil {
		log.Printf("Warning: janitor failed to delete purged object %q: %v", key, err)
		return 0
	}
	if statErr != nil || size < 0 {
		return 0
	}
	return size
}

func collectFilePhysicalKeys(f models.File, versions []models.FileVersion) []string {
	seen := make(map[string]struct{}, 2+len(versions)*2)
	keys := make([]string, 0, 2+len(versions)*2)
	add := func(k string) {
		k = strings.TrimSpace(k)
		if k == "" || isReservedSystemKey(k) {
			return
		}
		if _, exists := seen[k]; exists {
			return
		}
		seen[k] = struct{}{}
		keys = append(keys, k)
	}

	add(f.ObjectKey)
	add(f.ThumbnailKey)
	for _, v := range versions {
		add(v.ObjectKey)
		add(v.ThumbnailKey)
	}
	return keys
}

func isReservedSystemKey(key string) bool {
	return strings.HasPrefix(key, reservedSystemPrefix) || key == ManifestObjectKey
}
