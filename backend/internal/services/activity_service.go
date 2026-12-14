package services

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

type ActivityType string

const (
	ActivityView     ActivityType = "view"
	ActivityDownload ActivityType = "download"
)

const (
	// ActivityTTL is the retention period for user file activity (90 days).
	ActivityTTL                = 90 * 24 * time.Hour
	maxActivityPerKey          = 20
	maxMemActivityKeys         = 50_000
	memActivityGCInterval      = time.Minute
	activityAsyncQueueCapacity = 1024
	activityAsyncRecordTimeout = 5 * time.Second
)

type memActivitySet struct {
	entries   map[string]float64
	expiresAt time.Time
}

type memScoredMember struct {
	member string
	score  float64
}

type memActivityStore struct {
	mu      sync.RWMutex
	sets    map[string]*memActivitySet
	maxSets int
	lastGC  time.Time
}

func newMemActivityStore() *memActivityStore {
	return &memActivityStore{
		sets:    make(map[string]*memActivitySet),
		maxSets: maxMemActivityKeys,
		lastGC:  time.Now(),
	}
}

func (m *memActivityStore) evictExpiredLocked(now time.Time) {
	for k, set := range m.sets {
		if !now.Before(set.expiresAt) {
			delete(m.sets, k)
		}
	}
	m.lastGC = now
}

func (m *memActivityStore) evictExpired(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.evictExpiredLocked(now)
}

func (m *memActivityStore) add(key, member string, score float64, ttl time.Duration, maxItems int) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now()
	maxSets := m.maxSets
	if maxSets <= 0 {
		maxSets = maxMemActivityKeys
	}
	if len(m.sets) >= maxSets || (len(m.sets) > 256 && now.Sub(m.lastGC) >= memActivityGCInterval) {
		m.evictExpiredLocked(now)
	}

	set, ok := m.sets[key]
	if !ok || !now.Before(set.expiresAt) {
		if !ok && len(m.sets) >= maxSets {
			// Evict earliest-expiring key so memActivityStore remains strictly bounded.
			var oldestKey string
			var oldestExp time.Time
			for k, s := range m.sets {
				if oldestKey == "" || s.expiresAt.Before(oldestExp) {
					oldestKey = k
					oldestExp = s.expiresAt
				}
			}
			if oldestKey != "" {
				delete(m.sets, oldestKey)
			}
		}
		set = &memActivitySet{
			entries: make(map[string]float64),
		}
		m.sets[key] = set
	}
	set.entries[member] = score
	set.expiresAt = now.Add(ttl)

	if len(set.entries) > maxItems {
		ranked := make([]memScoredMember, 0, len(set.entries))
		for id, sc := range set.entries {
			ranked = append(ranked, memScoredMember{member: id, score: sc})
		}
		sort.Slice(ranked, func(i, j int) bool {
			if ranked[i].score != ranked[j].score {
				return ranked[i].score > ranked[j].score
			}
			return ranked[i].member < ranked[j].member
		})
		trimmed := make(map[string]float64, maxItems)
		for i := 0; i < maxItems && i < len(ranked); i++ {
			trimmed[ranked[i].member] = ranked[i].score
		}
		set.entries = trimmed
	}
}

func (m *memActivityStore) revRangeWithScores(key string, limit int) []memScoredMember {
	if limit <= 0 {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	set, ok := m.sets[key]
	if !ok || !time.Now().Before(set.expiresAt) || len(set.entries) == 0 {
		return nil
	}

	ranked := make([]memScoredMember, 0, len(set.entries))
	for id, sc := range set.entries {
		ranked = append(ranked, memScoredMember{member: id, score: sc})
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].score != ranked[j].score {
			return ranked[i].score > ranked[j].score
		}
		return ranked[i].member < ranked[j].member
	})
	if len(ranked) > limit {
		ranked = ranked[:limit]
	}
	return ranked
}

func (m *memActivityStore) card(key string) int64 {
	m.mu.RLock()
	defer m.mu.RUnlock()

	set, ok := m.sets[key]
	if !ok || !time.Now().Before(set.expiresAt) {
		return 0
	}
	return int64(len(set.entries))
}

func (m *memActivityStore) remRangeByScore(key string, maxScore float64) {
	m.mu.Lock()
	defer m.mu.Unlock()

	set, ok := m.sets[key]
	if !ok {
		return
	}
	if !time.Now().Before(set.expiresAt) {
		delete(m.sets, key)
		return
	}
	for id, sc := range set.entries {
		if sc <= maxScore {
			delete(set.entries, id)
		}
	}
	if len(set.entries) == 0 {
		delete(m.sets, key)
	}
}

type activityRecordTask struct {
	userID       uint
	fileID       uuid.UUID
	activityType ActivityType
}

type ActivityService struct {
	redis    *redis.Client
	mem      *memActivityStore
	fileRepo *repositories.FileRepository

	asyncMu      sync.Mutex
	asyncQueue   chan activityRecordTask
	asyncStopCh  chan struct{}
	asyncDoneCh  chan struct{}
	asyncCtx     context.Context
	asyncCancel  context.CancelFunc
	asyncStarted bool
	asyncClosed  bool
}

func NewActivityService(redisClient *redis.Client, fileRepo *repositories.FileRepository) *ActivityService {
	var mem *memActivityStore
	if redisClient == nil {
		mem = newMemActivityStore()
	}
	return &ActivityService{
		redis:    redisClient,
		mem:      mem,
		fileRepo: fileRepo,
	}
}

// RecordActivityAsync enqueues a best-effort activity update onto a bounded worker queue
// without spawning unbounded per-request goroutines (P1-3). If the queue is full or the
// service is shutting down, the event is dropped rather than blocking downloads.
func (s *ActivityService) RecordActivityAsync(userID uint, fileID uuid.UUID, activityType ActivityType) {
	if s == nil {
		return
	}

	s.asyncMu.Lock()
	if s.asyncClosed {
		s.asyncMu.Unlock()
		return
	}
	if !s.asyncStarted {
		s.asyncQueue = make(chan activityRecordTask, activityAsyncQueueCapacity)
		s.asyncStopCh = make(chan struct{})
		s.asyncDoneCh = make(chan struct{})
		s.asyncCtx, s.asyncCancel = context.WithCancel(context.Background())
		s.asyncStarted = true
		go s.activityWorker(s.asyncCtx, s.asyncQueue, s.asyncStopCh, s.asyncDoneCh)
	}
	q := s.asyncQueue
	stopCh := s.asyncStopCh
	s.asyncMu.Unlock()

	select {
	case <-stopCh:
		return
	case q <- activityRecordTask{userID: userID, fileID: fileID, activityType: activityType}:
	default:
		// Bounded queue full: drop best-effort activity event to keep downloads non-blocking.
	}
}

func (s *ActivityService) activityWorker(baseCtx context.Context, q <-chan activityRecordTask, stopCh <-chan struct{}, doneCh chan struct{}) {
	defer close(doneCh)
	process := func(task activityRecordTask) {
		recCtx, cancel := context.WithTimeout(baseCtx, activityAsyncRecordTimeout)
		if err := s.RecordActivity(recCtx, task.userID, task.fileID, task.activityType); err != nil && !errors.Is(err, context.Canceled) {
			log.Printf("Warning: failed to record %s activity: %v", task.activityType, err)
		}
		cancel()
	}
	for {
		select {
		case task := <-q:
			process(task)
		case <-stopCh:
			for {
				select {
				case task := <-q:
					if baseCtx.Err() != nil {
						return
					}
					process(task)
				default:
					return
				}
			}
		}
	}
}

// Close stops accepting new asynchronous activity events, flushes buffered events while ctx
// remains active, cancels any in-flight work if ctx expires, and waits for the worker to exit (P1-3).
func (s *ActivityService) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}

	s.asyncMu.Lock()
	alreadyClosed := s.asyncClosed
	s.asyncClosed = true
	started := s.asyncStarted
	stopCh := s.asyncStopCh
	doneCh := s.asyncDoneCh
	cancel := s.asyncCancel
	s.asyncMu.Unlock()

	if !started {
		return nil
	}
	if !alreadyClosed {
		close(stopCh)
	}

	if ctx == nil {
		<-doneCh
		if cancel != nil {
			cancel()
		}
		return nil
	}

	select {
	case <-doneCh:
		if cancel != nil {
			cancel()
		}
		return nil
	case <-ctx.Done():
		if cancel != nil {
			cancel()
		}
		<-doneCh
		return ctx.Err()
	}
}

func (s *ActivityService) RecordActivity(ctx context.Context, userID uint, fileID uuid.UUID, activityType ActivityType) error {
	key := fmt.Sprintf("user:%d:file_%s", userID, activityType)
	if s.redis == nil {
		if s.mem == nil {
			return nil
		}
		score := float64(time.Now().UnixNano()) / 1e9
		s.mem.add(key, fileID.String(), score, ActivityTTL, maxActivityPerKey)
		return nil
	}

	timestamp := float64(time.Now().Unix())

	pipe := s.redis.Pipeline()
	pipe.ZAdd(ctx, key, redis.Z{
		Score:  timestamp,
		Member: fileID.String(),
	})
	pipe.Expire(ctx, key, ActivityTTL)
	pipe.ZRemRangeByRank(ctx, key, 0, -21)
	if _, err := pipe.Exec(ctx); err != nil {
		return fmt.Errorf("failed to record activity: %w", err)
	}

	return nil
}

func (s *ActivityService) GetRecentActivity(ctx context.Context, userID uint, activityType ActivityType, limit int) ([]models.File, error) {
	if limit <= 0 {
		return []models.File{}, nil
	}
	key := fmt.Sprintf("user:%d:file_%s", userID, activityType)

	var fileIDs []string
	if s.redis == nil {
		if s.mem == nil {
			return []models.File{}, nil
		}
		items := s.mem.revRangeWithScores(key, limit)
		fileIDs = make([]string, 0, len(items))
		for _, item := range items {
			fileIDs = append(fileIDs, item.member)
		}
	} else {
		var err error
		fileIDs, err = s.redis.ZRevRange(ctx, key, 0, int64(limit-1)).Result()
		if err != nil {
			return nil, fmt.Errorf("failed to get recent activity: %w", err)
		}
	}

	if len(fileIDs) == 0 {
		return []models.File{}, nil
	}

	uuids := make([]uuid.UUID, 0, len(fileIDs))
	for _, idStr := range fileIDs {
		id, err := uuid.Parse(idStr)
		if err != nil {
			continue
		}
		uuids = append(uuids, id)
	}

	files, err := s.fileRepo.WithContext(ctx).FindByIDs(uuids, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to get files: %w", err)
	}

	fileMap := make(map[uuid.UUID]*models.File, len(files))
	for i := range files {
		fileMap[files[i].ID] = &files[i]
	}

	sortedFiles := make([]models.File, 0, len(uuids))
	for _, id := range uuids {
		if file, ok := fileMap[id]; ok {
			sortedFiles = append(sortedFiles, *file)
		}
	}

	return sortedFiles, nil
}

func (s *ActivityService) GetSuggestedFiles(ctx context.Context, userID uint, limit int) ([]models.File, error) {
	if limit <= 0 {
		return []models.File{}, nil
	}
	viewKey := fmt.Sprintf("user:%d:file_%s", userID, ActivityView)
	downloadKey := fmt.Sprintf("user:%d:file_%s", userID, ActivityDownload)

	scoreMap := make(map[string]float64)
	if s.redis == nil {
		if s.mem == nil {
			return []models.File{}, nil
		}
		for _, item := range s.mem.revRangeWithScores(viewKey, limit*2) {
			scoreMap[item.member] = item.score
		}
		for _, item := range s.mem.revRangeWithScores(downloadKey, limit*2) {
			scoreMap[item.member] += item.score + 1000000
		}
	} else {
		views, _ := s.redis.ZRevRangeWithScores(ctx, viewKey, 0, int64(limit*2-1)).Result()
		downloads, _ := s.redis.ZRevRangeWithScores(ctx, downloadKey, 0, int64(limit*2-1)).Result()

		for _, z := range views {
			if fileID, ok := z.Member.(string); ok {
				scoreMap[fileID] = z.Score
			}
		}
		for _, z := range downloads {
			if fileID, ok := z.Member.(string); ok {
				scoreMap[fileID] += z.Score + 1000000
			}
		}
	}

	type scoredFile struct {
		id    string
		score float64
	}
	scored := make([]scoredFile, 0, len(scoreMap))
	for id, score := range scoreMap {
		scored = append(scored, scoredFile{id, score})
	}

	sort.Slice(scored, func(i, j int) bool {
		if scored[i].score != scored[j].score {
			return scored[i].score > scored[j].score
		}
		return scored[i].id < scored[j].id
	})

	topN := limit
	if len(scored) < topN {
		topN = len(scored)
	}

	uuids := make([]uuid.UUID, 0, topN)
	for i := 0; i < topN; i++ {
		id, err := uuid.Parse(scored[i].id)
		if err != nil {
			continue
		}
		uuids = append(uuids, id)
	}

	if len(uuids) == 0 {
		return []models.File{}, nil
	}

	files, err := s.fileRepo.WithContext(ctx).FindByIDs(uuids, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to get files: %w", err)
	}

	fileMap := make(map[uuid.UUID]*models.File, len(files))
	for i := range files {
		fileMap[files[i].ID] = &files[i]
	}

	ordered := make([]models.File, 0, len(uuids))
	for _, id := range uuids {
		if f, ok := fileMap[id]; ok {
			ordered = append(ordered, *f)
		}
	}

	return ordered, nil
}

func (s *ActivityService) GetActivityStats(ctx context.Context, userID uint) (map[string]int64, error) {
	stats := make(map[string]int64)
	viewKey := fmt.Sprintf("user:%d:file_%s", userID, ActivityView)
	downloadKey := fmt.Sprintf("user:%d:file_%s", userID, ActivityDownload)

	if s.redis == nil {
		if s.mem == nil {
			stats["views"] = 0
			stats["downloads"] = 0
			return stats, nil
		}
		stats["views"] = s.mem.card(viewKey)
		stats["downloads"] = s.mem.card(downloadKey)
		return stats, nil
	}

	viewCount, err := s.redis.ZCard(ctx, viewKey).Result()
	if err != nil {
		return nil, err
	}

	downloadCount, err := s.redis.ZCard(ctx, downloadKey).Result()
	if err != nil {
		return nil, err
	}

	stats["views"] = viewCount
	stats["downloads"] = downloadCount

	return stats, nil
}

func (s *ActivityService) CleanOldActivity(ctx context.Context, userID uint, olderThan time.Duration) error {
	timestamp := float64(time.Now().Add(-olderThan).Unix())

	viewKey := fmt.Sprintf("user:%d:file_%s", userID, ActivityView)
	downloadKey := fmt.Sprintf("user:%d:file_%s", userID, ActivityDownload)

	if s.redis == nil {
		if s.mem == nil {
			return nil
		}
		s.mem.remRangeByScore(viewKey, timestamp)
		s.mem.remRangeByScore(downloadKey, timestamp)
		return nil
	}

	if err := s.redis.ZRemRangeByScore(ctx, viewKey, "0", strconv.FormatFloat(timestamp, 'f', 0, 64)).Err(); err != nil {
		return err
	}

	if err := s.redis.ZRemRangeByScore(ctx, downloadKey, "0", strconv.FormatFloat(timestamp, 'f', 0, 64)).Err(); err != nil {
		return err
	}

	return nil
}
