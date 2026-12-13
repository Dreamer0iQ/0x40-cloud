package services

import (
	"context"
	"fmt"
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
	ActivityTTL       = 90 * 24 * time.Hour
	maxActivityPerKey = 20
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
	mu   sync.RWMutex
	sets map[string]*memActivitySet
}

func newMemActivityStore() *memActivityStore {
	return &memActivityStore{
		sets: make(map[string]*memActivitySet),
	}
}

func (m *memActivityStore) add(key, member string, score float64, ttl time.Duration, maxItems int) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now()
	set, ok := m.sets[key]
	if !ok || !now.Before(set.expiresAt) {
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
}

type ActivityService struct {
	redis    *redis.Client
	mem      *memActivityStore
	fileRepo *repositories.FileRepository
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

	if err := s.redis.ZAdd(ctx, key, redis.Z{
		Score:  timestamp,
		Member: fileID.String(),
	}).Err(); err != nil {
		return fmt.Errorf("failed to record activity: %w", err)
	}

	if err := s.redis.Expire(ctx, key, ActivityTTL).Err(); err != nil {
		return fmt.Errorf("failed to set TTL: %w", err)
	}

	if err := s.redis.ZRemRangeByRank(ctx, key, 0, -21).Err(); err != nil {
		return fmt.Errorf("failed to trim activity: %w", err)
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

	files, err := s.fileRepo.FindByIDs(uuids, userID)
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

	files, err := s.fileRepo.FindByIDs(uuids, userID)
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
