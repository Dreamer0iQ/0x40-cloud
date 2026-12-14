package repositories

import (
	"context"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

type StarredFileRepository struct {
	db *gorm.DB
}

func NewStarredFileRepository(db *gorm.DB) *StarredFileRepository {
	return &StarredFileRepository{db: db}
}

// WithContext returns a shallow clone bound to ctx for request-scoped query cancellation.
func (r *StarredFileRepository) WithContext(ctx context.Context) *StarredFileRepository {
	if r == nil || ctx == nil {
		return r
	}
	return &StarredFileRepository{db: r.db.WithContext(ctx)}
}

func (r *StarredFileRepository) Create(starredFile *models.StarredFile) error {
	return r.db.Create(starredFile).Error
}

func (r *StarredFileRepository) Delete(userID uint, fileID uuid.UUID) error {
	return r.db.Where("user_id = ? AND file_id = ?", userID, fileID).Delete(&models.StarredFile{}).Error
}

func (r *StarredFileRepository) DeleteByFileID(fileID uuid.UUID) error {
	return r.db.Where("file_id = ?", fileID).Delete(&models.StarredFile{}).Error
}

func (r *StarredFileRepository) DeleteByUserID(userID uint) error {
	return r.db.Where("user_id = ?", userID).Delete(&models.StarredFile{}).Error
}

func (r *StarredFileRepository) IsStarred(userID uint, fileID uuid.UUID) (bool, error) {
	var count int64
	err := r.db.Model(&models.StarredFile{}).Where("user_id = ? AND file_id = ?", userID, fileID).Count(&count).Error
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func (r *StarredFileRepository) FindByUserID(userID uint) ([]uuid.UUID, error) {
	var starredFiles []models.StarredFile
	err := r.db.Where("user_id = ?", userID).Find(&starredFiles).Error
	if err != nil {
		return nil, err
	}

	fileIDs := make([]uuid.UUID, len(starredFiles))
	for i, sf := range starredFiles {
		fileIDs[i] = sf.FileID
	}
	return fileIDs, nil
}

func (r *StarredFileRepository) FindStarredFilesByUserID(userID uint) ([]models.File, error) {
	var files []models.File
	err := r.db.
		Joins("JOIN starred_files ON starred_files.file_id = files.id").
		Where("starred_files.user_id = ?", userID).
		Order("starred_files.starred_at DESC").
		Find(&files).Error
	return files, err
}

// GetStarredMap returns a map of starred file IDs from the given slice.
func (r *StarredFileRepository) GetStarredMap(userID uint, fileIDs []uuid.UUID) (map[uuid.UUID]bool, error) {
	starredMap := make(map[uuid.UUID]bool)
	if len(fileIDs) == 0 {
		return starredMap, nil
	}

	for start := 0; start < len(fileIDs); start += sqlInBatchSize {
		end := start + sqlInBatchSize
		if end > len(fileIDs) {
			end = len(fileIDs)
		}
		var starredFiles []models.StarredFile
		if err := r.db.Where("user_id = ? AND file_id IN ?", userID, fileIDs[start:end]).Find(&starredFiles).Error; err != nil {
			return nil, err
		}
		for _, sf := range starredFiles {
			starredMap[sf.FileID] = true
		}
	}
	return starredMap, nil
}
