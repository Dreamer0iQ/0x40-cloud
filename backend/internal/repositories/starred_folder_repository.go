package repositories

import (
	"context"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"gorm.io/gorm"
)

type StarredFolderRepository struct {
	db *gorm.DB
}

func NewStarredFolderRepository(db *gorm.DB) *StarredFolderRepository {
	return &StarredFolderRepository{db: db}
}

// WithContext returns a shallow clone bound to ctx for request-scoped query cancellation.
func (r *StarredFolderRepository) WithContext(ctx context.Context) *StarredFolderRepository {
	if r == nil || ctx == nil {
		return r
	}
	return &StarredFolderRepository{db: r.db.WithContext(ctx)}
}

func (r *StarredFolderRepository) Create(starredFolder *models.StarredFolder) error {
	return r.db.Create(starredFolder).Error
}

func (r *StarredFolderRepository) Delete(userID uint, folderPath string) error {
	return r.db.Where("user_id = ? AND folder_path = ?", userID, folderPath).Delete(&models.StarredFolder{}).Error
}

func (r *StarredFolderRepository) DeleteByUserID(userID uint) error {
	return r.db.Where("user_id = ?", userID).Delete(&models.StarredFolder{}).Error
}

func (r *StarredFolderRepository) IsStarred(userID uint, folderPath string) (bool, error) {
	var count int64
	err := r.db.Model(&models.StarredFolder{}).Where("user_id = ? AND folder_path = ?", userID, folderPath).Count(&count).Error
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func (r *StarredFolderRepository) GetStarredMap(userID uint, folderPaths []string) (map[string]bool, error) {
	result := make(map[string]bool)
	if len(folderPaths) == 0 {
		return result, nil
	}

	for start := 0; start < len(folderPaths); start += sqlInBatchSize {
		end := start + sqlInBatchSize
		if end > len(folderPaths) {
			end = len(folderPaths)
		}
		var starredFolders []models.StarredFolder
		if err := r.db.Where("user_id = ? AND folder_path IN ?", userID, folderPaths[start:end]).Find(&starredFolders).Error; err != nil {
			return nil, err
		}
		for _, sf := range starredFolders {
			result[sf.FolderPath] = true
		}
	}
	return result, nil
}

func (r *StarredFolderRepository) FindStarredFoldersByUserID(userID uint) ([]models.StarredFolder, error) {
	var folders []models.StarredFolder
	err := r.db.Where("user_id = ?", userID).Find(&folders).Error
	return folders, err
}
