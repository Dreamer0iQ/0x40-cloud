package repositories

import (
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

type FileVersionRepository struct {
	db *gorm.DB
}

func NewFileVersionRepository(db *gorm.DB) *FileVersionRepository {
	return &FileVersionRepository{db: db}
}

func (r *FileVersionRepository) Create(v *models.FileVersion) error {
	if v.ID == uuid.Nil {
		v.ID = uuid.New()
	}
	return r.db.Create(v).Error
}

func (r *FileVersionRepository) NextVersionNumber(fileID uuid.UUID) (int, error) {
	var row struct {
		Next int
	}
	err := r.db.Model(&models.FileVersion{}).
		Select("COALESCE(MAX(version_number), 0) + 1 AS next").
		Where("file_id = ?", fileID).
		Scan(&row).Error
	if err != nil {
		return 0, err
	}
	return row.Next, nil
}

func (r *FileVersionRepository) FindByFileID(fileID uuid.UUID) ([]models.FileVersion, error) {
	var versions []models.FileVersion
	err := r.db.Where("file_id = ?", fileID).
		Order("version_number DESC").
		Find(&versions).Error
	return versions, err
}

func (r *FileVersionRepository) FindByID(id uuid.UUID) (*models.FileVersion, error) {
	var version models.FileVersion
	if err := r.db.Where("id = ?", id).First(&version).Error; err != nil {
		return nil, err
	}
	return &version, nil
}

func (r *FileVersionRepository) Delete(id uuid.UUID) error {
	return r.db.Where("id = ?", id).Delete(&models.FileVersion{}).Error
}

// DeleteByFileID removes all version records for fileID in a transaction and
// returns the deleted rows so the caller can remove their physical storage objects.
func (r *FileVersionRepository) DeleteByFileID(fileID uuid.UUID) ([]models.FileVersion, error) {
	var deleted []models.FileVersion
	err := r.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("file_id = ?", fileID).
			Order("version_number ASC").
			Find(&deleted).Error; err != nil {
			return err
		}
		if len(deleted) == 0 {
			return nil
		}
		return tx.Where("file_id = ?", fileID).Delete(&models.FileVersion{}).Error
	})
	if err != nil {
		return nil, err
	}
	return deleted, nil
}

// PruneOldest deletes versions beyond the top `keep` newest for fileID in a transaction
// and returns the deleted rows so the caller can remove their physical storage objects.
func (r *FileVersionRepository) PruneOldest(fileID uuid.UUID, keep int) ([]models.FileVersion, error) {
	if keep < 0 {
		keep = 0
	}

	var pruned []models.FileVersion
	err := r.db.Transaction(func(tx *gorm.DB) error {
		var all []models.FileVersion
		if err := tx.Where("file_id = ?", fileID).
			Order("version_number DESC, created_at DESC").
			Find(&all).Error; err != nil {
			return err
		}
		if len(all) <= keep {
			return nil
		}

		pruned = all[keep:]
		ids := make([]uuid.UUID, len(pruned))
		for i, v := range pruned {
			ids[i] = v.ID
		}
		for start := 0; start < len(ids); start += sqlInBatchSize {
			end := start + sqlInBatchSize
			if end > len(ids) {
				end = len(ids)
			}
			if err := tx.Where("id IN ?", ids[start:end]).Delete(&models.FileVersion{}).Error; err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return pruned, nil
}

func (r *FileVersionRepository) FindAll() ([]models.FileVersion, error) {
	var versions []models.FileVersion
	err := r.db.Order("user_id ASC, file_id ASC, version_number ASC").Find(&versions).Error
	return versions, err
}

func (r *FileVersionRepository) GetTotalSizeByUserID(userID uint) (int64, error) {
	var row struct {
		TotalSize int64
	}
	err := r.db.Model(&models.FileVersion{}).
		Select("COALESCE(SUM(size), 0) AS total_size").
		Where("user_id = ?", userID).
		Scan(&row).Error
	if err != nil {
		return 0, err
	}
	return row.TotalSize, nil
}
