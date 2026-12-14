package repositories

import (
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

type SharedFileRepository struct {
	db *gorm.DB
}

func NewSharedFileRepository(db *gorm.DB) *SharedFileRepository {
	return &SharedFileRepository{db: db}
}

func (r *SharedFileRepository) Create(share *models.SharedFile) error {
	if err := r.db.Create(share).Error; err != nil {
		return err
	}
	share.HasPassword = share.PasswordHash != ""
	return nil
}

func (r *SharedFileRepository) GetByToken(token string) (*models.SharedFile, error) {
	var share models.SharedFile
	if err := r.db.Preload("File").Where("token = ?", token).First(&share).Error; err != nil {
		return nil, err
	}
	share.HasPassword = share.PasswordHash != ""
	return &share, nil
}

func (r *SharedFileRepository) GetByUserID(userID uint) ([]models.SharedFile, error) {
	var shares []models.SharedFile
	if err := r.db.Preload("File").Where("user_id = ?", userID).Order("created_at DESC").Find(&shares).Error; err != nil {
		return nil, err
	}
	for i := range shares {
		shares[i].HasPassword = shares[i].PasswordHash != ""
	}
	return shares, nil
}

func (r *SharedFileRepository) Delete(token string) error {
	return r.db.Where("token = ?", token).Delete(&models.SharedFile{}).Error
}

func (r *SharedFileRepository) DeleteByFileID(fileID uuid.UUID) error {
	return r.db.Where("file_id = ?", fileID).Delete(&models.SharedFile{}).Error
}

func (r *SharedFileRepository) DeleteByFileIDs(fileIDs []uuid.UUID) error {
	if len(fileIDs) == 0 {
		return nil
	}
	return r.db.Transaction(func(tx *gorm.DB) error {
		for start := 0; start < len(fileIDs); start += sqlInBatchSize {
			end := start + sqlInBatchSize
			if end > len(fileIDs) {
				end = len(fileIDs)
			}
			if err := tx.Where("file_id IN ?", fileIDs[start:end]).Delete(&models.SharedFile{}).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

// TryIncrementDownloads atomically increments the download counter only if the share
// is within its download limit and has not expired, eliminating TOCTOU races.
func (r *SharedFileRepository) TryIncrementDownloads(token string) (bool, error) {
	res := r.db.Model(&models.SharedFile{}).
		Where(`token = ? AND ("limit" IS NULL OR downloads < "limit") AND (expires_at IS NULL OR expires_at > ?)`, token, time.Now()).
		UpdateColumn("downloads", gorm.Expr("downloads + 1"))
	if res.Error != nil {
		return false, res.Error
	}
	return res.RowsAffected == 1, nil
}

// DeleteIfBurnAfterRead permanently deletes a share record if it is configured as burn_after_read.
func (r *SharedFileRepository) DeleteIfBurnAfterRead(token string) error {
	return r.db.Where("token = ? AND burn_after_read = true", token).Delete(&models.SharedFile{}).Error
}
