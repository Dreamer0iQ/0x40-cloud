package repositories

import (
	"context"
	"errors"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"gorm.io/gorm"
)

type DropBoxRepository struct {
	db *gorm.DB
}

func NewDropBoxRepository(db *gorm.DB) *DropBoxRepository {
	return &DropBoxRepository{db: db}
}

// WithContext returns a shallow clone bound to ctx for request-scoped query cancellation.
func (r *DropBoxRepository) WithContext(ctx context.Context) *DropBoxRepository {
	if r == nil || ctx == nil {
		return r
	}
	return &DropBoxRepository{db: r.db.WithContext(ctx)}
}

func (r *DropBoxRepository) Create(box *models.DropBox) error {
	if err := r.db.Create(box).Error; err != nil {
		return err
	}
	box.HasPassword = box.PasswordHash != ""
	return nil
}

func (r *DropBoxRepository) GetByToken(token string) (*models.DropBox, error) {
	var box models.DropBox
	if err := r.db.Where("token = ?", token).First(&box).Error; err != nil {
		return nil, err
	}
	box.HasPassword = box.PasswordHash != ""
	return &box, nil
}

func (r *DropBoxRepository) GetByUserID(userID uint) ([]models.DropBox, error) {
	var boxes []models.DropBox
	if err := r.db.Where("user_id = ?", userID).Order("created_at DESC").Find(&boxes).Error; err != nil {
		return nil, err
	}
	for i := range boxes {
		boxes[i].HasPassword = boxes[i].PasswordHash != ""
	}
	return boxes, nil
}

func (r *DropBoxRepository) Update(box *models.DropBox) error {
	if err := r.db.Save(box).Error; err != nil {
		return err
	}
	box.HasPassword = box.PasswordHash != ""
	return nil
}

func (r *DropBoxRepository) Delete(token string) error {
	return r.db.Where("token = ?", token).Delete(&models.DropBox{}).Error
}

func (r *DropBoxRepository) FindByIDForUser(id, userID uint) (*models.DropBox, error) {
	var box models.DropBox
	if err := r.db.Where("id = ? AND user_id = ?", id, userID).First(&box).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, err
	}
	box.HasPassword = box.PasswordHash != ""
	return &box, nil
}

func (r *DropBoxRepository) DeactivateByUserID(userID uint) (int64, error) {
	res := r.db.Model(&models.DropBox{}).
		Where("user_id = ? AND is_active = ?", userID, true).
		Update("is_active", false)
	return res.RowsAffected, res.Error
}

func (r *DropBoxRepository) DeleteByIDForUser(id, userID uint) (bool, error) {
	res := r.db.Where("id = ? AND user_id = ?", id, userID).Delete(&models.DropBox{})
	return res.RowsAffected > 0, res.Error
}

func (r *DropBoxRepository) DeleteAllByUserID(userID uint) (int64, error) {
	res := r.db.Where("user_id = ?", userID).Delete(&models.DropBox{})
	return res.RowsAffected, res.Error
}

// TryReserveUpload atomically reserves an upload slot and byte quota in a single SQL UPDATE,
// enforcing is_active, expires_at, max_files, and max_total_size without TOCTOU races.
func (r *DropBoxRepository) TryReserveUpload(token string, fileSize int64) (bool, error) {
	now := time.Now().UTC()
	res := r.db.Model(&models.DropBox{}).
		Where(
			`token = ? AND is_active = true AND (expires_at IS NULL OR expires_at > ?) AND (max_files IS NULL OR upload_count < max_files) AND (max_total_size <= 0 OR total_uploaded_bytes + ? <= max_total_size)`,
			token, now, fileSize,
		).
		Updates(map[string]any{
			"upload_count":         gorm.Expr("upload_count + 1"),
			"total_uploaded_bytes": gorm.Expr("total_uploaded_bytes + ?", fileSize),
		})
	if res.Error != nil {
		return false, res.Error
	}
	return res.RowsAffected == 1, nil
}

// ReleaseUploadReservation compensates for a reserved upload slot when subsequent
// file storage or quota enforcement fails.
func (r *DropBoxRepository) ReleaseUploadReservation(token string, fileSize int64) error {
	return r.db.Model(&models.DropBox{}).
		Where("token = ?", token).
		Updates(map[string]any{
			"upload_count":         gorm.Expr("CASE WHEN upload_count > 0 THEN upload_count - 1 ELSE 0 END"),
			"total_uploaded_bytes": gorm.Expr("CASE WHEN total_uploaded_bytes > ? THEN total_uploaded_bytes - ? ELSE 0 END", fileSize, fileSize),
		}).Error
}
