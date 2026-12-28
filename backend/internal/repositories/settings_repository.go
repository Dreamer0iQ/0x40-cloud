package repositories

import (
	"errors"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type SettingsRepository struct {
	db *gorm.DB
}

func NewSettingsRepository(db *gorm.DB) *SettingsRepository {
	return &SettingsRepository{db: db}
}

// DB returns the underlying *gorm.DB so SettingsService can persist multi-key updates
// atomically inside a single database transaction without requiring a separate SetDB call.
func (r *SettingsRepository) DB() *gorm.DB {
	if r == nil {
		return nil
	}
	return r.db
}

func (r *SettingsRepository) Get(key string) (*models.SystemSetting, error) {
	var setting models.SystemSetting
	err := r.db.Where("key = ?", key).First(&setting).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return &setting, nil
}

func (r *SettingsRepository) GetAll() ([]models.SystemSetting, error) {
	var settings []models.SystemSetting
	if err := r.db.Find(&settings).Error; err != nil {
		return nil, err
	}
	return settings, nil
}

func (r *SettingsRepository) Set(key, value string) error {
	setting := models.SystemSetting{
		Key:       key,
		Value:     value,
		UpdatedAt: time.Now().UTC(),
	}
	return r.db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "key"}},
		DoUpdates: clause.AssignmentColumns([]string{"value", "updated_at"}),
	}).Create(&setting).Error
}
