package repositories

import (
	"sort"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"gorm.io/gorm"
)

type EncryptionKeyRepository struct {
	db *gorm.DB
}

func NewEncryptionKeyRepository(db *gorm.DB) *EncryptionKeyRepository {
	return &EncryptionKeyRepository{db: db}
}

func (r *EncryptionKeyRepository) FindAll() ([]models.EncryptionKey, error) {
	var keys []models.EncryptionKey
	err := r.db.Order("kek_id ASC").Find(&keys).Error
	return keys, err
}

func (r *EncryptionKeyRepository) FindActive() (*models.EncryptionKey, error) {
	var key models.EncryptionKey
	err := r.db.Where("is_active = ?", true).Order("kek_id DESC").First(&key).Error
	if err != nil {
		return nil, err
	}
	return &key, nil
}

func (r *EncryptionKeyRepository) Create(k *models.EncryptionKey) error {
	return r.db.Create(k).Error
}

// RotateActivate deactivates all currently active KEKs (setting rotated_at = now)
// and inserts newKey as the active KEK in a single atomic database transaction.
func (r *EncryptionKeyRepository) RotateActivate(newKey *models.EncryptionKey) error {
	return r.db.Transaction(func(tx *gorm.DB) error {
		now := time.Now().UTC()
		if err := tx.Model(&models.EncryptionKey{}).
			Where("is_active = ?", true).
			Updates(map[string]any{
				"is_active":  false,
				"rotated_at": now,
			}).Error; err != nil {
			return err
		}

		newKey.IsActive = true
		newKey.RotatedAt = nil
		if newKey.CreatedAt.IsZero() {
			newKey.CreatedAt = now
		}
		return tx.Create(newKey).Error
	})
}

// UpdateWrappedBulk re-saves wrapped_kek values for all provided kek_id entries
// inside a single atomic transaction during O(1) master key rotation.
func (r *EncryptionKeyRepository) UpdateWrappedBulk(updates map[uint32]string) error {
	if len(updates) == 0 {
		return nil
	}

	ids := make([]uint32, 0, len(updates))
	for id := range updates {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

	return r.db.Transaction(func(tx *gorm.DB) error {
		for _, id := range ids {
			res := tx.Model(&models.EncryptionKey{}).
				Where("kek_id = ?", id).
				Update("wrapped_kek", updates[id])
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected == 0 {
				return gorm.ErrRecordNotFound
			}
		}
		return nil
	})
}
