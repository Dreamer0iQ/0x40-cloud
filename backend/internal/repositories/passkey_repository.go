package repositories

import (
	"errors"
	"strings"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

type PasskeyRepository struct {
	db *gorm.DB
}

func NewPasskeyRepository(db *gorm.DB) *PasskeyRepository {
	return &PasskeyRepository{db: db}
}

func (r *PasskeyRepository) Create(cred *models.PasskeyCredential) error {
	if cred.ID == uuid.Nil {
		cred.ID = uuid.New()
	}
	return r.db.Create(cred).Error
}

func (r *PasskeyRepository) ListByUserID(userID uint) ([]models.PasskeyCredential, error) {
	var creds []models.PasskeyCredential
	err := r.db.
		Where("user_id = ?", userID).
		Order("created_at DESC").
		Find(&creds).Error
	if err != nil {
		return nil, err
	}
	return creds, nil
}

func (r *PasskeyRepository) FindByCredentialID(credentialID string) (*models.PasskeyCredential, error) {
	trimmed := strings.TrimSpace(credentialID)
	if trimmed == "" {
		return nil, nil
	}
	var cred models.PasskeyCredential
	err := r.db.Where("credential_id = ?", trimmed).First(&cred).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return &cred, nil
}

func (r *PasskeyRepository) UpdateCredentialJSON(id uuid.UUID, credentialJSON string, signCount uint32, lastUsedAt time.Time) error {
	return r.db.Model(&models.PasskeyCredential{}).
		Where("id = ?", id).
		Updates(map[string]any{
			"credential_json": credentialJSON,
			"sign_count":      signCount,
			"last_used_at":    lastUsedAt,
		}).Error
}

func (r *PasskeyRepository) DeleteByIDAndUserID(id uuid.UUID, userID uint) (bool, error) {
	res := r.db.
		Where("id = ? AND user_id = ?", id, userID).
		Delete(&models.PasskeyCredential{})
	if res.Error != nil {
		return false, res.Error
	}
	return res.RowsAffected > 0, nil
}
