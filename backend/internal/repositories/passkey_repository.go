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

// UpdateCredentialJSONAtomic atomically persists updated WebAuthn credential state
// using compare-and-swap on sign_count so concurrent assertions or counter downgrades
// fail closed without bypassing clone detection:
//   - When prevSignCount == 0 && newSignCount == 0: requires sign_count = 0 (preserving
//     legitimate zero-counter authenticators such as iCloud Keychain / Windows Hello).
//   - Otherwise: requires sign_count = prevSignCount AND sign_count < newSignCount.
func (r *PasskeyRepository) UpdateCredentialJSONAtomic(
	id uuid.UUID,
	prevSignCount, newSignCount uint32,
	credentialJSON string,
	lastUsedAt time.Time,
) (bool, error) {
	updates := map[string]any{
		"credential_json": credentialJSON,
		"sign_count":      newSignCount,
		"last_used_at":    lastUsedAt,
	}

	var res *gorm.DB
	if prevSignCount == 0 && newSignCount == 0 {
		res = r.db.Model(&models.PasskeyCredential{}).
			Where("id = ? AND sign_count = 0", id).
			Updates(updates)
	} else {
		if newSignCount <= prevSignCount {
			return false, nil
		}
		res = r.db.Model(&models.PasskeyCredential{}).
			Where("id = ? AND sign_count = ? AND sign_count < ?", id, prevSignCount, newSignCount).
			Updates(updates)
	}
	if res.Error != nil {
		return false, res.Error
	}
	return res.RowsAffected == 1, nil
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
