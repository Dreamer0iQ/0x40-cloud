package repositories

import (
	"context"
	"errors"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

type APITokenRepository struct {
	db *gorm.DB
}

func NewAPITokenRepository(db *gorm.DB) *APITokenRepository {
	return &APITokenRepository{db: db}
}

func (r *APITokenRepository) Create(token *models.APIToken) error {
	return r.db.Create(token).Error
}

func (r *APITokenRepository) FindByHash(tokenHash string) (*models.APIToken, error) {
	var token models.APIToken
	err := r.db.Where("token_hash = ?", tokenHash).First(&token).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return &token, nil
}

func (r *APITokenRepository) FindByID(id uuid.UUID) (*models.APIToken, error) {
	var token models.APIToken
	err := r.db.Where("id = ?", id).First(&token).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return &token, nil
}

func (r *APITokenRepository) FindActiveByUserID(userID uint) ([]models.APIToken, error) {
	var tokens []models.APIToken
	err := r.db.
		Where("user_id = ? AND revoked_at IS NULL", userID).
		Order("created_at DESC").
		Find(&tokens).Error
	if err != nil {
		return nil, err
	}
	return tokens, nil
}

func (r *APITokenRepository) UpdateLastUsed(id uuid.UUID, t time.Time) error {
	return r.db.Model(&models.APIToken{}).
		Where("id = ?", id).
		Update("last_used_at", t).Error
}

func (r *APITokenRepository) Revoke(id uuid.UUID) error {
	now := time.Now().UTC()
	return r.db.Model(&models.APIToken{}).
		Where("id = ? AND revoked_at IS NULL", id).
		Update("revoked_at", now).Error
}

func (r *APITokenRepository) RevokeAllForUser(userID uint) error {
	now := time.Now().UTC()
	return r.db.Model(&models.APIToken{}).
		Where("user_id = ? AND revoked_at IS NULL", userID).
		Update("revoked_at", now).Error
}

func (r *APITokenRepository) DeleteExpired() (int64, error) {
	return r.DeleteExpiredContext(context.Background())
}

// DeleteExpiredContext removes expired API tokens while honoring ctx cancellation
// for clean background shutdown and distributed janitor lease fencing.
func (r *APITokenRepository) DeleteExpiredContext(ctx context.Context) (int64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	res := r.db.WithContext(ctx).Where("expires_at IS NOT NULL AND expires_at < ?", time.Now().UTC()).Delete(&models.APIToken{})
	return res.RowsAffected, res.Error
}
