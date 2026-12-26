package repositories

import (
	"context"
	"errors"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

type SessionRepository struct {
	db *gorm.DB
}

func NewSessionRepository(db *gorm.DB) *SessionRepository {
	return &SessionRepository{db: db}
}

func (r *SessionRepository) Create(session *models.Session) error {
	return r.db.Create(session).Error
}

func (r *SessionRepository) FindByID(id uuid.UUID) (*models.Session, error) {
	var session models.Session
	err := r.db.Where("id = ?", id).First(&session).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return &session, nil
}

func (r *SessionRepository) FindActiveByUserID(userID uint) ([]models.Session, error) {
	var sessions []models.Session
	err := r.db.
		Where("user_id = ? AND revoked_at IS NULL AND expires_at > ?", userID, time.Now().UTC()).
		Order("last_used_at DESC").
		Find(&sessions).Error
	if err != nil {
		return nil, err
	}
	return sessions, nil
}

func (r *SessionRepository) UpdateLastUsed(id uuid.UUID, t time.Time) error {
	return r.db.Model(&models.Session{}).
		Where("id = ?", id).
		Update("last_used_at", t).Error
}

func (r *SessionRepository) UpdateStepUpReverifiedAt(id uuid.UUID, verifiedAt time.Time) error {
	ts := verifiedAt.UTC()
	return r.db.Model(&models.Session{}).
		Where("id = ? AND revoked_at IS NULL", id).
		Updates(map[string]any{
			"step_up_verified_at":   ts,
			"step_up_reverified_at": ts,
		}).Error
}

func (r *SessionRepository) Revoke(id uuid.UUID) error {
	now := time.Now().UTC()
	return r.db.Model(&models.Session{}).
		Where("id = ? AND revoked_at IS NULL", id).
		Update("revoked_at", now).Error
}

func (r *SessionRepository) RevokeAllExcept(userID uint, exceptSessionID uuid.UUID) error {
	now := time.Now().UTC()
	return r.db.Model(&models.Session{}).
		Where("user_id = ? AND id <> ? AND revoked_at IS NULL", userID, exceptSessionID).
		Update("revoked_at", now).Error
}

func (r *SessionRepository) RevokeAllForUser(userID uint) error {
	now := time.Now().UTC()
	return r.db.Model(&models.Session{}).
		Where("user_id = ? AND revoked_at IS NULL", userID).
		Update("revoked_at", now).Error
}

func (r *SessionRepository) DeleteExpired() (int64, error) {
	return r.DeleteExpiredContext(context.Background())
}

// DeleteExpiredContext removes expired sessions while honoring ctx cancellation
// for clean background shutdown and distributed janitor lease fencing.
func (r *SessionRepository) DeleteExpiredContext(ctx context.Context) (int64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	res := r.db.WithContext(ctx).Where("expires_at < ?", time.Now().UTC()).Delete(&models.Session{})
	return res.RowsAffected, res.Error
}
