package repositories

import (
	"errors"
	"strings"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"gorm.io/gorm"
)

const (
	DefaultAuditLimit = 50
	MaxAuditLimit     = 200
)

type AuditRepository struct {
	db *gorm.DB
}

func NewAuditRepository(db *gorm.DB) *AuditRepository {
	return &AuditRepository{db: db}
}

func (r *AuditRepository) Append(entry *models.AuditLog) error {
	return r.db.Create(entry).Error
}

func (r *AuditRepository) LastHash() (string, error) {
	var entry models.AuditLog
	err := r.db.Select("entry_hash").Order("id DESC").Limit(1).First(&entry).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return "", nil
		}
		return "", err
	}
	return entry.EntryHash, nil
}

func (r *AuditRepository) List(limit, offset int, action string, actorID *uint) ([]models.AuditLog, int64, error) {
	if limit <= 0 {
		limit = DefaultAuditLimit
	}
	if limit > MaxAuditLimit {
		limit = MaxAuditLimit
	}
	if offset < 0 {
		offset = 0
	}

	q := r.db.Model(&models.AuditLog{})
	if act := strings.TrimSpace(action); act != "" {
		q = q.Where("action = ?", act)
	}
	if actorID != nil {
		q = q.Where("actor_id = ?", *actorID)
	}

	var total int64
	if err := q.Count(&total).Error; err != nil {
		return nil, 0, err
	}

	var entries []models.AuditLog
	if err := q.Order("id DESC").Limit(limit).Offset(offset).Find(&entries).Error; err != nil {
		return nil, 0, err
	}
	return entries, total, nil
}

func (r *AuditRepository) ListAllOrdered() ([]models.AuditLog, error) {
	var entries []models.AuditLog
	if err := r.db.Order("id ASC").Find(&entries).Error; err != nil {
		return nil, err
	}
	return entries, nil
}
