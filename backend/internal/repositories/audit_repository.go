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

// AppendChained atomically reads the previous head hash, inserts entry to obtain its
// authoritative auto-increment ID, computes the entry hash binding that ID and prevHash,
// and persists EntryHash in the same DB transaction.
func (r *AuditRepository) AppendChained(
	entry *models.AuditLog,
	genesisHash string,
	computeHash func(id uint64, prevHash string) string,
) error {
	return r.db.Transaction(func(tx *gorm.DB) error {
		if tx.Dialector != nil && tx.Dialector.Name() == "postgres" {
			if err := tx.Exec("SELECT pg_advisory_xact_lock(40400002)").Error; err != nil {
				return err
			}
		}

		var last models.AuditLog
		prevHash := genesisHash
		if err := tx.Select("entry_hash").Order("id DESC").Limit(1).First(&last).Error; err != nil {
			if !errors.Is(err, gorm.ErrRecordNotFound) {
				return err
			}
		} else if last.EntryHash != "" {
			prevHash = last.EntryHash
		}

		entry.PrevHash = prevHash
		entry.EntryHash = ""
		if err := tx.Create(entry).Error; err != nil {
			return err
		}

		entry.EntryHash = computeHash(entry.ID, entry.PrevHash)
		return tx.Model(entry).Update("entry_hash", entry.EntryHash).Error
	})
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

// ListAfterID streams audit log rows in ascending ID order strictly after afterID
// in bounded batches so VerifyChain does not load the entire table into RAM (SEC-27).
func (r *AuditRepository) ListAfterID(afterID uint64, limit int) ([]models.AuditLog, error) {
	if limit <= 0 {
		limit = 1000
	}
	var entries []models.AuditLog
	if err := r.db.Where("id > ?", afterID).Order("id ASC").Limit(limit).Find(&entries).Error; err != nil {
		return nil, err
	}
	return entries, nil
}
