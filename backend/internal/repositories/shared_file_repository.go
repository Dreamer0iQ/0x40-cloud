package repositories

import (
	"context"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// DeletedZKBlob pairs a deleted Zero-Knowledge share's storage object key with its recorded byte size.
type DeletedZKBlob struct {
	ObjectKey string
	Size      int64
}

type SharedFileRepository struct {
	db *gorm.DB
}

// NewSharedFileRepository constructs a SharedFileRepository backed by db.
// Index creation (including idx_shared_files_zk_object_key declared in models.SharedFile)
// is owned exclusively by AutoMigrate inside config.RunMigrations under advisory lock 40400004,
// avoiding unlocked DDL execution during replica startup.
func NewSharedFileRepository(db *gorm.DB) *SharedFileRepository {
	return &SharedFileRepository{db: db}
}

// WithContext returns a shallow clone bound to ctx for request-scoped query cancellation.
func (r *SharedFileRepository) WithContext(ctx context.Context) *SharedFileRepository {
	if r == nil || ctx == nil {
		return r
	}
	return &SharedFileRepository{db: r.db.WithContext(ctx)}
}

// EnsureIndexes idempotently creates the partial unique index on non-empty zk_object_key
// across both SQLite and PostgreSQL so two ZK shares can never alias the same object (SEC-15).
func (r *SharedFileRepository) EnsureIndexes() error {
	if r == nil || r.db == nil {
		return nil
	}
	return r.db.Exec(
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_shared_files_zk_object_key ON shared_files (zk_object_key) WHERE zk_object_key != ''`,
	).Error
}

func (r *SharedFileRepository) Create(share *models.SharedFile) error {
	wantAllowPreview := share.AllowPreview
	if err := r.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(share).Error; err != nil {
			return err
		}
		if !wantAllowPreview {
			if err := tx.Model(&models.SharedFile{}).Where("id = ?", share.ID).Update("allow_preview", false).Error; err != nil {
				return err
			}
			share.AllowPreview = false
		}
		return nil
	}); err != nil {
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

// FindExpiredOrExhaustedShares returns all shares that have passed expires_at or reached their download limit.
func (r *SharedFileRepository) FindExpiredOrExhaustedShares(now time.Time) ([]models.SharedFile, error) {
	var shares []models.SharedFile
	err := r.db.Where(
		`(expires_at IS NOT NULL AND expires_at <= ?) OR ("limit" IS NOT NULL AND downloads >= "limit")`,
		now,
	).Find(&shares).Error
	return shares, err
}

// DeleteExpiredOrExhaustedZKShares atomically removes expired or download-exhausted shares
// (both regular and ZK shares) in a transaction and returns the deleted row count along with
// all non-empty ZK object keys to be purged from physical storage post-commit (SEC-39).
func (r *SharedFileRepository) DeleteExpiredOrExhaustedZKShares(now time.Time) (int64, []string, error) {
	deletedCount, blobs, err := r.DeleteExpiredOrExhaustedZKSharesWithSizes(context.Background(), now)
	if err != nil {
		return 0, nil, err
	}
	keys := make([]string, 0, len(blobs))
	for _, b := range blobs {
		keys = append(keys, b.ObjectKey)
	}
	return deletedCount, keys, nil
}

// DeleteExpiredOrExhaustedZKSharesWithSizes atomically removes expired or download-exhausted
// shares in a transaction and returns the deleted row count along with each ZK blob's object
// key and DB-recorded byte size (P1-11).
func (r *SharedFileRepository) DeleteExpiredOrExhaustedZKSharesWithSizes(ctx context.Context, now time.Time) (int64, []DeletedZKBlob, error) {
	db := r.db
	if ctx != nil {
		db = db.WithContext(ctx)
	}
	var (
		deletedCount int64
		zkBlobs      []DeletedZKBlob
	)
	err := db.Transaction(func(tx *gorm.DB) error {
		var expired []models.SharedFile
		if err := tx.Where(
			`(expires_at IS NOT NULL AND expires_at <= ?) OR ("limit" IS NOT NULL AND downloads >= "limit")`,
			now,
		).Find(&expired).Error; err != nil {
			return err
		}
		if len(expired) == 0 {
			return nil
		}

		ids := make([]uint, 0, len(expired))
		seenKeys := make(map[string]struct{})
		for _, sh := range expired {
			ids = append(ids, sh.ID)
			if sh.IsZK && sh.ZKObjectKey != "" {
				if _, exists := seenKeys[sh.ZKObjectKey]; !exists {
					seenKeys[sh.ZKObjectKey] = struct{}{}
					zkBlobs = append(zkBlobs, DeletedZKBlob{
						ObjectKey: sh.ZKObjectKey,
						Size:      sh.ZKSize,
					})
				}
			}
		}

		for start := 0; start < len(ids); start += sqlInBatchSize {
			end := start + sqlInBatchSize
			if end > len(ids) {
				end = len(ids)
			}
			res := tx.Where("id IN ?", ids[start:end]).Delete(&models.SharedFile{})
			if res.Error != nil {
				return res.Error
			}
			deletedCount += res.RowsAffected
		}
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return deletedCount, zkBlobs, nil
}
