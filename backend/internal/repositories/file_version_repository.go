package repositories

import (
	"context"
	"errors"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type FileVersionRepository struct {
	db *gorm.DB
}

func NewFileVersionRepository(db *gorm.DB) *FileVersionRepository {
	return &FileVersionRepository{db: db}
}

// WithContext returns a shallow clone bound to ctx for request-scoped query cancellation.
func (r *FileVersionRepository) WithContext(ctx context.Context) *FileVersionRepository {
	if r == nil || ctx == nil {
		return r
	}
	return &FileVersionRepository{db: r.db.WithContext(ctx)}
}

func (r *FileVersionRepository) Create(v *models.FileVersion) error {
	if v.ID == uuid.Nil {
		v.ID = uuid.New()
	}
	return r.db.Create(v).Error
}

func (r *FileVersionRepository) NextVersionNumber(fileID uuid.UUID) (int, error) {
	var row struct {
		Next int
	}
	err := r.db.Model(&models.FileVersion{}).
		Select("COALESCE(MAX(version_number), 0) + 1 AS next").
		Where("file_id = ?", fileID).
		Scan(&row).Error
	if err != nil {
		return 0, err
	}
	return row.Next, nil
}

func (r *FileVersionRepository) FindByFileID(fileID uuid.UUID) ([]models.FileVersion, error) {
	var versions []models.FileVersion
	err := r.db.Where("file_id = ?", fileID).
		Order("version_number DESC").
		Find(&versions).Error
	return versions, err
}

// FindByFileIDs batch-fetches FileVersion rows for multiple fileIDs in bounded chunks of 500
// using a single WHERE file_id IN (?) query per batch, eliminating N+1 lookups (P1-4).
func (r *FileVersionRepository) FindByFileIDs(fileIDs []uuid.UUID) (map[uuid.UUID][]models.FileVersion, error) {
	result := make(map[uuid.UUID][]models.FileVersion)
	if len(fileIDs) == 0 {
		return result, nil
	}
	for start := 0; start < len(fileIDs); start += sqlInBatchSize {
		end := start + sqlInBatchSize
		if end > len(fileIDs) {
			end = len(fileIDs)
		}
		var batch []models.FileVersion
		if err := r.db.Where("file_id IN ?", fileIDs[start:end]).
			Order("file_id ASC, version_number DESC").
			Find(&batch).Error; err != nil {
			return nil, err
		}
		for _, v := range batch {
			result[v.FileID] = append(result[v.FileID], v)
		}
	}
	return result, nil
}

func (r *FileVersionRepository) FindByID(id uuid.UUID) (*models.FileVersion, error) {
	var version models.FileVersion
	if err := r.db.Where("id = ?", id).First(&version).Error; err != nil {
		return nil, err
	}
	return &version, nil
}

func (r *FileVersionRepository) Delete(id uuid.UUID) error {
	return r.db.Where("id = ?", id).Delete(&models.FileVersion{}).Error
}

// DeleteVersionForFile atomically locks the parent file row (FOR UPDATE on PostgreSQL),
// fetches the target version row scoped to (versionID, fileID, userID), and deletes it.
// Returns (deletedVersion, true, nil) ONLY when exactly 1 row was removed so callers
// never unlink physical objects transferred to an active file by a concurrent restore (SEC-16).
func (r *FileVersionRepository) DeleteVersionForFile(fileID, versionID uuid.UUID, userID uint) (*models.FileVersion, bool, error) {
	var deleted models.FileVersion
	var removed bool

	err := r.db.Transaction(func(tx *gorm.DB) error {
		if tx.Dialector != nil && tx.Dialector.Name() == "postgres" {
			var parent models.File
			if err := tx.Unscoped().
				Clauses(clause.Locking{Strength: "UPDATE"}).
				Where("id = ? AND user_id = ?", fileID, userID).
				First(&parent).Error; err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
				return err
			}
		}

		if err := tx.Where("id = ? AND file_id = ? AND user_id = ?", versionID, fileID, userID).
			First(&deleted).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil
			}
			return err
		}

		res := tx.Where("id = ? AND file_id = ? AND user_id = ?", versionID, fileID, userID).
			Delete(&models.FileVersion{})
		if res.Error != nil {
			return res.Error
		}
		removed = res.RowsAffected == 1
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	if !removed {
		return nil, false, nil
	}
	return &deleted, true, nil
}

// DeleteByFileID removes all version records for fileID in a transaction and
// returns the deleted rows so the caller can remove their physical storage objects.
func (r *FileVersionRepository) DeleteByFileID(fileID uuid.UUID) ([]models.FileVersion, error) {
	var deleted []models.FileVersion
	err := r.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("file_id = ?", fileID).
			Order("version_number ASC").
			Find(&deleted).Error; err != nil {
			return err
		}
		if len(deleted) == 0 {
			return nil
		}
		return tx.Where("file_id = ?", fileID).Delete(&models.FileVersion{}).Error
	})
	if err != nil {
		return nil, err
	}
	return deleted, nil
}

// PruneOldest deletes versions beyond the top `keep` newest for fileID in a transaction
// and returns the deleted rows so the caller can remove their physical storage objects.
func (r *FileVersionRepository) PruneOldest(fileID uuid.UUID, keep int) ([]models.FileVersion, error) {
	if keep < 0 {
		keep = 0
	}

	var pruned []models.FileVersion
	err := r.db.Transaction(func(tx *gorm.DB) error {
		var all []models.FileVersion
		if err := tx.Where("file_id = ?", fileID).
			Order("version_number DESC, created_at DESC").
			Find(&all).Error; err != nil {
			return err
		}
		if len(all) <= keep {
			return nil
		}

		pruned = all[keep:]
		ids := make([]uuid.UUID, len(pruned))
		for i, v := range pruned {
			ids[i] = v.ID
		}
		for start := 0; start < len(ids); start += sqlInBatchSize {
			end := start + sqlInBatchSize
			if end > len(ids) {
				end = len(ids)
			}
			if err := tx.Where("id IN ?", ids[start:end]).Delete(&models.FileVersion{}).Error; err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return pruned, nil
}

func (r *FileVersionRepository) FindAll() ([]models.FileVersion, error) {
	var versions []models.FileVersion
	err := r.db.Order("user_id ASC, file_id ASC, version_number ASC").Find(&versions).Error
	return versions, err
}

func (r *FileVersionRepository) GetTotalSizeByUserID(userID uint) (int64, error) {
	var row struct {
		TotalSize int64
	}
	err := r.db.Model(&models.FileVersion{}).
		Select("COALESCE(SUM(" + billedSizeExpr + "), 0) AS total_size").
		Where("user_id = ?", userID).
		Scan(&row).Error
	if err != nil {
		return 0, err
	}
	return row.TotalSize, nil
}
