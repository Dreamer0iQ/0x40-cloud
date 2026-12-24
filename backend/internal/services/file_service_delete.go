package services

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// DeleteFileWithPrecondition soft-deletes fileID (or folder recursively) owned by userID
// only when precond (If-Match / X-Expected-SHA256) matches the current active file record
// inside a per-file lock + DB transaction (FOR UPDATE on PostgreSQL). Returns
// ErrPreconditionFailed when the remote file changed concurrently.
func (s *FileService) DeleteFileWithPrecondition(
	ctx context.Context,
	fileID uuid.UUID,
	userID uint,
	precond FilePrecondition,
) error {
	if precond.IsZero() {
		return s.DeleteFile(fileID, userID)
	}
	if precond.Conflict {
		return ErrPreconditionFailed
	}

	unlock := s.lockFileVersion(fileID)
	defer unlock()

	if prov, ok := s.fileRepo.(gormDBProvider); ok && prov != nil && prov.DB() != nil {
		db := prov.DB()
		if ctx != nil {
			db = db.WithContext(ctx)
		}
		return db.Transaction(func(tx *gorm.DB) error {
			txRepo := repositories.NewFileRepository(tx)
			file, err := loadFileForVersionUpdate(tx, txRepo, fileID)
			if err != nil {
				if errors.Is(err, gorm.ErrRecordNotFound) {
					return ErrFileNotFound
				}
				return fmt.Errorf("failed to lookup file: %w", err)
			}
			if file.UserID != userID {
				return ErrAccessDenied
			}
			if err := precond.Check(file); err != nil {
				return err
			}
			if file.MimeType == "inode/directory" {
				parentPath, folderName, folderPrefix, splitErr := splitFolderPath(joinDirPath(file.VirtualPath, file.OriginalName))
				if splitErr != nil {
					return splitErr
				}
				if _, delErr := txRepo.SoftDeleteFolderRecursively(userID, folderPrefix, parentPath, folderName); delErr != nil {
					return fmt.Errorf("failed to delete folder: %w", delErr)
				}
				return nil
			}
			if err := txRepo.Delete(fileID); err != nil {
				return fmt.Errorf("failed to delete file metadata: %w", err)
			}
			return nil
		})
	}

	file, err := s.GetFileContext(ctx, fileID, userID)
	if err != nil {
		return err
	}
	if err := precond.Check(file); err != nil {
		return err
	}
	if file.MimeType == "inode/directory" {
		return s.DeleteFolder(joinDirPath(file.VirtualPath, file.OriginalName), userID)
	}
	if err := s.repoFor(ctx).Delete(fileID); err != nil {
		return fmt.Errorf("failed to delete file metadata: %w", err)
	}
	return nil
}

// UpdateTextContentWithPrecondition updates a non-E2EE file's content in-place only when
// precond (If-Match / X-Expected-SHA256) matches the current active file's SHA-256 both
// before encryption (fast fail) and inside the commit lock/transaction (race-safe).
func (s *FileService) UpdateTextContentWithPrecondition(
	ctx context.Context,
	userID uint,
	fileID uuid.UUID,
	content []byte,
	precond FilePrecondition,
) (*models.File, error) {
	if precond.IsZero() {
		return s.UpdateTextContent(ctx, userID, fileID, content)
	}
	if precond.Conflict {
		return nil, ErrPreconditionFailed
	}

	newSize := int64(len(content))
	if newSize > MaxTextEditSize {
		return nil, fmt.Errorf("%w: text content exceeds %d bytes limit", ErrFileTooLarge, MaxTextEditSize)
	}
	if maxUpload := s.getMaxUploadSize(); maxUpload > 0 && newSize > maxUpload {
		return nil, fmt.Errorf("%w: max size is %d bytes", ErrFileTooLarge, maxUpload)
	}

	existing, err := s.GetFileContext(ctx, fileID, userID)
	if err != nil {
		return nil, err
	}
	if existing.MimeType == "inode/directory" {
		return nil, fmt.Errorf("%w: cannot edit folder content", ErrInvalidInput)
	}
	if existing.IsE2EE {
		return nil, fmt.Errorf("%w: offline E2EE files cannot be edited on the server", ErrInvalidInput)
	}
	if err := precond.Check(existing); err != nil {
		return nil, err
	}

	versionRepo := s.getVersionRepo()
	maxVersions := s.getMaxVersionsPerFile()
	useVersioning := versionRepo != nil && maxVersions > 0 && existing.ObjectKey != ""

	var reclaimedBytes int64
	if !useVersioning {
		reclaimedBytes = billedFileSize(*existing)
	}

	releaseQuota, err := s.reserveUserQuotaBytes(userID, estimatedBilledEncryptedSize(newSize), reclaimedBytes, false)
	if err != nil {
		return nil, err
	}
	defer releaseQuota()

	sampleLen := len(content)
	if sampleLen > 512 {
		sampleLen = 512
	}
	mimeType := utils.DetectSafeMimeType(content[:sampleLen], existing.OriginalName, existing.MimeType)

	newObjectKey := fmt.Sprintf("users/%d/%s.enc", userID, uuid.New().String())
	encRes, err := s.encryptAndPutAdaptive(ctx, newObjectKey, mimeType, existing.OriginalName, newSize, bytes.NewReader(content))
	if err != nil {
		return nil, err
	}

	var updated *models.File
	if useVersioning {
		updated, err = s.applyPreconditionedVersionedOverwrite(
			ctx,
			versionRepo,
			existing,
			newObjectKey,
			encRes.sha256,
			mimeType,
			newSize,
			encRes.encSize,
			encRes.compressed,
			nil,
			maxVersions,
			true,
			precond,
		)
		if err != nil {
			return nil, err
		}
	} else {
		unlock := s.lockFileVersion(fileID)
		var (
			oldObjKey   string
			oldThumbKey string
			deduped     bool
		)
		runUpdate := func(tx *gorm.DB, activeRepo fileRepositoryStore) error {
			current, lookupErr := loadFileForVersionUpdate(tx, activeRepo, fileID)
			if lookupErr != nil {
				if errors.Is(lookupErr, gorm.ErrRecordNotFound) {
					return ErrFileNotFound
				}
				return fmt.Errorf("failed to lookup file: %w", lookupErr)
			}
			if current.UserID != userID {
				return ErrAccessDenied
			}
			if current.MimeType == "inode/directory" || current.IsE2EE {
				return fmt.Errorf("%w: file cannot be edited on the server", ErrInvalidInput)
			}
			if err := precond.Check(current); err != nil {
				return err
			}

			if current.SHA256 == encRes.sha256 && current.Size == newSize {
				current.UpdatedAt = time.Now().UTC()
				if err := activeRepo.Update(current); err != nil {
					return fmt.Errorf("failed to update file timestamp: %w", err)
				}
				deduped = true
				updated = current
				return nil
			}

			oldObjKey = current.ObjectKey
			oldThumbKey = current.ThumbnailKey
			prev := *current

			current.ObjectKey = newObjectKey
			current.StorageBackend = s.storageBackend.Name()
			current.SHA256 = encRes.sha256
			current.MimeType = mimeType
			current.Size = newSize
			current.EncryptedSize = encRes.encSize
			current.IsCompressed = encRes.compressed
			current.HasThumbnail = false
			current.ThumbnailKey = ""
			current.UpdatedAt = time.Now().UTC()

			if err := activeRepo.Update(current); err != nil {
				*current = prev
				return fmt.Errorf("failed to update file metadata: %w", err)
			}
			updated = current
			return nil
		}

		var txErr error
		if prov, ok := s.fileRepo.(gormDBProvider); ok && prov != nil && prov.DB() != nil {
			db := prov.DB()
			if ctx != nil {
				db = db.WithContext(ctx)
			}
			txErr = db.Transaction(func(tx *gorm.DB) error {
				return runUpdate(tx, repositories.NewFileRepository(tx))
			})
		} else {
			txErr = runUpdate(nil, s.repoFor(ctx))
		}
		unlock()

		if txErr != nil {
			s.headerCache.Delete(newObjectKey)
			_ = s.storageBackend.Delete(context.Background(), newObjectKey)
			return nil, txErr
		}
		if deduped {
			s.headerCache.Delete(newObjectKey)
			_ = s.storageBackend.Delete(context.Background(), newObjectKey)
		} else {
			s.deletePhysicalObjects(context.Background(), []models.File{{
				ObjectKey:    oldObjKey,
				ThumbnailKey: oldThumbKey,
			}})
			s.triggerThumbnailGeneration(ctx, updated)
		}
	}

	if enriched, enrichErr := s.EnrichFilesWithStarredContext(ctx, []models.File{*updated}, userID); enrichErr == nil && len(enriched) == 1 {
		*updated = enriched[0]
	}
	return updated, nil
}
