package services

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/exif"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func (s *FileService) versionGormDB(versionRepo fileVersionStore) *gorm.DB {
	prov, ok := s.fileRepo.(gormDBProvider)
	if !ok || prov == nil {
		return nil
	}
	if _, ok := versionRepo.(*repositories.FileVersionRepository); !ok {
		return nil
	}
	return prov.DB()
}

func loadFileForVersionUpdate(tx *gorm.DB, txFileRepo fileRepositoryStore, fileID uuid.UUID) (*models.File, error) {
	if tx != nil && tx.Dialector != nil && tx.Dialector.Name() == "postgres" {
		var file models.File
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&file, "id = ?", fileID).Error; err != nil {
			return nil, err
		}
		return &file, nil
	}
	return txFileRepo.FindByID(fileID)
}

// applyVersionedOverwrite updates existing in-place to point at newObjectKey while snapshotting
// the previous object into file_versions (or deduplicating if content is identical).
// File.ID, stars, and shares are preserved intact.
// Serialized per-file and executed inside a DB transaction when backed by GORM so concurrent
// overwrites cannot alias two rows onto one ObjectKey or collide on VersionNumber.
func (s *FileService) applyVersionedOverwrite(
	ctx context.Context,
	versionRepo fileVersionStore,
	existing *models.File,
	newObjectKey string,
	newSHA256 string,
	newMimeType string,
	newSize int64,
	newEncSize int64,
	newCompressed bool,
	exifMeta *exif.Metadata,
	maxVersions int,
	syncThumb bool,
) (*models.File, error) {
	unlock := s.lockFileVersion(existing.ID)
	defer unlock()

	var (
		updated     *models.File
		deduped     bool
		prunedToDel []models.FileVersion
	)

	runOverwrite := func(tx *gorm.DB, activeFileRepo fileRepositoryStore, activeVerRepo fileVersionStore) error {
		current, err := loadFileForVersionUpdate(tx, activeFileRepo, existing.ID)
		if err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrFileNotFound
			}
			return fmt.Errorf("failed to reload file for versioned overwrite: %w", err)
		}
		if err := s.validateRegularFilePath(ctx, activeFileRepo, current.UserID, current.VirtualPath, current.OriginalName); err != nil {
			return err
		}

		// Identical content: discard newly uploaded duplicate blob and touch UpdatedAt.
		if current.SHA256 == newSHA256 && current.Size == newSize {
			current.UpdatedAt = time.Now().UTC()
			if err := activeFileRepo.Update(current); err != nil {
				return fmt.Errorf("failed to update file timestamp: %w", err)
			}
			updated = current
			deduped = true
			return nil
		}

		nextVer, err := activeVerRepo.NextVersionNumber(current.ID)
		if err != nil {
			return fmt.Errorf("failed to allocate next file version number: %w", err)
		}

		snapshot := &models.FileVersion{
			ID:             uuid.New(),
			FileID:         current.ID,
			UserID:         current.UserID,
			VersionNumber:  nextVer,
			ObjectKey:      current.ObjectKey,
			StorageBackend: current.StorageBackend,
			SHA256:         current.SHA256,
			MimeType:       current.MimeType,
			Size:           current.Size,
			EncryptedSize:  current.EncryptedSize,
			IsCompressed:   current.IsCompressed,
			ThumbnailKey:   current.ThumbnailKey,
			CreatedAt:      time.Now().UTC(),
		}
		if err := activeVerRepo.Create(snapshot); err != nil {
			return fmt.Errorf("failed to snapshot previous file version: %w", err)
		}

		prevFile := *current
		current.ObjectKey = newObjectKey
		current.StorageBackend = s.storageBackend.Name()
		current.SHA256 = newSHA256
		current.MimeType = newMimeType
		current.Size = newSize
		current.EncryptedSize = newEncSize
		current.IsCompressed = newCompressed
		current.HasThumbnail = false
		current.ThumbnailKey = ""
		current.UpdatedAt = time.Now().UTC()
		applyEXIFToFile(current, exifMeta)

		if err := activeFileRepo.Update(current); err != nil {
			*current = prevFile
			if tx == nil {
				_ = activeVerRepo.Delete(snapshot.ID)
			}
			return fmt.Errorf("failed to update file metadata for new version: %w", err)
		}

		if maxVersions > 0 {
			pruned, pruneErr := activeVerRepo.PruneOldest(current.ID, maxVersions)
			if pruneErr != nil {
				log.Printf("Warning: failed to prune old versions for file %s: %v", current.ID, pruneErr)
			} else if len(pruned) > 0 {
				prunedToDel = pruned
			}
		}

		updated = current
		return nil
	}

	var txErr error
	if db := s.versionGormDB(versionRepo); db != nil {
		if ctx != nil {
			db = db.WithContext(ctx)
		}
		txErr = db.Transaction(func(tx *gorm.DB) error {
			if err := repositories.AcquireUserNamespaceLockTx(tx, existing.UserID); err != nil {
				return err
			}
			return runOverwrite(tx, repositories.NewFileRepository(tx), repositories.NewFileVersionRepository(tx))
		})
	} else {
		txErr = runOverwrite(nil, s.repoFor(ctx), versionRepo)
	}

	if txErr != nil {
		s.headerCache.Delete(newObjectKey)
		_ = s.storageBackend.Delete(context.Background(), newObjectKey)
		return nil, txErr
	}

	if deduped {
		s.headerCache.Delete(newObjectKey)
		_ = s.storageBackend.Delete(context.Background(), newObjectKey)
		*existing = *updated
		return existing, nil
	}

	if len(prunedToDel) > 0 {
		s.deleteVersionPhysicalObjects(context.Background(), prunedToDel)
	}

	*existing = *updated
	if syncThumb {
		s.triggerThumbnailGeneration(ctx, existing)
	} else {
		s.triggerAsyncThumbnailGeneration(existing)
	}

	return existing, nil
}

// --- Copy-on-Write File Versioning Operations ---

// ListFileVersions verifies ownership of fileID and returns the current File metadata
// along with all retained historical FileVersion snapshots (newest first).
func (s *FileService) ListFileVersions(fileID uuid.UUID, userID uint) (*models.File, []models.FileVersion, error) {
	return s.ListFileVersionsContext(context.Background(), fileID, userID)
}

// ListFileVersionsContext is the context-aware counterpart of ListFileVersions.
func (s *FileService) ListFileVersionsContext(ctx context.Context, fileID uuid.UUID, userID uint) (*models.File, []models.FileVersion, error) {
	file, err := s.GetFileContext(ctx, fileID, userID)
	if err != nil {
		return nil, nil, err
	}
	if file.MimeType == "inode/directory" {
		return nil, nil, fmt.Errorf("%w: folders do not have version history", ErrInvalidInput)
	}

	versionRepo := s.versionRepoFor(ctx)
	if versionRepo == nil {
		return file, []models.FileVersion{}, nil
	}

	versions, err := versionRepo.FindByFileID(file.ID)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to list file versions: %w", err)
	}
	if versions == nil {
		versions = []models.FileVersion{}
	}
	return file, versions, nil
}

// GetFileVersion verifies ownership of fileID and versionID and ensures versionID belongs to fileID.
func (s *FileService) GetFileVersion(fileID, versionID uuid.UUID, userID uint) (*models.File, *models.FileVersion, error) {
	return s.GetFileVersionContext(context.Background(), fileID, versionID, userID)
}

// GetFileVersionContext is the context-aware counterpart of GetFileVersion.
func (s *FileService) GetFileVersionContext(ctx context.Context, fileID, versionID uuid.UUID, userID uint) (*models.File, *models.FileVersion, error) {
	file, err := s.GetFileContext(ctx, fileID, userID)
	if err != nil {
		return nil, nil, err
	}
	if file.MimeType == "inode/directory" {
		return nil, nil, fmt.Errorf("%w: folders do not have version history", ErrInvalidInput)
	}

	versionRepo := s.versionRepoFor(ctx)
	if versionRepo == nil {
		return nil, nil, ErrVersionNotFound
	}

	version, err := versionRepo.FindByID(versionID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, ErrVersionNotFound
		}
		return nil, nil, fmt.Errorf("failed to lookup file version: %w", err)
	}
	if version.UserID != userID {
		return nil, nil, ErrAccessDenied
	}
	if version.FileID != file.ID {
		return nil, nil, ErrVersionNotFound
	}

	return file, version, nil
}

// PrepareVersionStream opens a historical FileVersion object and authenticates its 0X40V2 header
// and DEK BEFORE HTTP response headers are committed.
func (s *FileService) PrepareVersionStream(ctx context.Context, version *models.FileVersion) (*PreparedStream, error) {
	if version == nil || version.ObjectKey == "" {
		return nil, fmt.Errorf("%w: invalid file version", ErrInvalidInput)
	}

	rc, _, err := s.storageBackend.Get(ctx, version.ObjectKey)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, ErrVersionNotFound
		}
		return nil, fmt.Errorf("failed to open encrypted version object: %w", err)
	}

	var headerBytes [crypto.HeaderSize]byte
	if _, err := io.ReadFull(rc, headerBytes[:]); err != nil {
		_ = rc.Close()
		return nil, fmt.Errorf("failed to decrypt file version stream: read header: %w", err)
	}

	header, err := crypto.ParseHeaderMetadata(headerBytes[:])
	if err != nil {
		_ = rc.Close()
		return nil, fmt.Errorf("failed to decrypt file version stream: %w", err)
	}
	if header.Flags&crypto.FlagE2EE != 0 {
		_ = rc.Close()
		return nil, crypto.ErrE2EEFile
	}

	var extHeaderBytes []byte
	if header.ExtHeaderLen > 0 {
		extHeaderBytes = make([]byte, header.ExtHeaderLen)
		if _, err := io.ReadFull(rc, extHeaderBytes); err != nil {
			_ = rc.Close()
			return nil, fmt.Errorf("failed to decrypt file version stream: read extended header: %w", err)
		}
	}

	dek, err := crypto.UnwrapDEKWithKeyRing(s.getKeyRing(), version.ObjectKey, header, extHeaderBytes)
	if err != nil {
		_ = rc.Close()
		if errors.Is(err, crypto.ErrE2EEFile) {
			return nil, crypto.ErrE2EEFile
		}
		return nil, fmt.Errorf("failed to decrypt file version stream: %w", err)
	}

	objectKey := version.ObjectKey
	return &PreparedStream{
		streamFn: func(dst io.Writer) error {
			if dst == nil {
				return fmt.Errorf("%w: destination writer is nil", ErrInvalidInput)
			}
			if err := crypto.DecryptChunksWithDEK(header, dek, objectKey, rc, dst); err != nil {
				return fmt.Errorf("failed to decrypt file version stream: %w", err)
			}
			return nil
		},
		closeFn: func() {
			clear(dek)
			_ = rc.Close()
		},
	}, nil
}

// StreamFileVersion decrypts a historical FileVersion object using the multi-epoch KeyRing and writes plaintext to dst.
func (s *FileService) StreamFileVersion(ctx context.Context, version *models.FileVersion, dst io.Writer) error {
	if dst == nil {
		return fmt.Errorf("%w: destination writer is nil", ErrInvalidInput)
	}
	prepared, err := s.PrepareVersionStream(ctx, version)
	if err != nil {
		return err
	}
	defer prepared.Close()
	return prepared.StreamTo(dst)
}

// RestoreFileVersion performs an O(1) copy-on-write pointer swap promoting versionID to the
// active file while snapshotting the previous active state into a new FileVersion record.
// Strictly one DB record owns each physical ObjectKey at all times.
func (s *FileService) RestoreFileVersion(ctx context.Context, fileID, versionID uuid.UUID, userID uint) (*models.File, error) {
	unlock := s.lockFileVersion(fileID)
	defer unlock()

	versionRepo := s.getVersionRepo()
	if versionRepo == nil {
		// Validate file ownership/errors first for consistent error codes.
		if _, _, err := s.GetFileVersionContext(ctx, fileID, versionID, userID); err != nil {
			return nil, err
		}
		return nil, ErrVersionNotFound
	}

	var (
		restored    *models.File
		prunedToDel []models.FileVersion
	)
	maxVersions := s.getMaxVersionsPerFile()

	runRestore := func(tx *gorm.DB, activeFileRepo fileRepositoryStore, activeVerRepo fileVersionStore) error {
		file, err := loadFileForVersionUpdate(tx, activeFileRepo, fileID)
		if err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrFileNotFound
			}
			return fmt.Errorf("failed to lookup file: %w", err)
		}
		if file.UserID != userID {
			return ErrAccessDenied
		}
		if file.MimeType == "inode/directory" {
			return fmt.Errorf("%w: folders do not have version history", ErrInvalidInput)
		}
		if file.IsE2EE {
			return fmt.Errorf("%w: offline PQ-encrypted files do not support version restore", ErrInvalidInput)
		}

		version, err := activeVerRepo.FindByID(versionID)
		if err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrVersionNotFound
			}
			return fmt.Errorf("failed to lookup file version: %w", err)
		}
		if version.UserID != userID {
			return ErrAccessDenied
		}
		if version.FileID != file.ID {
			return ErrVersionNotFound
		}

		nextVer, err := activeVerRepo.NextVersionNumber(file.ID)
		if err != nil {
			return fmt.Errorf("failed to allocate version number for restore snapshot: %w", err)
		}

		currentSnapshot := &models.FileVersion{
			ID:             uuid.New(),
			FileID:         file.ID,
			UserID:         file.UserID,
			VersionNumber:  nextVer,
			ObjectKey:      file.ObjectKey,
			StorageBackend: file.StorageBackend,
			SHA256:         file.SHA256,
			MimeType:       file.MimeType,
			Size:           file.Size,
			EncryptedSize:  file.EncryptedSize,
			IsCompressed:   file.IsCompressed,
			ThumbnailKey:   file.ThumbnailKey,
			CreatedAt:      time.Now().UTC(),
		}
		if err := activeVerRepo.Create(currentSnapshot); err != nil {
			return fmt.Errorf("failed to snapshot current version before restore: %w", err)
		}

		prevFile := *file
		file.ObjectKey = version.ObjectKey
		file.StorageBackend = version.StorageBackend
		file.SHA256 = version.SHA256
		file.MimeType = version.MimeType
		file.Size = version.Size
		file.EncryptedSize = version.EncryptedSize
		file.IsCompressed = version.IsCompressed
		file.ThumbnailKey = version.ThumbnailKey
		file.HasThumbnail = version.ThumbnailKey != ""
		file.UpdatedAt = time.Now().UTC()

		if err := activeFileRepo.Update(file); err != nil {
			*file = prevFile
			if tx == nil {
				_ = activeVerRepo.Delete(currentSnapshot.ID)
			}
			return fmt.Errorf("failed to promote restored version: %w", err)
		}

		if err := activeVerRepo.Delete(version.ID); err != nil {
			if tx == nil {
				// Roll back to guarantee strictly 1 DB owner per physical ObjectKey.
				*file = prevFile
				_ = activeFileRepo.Update(file)
				_ = activeVerRepo.Delete(currentSnapshot.ID)
			}
			return fmt.Errorf("failed to remove promoted version row: %w", err)
		}

		if maxVersions > 0 {
			pruned, pruneErr := activeVerRepo.PruneOldest(file.ID, maxVersions)
			if pruneErr != nil {
				log.Printf("Warning: failed to prune versions after restore for file %s: %v", file.ID, pruneErr)
			} else if len(pruned) > 0 {
				prunedToDel = pruned
			}
		}

		restored = file
		return nil
	}

	var txErr error
	if db := s.versionGormDB(versionRepo); db != nil {
		if ctx != nil {
			db = db.WithContext(ctx)
		}
		txErr = db.Transaction(func(tx *gorm.DB) error {
			return runRestore(tx, repositories.NewFileRepository(tx), repositories.NewFileVersionRepository(tx))
		})
	} else {
		txErr = runRestore(nil, s.repoFor(ctx), s.versionRepoFor(ctx))
	}
	if txErr != nil {
		return nil, txErr
	}

	if len(prunedToDel) > 0 {
		s.deleteVersionPhysicalObjects(ctx, prunedToDel)
	}

	if !restored.HasThumbnail {
		s.triggerAsyncThumbnailGeneration(restored)
	}

	return restored, nil
}

// DeleteFileVersion permanently removes a historical version DB record and its physical storage objects.
// Serialized with RestoreFileVersion, applyVersionedOverwrite, and DeleteFilePermanently so a version
// promoted to active concurrently can never have its physical object deleted (SEC-16).
func (s *FileService) DeleteFileVersion(ctx context.Context, fileID, versionID uuid.UUID, userID uint) error {
	unlock := s.lockFileVersion(fileID)

	file, err := s.GetFileContext(ctx, fileID, userID)
	if err != nil {
		unlock()
		return err
	}
	if file.MimeType == "inode/directory" {
		unlock()
		return fmt.Errorf("%w: folders do not have version history", ErrInvalidInput)
	}

	versionRepo := s.versionRepoFor(ctx)
	if versionRepo == nil {
		unlock()
		return ErrVersionNotFound
	}

	var deletedVersion *models.FileVersion
	if atomicRepo, ok := versionRepo.(atomicFileVersionDeleter); ok {
		ver, removed, delErr := atomicRepo.DeleteVersionForFile(file.ID, versionID, userID)
		unlock()
		if delErr != nil {
			if errors.Is(delErr, gorm.ErrRecordNotFound) {
				return ErrVersionNotFound
			}
			return fmt.Errorf("failed to delete file version: %w", delErr)
		}
		if !removed || ver == nil {
			return ErrVersionNotFound
		}
		deletedVersion = ver
	} else {
		_, version, lookupErr := s.GetFileVersionContext(ctx, fileID, versionID, userID)
		if lookupErr != nil {
			unlock()
			return lookupErr
		}
		if delErr := versionRepo.Delete(version.ID); delErr != nil {
			unlock()
			return fmt.Errorf("failed to delete file version: %w", delErr)
		}
		unlock()
		deletedVersion = version
	}

	s.deleteVersionPhysicalObjects(ctx, []models.FileVersion{*deletedVersion})
	return nil
}

func (s *FileService) deleteVersionPhysicalObjects(ctx context.Context, versions []models.FileVersion) {
	s.deleteStorageKeys(ctx, collectFileAndVersionKeys(nil, versions))
}
