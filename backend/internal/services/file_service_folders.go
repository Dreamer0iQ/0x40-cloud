package services

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"path"
	"strings"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

func normalizeDirPath(p string) string {
	if p == "" || p == "/" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	return p
}

func joinDirPath(parentPath, folderName string) string {
	parentPath = normalizeDirPath(parentPath)
	return parentPath + strings.Trim(folderName, "/") + "/"
}

func splitFolderPath(inputPath string) (parentPath, folderName, folderPrefix string, err error) {
	cleaned, err := utils.SanitizePath(inputPath)
	if err != nil {
		return "", "", "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if cleaned == "/" {
		return "", "", "", fmt.Errorf("%w: root folder cannot be targeted", ErrInvalidInput)
	}

	trimmed := strings.TrimSuffix(cleaned, "/")
	lastSlash := strings.LastIndex(trimmed, "/")
	if lastSlash < 0 {
		return "", "", "", fmt.Errorf("%w: invalid folder path", ErrInvalidInput)
	}

	parentPath = trimmed[:lastSlash+1]
	folderName = trimmed[lastSlash+1:]
	if folderName == "" {
		return "", "", "", fmt.Errorf("%w: invalid folder name", ErrInvalidInput)
	}

	return normalizeDirPath(parentPath), folderName, normalizeDirPath(cleaned), nil
}

// FindByFullPath resolves a virtual path (e.g. "/", "/Docs", "/Docs/report.pdf") to its
// file or folder record. For "/", it returns (nil, true, nil).
func (s *FileService) FindByFullPath(userID uint, fullPath string) (*models.File, bool, error) {
	cleaned, err := utils.SanitizePath(fullPath)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if cleaned == "/" {
		return nil, true, nil
	}

	parentDir, baseName := path.Split(cleaned)
	if baseName == "" {
		return nil, false, fmt.Errorf("%w: invalid path", ErrInvalidInput)
	}

	entries, err := s.fileRepo.FindByUserIDAndPath(userID, normalizeDirPath(parentDir))
	if err != nil {
		return nil, false, fmt.Errorf("failed to lookup path %q: %w", cleaned, err)
	}

	var matchedFile *models.File
	for i := range entries {
		if entries[i].OriginalName != baseName {
			continue
		}
		if entries[i].MimeType == "inode/directory" {
			cp := entries[i]
			return &cp, true, nil
		}
		if matchedFile == nil || entries[i].UpdatedAt.After(matchedFile.UpdatedAt) {
			cp := entries[i]
			matchedFile = &cp
		}
	}
	if matchedFile != nil {
		return matchedFile, false, nil
	}
	return nil, false, ErrFileNotFound
}

// MoveFolder moves an explicit or implicit virtual folder and all of its descendants to newParentPath.
func (s *FileService) MoveFolder(userID uint, folderPath, newParentPath string) (string, error) {
	oldParent, folderName, oldPrefix, err := splitFolderPath(folderPath)
	if err != nil {
		return "", err
	}

	cleanNewParent, err := utils.SanitizePath(newParentPath)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	cleanNewParent = normalizeDirPath(cleanNewParent)

	newPrefix := joinDirPath(cleanNewParent, folderName)
	if oldParent == cleanNewParent {
		return newPrefix, nil
	}
	if strings.HasPrefix(cleanNewParent, oldPrefix) {
		return "", fmt.Errorf("%w: cannot move a folder into itself", ErrInvalidInput)
	}

	exists, err := s.fileRepo.FolderExists(userID, oldParent, folderName, oldPrefix)
	if err != nil {
		return "", fmt.Errorf("failed to check source folder existence: %w", err)
	}
	if !exists {
		return "", ErrFolderNotFound
	}

	targetExists, err := s.fileRepo.FolderExists(userID, cleanNewParent, folderName, newPrefix)
	if err != nil {
		return "", fmt.Errorf("failed to check target folder collision: %w", err)
	}
	if targetExists {
		return "", ErrFolderExists
	}

	if err := s.fileRepo.MoveFolderPaths(userID, oldPrefix, newPrefix, oldParent, cleanNewParent, folderName); err != nil {
		return "", fmt.Errorf("failed to move folder: %w", err)
	}

	return newPrefix, nil
}

// AtomicMoveRenameFile atomically soft-deletes an optional destination file and updates
// srcID's VirtualPath and OriginalName in a single database transaction (SEC-68).
func (s *FileService) AtomicMoveRenameFile(userID uint, srcID uuid.UUID, dstParentDir, dstName string, overwriteID *uuid.UUID) error {
	cleanPath, err := utils.SanitizePath(dstParentDir)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	cleanPath = normalizeDirPath(cleanPath)

	cleanName, err := utils.SanitizeFilename(dstName)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	run := func(repo fileRepositoryStore) error {
		src, err := repo.FindByID(srcID)
		if err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrFileNotFound
			}
			return fmt.Errorf("failed to lookup source file: %w", err)
		}
		if src.UserID != userID {
			return ErrAccessDenied
		}
		if src.MimeType == "inode/directory" {
			return fmt.Errorf("%w: use MoveFolder/RenameFolder for directories", ErrInvalidInput)
		}

		if overwriteID != nil && *overwriteID != srcID {
			dst, dstErr := repo.FindByID(*overwriteID)
			if dstErr != nil && !errors.Is(dstErr, gorm.ErrRecordNotFound) {
				return fmt.Errorf("failed to lookup overwrite target: %w", dstErr)
			}
			if dst != nil {
				if dst.UserID != userID {
					return ErrAccessDenied
				}
				if dst.MimeType == "inode/directory" {
					return fmt.Errorf("%w: cannot overwrite directory with a file", ErrInvalidInput)
				}
				if err := repo.Delete(dst.ID); err != nil {
					return fmt.Errorf("failed to remove overwritten destination file: %w", err)
				}
			}
		}

		src.VirtualPath = cleanPath
		src.OriginalName = cleanName
		src.UpdatedAt = time.Now().UTC()
		if err := repo.Update(src); err != nil {
			return fmt.Errorf("failed to move/rename file: %w", err)
		}
		return nil
	}

	if prov, ok := s.fileRepo.(gormDBProvider); ok && prov != nil && prov.DB() != nil {
		return prov.DB().Transaction(func(tx *gorm.DB) error {
			return run(repositories.NewFileRepository(tx))
		})
	}
	return run(s.fileRepo)
}

// CreateFolder creates a DB-only folder marker without touching physical/object storage.
func (s *FileService) CreateFolder(userID uint, virtualPath, folderName string) (*models.File, error) {
	cleanPath, err := utils.SanitizePath(virtualPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	cleanPath = normalizeDirPath(cleanPath)

	cleanName, err := utils.SanitizeFilename(folderName)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	folderPrefix := joinDirPath(cleanPath, cleanName)
	if _, err := utils.SanitizePath(folderPrefix); err != nil {
		return nil, fmt.Errorf("%w: invalid folder name characters", ErrInvalidInput)
	}
	exists, err := s.fileRepo.FolderExists(userID, cleanPath, cleanName, folderPrefix)
	if err != nil {
		return nil, fmt.Errorf("failed to check existing folder: %w", err)
	}
	if exists {
		return nil, ErrFolderExists
	}

	fileID := uuid.New()
	fileModel := &models.File{
		ID:             fileID,
		UserID:         userID,
		Filename:       fileID.String(),
		OriginalName:   cleanName,
		ObjectKey:      "",
		StorageBackend: s.storageBackend.Name(),
		VirtualPath:    cleanPath,
		FolderName:     cleanName,
		SHA256:         "",
		MimeType:       "inode/directory",
		Size:           0,
		EncryptedSize:  0,
	}

	if err := s.fileRepo.Create(fileModel); err != nil {
		return nil, fmt.Errorf("failed to create folder record: %w", err)
	}

	return fileModel, nil
}

func (s *FileService) GetUserFiles(userID uint) ([]models.File, error) {
	files, err := s.fileRepo.FindByUserID(userID)
	if err != nil {
		return nil, err
	}
	return s.EnrichFilesWithStarred(files, userID)
}

func (s *FileService) GetRecentFiles(userID uint, limit int) ([]models.File, error) {
	files, err := s.fileRepo.FindRecentByUserID(userID, limit)
	if err != nil {
		return nil, err
	}
	return s.EnrichFilesWithStarred(files, userID)
}

func (s *FileService) GetFilesByPath(userID uint, virtualPath string) ([]models.File, error) {
	cleanPath, err := utils.SanitizePath(virtualPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	files, err := s.fileRepo.FindByUserIDAndPath(userID, normalizeDirPath(cleanPath))
	if err != nil {
		return nil, err
	}
	return s.EnrichFilesWithStarred(files, userID)
}

func (s *FileService) SearchFiles(userID uint, query string, limit int) ([]models.File, error) {
	query = strings.TrimSpace(query)
	if query == "" {
		return []models.File{}, nil
	}
	limit = repositories.NormalizeSearchLimit(limit)
	files, err := s.fileRepo.SearchByName(userID, query, limit)
	if err != nil {
		return nil, err
	}
	return s.EnrichFilesWithStarred(files, userID)
}

func (s *FileService) GetImages(userID uint, limit int) ([]models.File, error) {
	images, err := s.fileRepo.FindImagesByUserID(userID, limit)
	if err != nil {
		return nil, err
	}
	return s.EnrichFilesWithStarred(images, userID)
}

func encodeMediaTimelineCursor(t time.Time, id uuid.UUID) string {
	raw := t.UTC().Format(time.RFC3339Nano) + "|" + id.String()
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

func decodeMediaTimelineCursor(cursor string) (*time.Time, *uuid.UUID, error) {
	cursor = strings.TrimSpace(cursor)
	if cursor == "" {
		return nil, nil, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		raw, err = base64.URLEncoding.DecodeString(cursor)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: invalid cursor encoding", ErrInvalidInput)
		}
	}
	parts := strings.Split(string(raw), "|")
	if len(parts) != 2 {
		return nil, nil, fmt.Errorf("%w: invalid cursor format", ErrInvalidInput)
	}
	ts, err := time.Parse(time.RFC3339Nano, parts[0])
	if err != nil {
		return nil, nil, fmt.Errorf("%w: invalid cursor timestamp", ErrInvalidInput)
	}
	id, err := uuid.Parse(parts[1])
	if err != nil {
		return nil, nil, fmt.Errorf("%w: invalid cursor id", ErrInvalidInput)
	}
	utc := ts.UTC()
	return &utc, &id, nil
}

// GetMediaTimeline returns cursor-paginated images and/or videos for userID sorted by
// COALESCE(taken_at, created_at) DESC, id DESC with no total item ceiling.
func (s *FileService) GetMediaTimeline(userID uint, mediaType, cursor string, limit int) (*models.MediaTimelineResponse, error) {
	normalizedType := strings.ToLower(strings.TrimSpace(mediaType))
	switch normalizedType {
	case "", "all":
		normalizedType = "all"
	case "image", "images":
		normalizedType = "image"
	case "video", "videos":
		normalizedType = "video"
	default:
		return nil, fmt.Errorf("%w: invalid media type %q", ErrInvalidInput, mediaType)
	}

	if limit <= 0 {
		limit = 60
	}
	if limit > 200 {
		limit = 200
	}

	cursorTime, cursorID, err := decodeMediaTimelineCursor(cursor)
	if err != nil {
		return nil, err
	}

	files, total, err := s.fileRepo.FindMediaTimeline(userID, normalizedType, cursorTime, cursorID, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch media timeline: %w", err)
	}

	files, err = s.EnrichFilesWithStarred(files, userID)
	if err != nil {
		return nil, err
	}
	if files == nil {
		files = []models.File{}
	}

	var (
		hasMore    bool
		nextCursor string
	)
	if len(files) == limit {
		last := files[len(files)-1]
		lastTime := last.CreatedAt.UTC()
		if last.TakenAt != nil {
			lastTime = last.TakenAt.UTC()
		}
		lastID := last.ID
		if cursorTime == nil {
			hasMore = total > int64(len(files))
		} else {
			peek, _, peekErr := s.fileRepo.FindMediaTimeline(userID, normalizedType, &lastTime, &lastID, 1)
			hasMore = peekErr == nil && len(peek) > 0
		}
		if hasMore {
			nextCursor = encodeMediaTimelineCursor(lastTime, lastID)
		}
	}

	return &models.MediaTimelineResponse{
		Files:      files,
		NextCursor: nextCursor,
		HasMore:    hasMore,
		Total:      total,
	}, nil
}

func (s *FileService) DeleteFile(fileID uuid.UUID, userID uint) error {
	file, err := s.GetFile(fileID, userID)
	if err != nil {
		return err
	}

	if file.MimeType == "inode/directory" {
		return s.DeleteFolder(joinDirPath(file.VirtualPath, file.OriginalName), userID)
	}

	if err := s.fileRepo.Delete(fileID); err != nil {
		return fmt.Errorf("failed to delete file metadata: %w", err)
	}
	return nil
}

// DeleteFolder recursively soft-deletes all files, nested subfolders, and the folder marker.
func (s *FileService) DeleteFolder(virtualPath string, userID uint) error {
	parentPath, folderName, folderPrefix, err := splitFolderPath(virtualPath)
	if err != nil {
		return err
	}

	if _, err := s.fileRepo.SoftDeleteFolderRecursively(userID, folderPrefix, parentPath, folderName); err != nil {
		return fmt.Errorf("failed to delete folder: %w", err)
	}
	return nil
}

func (s *FileService) GetDeletedFiles(userID uint) ([]models.File, error) {
	return s.fileRepo.FindDeletedByUserID(userID)
}

func (s *FileService) RestoreFile(fileID uuid.UUID, userID uint) error {
	file, err := s.fileRepo.FindByIDUnscoped(fileID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrFileNotFound
		}
		return fmt.Errorf("failed to lookup file: %w", err)
	}
	if file.UserID != userID {
		return ErrAccessDenied
	}

	if err := s.fileRepo.Restore(fileID); err != nil {
		return fmt.Errorf("failed to restore file: %w", err)
	}
	return nil
}

func (s *FileService) DeleteFilePermanently(ctx context.Context, fileID uuid.UUID, userID uint) error {
	// Serialize permanent deletion with concurrent version operations and in-place edits (SEC-16).
	unlock := s.lockFileVersion(fileID)

	file, err := s.fileRepo.FindByIDUnscoped(fileID)
	if err != nil {
		unlock()
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrFileNotFound
		}
		return fmt.Errorf("failed to lookup file: %w", err)
	}
	if file.UserID != userID {
		unlock()
		return ErrAccessDenied
	}

	var versions []models.FileVersion
	if versionRepo := s.getVersionRepo(); versionRepo != nil {
		vers, verErr := versionRepo.FindByFileID(fileID)
		if verErr != nil {
			log.Printf("Warning: failed to list versions before permanent delete of file %s: %v", fileID, verErr)
		} else {
			versions = vers
		}
	}

	if err := s.fileRepo.DeletePermanently(fileID); err != nil {
		unlock()
		return fmt.Errorf("failed to delete file permanently: %w", err)
	}
	unlock()

	s.deleteStorageKeys(ctx, collectFileAndVersionKeys([]models.File{*file}, versions))
	return nil
}

func (s *FileService) EmptyTrash(ctx context.Context, userID uint) (int64, error) {
	var versionsByFile map[uuid.UUID][]models.FileVersion
	if versionRepo := s.getVersionRepo(); versionRepo != nil {
		trashed, listErr := s.fileRepo.FindDeletedByUserID(userID)
		if listErr != nil {
			log.Printf("Warning: failed to list trashed files before emptying trash for user %d: %v", userID, listErr)
		} else if len(trashed) > 0 {
			versionsByFile = make(map[uuid.UUID][]models.FileVersion, len(trashed))
			for _, f := range trashed {
				if vers, verErr := versionRepo.FindByFileID(f.ID); verErr != nil {
					log.Printf("Warning: failed to list versions for trashed file %s: %v", f.ID, verErr)
				} else if len(vers) > 0 {
					versionsByFile[f.ID] = vers
				}
			}
		}
	}

	deletedFiles, err := s.fileRepo.EmptyTrash(userID)
	if err != nil {
		return 0, fmt.Errorf("failed to empty trash: %w", err)
	}

	var versionsToDelete []models.FileVersion
	if len(versionsByFile) > 0 {
		for _, f := range deletedFiles {
			if vers, ok := versionsByFile[f.ID]; ok {
				versionsToDelete = append(versionsToDelete, vers...)
			}
		}
	}
	s.deleteStorageKeys(ctx, collectFileAndVersionKeys(deletedFiles, versionsToDelete))
	return int64(len(deletedFiles)), nil
}

// BatchAction performs bulk delete, restore, permanent_delete, or move operations on fileIDs.
func (s *FileService) BatchAction(ctx context.Context, userID uint, action string, fileIDs []uuid.UUID, targetPath string) (int64, error) {
	if len(fileIDs) == 0 {
		return 0, fmt.Errorf("%w: file_ids cannot be empty", ErrInvalidInput)
	}
	if len(fileIDs) > MaxBatchFileIDs {
		return 0, fmt.Errorf("%w: cannot process more than %d items at once", ErrInvalidInput, MaxBatchFileIDs)
	}

	uniqueIDs := deduplicateUUIDs(fileIDs)

	switch action {
	case "delete":
		files, err := s.fileRepo.FindByIDs(uniqueIDs, userID)
		if err != nil {
			return 0, fmt.Errorf("failed to fetch files for batch delete: %w", err)
		}
		regularIDs := make([]uuid.UUID, 0, len(files))
		var affected int64
		for _, f := range files {
			if f.MimeType == "inode/directory" {
				parentPath, folderName, folderPrefix, splitErr := splitFolderPath(joinDirPath(f.VirtualPath, f.OriginalName))
				if splitErr != nil {
					continue
				}
				n, delErr := s.fileRepo.SoftDeleteFolderRecursively(userID, folderPrefix, parentPath, folderName)
				if delErr != nil {
					return affected, fmt.Errorf("failed to delete folder %s: %w", f.OriginalName, delErr)
				}
				affected += n
			} else {
				regularIDs = append(regularIDs, f.ID)
			}
		}
		if len(regularIDs) > 0 {
			n, err := s.fileRepo.DeleteBatch(regularIDs, userID)
			if err != nil {
				return affected, fmt.Errorf("failed to batch delete files: %w", err)
			}
			affected += n
		}
		return affected, nil

	case "restore":
		affected, err := s.fileRepo.RestoreBatch(uniqueIDs, userID)
		if err != nil {
			return 0, fmt.Errorf("failed to batch restore files: %w", err)
		}
		return affected, nil

	case "permanent_delete":
		files, err := s.fileRepo.FindByIDsUnscoped(uniqueIDs, userID)
		if err != nil {
			return 0, fmt.Errorf("failed to fetch files for permanent delete: %w", err)
		}
		versionRepo := s.getVersionRepo()
		var affected int64
		deleted := make([]models.File, 0, len(files))
		var deletedVersions []models.FileVersion
		for _, f := range files {
			unlock := s.lockFileVersion(f.ID)
			var vers []models.FileVersion
			if versionRepo != nil {
				if v, verErr := versionRepo.FindByFileID(f.ID); verErr != nil {
					log.Printf("Warning: failed to list versions before batch permanent delete of file %s: %v", f.ID, verErr)
				} else {
					vers = v
				}
			}
			if err := s.fileRepo.DeletePermanently(f.ID); err != nil {
				unlock()
				s.deleteStorageKeys(ctx, collectFileAndVersionKeys(deleted, deletedVersions))
				return affected, fmt.Errorf("failed to permanently delete file %s: %w", f.ID, err)
			}
			unlock()
			deleted = append(deleted, f)
			deletedVersions = append(deletedVersions, vers...)
			affected++
		}
		s.deleteStorageKeys(ctx, collectFileAndVersionKeys(deleted, deletedVersions))
		return affected, nil

	case "move":
		cleanPath, err := utils.SanitizePath(targetPath)
		if err != nil {
			return 0, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		cleanPath = normalizeDirPath(cleanPath)

		files, err := s.fileRepo.FindByIDs(uniqueIDs, userID)
		if err != nil {
			return 0, fmt.Errorf("failed to fetch files for batch move: %w", err)
		}
		regularIDs := make([]uuid.UUID, 0, len(files))
		var affected int64
		for _, f := range files {
			if f.MimeType == "inode/directory" {
				if _, moveErr := s.MoveFile(f.ID, userID, cleanPath); moveErr != nil {
					return affected, moveErr
				}
				affected++
			} else {
				regularIDs = append(regularIDs, f.ID)
			}
		}
		if len(regularIDs) > 0 {
			n, err := s.fileRepo.MoveBatch(regularIDs, userID, cleanPath)
			if err != nil {
				return affected, fmt.Errorf("failed to batch move files: %w", err)
			}
			affected += n
		}
		return affected, nil

	default:
		return 0, fmt.Errorf("%w: unsupported batch action %q", ErrInvalidInput, action)
	}
}

func deduplicateUUIDs(ids []uuid.UUID) []uuid.UUID {
	seen := make(map[uuid.UUID]struct{}, len(ids))
	result := make([]uuid.UUID, 0, len(ids))
	for _, id := range ids {
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		result = append(result, id)
	}
	return result
}
