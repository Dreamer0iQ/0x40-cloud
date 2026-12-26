package services

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"path"
	"sort"
	"strconv"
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
	return s.FindByFullPathContext(context.Background(), userID, fullPath)
}

// FindByFullPathContext resolves a virtual path using O(1) indexed point lookups
// (FindActiveByDirAndName + HasActiveSubtree) instead of hydrating the entire directory (P1-6).
func (s *FileService) FindByFullPathContext(ctx context.Context, userID uint, fullPath string) (*models.File, bool, error) {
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
	normParent := normalizeDirPath(parentDir)

	repo := s.repoFor(ctx)
	if pl, ok := repo.(pointLookupFileRepo); ok {
		matches, err := pl.FindActiveByDirAndName(ctx, userID, normParent, baseName)
		if err != nil {
			return nil, false, fmt.Errorf("failed to lookup path %q: %w", cleaned, err)
		}
		var matchedFile *models.File
		for i := range matches {
			if matches[i].MimeType == "inode/directory" {
				cp := matches[i]
				return &cp, true, nil
			}
			if matchedFile == nil || matches[i].UpdatedAt.After(matchedFile.UpdatedAt) {
				cp := matches[i]
				matchedFile = &cp
			}
		}
		if matchedFile != nil {
			return matchedFile, false, nil
		}
		dirPrefix := joinDirPath(normParent, baseName)
		hasSubtree, err := pl.HasActiveSubtree(ctx, userID, dirPrefix)
		if err != nil {
			return nil, false, fmt.Errorf("failed to probe folder %q: %w", cleaned, err)
		}
		if hasSubtree {
			return &models.File{
				UserID:       userID,
				OriginalName: baseName,
				VirtualPath:  normParent,
				FolderName:   baseName,
				MimeType:     "inode/directory",
			}, true, nil
		}
		return nil, false, ErrFileNotFound
	}

	entries, err := repo.FindByUserIDAndPath(userID, normParent)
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

	if err := s.withUserNamespaceTx(context.Background(), userID, func(repo fileRepositoryStore) error {
		exists, err := repo.FolderExists(userID, oldParent, folderName, oldPrefix)
		if err != nil {
			return fmt.Errorf("failed to check source folder existence: %w", err)
		}
		if !exists {
			return ErrFolderNotFound
		}

		if err := s.validateFolderPath(context.Background(), repo, userID, cleanNewParent, folderName); err != nil {
			return err
		}

		targetExists, err := repo.FolderExists(userID, cleanNewParent, folderName, newPrefix)
		if err != nil {
			return fmt.Errorf("failed to check target folder collision: %w", err)
		}
		if targetExists {
			return ErrFolderExists
		}

		if err := repo.MoveFolderPaths(userID, oldPrefix, newPrefix, oldParent, cleanNewParent, folderName); err != nil {
			return fmt.Errorf("failed to move folder: %w", err)
		}
		return nil
	}); err != nil {
		return "", err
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

		if err := s.validateRegularFilePath(context.Background(), repo, userID, cleanPath, cleanName); err != nil {
			return err
		}

		src.VirtualPath = cleanPath
		src.OriginalName = cleanName
		src.UpdatedAt = time.Now().UTC()
		if err := repo.Update(src); err != nil {
			if isUniqueConstraintError(err) {
				return fmt.Errorf("%w: an active file or folder named %q already exists at %q", ErrFolderExists, cleanName, cleanPath)
			}
			return fmt.Errorf("failed to move/rename file: %w", err)
		}
		return nil
	}

	return s.withUserNamespaceTx(context.Background(), userID, run)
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

	if err := s.withUserNamespaceTx(context.Background(), userID, func(repo fileRepositoryStore) error {
		if err := s.validateFolderPath(context.Background(), repo, userID, cleanPath, cleanName); err != nil {
			return err
		}
		exists, err := repo.FolderExists(userID, cleanPath, cleanName, folderPrefix)
		if err != nil {
			return fmt.Errorf("failed to check existing folder: %w", err)
		}
		if exists {
			return ErrFolderExists
		}
		if err := repo.Create(fileModel); err != nil {
			if isUniqueConstraintError(err) {
				return ErrFolderExists
			}
			return fmt.Errorf("failed to create folder record: %w", err)
		}
		return nil
	}); err != nil {
		return nil, err
	}

	return fileModel, nil
}

func (s *FileService) GetUserFiles(userID uint) ([]models.File, error) {
	return s.GetUserFilesContext(context.Background(), userID)
}

func (s *FileService) GetUserFilesContext(ctx context.Context, userID uint) ([]models.File, error) {
	files, err := s.repoFor(ctx).FindByUserID(userID)
	if err != nil {
		return nil, err
	}
	return s.EnrichFilesWithStarredContext(ctx, files, userID)
}

func (s *FileService) GetRecentFiles(userID uint, limit int) ([]models.File, error) {
	return s.GetRecentFilesContext(context.Background(), userID, limit)
}

func (s *FileService) GetRecentFilesContext(ctx context.Context, userID uint, limit int) ([]models.File, error) {
	files, err := s.repoFor(ctx).FindRecentByUserID(userID, limit)
	if err != nil {
		return nil, err
	}
	return s.EnrichFilesWithStarredContext(ctx, files, userID)
}

func (s *FileService) GetFilesByPath(userID uint, virtualPath string) ([]models.File, error) {
	return s.GetFilesByPathContext(context.Background(), userID, virtualPath)
}

func (s *FileService) GetFilesByPathContext(ctx context.Context, userID uint, virtualPath string) ([]models.File, error) {
	cleanPath, err := utils.SanitizePath(virtualPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	files, err := s.repoFor(ctx).FindByUserIDAndPath(userID, normalizeDirPath(cleanPath))
	if err != nil {
		return nil, err
	}
	return s.EnrichFilesWithStarredContext(ctx, files, userID)
}

func (s *FileService) SearchFiles(userID uint, query string, limit int) ([]models.File, error) {
	return s.SearchFilesContext(context.Background(), userID, query, limit)
}

func (s *FileService) SearchFilesContext(ctx context.Context, userID uint, query string, limit int) ([]models.File, error) {
	query = strings.TrimSpace(query)
	if query == "" {
		return []models.File{}, nil
	}
	limit = repositories.NormalizeSearchLimit(limit)
	files, err := s.repoFor(ctx).SearchByName(userID, query, limit)
	if err != nil {
		return nil, err
	}
	return s.EnrichFilesWithStarredContext(ctx, files, userID)
}

func (s *FileService) GetImages(userID uint, limit int) ([]models.File, error) {
	return s.GetImagesContext(context.Background(), userID, limit)
}

func (s *FileService) GetImagesContext(ctx context.Context, userID uint, limit int) ([]models.File, error) {
	images, err := s.repoFor(ctx).FindImagesByUserID(userID, limit)
	if err != nil {
		return nil, err
	}
	return s.EnrichFilesWithStarredContext(ctx, images, userID)
}

func encodeMediaTimelineCursor(t time.Time, id uuid.UUID, total int64) string {
	raw := t.UTC().Format(time.RFC3339Nano) + "|" + id.String()
	if total > 0 {
		raw += "|" + strconv.FormatInt(total, 10)
	}
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

func decodeMediaTimelineCursor(cursor string) (*time.Time, *uuid.UUID, int64, error) {
	cursor = strings.TrimSpace(cursor)
	if cursor == "" {
		return nil, nil, 0, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		raw, err = base64.URLEncoding.DecodeString(cursor)
		if err != nil {
			return nil, nil, 0, fmt.Errorf("%w: invalid cursor encoding", ErrInvalidInput)
		}
	}
	parts := strings.Split(string(raw), "|")
	if len(parts) != 2 && len(parts) != 3 {
		return nil, nil, 0, fmt.Errorf("%w: invalid cursor format", ErrInvalidInput)
	}
	ts, err := time.Parse(time.RFC3339Nano, parts[0])
	if err != nil {
		return nil, nil, 0, fmt.Errorf("%w: invalid cursor timestamp", ErrInvalidInput)
	}
	id, err := uuid.Parse(parts[1])
	if err != nil {
		return nil, nil, 0, fmt.Errorf("%w: invalid cursor id", ErrInvalidInput)
	}
	var total int64
	if len(parts) == 3 {
		parsedTotal, parseErr := strconv.ParseInt(parts[2], 10, 64)
		if parseErr != nil || parsedTotal < 0 {
			return nil, nil, 0, fmt.Errorf("%w: invalid cursor total", ErrInvalidInput)
		}
		total = parsedTotal
	}
	utc := ts.UTC()
	return &utc, &id, total, nil
}

// GetMediaTimeline returns cursor-paginated images and/or videos for userID sorted by
// COALESCE(taken_at, created_at) DESC, id DESC with no total item ceiling.
func (s *FileService) GetMediaTimeline(userID uint, mediaType, cursor string, limit int) (*models.MediaTimelineResponse, error) {
	return s.GetMediaTimelineContext(context.Background(), userID, mediaType, cursor, limit)
}

// GetMediaTimelineContext is the context-aware counterpart of GetMediaTimeline.
// It fetches limit+1 rows in a single query via FindMediaTimelinePage to determine hasMore
// cleanly without issuing a second peek query or redundant COUNT(*) on paginated pages (P1-7).
func (s *FileService) GetMediaTimelineContext(ctx context.Context, userID uint, mediaType, cursor string, limit int) (*models.MediaTimelineResponse, error) {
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

	cursorTime, cursorID, cursorTotal, err := decodeMediaTimelineCursor(cursor)
	if err != nil {
		return nil, err
	}

	repo := s.repoFor(ctx)
	var (
		files      []models.File
		total      int64
		hasMore    bool
		nextCursor string
	)
	if pager, ok := repo.(mediaTimelinePager); ok {
		files, total, hasMore, err = pager.FindMediaTimelinePage(ctx, userID, normalizedType, cursorTime, cursorID, limit)
		if err != nil {
			return nil, fmt.Errorf("failed to fetch media timeline: %w", err)
		}
		if cursorTime != nil && total == 0 && cursorTotal > 0 {
			total = cursorTotal
		}
	} else {
		files, total, err = repo.FindMediaTimeline(userID, normalizedType, cursorTime, cursorID, limit)
		if err != nil {
			return nil, fmt.Errorf("failed to fetch media timeline: %w", err)
		}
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
				peek, _, peekErr := repo.FindMediaTimeline(userID, normalizedType, &lastTime, &lastID, 1)
				hasMore = peekErr == nil && len(peek) > 0
			}
		}
	}

	files, err = s.EnrichFilesWithStarredContext(ctx, files, userID)
	if err != nil {
		return nil, err
	}
	if files == nil {
		files = []models.File{}
	}

	if hasMore && len(files) > 0 {
		last := files[len(files)-1]
		lastTime := last.CreatedAt.UTC()
		if last.TakenAt != nil {
			lastTime = last.TakenAt.UTC()
		}
		nextCursor = encodeMediaTimelineCursor(lastTime, last.ID, total)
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
	return s.GetDeletedFilesContext(context.Background(), userID)
}

func (s *FileService) GetDeletedFilesContext(ctx context.Context, userID uint) ([]models.File, error) {
	return s.repoFor(ctx).FindDeletedByUserID(userID)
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
	if !file.DeletedAt.Valid {
		return nil
	}

	if err := s.withUserNamespaceTx(context.Background(), userID, func(repo fileRepositoryStore) error {
		if restorer, ok := repo.(recursiveFolderRestorer); ok {
			_, restoreErr := restorer.RestoreWithFolders(context.Background(), userID, []uuid.UUID{fileID})
			return restoreErr
		}
		return repo.Restore(fileID)
	}); err != nil {
		if errors.Is(err, ErrPathConflict) {
			return err
		}
		if isUniqueConstraintError(err) {
			return fmt.Errorf("%w: an active file or folder named %q already exists at %q", ErrFolderExists, file.OriginalName, file.VirtualPath)
		}
		return fmt.Errorf("failed to restore file: %w", err)
	}
	return nil
}

func (s *FileService) DeleteFilePermanently(ctx context.Context, fileID uuid.UUID, userID uint) error {
	repo := s.repoFor(ctx)
	targetIDs := []uuid.UUID{fileID}
	if exp, ok := repo.(deletedFolderExpander); ok {
		expanded, expErr := exp.ExpandDeletedFolderIDs(ctx, userID, targetIDs)
		if expErr != nil {
			return fmt.Errorf("failed to expand deleted folder contents: %w", expErr)
		}
		if len(expanded) > 0 {
			sort.Slice(expanded, func(i, j int) bool {
				return expanded[i].String() < expanded[j].String()
			})
			targetIDs = expanded
		}
	}

	// Serialize permanent deletion with concurrent version operations and in-place edits (SEC-16).
	unlocks := make([]func(), 0, len(targetIDs))
	for _, id := range targetIDs {
		unlocks = append(unlocks, s.lockFileVersion(id))
	}
	unlockAll := func() {
		for i := len(unlocks) - 1; i >= 0; i-- {
			unlocks[i]()
		}
	}

	if atomicRepo, ok := repo.(atomicPermanentDeleter); ok {
		deletedCount, keys, err := atomicRepo.DeletePermanentlyWithVersions(ctx, userID, targetIDs)
		unlockAll()
		if err != nil {
			return fmt.Errorf("failed to delete file permanently: %w", err)
		}
		if deletedCount == 0 {
			existing, findErr := repo.FindByIDUnscoped(fileID)
			if findErr != nil {
				if errors.Is(findErr, gorm.ErrRecordNotFound) {
					return ErrFileNotFound
				}
				return fmt.Errorf("failed to lookup file: %w", findErr)
			}
			if existing.UserID != userID {
				return ErrAccessDenied
			}
			return ErrFileNotFound
		}
		s.deleteStorageKeys(ctx, keys)
		return nil
	}

	file, err := repo.FindByIDUnscoped(fileID)
	if err != nil {
		unlockAll()
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrFileNotFound
		}
		return fmt.Errorf("failed to lookup file: %w", err)
	}
	if file.UserID != userID {
		unlockAll()
		return ErrAccessDenied
	}

	var versions []models.FileVersion
	if versionRepo := s.versionRepoFor(ctx); versionRepo != nil {
		vers, verErr := versionRepo.FindByFileID(fileID)
		if verErr != nil {
			log.Printf("Warning: failed to list versions before permanent delete of file %s: %v", fileID, verErr)
		} else {
			versions = vers
		}
	}

	if err := repo.DeletePermanently(fileID); err != nil {
		unlockAll()
		return fmt.Errorf("failed to delete file permanently: %w", err)
	}
	unlockAll()

	s.deleteStorageKeys(ctx, collectFileAndVersionKeys([]models.File{*file}, versions))
	return nil
}

func (s *FileService) EmptyTrash(ctx context.Context, userID uint) (int64, error) {
	repo := s.repoFor(ctx)
	if atomicRepo, ok := repo.(atomicTrashEmptier); ok {
		deletedCount, keys, err := atomicRepo.EmptyTrashWithKeys(ctx, userID)
		if err != nil {
			return 0, fmt.Errorf("failed to empty trash: %w", err)
		}
		s.deleteStorageKeys(ctx, keys)
		return deletedCount, nil
	}

	var versionsByFile map[uuid.UUID][]models.FileVersion
	if versionRepo := s.versionRepoFor(ctx); versionRepo != nil {
		trashed, listErr := repo.FindDeletedByUserID(userID)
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

	deletedFiles, err := repo.EmptyTrash(userID)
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
	repo := s.repoFor(ctx)

	switch action {
	case "delete":
		files, err := repo.FindByIDs(uniqueIDs, userID)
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
				n, delErr := repo.SoftDeleteFolderRecursively(userID, folderPrefix, parentPath, folderName)
				if delErr != nil {
					return affected, fmt.Errorf("failed to delete folder %s: %w", f.OriginalName, delErr)
				}
				affected += n
			} else {
				regularIDs = append(regularIDs, f.ID)
			}
		}
		if len(regularIDs) > 0 {
			n, err := repo.DeleteBatch(regularIDs, userID)
			if err != nil {
				return affected, fmt.Errorf("failed to batch delete files: %w", err)
			}
			affected += n
		}
		return affected, nil

	case "restore":
		var affected int64
		err := s.withUserNamespaceTx(ctx, userID, func(txRepo fileRepositoryStore) error {
			if restorer, ok := txRepo.(recursiveFolderRestorer); ok {
				n, rErr := restorer.RestoreWithFolders(ctx, userID, uniqueIDs)
				if errors.Is(rErr, gorm.ErrRecordNotFound) {
					return nil
				}
				affected = n
				return rErr
			}
			n, rErr := txRepo.RestoreBatch(uniqueIDs, userID)
			affected = n
			return rErr
		})
		if err != nil {
			if errors.Is(err, ErrPathConflict) {
				return 0, err
			}
			if isUniqueConstraintError(err) {
				return 0, fmt.Errorf("%w: one or more restored files conflict with an existing active path", ErrFolderExists)
			}
			return 0, fmt.Errorf("failed to batch restore files: %w", err)
		}
		return affected, nil

	case "permanent_delete":
		if atomicRepo, ok := repo.(atomicPermanentDeleter); ok {
			sortedIDs := make([]uuid.UUID, len(uniqueIDs))
			copy(sortedIDs, uniqueIDs)
			if exp, ok := repo.(deletedFolderExpander); ok {
				expanded, expErr := exp.ExpandDeletedFolderIDs(ctx, userID, uniqueIDs)
				if expErr != nil {
					return 0, fmt.Errorf("failed to expand deleted folders for permanent delete: %w", expErr)
				}
				if len(expanded) > 0 {
					sortedIDs = expanded
				}
			}
			sort.Slice(sortedIDs, func(i, j int) bool {
				return sortedIDs[i].String() < sortedIDs[j].String()
			})
			unlocks := make([]func(), 0, len(sortedIDs))
			for _, id := range sortedIDs {
				unlocks = append(unlocks, s.lockFileVersion(id))
			}
			affected, keys, err := atomicRepo.DeletePermanentlyWithVersions(ctx, userID, sortedIDs)
			for i := len(unlocks) - 1; i >= 0; i-- {
				unlocks[i]()
			}
			if err != nil {
				return 0, fmt.Errorf("failed to permanently delete files: %w", err)
			}
			s.deleteStorageKeys(ctx, keys)
			return affected, nil
		}

		files, err := repo.FindByIDsUnscoped(uniqueIDs, userID)
		if err != nil {
			return 0, fmt.Errorf("failed to fetch files for permanent delete: %w", err)
		}
		versionRepo := s.versionRepoFor(ctx)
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
			if err := repo.DeletePermanently(f.ID); err != nil {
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

		files, err := repo.FindByIDs(uniqueIDs, userID)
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
			var movedRegular int64
			if err := s.withUserNamespaceTx(ctx, userID, func(txRepo fileRepositoryStore) error {
				for _, rf := range files {
					if rf.MimeType == "inode/directory" {
						continue
					}
					if err := s.validateRegularFilePath(ctx, txRepo, userID, cleanPath, rf.OriginalName); err != nil {
						return err
					}
				}
				n, err := txRepo.MoveBatch(regularIDs, userID, cleanPath)
				if err != nil {
					if isUniqueConstraintError(err) {
						return fmt.Errorf("%w: one or more moved files conflict with an existing active path in %q", ErrFolderExists, cleanPath)
					}
					return fmt.Errorf("failed to batch move files: %w", err)
				}
				movedRegular = n
				return nil
			}); err != nil {
				return affected, err
			}
			affected += movedRegular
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
