package services

import (
	"context"
	"fmt"
	"path"
	"strings"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/google/uuid"
)

func (s *FileService) ToggleStarred(fileID uuid.UUID, userID uint) (bool, error) {
	_, err := s.GetFile(fileID, userID)
	if err != nil {
		return false, err
	}

	isStarred, err := s.starredRepo.IsStarred(userID, fileID)
	if err != nil {
		return false, fmt.Errorf("failed to check starred status: %w", err)
	}

	if isStarred {
		if err := s.starredRepo.Delete(userID, fileID); err != nil {
			return false, fmt.Errorf("failed to unstar file: %w", err)
		}
		return false, nil
	}

	starredFile := &models.StarredFile{
		UserID: userID,
		FileID: fileID,
	}
	if err := s.starredRepo.Create(starredFile); err != nil {
		if isUniqueConstraintError(err) {
			return true, nil
		}
		return false, fmt.Errorf("failed to star file: %w", err)
	}
	return true, nil
}

func (s *FileService) GetStarredFiles(userID uint) ([]models.File, error) {
	return s.GetStarredFilesContext(context.Background(), userID)
}

func (s *FileService) GetStarredFilesContext(ctx context.Context, userID uint) ([]models.File, error) {
	files, err := s.starredRepoFor(ctx).FindStarredFilesByUserID(userID)
	if err != nil {
		return nil, err
	}
	if files == nil {
		files = make([]models.File, 0)
	}

	for i := range files {
		files[i].IsStarred = true
	}

	starredFolders, err := s.starredFolderRepoFor(ctx).FindStarredFoldersByUserID(userID)
	if err != nil {
		return nil, err
	}

	for _, sf := range starredFolders {
		folderPath := sf.FolderPath
		if folderPath == "" || folderPath == "/" {
			continue
		}

		cleanPath := strings.TrimSuffix(folderPath, "/")
		dir, folderName := path.Split(cleanPath)
		if folderName == "" {
			continue
		}

		folderFile := models.File{
			UserID:       userID,
			OriginalName: folderName,
			VirtualPath:  normalizeDirPath(dir),
			FolderName:   folderName,
			MimeType:     "inode/directory",
			IsStarred:    true,
		}
		files = append(files, folderFile)
	}

	return files, nil
}

func (s *FileService) EnrichFilesWithStarred(files []models.File, userID uint) ([]models.File, error) {
	return s.EnrichFilesWithStarredContext(context.Background(), files, userID)
}

func (s *FileService) EnrichFilesWithStarredContext(ctx context.Context, files []models.File, userID uint) ([]models.File, error) {
	if len(files) == 0 {
		if files == nil {
			return []models.File{}, nil
		}
		return files, nil
	}

	fileIDs := make([]uuid.UUID, 0)
	folderPaths := make([]string, 0)
	folderIndexMap := make(map[string][]int)

	for i, file := range files {
		if file.MimeType == "inode/directory" {
			fullPath := joinDirPath(file.VirtualPath, file.OriginalName)
			folderPaths = append(folderPaths, fullPath)
			folderIndexMap[fullPath] = append(folderIndexMap[fullPath], i)
		} else {
			fileIDs = append(fileIDs, file.ID)
		}
	}

	if len(fileIDs) > 0 && s.starredRepo != nil {
		starredMap, err := s.starredRepoFor(ctx).GetStarredMap(userID, fileIDs)
		if err != nil {
			return files, fmt.Errorf("failed to get starred files map: %w", err)
		}

		for i := range files {
			if files[i].MimeType != "inode/directory" {
				files[i].IsStarred = starredMap[files[i].ID]
			}
		}
	}

	if len(folderPaths) > 0 && s.starredFolderRepo != nil {
		starredFolderMap, err := s.starredFolderRepoFor(ctx).GetStarredMap(userID, folderPaths)
		if err != nil {
			return files, fmt.Errorf("failed to get starred folders map: %w", err)
		}

		for fp, isStarred := range starredFolderMap {
			if indices, ok := folderIndexMap[fp]; ok {
				for _, idx := range indices {
					files[idx].IsStarred = isStarred
				}
			}
		}
	}

	return files, nil
}

func (s *FileService) ToggleStarredFolder(virtualPath string, userID uint) (bool, error) {
	cleanPath, err := utils.SanitizePath(virtualPath)
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	normalized := normalizeDirPath(cleanPath)

	isStarred, err := s.starredFolderRepo.IsStarred(userID, normalized)
	if err != nil {
		return false, err
	}

	if isStarred {
		if err := s.starredFolderRepo.Delete(userID, normalized); err != nil {
			return false, err
		}
		return false, nil
	}

	starredFolder := &models.StarredFolder{
		UserID:     userID,
		FolderPath: normalized,
	}
	if err := s.starredFolderRepo.Create(starredFolder); err != nil {
		if isUniqueConstraintError(err) {
			return true, nil
		}
		return false, err
	}
	return true, nil
}
