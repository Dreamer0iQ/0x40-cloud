package services

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// MoveFile moves a file (or folder marker and its descendants) to newPath after sanitizing the destination path.
func (s *FileService) MoveFile(fileID uuid.UUID, userID uint, newPath string) (*models.File, error) {
	file, err := s.GetFile(fileID, userID)
	if err != nil {
		return nil, err
	}

	cleanPath, err := utils.SanitizePath(newPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	cleanPath = normalizeDirPath(cleanPath)

	if file.MimeType == "inode/directory" {
		oldParent := normalizeDirPath(file.VirtualPath)
		oldPrefix := joinDirPath(oldParent, file.OriginalName)
		newPrefix := joinDirPath(cleanPath, file.OriginalName)

		if oldParent == cleanPath {
			return file, nil
		}
		if strings.HasPrefix(cleanPath, oldPrefix) {
			return nil, fmt.Errorf("%w: cannot move a folder into itself", ErrInvalidInput)
		}

		if err := s.withUserNamespaceTx(context.Background(), userID, func(repo fileRepositoryStore) error {
			if err := s.validateFolderPath(context.Background(), repo, userID, cleanPath, file.OriginalName); err != nil {
				return err
			}
			exists, err := repo.FolderExists(userID, cleanPath, file.OriginalName, newPrefix)
			if err != nil {
				return fmt.Errorf("failed to check target folder collision: %w", err)
			}
			if exists {
				return ErrFolderExists
			}
			if err := repo.MoveFolderPaths(userID, oldPrefix, newPrefix, oldParent, cleanPath, file.OriginalName); err != nil {
				return fmt.Errorf("failed to move folder: %w", err)
			}
			return nil
		}); err != nil {
			return nil, err
		}

		file.VirtualPath = cleanPath
		return file, nil
	}

	if normalizeDirPath(file.VirtualPath) == cleanPath {
		return file, nil
	}

	var updated *models.File
	if err := s.withUserNamespaceTx(context.Background(), userID, func(repo fileRepositoryStore) error {
		cur, err := repo.FindByID(fileID)
		if err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrFileNotFound
			}
			return err
		}
		if cur.UserID != userID {
			return ErrAccessDenied
		}
		if err := s.validateRegularFilePath(context.Background(), repo, userID, cleanPath, cur.OriginalName); err != nil {
			return err
		}
		cur.VirtualPath = cleanPath
		if err := repo.Update(cur); err != nil {
			if isUniqueConstraintError(err) {
				return fmt.Errorf("%w: an active file or folder named %q already exists in %q", ErrFolderExists, cur.OriginalName, cleanPath)
			}
			return fmt.Errorf("failed to move file: %w", err)
		}
		updated = cur
		return nil
	}); err != nil {
		return nil, err
	}

	return updated, nil
}
