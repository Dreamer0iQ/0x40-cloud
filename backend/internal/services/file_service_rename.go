package services

import (
	"context"
	"fmt"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// RenameFile renames a file (validating newName via utils.SanitizeFilename).
// If called on an explicit folder marker, it delegates to RenameFolder so all descendants stay consistent.
func (s *FileService) RenameFile(fileID uuid.UUID, userID uint, newName string) (*models.File, error) {
	file, err := s.GetFile(fileID, userID)
	if err != nil {
		return nil, err
	}

	cleanName, err := utils.SanitizeFilename(newName)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	if file.MimeType == "inode/directory" {
		folderPath := joinDirPath(file.VirtualPath, file.OriginalName)
		if _, err := s.RenameFolder(userID, folderPath, cleanName); err != nil {
			return nil, err
		}
		return s.GetFile(fileID, userID)
	}

	if file.OriginalName == cleanName {
		return file, nil
	}

	var updated *models.File
	if err := s.withUserNamespaceTx(context.Background(), userID, func(repo fileRepositoryStore) error {
		cur, err := repo.FindByID(fileID)
		if err != nil {
			if errorsIsRecordNotFound(err) {
				return ErrFileNotFound
			}
			return err
		}
		if cur.UserID != userID {
			return ErrAccessDenied
		}
		if cur.MimeType == "inode/directory" {
			return fmt.Errorf("%w: expected regular file", ErrInvalidInput)
		}
		if err := s.validateRegularFilePath(context.Background(), repo, userID, cur.VirtualPath, cleanName); err != nil {
			return err
		}
		cur.OriginalName = cleanName
		if err := repo.Update(cur); err != nil {
			if isUniqueConstraintError(err) {
				return fmt.Errorf("%w: an active file or folder named %q already exists", ErrFolderExists, cleanName)
			}
			return fmt.Errorf("failed to rename file: %w", err)
		}
		updated = cur
		return nil
	}); err != nil {
		return nil, err
	}

	return updated, nil
}

// RenameFolder validates folderPath and newName, checks existence and target collisions,
// and atomically updates the folder marker and all nested descendant virtual paths.
func (s *FileService) RenameFolder(userID uint, folderPath, newName string) (string, error) {
	parentPath, oldFolderName, oldPrefix, err := splitFolderPath(folderPath)
	if err != nil {
		return "", err
	}

	cleanNewName, err := utils.SanitizeFilename(newName)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	newPrefix := joinDirPath(parentPath, cleanNewName)
	if _, err := utils.SanitizePath(newPrefix); err != nil {
		return "", fmt.Errorf("%w: invalid folder name characters", ErrInvalidInput)
	}
	if oldFolderName == cleanNewName {
		return newPrefix, nil
	}

	if err := s.withUserNamespaceTx(context.Background(), userID, func(repo fileRepositoryStore) error {
		exists, err := repo.FolderExists(userID, parentPath, oldFolderName, oldPrefix)
		if err != nil {
			return fmt.Errorf("failed to check folder existence: %w", err)
		}
		if !exists {
			return ErrFolderNotFound
		}

		if err := s.validateFolderPath(context.Background(), repo, userID, parentPath, cleanNewName); err != nil {
			return err
		}

		targetExists, err := repo.FolderExists(userID, parentPath, cleanNewName, newPrefix)
		if err != nil {
			return fmt.Errorf("failed to check destination folder: %w", err)
		}
		if targetExists {
			return ErrFolderExists
		}

		if err := repo.RenameFolderPaths(userID, oldPrefix, newPrefix, parentPath, oldFolderName, cleanNewName); err != nil {
			return fmt.Errorf("failed to rename folder: %w", err)
		}
		return nil
	}); err != nil {
		return "", err
	}

	return newPrefix, nil
}

func errorsIsRecordNotFound(err error) bool {
	return err == gorm.ErrRecordNotFound || (err != nil && err.Error() == gorm.ErrRecordNotFound.Error())
}
