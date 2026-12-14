package services

import (
	"fmt"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/google/uuid"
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

	file.OriginalName = cleanName
	if err := s.fileRepo.Update(file); err != nil {
		if isUniqueConstraintError(err) {
			return nil, fmt.Errorf("%w: an active file or folder named %q already exists", ErrFolderExists, cleanName)
		}
		return nil, fmt.Errorf("failed to rename file: %w", err)
	}

	return file, nil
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

	exists, err := s.fileRepo.FolderExists(userID, parentPath, oldFolderName, oldPrefix)
	if err != nil {
		return "", fmt.Errorf("failed to check folder existence: %w", err)
	}
	if !exists {
		return "", ErrFolderNotFound
	}

	targetExists, err := s.fileRepo.FolderExists(userID, parentPath, cleanNewName, newPrefix)
	if err != nil {
		return "", fmt.Errorf("failed to check destination folder: %w", err)
	}
	if targetExists {
		return "", ErrFolderExists
	}

	if err := s.fileRepo.RenameFolderPaths(userID, oldPrefix, newPrefix, parentPath, oldFolderName, cleanNewName); err != nil {
		return "", fmt.Errorf("failed to rename folder: %w", err)
	}

	return newPrefix, nil
}
