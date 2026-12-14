package services

import (
	"fmt"
	"strings"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/google/uuid"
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

		exists, err := s.fileRepo.FolderExists(userID, cleanPath, file.OriginalName, newPrefix)
		if err != nil {
			return nil, fmt.Errorf("failed to check target folder collision: %w", err)
		}
		if exists {
			return nil, ErrFolderExists
		}

		if err := s.fileRepo.MoveFolderPaths(userID, oldPrefix, newPrefix, oldParent, cleanPath, file.OriginalName); err != nil {
			return nil, fmt.Errorf("failed to move folder: %w", err)
		}

		file.VirtualPath = cleanPath
		return file, nil
	}

	file.VirtualPath = cleanPath
	if err := s.fileRepo.Update(file); err != nil {
		if isUniqueConstraintError(err) {
			return nil, fmt.Errorf("%w: an active file or folder named %q already exists in %q", ErrFolderExists, file.OriginalName, cleanPath)
		}
		return nil, fmt.Errorf("failed to move file: %w", err)
	}

	return file, nil
}
