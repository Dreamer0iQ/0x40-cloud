package webdav

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/google/uuid"
	xwebdav "golang.org/x/net/webdav"
)

// FileBackend is the subset of services.FileService used by the WebDAV gateway.
// *services.FileService satisfies this interface directly.
type FileBackend interface {
	FindByFullPath(userID uint, fullPath string) (*models.File, bool, error)
	GetFilesByPath(userID uint, virtualPath string) ([]models.File, error)
	CreateFolder(userID uint, virtualPath, folderName string) (*models.File, error)
	DeleteFile(fileID uuid.UUID, userID uint) error
	DeleteFolder(virtualPath string, userID uint) error
	RenameFile(fileID uuid.UUID, userID uint, newName string) (*models.File, error)
	RenameFolder(userID uint, folderPath, newName string) (string, error)
	MoveFile(fileID uuid.UUID, userID uint, newPath string) (*models.File, error)
	MoveFolder(userID uint, folderPath, newParentPath string) (string, error)
	StreamFile(ctx context.Context, file *models.File, byteRange *utils.ByteRange, dst io.Writer) error
	ReplaceOrUploadStream(ctx context.Context, userID uint, fullVirtualDir, filename string, size int64, src io.ReadSeeker) (*models.File, error)
	GetMaxUploadSize() int64
}

var _ FileBackend = (*services.FileService)(nil)

// userFileSystem adapts a single authenticated user's encrypted 0x40 Cloud namespace
// to golang.org/x/net/webdav.FileSystem.
type userFileSystem struct {
	files         FileBackend
	quotaProvider services.QuotaProvider
	userID        uint
	tempDir       string
	rootModTime   time.Time

	openedMu       sync.Mutex
	lastOpenedFile *davFileInfo
}

var _ xwebdav.FileSystem = (*userFileSystem)(nil)

func newUserFileSystem(
	files FileBackend,
	quotaProvider services.QuotaProvider,
	userID uint,
	tempDir string,
) *userFileSystem {
	return &userFileSystem{
		files:         files,
		quotaProvider: quotaProvider,
		userID:        userID,
		tempDir:       tempDir,
		rootModTime:   time.Now().UTC().Truncate(time.Second),
	}
}

func (fs *userFileSystem) setOpenedFileInfo(info *davFileInfo) {
	fs.openedMu.Lock()
	fs.lastOpenedFile = info
	fs.openedMu.Unlock()
}

func (fs *userFileSystem) openedFileInfo() *davFileInfo {
	fs.openedMu.Lock()
	defer fs.openedMu.Unlock()
	return fs.lastOpenedFile
}

func (fs *userFileSystem) maxUploadSize() int64 {
	if fs.quotaProvider != nil {
		if v := fs.quotaProvider.GetMaxUploadSize(); v > 0 {
			return v
		}
	}
	if fs.files != nil {
		return fs.files.GetMaxUploadSize()
	}
	return 0
}

func cleanDAVPath(name string) (string, error) {
	if name == "" || name == "/" {
		return "/", nil
	}
	cleaned, err := utils.SanitizePath(name)
	if err != nil {
		return "", os.ErrInvalid
	}
	return cleaned, nil
}

func splitDAVPath(cleanPath string) (parentDir, baseName string) {
	parent, base := path.Split(cleanPath)
	if parent == "" || parent == "/" {
		parent = "/"
	} else {
		if !strings.HasPrefix(parent, "/") {
			parent = "/" + parent
		}
		if !strings.HasSuffix(parent, "/") {
			parent += "/"
		}
	}
	return parent, base
}

func mapServiceErr(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, services.ErrFileNotFound), errors.Is(err, services.ErrFolderNotFound):
		return os.ErrNotExist
	case errors.Is(err, services.ErrFolderExists):
		return os.ErrExist
	case errors.Is(err, services.ErrAccessDenied), errors.Is(err, crypto.ErrE2EEFile):
		return os.ErrPermission
	case errors.Is(err, services.ErrInvalidInput):
		return os.ErrInvalid
	default:
		return err
	}
}

func (fs *userFileSystem) ensureParentDirExists(parentDir string) error {
	if parentDir == "/" {
		return nil
	}
	_, isDir, err := fs.files.FindByFullPath(fs.userID, parentDir)
	if err != nil {
		return mapServiceErr(err)
	}
	if !isDir {
		return os.ErrInvalid
	}
	return nil
}

func (fs *userFileSystem) Stat(_ context.Context, name string) (os.FileInfo, error) {
	clean, err := cleanDAVPath(name)
	if err != nil {
		return nil, err
	}
	if clean == "/" {
		return &davFileInfo{
			name:    "/",
			size:    0,
			mode:    0755 | os.ModeDir,
			modTime: fs.rootModTime,
			isDir:   true,
		}, nil
	}

	file, isDir, err := fs.files.FindByFullPath(fs.userID, clean)
	if err != nil {
		return nil, mapServiceErr(err)
	}
	return fileInfoFromModel(file, isDir, clean, fs.rootModTime), nil
}

func (fs *userFileSystem) Mkdir(_ context.Context, name string, _ os.FileMode) error {
	clean, err := cleanDAVPath(name)
	if err != nil {
		return err
	}
	if clean == "/" {
		return os.ErrExist
	}

	parentDir, baseName := splitDAVPath(clean)
	if _, err := utils.SanitizeFilename(baseName); err != nil {
		return os.ErrInvalid
	}
	if err := fs.ensureParentDirExists(parentDir); err != nil {
		return err
	}

	if _, _, err := fs.files.FindByFullPath(fs.userID, clean); err == nil {
		return os.ErrExist
	} else if !errors.Is(err, services.ErrFileNotFound) {
		return mapServiceErr(err)
	}

	if _, err := fs.files.CreateFolder(fs.userID, parentDir, baseName); err != nil {
		return mapServiceErr(err)
	}
	return nil
}

func (fs *userFileSystem) RemoveAll(_ context.Context, name string) error {
	clean, err := cleanDAVPath(name)
	if err != nil {
		return err
	}
	if clean == "/" {
		return os.ErrInvalid
	}

	file, isDir, err := fs.files.FindByFullPath(fs.userID, clean)
	if err != nil {
		if errors.Is(err, services.ErrFileNotFound) {
			return nil
		}
		return mapServiceErr(err)
	}

	if isDir {
		if err := fs.files.DeleteFolder(clean, fs.userID); err != nil {
			if errors.Is(err, services.ErrFolderNotFound) {
				return nil
			}
			return mapServiceErr(err)
		}
		return nil
	}

	if err := fs.files.DeleteFile(file.ID, fs.userID); err != nil {
		if errors.Is(err, services.ErrFileNotFound) {
			return nil
		}
		return mapServiceErr(err)
	}
	return nil
}

type quotaStatsBackend interface {
	GetStorageStats(ctx context.Context, userID uint) (*models.StorageStats, error)
}

type restoreBackend interface {
	RestoreFile(fileID uuid.UUID, userID uint) error
}

type atomicRenameBackend interface {
	AtomicMoveRenameFile(userID uint, srcID uuid.UUID, dstParentDir, dstName string, overwriteID *uuid.UUID) error
}

func (fs *userFileSystem) effectiveMaxUploadSize(ctx context.Context) (int64, bool) {
	limit := fs.maxUploadSize()
	hasLimit := limit > 0

	if fs.quotaProvider != nil {
		if userLimit := fs.quotaProvider.GetUserStorageLimit(fs.userID); userLimit > 0 {
			if qs, ok := fs.files.(quotaStatsBackend); ok {
				if stats, err := qs.GetStorageStats(ctx, fs.userID); err == nil && stats != nil {
					used := stats.TotalUsed + stats.TrashSize + stats.VersionsSize
					remaining := userLimit - used
					if remaining < 0 {
						remaining = 0
					}
					if !hasLimit || remaining < limit {
						limit = remaining
						hasLimit = true
					}
				}
			}
		}
	}
	return limit, hasLimit
}

func (fs *userFileSystem) Rename(_ context.Context, oldName, newName string) error {
	oldClean, err := cleanDAVPath(oldName)
	if err != nil {
		return err
	}
	newClean, err := cleanDAVPath(newName)
	if err != nil {
		return err
	}
	if oldClean == "/" || newClean == "/" {
		return os.ErrInvalid
	}
	if oldClean == newClean {
		return nil
	}

	srcFile, isDir, err := fs.files.FindByFullPath(fs.userID, oldClean)
	if err != nil {
		return mapServiceErr(err)
	}

	oldParent, oldBase := splitDAVPath(oldClean)
	newParent, newBase := splitDAVPath(newClean)

	if _, err := utils.SanitizeFilename(newBase); err != nil {
		return os.ErrInvalid
	}
	if err := fs.ensureParentDirExists(newParent); err != nil {
		return err
	}

	if isDir {
		if strings.HasPrefix(newClean+"/", oldClean+"/") {
			return os.ErrInvalid
		}
		if _, _, err := fs.files.FindByFullPath(fs.userID, newClean); err == nil {
			return os.ErrExist
		} else if !errors.Is(err, services.ErrFileNotFound) {
			return mapServiceErr(err)
		}
		return fs.renameOrMoveDir(oldClean, oldParent, oldBase, newParent, newBase)
	}

	// Reject overwriting a directory with a file; locate any existing destination file.
	var overwriteID *uuid.UUID
	if dstFile, dstIsDir, err := fs.files.FindByFullPath(fs.userID, newClean); err == nil {
		if dstIsDir {
			return os.ErrInvalid
		}
		if dstFile.ID != srcFile.ID {
			idCopy := dstFile.ID
			overwriteID = &idCopy
		}
	} else if !errors.Is(err, services.ErrFileNotFound) {
		return mapServiceErr(err)
	}

	// Prefer single-transaction atomic move+rename+overwrite when supported (SEC-68).
	if atomicMover, ok := fs.files.(atomicRenameBackend); ok {
		if err := atomicMover.AtomicMoveRenameFile(fs.userID, srcFile.ID, newParent, newBase, overwriteID); err != nil {
			return mapServiceErr(err)
		}
		return nil
	}

	// Fallback with compensating rollback if any step fails.
	if overwriteID != nil {
		if delErr := fs.files.DeleteFile(*overwriteID, fs.userID); delErr != nil {
			return mapServiceErr(delErr)
		}
	}

	moved := false
	if oldParent != newParent {
		if _, err := fs.files.MoveFile(srcFile.ID, fs.userID, newParent); err != nil {
			if overwriteID != nil {
				if rb, ok := fs.files.(restoreBackend); ok {
					_ = rb.RestoreFile(*overwriteID, fs.userID)
				}
			}
			return mapServiceErr(err)
		}
		moved = true
	}
	if oldBase != newBase {
		if _, err := fs.files.RenameFile(srcFile.ID, fs.userID, newBase); err != nil {
			if moved {
				_, _ = fs.files.MoveFile(srcFile.ID, fs.userID, oldParent)
			}
			if overwriteID != nil {
				if rb, ok := fs.files.(restoreBackend); ok {
					_ = rb.RestoreFile(*overwriteID, fs.userID)
				}
			}
			return mapServiceErr(err)
		}
	}
	return nil
}

func (fs *userFileSystem) renameOrMoveDir(oldClean, oldParent, oldBase, newParent, newBase string) error {
	if oldParent == newParent {
		_, err := fs.files.RenameFolder(fs.userID, oldClean, newBase)
		return mapServiceErr(err)
	}
	if oldBase == newBase {
		_, err := fs.files.MoveFolder(fs.userID, oldClean, newParent)
		return mapServiceErr(err)
	}

	// Cross-directory move AND rename: try moving first, then renaming at destination.
	// If newParent/oldBase already exists, stage via a temporary name in oldParent.
	movedPath, err := fs.files.MoveFolder(fs.userID, oldClean, newParent)
	if err == nil {
		if _, renameErr := fs.files.RenameFolder(fs.userID, movedPath, newBase); renameErr != nil {
			_, _ = fs.files.MoveFolder(fs.userID, movedPath, oldParent)
			return mapServiceErr(renameErr)
		}
		return nil
	}
	if !errors.Is(err, services.ErrFolderExists) {
		return mapServiceErr(err)
	}

	tmpName := fmt.Sprintf(".ox40-mv-%s", uuid.NewString())
	stagedPath, err := fs.files.RenameFolder(fs.userID, oldClean, tmpName)
	if err != nil {
		return mapServiceErr(err)
	}
	movedPath, err = fs.files.MoveFolder(fs.userID, stagedPath, newParent)
	if err != nil {
		_, _ = fs.files.RenameFolder(fs.userID, stagedPath, oldBase)
		return mapServiceErr(err)
	}
	if _, err := fs.files.RenameFolder(fs.userID, movedPath, newBase); err != nil {
		_, _ = fs.files.MoveFolder(fs.userID, movedPath, oldParent)
		_, _ = fs.files.RenameFolder(fs.userID, path.Join(oldParent, tmpName), oldBase)
		return mapServiceErr(err)
	}
	return nil
}

func (fs *userFileSystem) OpenFile(ctx context.Context, name string, flag int, _ os.FileMode) (xwebdav.File, error) {
	clean, err := cleanDAVPath(name)
	if err != nil {
		return nil, err
	}

	isWrite := flag&(os.O_WRONLY|os.O_RDWR) != 0
	isCreateOrTrunc := flag&(os.O_CREATE|os.O_TRUNC) != 0

	if clean == "/" {
		if (isWrite && isCreateOrTrunc) || flag&os.O_WRONLY != 0 {
			return nil, os.ErrPermission
		}
		info := &davFileInfo{
			name:    "/",
			size:    0,
			mode:    0755 | os.ModeDir,
			modTime: fs.rootModTime,
			isDir:   true,
		}
		return newDavDirFile(fs.files, fs.userID, "/", info, fs.rootModTime), nil
	}

	if isWrite && isCreateOrTrunc {
		parentDir, baseName := splitDAVPath(clean)
		if _, err := utils.SanitizeFilename(baseName); err != nil {
			return nil, os.ErrInvalid
		}
		if err := fs.ensureParentDirExists(parentDir); err != nil {
			return nil, err
		}

		_, isDir, err := fs.files.FindByFullPath(fs.userID, clean)
		if err == nil {
			if isDir {
				return nil, os.ErrInvalid
			}
			if flag&os.O_EXCL != 0 {
				return nil, os.ErrExist
			}
		} else if !errors.Is(err, services.ErrFileNotFound) {
			return nil, mapServiceErr(err)
		}

		maxSize, hasLimit := fs.effectiveMaxUploadSize(ctx)
		return newDavWriteFile(ctx, fs.files, fs.userID, parentDir, baseName, fs.tempDir, maxSize, hasLimit)
	}

	// Read-only open (or O_RDWR without O_CREATE/O_TRUNC such as PROPPATCH probing DeadPropsHolder).
	file, isDir, err := fs.files.FindByFullPath(fs.userID, clean)
	if err != nil {
		return nil, mapServiceErr(err)
	}
	info := fileInfoFromModel(file, isDir, clean, fs.rootModTime)
	if isDir {
		return newDavDirFile(fs.files, fs.userID, clean, info, fs.rootModTime), nil
	}
	fs.setOpenedFileInfo(info)
	return newDavReadFile(ctx, fs.files, file, info), nil
}
