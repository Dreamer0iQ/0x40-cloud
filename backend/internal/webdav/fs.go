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

type contextFindByFullPathBackend interface {
	FindByFullPathContext(ctx context.Context, userID uint, fullPath string) (*models.File, bool, error)
}

type contextGetFilesByPathBackend interface {
	GetFilesByPathContext(ctx context.Context, userID uint, virtualPath string) ([]models.File, error)
}

type versioningStatusBackend interface {
	IsVersioningEnabled() bool
}

type reservedQuotaBackend interface {
	GetReservedQuota(userID uint) int64
}

var (
	_ FileBackend                  = (*services.FileService)(nil)
	_ contextFindByFullPathBackend = (*services.FileService)(nil)
	_ contextGetFilesByPathBackend = (*services.FileService)(nil)
	_ versioningStatusBackend      = (*services.FileService)(nil)
	_ reservedQuotaBackend         = (*services.FileService)(nil)
)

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

	prefetchMu     sync.Mutex
	prefetchedPath string
	prefetchedFile *models.File
	prefetchedDir  bool
	hasPrefetched  bool

	writeErrMu   sync.Mutex
	lastWriteErr error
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

func (fs *userFileSystem) recordWriteErr(err error) {
	if err == nil {
		return
	}
	fs.writeErrMu.Lock()
	if fs.lastWriteErr == nil {
		fs.lastWriteErr = err
	}
	fs.writeErrMu.Unlock()
}

func (fs *userFileSystem) lastWriteError() error {
	fs.writeErrMu.Lock()
	defer fs.writeErrMu.Unlock()
	return fs.lastWriteErr
}

// prefetchPath performs a single lookup for rawPath and caches the result for the
// current request so subsequent OpenFile/Stat calls do not repeat the DB query.
func (fs *userFileSystem) prefetchPath(ctx context.Context, rawPath string) (*models.File, bool, error) {
	clean, err := cleanDAVPath(rawPath)
	if err != nil || clean == "/" {
		return nil, true, err
	}
	file, isDir, err := fs.findByFullPath(ctx, clean)
	if err == nil {
		fs.prefetchMu.Lock()
		fs.prefetchedPath = clean
		fs.prefetchedFile = file
		fs.prefetchedDir = isDir
		fs.hasPrefetched = true
		fs.prefetchMu.Unlock()
	}
	return file, isDir, err
}

func (fs *userFileSystem) findByFullPath(ctx context.Context, fullPath string) (*models.File, bool, error) {
	fs.prefetchMu.Lock()
	if fs.hasPrefetched && fs.prefetchedPath == fullPath {
		file, isDir := fs.prefetchedFile, fs.prefetchedDir
		fs.prefetchMu.Unlock()
		return file, isDir, nil
	}
	fs.prefetchMu.Unlock()

	if cb, ok := fs.files.(contextFindByFullPathBackend); ok && ctx != nil {
		return cb.FindByFullPathContext(ctx, fs.userID, fullPath)
	}
	return fs.files.FindByFullPath(fs.userID, fullPath)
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
	case errors.Is(err, services.ErrFolderExists),
		errors.Is(err, services.ErrPathConflict):
		return os.ErrExist
	case errors.Is(err, services.ErrAccessDenied), errors.Is(err, crypto.ErrE2EEFile):
		return os.ErrPermission
	case errors.Is(err, services.ErrInvalidInput):
		return os.ErrInvalid
	default:
		return err
	}
}

func (fs *userFileSystem) ensureParentDirExists(ctx context.Context, parentDir string) error {
	if parentDir == "/" {
		return nil
	}
	_, isDir, err := fs.findByFullPath(ctx, parentDir)
	if err != nil {
		return mapServiceErr(err)
	}
	if !isDir {
		fs.recordWriteErr(fmt.Errorf("%w: parent path %q is a regular file", services.ErrPathConflict, parentDir))
		return os.ErrInvalid
	}
	return nil
}

func (fs *userFileSystem) Stat(ctx context.Context, name string) (os.FileInfo, error) {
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

	file, isDir, err := fs.findByFullPath(ctx, clean)
	if err != nil {
		return nil, mapServiceErr(err)
	}
	return fileInfoFromModel(file, isDir, clean, fs.rootModTime), nil
}

func (fs *userFileSystem) Mkdir(ctx context.Context, name string, _ os.FileMode) error {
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
	if err := fs.ensureParentDirExists(ctx, parentDir); err != nil {
		return err
	}

	if _, _, err := fs.findByFullPath(ctx, clean); err == nil {
		return os.ErrExist
	} else if !errors.Is(err, services.ErrFileNotFound) {
		return mapServiceErr(err)
	}

	if _, err := fs.files.CreateFolder(fs.userID, parentDir, baseName); err != nil {
		return mapServiceErr(err)
	}
	return nil
}

func (fs *userFileSystem) RemoveAll(ctx context.Context, name string) error {
	clean, err := cleanDAVPath(name)
	if err != nil {
		return err
	}
	if clean == "/" {
		return os.ErrInvalid
	}

	file, isDir, err := fs.findByFullPath(ctx, clean)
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

type strictQuotaProvider interface {
	GetUserStorageLimitWithError(userID uint) (int64, error)
}

func (fs *userFileSystem) isVersioningEnabled() bool {
	if vs, ok := fs.files.(versioningStatusBackend); ok {
		return vs.IsVersioningEnabled()
	}
	return false
}

// effectiveUploadLimits computes the independent per-file max upload size cap (413)
// and remaining user storage quota cap (507) for an incoming WebDAV PUT.
// When overwriting an existing file with versioning disabled (or an E2EE file that is
// replaced rather than snapshotted), the overwritten file's billed size is added back
// to remaining user quota so in-place overwrites near quota succeed cleanly (P1-6, P2).
func (fs *userFileSystem) effectiveUploadLimits(ctx context.Context, overwrittenFile *models.File) (maxFileSize int64, hasMaxFileSize bool, maxQuotaBytes int64, hasMaxQuota bool, err error) {
	maxFileSize = fs.maxUploadSize()
	hasMaxFileSize = maxFileSize > 0

	if fs.quotaProvider != nil {
		var userLimit int64
		if sp, ok := fs.quotaProvider.(strictQuotaProvider); ok {
			userLimit, err = sp.GetUserStorageLimitWithError(fs.userID)
			if err != nil {
				return 0, false, 0, false, fmt.Errorf("webdav: failed to load user storage quota: %w", err)
			}
		} else {
			userLimit = fs.quotaProvider.GetUserStorageLimit(fs.userID)
		}

		if userLimit > 0 {
			if qs, ok := fs.files.(quotaStatsBackend); ok {
				stats, statsErr := qs.GetStorageStats(ctx, fs.userID)
				if statsErr != nil {
					return 0, false, 0, false, fmt.Errorf("webdav: failed to load storage stats: %w", statsErr)
				}
				if stats != nil {
					used := stats.TotalUsed + stats.TrashSize + stats.VersionsSize
					if rb, ok := fs.files.(reservedQuotaBackend); ok {
						if reserved := rb.GetReservedQuota(fs.userID); reserved > 0 {
							used += reserved
						}
					}
					if overwrittenFile != nil && (!fs.isVersioningEnabled() || overwrittenFile.IsE2EE || overwrittenFile.ObjectKey == "") {
						reclaimed := overwrittenFile.Size
						if overwrittenFile.EncryptedSize > reclaimed {
							reclaimed = overwrittenFile.EncryptedSize
						}
						if reclaimed > 0 {
							used -= reclaimed
							if used < 0 {
								used = 0
							}
						}
					}
					remaining := userLimit - used
					if remaining < 0 {
						remaining = 0
					}
					maxQuotaBytes = remaining
					hasMaxQuota = true
				}
			}
		}
	}
	return maxFileSize, hasMaxFileSize, maxQuotaBytes, hasMaxQuota, nil
}

func (fs *userFileSystem) Rename(ctx context.Context, oldName, newName string) error {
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

	srcFile, isDir, err := fs.findByFullPath(ctx, oldClean)
	if err != nil {
		return mapServiceErr(err)
	}

	oldParent, oldBase := splitDAVPath(oldClean)
	newParent, newBase := splitDAVPath(newClean)

	if _, err := utils.SanitizeFilename(newBase); err != nil {
		return os.ErrInvalid
	}
	if err := fs.ensureParentDirExists(ctx, newParent); err != nil {
		return err
	}

	if isDir {
		if strings.HasPrefix(newClean+"/", oldClean+"/") {
			return os.ErrInvalid
		}
		if _, _, err := fs.findByFullPath(ctx, newClean); err == nil {
			return os.ErrExist
		} else if !errors.Is(err, services.ErrFileNotFound) {
			return mapServiceErr(err)
		}
		return fs.renameOrMoveDir(oldClean, oldParent, oldBase, newParent, newBase)
	}

	// Reject overwriting a directory with a file; locate any existing destination file.
	var overwriteID *uuid.UUID
	if dstFile, dstIsDir, err := fs.findByFullPath(ctx, newClean); err == nil {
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
		return newDavDirFile(ctx, fs.files, fs.userID, "/", info, fs.rootModTime), nil
	}

	if isWrite && isCreateOrTrunc {
		parentDir, baseName := splitDAVPath(clean)
		if _, err := utils.SanitizeFilename(baseName); err != nil {
			return nil, os.ErrInvalid
		}
		if err := fs.ensureParentDirExists(ctx, parentDir); err != nil {
			return nil, err
		}

		var existingFile *models.File
		foundFile, isDir, err := fs.findByFullPath(ctx, clean)
		if err == nil {
			if isDir {
				fs.recordWriteErr(fmt.Errorf("%w: %q is an existing directory", services.ErrPathConflict, clean))
				return nil, os.ErrInvalid
			}
			if flag&os.O_EXCL != 0 {
				return nil, os.ErrExist
			}
			existingFile = foundFile
		} else if !errors.Is(err, services.ErrFileNotFound) {
			return nil, mapServiceErr(err)
		}

		maxFileSize, hasMaxFile, maxQuotaBytes, hasMaxQuota, limitErr := fs.effectiveUploadLimits(ctx, existingFile)
		if limitErr != nil {
			return nil, limitErr
		}
		return newDavWriteFile(ctx, fs.files, fs.userID, parentDir, baseName, fs.tempDir, maxFileSize, hasMaxFile, maxQuotaBytes, hasMaxQuota, fs.recordWriteErr)
	}

	// Read-only open (or O_RDWR without O_CREATE/O_TRUNC such as PROPPATCH probing DeadPropsHolder).
	file, isDir, err := fs.findByFullPath(ctx, clean)
	if err != nil {
		return nil, mapServiceErr(err)
	}
	info := fileInfoFromModel(file, isDir, clean, fs.rootModTime)
	if isDir {
		return newDavDirFile(ctx, fs.files, fs.userID, clean, info, fs.rootModTime), nil
	}
	fs.setOpenedFileInfo(info)
	return newDavReadFile(ctx, fs.files, file, info), nil
}
