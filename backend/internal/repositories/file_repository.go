package repositories

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// billedSizeExpr bills MAX(size, encrypted_size) portably across SQLite and PostgreSQL
// so headers/TLV or small encrypted files cannot bypass storage quota (SEC-36).
const billedSizeExpr = "CASE WHEN encrypted_size > size THEN encrypted_size ELSE size END"

var (
	// ErrCannotDeleteLastAdmin is returned when DeleteAllUserDataAndAccountUnscoped
	// attempts to delete the last remaining active administrator (P2-1).
	ErrCannotDeleteLastAdmin = errors.New("cannot delete the last active admin")
	ErrPathConflict          = errors.New("path conflicts with an existing file or folder")
	errTrashedFileRestored   = errors.New("trashed file already restored or deleted")
)

// UserStorageUsageRow holds aggregated file usage for a single user.
type UserStorageUsageRow struct {
	UserID    uint
	UsedBytes int64
	FileCount int64
}

type tablePresenceCache struct {
	mu     sync.RWMutex
	tables map[string]bool
}

type FileRepository struct {
	db         *gorm.DB
	tableCache *tablePresenceCache
}

const sqlInBatchSize = 500

func NewFileRepository(db *gorm.DB) *FileRepository {
	return &FileRepository{
		db:         db,
		tableCache: &tablePresenceCache{tables: make(map[string]bool)},
	}
}

// WithContext returns a shallow clone bound to ctx so request cancellations and timeouts
// propagate to in-flight database queries.
func (r *FileRepository) WithContext(ctx context.Context) *FileRepository {
	if r == nil || ctx == nil {
		return r
	}
	return &FileRepository{
		db:         r.db.WithContext(ctx),
		tableCache: r.tableCache,
	}
}

// hasTable checks table existence once and caches positive results in memory to avoid
// repeated information_schema / sqlite_master lookups on hot paths while remaining safe
// for partial-schema unit tests.
func (r *FileRepository) hasTable(model any, tableName string) bool {
	if r == nil || r.db == nil || r.db.Dialector == nil {
		return false
	}
	if r.tableCache != nil {
		r.tableCache.mu.RLock()
		exists, ok := r.tableCache.tables[tableName]
		r.tableCache.mu.RUnlock()
		if ok && exists {
			return true
		}
	}
	exists := r.db.Migrator().HasTable(model)
	if exists && r.tableCache != nil {
		r.tableCache.mu.Lock()
		r.tableCache.tables[tableName] = true
		r.tableCache.mu.Unlock()
	}
	return exists
}

// DB exposes the underlying GORM handle for transactional coordination across repositories.
func (r *FileRepository) DB() *gorm.DB {
	return r.db
}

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

func escapeLikePattern(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}

// prefixUpperBound returns the smallest byte string strictly greater than every
// string starting with prefix (e.g. "/docs/" -> "/docs0"). Combined with
// `col >= prefix AND col < upper`, this performs an exact case-sensitive,
// B-tree-indexed prefix scan across both SQLite and PostgreSQL.
func prefixUpperBound(prefix string) (string, bool) {
	b := []byte(prefix)
	for i := len(b) - 1; i >= 0; i-- {
		if b[i] < 0xff {
			b[i]++
			return string(b[:i+1]), true
		}
	}
	return "", false
}

// wherePathPrefix performs a byte-exact, case-sensitive prefix filter.
// On PostgreSQL (where default glibc en_US.UTF-8 collation breaks '/' < '0' range bounds),
// it forces COLLATE "C" (or falls back to starts_with when upper bound is not valid UTF-8) (SEC-41).
func wherePathPrefix(db *gorm.DB, column, prefix string) *gorm.DB {
	isPostgres := db != nil && db.Dialector != nil && db.Dialector.Name() == "postgres"
	if isPostgres {
		if upper, ok := prefixUpperBound(prefix); ok && utf8.ValidString(upper) {
			return db.Where(column+` COLLATE "C" >= ? AND `+column+` COLLATE "C" < ?`, prefix, upper)
		}
		return db.Where("starts_with("+column+", ?)", prefix)
	}
	if upper, ok := prefixUpperBound(prefix); ok {
		return db.Where(column+" >= ? AND "+column+" < ?", prefix, upper)
	}
	return db.Where(column+" >= ?", prefix)
}

func (r *FileRepository) Create(file *models.File) error {
	return r.db.Create(file).Error
}

func (r *FileRepository) FindByID(id uuid.UUID) (*models.File, error) {
	var file models.File
	err := r.db.Where("id = ?", id).First(&file).Error
	if err != nil {
		return nil, err
	}
	return &file, nil
}

func (r *FileRepository) FindByIDUnscoped(id uuid.UUID) (*models.File, error) {
	var file models.File
	err := r.db.Unscoped().Where("id = ?", id).First(&file).Error
	if err != nil {
		return nil, err
	}
	return &file, nil
}

func (r *FileRepository) FindByUserID(userID uint) ([]models.File, error) {
	var files []models.File
	err := r.db.Where("user_id = ?", userID).Order("created_at DESC").Find(&files).Error
	return files, err
}

// FindByUserIDPaginated returns a deterministic page of active files owned by userID
// ordered by (virtual_path ASC, original_name ASC, id ASC) along with the total active count,
// executed inside a single read-only snapshot transaction so total and page rows stay consistent.
func (r *FileRepository) FindByUserIDPaginated(userID uint, limit, offset int) ([]models.File, int64, error) {
	var (
		total int64
		files []models.File
	)
	txOpts := &sql.TxOptions{ReadOnly: true}
	if r.db != nil && r.db.Dialector != nil && r.db.Dialector.Name() == "postgres" {
		txOpts.Isolation = sql.LevelRepeatableRead
	}
	if err := r.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&models.File{}).
			Where("user_id = ?", userID).
			Count(&total).Error; err != nil {
			return err
		}
		if total == 0 || int64(offset) >= total {
			files = []models.File{}
			return nil
		}
		return tx.Where("user_id = ?", userID).
			Order("virtual_path ASC, original_name ASC, id ASC").
			Limit(limit).
			Offset(offset).
			Find(&files).Error
	}, txOpts); err != nil {
		return nil, 0, err
	}
	if files == nil {
		files = []models.File{}
	}
	return files, total, nil
}

func (r *FileRepository) FindAllByUserIDUnscoped(userID uint) ([]models.File, error) {
	var files []models.File
	err := r.db.Unscoped().Where("user_id = ?", userID).Find(&files).Error
	return files, err
}

func (r *FileRepository) FindByIDs(fileIDs []uuid.UUID, userID uint) ([]models.File, error) {
	if len(fileIDs) == 0 {
		return []models.File{}, nil
	}
	files := make([]models.File, 0, len(fileIDs))
	for start := 0; start < len(fileIDs); start += sqlInBatchSize {
		end := start + sqlInBatchSize
		if end > len(fileIDs) {
			end = len(fileIDs)
		}
		var batch []models.File
		if err := r.db.Where("id IN ? AND user_id = ?", fileIDs[start:end], userID).Find(&batch).Error; err != nil {
			return nil, err
		}
		files = append(files, batch...)
	}
	return files, nil
}

func (r *FileRepository) FindByIDsUnscoped(fileIDs []uuid.UUID, userID uint) ([]models.File, error) {
	if len(fileIDs) == 0 {
		return []models.File{}, nil
	}
	files := make([]models.File, 0, len(fileIDs))
	for start := 0; start < len(fileIDs); start += sqlInBatchSize {
		end := start + sqlInBatchSize
		if end > len(fileIDs) {
			end = len(fileIDs)
		}
		var batch []models.File
		if err := r.db.Unscoped().Where("id IN ? AND user_id = ?", fileIDs[start:end], userID).Find(&batch).Error; err != nil {
			return nil, err
		}
		files = append(files, batch...)
	}
	return files, nil
}

func (r *FileRepository) FindRecentByUserID(userID uint, limit int) ([]models.File, error) {
	var files []models.File
	q := r.db.Where("user_id = ? AND mime_type != ?", userID, "inode/directory").
		Order("created_at DESC")
	if limit > 0 {
		q = q.Limit(limit)
	}
	err := q.Find(&files).Error
	return files, err
}

func (r *FileRepository) Update(file *models.File) error {
	return r.db.Save(file).Error
}

func (r *FileRepository) UpdateThumbnail(fileID uuid.UUID, thumbnailKey string) error {
	return r.db.Model(&models.File{}).
		Where("id = ?", fileID).
		Updates(map[string]any{
			"has_thumbnail": thumbnailKey != "",
			"thumbnail_key": thumbnailKey,
		}).Error
}

// UpdateThumbnailIfObjectKeyMatches atomically updates has_thumbnail and thumbnail_key ONLY
// when the active (non-deleted) file row still references expectedObjectKey (P1-2).
// Returns (true, nil) when matched and updated, or (false, nil) if the file was overwritten,
// restored to another version, or deleted while thumbnail generation was in flight.
func (r *FileRepository) UpdateThumbnailIfObjectKeyMatches(fileID uuid.UUID, expectedObjectKey, thumbnailKey string) (bool, error) {
	if expectedObjectKey == "" {
		return false, nil
	}
	res := r.db.Model(&models.File{}).
		Where("id = ? AND object_key = ?", fileID, expectedObjectKey).
		Updates(map[string]any{
			"has_thumbnail": thumbnailKey != "",
			"thumbnail_key": thumbnailKey,
		})
	if res.Error != nil {
		return false, res.Error
	}
	return res.RowsAffected > 0, nil
}

func (r *FileRepository) Delete(id uuid.UUID) error {
	return r.db.Where("id = ?", id).Delete(&models.File{}).Error
}

func (r *FileRepository) DeleteBatch(ids []uuid.UUID, userID uint) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	var total int64
	err := r.db.Transaction(func(tx *gorm.DB) error {
		for start := 0; start < len(ids); start += sqlInBatchSize {
			end := start + sqlInBatchSize
			if end > len(ids) {
				end = len(ids)
			}
			res := tx.Where("id IN ? AND user_id = ?", ids[start:end], userID).Delete(&models.File{})
			if res.Error != nil {
				return res.Error
			}
			total += res.RowsAffected
		}
		return nil
	})
	return total, err
}

func (r *FileRepository) RestoreBatch(ids []uuid.UUID, userID uint) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	var total int64
	err := r.db.Transaction(func(tx *gorm.DB) error {
		for start := 0; start < len(ids); start += sqlInBatchSize {
			end := start + sqlInBatchSize
			if end > len(ids) {
				end = len(ids)
			}
			res := tx.Unscoped().Model(&models.File{}).
				Where("id IN ? AND user_id = ? AND deleted_at IS NOT NULL", ids[start:end], userID).
				Update("deleted_at", nil)
			if res.Error != nil {
				return res.Error
			}
			total += res.RowsAffected
		}
		return nil
	})
	return total, err
}

func (r *FileRepository) MoveBatch(ids []uuid.UUID, userID uint, newPath string) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	newPath = normalizeDirPath(newPath)
	var total int64
	err := r.db.Transaction(func(tx *gorm.DB) error {
		for start := 0; start < len(ids); start += sqlInBatchSize {
			end := start + sqlInBatchSize
			if end > len(ids) {
				end = len(ids)
			}
			res := tx.Model(&models.File{}).
				Where("id IN ? AND user_id = ? AND mime_type != ?", ids[start:end], userID, "inode/directory").
				Update("virtual_path", newPath)
			if res.Error != nil {
				return res.Error
			}
			total += res.RowsAffected
		}
		return nil
	})
	return total, err
}

// FindByUserIDAndPath lists direct files, explicit folder markers, and implicit
// virtual folders at virtualPath without duplicating explicit folder markers.
func (r *FileRepository) FindByUserIDAndPath(userID uint, virtualPath string) ([]models.File, error) {
	virtualPath = normalizeDirPath(virtualPath)

	var files []models.File
	err := r.db.Where("user_id = ? AND virtual_path = ?", userID, virtualPath).
		Order("CASE WHEN mime_type = 'inode/directory' THEN 0 ELSE 1 END, original_name ASC").
		Find(&files).Error
	if err != nil {
		return nil, err
	}

	explicitFolders := make(map[string]bool)
	for _, f := range files {
		if f.MimeType == "inode/directory" {
			explicitFolders[f.OriginalName] = true
		}
	}

	var subPaths []struct {
		VirtualPath string
	}
	subQ := r.db.Model(&models.File{}).
		Select("DISTINCT virtual_path").
		Where("user_id = ? AND virtual_path != ?", userID, virtualPath)
	err = wherePathPrefix(subQ, "virtual_path", virtualPath).Find(&subPaths).Error
	if err != nil {
		return nil, err
	}

	virtualFolderSet := make(map[string]bool)
	pathLen := len(virtualPath)
	for _, sp := range subPaths {
		if !strings.HasPrefix(sp.VirtualPath, virtualPath) || len(sp.VirtualPath) <= pathLen {
			continue
		}
		subPath := sp.VirtualPath[pathLen:]
		slashIdx := strings.IndexByte(subPath, '/')
		if slashIdx > 0 {
			folderName := subPath[:slashIdx]
			if !explicitFolders[folderName] {
				virtualFolderSet[folderName] = true
			}
		}
	}

	if len(virtualFolderSet) > 0 {
		virtualNames := make([]string, 0, len(virtualFolderSet))
		for name := range virtualFolderSet {
			virtualNames = append(virtualNames, name)
		}
		sort.Strings(virtualNames)

		for _, folderName := range virtualNames {
			files = append(files, models.File{
				UserID:       userID,
				OriginalName: folderName,
				VirtualPath:  virtualPath,
				FolderName:   folderName,
				MimeType:     "inode/directory",
			})
		}
	}

	return files, nil
}

// FindActiveByDirAndName performs an O(1) indexed point lookup for active records matching
// (user_id, virtual_path, original_name), ordering folder markers first and newest files first (P1-6).
func (r *FileRepository) FindActiveByDirAndName(ctx context.Context, userID uint, dir, name string) ([]models.File, error) {
	db := r.db
	if ctx != nil {
		db = db.WithContext(ctx)
	}
	dir = normalizeDirPath(dir)
	var files []models.File
	err := db.Where("user_id = ? AND virtual_path = ? AND original_name = ?", userID, dir, name).
		Order("CASE WHEN mime_type = 'inode/directory' THEN 0 ELSE 1 END, updated_at DESC, created_at DESC").
		Find(&files).Error
	return files, err
}

// HasActiveSubtree performs an O(1) existence probe (`SELECT 1 ... LIMIT 1`) checking whether
// any active file or folder exists under dirPrefix, identifying implicit virtual folders (P1-6).
func (r *FileRepository) HasActiveSubtree(ctx context.Context, userID uint, dirPrefix string) (bool, error) {
	db := r.db
	if ctx != nil {
		db = db.WithContext(ctx)
	}
	dirPrefix = normalizeDirPath(dirPrefix)
	var probe int
	err := wherePathPrefix(
		db.Model(&models.File{}).Select("1").Where("user_id = ?", userID),
		"virtual_path",
		dirPrefix,
	).Limit(1).Scan(&probe).Error
	if err != nil {
		return false, err
	}
	return probe == 1, nil
}

func (r *FileRepository) FindFolderMarker(userID uint, parentPath, folderName string) (*models.File, error) {
	parentPath = normalizeDirPath(parentPath)
	var file models.File
	err := r.db.Where("user_id = ? AND virtual_path = ? AND original_name = ? AND mime_type = ?",
		userID, parentPath, folderName, "inode/directory").
		First(&file).Error
	if err != nil {
		return nil, err
	}
	return &file, nil
}

func (r *FileRepository) FolderExists(userID uint, parentPath, folderName, folderPrefix string) (bool, error) {
	parentPath = normalizeDirPath(parentPath)
	folderPrefix = normalizeDirPath(folderPrefix)

	var markerProbe int
	if err := r.db.Model(&models.File{}).
		Select("1").
		Where("user_id = ? AND virtual_path = ? AND original_name = ? AND mime_type = ?",
			userID, parentPath, folderName, "inode/directory").
		Limit(1).
		Scan(&markerProbe).Error; err != nil {
		return false, err
	}
	if markerProbe == 1 {
		return true, nil
	}

	return r.HasActiveSubtree(nil, userID, folderPrefix)
}

// AcquireUserNamespaceLockTx serializes concurrent namespace mutations (uploads, folder
// creation, moves, renames, restores) for userID on PostgreSQL using a transaction-scoped
// advisory lock. On SQLite, callers serialize via FileService.lockUserNamespace.
func AcquireUserNamespaceLockTx(tx *gorm.DB, userID uint) error {
	if tx == nil || tx.Dialector == nil || tx.Dialector.Name() != "postgres" {
		return nil
	}
	lockKey := (int64(40410000) << 32) | int64(userID)
	return tx.Exec("SELECT pg_advisory_xact_lock(?)", lockKey).Error
}

func ancestorPathPairs(dir string) [][2]string {
	norm := normalizeDirPath(dir)
	trimmed := strings.Trim(norm, "/")
	if trimmed == "" {
		return nil
	}
	segs := strings.Split(trimmed, "/")
	pairs := make([][2]string, 0, len(segs))
	parent := "/"
	for _, seg := range segs {
		if seg == "" {
			continue
		}
		pairs = append(pairs, [2]string{parent, seg})
		parent = parent + seg + "/"
	}
	return pairs
}

// HasAncestorRegularFile checks whether any ancestor segment of dir exists as an active
// non-directory file for userID (which would cause ENOTDIR/shadowing on sync/rescue/WebDAV).
func (r *FileRepository) HasAncestorRegularFile(ctx context.Context, userID uint, dir string) (string, bool, error) {
	pairs := ancestorPathPairs(dir)
	if len(pairs) == 0 {
		return "", false, nil
	}
	db := r.db
	if ctx != nil {
		db = db.WithContext(ctx)
	}
	orCond := db.Where("virtual_path = ? AND original_name = ?", pairs[0][0], pairs[0][1])
	for _, p := range pairs[1:] {
		orCond = orCond.Or("virtual_path = ? AND original_name = ?", p[0], p[1])
	}
	var match struct {
		VirtualPath  string `gorm:"column:virtual_path"`
		OriginalName string `gorm:"column:original_name"`
	}
	err := db.Model(&models.File{}).
		Select("virtual_path, original_name").
		Where("user_id = ? AND COALESCE(mime_type, '') != ?", userID, "inode/directory").
		Where(orCond).
		Limit(1).
		Take(&match).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return "", false, nil
		}
		return "", false, err
	}
	return normalizeDirPath(match.VirtualPath) + match.OriginalName, true, nil
}

// HasRegularFileAtPath reports whether an active regular (non-directory) file exists at (parentDir, name).
func (r *FileRepository) HasRegularFileAtPath(ctx context.Context, userID uint, parentDir, name string) (bool, error) {
	db := r.db
	if ctx != nil {
		db = db.WithContext(ctx)
	}
	parentDir = normalizeDirPath(parentDir)
	var probe int
	err := db.Model(&models.File{}).
		Select("1").
		Where("user_id = ? AND virtual_path = ? AND original_name = ? AND COALESCE(mime_type, '') != ?",
			userID, parentDir, name, "inode/directory").
		Limit(1).
		Scan(&probe).Error
	if err != nil {
		return false, err
	}
	return probe == 1, nil
}

// HasActiveDirectoryAtPath reports whether an explicit folder marker or implicit active subtree
// exists at (parentDir, name).
func (r *FileRepository) HasActiveDirectoryAtPath(ctx context.Context, userID uint, parentDir, name string) (bool, error) {
	parentDir = normalizeDirPath(parentDir)
	prefix := parentDir + strings.Trim(name, "/") + "/"
	return r.WithContext(ctx).FolderExists(userID, parentDir, name, prefix)
}

// ValidateRegularFilePath verifies that placing a regular file at (dir, name) neither traverses
// an existing regular-file ancestor nor collides with an explicit or implicit folder at (dir, name).
func (r *FileRepository) ValidateRegularFilePath(ctx context.Context, userID uint, dir, name string) error {
	dir = normalizeDirPath(dir)
	if conflictPath, found, err := r.HasAncestorRegularFile(ctx, userID, dir); err != nil {
		return err
	} else if found {
		return fmt.Errorf("%w: parent path %q conflicts with existing regular file %q", ErrPathConflict, dir, conflictPath)
	}
	isDir, err := r.HasActiveDirectoryAtPath(ctx, userID, dir, name)
	if err != nil {
		return err
	}
	if isDir {
		return fmt.Errorf("%w: %q conflicts with an existing folder at %q", ErrPathConflict, name, dir)
	}
	return nil
}

// ValidateFolderPath verifies that creating/placing a folder at (parentDir, folderName) neither
// traverses an existing regular-file ancestor nor collides with a regular file at (parentDir, folderName).
func (r *FileRepository) ValidateFolderPath(ctx context.Context, userID uint, parentDir, folderName string) error {
	parentDir = normalizeDirPath(parentDir)
	if conflictPath, found, err := r.HasAncestorRegularFile(ctx, userID, parentDir); err != nil {
		return err
	} else if found {
		return fmt.Errorf("%w: parent path %q conflicts with existing regular file %q", ErrPathConflict, parentDir, conflictPath)
	}
	hasFile, err := r.HasRegularFileAtPath(ctx, userID, parentDir, folderName)
	if err != nil {
		return err
	}
	if hasFile {
		return fmt.Errorf("%w: folder %q conflicts with an existing regular file at %q", ErrPathConflict, folderName, parentDir)
	}
	return nil
}

func (r *FileRepository) FindDeletedByUserID(userID uint) ([]models.File, error) {
	var files []models.File
	err := r.db.Unscoped().
		Where("user_id = ? AND deleted_at IS NOT NULL", userID).
		Order("deleted_at DESC").
		Find(&files).Error
	return files, err
}

func (r *FileRepository) Restore(id uuid.UUID) error {
	return r.db.Unscoped().Model(&models.File{}).Where("id = ?", id).Update("deleted_at", nil).Error
}

// ExpandDeletedFolderIDs expands any soft-deleted folder marker in ids belonging to userID
// to include all soft-deleted descendant files and nested subfolders under that folder prefix.
func (r *FileRepository) ExpandDeletedFolderIDs(ctx context.Context, userID uint, ids []uuid.UUID) ([]uuid.UUID, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	db := r.db
	if ctx != nil {
		db = db.WithContext(ctx)
	}

	seen := make(map[uuid.UUID]struct{}, len(ids))
	result := make([]uuid.UUID, 0, len(ids))
	prefixes := make([]string, 0)
	seenPrefixes := make(map[string]struct{})

	for start := 0; start < len(ids); start += sqlInBatchSize {
		end := start + sqlInBatchSize
		if end > len(ids) {
			end = len(ids)
		}
		var rows []models.File
		if err := db.Unscoped().
			Select("id, virtual_path, original_name, mime_type").
			Where("user_id = ? AND id IN ? AND deleted_at IS NOT NULL", userID, ids[start:end]).
			Find(&rows).Error; err != nil {
			return nil, err
		}
		for _, row := range rows {
			if _, ok := seen[row.ID]; !ok {
				seen[row.ID] = struct{}{}
				result = append(result, row.ID)
			}
			if row.MimeType == "inode/directory" && row.OriginalName != "" {
				prefix := joinDirPrefix(row.VirtualPath, row.OriginalName)
				if _, ok := seenPrefixes[prefix]; !ok {
					seenPrefixes[prefix] = struct{}{}
					prefixes = append(prefixes, prefix)
				}
			}
		}
	}

	for _, prefix := range prefixes {
		var descIDs []uuid.UUID
		q := db.Unscoped().Model(&models.File{}).
			Select("id").
			Where("user_id = ? AND deleted_at IS NOT NULL", userID)
		if err := wherePathPrefix(q, "virtual_path", prefix).Find(&descIDs).Error; err != nil {
			return nil, err
		}
		for _, id := range descIDs {
			if _, ok := seen[id]; !ok {
				seen[id] = struct{}{}
				result = append(result, id)
			}
		}
	}

	return result, nil
}

func joinDirPrefix(virtualPath, folderName string) string {
	parent := normalizeDirPath(virtualPath)
	name := strings.Trim(folderName, "/")
	if name == "" {
		return parent
	}
	return parent + name + "/"
}

// RestoreWithFolders atomically restores deleted items (and for folders, all soft-deleted
// descendants under each folder's prefix) inside a transaction after verifying no active path
// collision or regular-file-vs-folder conflict exists for any restored entry.
func (r *FileRepository) RestoreWithFolders(ctx context.Context, userID uint, ids []uuid.UUID) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	db := r.db
	if ctx != nil {
		db = db.WithContext(ctx)
	}

	var restoredCount int64
	err := db.Transaction(func(tx *gorm.DB) error {
		if err := AcquireUserNamespaceLockTx(tx, userID); err != nil {
			return err
		}
		txRepo := NewFileRepository(tx)
		expandedIDs, err := txRepo.ExpandDeletedFolderIDs(ctx, userID, ids)
		if err != nil {
			return err
		}
		if len(expandedIDs) == 0 {
			return gorm.ErrRecordNotFound
		}

		items := make([]models.File, 0, len(expandedIDs))
		for start := 0; start < len(expandedIDs); start += sqlInBatchSize {
			end := start + sqlInBatchSize
			if end > len(expandedIDs) {
				end = len(expandedIDs)
			}
			var chunk []models.File
			if err := tx.Unscoped().
				Select("id, virtual_path, original_name, mime_type").
				Where("user_id = ? AND id IN ? AND deleted_at IS NOT NULL", userID, expandedIDs[start:end]).
				Find(&chunk).Error; err != nil {
				return err
			}
			items = append(items, chunk...)
		}
		if len(items) == 0 {
			return gorm.ErrRecordNotFound
		}

		seenExact := make(map[[2]string]struct{}, len(items))
		restoringRegularFiles := make(map[[2]string]struct{})
		for _, item := range items {
			normDir := normalizeDirPath(item.VirtualPath)
			key := [2]string{normDir, item.OriginalName}
			if _, dup := seenExact[key]; dup {
				return fmt.Errorf("%w: duplicate destination %q conflicts during restore", ErrPathConflict, normDir+item.OriginalName)
			}
			seenExact[key] = struct{}{}
			if item.MimeType != "inode/directory" {
				restoringRegularFiles[key] = struct{}{}
			}
		}

		for _, item := range items {
			normDir := normalizeDirPath(item.VirtualPath)
			for _, anc := range ancestorPathPairs(normDir) {
				if _, conflict := restoringRegularFiles[anc]; conflict {
					return fmt.Errorf("%w: restored path %q conflicts with restored regular file %q", ErrPathConflict, normDir+item.OriginalName, anc[0]+anc[1])
				}
			}

			var exactProbe int
			if err := tx.Model(&models.File{}).
				Select("1").
				Where("user_id = ? AND virtual_path = ? AND original_name = ?", userID, normDir, item.OriginalName).
				Limit(1).
				Scan(&exactProbe).Error; err != nil {
				return err
			}
			if exactProbe == 1 {
				return fmt.Errorf("%w: an active file or folder named %q already exists at %q", ErrPathConflict, item.OriginalName, normDir)
			}

			if item.MimeType == "inode/directory" {
				if err := txRepo.ValidateFolderPath(ctx, userID, normDir, item.OriginalName); err != nil {
					return err
				}
			} else {
				if err := txRepo.ValidateRegularFilePath(ctx, userID, normDir, item.OriginalName); err != nil {
					return err
				}
			}
		}

		restoreIDs := make([]uuid.UUID, 0, len(items))
		for _, item := range items {
			restoreIDs = append(restoreIDs, item.ID)
		}
		for start := 0; start < len(restoreIDs); start += sqlInBatchSize {
			end := start + sqlInBatchSize
			if end > len(restoreIDs) {
				end = len(restoreIDs)
			}
			res := tx.Unscoped().Model(&models.File{}).
				Where("user_id = ? AND id IN ? AND deleted_at IS NOT NULL", userID, restoreIDs[start:end]).
				Update("deleted_at", nil)
			if res.Error != nil {
				return res.Error
			}
			restoredCount += res.RowsAffected
		}
		return nil
	})
	return restoredCount, err
}

func revokeFolderSharesInTx(tx *gorm.DB, userID uint, folderPrefix string) error {
	folderPrefix = normalizeDirPath(folderPrefix)
	if err := wherePathPrefix(
		tx.Where("user_id = ? AND share_type = ?", userID, models.ShareTypeFolder),
		"folder_path",
		folderPrefix,
	).Delete(&models.SharedFile{}).Error; err != nil {
		return err
	}
	if trimmed := strings.TrimSuffix(folderPrefix, "/"); trimmed != "" {
		if err := tx.Where("user_id = ? AND share_type = ? AND folder_path = ?",
			userID, models.ShareTypeFolder, trimmed).
			Delete(&models.SharedFile{}).Error; err != nil {
			return err
		}
	}
	return nil
}

func revokeFolderDropBoxesInTx(tx *gorm.DB, userID uint, folderPrefix string) error {
	folderPrefix = normalizeDirPath(folderPrefix)
	if err := wherePathPrefix(
		tx.Where("user_id = ?", userID),
		"folder_path",
		folderPrefix,
	).Delete(&models.DropBox{}).Error; err != nil {
		return err
	}
	if trimmed := strings.TrimSuffix(folderPrefix, "/"); trimmed != "" {
		if err := tx.Where("user_id = ? AND folder_path = ?", userID, trimmed).
			Delete(&models.DropBox{}).Error; err != nil {
			return err
		}
	}
	return nil
}

func collectFolderShareZKKeysInTx(tx *gorm.DB, userID uint, folderPrefix string, addKey func(string)) error {
	folderPrefix = normalizeDirPath(folderPrefix)
	var rows []struct {
		ZKObjectKey string `gorm:"column:zk_object_key"`
	}
	if err := wherePathPrefix(
		tx.Model(&models.SharedFile{}).
			Select("zk_object_key").
			Where("user_id = ? AND share_type = ? AND zk_object_key != ''", userID, models.ShareTypeFolder),
		"folder_path",
		folderPrefix,
	).Find(&rows).Error; err != nil {
		return err
	}
	for _, row := range rows {
		addKey(row.ZKObjectKey)
	}
	if trimmed := strings.TrimSuffix(folderPrefix, "/"); trimmed != "" {
		var trimmedRows []struct {
			ZKObjectKey string `gorm:"column:zk_object_key"`
		}
		if err := tx.Model(&models.SharedFile{}).
			Select("zk_object_key").
			Where("user_id = ? AND share_type = ? AND folder_path = ? AND zk_object_key != ''",
				userID, models.ShareTypeFolder, trimmed).
			Find(&trimmedRows).Error; err != nil {
			return err
		}
		for _, row := range trimmedRows {
			addKey(row.ZKObjectKey)
		}
	}
	return nil
}

func (r *FileRepository) DeletePermanently(id uuid.UUID) error {
	hasDropBoxes := r.hasTable(&models.DropBox{}, "drop_boxes")
	return r.db.Transaction(func(tx *gorm.DB) error {
		var target models.File
		if err := tx.Unscoped().Where("id = ?", id).First(&target).Error; err == nil {
			if target.MimeType == "inode/directory" && target.OriginalName != "" {
				folderPrefix := normalizeDirPath(path.Join(target.VirtualPath, target.OriginalName))
				if err := revokeFolderSharesInTx(tx, target.UserID, folderPrefix); err != nil {
					return err
				}
				if hasDropBoxes {
					if err := revokeFolderDropBoxesInTx(tx, target.UserID, folderPrefix); err != nil {
						return err
					}
				}
			}
		}
		if err := tx.Where("file_id = ?", id).Delete(&models.FileVersion{}).Error; err != nil {
			return err
		}
		if err := tx.Where("file_id = ?", id).Delete(&models.SharedFile{}).Error; err != nil {
			return err
		}
		if err := tx.Where("file_id = ?", id).Delete(&models.StarredFile{}).Error; err != nil {
			return err
		}
		return tx.Unscoped().Where("id = ?", id).Delete(&models.File{}).Error
	})
}

// DeletePermanentlyWithVersions locks all matching parent file rows (FOR UPDATE on PostgreSQL
// in deterministic UUID order), atomically collects all physical storage keys across files,
// thumbnails, file_versions, and ZK shares, and deletes the file rows and all dependent rows
// inside ONE database transaction (eliminating cross-replica version-key leaks and N+1 transactions).
func (r *FileRepository) DeletePermanentlyWithVersions(ctx context.Context, userID uint, fileIDs []uuid.UUID) (int64, []string, error) {
	if len(fileIDs) == 0 {
		return 0, nil, nil
	}

	seenIDs := make(map[uuid.UUID]struct{}, len(fileIDs))
	uniqueIDs := make([]uuid.UUID, 0, len(fileIDs))
	for _, id := range fileIDs {
		if id == uuid.Nil {
			continue
		}
		if _, dup := seenIDs[id]; dup {
			continue
		}
		seenIDs[id] = struct{}{}
		uniqueIDs = append(uniqueIDs, id)
	}
	if len(uniqueIDs) == 0 {
		return 0, nil, nil
	}
	sort.Slice(uniqueIDs, func(i, j int) bool {
		return uniqueIDs[i].String() < uniqueIDs[j].String()
	})

	db := r.db
	if ctx != nil {
		db = db.WithContext(ctx)
	}
	hasVersions := r.hasTable(&models.FileVersion{}, "file_versions")
	hasShares := r.hasTable(&models.SharedFile{}, "shared_files")
	hasDropBoxes := r.hasTable(&models.DropBox{}, "drop_boxes")
	hasStars := r.hasTable(&models.StarredFile{}, "starred_files")

	type keyRow struct {
		ObjectKey    string
		ThumbnailKey string
	}

	keySet := make(map[string]struct{})
	addKey := func(k string) {
		k = strings.TrimSpace(k)
		if k != "" {
			keySet[k] = struct{}{}
		}
	}

	var deletedCount int64
	err := db.Transaction(func(tx *gorm.DB) error {
		seenFolders := make(map[string]struct{})
		for start := 0; start < len(uniqueIDs); start += sqlInBatchSize {
			end := start + sqlInBatchSize
			if end > len(uniqueIDs) {
				end = len(uniqueIDs)
			}
			chunk := uniqueIDs[start:end]

			var lockedFiles []models.File
			q := tx.Unscoped().Where("id IN ? AND user_id = ?", chunk, userID).Order("id ASC")
			if tx.Dialector != nil && tx.Dialector.Name() == "postgres" {
				q = q.Clauses(clause.Locking{Strength: "UPDATE"})
			}
			if err := q.Find(&lockedFiles).Error; err != nil {
				return err
			}
			if len(lockedFiles) == 0 {
				continue
			}

			matchedIDs := make([]uuid.UUID, 0, len(lockedFiles))
			for _, f := range lockedFiles {
				matchedIDs = append(matchedIDs, f.ID)
				addKey(f.ObjectKey)
				addKey(f.ThumbnailKey)
				if (hasShares || hasDropBoxes) && f.MimeType == "inode/directory" && f.OriginalName != "" {
					folderPrefix := normalizeDirPath(path.Join(f.VirtualPath, f.OriginalName))
					if _, ok := seenFolders[folderPrefix]; !ok {
						seenFolders[folderPrefix] = struct{}{}
						if hasShares {
							if err := collectFolderShareZKKeysInTx(tx, userID, folderPrefix, addKey); err != nil {
								return err
							}
							if err := revokeFolderSharesInTx(tx, userID, folderPrefix); err != nil {
								return err
							}
						}
						if hasDropBoxes {
							if err := revokeFolderDropBoxesInTx(tx, userID, folderPrefix); err != nil {
								return err
							}
						}
					}
				}
			}

			if hasVersions {
				var verRows []keyRow
				if err := tx.Model(&models.FileVersion{}).
					Select("object_key, thumbnail_key").
					Where("file_id IN ?", matchedIDs).
					Find(&verRows).Error; err != nil {
					return err
				}
				for _, row := range verRows {
					addKey(row.ObjectKey)
					addKey(row.ThumbnailKey)
				}
				if err := tx.Where("file_id IN ?", matchedIDs).Delete(&models.FileVersion{}).Error; err != nil {
					return err
				}
			}

			if hasShares {
				var zkRows []struct {
					ZKObjectKey string `gorm:"column:zk_object_key"`
				}
				if err := tx.Model(&models.SharedFile{}).
					Select("zk_object_key").
					Where("file_id IN ? AND zk_object_key != ''", matchedIDs).
					Find(&zkRows).Error; err != nil {
					return err
				}
				for _, row := range zkRows {
					addKey(row.ZKObjectKey)
				}
				if err := tx.Where("file_id IN ?", matchedIDs).Delete(&models.SharedFile{}).Error; err != nil {
					return err
				}
			}

			if hasStars {
				if err := tx.Where("file_id IN ?", matchedIDs).Delete(&models.StarredFile{}).Error; err != nil {
					return err
				}
			}

			res := tx.Unscoped().Where("id IN ? AND user_id = ?", matchedIDs, userID).Delete(&models.File{})
			if res.Error != nil {
				return res.Error
			}
			deletedCount += res.RowsAffected
		}
		return nil
	})
	if err != nil {
		return 0, nil, err
	}

	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return deletedCount, keys, nil
}

// DeleteTrashedPermanently atomically deletes a soft-deleted file (and its dependent versions,
// shares, folder shares, and stars) ONLY if deleted_at IS NOT NULL (and deleted_at < cutoff
// when cutoff is non-zero) inside a single transaction.
// Returns (true, nil) iff exactly 1 trashed file row was deleted; returns (false, nil) if the
// file was concurrently restored, re-trashed past cutoff, or already deleted, rolling back any
// child deletes (P0-1 / P1-4).
func (r *FileRepository) DeleteTrashedPermanently(ctx context.Context, id uuid.UUID, cutoff time.Time) (bool, error) {
	deleted, _, err := r.DeleteTrashedPermanentlyWithVersions(ctx, id, cutoff)
	return deleted, err
}

// DeleteTrashedPermanentlyWithVersions atomically deletes a soft-deleted file matching
// deleted_at IS NOT NULL (and deleted_at < cutoff when cutoff is non-zero) inside a single
// transaction, collecting its FileVersion rows inside the same transaction prior to deletion
// so callers never leak version objects or unlink blobs for concurrently restored files (P1-4).
func (r *FileRepository) DeleteTrashedPermanentlyWithVersions(ctx context.Context, id uuid.UUID, cutoff time.Time) (bool, []models.FileVersion, error) {
	db := r.db
	if ctx != nil {
		db = db.WithContext(ctx)
	}
	hasVersions := r.hasTable(&models.FileVersion{}, "file_versions")
	hasShares := r.hasTable(&models.SharedFile{}, "shared_files")
	hasDropBoxes := r.hasTable(&models.DropBox{}, "drop_boxes")
	hasStars := r.hasTable(&models.StarredFile{}, "starred_files")

	whereCond := "id = ? AND deleted_at IS NOT NULL"
	whereArgs := []any{id}
	if !cutoff.IsZero() {
		whereCond = "id = ? AND deleted_at IS NOT NULL AND deleted_at < ?"
		whereArgs = []any{id, cutoff.UTC()}
	}

	var (
		deleted  bool
		versions []models.FileVersion
	)
	err := db.Transaction(func(tx *gorm.DB) error {
		var target models.File
		q := tx.Unscoped().Where(whereCond, whereArgs...)
		if tx.Dialector != nil && tx.Dialector.Name() == "postgres" {
			q = q.Clauses(clause.Locking{Strength: "UPDATE"})
		}
		if err := q.First(&target).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil
			}
			return err
		}

		if hasVersions {
			if err := tx.Where("file_id = ?", id).Find(&versions).Error; err != nil {
				return err
			}
		}

		if (hasShares || hasDropBoxes) && target.MimeType == "inode/directory" && target.OriginalName != "" {
			folderPrefix := normalizeDirPath(path.Join(target.VirtualPath, target.OriginalName))
			if hasShares {
				if err := revokeFolderSharesInTx(tx, target.UserID, folderPrefix); err != nil {
					return err
				}
			}
			if hasDropBoxes {
				if err := revokeFolderDropBoxesInTx(tx, target.UserID, folderPrefix); err != nil {
					return err
				}
			}
		}
		if hasVersions {
			if err := tx.Where("file_id = ?", id).Delete(&models.FileVersion{}).Error; err != nil {
				return err
			}
		}
		if hasShares {
			if err := tx.Where("file_id = ?", id).Delete(&models.SharedFile{}).Error; err != nil {
				return err
			}
		}
		if hasStars {
			if err := tx.Where("file_id = ?", id).Delete(&models.StarredFile{}).Error; err != nil {
				return err
			}
		}

		res := tx.Unscoped().Where(whereCond, whereArgs...).Delete(&models.File{})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return errTrashedFileRestored
		}
		deleted = true
		return nil
	})
	if errors.Is(err, errTrashedFileRestored) {
		return false, nil, nil
	}
	if err != nil {
		return false, nil, err
	}
	if !deleted {
		return false, nil, nil
	}
	return true, versions, nil
}

func (r *FileRepository) EmptyTrash(userID uint) ([]models.File, error) {
	var deleted []models.File
	err := r.db.Transaction(func(tx *gorm.DB) error {
		q := tx.Unscoped().Where("user_id = ? AND deleted_at IS NOT NULL", userID).Order("id ASC")
		if tx.Dialector != nil && tx.Dialector.Name() == "postgres" {
			q = q.Clauses(clause.Locking{Strength: "UPDATE"})
		}
		if err := q.Find(&deleted).Error; err != nil {
			return err
		}
		if len(deleted) == 0 {
			return nil
		}

		ids := make([]uuid.UUID, len(deleted))
		seenFolders := make(map[string]struct{})
		for i, f := range deleted {
			ids[i] = f.ID
			if f.MimeType == "inode/directory" && f.OriginalName != "" {
				folderPrefix := normalizeDirPath(path.Join(f.VirtualPath, f.OriginalName))
				if _, ok := seenFolders[folderPrefix]; !ok {
					seenFolders[folderPrefix] = struct{}{}
					if err := revokeFolderSharesInTx(tx, userID, folderPrefix); err != nil {
						return err
					}
				}
			}
		}

		for start := 0; start < len(ids); start += sqlInBatchSize {
			end := start + sqlInBatchSize
			if end > len(ids) {
				end = len(ids)
			}
			chunk := ids[start:end]
			if err := tx.Where("file_id IN ?", chunk).Delete(&models.FileVersion{}).Error; err != nil {
				return err
			}
			if err := tx.Where("file_id IN ?", chunk).Delete(&models.SharedFile{}).Error; err != nil {
				return err
			}
			if err := tx.Where("file_id IN ?", chunk).Delete(&models.StarredFile{}).Error; err != nil {
				return err
			}
			if err := tx.Unscoped().
				Where("id IN ? AND user_id = ? AND deleted_at IS NOT NULL", chunk, userID).
				Delete(&models.File{}).Error; err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return deleted, nil
}

// EmptyTrashWithKeys atomically deletes all trashed files for userID along with their versions,
// file/folder shares, and stars in ONE DB transaction, returning the count of deleted files
// and the deduplicated list of physical storage keys (files, thumbnails, versions, version
// thumbnails, and any ZK share blobs) collected inside the same transaction (P1-10).
func (r *FileRepository) EmptyTrashWithKeys(ctx context.Context, userID uint) (int64, []string, error) {
	db := r.db
	if ctx != nil {
		db = db.WithContext(ctx)
	}
	hasVersions := r.hasTable(&models.FileVersion{}, "file_versions")
	hasShares := r.hasTable(&models.SharedFile{}, "shared_files")
	hasDropBoxes := r.hasTable(&models.DropBox{}, "drop_boxes")
	hasStars := r.hasTable(&models.StarredFile{}, "starred_files")

	type keyRow struct {
		ObjectKey    string
		ThumbnailKey string
	}

	keySet := make(map[string]struct{})
	addKey := func(k string) {
		k = strings.TrimSpace(k)
		if k != "" {
			keySet[k] = struct{}{}
		}
	}

	var deletedCount int64
	err := db.Transaction(func(tx *gorm.DB) error {
		var trashed []models.File
		q := tx.Unscoped().Where("user_id = ? AND deleted_at IS NOT NULL", userID).Order("id ASC")
		if tx.Dialector != nil && tx.Dialector.Name() == "postgres" {
			q = q.Clauses(clause.Locking{Strength: "UPDATE"})
		}
		if err := q.Find(&trashed).Error; err != nil {
			return err
		}
		if len(trashed) == 0 {
			return nil
		}

		ids := make([]uuid.UUID, len(trashed))
		seenFolders := make(map[string]struct{})
		for i, f := range trashed {
			ids[i] = f.ID
			addKey(f.ObjectKey)
			addKey(f.ThumbnailKey)
			if (hasShares || hasDropBoxes) && f.MimeType == "inode/directory" && f.OriginalName != "" {
				folderPrefix := normalizeDirPath(path.Join(f.VirtualPath, f.OriginalName))
				if _, ok := seenFolders[folderPrefix]; !ok {
					seenFolders[folderPrefix] = struct{}{}
					if hasShares {
						if err := collectFolderShareZKKeysInTx(tx, userID, folderPrefix, addKey); err != nil {
							return err
						}
						if err := revokeFolderSharesInTx(tx, userID, folderPrefix); err != nil {
							return err
						}
					}
					if hasDropBoxes {
						if err := revokeFolderDropBoxesInTx(tx, userID, folderPrefix); err != nil {
							return err
						}
					}
				}
			}
		}

		for start := 0; start < len(ids); start += sqlInBatchSize {
			end := start + sqlInBatchSize
			if end > len(ids) {
				end = len(ids)
			}
			chunk := ids[start:end]

			if hasVersions {
				var verRows []keyRow
				if err := tx.Model(&models.FileVersion{}).
					Select("object_key, thumbnail_key").
					Where("file_id IN ?", chunk).
					Find(&verRows).Error; err != nil {
					return err
				}
				for _, row := range verRows {
					addKey(row.ObjectKey)
					addKey(row.ThumbnailKey)
				}
			}

			if hasShares {
				var zkRows []struct {
					ZKObjectKey string `gorm:"column:zk_object_key"`
				}
				if err := tx.Model(&models.SharedFile{}).
					Select("zk_object_key").
					Where("file_id IN ? AND zk_object_key != ''", chunk).
					Find(&zkRows).Error; err != nil {
					return err
				}
				for _, row := range zkRows {
					addKey(row.ZKObjectKey)
				}
			}

			if hasVersions {
				if err := tx.Where("file_id IN ?", chunk).Delete(&models.FileVersion{}).Error; err != nil {
					return err
				}
			}
			if hasShares {
				if err := tx.Where("file_id IN ?", chunk).Delete(&models.SharedFile{}).Error; err != nil {
					return err
				}
			}
			if hasStars {
				if err := tx.Where("file_id IN ?", chunk).Delete(&models.StarredFile{}).Error; err != nil {
					return err
				}
			}

			res := tx.Unscoped().
				Where("id IN ? AND user_id = ? AND deleted_at IS NOT NULL", chunk, userID).
				Delete(&models.File{})
			if res.Error != nil {
				return res.Error
			}
			deletedCount += res.RowsAffected
		}
		return nil
	})
	if err != nil {
		return 0, nil, err
	}

	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return deletedCount, keys, nil
}

func (r *FileRepository) DeleteAllByUserIDUnscoped(userID uint) error {
	hasPasskey := r.hasTable(&models.PasskeyCredential{}, "passkey_credentials")
	return r.db.Transaction(func(tx *gorm.DB) error {
		if hasPasskey {
			if err := tx.Where("user_id = ?", userID).Delete(&models.PasskeyCredential{}).Error; err != nil {
				return err
			}
		}
		if err := tx.Where("user_id = ?", userID).Delete(&models.APIToken{}).Error; err != nil {
			return err
		}
		if err := tx.Where("user_id = ?", userID).Delete(&models.Session{}).Error; err != nil {
			return err
		}
		if err := tx.Where("user_id = ?", userID).Delete(&models.SharedFile{}).Error; err != nil {
			return err
		}
		if err := tx.Where("user_id = ?", userID).Delete(&models.DropBox{}).Error; err != nil {
			return err
		}
		if err := tx.Where("user_id = ?", userID).Delete(&models.StarredFile{}).Error; err != nil {
			return err
		}
		if err := tx.Where("user_id = ?", userID).Delete(&models.StarredFolder{}).Error; err != nil {
			return err
		}
		if err := tx.Where("user_id = ?", userID).Delete(&models.FileVersion{}).Error; err != nil {
			return err
		}
		return tx.Unscoped().Where("user_id = ?", userID).Delete(&models.File{}).Error
	})
}

// DeleteAllUserDataAndAccountUnscoped atomically collects every physical object key owned by
// userID (files, file versions, thumbnails, and ZK shares) and deletes all dependent records
// including PasskeyCredentials and the User row itself in ONE transaction (SEC-05).
// Acquires PostgreSQL advisory lock 40400001 and re-verifies inside the transaction that
// deleting userID never removes the last active administrator (P2-1).
// Returned keys MUST only be deleted from physical storage after this transaction commits.
func (r *FileRepository) DeleteAllUserDataAndAccountUnscoped(userID uint) ([]string, error) {
	type keyRow struct {
		ObjectKey    string
		ThumbnailKey string
	}

	keySet := make(map[string]struct{})
	addKey := func(k string) {
		k = strings.TrimSpace(k)
		if k != "" {
			keySet[k] = struct{}{}
		}
	}

	hasPasskey := r.hasTable(&models.PasskeyCredential{}, "passkey_credentials")
	hasAPITokens := r.hasTable(&models.APIToken{}, "api_tokens")
	hasSessions := r.hasTable(&models.Session{}, "sessions")
	hasSharedFiles := r.hasTable(&models.SharedFile{}, "shared_files")
	hasDropBoxes := r.hasTable(&models.DropBox{}, "drop_boxes")
	hasStarredFiles := r.hasTable(&models.StarredFile{}, "starred_files")
	hasStarredFolders := r.hasTable(&models.StarredFolder{}, "starred_folders")
	hasFileVersions := r.hasTable(&models.FileVersion{}, "file_versions")
	err := r.db.Transaction(func(tx *gorm.DB) error {
		if tx.Dialector != nil && tx.Dialector.Name() == "postgres" {
			if err := tx.Exec("SELECT pg_advisory_xact_lock(40400001)").Error; err != nil {
				return err
			}
		}

		var targetUser models.User
		if err := tx.Unscoped().First(&targetUser, userID).Error; err != nil {
			if !errors.Is(err, gorm.ErrRecordNotFound) {
				return err
			}
		} else if targetUser.Role == models.RoleAdmin && targetUser.IsActive {
			var activeAdmins int64
			if err := tx.Model(&models.User{}).
				Where("role = ? AND is_active = ?", models.RoleAdmin, true).
				Count(&activeAdmins).Error; err != nil {
				return err
			}
			if activeAdmins <= 1 {
				return ErrCannotDeleteLastAdmin
			}
		}

		var fileRows []keyRow
		if err := tx.Unscoped().Model(&models.File{}).
			Select("object_key, thumbnail_key").
			Where("user_id = ?", userID).
			Find(&fileRows).Error; err != nil {
			return err
		}
		for _, row := range fileRows {
			addKey(row.ObjectKey)
			addKey(row.ThumbnailKey)
		}

		if hasFileVersions {
			var versionRows []keyRow
			if err := tx.Model(&models.FileVersion{}).
				Select("object_key, thumbnail_key").
				Where("user_id = ?", userID).
				Find(&versionRows).Error; err != nil {
				return err
			}
			for _, row := range versionRows {
				addKey(row.ObjectKey)
				addKey(row.ThumbnailKey)
			}
		}

		if hasSharedFiles {
			var zkRows []struct {
				ZKObjectKey string `gorm:"column:zk_object_key"`
			}
			if err := tx.Model(&models.SharedFile{}).
				Select("zk_object_key").
				Where("user_id = ? AND zk_object_key != ''", userID).
				Find(&zkRows).Error; err != nil {
				return err
			}
			for _, row := range zkRows {
				addKey(row.ZKObjectKey)
			}
		}

		if hasPasskey {
			if err := tx.Where("user_id = ?", userID).Delete(&models.PasskeyCredential{}).Error; err != nil {
				return err
			}
		}
		if hasAPITokens {
			if err := tx.Where("user_id = ?", userID).Delete(&models.APIToken{}).Error; err != nil {
				return err
			}
		}
		if hasSessions {
			if err := tx.Where("user_id = ?", userID).Delete(&models.Session{}).Error; err != nil {
				return err
			}
		}
		if hasSharedFiles {
			if err := tx.Where("user_id = ?", userID).Delete(&models.SharedFile{}).Error; err != nil {
				return err
			}
		}
		if hasDropBoxes {
			if err := tx.Where("user_id = ?", userID).Delete(&models.DropBox{}).Error; err != nil {
				return err
			}
		}
		if hasStarredFiles {
			if err := tx.Where("user_id = ?", userID).Delete(&models.StarredFile{}).Error; err != nil {
				return err
			}
		}
		if hasStarredFolders {
			if err := tx.Where("user_id = ?", userID).Delete(&models.StarredFolder{}).Error; err != nil {
				return err
			}
		}
		if hasFileVersions {
			if err := tx.Where("user_id = ?", userID).Delete(&models.FileVersion{}).Error; err != nil {
				return err
			}
		}
		if err := tx.Unscoped().Where("user_id = ?", userID).Delete(&models.File{}).Error; err != nil {
			return err
		}
		return tx.Unscoped().Delete(&models.User{}, userID).Error
	})
	if err != nil {
		return nil, err
	}

	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys, nil
}

func (r *FileRepository) FindImagesByUserID(userID uint, limit int) ([]models.File, error) {
	var files []models.File
	q := r.db.Where("user_id = ? AND mime_type LIKE ?", userID, "image/%").
		Order("created_at DESC")
	if limit > 0 {
		q = q.Limit(limit)
	}
	err := q.Find(&files).Error
	return files, err
}

// SearchByName searches user files and folders using Spotlight query operators
// (type:, size comparisons, is:e2ee, is:starred, in:<folder>, and multi-word AND terms).
func (r *FileRepository) SearchByName(userID uint, query string, limit int) ([]models.File, error) {
	parsed := ParseSpotlightQuery(query)
	if !parsed.HasFilters() {
		return []models.File{}, nil
	}

	limit = NormalizeSearchLimit(limit)

	var files []models.File
	q := r.db.Model(&models.File{}).Where("user_id = ?", userID)
	q = parsed.ApplyToDB(q)
	err := q.Order("updated_at DESC").Limit(limit).Find(&files).Error
	return files, err
}

// FindDuplicateFiles returns all non-deleted, non-folder files belonging to userID
// that share a non-empty SHA-256 digest with at least one other file (COUNT(*) > 1).
func (r *FileRepository) FindDuplicateFiles(userID uint) ([]models.File, error) {
	subQuery := r.db.Model(&models.File{}).
		Select("sha256").
		Where("user_id = ? AND COALESCE(mime_type, '') != ? AND sha256 != ''", userID, "inode/directory").
		Group("sha256").
		Having("COUNT(*) > 1")

	var files []models.File
	err := r.db.
		Where("user_id = ? AND COALESCE(mime_type, '') != ? AND sha256 IN (?)", userID, "inode/directory", subQuery).
		Order("size DESC, sha256 ASC, created_at ASC").
		Find(&files).Error
	return files, err
}

// FindAllRecursively returns all non-deleted files and folder markers whose
// virtual_path begins with virtualPathPrefix.
func (r *FileRepository) FindAllRecursively(userID uint, virtualPathPrefix string) ([]models.File, error) {
	virtualPathPrefix = normalizeDirPath(virtualPathPrefix)

	var files []models.File
	err := wherePathPrefix(r.db.Where("user_id = ?", userID), "virtual_path", virtualPathPrefix).
		Order("virtual_path ASC, original_name ASC").
		Find(&files).Error
	if err != nil {
		return nil, err
	}
	return files, nil
}

// SoftDeleteFolderRecursively soft-deletes all files and subfolders inside
// virtualPathPrefix as well as the explicit folder marker (if present) and revokes
// any matching folder share links (both exact folder and nested subfolders) in one transaction (SEC-59).
func (r *FileRepository) SoftDeleteFolderRecursively(userID uint, virtualPathPrefix, parentPath, folderName string) (int64, error) {
	virtualPathPrefix = normalizeDirPath(virtualPathPrefix)
	parentPath = normalizeDirPath(parentPath)
	hasDropBoxes := r.hasTable(&models.DropBox{}, "drop_boxes")

	var totalAffected int64
	err := r.db.Transaction(func(tx *gorm.DB) error {
		res1 := wherePathPrefix(tx.Where("user_id = ?", userID), "virtual_path", virtualPathPrefix).
			Delete(&models.File{})
		if res1.Error != nil {
			return res1.Error
		}
		totalAffected += res1.RowsAffected

		res2 := tx.Where("user_id = ? AND virtual_path = ? AND original_name = ? AND mime_type = ?",
			userID, parentPath, folderName, "inode/directory").
			Delete(&models.File{})
		if res2.Error != nil {
			return res2.Error
		}
		totalAffected += res2.RowsAffected

		if err := revokeFolderSharesInTx(tx, userID, virtualPathPrefix); err != nil {
			return err
		}
		if hasDropBoxes {
			if err := revokeFolderDropBoxesInTx(tx, userID, virtualPathPrefix); err != nil {
				return err
			}
		}

		return nil
	})
	return totalAffected, err
}

func replacePathPrefixExpr(tx *gorm.DB, column, newPrefix, oldPrefix string) clause.Expr {
	if tx != nil && tx.Dialector != nil && tx.Dialector.Name() == "sqlite" {
		return gorm.Expr("? || substr("+column+", length(?) + 1)", newPrefix, oldPrefix)
	}
	return gorm.Expr("?::text || substring("+column+" from char_length(?::text) + 1)", newPrefix, oldPrefix)
}

// RenameFolderPaths atomically updates an explicit folder marker, all descendant
// virtual_path values, starred folder paths, folder shares, and drop_boxes folder paths
// inside a DB transaction (SEC-41).
func (r *FileRepository) RenameFolderPaths(userID uint, oldPrefix, newPrefix, parentPath, oldFolderName, newFolderName string) error {
	oldPrefix = normalizeDirPath(oldPrefix)
	newPrefix = normalizeDirPath(newPrefix)
	parentPath = normalizeDirPath(parentPath)
	hasDropBox := r.hasTable(&models.DropBox{}, "drop_boxes")

	return r.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&models.File{}).
			Where("user_id = ? AND virtual_path = ? AND original_name = ? AND mime_type = ?",
				userID, parentPath, oldFolderName, "inode/directory").
			Updates(map[string]any{
				"original_name": newFolderName,
				"folder_name":   newFolderName,
			}).Error; err != nil {
			return err
		}

		if err := wherePathPrefix(tx.Model(&models.File{}).Where("user_id = ?", userID), "virtual_path", oldPrefix).
			Update("virtual_path", replacePathPrefixExpr(tx, "virtual_path", newPrefix, oldPrefix)).Error; err != nil {
			return err
		}

		if err := wherePathPrefix(tx.Model(&models.StarredFolder{}).Where("user_id = ?", userID), "folder_path", oldPrefix).
			Update("folder_path", replacePathPrefixExpr(tx, "folder_path", newPrefix, oldPrefix)).Error; err != nil {
			return err
		}

		if err := tx.Model(&models.SharedFile{}).
			Where("user_id = ? AND share_type = ? AND folder_path = ?", userID, models.ShareTypeFolder, oldPrefix).
			Updates(map[string]any{
				"folder_path": newPrefix,
				"folder_name": newFolderName,
			}).Error; err != nil {
			return err
		}

		if err := wherePathPrefix(
			tx.Model(&models.SharedFile{}).Where("user_id = ? AND share_type = ? AND folder_path != ?", userID, models.ShareTypeFolder, oldPrefix),
			"folder_path",
			oldPrefix,
		).Update("folder_path", replacePathPrefixExpr(tx, "folder_path", newPrefix, oldPrefix)).Error; err != nil {
			return err
		}

		if hasDropBox {
			if err := wherePathPrefix(
				tx.Model(&models.DropBox{}).Where("user_id = ?", userID),
				"folder_path",
				oldPrefix,
			).Update("folder_path", replacePathPrefixExpr(tx, "folder_path", newPrefix, oldPrefix)).Error; err != nil {
				return err
			}
		}

		return nil
	})
}

// MoveFolderPaths atomically moves an explicit folder marker and all descendants
// (including starred folders, folder shares, and drop_boxes) from oldPrefix to newPrefix
// inside a DB transaction (SEC-41).
func (r *FileRepository) MoveFolderPaths(userID uint, oldPrefix, newPrefix, oldParentPath, newParentPath, folderName string) error {
	oldPrefix = normalizeDirPath(oldPrefix)
	newPrefix = normalizeDirPath(newPrefix)
	oldParentPath = normalizeDirPath(oldParentPath)
	newParentPath = normalizeDirPath(newParentPath)
	hasDropBox := r.hasTable(&models.DropBox{}, "drop_boxes")

	return r.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&models.File{}).
			Where("user_id = ? AND virtual_path = ? AND original_name = ? AND mime_type = ?",
				userID, oldParentPath, folderName, "inode/directory").
			Update("virtual_path", newParentPath).Error; err != nil {
			return err
		}

		if err := wherePathPrefix(tx.Model(&models.File{}).Where("user_id = ?", userID), "virtual_path", oldPrefix).
			Update("virtual_path", replacePathPrefixExpr(tx, "virtual_path", newPrefix, oldPrefix)).Error; err != nil {
			return err
		}

		if err := wherePathPrefix(tx.Model(&models.StarredFolder{}).Where("user_id = ?", userID), "folder_path", oldPrefix).
			Update("folder_path", replacePathPrefixExpr(tx, "folder_path", newPrefix, oldPrefix)).Error; err != nil {
			return err
		}

		if err := wherePathPrefix(
			tx.Model(&models.SharedFile{}).Where("user_id = ? AND share_type = ?", userID, models.ShareTypeFolder),
			"folder_path",
			oldPrefix,
		).Update("folder_path", replacePathPrefixExpr(tx, "folder_path", newPrefix, oldPrefix)).Error; err != nil {
			return err
		}

		if hasDropBox {
			if err := wherePathPrefix(
				tx.Model(&models.DropBox{}).Where("user_id = ?", userID),
				"folder_path",
				oldPrefix,
			).Update("folder_path", replacePathPrefixExpr(tx, "folder_path", newPrefix, oldPrefix)).Error; err != nil {
				return err
			}
		}

		return nil
	})
}

func (r *FileRepository) GetStorageStats(userID uint) (*models.StorageStats, error) {
	stats := &models.StorageStats{}

	var agg struct {
		TotalUsed int64 `gorm:"column:total_used"`
		ImageSize int64 `gorm:"column:image_size"`
		VideoSize int64 `gorm:"column:video_size"`
		AudioSize int64 `gorm:"column:audio_size"`
		DocSize   int64 `gorm:"column:doc_size"`
		TrashSize int64 `gorm:"column:trash_size"`
	}

	const activeRegularCond = "deleted_at IS NULL AND COALESCE(mime_type, '') != 'inode/directory'"
	err := r.db.Unscoped().Model(&models.File{}).
		Select(`
			COALESCE(SUM(CASE WHEN `+activeRegularCond+` THEN `+billedSizeExpr+` ELSE 0 END), 0) AS total_used,
			COALESCE(SUM(CASE WHEN `+activeRegularCond+` AND LOWER(COALESCE(mime_type, '')) LIKE 'image/%' THEN `+billedSizeExpr+` ELSE 0 END), 0) AS image_size,
			COALESCE(SUM(CASE WHEN `+activeRegularCond+` AND LOWER(COALESCE(mime_type, '')) LIKE 'video/%' THEN `+billedSizeExpr+` ELSE 0 END), 0) AS video_size,
			COALESCE(SUM(CASE WHEN `+activeRegularCond+` AND LOWER(COALESCE(mime_type, '')) LIKE 'audio/%' THEN `+billedSizeExpr+` ELSE 0 END), 0) AS audio_size,
			COALESCE(SUM(CASE WHEN `+activeRegularCond+` AND (
				LOWER(COALESCE(mime_type, '')) LIKE 'application/pdf%' OR
				LOWER(COALESCE(mime_type, '')) LIKE 'application/msword%' OR
				LOWER(COALESCE(mime_type, '')) LIKE 'application/vnd.openxmlformats-officedocument.%' OR
				LOWER(COALESCE(mime_type, '')) LIKE 'application/vnd.ms-%' OR
				LOWER(COALESCE(mime_type, '')) LIKE 'application/vnd.oasis.opendocument.%' OR
				LOWER(COALESCE(mime_type, '')) LIKE 'text/%'
			) THEN `+billedSizeExpr+` ELSE 0 END), 0) AS doc_size,
			COALESCE(SUM(CASE WHEN deleted_at IS NOT NULL THEN `+billedSizeExpr+` ELSE 0 END), 0) AS trash_size
		`).
		Where("user_id = ?", userID).
		Scan(&agg).Error
	if err != nil {
		return nil, err
	}

	stats.TotalUsed = agg.TotalUsed
	stats.ImageSize = agg.ImageSize
	stats.VideoSize = agg.VideoSize
	stats.AudioSize = agg.AudioSize
	stats.DocSize = agg.DocSize
	stats.OtherSize = agg.TotalUsed - agg.ImageSize - agg.VideoSize - agg.AudioSize - agg.DocSize
	if stats.OtherSize < 0 {
		stats.OtherSize = 0
	}
	stats.TrashSize = agg.TrashSize

	var versionsResult struct {
		TotalSize int64 `gorm:"column:total_size"`
	}
	err = r.db.Model(&models.FileVersion{}).
		Select("COALESCE(SUM("+billedSizeExpr+"), 0) AS total_size").
		Where("user_id = ?", userID).
		Scan(&versionsResult).Error
	if err != nil {
		return nil, err
	}
	stats.VersionsSize = versionsResult.TotalSize

	var zkResult struct {
		TotalSize int64 `gorm:"column:total_size"`
	}
	err = r.db.Model(&models.SharedFile{}).
		Select("COALESCE(SUM(zk_size), 0) AS total_size").
		Where("user_id = ? AND is_zk = ?", userID, true).
		Scan(&zkResult).Error
	if err != nil {
		return nil, err
	}
	if zkResult.TotalSize > 0 {
		stats.TotalUsed += zkResult.TotalSize
		stats.OtherSize += zkResult.TotalSize
	}

	return stats, nil
}

// GetGlobalFileStats returns the active non-directory file count and total billed storage bytes
// across active files, trashed files, file_versions, and active ZK shares so admin dashboards,
// per-user usage, and Prometheus metrics stay 100% consistent with GetStorageStats (P1-6).
func (r *FileRepository) GetGlobalFileStats() (totalFiles int64, totalUsed int64, err error) {
	var row struct {
		TotalFiles int64 `gorm:"column:total_files"`
		TotalUsed  int64 `gorm:"column:total_used"`
	}
	err = r.db.Unscoped().Model(&models.File{}).
		Select(`
			COALESCE(SUM(CASE WHEN deleted_at IS NULL AND COALESCE(mime_type, '') != 'inode/directory' THEN 1 ELSE 0 END), 0) AS total_files,
			COALESCE(SUM(CASE WHEN COALESCE(mime_type, '') != 'inode/directory' THEN `+billedSizeExpr+` ELSE 0 END), 0) AS total_used
		`).
		Scan(&row).Error
	if err != nil {
		return 0, 0, err
	}
	totalFiles = row.TotalFiles
	totalUsed = row.TotalUsed

	if r.hasTable(&models.FileVersion{}, "file_versions") {
		var verRow struct {
			TotalSize int64 `gorm:"column:total_size"`
		}
		if err := r.db.Model(&models.FileVersion{}).
			Select("COALESCE(SUM(" + billedSizeExpr + "), 0) AS total_size").
			Scan(&verRow).Error; err != nil {
			return 0, 0, err
		}
		totalUsed += verRow.TotalSize
	}

	if r.hasTable(&models.SharedFile{}, "shared_files") {
		var zkRow struct {
			TotalSize int64 `gorm:"column:total_size"`
		}
		if err := r.db.Model(&models.SharedFile{}).
			Select("COALESCE(SUM(zk_size), 0) AS total_size").
			Where("is_zk = ?", true).
			Scan(&zkRow).Error; err != nil {
			return 0, 0, err
		}
		totalUsed += zkRow.TotalSize
	}

	return totalFiles, totalUsed, nil
}

// GetTotalBilledStorageBytes returns the total billed storage bytes across active files,
// trashed files, file_versions, and active ZK shares (matching GetStorageStats & GetGlobalFileStats).
func (r *FileRepository) GetTotalBilledStorageBytes() (int64, error) {
	_, totalUsed, err := r.GetGlobalFileStats()
	return totalUsed, err
}

// GetTotalBilledStorageBytesContext is the context-aware counterpart of GetTotalBilledStorageBytes.
func (r *FileRepository) GetTotalBilledStorageBytesContext(ctx context.Context) (int64, error) {
	return r.WithContext(ctx).GetTotalBilledStorageBytes()
}

// GetAllUsersStorageUsage aggregates per-user active file count and total billed bytes across
// active files, trashed files, file_versions, and active ZK shares (matching GetStorageStats) (P1-6).
func (r *FileRepository) GetAllUsersStorageUsage() ([]UserStorageUsageRow, error) {
	var fileRows []UserStorageUsageRow
	err := r.db.Unscoped().Model(&models.File{}).
		Select(`
			user_id,
			COALESCE(SUM(CASE WHEN COALESCE(mime_type, '') != 'inode/directory' THEN `+billedSizeExpr+` ELSE 0 END), 0) AS used_bytes,
			COALESCE(SUM(CASE WHEN deleted_at IS NULL AND COALESCE(mime_type, '') != 'inode/directory' THEN 1 ELSE 0 END), 0) AS file_count
		`).
		Group("user_id").
		Scan(&fileRows).Error
	if err != nil {
		return nil, err
	}

	byUser := make(map[uint]*UserStorageUsageRow, len(fileRows))
	ensureUser := func(uid uint) *UserStorageUsageRow {
		row, ok := byUser[uid]
		if !ok {
			row = &UserStorageUsageRow{UserID: uid}
			byUser[uid] = row
		}
		return row
	}
	for _, fr := range fileRows {
		if fr.UsedBytes == 0 && fr.FileCount == 0 {
			continue
		}
		u := ensureUser(fr.UserID)
		u.UsedBytes += fr.UsedBytes
		u.FileCount += fr.FileCount
	}

	type userBytesRow struct {
		UserID    uint  `gorm:"column:user_id"`
		UsedBytes int64 `gorm:"column:used_bytes"`
	}

	if r.hasTable(&models.FileVersion{}, "file_versions") {
		var verRows []userBytesRow
		if err := r.db.Model(&models.FileVersion{}).
			Select("user_id, COALESCE(SUM(" + billedSizeExpr + "), 0) AS used_bytes").
			Group("user_id").
			Scan(&verRows).Error; err != nil {
			return nil, err
		}
		for _, vr := range verRows {
			if vr.UsedBytes > 0 {
				ensureUser(vr.UserID).UsedBytes += vr.UsedBytes
			}
		}
	}

	if r.hasTable(&models.SharedFile{}, "shared_files") {
		var zkRows []userBytesRow
		if err := r.db.Model(&models.SharedFile{}).
			Select("user_id, COALESCE(SUM(zk_size), 0) AS used_bytes").
			Where("is_zk = ?", true).
			Group("user_id").
			Scan(&zkRows).Error; err != nil {
			return nil, err
		}
		for _, zr := range zkRows {
			if zr.UsedBytes > 0 {
				ensureUser(zr.UserID).UsedBytes += zr.UsedBytes
			}
		}
	}

	rows := make([]UserStorageUsageRow, 0, len(byUser))
	for _, row := range byUser {
		if row.UsedBytes == 0 && row.FileCount == 0 {
			continue
		}
		rows = append(rows, *row)
	}
	sort.Slice(rows, func(i, j int) bool {
		return rows[i].UserID < rows[j].UserID
	})
	return rows, nil
}

// FindTrashedOlderThan returns soft-deleted files whose deleted_at timestamp is earlier than cutoff.
func (r *FileRepository) FindTrashedOlderThan(cutoff time.Time) ([]models.File, error) {
	var files []models.File
	err := r.db.Unscoped().
		Where("deleted_at IS NOT NULL AND deleted_at < ?", cutoff.UTC()).
		Order("deleted_at ASC, id ASC").
		Find(&files).Error
	return files, err
}

// FindTrashedOlderThanBatch returns up to limit soft-deleted files whose deleted_at timestamp
// is earlier than cutoff using keyset cursor pagination ordered by (deleted_at ASC, id ASC) (P1-4).
func (r *FileRepository) FindTrashedOlderThanBatch(
	ctx context.Context,
	cutoff time.Time,
	afterDeletedAt *time.Time,
	afterID *uuid.UUID,
	limit int,
) ([]models.File, error) {
	if limit <= 0 {
		limit = sqlInBatchSize
	}
	db := r.db
	if ctx != nil {
		db = db.WithContext(ctx)
	}
	q := db.Unscoped().Where("deleted_at IS NOT NULL AND deleted_at < ?", cutoff.UTC())
	if afterDeletedAt != nil {
		at := afterDeletedAt.UTC()
		if afterID != nil && *afterID != uuid.Nil {
			q = q.Where("(deleted_at, id) > (?, ?)", at, *afterID)
		} else {
			q = q.Where("deleted_at > ?", at)
		}
	}
	var files []models.File
	err := q.Order("deleted_at ASC, id ASC").Limit(limit).Find(&files).Error
	return files, err
}

// FindAllActiveForManifest returns all non-deleted regular files in deterministic order for manifest generation.
func (r *FileRepository) FindAllActiveForManifest() ([]models.File, error) {
	var files []models.File
	err := r.db.Where("mime_type != ?", "inode/directory").
		Order("user_id ASC, virtual_path ASC, original_name ASC").
		Find(&files).Error
	return files, err
}

// FindExistingReferencedKeys checks which keys in candidateKeys are currently referenced by
// files (including soft-deleted trashed files, object_key or thumbnail_key), file_versions
// (object_key or thumbnail_key), or active zero-knowledge shares (zk_object_key), querying in
// bounded chunks of 500 inside a single read-only snapshot transaction (REPEATABLE READ READ ONLY
// on PostgreSQL; read snapshot transaction on SQLite) using a single atomic UNION ALL query per
// batch so keys swapped concurrently between file_versions and files (e.g. RestoreFileVersion)
// can never vanish between separate table scans.
func (r *FileRepository) FindExistingReferencedKeys(ctx context.Context, candidateKeys []string) (map[string]struct{}, error) {
	found := make(map[string]struct{})
	if len(candidateKeys) == 0 {
		return found, nil
	}

	db := r.db
	if ctx != nil {
		db = db.WithContext(ctx)
	}
	hasVersions := r.hasTable(&models.FileVersion{}, "file_versions")
	hasShares := r.hasTable(&models.SharedFile{}, "shared_files")

	seenInput := make(map[string]struct{}, len(candidateKeys))
	unique := make([]string, 0, len(candidateKeys))
	for _, k := range candidateKeys {
		if k == "" {
			continue
		}
		if _, dup := seenInput[k]; dup {
			continue
		}
		seenInput[k] = struct{}{}
		unique = append(unique, k)
	}
	if len(unique) == 0 {
		return found, nil
	}

	txOpts := &sql.TxOptions{ReadOnly: true}
	if db != nil && db.Dialector != nil && db.Dialector.Name() == "postgres" {
		txOpts.Isolation = sql.LevelRepeatableRead
	}

	err := db.Transaction(func(tx *gorm.DB) error {
		for start := 0; start < len(unique); start += sqlInBatchSize {
			end := start + sqlInBatchSize
			if end > len(unique) {
				end = len(unique)
			}
			batch := unique[start:end]

			branches := make([]string, 0, 5)
			args := make([]any, 0, 6)

			branches = append(branches,
				"SELECT object_key AS ref_key FROM files WHERE object_key IN ?",
				"SELECT thumbnail_key AS ref_key FROM files WHERE thumbnail_key != '' AND thumbnail_key IN ?",
			)
			args = append(args, batch, batch)

			if hasVersions {
				branches = append(branches,
					"SELECT object_key AS ref_key FROM file_versions WHERE object_key IN ?",
					"SELECT thumbnail_key AS ref_key FROM file_versions WHERE thumbnail_key != '' AND thumbnail_key IN ?",
				)
				args = append(args, batch, batch)
			}

			if hasShares {
				branches = append(branches,
					"SELECT zk_object_key AS ref_key FROM shared_files WHERE is_zk = ? AND zk_object_key != '' AND zk_object_key IN ?",
				)
				args = append(args, true, batch)
			}

			query := strings.Join(branches, " UNION ALL ")
			var matched []string
			if err := tx.Raw(query, args...).Scan(&matched).Error; err != nil {
				return err
			}
			for _, k := range matched {
				if k != "" {
					found[k] = struct{}{}
				}
			}
		}
		return nil
	}, txOpts)
	if err != nil {
		return nil, err
	}

	return found, nil
}

// ListAllReferencedKeys collects all non-empty object_key, thumbnail_key, and zk_object_key
// values referenced by files (including soft-deleted trashed files), file_versions, and
// active zero-knowledge shares inside a single read-only snapshot transaction
// (REPEATABLE READ READ ONLY on PostgreSQL; read snapshot transaction on SQLite) so keys
// moved concurrently across tables cannot vanish between queries.
func (r *FileRepository) ListAllReferencedKeys() (map[string]struct{}, error) {
	type keyRow struct {
		ObjectKey    string
		ThumbnailKey string
	}

	hasVersions := r.hasTable(&models.FileVersion{}, "file_versions")
	hasShares := r.hasTable(&models.SharedFile{}, "shared_files")

	txOpts := &sql.TxOptions{ReadOnly: true}
	if r.db != nil && r.db.Dialector != nil && r.db.Dialector.Name() == "postgres" {
		txOpts.Isolation = sql.LevelRepeatableRead
	}

	keys := make(map[string]struct{})
	err := r.db.Transaction(func(tx *gorm.DB) error {
		var fileRows []keyRow
		if err := tx.Unscoped().Model(&models.File{}).
			Select("object_key, thumbnail_key").
			Find(&fileRows).Error; err != nil {
			return err
		}
		for _, row := range fileRows {
			if row.ObjectKey != "" {
				keys[row.ObjectKey] = struct{}{}
			}
			if row.ThumbnailKey != "" {
				keys[row.ThumbnailKey] = struct{}{}
			}
		}

		if hasVersions {
			var versionRows []keyRow
			if err := tx.Model(&models.FileVersion{}).
				Select("object_key, thumbnail_key").
				Find(&versionRows).Error; err != nil {
				return err
			}
			for _, row := range versionRows {
				if row.ObjectKey != "" {
					keys[row.ObjectKey] = struct{}{}
				}
				if row.ThumbnailKey != "" {
					keys[row.ThumbnailKey] = struct{}{}
				}
			}
		}

		if hasShares {
			var zkRows []struct {
				ZKObjectKey string `gorm:"column:zk_object_key"`
			}
			if err := tx.Model(&models.SharedFile{}).
				Select("zk_object_key").
				Where("is_zk = ? AND zk_object_key != ''", true).
				Find(&zkRows).Error; err != nil {
				return err
			}
			for _, row := range zkRows {
				if row.ZKObjectKey != "" {
					keys[row.ZKObjectKey] = struct{}{}
				}
			}
		}

		return nil
	}, txOpts)
	if err != nil {
		return nil, err
	}

	return keys, nil
}

// FindExistingRegularFile finds the latest non-deleted non-directory file matching
// (user_id, virtual_path, original_name).
func (r *FileRepository) FindExistingRegularFile(userID uint, virtualPath, originalName string) (*models.File, error) {
	virtualPath = normalizeDirPath(virtualPath)
	var file models.File
	err := r.db.Where("user_id = ? AND virtual_path = ? AND original_name = ? AND mime_type != ?",
		userID, virtualPath, originalName, "inode/directory").
		Order("updated_at DESC, created_at DESC").
		First(&file).Error
	if err != nil {
		return nil, err
	}
	return &file, nil
}

// FindMediaTimeline queries non-deleted image and/or video files for userID ordered by
// COALESCE(taken_at, created_at) DESC, id DESC with portable cursor pagination across
// PostgreSQL and SQLite (default limit 60, max 200 per page, unlimited total pages).
func (r *FileRepository) FindMediaTimeline(
	userID uint,
	mediaType string,
	cursorTime *time.Time,
	cursorID *uuid.UUID,
	limit int,
) ([]models.File, int64, error) {
	files, total, _, err := r.findMediaTimelinePage(nil, userID, mediaType, cursorTime, cursorID, limit, true)
	return files, total, err
}

// FindMediaTimelinePage fetches limit+1 rows in ONE query using a row-value cursor seek
// `(COALESCE(taken_at, created_at), id) < (?, ?)` to determine hasMore cleanly without
// issuing a second peek query or redundant COUNT(*) on paginated pages (P1-7 / P2).
// COUNT(*) is executed ONLY on the first page (cursorTime == nil) when hasMore == true.
func (r *FileRepository) FindMediaTimelinePage(
	ctx context.Context,
	userID uint,
	mediaType string,
	cursorTime *time.Time,
	cursorID *uuid.UUID,
	limit int,
) ([]models.File, int64, bool, error) {
	return r.findMediaTimelinePage(ctx, userID, mediaType, cursorTime, cursorID, limit, false)
}

func (r *FileRepository) findMediaTimelinePage(
	ctx context.Context,
	userID uint,
	mediaType string,
	cursorTime *time.Time,
	cursorID *uuid.UUID,
	limit int,
	countOnCursorPage bool,
) ([]models.File, int64, bool, error) {
	if limit <= 0 {
		limit = 60
	}
	if limit > 200 {
		limit = 200
	}

	db := r.db
	if ctx != nil {
		db = db.WithContext(ctx)
	}

	base := db.Model(&models.File{}).Where("user_id = ?", userID)
	switch strings.ToLower(strings.TrimSpace(mediaType)) {
	case "image", "images":
		base = base.Where("LOWER(COALESCE(mime_type, '')) LIKE ?", "image/%")
	case "video", "videos":
		base = base.Where("LOWER(COALESCE(mime_type, '')) LIKE ?", "video/%")
	default:
		base = base.Where("(LOWER(COALESCE(mime_type, '')) LIKE ? OR LOWER(COALESCE(mime_type, '')) LIKE ?)", "image/%", "video/%")
	}

	q := base.Session(&gorm.Session{})
	if cursorTime != nil {
		ct := cursorTime.UTC()
		if cursorID != nil && *cursorID != uuid.Nil {
			q = q.Where("(COALESCE(taken_at, created_at), id) < (?, ?)", ct, *cursorID)
		} else {
			q = q.Where("COALESCE(taken_at, created_at) < ?", ct)
		}
	}

	var files []models.File
	err := q.Order("COALESCE(taken_at, created_at) DESC, id DESC").
		Limit(limit + 1).
		Find(&files).Error
	if err != nil {
		return nil, 0, false, err
	}

	hasMore := len(files) > limit
	if hasMore {
		files = files[:limit]
	}

	var total int64
	switch {
	case cursorTime == nil && !hasMore:
		total = int64(len(files))
	case cursorTime == nil || countOnCursorPage:
		if err := base.Session(&gorm.Session{}).Count(&total).Error; err != nil {
			return nil, 0, false, err
		}
	}
	return files, total, hasMore, nil
}

// Context-aware convenience wrappers for hot and long-running queries (P1-3).

func (r *FileRepository) SearchByNameContext(ctx context.Context, userID uint, query string, limit int) ([]models.File, error) {
	return r.WithContext(ctx).SearchByName(userID, query, limit)
}

func (r *FileRepository) GetStorageStatsContext(ctx context.Context, userID uint) (*models.StorageStats, error) {
	return r.WithContext(ctx).GetStorageStats(userID)
}

func (r *FileRepository) FindByUserIDContext(ctx context.Context, userID uint) ([]models.File, error) {
	return r.WithContext(ctx).FindByUserID(userID)
}

func (r *FileRepository) FindByUserIDAndPathContext(ctx context.Context, userID uint, virtualPath string) ([]models.File, error) {
	return r.WithContext(ctx).FindByUserIDAndPath(userID, virtualPath)
}

func (r *FileRepository) FindTrashedOlderThanContext(ctx context.Context, cutoff time.Time) ([]models.File, error) {
	return r.WithContext(ctx).FindTrashedOlderThan(cutoff)
}

func (r *FileRepository) ListAllReferencedKeysContext(ctx context.Context) (map[string]struct{}, error) {
	return r.WithContext(ctx).ListAllReferencedKeys()
}

func (r *FileRepository) EmptyTrashContext(ctx context.Context, userID uint) ([]models.File, error) {
	return r.WithContext(ctx).EmptyTrash(userID)
}

// FindExactMatchBySHA256AndSize returns the latest non-deleted, non-E2EE regular file
// owned by userID matching sha256Hex and size for pre-upload deduplication.
func (r *FileRepository) FindExactMatchBySHA256AndSize(userID uint, sha256Hex string, size int64) (*models.File, error) {
	sha256Hex = strings.ToLower(strings.TrimSpace(sha256Hex))
	if sha256Hex == "" || size <= 0 {
		return nil, gorm.ErrRecordNotFound
	}

	var file models.File
	err := r.db.Where(
		"user_id = ? AND sha256 = ? AND size = ? AND is_e2ee = ? AND object_key != '' AND COALESCE(mime_type, '') != ?",
		userID, sha256Hex, size, false, "inode/directory",
	).Order("updated_at DESC, created_at DESC").First(&file).Error
	if err != nil {
		return nil, err
	}
	return &file, nil
}
