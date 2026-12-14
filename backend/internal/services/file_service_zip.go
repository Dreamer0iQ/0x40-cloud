package services

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"strings"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/google/uuid"
)

type zipEntry struct {
	file    models.File
	zipPath string
}

// PreparedBatchZip holds deduplicated, limit-checked ZIP entries resolved once before streaming (SEC-35).
type PreparedBatchZip struct {
	service *FileService
	entries []zipEntry
}

// WriteTo streams the prepared ZIP archive entries into dst.
func (p *PreparedBatchZip) WriteTo(ctx context.Context, dst io.Writer) error {
	if p == nil || p.service == nil {
		return ErrFileNotFound
	}
	return p.service.writeZipEntries(ctx, p.entries, dst)
}

func sanitizeZipEntryPath(entryPath string) string {
	cleaned := strings.TrimPrefix(path.Clean("/"+entryPath), "/")
	if cleaned == "" || cleaned == "." {
		return "file"
	}
	return cleaned
}

func deduplicateZipPath(used map[string]int, candidate string) string {
	candidate = sanitizeZipEntryPath(candidate)
	if count, exists := used[candidate]; !exists {
		used[candidate] = 1
		return candidate
	} else {
		dir := path.Dir(candidate)
		base := path.Base(candidate)
		ext := path.Ext(base)
		stem := strings.TrimSuffix(base, ext)
		for {
			count++
			newName := fmt.Sprintf("%s (%d)%s", stem, count, ext)
			var next string
			if dir == "." || dir == "" {
				next = newName
			} else {
				next = path.Join(dir, newName)
			}
			if _, taken := used[next]; !taken {
				used[candidate] = count
				used[next] = 1
				return next
			}
		}
	}
}

func zipMethodForFilename(name string) uint16 {
	switch strings.ToLower(filepath.Ext(strings.TrimSpace(name))) {
	case ".jpg", ".jpeg", ".png", ".webp", ".mp4", ".mov", ".mkv", ".webm", ".zip", ".gz", ".zst", ".7z", ".mp3", ".pdf":
		return zip.Store
	default:
		return zip.Deflate
	}
}

func (s *FileService) writeZipEntries(ctx context.Context, entries []zipEntry, dst io.Writer) error {
	zipWriter := zip.NewWriter(dst)
	for _, entry := range entries {
		if entry.file.IsE2EE || entry.file.MimeType == "inode/directory" || entry.file.ObjectKey == "" {
			continue
		}
		hdr := &zip.FileHeader{
			Name:     entry.zipPath,
			Method:   zipMethodForFilename(entry.file.OriginalName),
			Modified: entry.file.UpdatedAt,
		}
		zipFile, err := zipWriter.CreateHeader(hdr)
		if err != nil {
			_ = zipWriter.Close()
			return fmt.Errorf("failed to create zip entry %s: %w", entry.zipPath, err)
		}
		if err := s.StreamFile(ctx, &entry.file, nil, zipFile); err != nil {
			_ = zipWriter.Close()
			return fmt.Errorf("failed to stream file %s into zip: %w", entry.file.OriginalName, err)
		}
	}
	if err := zipWriter.Close(); err != nil {
		return fmt.Errorf("failed to finalize zip archive: %w", err)
	}
	return nil
}

// PrepareFolderZip resolves, deduplicates, and limit-checks all downloadable files recursively
// under folderPath BEFORE HTTP response headers are committed (P0-2). Offline E2EE files are
// skipped gracefully; empty/non-existent folders return ErrFolderNotFound / ErrFileNotFound.
func (s *FileService) PrepareFolderZip(ctx context.Context, userID uint, folderPath string) (*PreparedBatchZip, error) {
	cleanPath, err := utils.SanitizePath(folderPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	prefix := normalizeDirPath(cleanPath)

	files, err := s.repoFor(ctx).FindAllRecursively(userID, prefix)
	if err != nil {
		return nil, fmt.Errorf("failed to list folder files: %w", err)
	}
	if len(files) == 0 {
		return nil, ErrFolderNotFound
	}

	used := make(map[string]int)
	seenFileIDs := make(map[uuid.UUID]struct{}, len(files))
	entries := make([]zipEntry, 0, len(files))
	var totalBytes int64
	for _, file := range files {
		if file.MimeType == "inode/directory" || file.ObjectKey == "" || file.IsE2EE {
			continue
		}
		if _, dup := seenFileIDs[file.ID]; dup {
			continue
		}
		seenFileIDs[file.ID] = struct{}{}
		if len(entries) >= MaxZipEntries {
			return nil, fmt.Errorf("%w: archive exceeds maximum of %d files", ErrInvalidInput, MaxZipEntries)
		}
		if file.Size > 0 {
			totalBytes += file.Size
			if totalBytes > MaxZipTotalBytes {
				return nil, fmt.Errorf("%w: archive exceeds maximum uncompressed size (%d bytes)", ErrFileTooLarge, MaxZipTotalBytes)
			}
		}
		relDir := strings.TrimPrefix(normalizeDirPath(file.VirtualPath), prefix)
		relPath := path.Join(relDir, file.OriginalName)
		entries = append(entries, zipEntry{
			file:    file,
			zipPath: deduplicateZipPath(used, relPath),
		})
	}

	if len(entries) == 0 {
		return nil, ErrFileNotFound
	}
	return &PreparedBatchZip{
		service: s,
		entries: entries,
	}, nil
}

// DownloadFolderAsZip recursively streams all files under virtualPath into a ZIP archive,
// preserving relative subfolder hierarchy. Offline E2EE files are skipped gracefully.
func (s *FileService) DownloadFolderAsZip(ctx context.Context, virtualPath string, userID uint, w io.Writer) error {
	prepared, err := s.PrepareFolderZip(ctx, userID, virtualPath)
	if err != nil {
		return err
	}
	return prepared.WriteTo(ctx, w)
}

func (s *FileService) collectBatchZipEntries(ctx context.Context, userID uint, fileIDs []uuid.UUID) ([]zipEntry, error) {
	if len(fileIDs) == 0 {
		return nil, fmt.Errorf("%w: file_ids cannot be empty", ErrInvalidInput)
	}
	if len(fileIDs) > MaxBatchFileIDs {
		return nil, fmt.Errorf("%w: cannot download more than %d items at once", ErrInvalidInput, MaxBatchFileIDs)
	}

	repo := s.repoFor(ctx)
	uniqueIDs := deduplicateUUIDs(fileIDs)
	files, err := repo.FindByIDs(uniqueIDs, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to lookup batch download files: %w", err)
	}
	if len(files) == 0 {
		return nil, ErrFileNotFound
	}

	used := make(map[string]int)
	seenFileIDs := make(map[uuid.UUID]struct{}, len(files))
	entries := make([]zipEntry, 0, len(files))
	var totalBytes int64

	appendFile := func(file models.File, zipPath string) error {
		if _, dup := seenFileIDs[file.ID]; dup {
			return nil
		}
		seenFileIDs[file.ID] = struct{}{}
		if len(entries) >= MaxZipEntries {
			return fmt.Errorf("%w: archive exceeds maximum of %d files", ErrInvalidInput, MaxZipEntries)
		}
		if file.Size > 0 {
			totalBytes += file.Size
			if totalBytes > MaxZipTotalBytes {
				return fmt.Errorf("%w: archive exceeds maximum uncompressed size (%d bytes)", ErrFileTooLarge, MaxZipTotalBytes)
			}
		}
		entries = append(entries, zipEntry{
			file:    file,
			zipPath: deduplicateZipPath(used, zipPath),
		})
		return nil
	}

	for _, f := range files {
		if f.MimeType == "inode/directory" {
			prefix := joinDirPath(f.VirtualPath, f.OriginalName)
			children, childErr := repo.FindAllRecursively(userID, prefix)
			if childErr != nil {
				return nil, fmt.Errorf("failed to list folder %s: %w", f.OriginalName, childErr)
			}
			for _, child := range children {
				if child.MimeType == "inode/directory" || child.ObjectKey == "" || child.IsE2EE {
					continue
				}
				relDir := strings.TrimPrefix(normalizeDirPath(child.VirtualPath), prefix)
				relPath := path.Join(f.OriginalName, relDir, child.OriginalName)
				if err := appendFile(child, relPath); err != nil {
					return nil, err
				}
			}
			continue
		}
		if f.ObjectKey == "" || f.IsE2EE {
			continue
		}
		if err := appendFile(f, f.OriginalName); err != nil {
			return nil, err
		}
	}

	if len(entries) == 0 {
		return nil, ErrFileNotFound
	}
	return entries, nil
}

// PrepareBatchZip resolves, deduplicates, and validates batch ZIP entries once before streaming (SEC-35).
func (s *FileService) PrepareBatchZip(userID uint, fileIDs []uuid.UUID) (*PreparedBatchZip, error) {
	return s.PrepareBatchZipContext(context.Background(), userID, fileIDs)
}

// PrepareBatchZipContext is the context-aware counterpart of PrepareBatchZip.
func (s *FileService) PrepareBatchZipContext(ctx context.Context, userID uint, fileIDs []uuid.UUID) (*PreparedBatchZip, error) {
	entries, err := s.collectBatchZipEntries(ctx, userID, fileIDs)
	if err != nil {
		return nil, err
	}
	return &PreparedBatchZip{
		service: s,
		entries: entries,
	}, nil
}

// HasBatchDownloadFiles verifies at least one downloadable file exists for fileIDs before streaming.
func (s *FileService) HasBatchDownloadFiles(userID uint, fileIDs []uuid.UUID) error {
	_, err := s.collectBatchZipEntries(context.Background(), userID, fileIDs)
	return err
}

// DownloadBatchAsZip streams the selected files (and any selected folders recursively) into dst as a ZIP.
func (s *FileService) DownloadBatchAsZip(ctx context.Context, userID uint, fileIDs []uuid.UUID, dst io.Writer) error {
	prepared, err := s.PrepareBatchZipContext(ctx, userID, fileIDs)
	if err != nil {
		return err
	}
	return prepared.WriteTo(ctx, dst)
}
