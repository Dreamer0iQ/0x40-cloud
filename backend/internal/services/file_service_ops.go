package services

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/google/uuid"
)

// MaxTextEditSize caps in-place text editor saves at 10 MiB.
const MaxTextEditSize int64 = 10 * 1024 * 1024

// FindDuplicates returns groups of non-deleted, non-folder files owned by userID
// that share an identical non-empty SHA-256 digest (COUNT(*) > 1).
func (s *FileService) FindDuplicates(userID uint) (*models.DuplicatesResponse, error) {
	return s.FindDuplicatesContext(context.Background(), userID)
}

// FindDuplicatesContext is the context-aware counterpart of FindDuplicates.
func (s *FileService) FindDuplicatesContext(ctx context.Context, userID uint) (*models.DuplicatesResponse, error) {
	files, err := s.repoFor(ctx).FindDuplicateFiles(userID)
	if err != nil {
		return nil, fmt.Errorf("failed to find duplicate files: %w", err)
	}

	files, err = s.EnrichFilesWithStarredContext(ctx, files, userID)
	if err != nil {
		return nil, err
	}

	byHash := make(map[string][]models.File)
	for _, f := range files {
		if f.MimeType == "inode/directory" || f.SHA256 == "" {
			continue
		}
		byHash[f.SHA256] = append(byHash[f.SHA256], f)
	}

	groups := make([]models.DuplicateGroup, 0, len(byHash))
	var totalWasted int64
	for sha, groupFiles := range byHash {
		if len(groupFiles) < 2 {
			continue
		}
		sort.SliceStable(groupFiles, func(i, j int) bool {
			if !groupFiles[i].CreatedAt.Equal(groupFiles[j].CreatedAt) {
				return groupFiles[i].CreatedAt.Before(groupFiles[j].CreatedAt)
			}
			return groupFiles[i].ID.String() < groupFiles[j].ID.String()
		})

		baseSize := groupFiles[0].Size
		var sumSize int64
		for _, gf := range groupFiles {
			sumSize += gf.Size
		}
		wasted := sumSize - baseSize
		if wasted < 0 {
			wasted = 0
		}
		totalWasted += wasted

		groups = append(groups, models.DuplicateGroup{
			SHA256:      sha,
			Size:        baseSize,
			Count:       len(groupFiles),
			WastedBytes: wasted,
			Files:       groupFiles,
		})
	}

	sort.Slice(groups, func(i, j int) bool {
		if groups[i].WastedBytes != groups[j].WastedBytes {
			return groups[i].WastedBytes > groups[j].WastedBytes
		}
		if groups[i].Size != groups[j].Size {
			return groups[i].Size > groups[j].Size
		}
		return groups[i].SHA256 < groups[j].SHA256
	})

	return &models.DuplicatesResponse{
		Groups:           groups,
		TotalGroups:      len(groups),
		TotalWastedBytes: totalWasted,
	}, nil
}

// UpdateTextContent updates a non-E2EE file's content in-place (capped at 10 MiB),
// encrypting the updated bytes under a fresh object key and snapshotting the previous
// version into file_versions via the CoW versioning path when versioning is enabled.
func (s *FileService) UpdateTextContent(
	ctx context.Context,
	userID uint,
	fileID uuid.UUID,
	content []byte,
) (*models.File, error) {
	newSize := int64(len(content))
	if newSize > MaxTextEditSize {
		return nil, fmt.Errorf("%w: text content exceeds %d bytes limit", ErrFileTooLarge, MaxTextEditSize)
	}
	if maxUpload := s.getMaxUploadSize(); maxUpload > 0 && newSize > maxUpload {
		return nil, fmt.Errorf("%w: max size is %d bytes", ErrFileTooLarge, maxUpload)
	}

	existing, err := s.GetFileContext(ctx, fileID, userID)
	if err != nil {
		return nil, err
	}
	if existing.MimeType == "inode/directory" {
		return nil, fmt.Errorf("%w: cannot edit folder content", ErrInvalidInput)
	}
	if existing.IsE2EE {
		return nil, fmt.Errorf("%w: offline E2EE files cannot be edited on the server", ErrInvalidInput)
	}

	versionRepo := s.getVersionRepo()
	maxVersions := s.getMaxVersionsPerFile()
	useVersioning := versionRepo != nil && maxVersions > 0 && existing.ObjectKey != ""

	var reclaimedBytes int64
	if !useVersioning {
		reclaimedBytes = billedFileSize(*existing)
	}

	releaseQuota, err := s.reserveUserQuotaBytes(userID, estimatedBilledEncryptedSize(newSize), reclaimedBytes, false)
	if err != nil {
		return nil, err
	}
	defer releaseQuota()

	sampleLen := len(content)
	if sampleLen > 512 {
		sampleLen = 512
	}
	mimeType := utils.DetectSafeMimeType(content[:sampleLen], existing.OriginalName, existing.MimeType)

	newObjectKey := fmt.Sprintf("users/%d/%s.enc", userID, uuid.New().String())
	putSize := adaptivePutSize(mimeType, existing.OriginalName, newSize)
	keyRing := s.getKeyRing()

	pr, pw := io.Pipe()
	type encryptResult struct {
		encSize    int64
		sha256     string
		compressed bool
		err        error
	}
	resCh := make(chan encryptResult, 1)
	go func() {
		encSize, shaHex, compressed, encErr := crypto.EncryptStreamAdaptiveWithKeyRing(keyRing, newObjectKey, mimeType, existing.OriginalName, newSize, bytes.NewReader(content), pw)
		_ = pw.CloseWithError(encErr)
		resCh <- encryptResult{encSize: encSize, sha256: shaHex, compressed: compressed, err: encErr}
	}()

	putErr := s.storageBackend.Put(ctx, newObjectKey, pr, putSize)
	_ = pr.Close()
	encRes := <-resCh

	if putErr != nil {
		s.headerCache.Delete(newObjectKey)
		_ = s.storageBackend.Delete(context.Background(), newObjectKey)
		return nil, fmt.Errorf("failed to store updated file content: %w", putErr)
	}
	if encRes.err != nil {
		s.headerCache.Delete(newObjectKey)
		_ = s.storageBackend.Delete(context.Background(), newObjectKey)
		return nil, fmt.Errorf("failed to encrypt updated file content: %w", encRes.err)
	}

	repo := s.repoFor(ctx)
	var updated *models.File
	if useVersioning {
		updated, err = s.applyVersionedOverwrite(
			ctx,
			versionRepo,
			existing,
			newObjectKey,
			encRes.sha256,
			mimeType,
			newSize,
			encRes.encSize,
			encRes.compressed,
			nil,
			maxVersions,
			true,
		)
		if err != nil {
			return nil, err
		}
	} else {
		// Serialize non-versioned in-place updates with DeleteFilePermanently and concurrent edits (SEC-16).
		unlock := s.lockFileVersion(fileID)
		current, lookupErr := s.GetFileContext(ctx, fileID, userID)
		if lookupErr != nil {
			unlock()
			s.headerCache.Delete(newObjectKey)
			_ = s.storageBackend.Delete(context.Background(), newObjectKey)
			return nil, lookupErr
		}
		if current.MimeType == "inode/directory" || current.IsE2EE {
			unlock()
			s.headerCache.Delete(newObjectKey)
			_ = s.storageBackend.Delete(context.Background(), newObjectKey)
			return nil, fmt.Errorf("%w: file cannot be edited on the server", ErrInvalidInput)
		}

		// Identical content: discard duplicate blob and update timestamp.
		if current.SHA256 == encRes.sha256 && current.Size == newSize {
			current.UpdatedAt = time.Now().UTC()
			if err := repo.Update(current); err != nil {
				unlock()
				s.headerCache.Delete(newObjectKey)
				_ = s.storageBackend.Delete(context.Background(), newObjectKey)
				return nil, fmt.Errorf("failed to update file timestamp: %w", err)
			}
			unlock()
			s.headerCache.Delete(newObjectKey)
			_ = s.storageBackend.Delete(context.Background(), newObjectKey)
			updated = current
		} else {
			oldObjKey := current.ObjectKey
			oldThumbKey := current.ThumbnailKey
			prev := *current

			current.ObjectKey = newObjectKey
			current.StorageBackend = s.storageBackend.Name()
			current.SHA256 = encRes.sha256
			current.MimeType = mimeType
			current.Size = newSize
			current.EncryptedSize = encRes.encSize
			current.IsCompressed = encRes.compressed
			current.HasThumbnail = false
			current.ThumbnailKey = ""
			current.UpdatedAt = time.Now().UTC()

			if err := repo.Update(current); err != nil {
				*current = prev
				unlock()
				s.headerCache.Delete(newObjectKey)
				_ = s.storageBackend.Delete(context.Background(), newObjectKey)
				return nil, fmt.Errorf("failed to update file metadata: %w", err)
			}
			unlock()

			s.deletePhysicalObjects(context.Background(), []models.File{{
				ObjectKey:    oldObjKey,
				ThumbnailKey: oldThumbKey,
			}})
			s.triggerThumbnailGeneration(ctx, current)
			updated = current
		}
	}

	if enriched, enrichErr := s.EnrichFilesWithStarredContext(ctx, []models.File{*updated}, userID); enrichErr == nil && len(enriched) == 1 {
		*updated = enriched[0]
	}
	return updated, nil
}

// resolveCollisionSafeName returns a unique filename within usedNames.
// When originalName is already present, it appends " (copy)" before the file extension
// (e.g. "report.pdf" -> "report (copy).pdf"), incrementing to " (copy 2)", " (copy 3)", etc.
func resolveCollisionSafeName(originalName string, usedNames map[string]bool) string {
	if !usedNames[originalName] {
		usedNames[originalName] = true
		return originalName
	}

	ext := filepath.Ext(originalName)
	stem := strings.TrimSuffix(originalName, ext)
	// Preserve dotfiles such as ".env" or ".gitignore" as stem with empty extension.
	if stem == "" {
		stem = originalName
		ext = ""
	}

	candidate := fmt.Sprintf("%s (copy)%s", stem, ext)
	if !usedNames[candidate] {
		usedNames[candidate] = true
		return candidate
	}
	for n := 2; ; n++ {
		candidate = fmt.Sprintf("%s (copy %d)%s", stem, n, ext)
		if !usedNames[candidate] {
			usedNames[candidate] = true
			return candidate
		}
	}
}

type copyFilePlan struct {
	src       models.File
	targetDir string
	dstName   string
}

type copyFolderPlan struct {
	parentDir string
	name      string
}

// CopyFiles copies the specified files (and folders recursively) into targetPath using
// collision-safe naming ("name (copy).ext") and checks user storage quota upfront.
// Every copied regular file is streamed through DecryptStreamWithKeyRing -> EncryptStreamWithKeyRing
// under a brand-new ObjectKey so 0X40V2 header & chunk AADs remain cryptographically valid.
func (s *FileService) CopyFiles(
	ctx context.Context,
	userID uint,
	fileIDs []string,
	targetPath string,
) ([]models.File, error) {
	if len(fileIDs) == 0 {
		return nil, fmt.Errorf("%w: file_ids cannot be empty", ErrInvalidInput)
	}
	if len(fileIDs) > MaxBatchFileIDs {
		return nil, fmt.Errorf("%w: cannot copy more than %d items at once", ErrInvalidInput, MaxBatchFileIDs)
	}

	parsedIDs := make([]uuid.UUID, 0, len(fileIDs))
	for _, rawID := range fileIDs {
		id, err := uuid.Parse(strings.TrimSpace(rawID))
		if err != nil {
			return nil, fmt.Errorf("%w: invalid file ID %q", ErrInvalidInput, rawID)
		}
		parsedIDs = append(parsedIDs, id)
	}
	uniqueIDs := deduplicateUUIDs(parsedIDs)

	cleanTarget, err := utils.SanitizePath(targetPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	targetDir := normalizeDirPath(cleanTarget)

	repo := s.repoFor(ctx)
	sources, err := repo.FindByIDs(uniqueIDs, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch files to copy: %w", err)
	}
	if len(sources) == 0 {
		return nil, ErrFileNotFound
	}

	// Preserve caller's requested ordering deterministically.
	byID := make(map[uuid.UUID]models.File, len(sources))
	for _, f := range sources {
		byID[f.ID] = f
	}
	orderedSources := make([]models.File, 0, len(sources))
	for _, id := range uniqueIDs {
		if f, ok := byID[id]; ok {
			orderedSources = append(orderedSources, f)
		}
	}

	existingTargetEntries, err := repo.FindByUserIDAndPath(userID, targetDir)
	if err != nil {
		return nil, fmt.Errorf("failed to inspect target folder %q: %w", targetDir, err)
	}
	usedTargetNames := make(map[string]bool, len(existingTargetEntries)+len(orderedSources))
	for _, entry := range existingTargetEntries {
		if entry.OriginalName != "" {
			usedTargetNames[entry.OriginalName] = true
		}
	}

	var (
		folderPlans []copyFolderPlan
		filePlans   []copyFilePlan
		totalBytes  int64
	)
	maxUpload := s.getMaxUploadSize()

	for _, src := range orderedSources {
		if src.MimeType == "inode/directory" {
			srcPrefix := joinDirPath(src.VirtualPath, src.OriginalName)
			if strings.HasPrefix(targetDir, srcPrefix) {
				return nil, fmt.Errorf("%w: cannot copy folder %q into itself", ErrInvalidInput, src.OriginalName)
			}

			dstFolderName := resolveCollisionSafeName(src.OriginalName, usedTargetNames)
			dstPrefix := joinDirPath(targetDir, dstFolderName)
			folderPlans = append(folderPlans, copyFolderPlan{
				parentDir: targetDir,
				name:      dstFolderName,
			})

			descendants, descErr := repo.FindAllRecursively(userID, srcPrefix)
			if descErr != nil {
				return nil, fmt.Errorf("failed to list contents of folder %q: %w", src.OriginalName, descErr)
			}
			for _, child := range descendants {
				relDir := strings.TrimPrefix(normalizeDirPath(child.VirtualPath), srcPrefix)
				dstChildDir := normalizeDirPath(dstPrefix + relDir)
				if child.MimeType == "inode/directory" {
					folderPlans = append(folderPlans, copyFolderPlan{
						parentDir: dstChildDir,
						name:      child.OriginalName,
					})
					continue
				}
				if child.IsE2EE {
					return nil, fmt.Errorf("%w: offline E2EE file %q cannot be copied server-side", ErrInvalidInput, child.OriginalName)
				}
				if maxUpload > 0 && child.Size > maxUpload {
					return nil, fmt.Errorf("%w: file %q exceeds maximum upload size", ErrFileTooLarge, child.OriginalName)
				}
				totalBytes += estimatedBilledEncryptedSize(child.Size)
				filePlans = append(filePlans, copyFilePlan{
					src:       child,
					targetDir: dstChildDir,
					dstName:   child.OriginalName,
				})
				if len(filePlans) > MaxZipEntries {
					return nil, fmt.Errorf("%w: copy exceeds maximum of %d files", ErrInvalidInput, MaxZipEntries)
				}
			}
			continue
		}

		if src.IsE2EE {
			return nil, fmt.Errorf("%w: offline E2EE file %q cannot be copied server-side", ErrInvalidInput, src.OriginalName)
		}
		if maxUpload > 0 && src.Size > maxUpload {
			return nil, fmt.Errorf("%w: file %q exceeds maximum upload size", ErrFileTooLarge, src.OriginalName)
		}
		dstName := resolveCollisionSafeName(src.OriginalName, usedTargetNames)
		totalBytes += estimatedBilledEncryptedSize(src.Size)
		filePlans = append(filePlans, copyFilePlan{
			src:       src,
			targetDir: targetDir,
			dstName:   dstName,
		})
		if len(filePlans) > MaxZipEntries {
			return nil, fmt.Errorf("%w: copy exceeds maximum of %d files", ErrInvalidInput, MaxZipEntries)
		}
	}

	// Atomically reserve aggregate copy quota before creating any copied objects (SEC-12).
	releaseQuota, err := s.reserveUserQuotaBytes(userID, totalBytes, 0, false)
	if err != nil {
		return nil, err
	}
	defer releaseQuota()

	copied := make([]models.File, 0, len(folderPlans)+len(filePlans))

	for _, fp := range folderPlans {
		folder, err := s.CreateFolder(userID, fp.parentDir, fp.name)
		if err != nil && !errors.Is(err, ErrFolderExists) {
			return copied, err
		}
		if folder != nil {
			copied = append(copied, *folder)
		}
	}

	for _, plan := range filePlans {
		if err := ctx.Err(); err != nil {
			return copied, err
		}
		newFile, err := s.copyRegularFile(ctx, userID, &plan.src, plan.targetDir, plan.dstName)
		if err != nil {
			return copied, err
		}
		copied = append(copied, *newFile)
	}

	return copied, nil
}

// copyRegularFile decrypts src via StreamFile and streams plaintext straight into
// storeFromReaderWithOptions so the destination object receives a fresh ObjectKey
// and freshly authenticated 0X40V2 header & chunk AADs with O(1) memory usage.
func (s *FileService) copyRegularFile(
	ctx context.Context,
	userID uint,
	src *models.File,
	targetDir string,
	dstName string,
) (*models.File, error) {
	if src == nil || src.MimeType == "inode/directory" {
		return nil, fmt.Errorf("%w: invalid source file for copy", ErrInvalidInput)
	}
	if src.IsE2EE {
		return nil, fmt.Errorf("%w: offline E2EE files cannot be copied server-side", ErrInvalidInput)
	}

	if src.Size == 0 {
		return s.storeFromReaderWithOptions(
			ctx,
			userID,
			dstName,
			targetDir,
			"",
			0,
			src.MimeType,
			bytes.NewReader(nil),
			StoreOptions{CreateVersionOnOverwrite: false, SkipQuotaReservation: true},
		)
	}

	copyCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	pr, pw := io.Pipe()
	streamErrCh := make(chan error, 1)
	go func() {
		err := s.StreamFile(copyCtx, src, nil, pw)
		_ = pw.CloseWithError(err)
		streamErrCh <- err
	}()

	copied, storeErr := s.storeFromReaderWithOptions(
		copyCtx,
		userID,
		dstName,
		targetDir,
		"",
		src.Size,
		src.MimeType,
		pr,
		StoreOptions{CreateVersionOnOverwrite: false, SkipQuotaReservation: true},
	)
	_ = pr.Close()
	cancel()
	streamErr := <-streamErrCh

	if storeErr != nil {
		return nil, storeErr
	}
	if streamErr != nil {
		_ = s.fileRepo.DeletePermanently(copied.ID)
		s.deletePhysicalObjects(context.Background(), []models.File{*copied})
		return nil, fmt.Errorf("failed to stream source file %s during copy: %w", src.ID, streamErr)
	}
	return copied, nil
}
