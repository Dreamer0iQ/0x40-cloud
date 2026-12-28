package services

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/exif"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// StoreFromReader validates inputs and quota, sniffs a safe MIME type, streams encryption
// into storage.Backend using v2 envelope AES-256-GCM with the active KeyRing KEK, persists
// metadata (creating a CoW version snapshot when overwriting an existing non-E2EE file if
// versioning is enabled), and triggers thumbnails.
func (s *FileService) StoreFromReader(
	ctx context.Context,
	userID uint,
	originalName string,
	virtualPath string,
	folderName string,
	size int64,
	clientMime string,
	src io.Reader,
) (*models.File, error) {
	return s.storeFromReaderWithOptions(
		ctx,
		userID,
		originalName,
		virtualPath,
		folderName,
		size,
		clientMime,
		src,
		StoreOptions{CreateVersionOnOverwrite: true},
	)
}

// StoreFromReaderWithPrecondition is the optimistic-concurrency counterpart of StoreFromReader,
// enforcing precond (If-Match, X-Expected-SHA256, If-None-Match: *) before ingestion and
// atomically at commit time, returning ErrPreconditionFailed when the remote state mismatches.
func (s *FileService) StoreFromReaderWithPrecondition(
	ctx context.Context,
	userID uint,
	originalName string,
	virtualPath string,
	folderName string,
	size int64,
	clientMime string,
	src io.Reader,
	precond FilePrecondition,
) (*models.File, error) {
	return s.storeFromReaderWithOptions(
		ctx,
		userID,
		originalName,
		virtualPath,
		folderName,
		size,
		clientMime,
		src,
		StoreOptions{
			CreateVersionOnOverwrite: true,
			Precondition:             precond,
		},
	)
}

type cappedBuffer struct {
	max int
	buf bytes.Buffer
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if c == nil || len(p) == 0 {
		return len(p), nil
	}
	remain := c.max - c.buf.Len()
	if remain > 0 {
		toCopy := len(p)
		if toCopy > remain {
			toCopy = remain
		}
		_, _ = c.buf.Write(p[:toCopy])
	}
	return len(p), nil
}

func (c *cappedBuffer) Bytes() []byte {
	if c == nil {
		return nil
	}
	return c.buf.Bytes()
}

func parseEXIFIfImage(mimeType string, peek []byte) *exif.Metadata {
	if len(peek) == 0 || !strings.HasPrefix(strings.ToLower(strings.TrimSpace(mimeType)), "image/") {
		return nil
	}
	meta, err := exif.Parse(bytes.NewReader(peek))
	if err != nil {
		return nil
	}
	return meta
}

func applyEXIFToFile(file *models.File, meta *exif.Metadata) {
	if file == nil {
		return
	}
	file.TakenAt = nil
	file.CameraMake = ""
	file.CameraModel = ""
	file.MediaWidth = 0
	file.MediaHeight = 0
	file.Orientation = 0
	file.GPSLat = nil
	file.GPSLon = nil
	if meta == nil {
		return
	}
	if meta.TakenAt != nil {
		t := meta.TakenAt.UTC()
		file.TakenAt = &t
	}
	file.CameraMake = meta.CameraMake
	file.CameraModel = meta.CameraModel
	file.MediaWidth = meta.Width
	file.MediaHeight = meta.Height
	file.Orientation = meta.Orientation
	if meta.GPSLat != nil {
		v := *meta.GPSLat
		file.GPSLat = &v
	}
	if meta.GPSLon != nil {
		v := *meta.GPSLon
		file.GPSLon = &v
	}
}

const smallCompressibleBufferLimit int64 = 2 * 1024 * 1024 // <= 2 MiB buffered for single-shot S3 PutObject

func adaptivePutSize(mimeType, filename string, plaintextSize int64) int64 {
	if crypto.ShouldCompressMIME(mimeType, filename) && plaintextSize >= 1024 && plaintextSize <= 32*1024*1024 {
		return -1
	}
	return crypto.EncryptedSize(plaintextSize, crypto.DefaultChunkSize)
}

type adaptiveEncryptResult struct {
	encSize    int64
	sha256     string
	compressed bool
}

// encryptAndPutAdaptive encrypts plainReader using the active KeyRing and writes ciphertext
// to storageBackend. Small compressible files (<= 2 MiB) are encrypted into a bounded
// in-memory buffer so storage backends receive an exact size + seekable reader and hit
// S3's single-shot PutObject fast path instead of multipart upload.
func (s *FileService) encryptAndPutAdaptive(
	ctx context.Context,
	objectKey string,
	mimeType string,
	filename string,
	plaintextSize int64,
	plainReader io.Reader,
) (adaptiveEncryptResult, error) {
	putSize := adaptivePutSize(mimeType, filename, plaintextSize)
	keyRing := s.getKeyRing()

	if putSize < 0 && plaintextSize >= 0 && plaintextSize <= smallCompressibleBufferLimit {
		var encBuf bytes.Buffer
		encSize, shaHex, compressed, encErr := crypto.EncryptStreamAdaptiveWithKeyRing(
			keyRing, objectKey, mimeType, filename, plaintextSize, plainReader, &encBuf,
		)
		if encErr != nil {
			return adaptiveEncryptResult{}, fmt.Errorf("failed to encrypt file: %w", encErr)
		}
		if err := s.storageBackend.Put(ctx, objectKey, bytes.NewReader(encBuf.Bytes()), int64(encBuf.Len())); err != nil {
			s.headerCache.Delete(objectKey)
			_ = s.storageBackend.Delete(context.Background(), objectKey)
			return adaptiveEncryptResult{}, fmt.Errorf("failed to store encrypted file: %w", err)
		}
		return adaptiveEncryptResult{
			encSize:    encSize,
			sha256:     shaHex,
			compressed: compressed,
		}, nil
	}

	pr, pw := io.Pipe()
	type pipeResult struct {
		encSize    int64
		sha256     string
		compressed bool
		err        error
	}
	resCh := make(chan pipeResult, 1)
	go func() {
		encSize, shaHex, compressed, encErr := crypto.EncryptStreamAdaptiveWithKeyRing(keyRing, objectKey, mimeType, filename, plaintextSize, plainReader, pw)
		_ = pw.CloseWithError(encErr)
		resCh <- pipeResult{encSize: encSize, sha256: shaHex, compressed: compressed, err: encErr}
	}()

	putErr := s.storageBackend.Put(ctx, objectKey, pr, putSize)
	_ = pr.Close()
	encRes := <-resCh

	if putErr != nil {
		s.headerCache.Delete(objectKey)
		_ = s.storageBackend.Delete(context.Background(), objectKey)
		return adaptiveEncryptResult{}, fmt.Errorf("failed to store encrypted file: %w", putErr)
	}
	if encRes.err != nil {
		s.headerCache.Delete(objectKey)
		_ = s.storageBackend.Delete(context.Background(), objectKey)
		return adaptiveEncryptResult{}, fmt.Errorf("failed to encrypt file: %w", encRes.err)
	}
	return adaptiveEncryptResult{
		encSize:    encRes.encSize,
		sha256:     encRes.sha256,
		compressed: encRes.compressed,
	}, nil
}

// CheckUploadPrecondition validates precond against the current active file or directory
// at (userID, virtualPath, filename) without mutating storage or database state.
func (s *FileService) CheckUploadPrecondition(
	ctx context.Context,
	userID uint,
	virtualPath string,
	filename string,
	precond FilePrecondition,
) error {
	if precond.IsZero() {
		return nil
	}
	if precond.Conflict {
		return ErrPreconditionFailed
	}

	cleanName, err := utils.SanitizeFilename(filename)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	cleanPath, err := utils.SanitizePath(virtualPath)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	cleanPath = normalizeDirPath(cleanPath)

	return s.checkUploadPreconditionSanitized(ctx, s.repoFor(ctx), userID, cleanPath, cleanName, precond)
}

func (s *FileService) checkUploadPreconditionSanitized(
	ctx context.Context,
	repo fileRepositoryStore,
	userID uint,
	cleanPath string,
	cleanName string,
	precond FilePrecondition,
) error {
	if precond.IsZero() {
		return nil
	}
	if precond.Conflict {
		return ErrPreconditionFailed
	}
	existingPre, findErr := repo.FindExistingRegularFile(userID, cleanPath, cleanName)
	if findErr != nil && !errors.Is(findErr, gorm.ErrRecordNotFound) {
		return fmt.Errorf("failed to check existing file for precondition: %w", findErr)
	}
	if errors.Is(findErr, gorm.ErrRecordNotFound) {
		existingPre = nil
	}
	if existingPre == nil && precond.MustNotExist {
		if pl, ok := repo.(pointLookupFileRepo); ok {
			if matches, mErr := pl.FindActiveByDirAndName(ctx, userID, cleanPath, cleanName); mErr == nil && len(matches) > 0 {
				return ErrPreconditionFailed
			}
		}
	}
	return precond.Check(existingPre)
}

func (s *FileService) storeFromReaderWithOptions(
	ctx context.Context,
	userID uint,
	originalName string,
	virtualPath string,
	folderName string,
	size int64,
	clientMime string,
	src io.Reader,
	opts StoreOptions,
) (*models.File, error) {
	cleanName, err := utils.SanitizeFilename(originalName)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	cleanPath, err := utils.SanitizePath(virtualPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	cleanPath = normalizeDirPath(cleanPath)

	cleanFolderName := strings.TrimSpace(folderName)
	if cleanFolderName != "" {
		if sanitizedFolder, fnErr := utils.SanitizeFilename(cleanFolderName); fnErr == nil {
			cleanFolderName = sanitizedFolder
		} else {
			cleanFolderName = ""
		}
	}

	if size < 0 {
		return nil, fmt.Errorf("%w: negative file size", ErrInvalidInput)
	}

	repo := s.repoFor(ctx)
	if err := s.validateRegularFilePath(ctx, repo, userID, cleanPath, cleanName); err != nil {
		return nil, err
	}
	if !opts.Precondition.IsZero() {
		if err := s.checkUploadPreconditionSanitized(ctx, repo, userID, cleanPath, cleanName, opts.Precondition); err != nil {
			return nil, err
		}
	}

	if !opts.SkipQuotaReservation {
		if maxUpload := s.getMaxUploadSize(); maxUpload > 0 && size > maxUpload {
			return nil, fmt.Errorf("%w: max size is %d bytes", ErrFileTooLarge, maxUpload)
		}
		releaseQuota, quotaErr := s.reserveUserQuotaBytes(userID, estimatedBilledEncryptedSize(size), 0, false)
		if quotaErr != nil {
			return nil, quotaErr
		}
		defer releaseQuota()
	}

	var sample []byte
	var plainReader io.Reader
	if size > 0 {
		if src == nil {
			return nil, fmt.Errorf("%w: empty upload stream", ErrInvalidInput)
		}
		sniffSize := int64(512)
		if size < sniffSize {
			sniffSize = size
		}
		sample = make([]byte, sniffSize)
		n, readErr := io.ReadFull(src, sample)
		if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("failed to read upload header: %w", readErr)
		}
		sample = sample[:n]
		plainReader = io.MultiReader(bytes.NewReader(sample), src)
	} else {
		plainReader = bytes.NewReader(nil)
	}

	mimeType := utils.DetectSafeMimeType(sample, cleanName, clientMime)

	var exifBuf *cappedBuffer
	if size > 0 && strings.HasPrefix(strings.ToLower(mimeType), "image/") {
		exifBuf = &cappedBuffer{max: exifUploadPeekBytes}
		plainReader = io.TeeReader(plainReader, exifBuf)
	}

	fileID := uuid.New()
	objectKey := fmt.Sprintf("users/%d/%s.enc", userID, fileID.String())
	encRes, err := s.encryptAndPutAdaptive(ctx, objectKey, mimeType, cleanName, size, plainReader)
	if err != nil {
		return nil, err
	}

	exifMeta := parseEXIFIfImage(mimeType, exifBuf.Bytes())

	versionRepo := s.getVersionRepo()
	maxVersions := s.getMaxVersionsPerFile()

	fileModel := &models.File{
		ID:             fileID,
		UserID:         userID,
		Filename:       fileID.String() + filepath.Ext(cleanName),
		OriginalName:   cleanName,
		ObjectKey:      objectKey,
		StorageBackend: s.storageBackend.Name(),
		VirtualPath:    cleanPath,
		FolderName:     cleanFolderName,
		SHA256:         encRes.sha256,
		MimeType:       mimeType,
		Size:           size,
		EncryptedSize:  encRes.encSize,
		IsCompressed:   encRes.compressed,
		HasThumbnail:   false,
		ThumbnailKey:   "",
	}
	applyEXIFToFile(fileModel, exifMeta)

	cleanupObject := func() {
		s.headerCache.Delete(objectKey)
		_ = s.storageBackend.Delete(context.Background(), objectKey)
	}

	// Serialize all metadata/path conflict checks & mutations per user namespace.
	unlockNS := s.lockUserNamespace(userID)
	defer unlockNS()

	// Optimistic concurrency commit path (If-Match / X-Expected-SHA256 / If-None-Match: *).
	if !opts.Precondition.IsZero() {
		if opts.Precondition.MustNotExist {
			if err := s.runNamespaceTx(ctx, userID, func(txRepo fileRepositoryStore) error {
				if err := s.validateRegularFilePath(ctx, txRepo, userID, cleanPath, cleanName); err != nil {
					return err
				}
				return txRepo.Create(fileModel)
			}); err != nil {
				cleanupObject()
				if isUniqueConstraintError(err) {
					return nil, ErrPreconditionFailed
				}
				if errors.Is(err, ErrPathConflict) {
					return nil, err
				}
				return nil, fmt.Errorf("failed to save file metadata: %w", err)
			}
			s.triggerThumbnailGeneration(ctx, fileModel)
			return fileModel, nil
		}

		// MustExist or ExpectedSHA256: atomically verify existing active file and overwrite.
		existing, findErr := repo.FindExistingRegularFile(userID, cleanPath, cleanName)
		if findErr != nil {
			cleanupObject()
			if errors.Is(findErr, gorm.ErrRecordNotFound) {
				return nil, ErrPreconditionFailed
			}
			return nil, fmt.Errorf("failed to check existing file for precondition: %w", findErr)
		}
		if existing == nil || existing.IsE2EE || existing.ObjectKey == "" {
			cleanupObject()
			if err := opts.Precondition.Check(existing); err != nil {
				return nil, err
			}
			return nil, fmt.Errorf("%w: cannot overwrite offline E2EE file", ErrInvalidInput)
		}
		if versionRepo != nil && maxVersions > 0 {
			return s.applyPreconditionedVersionedOverwrite(
				ctx,
				versionRepo,
				existing,
				objectKey,
				encRes.sha256,
				mimeType,
				size,
				encRes.encSize,
				encRes.compressed,
				exifMeta,
				maxVersions,
				true,
				opts.Precondition,
			)
		}
		if repErr := s.replaceActiveFileWithPrecondition(ctx, repo, userID, existing, fileModel, opts.Precondition); repErr != nil {
			cleanupObject()
			if errors.Is(repErr, ErrPreconditionFailed) {
				return nil, ErrPreconditionFailed
			}
			return nil, fmt.Errorf("failed to replace existing file metadata: %w", repErr)
		}
		s.triggerThumbnailGeneration(ctx, fileModel)
		return fileModel, nil
	}

	if opts.CreateVersionOnOverwrite && versionRepo != nil && maxVersions > 0 {
		existing, findErr := repo.FindExistingRegularFile(userID, cleanPath, cleanName)
		if findErr != nil && !errors.Is(findErr, gorm.ErrRecordNotFound) {
			cleanupObject()
			return nil, fmt.Errorf("failed to check existing file for versioning: %w", findErr)
		}
		if existing != nil && !existing.IsE2EE && existing.ObjectKey != "" {
			return s.applyVersionedOverwrite(
				ctx,
				versionRepo,
				existing,
				objectKey,
				encRes.sha256,
				mimeType,
				size,
				encRes.encSize,
				encRes.compressed,
				exifMeta,
				maxVersions,
				true,
			)
		}
	}

	errNeedsOverwriteRetry := errors.New("needs overwrite retry")
	createErr := s.runNamespaceTx(ctx, userID, func(txRepo fileRepositoryStore) error {
		if err := s.validateRegularFilePath(ctx, txRepo, userID, cleanPath, cleanName); err != nil {
			return err
		}
		err := txRepo.Create(fileModel)
		if err == nil {
			return nil
		}
		if !isUniqueConstraintError(err) {
			return err
		}
		if opts.CreateVersionOnOverwrite {
			return errNeedsOverwriteRetry
		}
		return s.createWithCollisionSafeName(ctx, txRepo, fileModel)
	})
	if createErr != nil {
		if errors.Is(createErr, errNeedsOverwriteRetry) {
			existing, findErr := repo.FindExistingRegularFile(userID, cleanPath, cleanName)
			if findErr == nil && existing != nil && !existing.IsE2EE && existing.ObjectKey != "" {
				if versionRepo != nil && maxVersions > 0 {
					return s.applyVersionedOverwrite(
						ctx,
						versionRepo,
						existing,
						objectKey,
						encRes.sha256,
						mimeType,
						size,
						encRes.encSize,
						encRes.compressed,
						exifMeta,
						maxVersions,
						true,
					)
				}
				if repErr := s.replaceActiveFilesAndCreate(ctx, repo, userID, []models.File{*existing}, fileModel); repErr != nil {
					cleanupObject()
					return nil, fmt.Errorf("failed to replace existing file metadata: %w", repErr)
				}
				s.triggerThumbnailGeneration(ctx, fileModel)
				return fileModel, nil
			}
			// Non-versioned E2EE / concurrent file collision: disambiguate filename under namespace tx.
			if retryErr := s.runNamespaceTx(ctx, userID, func(txRepo fileRepositoryStore) error {
				if err := s.validateRegularFilePath(ctx, txRepo, userID, cleanPath, cleanName); err != nil {
					return err
				}
				return s.createWithCollisionSafeName(ctx, txRepo, fileModel)
			}); retryErr != nil {
				cleanupObject()
				if errors.Is(retryErr, ErrPathConflict) {
					return nil, retryErr
				}
				return nil, fmt.Errorf("failed to save file metadata: %w", retryErr)
			}
			s.triggerThumbnailGeneration(ctx, fileModel)
			return fileModel, nil
		}
		cleanupObject()
		if errors.Is(createErr, ErrPathConflict) {
			return nil, createErr
		}
		return nil, fmt.Errorf("failed to save file metadata: %w", createErr)
	}

	s.triggerThumbnailGeneration(ctx, fileModel)

	return fileModel, nil
}

// StorePQFromReader encrypts a file stream to an offline hybrid post-quantum public key
// (X25519 + ML-KEM-768) so the server can never decrypt the stored ciphertext.
// Offline-key files never overwrite existing files and never trigger thumbnail generation.
func (s *FileService) StorePQFromReader(
	ctx context.Context,
	userID uint,
	originalName string,
	virtualPath string,
	folderName string,
	size int64,
	clientMime string,
	src io.Reader,
	recipientPub *crypto.HybridPublicKey,
) (*models.File, error) {
	if recipientPub == nil || recipientPub.Fingerprint() == "" {
		return nil, fmt.Errorf("%w: valid post-quantum public key is required", ErrInvalidInput)
	}

	cleanName, err := utils.SanitizeFilename(originalName)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	cleanPath, err := utils.SanitizePath(virtualPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	cleanPath = normalizeDirPath(cleanPath)

	cleanFolderName := strings.TrimSpace(folderName)
	if cleanFolderName != "" {
		if sanitizedFolder, fnErr := utils.SanitizeFilename(cleanFolderName); fnErr == nil {
			cleanFolderName = sanitizedFolder
		} else {
			cleanFolderName = ""
		}
	}

	if size < 0 {
		return nil, fmt.Errorf("%w: negative file size", ErrInvalidInput)
	}
	repo := s.repoFor(ctx)
	if err := s.validateRegularFilePath(ctx, repo, userID, cleanPath, cleanName); err != nil {
		return nil, err
	}
	if maxUpload := s.getMaxUploadSize(); maxUpload > 0 && size > maxUpload {
		return nil, fmt.Errorf("%w: max size is %d bytes", ErrFileTooLarge, maxUpload)
	}
	expectedEncSize := crypto.EncryptedSizeWithExt(size, crypto.DefaultChunkSize, pqStreamExtHeaderLen)
	billedSize := size
	if expectedEncSize > billedSize {
		billedSize = expectedEncSize
	}
	releaseQuota, err := s.reserveUserQuotaBytes(userID, billedSize, 0, false)
	if err != nil {
		return nil, err
	}
	defer releaseQuota()

	var sample []byte
	var plainReader io.Reader
	if size > 0 {
		if src == nil {
			return nil, fmt.Errorf("%w: empty upload stream", ErrInvalidInput)
		}
		sniffSize := int64(512)
		if size < sniffSize {
			sniffSize = size
		}
		sample = make([]byte, sniffSize)
		n, readErr := io.ReadFull(src, sample)
		if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("failed to read upload header: %w", readErr)
		}
		sample = sample[:n]
		plainReader = io.MultiReader(bytes.NewReader(sample), src)
	} else {
		plainReader = bytes.NewReader(nil)
	}

	mimeType := utils.DetectSafeMimeType(sample, cleanName, clientMime)

	fileID := uuid.New()
	objectKey := fmt.Sprintf("users/%d/%s.enc", userID, fileID.String())

	pr, pw := io.Pipe()
	type encryptResult struct {
		encSize int64
		sha256  string
		err     error
	}
	resCh := make(chan encryptResult, 1)
	go func() {
		encSize, shaHex, encErr := crypto.EncryptStreamPQ(recipientPub, objectKey, size, plainReader, pw)
		_ = pw.CloseWithError(encErr)
		resCh <- encryptResult{encSize: encSize, sha256: shaHex, err: encErr}
	}()

	putErr := s.storageBackend.Put(ctx, objectKey, pr, expectedEncSize)
	_ = pr.Close()
	encRes := <-resCh

	if putErr != nil {
		_ = s.storageBackend.Delete(context.Background(), objectKey)
		return nil, fmt.Errorf("failed to store post-quantum encrypted file: %w", putErr)
	}
	if encRes.err != nil {
		_ = s.storageBackend.Delete(context.Background(), objectKey)
		return nil, fmt.Errorf("failed to encrypt post-quantum file: %w", encRes.err)
	}

	fileModel := &models.File{
		ID:               fileID,
		UserID:           userID,
		Filename:         fileID.String() + filepath.Ext(cleanName),
		OriginalName:     cleanName,
		ObjectKey:        objectKey,
		StorageBackend:   s.storageBackend.Name(),
		VirtualPath:      cleanPath,
		FolderName:       cleanFolderName,
		SHA256:           encRes.sha256,
		MimeType:         mimeType,
		Size:             size,
		EncryptedSize:    encRes.encSize,
		HasThumbnail:     false,
		ThumbnailKey:     "",
		IsE2EE:           true,
		PQKeyFingerprint: recipientPub.Fingerprint(),
	}

	if err := s.withUserNamespaceTx(ctx, userID, func(txRepo fileRepositoryStore) error {
		if err := s.validateRegularFilePath(ctx, txRepo, userID, cleanPath, cleanName); err != nil {
			return err
		}
		err := txRepo.Create(fileModel)
		if err == nil {
			return nil
		}
		if isUniqueConstraintError(err) {
			return s.createWithCollisionSafeName(ctx, txRepo, fileModel)
		}
		return err
	}); err != nil {
		_ = s.storageBackend.Delete(context.Background(), objectKey)
		if errors.Is(err, ErrPathConflict) {
			return nil, err
		}
		return nil, fmt.Errorf("failed to save post-quantum file metadata: %w", err)
	}

	return fileModel, nil
}

func billedFileSize(f models.File) int64 {
	if f.EncryptedSize > f.Size {
		return f.EncryptedSize
	}
	if f.Size > 0 {
		return f.Size
	}
	return 0
}

// ReplaceOrUploadStream encrypts and stores a file stream at fullVirtualDir/filename using
// 0X40V2 envelope AES-256-GCM encryption with the active KeyRing KEK. When CoW versioning is
// enabled and an existing non-E2EE file is present, the existing file record (and its File.ID,
// stars, and shares) is updated in-place while snapshotting its previous object into file_versions.
// When versioning is disabled, the old DB record(s) and encrypted storage object(s) are replaced
// and cleaned up after the new file is persisted.
func (s *FileService) ReplaceOrUploadStream(
	ctx context.Context,
	userID uint,
	fullVirtualDir string,
	filename string,
	size int64,
	src io.ReadSeeker,
) (*models.File, error) {
	cleanName, err := utils.SanitizeFilename(filename)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	cleanPath, err := utils.SanitizePath(fullVirtualDir)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	cleanPath = normalizeDirPath(cleanPath)

	if size < 0 {
		return nil, fmt.Errorf("%w: negative file size", ErrInvalidInput)
	}
	if size > 0 && src == nil {
		return nil, fmt.Errorf("%w: empty upload stream", ErrInvalidInput)
	}

	repo := s.repoFor(ctx)
	if err := s.validateRegularFilePath(ctx, repo, userID, cleanPath, cleanName); err != nil {
		return nil, err
	}
	var existingFiles []models.File
	if pl, ok := repo.(pointLookupFileRepo); ok {
		matches, lookupErr := pl.FindActiveByDirAndName(ctx, userID, cleanPath, cleanName)
		if lookupErr != nil {
			return nil, fmt.Errorf("failed to check existing files at %q: %w", cleanPath, lookupErr)
		}
		for _, entry := range matches {
			if entry.MimeType == "inode/directory" {
				return nil, fmt.Errorf("%w: cannot overwrite directory %q with a file", ErrPathConflict, cleanName)
			}
			existingFiles = append(existingFiles, entry)
		}
		if len(existingFiles) == 0 {
			hasSubtree, subErr := pl.HasActiveSubtree(ctx, userID, joinDirPath(cleanPath, cleanName))
			if subErr != nil {
				return nil, fmt.Errorf("failed to check existing folder at %q: %w", cleanPath, subErr)
			}
			if hasSubtree {
				return nil, fmt.Errorf("%w: cannot overwrite directory %q with a file", ErrPathConflict, cleanName)
			}
		}
	} else {
		entries, lookupErr := repo.FindByUserIDAndPath(userID, cleanPath)
		if lookupErr != nil {
			return nil, fmt.Errorf("failed to check existing files at %q: %w", cleanPath, lookupErr)
		}
		for _, entry := range entries {
			if entry.OriginalName != cleanName {
				continue
			}
			if entry.MimeType == "inode/directory" {
				return nil, fmt.Errorf("%w: cannot overwrite directory %q with a file", ErrPathConflict, cleanName)
			}
			existingFiles = append(existingFiles, entry)
		}
	}

	// Ensure existingFiles[0] is deterministically the most recently updated matching file.
	if len(existingFiles) > 1 {
		sort.SliceStable(existingFiles, func(i, j int) bool {
			if !existingFiles[i].UpdatedAt.Equal(existingFiles[j].UpdatedAt) {
				return existingFiles[i].UpdatedAt.After(existingFiles[j].UpdatedAt)
			}
			return existingFiles[i].CreatedAt.After(existingFiles[j].CreatedAt)
		})
	}

	versionRepo := s.getVersionRepo()
	maxVersions := s.getMaxVersionsPerFile()
	useVersioning := versionRepo != nil && maxVersions > 0 && len(existingFiles) > 0 && !existingFiles[0].IsE2EE && existingFiles[0].ObjectKey != ""

	var reclaimedBytes int64
	if useVersioning {
		// existingFiles[0] is snapshotted into file_versions rather than freed; only extra legacy duplicates are reclaimed.
		for _, dup := range existingFiles[1:] {
			reclaimedBytes += billedFileSize(dup)
		}
	} else {
		for _, old := range existingFiles {
			reclaimedBytes += billedFileSize(old)
		}
	}

	if maxUpload := s.getMaxUploadSize(); maxUpload > 0 && size > maxUpload {
		return nil, fmt.Errorf("%w: max size is %d bytes", ErrFileTooLarge, maxUpload)
	}
	releaseQuota, err := s.reserveUserQuotaBytes(userID, estimatedBilledEncryptedSize(size), reclaimedBytes, false)
	if err != nil {
		return nil, err
	}
	defer releaseQuota()

	var sample []byte
	var plainReader io.Reader
	if size > 0 {
		if _, err := src.Seek(0, io.SeekStart); err != nil {
			return nil, fmt.Errorf("failed to seek upload stream: %w", err)
		}
		sniffSize := int64(512)
		if size < sniffSize {
			sniffSize = size
		}
		sample = make([]byte, sniffSize)
		n, readErr := io.ReadFull(src, sample)
		if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("failed to read upload header: %w", readErr)
		}
		sample = sample[:n]
		if _, err := src.Seek(0, io.SeekStart); err != nil {
			return nil, fmt.Errorf("failed to rewind upload stream: %w", err)
		}
		plainReader = src
	} else {
		plainReader = bytes.NewReader(nil)
	}

	mimeType := utils.DetectSafeMimeType(sample, cleanName, "")

	var exifBuf *cappedBuffer
	if size > 0 && strings.HasPrefix(strings.ToLower(mimeType), "image/") {
		exifBuf = &cappedBuffer{max: exifUploadPeekBytes}
		plainReader = io.TeeReader(plainReader, exifBuf)
	}

	fileID := uuid.New()
	objectKey := fmt.Sprintf("users/%d/%s.enc", userID, fileID.String())
	encRes, err := s.encryptAndPutAdaptive(ctx, objectKey, mimeType, cleanName, size, plainReader)
	if err != nil {
		return nil, err
	}

	exifMeta := parseEXIFIfImage(mimeType, exifBuf.Bytes())

	unlockNS := s.lockUserNamespace(userID)
	defer unlockNS()

	if useVersioning {
		target := existingFiles[0]
		updated, err := s.applyVersionedOverwrite(
			ctx,
			versionRepo,
			&target,
			objectKey,
			encRes.sha256,
			mimeType,
			size,
			encRes.encSize,
			encRes.compressed,
			exifMeta,
			maxVersions,
			false,
		)
		if err != nil {
			return nil, err
		}

		// Clean up any extra legacy duplicate rows beyond the primary file.
		if len(existingFiles) > 1 {
			s.permanentlyDeleteReplacedFiles(context.Background(), existingFiles[1:])
		}
		return updated, nil
	}

	fileModel := &models.File{
		ID:             fileID,
		UserID:         userID,
		Filename:       fileID.String() + filepath.Ext(cleanName),
		OriginalName:   cleanName,
		ObjectKey:      objectKey,
		StorageBackend: s.storageBackend.Name(),
		VirtualPath:    cleanPath,
		FolderName:     "",
		SHA256:         encRes.sha256,
		MimeType:       mimeType,
		Size:           size,
		EncryptedSize:  encRes.encSize,
		IsCompressed:   encRes.compressed,
		HasThumbnail:   false,
		ThumbnailKey:   "",
	}
	applyEXIFToFile(fileModel, exifMeta)

	if err := s.replaceActiveFilesAndCreate(ctx, repo, userID, existingFiles, fileModel); err != nil {
		if isUniqueConstraintError(err) {
			if existing, findErr := repo.FindExistingRegularFile(userID, cleanPath, cleanName); findErr == nil && existing != nil {
				if versionRepo != nil && maxVersions > 0 && !existing.IsE2EE && existing.ObjectKey != "" {
					return s.applyVersionedOverwrite(
						ctx,
						versionRepo,
						existing,
						objectKey,
						encRes.sha256,
						mimeType,
						size,
						encRes.encSize,
						encRes.compressed,
						exifMeta,
						maxVersions,
						false,
					)
				}
				if repErr := s.replaceActiveFilesAndCreate(ctx, repo, userID, []models.File{*existing}, fileModel); repErr == nil {
					s.triggerAsyncThumbnailGeneration(fileModel)
					return fileModel, nil
				}
			}
		}
		s.headerCache.Delete(objectKey)
		_ = s.storageBackend.Delete(context.Background(), objectKey)
		if errors.Is(err, ErrPathConflict) {
			return nil, err
		}
		return nil, fmt.Errorf("failed to save file metadata: %w", err)
	}

	s.triggerAsyncThumbnailGeneration(fileModel)

	return fileModel, nil
}

func collisionSafeCandidate(originalName string, attempt int) string {
	ext := filepath.Ext(originalName)
	stem := strings.TrimSuffix(originalName, ext)
	if stem == "" {
		stem = originalName
		ext = ""
	}
	if attempt == 1 {
		return fmt.Sprintf("%s (copy)%s", stem, ext)
	}
	if attempt <= 16 {
		return fmt.Sprintf("%s (copy %d)%s", stem, attempt, ext)
	}
	return fmt.Sprintf("%s (%s)%s", stem, uuid.NewString()[:8], ext)
}

func (s *FileService) createWithCollisionSafeName(ctx context.Context, repo fileRepositoryStore, fileModel *models.File) error {
	baseName := fileModel.OriginalName
	var lastErr error
	for attempt := 1; attempt <= 20; attempt++ {
		fileModel.OriginalName = collisionSafeCandidate(baseName, attempt)
		if pathErr := s.validateRegularFilePath(ctx, repo, fileModel.UserID, fileModel.VirtualPath, fileModel.OriginalName); pathErr != nil {
			if !errors.Is(pathErr, ErrPathConflict) {
				return pathErr
			}
			lastErr = pathErr
			continue
		}
		err := repo.Create(fileModel)
		if err == nil {
			return nil
		}
		lastErr = err
		if !isUniqueConstraintError(err) {
			return err
		}
	}
	return lastErr
}

// replaceActiveFilesAndCreate atomically validates regular-file path mutual exclusion
// under AcquireUserNamespaceLockTx, removes any replaced existingFiles (along with their
// versions/shares/stars), and inserts fileModel inside a single DB transaction so
// concurrent WebDAV/upload creates can never bypass file-vs-folder mutual exclusion
// or race against idx_files_user_vpath_name_active.
func (s *FileService) replaceActiveFilesAndCreate(
	ctx context.Context,
	repo fileRepositoryStore,
	userID uint,
	existingFiles []models.File,
	fileModel *models.File,
) error {
	if prov, ok := s.fileRepo.(gormDBProvider); ok && prov != nil && prov.DB() != nil {
		db := prov.DB()
		if ctx != nil {
			db = db.WithContext(ctx)
		}
		ids := make([]uuid.UUID, 0, len(existingFiles))
		for _, f := range existingFiles {
			ids = append(ids, f.ID)
		}
		var replacedKeys []string
		err := db.Transaction(func(tx *gorm.DB) error {
			if err := repositories.AcquireUserNamespaceLockTx(tx, userID); err != nil {
				return err
			}
			txRepo := repositories.NewFileRepository(tx)
			if err := s.validateRegularFilePath(ctx, txRepo, userID, fileModel.VirtualPath, fileModel.OriginalName); err != nil {
				return err
			}
			if len(ids) > 0 {
				_, keys, delErr := txRepo.DeletePermanentlyWithVersions(ctx, userID, ids)
				if delErr != nil {
					return delErr
				}
				replacedKeys = keys
			}
			return txRepo.Create(fileModel)
		})
		if err != nil {
			return err
		}
		if len(replacedKeys) > 0 {
			s.deleteStorageKeys(context.Background(), replacedKeys)
		}
		return nil
	}

	if err := s.validateRegularFilePath(ctx, repo, userID, fileModel.VirtualPath, fileModel.OriginalName); err != nil {
		return err
	}
	if err := repo.Create(fileModel); err != nil {
		return err
	}
	if len(existingFiles) > 0 {
		s.permanentlyDeleteReplacedFiles(context.Background(), existingFiles)
	}
	return nil
}

// applyPreconditionedVersionedOverwrite performs the same atomic CoW versioned overwrite as
// applyVersionedOverwrite while verifying precond against the locked current DB row inside the
// transaction (FOR UPDATE on PostgreSQL), rolling back and cleaning up newObjectKey with
// ErrPreconditionFailed if the file changed concurrently.
func (s *FileService) applyPreconditionedVersionedOverwrite(
	ctx context.Context,
	versionRepo fileVersionStore,
	existing *models.File,
	newObjectKey string,
	newSHA256 string,
	newMimeType string,
	newSize int64,
	newEncSize int64,
	newCompressed bool,
	exifMeta *exif.Metadata,
	maxVersions int,
	syncThumb bool,
	precond FilePrecondition,
) (*models.File, error) {
	unlock := s.lockFileVersion(existing.ID)
	defer unlock()

	var (
		updated     *models.File
		deduped     bool
		prunedToDel []models.FileVersion
	)

	runOverwrite := func(tx *gorm.DB, activeFileRepo fileRepositoryStore, activeVerRepo fileVersionStore) error {
		current, err := loadFileForVersionUpdate(tx, activeFileRepo, existing.ID)
		if err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrPreconditionFailed
			}
			return fmt.Errorf("failed to reload file for versioned overwrite: %w", err)
		}
		if err := precond.Check(current); err != nil {
			return err
		}

		if current.SHA256 == newSHA256 && current.Size == newSize {
			current.UpdatedAt = time.Now().UTC()
			if err := activeFileRepo.Update(current); err != nil {
				return fmt.Errorf("failed to update file timestamp: %w", err)
			}
			updated = current
			deduped = true
			return nil
		}

		nextVer, err := activeVerRepo.NextVersionNumber(current.ID)
		if err != nil {
			return fmt.Errorf("failed to allocate next file version number: %w", err)
		}

		snapshot := &models.FileVersion{
			ID:             uuid.New(),
			FileID:         current.ID,
			UserID:         current.UserID,
			VersionNumber:  nextVer,
			ObjectKey:      current.ObjectKey,
			StorageBackend: current.StorageBackend,
			SHA256:         current.SHA256,
			MimeType:       current.MimeType,
			Size:           current.Size,
			EncryptedSize:  current.EncryptedSize,
			IsCompressed:   current.IsCompressed,
			ThumbnailKey:   current.ThumbnailKey,
			CreatedAt:      time.Now().UTC(),
		}
		if err := activeVerRepo.Create(snapshot); err != nil {
			return fmt.Errorf("failed to snapshot previous file version: %w", err)
		}

		prevFile := *current
		current.ObjectKey = newObjectKey
		current.StorageBackend = s.storageBackend.Name()
		current.SHA256 = newSHA256
		current.MimeType = newMimeType
		current.Size = newSize
		current.EncryptedSize = newEncSize
		current.IsCompressed = newCompressed
		current.HasThumbnail = false
		current.ThumbnailKey = ""
		current.UpdatedAt = time.Now().UTC()
		applyEXIFToFile(current, exifMeta)

		if err := activeFileRepo.Update(current); err != nil {
			*current = prevFile
			if tx == nil {
				_ = activeVerRepo.Delete(snapshot.ID)
			}
			return fmt.Errorf("failed to update file metadata for new version: %w", err)
		}

		if maxVersions > 0 {
			pruned, pruneErr := activeVerRepo.PruneOldest(current.ID, maxVersions)
			if pruneErr != nil {
				log.Printf("Warning: failed to prune old versions for file %s: %v", current.ID, pruneErr)
			} else if len(pruned) > 0 {
				prunedToDel = pruned
			}
		}

		updated = current
		return nil
	}

	var txErr error
	if db := s.versionGormDB(versionRepo); db != nil {
		if ctx != nil {
			db = db.WithContext(ctx)
		}
		txErr = db.Transaction(func(tx *gorm.DB) error {
			if err := repositories.AcquireUserNamespaceLockTx(tx, existing.UserID); err != nil {
				return err
			}
			return runOverwrite(tx, repositories.NewFileRepository(tx), repositories.NewFileVersionRepository(tx))
		})
	} else {
		txErr = runOverwrite(nil, s.repoFor(ctx), versionRepo)
	}

	if txErr != nil {
		s.headerCache.Delete(newObjectKey)
		_ = s.storageBackend.Delete(context.Background(), newObjectKey)
		return nil, txErr
	}

	if deduped {
		s.headerCache.Delete(newObjectKey)
		_ = s.storageBackend.Delete(context.Background(), newObjectKey)
		*existing = *updated
		return existing, nil
	}

	if len(prunedToDel) > 0 {
		s.deleteVersionPhysicalObjects(context.Background(), prunedToDel)
	}

	*existing = *updated
	if syncThumb {
		s.triggerThumbnailGeneration(ctx, existing)
	} else {
		s.triggerAsyncThumbnailGeneration(existing)
	}

	return existing, nil
}

// replaceActiveFileWithPrecondition atomically reloads existing inside a lock + DB transaction,
// checks precond (returning ErrPreconditionFailed on mismatch), deletes existing with versions,
// and inserts fileModel, cleaning up replaced physical objects only after commit.
func (s *FileService) replaceActiveFileWithPrecondition(
	ctx context.Context,
	repo fileRepositoryStore,
	userID uint,
	existing *models.File,
	fileModel *models.File,
	precond FilePrecondition,
) error {
	unlock := s.lockFileVersion(existing.ID)
	defer unlock()

	if prov, ok := s.fileRepo.(gormDBProvider); ok && prov != nil && prov.DB() != nil {
		db := prov.DB()
		if ctx != nil {
			db = db.WithContext(ctx)
		}
		var replacedKeys []string
		err := db.Transaction(func(tx *gorm.DB) error {
			if err := repositories.AcquireUserNamespaceLockTx(tx, userID); err != nil {
				return err
			}
			txRepo := repositories.NewFileRepository(tx)
			current, lookupErr := loadFileForVersionUpdate(tx, txRepo, existing.ID)
			if lookupErr != nil {
				if errors.Is(lookupErr, gorm.ErrRecordNotFound) {
					return ErrPreconditionFailed
				}
				return lookupErr
			}
			if err := precond.Check(current); err != nil {
				return err
			}
			if err := s.validateRegularFilePath(ctx, txRepo, userID, fileModel.VirtualPath, fileModel.OriginalName); err != nil {
				return err
			}
			_, keys, delErr := txRepo.DeletePermanentlyWithVersions(ctx, userID, []uuid.UUID{current.ID})
			if delErr != nil {
				return delErr
			}
			replacedKeys = keys
			return txRepo.Create(fileModel)
		})
		if err != nil {
			return err
		}
		if len(replacedKeys) > 0 {
			s.deleteStorageKeys(context.Background(), replacedKeys)
		}
		return nil
	}

	current, lookupErr := repo.FindByID(existing.ID)
	if lookupErr != nil {
		if errors.Is(lookupErr, gorm.ErrRecordNotFound) {
			return ErrPreconditionFailed
		}
		return lookupErr
	}
	if err := precond.Check(current); err != nil {
		return err
	}
	return s.replaceActiveFilesAndCreate(ctx, repo, userID, []models.File{*current}, fileModel)
}

func (s *FileService) permanentlyDeleteReplacedFiles(ctx context.Context, files []models.File) {
	if len(files) == 0 {
		return
	}
	repo := s.repoFor(ctx)
	if atomicRepo, ok := repo.(atomicPermanentDeleter); ok {
		byUser := make(map[uint][]uuid.UUID)
		for _, f := range files {
			byUser[f.UserID] = append(byUser[f.UserID], f.ID)
		}
		for uid, ids := range byUser {
			_, keys, err := atomicRepo.DeletePermanentlyWithVersions(ctx, uid, ids)
			if err != nil {
				log.Printf("Warning: failed to atomically remove replaced file records for user %d: %v", uid, err)
				continue
			}
			s.deleteStorageKeys(ctx, keys)
		}
		return
	}

	versionRepo := s.versionRepoFor(ctx)
	replaced := make([]models.File, 0, len(files))
	var replacedVersions []models.FileVersion
	for _, oldFile := range files {
		var versions []models.FileVersion
		if versionRepo != nil {
			if vers, err := versionRepo.FindByFileID(oldFile.ID); err == nil {
				versions = vers
			}
		}
		if err := repo.DeletePermanently(oldFile.ID); err != nil {
			log.Printf("Warning: failed to remove replaced file record %s: %v", oldFile.ID, err)
			continue
		}
		replaced = append(replaced, oldFile)
		replacedVersions = append(replacedVersions, versions...)
	}
	if len(replaced) > 0 {
		s.deletePhysicalObjects(ctx, replaced)
	}
	if len(replacedVersions) > 0 {
		s.deleteVersionPhysicalObjects(ctx, replacedVersions)
	}
}

func (s *FileService) UploadFile(ctx context.Context, userID uint, fileHeader *multipart.FileHeader) (*models.File, error) {
	return s.UploadFileWithPath(ctx, userID, fileHeader, "/", "")
}

func (s *FileService) UploadFileWithPath(ctx context.Context, userID uint, fileHeader *multipart.FileHeader, virtualPath, folderName string) (*models.File, error) {
	return s.UploadFileWithPathAndPrecondition(ctx, userID, fileHeader, virtualPath, folderName, FilePrecondition{})
}

// UploadFileWithPathAndPrecondition uploads a multipart file while enforcing optional HTTP
// optimistic-concurrency preconditions (If-Match, X-Expected-SHA256, If-None-Match: *).
func (s *FileService) UploadFileWithPathAndPrecondition(
	ctx context.Context,
	userID uint,
	fileHeader *multipart.FileHeader,
	virtualPath, folderName string,
	precond FilePrecondition,
) (*models.File, error) {
	if fileHeader == nil {
		return nil, fmt.Errorf("%w: file is required", ErrInvalidInput)
	}
	file, err := fileHeader.Open()
	if err != nil {
		return nil, fmt.Errorf("failed to open uploaded file: %w", err)
	}
	defer file.Close()

	return s.StoreFromReaderWithPrecondition(
		ctx,
		userID,
		fileHeader.Filename,
		virtualPath,
		folderName,
		fileHeader.Size,
		fileHeader.Header.Get("Content-Type"),
		file,
		precond,
	)
}

// UploadDropBoxFileWithPath stores a file uploaded through an anonymous Drop-Box with
// CreateVersionOnOverwrite explicitly disabled so anonymous uploaders can never overwrite
// or replace an owner's existing file.
func (s *FileService) UploadDropBoxFileWithPath(ctx context.Context, userID uint, fileHeader *multipart.FileHeader, virtualPath, folderName string) (*models.File, error) {
	if fileHeader == nil {
		return nil, fmt.Errorf("%w: file is required", ErrInvalidInput)
	}
	file, err := fileHeader.Open()
	if err != nil {
		return nil, fmt.Errorf("failed to open uploaded file: %w", err)
	}
	defer file.Close()

	return s.storeFromReaderWithOptions(
		ctx,
		userID,
		fileHeader.Filename,
		virtualPath,
		folderName,
		fileHeader.Size,
		fileHeader.Header.Get("Content-Type"),
		file,
		StoreOptions{CreateVersionOnOverwrite: false},
	)
}

// UploadPQFileWithPath encrypts an uploaded multipart file to an offline hybrid post-quantum
// public key (X25519 + ML-KEM-768) without overwriting existing files or generating thumbnails.
func (s *FileService) UploadPQFileWithPath(ctx context.Context, userID uint, fileHeader *multipart.FileHeader, virtualPath, folderName string, recipientPub *crypto.HybridPublicKey) (*models.File, error) {
	if fileHeader == nil {
		return nil, fmt.Errorf("%w: file is required", ErrInvalidInput)
	}
	file, err := fileHeader.Open()
	if err != nil {
		return nil, fmt.Errorf("failed to open uploaded file: %w", err)
	}
	defer file.Close()

	return s.StorePQFromReader(
		ctx,
		userID,
		fileHeader.Filename,
		virtualPath,
		folderName,
		fileHeader.Size,
		fileHeader.Header.Get("Content-Type"),
		file,
		recipientPub,
	)
}

// DeduplicateUploadBySHA256 checks whether userID already owns a non-deleted, non-E2EE
// regular file matching sha256Hex and size. When found, it performs a fast server-side
// CoW encrypted stream copy under a brand-new ObjectKey (preserving unique per-object
// 0X40V2 header & chunk AADs) and returns (file, true, nil), allowing callers to skip
// all client chunk transfers.
func (s *FileService) DeduplicateUploadBySHA256(
	ctx context.Context,
	userID uint,
	sha256Hex string,
	size int64,
	originalName string,
	mimeType string,
	virtualPath string,
	folderName string,
) (*models.File, bool, error) {
	return s.DeduplicateUploadBySHA256WithOptions(
		ctx,
		userID,
		sha256Hex,
		size,
		originalName,
		mimeType,
		virtualPath,
		folderName,
		StoreOptions{CreateVersionOnOverwrite: true},
	)
}

// DeduplicateUploadBySHA256WithOptions is the configurable counterpart of DeduplicateUploadBySHA256,
// allowing UploadService to atomically reserve quota under its init lock, release the lock,
// and run server-side CoW stream copy without double-reserving quota (P1-12).
func (s *FileService) DeduplicateUploadBySHA256WithOptions(
	ctx context.Context,
	userID uint,
	sha256Hex string,
	size int64,
	originalName string,
	mimeType string,
	virtualPath string,
	folderName string,
	opts StoreOptions,
) (*models.File, bool, error) {
	cleanSHA := strings.ToLower(strings.TrimSpace(sha256Hex))
	if cleanSHA == "" || size <= 0 || len(cleanSHA) != 64 {
		return nil, false, nil
	}
	if _, err := hex.DecodeString(cleanSHA); err != nil {
		return nil, false, nil
	}

	cleanName, err := utils.SanitizeFilename(originalName)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	cleanPath, err := utils.SanitizePath(virtualPath)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	cleanPath = normalizeDirPath(cleanPath)

	repo := s.repoFor(ctx)
	if err := s.validateRegularFilePath(ctx, repo, userID, cleanPath, cleanName); err != nil {
		return nil, false, err
	}
	if !opts.Precondition.IsZero() {
		if err := s.checkUploadPreconditionSanitized(ctx, repo, userID, cleanPath, cleanName, opts.Precondition); err != nil {
			return nil, false, err
		}
	}

	if !opts.SkipQuotaReservation {
		if err := s.CheckUploadQuota(userID, size); err != nil {
			return nil, false, err
		}
	}

	existing, err := repo.FindExactMatchBySHA256AndSize(userID, cleanSHA, size)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("failed to check deduplication match: %w", err)
	}
	if existing == nil || existing.IsE2EE || existing.ObjectKey == "" || existing.Size != size {
		return nil, false, nil
	}

	if _, statErr := s.storageBackend.Stat(ctx, existing.ObjectKey); statErr != nil {
		if errors.Is(statErr, storage.ErrNotFound) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("failed to verify deduplication source object: %w", statErr)
	}

	// Track any pre-existing file at the destination path so rollback never deletes it (SEC-68).
	preExisting, _ := repo.FindExistingRegularFile(userID, cleanPath, cleanName)

	effectiveMime := strings.TrimSpace(mimeType)
	if effectiveMime == "" {
		effectiveMime = existing.MimeType
	}

	copyCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	pr, pw := io.Pipe()
	streamErrCh := make(chan error, 1)
	go func() {
		streamErr := s.StreamFile(copyCtx, existing, nil, pw)
		_ = pw.CloseWithError(streamErr)
		streamErrCh <- streamErr
	}()

	copied, storeErr := s.storeFromReaderWithOptions(
		copyCtx,
		userID,
		cleanName,
		cleanPath,
		folderName,
		size,
		effectiveMime,
		pr,
		opts,
	)
	_ = pr.Close()
	cancel()
	streamErr := <-streamErrCh

	if storeErr != nil {
		return nil, false, storeErr
	}
	isNewlyCreated := copied.ID != existing.ID && (preExisting == nil || copied.ID != preExisting.ID)
	if streamErr != nil {
		if isNewlyCreated {
			_ = s.fileRepo.DeletePermanently(copied.ID)
			s.deletePhysicalObjects(context.Background(), []models.File{*copied})
		}
		return nil, false, fmt.Errorf("failed to stream deduplication source %s: %w", existing.ID, streamErr)
	}

	if copied.SHA256 != cleanSHA {
		if isNewlyCreated {
			_ = s.fileRepo.DeletePermanently(copied.ID)
			s.deletePhysicalObjects(context.Background(), []models.File{*copied})
		}
		return nil, false, nil
	}

	return copied, true, nil
}
