package services

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

var (
	ErrFileNotFound      = errors.New("file not found")
	ErrAccessDenied      = errors.New("access denied")
	ErrFileTooLarge      = errors.New("file exceeds maximum upload size")
	ErrQuotaExceeded     = errors.New("storage quota exceeded")
	ErrFolderExists      = errors.New("folder already exists")
	ErrFolderNotFound    = errors.New("folder not found")
	ErrInvalidInput      = errors.New("invalid input")
	ErrThumbnailNotFound = errors.New("thumbnail not found")
)

const (
	syncThumbnailSizeThreshold = 5 * 1024 * 1024 // <= 5 MiB generated inline with short timeout
)

// Compile-time check that FileService implements FileAdminProvider.
var _ FileAdminProvider = (*FileService)(nil)

type FileService struct {
	fileRepo          *repositories.FileRepository
	starredRepo       *repositories.StarredFileRepository
	starredFolderRepo *repositories.StarredFolderRepository
	storageBackend    storage.Backend
	kek               []byte
	quotaProvider     QuotaProvider
	thumbnailService  *ThumbnailService
}

func NewFileService(
	fileRepo *repositories.FileRepository,
	starredRepo *repositories.StarredFileRepository,
	starredFolderRepo *repositories.StarredFolderRepository,
	storageBackend storage.Backend,
	kek []byte,
	quotaProvider QuotaProvider,
	thumbnailService *ThumbnailService,
) (*FileService, error) {
	if storageBackend == nil {
		return nil, errors.New("file service: storage backend is nil")
	}
	if len(kek) != 32 {
		return nil, fmt.Errorf("file service: encryption key must be exactly 32 bytes, got %d", len(kek))
	}
	keyCopy := make([]byte, len(kek))
	copy(keyCopy, kek)

	return &FileService{
		fileRepo:          fileRepo,
		starredRepo:       starredRepo,
		starredFolderRepo: starredFolderRepo,
		storageBackend:    storageBackend,
		kek:               keyCopy,
		quotaProvider:     quotaProvider,
		thumbnailService:  thumbnailService,
	}, nil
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

func joinDirPath(parentPath, folderName string) string {
	parentPath = normalizeDirPath(parentPath)
	return parentPath + strings.Trim(folderName, "/") + "/"
}

func splitFolderPath(inputPath string) (parentPath, folderName, folderPrefix string, err error) {
	cleaned, err := utils.SanitizePath(inputPath)
	if err != nil {
		return "", "", "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if cleaned == "/" {
		return "", "", "", fmt.Errorf("%w: root folder cannot be targeted", ErrInvalidInput)
	}

	trimmed := strings.TrimSuffix(cleaned, "/")
	lastSlash := strings.LastIndex(trimmed, "/")
	if lastSlash < 0 {
		return "", "", "", fmt.Errorf("%w: invalid folder path", ErrInvalidInput)
	}

	parentPath = trimmed[:lastSlash+1]
	folderName = trimmed[lastSlash+1:]
	if folderName == "" {
		return "", "", "", fmt.Errorf("%w: invalid folder name", ErrInvalidInput)
	}

	return normalizeDirPath(parentPath), folderName, normalizeDirPath(cleaned), nil
}

func (s *FileService) getUserStorageLimit(userID uint) int64 {
	if s.quotaProvider == nil {
		return 0
	}
	return s.quotaProvider.GetUserStorageLimit(userID)
}

func (s *FileService) getMaxUploadSize() int64 {
	if s.quotaProvider == nil {
		return 0
	}
	return s.quotaProvider.GetMaxUploadSize()
}

// GetMaxUploadSize returns the configured global maximum upload size in bytes (0 means unlimited).
func (s *FileService) GetMaxUploadSize() int64 {
	return s.getMaxUploadSize()
}

// StorageBackend returns the underlying object storage backend.
func (s *FileService) StorageBackend() storage.Backend {
	return s.storageBackend
}

// CheckUploadQuota validates that a file of size bytes fits within max upload size and user quota.
func (s *FileService) CheckUploadQuota(userID uint, size int64) error {
	if size < 0 {
		return fmt.Errorf("%w: negative file size", ErrInvalidInput)
	}
	if maxUpload := s.getMaxUploadSize(); maxUpload > 0 && size > maxUpload {
		return fmt.Errorf("%w: max size is %d bytes", ErrFileTooLarge, maxUpload)
	}
	if limit := s.getUserStorageLimit(userID); limit > 0 {
		stats, err := s.fileRepo.GetStorageStats(userID)
		if err != nil {
			return fmt.Errorf("failed to check storage quota: %w", err)
		}
		if stats.TotalUsed+stats.TrashSize+size > limit {
			return ErrQuotaExceeded
		}
	}
	return nil
}

// StoreFromReader validates inputs and quota, sniffs a safe MIME type, streams encryption
// into storage.Backend using v2 envelope AES-256-GCM, persists metadata, and triggers thumbnails.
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

	if err := s.CheckUploadQuota(userID, size); err != nil {
		return nil, err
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

	fileID := uuid.New()
	objectKey := fmt.Sprintf("users/%d/%s.enc", userID, fileID.String())
	expectedEncSize := crypto.EncryptedSize(size, crypto.DefaultChunkSize)

	pr, pw := io.Pipe()
	type encryptResult struct {
		encSize int64
		sha256  string
		err     error
	}
	resCh := make(chan encryptResult, 1)
	go func() {
		encSize, shaHex, encErr := crypto.EncryptStream(s.kek, objectKey, size, plainReader, pw)
		_ = pw.CloseWithError(encErr)
		resCh <- encryptResult{encSize: encSize, sha256: shaHex, err: encErr}
	}()

	putErr := s.storageBackend.Put(ctx, objectKey, pr, expectedEncSize)
	_ = pr.Close()
	encRes := <-resCh

	if putErr != nil {
		_ = s.storageBackend.Delete(context.Background(), objectKey)
		return nil, fmt.Errorf("failed to store encrypted file: %w", putErr)
	}
	if encRes.err != nil {
		_ = s.storageBackend.Delete(context.Background(), objectKey)
		return nil, fmt.Errorf("failed to encrypt file: %w", encRes.err)
	}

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
		HasThumbnail:   false,
		ThumbnailKey:   "",
	}

	if err := s.fileRepo.Create(fileModel); err != nil {
		_ = s.storageBackend.Delete(context.Background(), objectKey)
		return nil, fmt.Errorf("failed to save file metadata: %w", err)
	}

	s.triggerThumbnailGeneration(ctx, fileModel)

	return fileModel, nil
}

func (s *FileService) triggerThumbnailGeneration(ctx context.Context, file *models.File) {
	if s.thumbnailService == nil || file == nil || !s.thumbnailService.IsSupportedImageMime(file.MimeType) || file.Size <= 0 {
		return
	}

	if file.Size <= syncThumbnailSizeThreshold {
		thumbCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		thumbKey, err := s.thumbnailService.GenerateForFile(thumbCtx, file)
		if err != nil {
			log.Printf("Warning: thumbnail generation failed for file %s: %v", file.ID, err)
			return
		}
		if err := s.fileRepo.UpdateThumbnail(file.ID, thumbKey); err != nil {
			log.Printf("Warning: failed to persist thumbnail metadata for file %s: %v", file.ID, err)
			return
		}
		file.HasThumbnail = true
		file.ThumbnailKey = thumbKey
		return
	}

	fileCopy := *file
	go func() {
		bgCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		thumbKey, err := s.thumbnailService.GenerateForFile(bgCtx, &fileCopy)
		if err != nil {
			log.Printf("Warning: async thumbnail generation failed for file %s: %v", fileCopy.ID, err)
			return
		}
		if err := s.fileRepo.UpdateThumbnail(fileCopy.ID, thumbKey); err != nil {
			log.Printf("Warning: failed to persist async thumbnail metadata for file %s: %v", fileCopy.ID, err)
		}
	}()
}

func (s *FileService) triggerAsyncThumbnailGeneration(file *models.File) {
	if s.thumbnailService == nil || file == nil || !s.thumbnailService.IsSupportedImageMime(file.MimeType) || file.Size <= 0 {
		return
	}
	fileCopy := *file
	go func() {
		bgCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		thumbKey, err := s.thumbnailService.GenerateForFile(bgCtx, &fileCopy)
		if err != nil {
			log.Printf("Warning: async thumbnail generation failed for file %s: %v", fileCopy.ID, err)
			return
		}
		if err := s.fileRepo.UpdateThumbnail(fileCopy.ID, thumbKey); err != nil {
			log.Printf("Warning: failed to persist async thumbnail metadata for file %s: %v", fileCopy.ID, err)
		}
	}()
}

// FindByFullPath resolves a virtual path (e.g. "/", "/Docs", "/Docs/report.pdf") to its
// file or folder record. For "/", it returns (nil, true, nil).
func (s *FileService) FindByFullPath(userID uint, fullPath string) (*models.File, bool, error) {
	cleaned, err := utils.SanitizePath(fullPath)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if cleaned == "/" {
		return nil, true, nil
	}

	parentDir, baseName := path.Split(cleaned)
	if baseName == "" {
		return nil, false, fmt.Errorf("%w: invalid path", ErrInvalidInput)
	}

	entries, err := s.fileRepo.FindByUserIDAndPath(userID, normalizeDirPath(parentDir))
	if err != nil {
		return nil, false, fmt.Errorf("failed to lookup path %q: %w", cleaned, err)
	}

	var matchedFile *models.File
	for i := range entries {
		if entries[i].OriginalName != baseName {
			continue
		}
		if entries[i].MimeType == "inode/directory" {
			cp := entries[i]
			return &cp, true, nil
		}
		if matchedFile == nil || entries[i].UpdatedAt.After(matchedFile.UpdatedAt) {
			cp := entries[i]
			matchedFile = &cp
		}
	}
	if matchedFile != nil {
		return matchedFile, false, nil
	}
	return nil, false, ErrFileNotFound
}

// MoveFolder moves an explicit or implicit virtual folder and all of its descendants to newParentPath.
func (s *FileService) MoveFolder(userID uint, folderPath, newParentPath string) (string, error) {
	oldParent, folderName, oldPrefix, err := splitFolderPath(folderPath)
	if err != nil {
		return "", err
	}

	cleanNewParent, err := utils.SanitizePath(newParentPath)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	cleanNewParent = normalizeDirPath(cleanNewParent)

	newPrefix := joinDirPath(cleanNewParent, folderName)
	if oldParent == cleanNewParent {
		return newPrefix, nil
	}
	if strings.HasPrefix(cleanNewParent, oldPrefix) {
		return "", fmt.Errorf("%w: cannot move a folder into itself", ErrInvalidInput)
	}

	exists, err := s.fileRepo.FolderExists(userID, oldParent, folderName, oldPrefix)
	if err != nil {
		return "", fmt.Errorf("failed to check source folder existence: %w", err)
	}
	if !exists {
		return "", ErrFolderNotFound
	}

	targetExists, err := s.fileRepo.FolderExists(userID, cleanNewParent, folderName, newPrefix)
	if err != nil {
		return "", fmt.Errorf("failed to check target folder collision: %w", err)
	}
	if targetExists {
		return "", ErrFolderExists
	}

	if err := s.fileRepo.MoveFolderPaths(userID, oldPrefix, newPrefix, oldParent, cleanNewParent, folderName); err != nil {
		return "", fmt.Errorf("failed to move folder: %w", err)
	}

	return newPrefix, nil
}

// ReplaceOrUploadStream encrypts and stores a file stream at fullVirtualDir/filename using
// 0X40V2 envelope AES-256-GCM encryption. If a regular file with the exact same name already
// exists in fullVirtualDir, its storage quota contribution is credited during quota checks
// and the old DB record and encrypted storage object(s) are cleaned up after the new version
// is persisted.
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

	if maxUpload := s.getMaxUploadSize(); maxUpload > 0 && size > maxUpload {
		return nil, fmt.Errorf("%w: max size is %d bytes", ErrFileTooLarge, maxUpload)
	}

	entries, err := s.fileRepo.FindByUserIDAndPath(userID, cleanPath)
	if err != nil {
		return nil, fmt.Errorf("failed to check existing files at %q: %w", cleanPath, err)
	}

	var existingFiles []models.File
	var reclaimedBytes int64
	for _, entry := range entries {
		if entry.OriginalName != cleanName {
			continue
		}
		if entry.MimeType == "inode/directory" {
			return nil, fmt.Errorf("%w: cannot overwrite directory %q with a file", ErrInvalidInput, cleanName)
		}
		existingFiles = append(existingFiles, entry)
		reclaimedBytes += entry.Size
	}

	if limit := s.getUserStorageLimit(userID); limit > 0 {
		stats, err := s.fileRepo.GetStorageStats(userID)
		if err != nil {
			return nil, fmt.Errorf("failed to check storage quota: %w", err)
		}
		netUsed := stats.TotalUsed + stats.TrashSize - reclaimedBytes
		if netUsed < 0 {
			netUsed = 0
		}
		if netUsed+size > limit {
			return nil, ErrQuotaExceeded
		}
	}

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

	fileID := uuid.New()
	objectKey := fmt.Sprintf("users/%d/%s.enc", userID, fileID.String())
	expectedEncSize := crypto.EncryptedSize(size, crypto.DefaultChunkSize)

	pr, pw := io.Pipe()
	type encryptResult struct {
		encSize int64
		sha256  string
		err     error
	}
	resCh := make(chan encryptResult, 1)
	go func() {
		encSize, shaHex, encErr := crypto.EncryptStream(s.kek, objectKey, size, plainReader, pw)
		_ = pw.CloseWithError(encErr)
		resCh <- encryptResult{encSize: encSize, sha256: shaHex, err: encErr}
	}()

	putErr := s.storageBackend.Put(ctx, objectKey, pr, expectedEncSize)
	_ = pr.Close()
	encRes := <-resCh

	if putErr != nil {
		_ = s.storageBackend.Delete(context.Background(), objectKey)
		return nil, fmt.Errorf("failed to store encrypted file: %w", putErr)
	}
	if encRes.err != nil {
		_ = s.storageBackend.Delete(context.Background(), objectKey)
		return nil, fmt.Errorf("failed to encrypt file: %w", encRes.err)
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
		HasThumbnail:   false,
		ThumbnailKey:   "",
	}

	if err := s.fileRepo.Create(fileModel); err != nil {
		_ = s.storageBackend.Delete(context.Background(), objectKey)
		return nil, fmt.Errorf("failed to save file metadata: %w", err)
	}

	if len(existingFiles) > 0 {
		replaced := make([]models.File, 0, len(existingFiles))
		for _, oldFile := range existingFiles {
			if err := s.fileRepo.DeletePermanently(oldFile.ID); err != nil {
				log.Printf("Warning: failed to remove replaced file record %s: %v", oldFile.ID, err)
				continue
			}
			replaced = append(replaced, oldFile)
		}
		if len(replaced) > 0 {
			s.deletePhysicalObjects(context.Background(), replaced)
		}
	}

	s.triggerAsyncThumbnailGeneration(fileModel)

	return fileModel, nil
}

func (s *FileService) UploadFile(ctx context.Context, userID uint, fileHeader *multipart.FileHeader) (*models.File, error) {
	return s.UploadFileWithPath(ctx, userID, fileHeader, "/", "")
}

func (s *FileService) UploadFileWithPath(ctx context.Context, userID uint, fileHeader *multipart.FileHeader, virtualPath, folderName string) (*models.File, error) {
	if fileHeader == nil {
		return nil, fmt.Errorf("%w: file is required", ErrInvalidInput)
	}
	file, err := fileHeader.Open()
	if err != nil {
		return nil, fmt.Errorf("failed to open uploaded file: %w", err)
	}
	defer file.Close()

	return s.StoreFromReader(
		ctx,
		userID,
		fileHeader.Filename,
		virtualPath,
		folderName,
		fileHeader.Size,
		fileHeader.Header.Get("Content-Type"),
		file,
	)
}

// CreateFolder creates a DB-only folder marker without touching physical/object storage.
func (s *FileService) CreateFolder(userID uint, virtualPath, folderName string) (*models.File, error) {
	cleanPath, err := utils.SanitizePath(virtualPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	cleanPath = normalizeDirPath(cleanPath)

	cleanName, err := utils.SanitizeFilename(folderName)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	folderPrefix := joinDirPath(cleanPath, cleanName)
	if _, err := utils.SanitizePath(folderPrefix); err != nil {
		return nil, fmt.Errorf("%w: invalid folder name characters", ErrInvalidInput)
	}
	exists, err := s.fileRepo.FolderExists(userID, cleanPath, cleanName, folderPrefix)
	if err != nil {
		return nil, fmt.Errorf("failed to check existing folder: %w", err)
	}
	if exists {
		return nil, ErrFolderExists
	}

	fileID := uuid.New()
	fileModel := &models.File{
		ID:             fileID,
		UserID:         userID,
		Filename:       fileID.String(),
		OriginalName:   cleanName,
		ObjectKey:      "",
		StorageBackend: s.storageBackend.Name(),
		VirtualPath:    cleanPath,
		FolderName:     cleanName,
		SHA256:         "",
		MimeType:       "inode/directory",
		Size:           0,
		EncryptedSize:  0,
	}

	if err := s.fileRepo.Create(fileModel); err != nil {
		return nil, fmt.Errorf("failed to create folder record: %w", err)
	}

	return fileModel, nil
}

func (s *FileService) GetFile(fileID uuid.UUID, userID uint) (*models.File, error) {
	file, err := s.fileRepo.FindByID(fileID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrFileNotFound
		}
		return nil, fmt.Errorf("failed to lookup file: %w", err)
	}

	if file.UserID != userID {
		return nil, ErrAccessDenied
	}

	return file, nil
}

// StreamFile streams decrypted plaintext for either a full object (byteRange == nil)
// or an inclusive plaintext byte range (HTTP 206 Partial Content) across Local and S3 backends.
func (s *FileService) StreamFile(ctx context.Context, file *models.File, byteRange *utils.ByteRange, dst io.Writer) error {
	if file == nil || file.MimeType == "inode/directory" || file.ObjectKey == "" {
		return fmt.Errorf("%w: cannot stream directory or empty object key", ErrInvalidInput)
	}

	if byteRange == nil {
		rc, _, err := s.storageBackend.Get(ctx, file.ObjectKey)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				return ErrFileNotFound
			}
			return fmt.Errorf("failed to open encrypted object: %w", err)
		}
		defer rc.Close()

		if err := crypto.DecryptStream(s.kek, file.ObjectKey, rc, dst); err != nil {
			return fmt.Errorf("failed to decrypt file stream: %w", err)
		}
		return nil
	}

	if byteRange.Start < 0 || byteRange.End < byteRange.Start || byteRange.End >= file.Size {
		return fmt.Errorf("%w: byte range %d-%d out of bounds for size %d", ErrInvalidInput, byteRange.Start, byteRange.End, file.Size)
	}

	headerRC, err := s.storageBackend.GetRange(ctx, file.ObjectKey, 0, crypto.HeaderSize)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return ErrFileNotFound
		}
		return fmt.Errorf("failed to read encrypted header: %w", err)
	}
	headerBytes := make([]byte, crypto.HeaderSize)
	_, readErr := io.ReadFull(headerRC, headerBytes)
	_ = headerRC.Close()
	if readErr != nil {
		return fmt.Errorf("failed to read full encrypted header: %w", readErr)
	}

	var extHeaderBytes []byte
	if flags := binary.BigEndian.Uint16(headerBytes[14:16]); flags&crypto.FlagExtHeader != 0 {
		if extLen := binary.BigEndian.Uint32(headerBytes[100:104]); extLen > 0 && extLen <= crypto.MaxExtHeaderSize {
			extRC, extErr := s.storageBackend.GetRange(ctx, file.ObjectKey, crypto.HeaderSize, int64(extLen))
			if extErr != nil {
				return fmt.Errorf("failed to read extended stream header: %w", extErr)
			}
			extHeaderBytes = make([]byte, extLen)
			_, extReadErr := io.ReadFull(extRC, extHeaderBytes)
			_ = extRC.Close()
			if extReadErr != nil {
				return fmt.Errorf("failed to read full extended stream header: %w", extReadErr)
			}
		}
	}

	header, dek, err := crypto.ReadHeaderWithExt(s.kek, file.ObjectKey, headerBytes, extHeaderBytes)
	if err != nil {
		return fmt.Errorf("failed to authenticate stream header: %w", err)
	}
	defer clear(dek)

	cipherOffset, cipherLength, startChunk, endChunk, skipFirst := crypto.CipherRangeForPlainRange(header, byteRange.Start, byteRange.End)
	plainLen := byteRange.End - byteRange.Start + 1

	cipherRC, err := s.storageBackend.GetRange(ctx, file.ObjectKey, cipherOffset, cipherLength)
	if err != nil {
		return fmt.Errorf("failed to read encrypted range: %w", err)
	}
	defer cipherRC.Close()

	if err := crypto.DecryptChunkRange(header, dek, file.ObjectKey, startChunk, endChunk, skipFirst, plainLen, cipherRC, dst); err != nil {
		return fmt.Errorf("failed to decrypt chunk range: %w", err)
	}
	return nil
}

// GetThumbnail decrypts and writes the thumbnail for fileID to dst, generating on demand
// if the image has not yet had a thumbnail persisted.
func (s *FileService) GetThumbnail(ctx context.Context, fileID uuid.UUID, userID uint, dst io.Writer) error {
	if s.thumbnailService == nil {
		return ErrThumbnailNotFound
	}
	file, err := s.GetFile(fileID, userID)
	if err != nil {
		return err
	}

	if !file.HasThumbnail || file.ThumbnailKey == "" {
		if !s.thumbnailService.IsSupportedImageMime(file.MimeType) {
			return ErrThumbnailNotFound
		}
		thumbKey, genErr := s.thumbnailService.GenerateForFile(ctx, file)
		if genErr != nil {
			return ErrThumbnailNotFound
		}
		if updateErr := s.fileRepo.UpdateThumbnail(file.ID, thumbKey); updateErr != nil {
			log.Printf("Warning: failed to persist on-demand thumbnail for file %s: %v", file.ID, updateErr)
		}
		file.HasThumbnail = true
		file.ThumbnailKey = thumbKey
	}

	return s.thumbnailService.GetThumbnail(ctx, file, dst)
}

// GetThumbnailBytes buffers the decrypted JPEG thumbnail so handlers can set Content-Length
// and cleanly return JSON errors if generation/lookup fails.
func (s *FileService) GetThumbnailBytes(ctx context.Context, fileID uuid.UUID, userID uint) ([]byte, error) {
	var buf bytes.Buffer
	if err := s.GetThumbnail(ctx, fileID, userID, &buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (s *FileService) GetUserFiles(userID uint) ([]models.File, error) {
	files, err := s.fileRepo.FindByUserID(userID)
	if err != nil {
		return nil, err
	}
	return s.EnrichFilesWithStarred(files, userID)
}

func (s *FileService) GetRecentFiles(userID uint, limit int) ([]models.File, error) {
	files, err := s.fileRepo.FindRecentByUserID(userID, limit)
	if err != nil {
		return nil, err
	}
	return s.EnrichFilesWithStarred(files, userID)
}

func (s *FileService) GetFilesByPath(userID uint, virtualPath string) ([]models.File, error) {
	cleanPath, err := utils.SanitizePath(virtualPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	files, err := s.fileRepo.FindByUserIDAndPath(userID, normalizeDirPath(cleanPath))
	if err != nil {
		return nil, err
	}
	return s.EnrichFilesWithStarred(files, userID)
}

func (s *FileService) SearchFiles(userID uint, query string, limit int) ([]models.File, error) {
	query = strings.TrimSpace(query)
	if query == "" {
		return []models.File{}, nil
	}
	files, err := s.fileRepo.SearchByName(userID, query, limit)
	if err != nil {
		return nil, err
	}
	return s.EnrichFilesWithStarred(files, userID)
}

func (s *FileService) GetImages(userID uint, limit int) ([]models.File, error) {
	images, err := s.fileRepo.FindImagesByUserID(userID, limit)
	if err != nil {
		return nil, err
	}
	return s.EnrichFilesWithStarred(images, userID)
}

type zipEntry struct {
	file    models.File
	zipPath string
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

func (s *FileService) writeZipEntries(ctx context.Context, entries []zipEntry, dst io.Writer) error {
	zipWriter := zip.NewWriter(dst)
	for _, entry := range entries {
		hdr := &zip.FileHeader{
			Name:     entry.zipPath,
			Method:   zip.Deflate,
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

// DownloadFolderAsZip recursively streams all files under virtualPath into a ZIP archive,
// preserving relative subfolder hierarchy.
func (s *FileService) DownloadFolderAsZip(ctx context.Context, virtualPath string, userID uint, w io.Writer) error {
	cleanPath, err := utils.SanitizePath(virtualPath)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	prefix := normalizeDirPath(cleanPath)

	files, err := s.fileRepo.FindAllRecursively(userID, prefix)
	if err != nil {
		return fmt.Errorf("failed to list folder files: %w", err)
	}

	used := make(map[string]int)
	entries := make([]zipEntry, 0, len(files))
	for _, file := range files {
		if file.MimeType == "inode/directory" || file.ObjectKey == "" {
			continue
		}
		relDir := strings.TrimPrefix(normalizeDirPath(file.VirtualPath), prefix)
		relPath := path.Join(relDir, file.OriginalName)
		entries = append(entries, zipEntry{
			file:    file,
			zipPath: deduplicateZipPath(used, relPath),
		})
	}

	return s.writeZipEntries(ctx, entries, w)
}

func (s *FileService) DeleteFile(fileID uuid.UUID, userID uint) error {
	file, err := s.GetFile(fileID, userID)
	if err != nil {
		return err
	}

	if file.MimeType == "inode/directory" {
		return s.DeleteFolder(joinDirPath(file.VirtualPath, file.OriginalName), userID)
	}

	if err := s.fileRepo.Delete(fileID); err != nil {
		return fmt.Errorf("failed to delete file metadata: %w", err)
	}
	return nil
}

// DeleteFolder recursively soft-deletes all files, nested subfolders, and the folder marker.
func (s *FileService) DeleteFolder(virtualPath string, userID uint) error {
	parentPath, folderName, folderPrefix, err := splitFolderPath(virtualPath)
	if err != nil {
		return err
	}

	if _, err := s.fileRepo.SoftDeleteFolderRecursively(userID, folderPrefix, parentPath, folderName); err != nil {
		return fmt.Errorf("failed to delete folder: %w", err)
	}
	return nil
}

func (s *FileService) GetDeletedFiles(userID uint) ([]models.File, error) {
	return s.fileRepo.FindDeletedByUserID(userID)
}

func (s *FileService) RestoreFile(fileID uuid.UUID, userID uint) error {
	file, err := s.fileRepo.FindByIDUnscoped(fileID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrFileNotFound
		}
		return fmt.Errorf("failed to lookup file: %w", err)
	}
	if file.UserID != userID {
		return ErrAccessDenied
	}

	if err := s.fileRepo.Restore(fileID); err != nil {
		return fmt.Errorf("failed to restore file: %w", err)
	}
	return nil
}

func (s *FileService) deletePhysicalObjects(ctx context.Context, files []models.File) {
	for _, f := range files {
		if f.ObjectKey != "" {
			if err := s.storageBackend.Delete(ctx, f.ObjectKey); err != nil && !errors.Is(err, storage.ErrNotFound) {
				log.Printf("Warning: failed to delete object %s: %v", f.ObjectKey, err)
			}
		}
		if f.ThumbnailKey != "" {
			if err := s.storageBackend.Delete(ctx, f.ThumbnailKey); err != nil && !errors.Is(err, storage.ErrNotFound) {
				log.Printf("Warning: failed to delete thumbnail %s: %v", f.ThumbnailKey, err)
			}
		}
	}
}

func (s *FileService) DeleteFilePermanently(ctx context.Context, fileID uuid.UUID, userID uint) error {
	file, err := s.fileRepo.FindByIDUnscoped(fileID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrFileNotFound
		}
		return fmt.Errorf("failed to lookup file: %w", err)
	}
	if file.UserID != userID {
		return ErrAccessDenied
	}

	if err := s.fileRepo.DeletePermanently(fileID); err != nil {
		return fmt.Errorf("failed to delete file permanently: %w", err)
	}

	s.deletePhysicalObjects(ctx, []models.File{*file})
	return nil
}

func (s *FileService) EmptyTrash(ctx context.Context, userID uint) (int64, error) {
	deletedFiles, err := s.fileRepo.EmptyTrash(userID)
	if err != nil {
		return 0, fmt.Errorf("failed to empty trash: %w", err)
	}

	s.deletePhysicalObjects(ctx, deletedFiles)
	return int64(len(deletedFiles)), nil
}

// BatchAction performs bulk delete, restore, permanent_delete, or move operations on fileIDs.
func (s *FileService) BatchAction(ctx context.Context, userID uint, action string, fileIDs []uuid.UUID, targetPath string) (int64, error) {
	if len(fileIDs) == 0 {
		return 0, fmt.Errorf("%w: file_ids cannot be empty", ErrInvalidInput)
	}

	uniqueIDs := deduplicateUUIDs(fileIDs)

	switch action {
	case "delete":
		files, err := s.fileRepo.FindByIDs(uniqueIDs, userID)
		if err != nil {
			return 0, fmt.Errorf("failed to fetch files for batch delete: %w", err)
		}
		regularIDs := make([]uuid.UUID, 0, len(files))
		var affected int64
		for _, f := range files {
			if f.MimeType == "inode/directory" {
				parentPath, folderName, folderPrefix, splitErr := splitFolderPath(joinDirPath(f.VirtualPath, f.OriginalName))
				if splitErr != nil {
					continue
				}
				n, delErr := s.fileRepo.SoftDeleteFolderRecursively(userID, folderPrefix, parentPath, folderName)
				if delErr != nil {
					return affected, fmt.Errorf("failed to delete folder %s: %w", f.OriginalName, delErr)
				}
				affected += n
			} else {
				regularIDs = append(regularIDs, f.ID)
			}
		}
		if len(regularIDs) > 0 {
			n, err := s.fileRepo.DeleteBatch(regularIDs, userID)
			if err != nil {
				return affected, fmt.Errorf("failed to batch delete files: %w", err)
			}
			affected += n
		}
		return affected, nil

	case "restore":
		affected, err := s.fileRepo.RestoreBatch(uniqueIDs, userID)
		if err != nil {
			return 0, fmt.Errorf("failed to batch restore files: %w", err)
		}
		return affected, nil

	case "permanent_delete":
		files, err := s.fileRepo.FindByIDsUnscoped(uniqueIDs, userID)
		if err != nil {
			return 0, fmt.Errorf("failed to fetch files for permanent delete: %w", err)
		}
		var affected int64
		deleted := make([]models.File, 0, len(files))
		for _, f := range files {
			if err := s.fileRepo.DeletePermanently(f.ID); err != nil {
				return affected, fmt.Errorf("failed to permanently delete file %s: %w", f.ID, err)
			}
			deleted = append(deleted, f)
			affected++
		}
		s.deletePhysicalObjects(ctx, deleted)
		return affected, nil

	case "move":
		cleanPath, err := utils.SanitizePath(targetPath)
		if err != nil {
			return 0, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		cleanPath = normalizeDirPath(cleanPath)

		files, err := s.fileRepo.FindByIDs(uniqueIDs, userID)
		if err != nil {
			return 0, fmt.Errorf("failed to fetch files for batch move: %w", err)
		}
		regularIDs := make([]uuid.UUID, 0, len(files))
		var affected int64
		for _, f := range files {
			if f.MimeType == "inode/directory" {
				if _, moveErr := s.MoveFile(f.ID, userID, cleanPath); moveErr != nil {
					return affected, moveErr
				}
				affected++
			} else {
				regularIDs = append(regularIDs, f.ID)
			}
		}
		if len(regularIDs) > 0 {
			n, err := s.fileRepo.MoveBatch(regularIDs, userID, cleanPath)
			if err != nil {
				return affected, fmt.Errorf("failed to batch move files: %w", err)
			}
			affected += n
		}
		return affected, nil

	default:
		return 0, fmt.Errorf("%w: unsupported batch action %q", ErrInvalidInput, action)
	}
}

func (s *FileService) collectBatchZipEntries(userID uint, fileIDs []uuid.UUID) ([]zipEntry, error) {
	if len(fileIDs) == 0 {
		return nil, fmt.Errorf("%w: file_ids cannot be empty", ErrInvalidInput)
	}

	uniqueIDs := deduplicateUUIDs(fileIDs)
	files, err := s.fileRepo.FindByIDs(uniqueIDs, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to lookup batch download files: %w", err)
	}
	if len(files) == 0 {
		return nil, ErrFileNotFound
	}

	used := make(map[string]int)
	entries := make([]zipEntry, 0, len(files))
	for _, f := range files {
		if f.MimeType == "inode/directory" {
			prefix := joinDirPath(f.VirtualPath, f.OriginalName)
			children, childErr := s.fileRepo.FindAllRecursively(userID, prefix)
			if childErr != nil {
				return nil, fmt.Errorf("failed to list folder %s: %w", f.OriginalName, childErr)
			}
			for _, child := range children {
				if child.MimeType == "inode/directory" || child.ObjectKey == "" {
					continue
				}
				relDir := strings.TrimPrefix(normalizeDirPath(child.VirtualPath), prefix)
				relPath := path.Join(f.OriginalName, relDir, child.OriginalName)
				entries = append(entries, zipEntry{
					file:    child,
					zipPath: deduplicateZipPath(used, relPath),
				})
			}
			continue
		}
		if f.ObjectKey == "" {
			continue
		}
		entries = append(entries, zipEntry{
			file:    f,
			zipPath: deduplicateZipPath(used, f.OriginalName),
		})
	}

	if len(entries) == 0 {
		return nil, ErrFileNotFound
	}
	return entries, nil
}

// HasBatchDownloadFiles verifies at least one downloadable file exists for fileIDs before streaming.
func (s *FileService) HasBatchDownloadFiles(userID uint, fileIDs []uuid.UUID) error {
	_, err := s.collectBatchZipEntries(userID, fileIDs)
	return err
}

// DownloadBatchAsZip streams the selected files (and any selected folders recursively) into dst as a ZIP.
func (s *FileService) DownloadBatchAsZip(ctx context.Context, userID uint, fileIDs []uuid.UUID, dst io.Writer) error {
	entries, err := s.collectBatchZipEntries(userID, fileIDs)
	if err != nil {
		return err
	}
	return s.writeZipEntries(ctx, entries, dst)
}

func (s *FileService) GetStorageStats(ctx context.Context, userID uint) (*models.StorageStats, error) {
	stats, err := s.fileRepo.GetStorageStats(userID)
	if err != nil {
		return nil, err
	}

	stats.Limit = s.getUserStorageLimit(userID)
	stats.StorageBackend = s.storageBackend.Name()

	if total, free, available := s.storageBackend.DiskUsage(ctx); available {
		stats.PhysicalTotal = total
		stats.PhysicalFree = free
	}

	return stats, nil
}

// --- FileAdminProvider implementation ---

func (s *FileService) GetGlobalFileStats() (totalFiles int64, totalUsed int64, err error) {
	return s.fileRepo.GetGlobalFileStats()
}

func (s *FileService) GetAllUsersStorageUsage() (map[uint]UserStorageUsage, error) {
	rows, err := s.fileRepo.GetAllUsersStorageUsage()
	if err != nil {
		return nil, err
	}
	usage := make(map[uint]UserStorageUsage, len(rows))
	for _, row := range rows {
		usage[row.UserID] = UserStorageUsage{
			UsedBytes: row.UsedBytes,
			FileCount: row.FileCount,
		}
	}
	return usage, nil
}

func (s *FileService) DeleteAllUserFilesPermanently(ctx context.Context, userID uint) error {
	files, err := s.fileRepo.FindAllByUserIDUnscoped(userID)
	if err != nil {
		return fmt.Errorf("failed to list user files for cleanup: %w", err)
	}

	if err := s.fileRepo.DeleteAllByUserIDUnscoped(userID); err != nil {
		return fmt.Errorf("failed to delete user file records: %w", err)
	}

	s.deletePhysicalObjects(ctx, files)
	return nil
}

func deduplicateUUIDs(ids []uuid.UUID) []uuid.UUID {
	seen := make(map[uuid.UUID]struct{}, len(ids))
	result := make([]uuid.UUID, 0, len(ids))
	for _, id := range ids {
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		result = append(result, id)
	}
	return result
}
