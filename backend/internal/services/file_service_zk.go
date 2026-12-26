package services

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/google/uuid"
)

type exactLengthReader struct {
	r        io.Reader
	expected int64
	read     int64
}

func (e *exactLengthReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	n, err := e.r.Read(p)
	e.read += int64(n)
	if e.read > e.expected {
		return 0, fmt.Errorf("%w: ciphertext stream exceeds declared length %d", ErrInvalidInput, e.expected)
	}
	if errors.Is(err, io.EOF) && e.read != e.expected {
		return n, fmt.Errorf("%w: truncated ciphertext stream (got %d bytes, expected %d)", ErrInvalidInput, e.read, e.expected)
	}
	return n, err
}

// StorePreEncryptedPQFromReader stores an already client-encrypted 0X40V2 post-quantum
// ciphertext stream at the exact pre-allocated fileID & objectKey without ever seeing
// plaintext. Callers must validate the 0X40V2 header, PQ TLV entries, recipient fingerprint,
// and exact ciphertext length beforehand.
//
// Because the server never sees plaintext for pre-encrypted zero-knowledge uploads, any
// client-asserted plaintextSHA256 is intentionally NOT written to File.SHA256: a bogus digest
// supplied by an anonymous Drop-Box sender must neither block upload nor poison File.SHA256
// (which would cause client decryption or offline rescue hash verification to reject valid
// AEAD-authenticated plaintext). Integrity of the decrypted plaintext is cryptographically
// guaranteed by the 0X40V2 AES-256-GCM AEAD stream, while the server-verified ciphertext
// SHA-256 is recorded in DropBoxReceipt.CiphertextSHA256.
func (s *FileService) StorePreEncryptedPQFromReader(
	ctx context.Context,
	userID uint,
	fileID uuid.UUID,
	objectKey string,
	originalName string,
	virtualPath string,
	clientMime string,
	plaintextSize int64,
	encryptedSize int64,
	_ string,
	pqKeyFingerprint string,
	ciphertextReader io.Reader,
) (*models.File, error) {
	if fileID == uuid.Nil {
		return nil, fmt.Errorf("%w: file_id is required", ErrInvalidInput)
	}
	if strings.TrimSpace(objectKey) == "" {
		return nil, fmt.Errorf("%w: object_key is required", ErrInvalidInput)
	}
	if plaintextSize < 0 || encryptedSize <= 0 || ciphertextReader == nil {
		return nil, fmt.Errorf("%w: invalid pre-encrypted ciphertext stream", ErrInvalidInput)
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

	if err := s.validateRegularFilePath(ctx, s.repoFor(ctx), userID, cleanPath, cleanName); err != nil {
		return nil, err
	}

	billedSize := plaintextSize
	if encryptedSize > billedSize {
		billedSize = encryptedSize
	}
	if maxUpload := s.getMaxUploadSize(); maxUpload > 0 && plaintextSize > maxUpload {
		return nil, fmt.Errorf("%w: max size is %d bytes", ErrFileTooLarge, maxUpload)
	}
	releaseQuota, err := s.reserveUserQuotaBytes(userID, billedSize, 0, false)
	if err != nil {
		return nil, err
	}
	defer releaseQuota()

	unlockKey := s.lockObjectKey(objectKey)
	defer unlockKey()

	if _, statErr := s.storageBackend.Stat(ctx, objectKey); statErr == nil {
		return nil, fmt.Errorf("%w: pre-allocated object key already exists", ErrInvalidInput)
	} else if !errors.Is(statErr, storage.ErrNotFound) {
		return nil, fmt.Errorf("failed to verify target object key: %w", statErr)
	}

	exact := &exactLengthReader{
		r:        ciphertextReader,
		expected: encryptedSize,
	}
	if err := s.storageBackend.Put(ctx, objectKey, exact, encryptedSize); err != nil {
		_ = s.storageBackend.Delete(context.Background(), objectKey)
		if errors.Is(err, ErrInvalidInput) {
			return nil, err
		}
		return nil, fmt.Errorf("failed to store pre-encrypted ciphertext: %w", err)
	}
	if exact.read != encryptedSize {
		_ = s.storageBackend.Delete(context.Background(), objectKey)
		return nil, fmt.Errorf("%w: truncated ciphertext stream (got %d bytes, expected %d)", ErrInvalidInput, exact.read, encryptedSize)
	}
	var trailing [1]byte
	if extraN, extraErr := ciphertextReader.Read(trailing[:]); extraN > 0 {
		_ = s.storageBackend.Delete(context.Background(), objectKey)
		return nil, fmt.Errorf("%w: ciphertext stream contains unexpected trailing bytes", ErrInvalidInput)
	} else if extraErr != nil && !errors.Is(extraErr, io.EOF) {
		_ = s.storageBackend.Delete(context.Background(), objectKey)
		return nil, fmt.Errorf("failed to verify ciphertext stream EOF: %w", extraErr)
	}

	mimeType := utils.DetectSafeMimeType(nil, cleanName, clientMime)
	fileModel := &models.File{
		ID:               fileID,
		UserID:           userID,
		Filename:         fileID.String() + filepath.Ext(cleanName),
		OriginalName:     cleanName,
		ObjectKey:        objectKey,
		StorageBackend:   s.storageBackend.Name(),
		VirtualPath:      cleanPath,
		FolderName:       "",
		SHA256:           "", // Unverified client-asserted plaintext SHA-256 is never persisted on File.SHA256
		MimeType:         mimeType,
		Size:             plaintextSize,
		EncryptedSize:    encryptedSize,
		HasThumbnail:     false,
		ThumbnailKey:     "",
		IsE2EE:           true,
		PQKeyFingerprint: strings.ToLower(strings.TrimSpace(pqKeyFingerprint)),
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
			// SEC-15: If fileID itself collided, another winner already owns objectKey; never delete it.
			if _, idErr := txRepo.FindByIDUnscoped(fileID); idErr == nil {
				return fmt.Errorf("failed to save pre-encrypted file metadata: %w", err)
			}
			// Otherwise the collision was on the active (user_id, virtual_path, original_name)
			// unique index; disambiguate the filename without overwriting existing files.
			return s.createWithCollisionSafeName(ctx, txRepo, fileModel)
		}
		return err
	}); err != nil {
		// Preserve objectKey if fileID itself collided in DB (SEC-15).
		if _, idErr := s.fileRepo.FindByIDUnscoped(fileID); idErr != nil {
			_ = s.storageBackend.Delete(context.Background(), objectKey)
		}
		if errors.Is(err, ErrPathConflict) {
			return nil, err
		}
		return nil, fmt.Errorf("failed to save pre-encrypted file metadata: %w", err)
	}
	return fileModel, nil
}

// StoreRawCiphertext persists a client-encrypted ciphertext blob (such as a Zero-Knowledge
// `#key=` share payload) directly to storage at objectKey without inspecting plaintext,
// enforcing user quota against MAX(plaintextSize, encryptedSize) and verifying exact ciphertext byte length.
func (s *FileService) StoreRawCiphertext(
	ctx context.Context,
	userID uint,
	objectKey string,
	plaintextSize int64,
	encryptedSize int64,
	r io.Reader,
) error {
	if strings.TrimSpace(objectKey) == "" {
		return fmt.Errorf("%w: object_key is required", ErrInvalidInput)
	}
	if plaintextSize < 0 || encryptedSize <= 0 || r == nil {
		return fmt.Errorf("%w: invalid ciphertext stream", ErrInvalidInput)
	}

	billedSize := plaintextSize
	if encryptedSize > billedSize {
		billedSize = encryptedSize
	}
	if maxUpload := s.getMaxUploadSize(); maxUpload > 0 && plaintextSize > maxUpload {
		return fmt.Errorf("%w: max size is %d bytes", ErrFileTooLarge, maxUpload)
	}
	releaseQuota, err := s.reserveUserQuotaBytes(userID, billedSize, 0, false)
	if err != nil {
		return err
	}
	defer releaseQuota()

	unlockKey := s.lockObjectKey(objectKey)
	defer unlockKey()

	if _, statErr := s.storageBackend.Stat(ctx, objectKey); statErr == nil {
		return fmt.Errorf("%w: object key already exists", ErrInvalidInput)
	} else if !errors.Is(statErr, storage.ErrNotFound) {
		return fmt.Errorf("failed to check existing object key: %w", statErr)
	}

	exact := &exactLengthReader{
		r:        r,
		expected: encryptedSize,
	}
	if err := s.storageBackend.Put(ctx, objectKey, exact, encryptedSize); err != nil {
		_ = s.storageBackend.Delete(context.Background(), objectKey)
		if errors.Is(err, ErrInvalidInput) {
			return err
		}
		return fmt.Errorf("failed to store raw ciphertext object: %w", err)
	}
	if exact.read != encryptedSize {
		_ = s.storageBackend.Delete(context.Background(), objectKey)
		return fmt.Errorf("%w: truncated ciphertext stream (got %d bytes, expected %d)", ErrInvalidInput, exact.read, encryptedSize)
	}
	var trailing [1]byte
	if extraN, extraErr := r.Read(trailing[:]); extraN > 0 {
		_ = s.storageBackend.Delete(context.Background(), objectKey)
		return fmt.Errorf("%w: ciphertext stream contains unexpected trailing bytes", ErrInvalidInput)
	} else if extraErr != nil && !errors.Is(extraErr, io.EOF) {
		_ = s.storageBackend.Delete(context.Background(), objectKey)
		return fmt.Errorf("failed to verify ciphertext stream EOF: %w", extraErr)
	}
	return nil
}

// StatRawObjectKey returns the stored byte length of a raw ciphertext object.
func (s *FileService) StatRawObjectKey(ctx context.Context, objectKey string) (int64, error) {
	if strings.TrimSpace(objectKey) == "" {
		return 0, fmt.Errorf("%w: empty object key", ErrInvalidInput)
	}
	size, err := s.storageBackend.Stat(ctx, objectKey)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return 0, ErrFileNotFound
		}
		return 0, fmt.Errorf("failed to stat raw object: %w", err)
	}
	return size, nil
}

// StreamRawObjectKey streams raw ciphertext bytes directly from storage (optionally honoring byteRange).
func (s *FileService) StreamRawObjectKey(ctx context.Context, objectKey string, byteRange *utils.ByteRange, dst io.Writer) error {
	if strings.TrimSpace(objectKey) == "" {
		return fmt.Errorf("%w: empty object key", ErrInvalidInput)
	}
	if dst == nil {
		return fmt.Errorf("%w: destination writer is nil", ErrInvalidInput)
	}

	var (
		rc  io.ReadCloser
		err error
	)
	if byteRange != nil {
		length := byteRange.End - byteRange.Start + 1
		rc, err = s.storageBackend.GetRange(ctx, objectKey, byteRange.Start, length)
	} else {
		rc, _, err = s.storageBackend.Get(ctx, objectKey)
	}
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return ErrFileNotFound
		}
		return fmt.Errorf("failed to open raw ciphertext object: %w", err)
	}
	defer rc.Close()

	if _, err := io.Copy(dst, rc); err != nil {
		return fmt.Errorf("failed to stream raw ciphertext object: %w", err)
	}
	return nil
}

// DeleteRawObjectKey removes a raw ciphertext object from storage (ignoring already-missing objects).
func (s *FileService) DeleteRawObjectKey(ctx context.Context, objectKey string) error {
	if strings.TrimSpace(objectKey) == "" {
		return nil
	}
	s.headerCache.Delete(objectKey)
	if err := s.storageBackend.Delete(ctx, objectKey); err != nil && !errors.Is(err, storage.ErrNotFound) {
		return err
	}
	return nil
}
