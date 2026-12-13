package services

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/color"
	_ "image/gif"
	"image/jpeg"
	_ "image/png"
	"io"
	"math"
	"strings"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/google/uuid"
	"golang.org/x/image/draw"
	_ "golang.org/x/image/webp"
)

const (
	maxThumbnailDimension   = 480
	thumbnailJPEGQuality    = 80
	maxThumbnailSourceBytes = 64 * 1024 * 1024 // 64 MiB source cap
	maxThumbnailHeaderPeek  = 256 * 1024       // 256 KiB header peek for DecodeConfig
	maxThumbnailPixels      = 64_000_000       // 64 MP decompression bomb cap
	maxThumbnailSide        = 20_000
)

type ThumbnailService struct {
	storageBackend storage.Backend
	keyRing        *crypto.KeyRing
}

func NewThumbnailService(storageBackend storage.Backend, kek []byte) (*ThumbnailService, error) {
	if storageBackend == nil {
		return nil, errors.New("thumbnail: storage backend is nil")
	}
	if len(kek) != 32 {
		return nil, fmt.Errorf("thumbnail: encryption key must be 32 bytes, got %d", len(kek))
	}
	kr, err := crypto.NewKeyRing(0, kek)
	if err != nil {
		return nil, fmt.Errorf("thumbnail: failed to initialize keyring: %w", err)
	}
	return NewThumbnailServiceWithKeyRing(storageBackend, kr)
}

// NewThumbnailServiceWithKeyRing constructs a ThumbnailService backed by a multi-epoch KeyRing.
func NewThumbnailServiceWithKeyRing(storageBackend storage.Backend, keyRing *crypto.KeyRing) (*ThumbnailService, error) {
	if storageBackend == nil {
		return nil, errors.New("thumbnail: storage backend is nil")
	}
	if keyRing == nil {
		return nil, errors.New("thumbnail: keyring is nil")
	}
	_, activeKey := keyRing.Active()
	if len(activeKey) != 32 {
		clear(activeKey)
		return nil, errors.New("thumbnail: keyring has no valid active 32-byte KEK")
	}
	clear(activeKey)

	return &ThumbnailService{
		storageBackend: storageBackend,
		keyRing:        keyRing,
	}, nil
}

// IsSupportedImageMime reports whether ThumbnailService can decode the MIME type.
func (s *ThumbnailService) IsSupportedImageMime(mimeType string) bool {
	switch strings.ToLower(strings.TrimSpace(strings.Split(mimeType, ";")[0])) {
	case "image/jpeg", "image/jpg", "image/png", "image/gif", "image/webp":
		return true
	default:
		return false
	}
}

// GenerateThumbnail decodes a JPEG/PNG/GIF/WebP image from src, scales it proportionally
// to at most 480px on its longest side using CatmullRom resampling, encodes as JPEG (q=80),
// encrypts it with crypto.EncryptStreamWithKeyRing, and stores it at thumbs/<userID>/<fileID>.jpg.enc.
func (s *ThumbnailService) GenerateThumbnail(ctx context.Context, userID uint, fileID uuid.UUID, src io.Reader) (string, error) {
	if src == nil {
		return "", errors.New("thumbnail: source reader is nil")
	}

	// Peek header bytes to validate dimensions before full decode (decompression bomb protection).
	headBuf := make([]byte, maxThumbnailHeaderPeek)
	n, readErr := io.ReadFull(src, headBuf)
	if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		return "", fmt.Errorf("thumbnail: failed to read image header: %w", readErr)
	}
	head := headBuf[:n]
	if len(head) == 0 {
		return "", errors.New("thumbnail: empty image input")
	}

	if cfg, _, cfgErr := image.DecodeConfig(bytes.NewReader(head)); cfgErr == nil {
		if cfg.Width <= 0 || cfg.Height <= 0 {
			return "", errors.New("thumbnail: invalid image dimensions")
		}
		if cfg.Width > maxThumbnailSide || cfg.Height > maxThumbnailSide || int64(cfg.Width)*int64(cfg.Height) > maxThumbnailPixels {
			return "", fmt.Errorf("thumbnail: image dimensions %dx%d exceed safety limits", cfg.Width, cfg.Height)
		}
	}

	remainingLimit := int64(maxThumbnailSourceBytes) - int64(len(head))
	if remainingLimit < 0 {
		remainingLimit = 0
	}
	fullReader := io.MultiReader(bytes.NewReader(head), io.LimitReader(src, remainingLimit))

	img, _, err := image.Decode(fullReader)
	if err != nil {
		return "", fmt.Errorf("thumbnail: failed to decode image: %w", err)
	}

	srcBounds := img.Bounds()
	srcW := srcBounds.Dx()
	srcH := srcBounds.Dy()
	if srcW <= 0 || srcH <= 0 {
		return "", errors.New("thumbnail: decoded image has zero dimensions")
	}
	if srcW > maxThumbnailSide || srcH > maxThumbnailSide || int64(srcW)*int64(srcH) > maxThumbnailPixels {
		return "", fmt.Errorf("thumbnail: image dimensions %dx%d exceed safety limits", srcW, srcH)
	}

	dstW, dstH := srcW, srcH
	if srcW > maxThumbnailDimension || srcH > maxThumbnailDimension {
		if srcW >= srcH {
			dstW = maxThumbnailDimension
			dstH = int(math.Round(float64(srcH) * float64(maxThumbnailDimension) / float64(srcW)))
		} else {
			dstH = maxThumbnailDimension
			dstW = int(math.Round(float64(srcW) * float64(maxThumbnailDimension) / float64(srcH)))
		}
		if dstW < 1 {
			dstW = 1
		}
		if dstH < 1 {
			dstH = 1
		}
	}

	dst := image.NewRGBA(image.Rect(0, 0, dstW, dstH))
	draw.Draw(dst, dst.Bounds(), image.NewUniform(color.White), image.Point{}, draw.Src)
	draw.CatmullRom.Scale(dst, dst.Bounds(), img, srcBounds, draw.Over, nil)

	var jpegBuf bytes.Buffer
	if err := jpeg.Encode(&jpegBuf, dst, &jpeg.Options{Quality: thumbnailJPEGQuality}); err != nil {
		return "", fmt.Errorf("thumbnail: failed to encode jpeg: %w", err)
	}

	thumbKey := fmt.Sprintf("thumbs/%d/%s.jpg.enc", userID, fileID.String())
	var encBuf bytes.Buffer
	encSize, _, err := crypto.EncryptStreamWithKeyRing(s.keyRing, thumbKey, int64(jpegBuf.Len()), bytes.NewReader(jpegBuf.Bytes()), &encBuf)
	if err != nil {
		return "", fmt.Errorf("thumbnail: failed to encrypt thumbnail: %w", err)
	}

	if err := s.storageBackend.Put(ctx, thumbKey, bytes.NewReader(encBuf.Bytes()), encSize); err != nil {
		return "", fmt.Errorf("thumbnail: failed to store thumbnail: %w", err)
	}

	return thumbKey, nil
}

// GenerateForFile decrypts file from storageBackend and generates its encrypted thumbnail.
// Each generated thumbnail receives a unique immutable storage key so copy-on-write file
// versions never alias or clobber one another's thumbnail objects.
func (s *ThumbnailService) GenerateForFile(ctx context.Context, file *models.File) (string, error) {
	if file == nil || file.ObjectKey == "" {
		return "", errors.New("thumbnail: invalid file record")
	}
	if file.IsE2EE {
		return "", fmt.Errorf("thumbnail: cannot generate thumbnail for offline-key file: %w", crypto.ErrE2EEFile)
	}
	if !s.IsSupportedImageMime(file.MimeType) {
		return "", fmt.Errorf("thumbnail: unsupported mime type %q", file.MimeType)
	}
	if file.Size <= 0 || file.Size > maxThumbnailSourceBytes {
		return "", fmt.Errorf("thumbnail: image size %d outside allowed range", file.Size)
	}

	rc, _, err := s.storageBackend.Get(ctx, file.ObjectKey)
	if err != nil {
		return "", fmt.Errorf("thumbnail: failed to read source object: %w", err)
	}
	defer rc.Close()

	pr, pw := io.Pipe()
	decErrCh := make(chan error, 1)
	go func() {
		decErr := crypto.DecryptStreamWithKeyRing(s.keyRing, file.ObjectKey, rc, pw)
		_ = pw.CloseWithError(decErr)
		decErrCh <- decErr
	}()

	thumbKey, genErr := s.GenerateThumbnail(ctx, file.UserID, uuid.New(), pr)
	if genErr == nil {
		// Drain remaining bytes so DecryptStreamWithKeyRing verifies authentication tags through EOF.
		_, _ = io.Copy(io.Discard, pr)
	}
	_ = pr.Close()

	decErr := <-decErrCh
	if genErr != nil {
		return "", genErr
	}
	if decErr != nil {
		_ = s.storageBackend.Delete(context.Background(), thumbKey)
		return "", fmt.Errorf("thumbnail: source stream decryption failed: %w", decErr)
	}

	return thumbKey, nil
}

// GetThumbnail decrypts the stored thumbnail for file and streams it to dst.
func (s *ThumbnailService) GetThumbnail(ctx context.Context, file *models.File, dst io.Writer) error {
	if file == nil || file.IsE2EE || !file.HasThumbnail || file.ThumbnailKey == "" {
		return ErrThumbnailNotFound
	}

	rc, _, err := s.storageBackend.Get(ctx, file.ThumbnailKey)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return ErrThumbnailNotFound
		}
		return fmt.Errorf("thumbnail: failed to open stored thumbnail: %w", err)
	}
	defer rc.Close()

	if err := crypto.DecryptStreamWithKeyRing(s.keyRing, file.ThumbnailKey, rc, dst); err != nil {
		return fmt.Errorf("thumbnail: failed to decrypt thumbnail: %w", err)
	}
	return nil
}
