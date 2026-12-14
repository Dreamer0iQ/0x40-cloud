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
	"sync"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/exif"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/google/uuid"
	"golang.org/x/image/draw"
	_ "golang.org/x/image/webp"
	"golang.org/x/sync/semaphore"
	"golang.org/x/sync/singleflight"
)

const (
	maxThumbnailDimension     = 480
	thumbnailJPEGQuality      = 80
	maxThumbnailSourceBytes   = 64 * 1024 * 1024 // 64 MiB source cap
	maxThumbnailHeaderPeek    = 1 << 20          // 1 MiB header peek for large EXIF/ICC blocks
	maxThumbnailPixels        = 64_000_000       // 64 MP decompression bomb cap
	maxThumbnailSide          = 20_000
	thumbnailRAMBudgetBytes   = 256 << 20        // 256 MiB total concurrent decoded image budget (SEC-14)
	maxThumbnailDecodedBytes  = 192 << 20        // 192 MiB per-image decoded pixel buffer cap (SEC-14)
	minThumbnailBudgetWeight  = 4 << 20          // 4 MiB floor weight per decode to bound tiny-image fan-out
	approxBiLinearPixelCutoff = 16_000_000       // Switch >16 MP images from CatmullRom to ApproxBiLinear (SEC-14)
	maxPrePeekConcurrency     = 8                // Cap concurrent S3/disk FDs, decrypt pipes, and 1 MiB header peeks (P1-8)
	sharedThumbWorkTimeout    = 60 * time.Second
)

var thumbHeaderBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, maxThumbnailHeaderPeek)
		return &b
	},
}

type ThumbnailService struct {
	storageBackend storage.Backend
	keyRing        *crypto.KeyRing
	prePeekSem     chan struct{}
	memSem         *semaphore.Weighted
	sf             singleflight.Group

	baseCtx    context.Context
	baseCancel context.CancelFunc
	bgMu       sync.Mutex
	closed     bool
	bgWG       sync.WaitGroup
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

// NewThumbnailServiceWithKeyRing constructs a ThumbnailService backed by a multi-epoch KeyRing
// with a bounded pre-peek concurrency semaphore, a byte-weighted RAM semaphore, and singleflight
// request coalescing.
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

	baseCtx, baseCancel := context.WithCancel(context.Background())

	return &ThumbnailService{
		storageBackend: storageBackend,
		keyRing:        keyRing,
		prePeekSem:     make(chan struct{}, maxPrePeekConcurrency),
		memSem:         semaphore.NewWeighted(thumbnailRAMBudgetBytes),
		baseCtx:        baseCtx,
		baseCancel:     baseCancel,
	}, nil
}

// WaitBackgroundTasks waits until all in-flight singleflight thumbnail generation goroutines
// finish or ctx expires (P1-3).
func (s *ThumbnailService) WaitBackgroundTasks(ctx context.Context) error {
	if s == nil {
		return nil
	}
	done := make(chan struct{})
	go func() {
		s.bgWG.Wait()
		close(done)
	}()
	if ctx == nil {
		<-done
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close cancels the base shutdown context for all in-flight thumbnail generation goroutines,
// rejects new background thumbnail generations, and waits until all active workers drain
// cleanly before storageBackend.Close() (P1-3).
func (s *ThumbnailService) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.bgMu.Lock()
	s.closed = true
	cancel := s.baseCancel
	s.bgMu.Unlock()
	if cancel != nil {
		cancel()
	}
	return s.WaitBackgroundTasks(ctx)
}

func (s *ThumbnailService) isClosed() bool {
	s.bgMu.Lock()
	closed := s.closed
	s.bgMu.Unlock()
	return closed
}

func (s *ThumbnailService) parentWorkContext() context.Context {
	if s.baseCtx != nil {
		return s.baseCtx
	}
	return context.Background()
}

func (s *ThumbnailService) acquirePrePeek(ctx context.Context) error {
	if s.prePeekSem == nil {
		return nil
	}
	select {
	case s.prePeekSem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *ThumbnailService) releasePrePeek() {
	if s.prePeekSem == nil {
		return
	}
	<-s.prePeekSem
}

// bytesPerPixel estimates decoded pixel memory footprint from an image.Config ColorModel (SEC-14).
func bytesPerPixel(m color.Model) int64 {
	switch m {
	case color.RGBA64Model, color.NRGBA64Model:
		return 8
	case color.Gray16Model, color.Alpha16Model:
		return 2
	case color.GrayModel, color.AlphaModel:
		return 1
	case color.RGBAModel, color.NRGBAModel, color.YCbCrModel, color.NYCbCrAModel, color.CMYKModel:
		return 4
	default:
		// Paletted and custom models: conservatively assume 4 bytes/pixel.
		if _, isPalette := m.(color.Palette); isPalette {
			return 1
		}
		return 4
	}
}

func estimateDecodedBytes(cfg image.Config) (int64, error) {
	if cfg.Width <= 0 || cfg.Height <= 0 {
		return 0, errors.New("thumbnail: invalid image dimensions")
	}
	if cfg.Width > maxThumbnailSide || cfg.Height > maxThumbnailSide {
		return 0, fmt.Errorf("thumbnail: image dimensions %dx%d exceed safety limits", cfg.Width, cfg.Height)
	}
	pixels := int64(cfg.Width) * int64(cfg.Height)
	if pixels <= 0 || pixels > maxThumbnailPixels {
		return 0, fmt.Errorf("thumbnail: image dimensions %dx%d exceed safety limits", cfg.Width, cfg.Height)
	}
	bpp := bytesPerPixel(cfg.ColorModel)
	if pixels > math.MaxInt64/bpp {
		return 0, fmt.Errorf("thumbnail: decoded buffer for %dx%d overflows budget", cfg.Width, cfg.Height)
	}
	est := pixels * bpp
	if est > maxThumbnailDecodedBytes {
		return 0, fmt.Errorf("thumbnail: estimated decoded buffer %d bytes (%dx%d @ %d B/px) exceeds %d byte safety limit",
			est, cfg.Width, cfg.Height, bpp, maxThumbnailDecodedBytes)
	}
	return est, nil
}

func (s *ThumbnailService) acquireMemoryBudget(ctx context.Context, estimatedBytes int64) (int64, error) {
	if s.memSem == nil {
		return 0, nil
	}
	weight := estimatedBytes
	if weight < minThumbnailBudgetWeight {
		weight = minThumbnailBudgetWeight
	}
	if weight > thumbnailRAMBudgetBytes {
		return 0, fmt.Errorf("thumbnail: memory weight %d exceeds total budget %d", weight, thumbnailRAMBudgetBytes)
	}
	if err := s.memSem.Acquire(ctx, weight); err != nil {
		return 0, err
	}
	return weight, nil
}

func (s *ThumbnailService) releaseMemoryBudget(weight int64) {
	if s.memSem == nil || weight <= 0 {
		return
	}
	s.memSem.Release(weight)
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

// GenerateThumbnail decodes a JPEG/PNG/GIF/WebP image from src, auto-rotates according
// to JPEG EXIF orientation (1-8), scales it proportionally to at most 480px on its longest
// side, encodes as JPEG (q=80), encrypts it with crypto.EncryptStreamWithKeyRing,
// and stores it at thumbs/<userID>/<fileID>.jpg.enc.
func (s *ThumbnailService) GenerateThumbnail(ctx context.Context, userID uint, fileID uuid.UUID, src io.Reader) (string, error) {
	if src == nil {
		return "", errors.New("thumbnail: source reader is nil")
	}
	if err := s.acquirePrePeek(ctx); err != nil {
		return "", err
	}
	defer s.releasePrePeek()
	return s.generateThumbnailWithBudget(ctx, userID, fileID, src)
}

func (s *ThumbnailService) generateThumbnailWithBudget(ctx context.Context, userID uint, fileID uuid.UUID, src io.Reader) (string, error) {
	if src == nil {
		return "", errors.New("thumbnail: source reader is nil")
	}

	// Peek header bytes to validate dimensions, color depth, and EXIF orientation before full decode.
	// Reuse pooled 1 MiB header buffers via sync.Pool to eliminate per-thumbnail GC churn (P1-3).
	headBufPtr := thumbHeaderBufPool.Get().(*[]byte)
	headBuf := (*headBufPtr)[:maxThumbnailHeaderPeek]
	var headLen int
	defer func() {
		if headLen > 0 {
			clear(headBuf[:headLen])
		}
		thumbHeaderBufPool.Put(headBufPtr)
	}()

	n, readErr := io.ReadFull(src, headBuf)
	headLen = n
	if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		return "", fmt.Errorf("thumbnail: failed to read image header: %w", readErr)
	}
	head := headBuf[:n]
	if len(head) == 0 {
		return "", errors.New("thumbnail: empty image input")
	}

	cfg, _, cfgErr := image.DecodeConfig(bytes.NewReader(head))
	if cfgErr != nil {
		return "", fmt.Errorf("thumbnail: failed to decode image config within header peek budget: %w", cfgErr)
	}
	estimatedBytes, estErr := estimateDecodedBytes(cfg)
	if estErr != nil {
		return "", estErr
	}

	weight, acqErr := s.acquireMemoryBudget(ctx, estimatedBytes)
	if acqErr != nil {
		return "", acqErr
	}
	defer s.releaseMemoryBudget(weight)

	orientation := 1
	if meta, exifErr := exif.Parse(bytes.NewReader(head)); exifErr == nil && meta != nil && meta.Orientation >= 1 && meta.Orientation <= 8 {
		orientation = meta.Orientation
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

	rawBounds := img.Bounds()
	rawW := rawBounds.Dx()
	rawH := rawBounds.Dy()
	if rawW <= 0 || rawH <= 0 {
		return "", errors.New("thumbnail: decoded image has zero dimensions")
	}
	if rawW > maxThumbnailSide || rawH > maxThumbnailSide || int64(rawW)*int64(rawH) > maxThumbnailPixels {
		return "", fmt.Errorf("thumbnail: image dimensions %dx%d exceed safety limits", rawW, rawH)
	}

	// Compute final visual dimensions (orientations 5-8 transpose width & height),
	// then downscale into a <=480px RGBA buffer BEFORE rotating to avoid allocating
	// a full-resolution rotated image.
	swapsAxes := orientation >= 5 && orientation <= 8
	visSrcW, visSrcH := rawW, rawH
	if swapsAxes {
		visSrcW, visSrcH = rawH, rawW
	}

	visDstW, visDstH := visSrcW, visSrcH
	if visSrcW > maxThumbnailDimension || visSrcH > maxThumbnailDimension {
		if visSrcW >= visSrcH {
			visDstW = maxThumbnailDimension
			visDstH = int(math.Round(float64(visSrcH) * float64(maxThumbnailDimension) / float64(visSrcW)))
		} else {
			visDstH = maxThumbnailDimension
			visDstW = int(math.Round(float64(visSrcW) * float64(maxThumbnailDimension) / float64(visSrcH)))
		}
		if visDstW < 1 {
			visDstW = 1
		}
		if visDstH < 1 {
			visDstH = 1
		}
	}

	scaleW, scaleH := visDstW, visDstH
	if swapsAxes {
		scaleW, scaleH = visDstH, visDstW
	}

	scaled := image.NewRGBA(image.Rect(0, 0, scaleW, scaleH))
	draw.Draw(scaled, scaled.Bounds(), image.NewUniform(color.White), image.Point{}, draw.Src)
	var scaler draw.Scaler = draw.CatmullRom
	if int64(rawW)*int64(rawH) > approxBiLinearPixelCutoff {
		scaler = draw.ApproxBiLinear
	}
	scaler.Scale(scaled, scaled.Bounds(), img, rawBounds, draw.Over, nil)

	var finalImg image.Image = scaled
	if orientation > 1 {
		finalImg = applyEXIFOrientation(scaled, orientation)
	}

	var jpegBuf bytes.Buffer
	if err := jpeg.Encode(&jpegBuf, finalImg, &jpeg.Options{Quality: thumbnailJPEGQuality}); err != nil {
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

// applyEXIFOrientation applies standard EXIF orientation transforms 1-8 before thumbnail scaling.
func applyEXIFOrientation(src image.Image, orientation int) image.Image {
	if src == nil || orientation <= 1 || orientation > 8 {
		return src
	}

	b := src.Bounds()
	w := b.Dx()
	h := b.Dy()
	minX := b.Min.X
	minY := b.Min.Y

	switch orientation {
	case 2: // Flip horizontal
		dst := image.NewNRGBA(image.Rect(0, 0, w, h))
		for y := 0; y < h; y++ {
			for x := 0; x < w; x++ {
				dst.Set(w-1-x, y, src.At(minX+x, minY+y))
			}
		}
		return dst
	case 3: // Rotate 180°
		dst := image.NewNRGBA(image.Rect(0, 0, w, h))
		for y := 0; y < h; y++ {
			for x := 0; x < w; x++ {
				dst.Set(w-1-x, h-1-y, src.At(minX+x, minY+y))
			}
		}
		return dst
	case 4: // Flip vertical
		dst := image.NewNRGBA(image.Rect(0, 0, w, h))
		for y := 0; y < h; y++ {
			for x := 0; x < w; x++ {
				dst.Set(x, h-1-y, src.At(minX+x, minY+y))
			}
		}
		return dst
	case 5: // Transpose (flip horizontal + rotate 270° CW)
		dst := image.NewNRGBA(image.Rect(0, 0, h, w))
		for y := 0; y < h; y++ {
			for x := 0; x < w; x++ {
				dst.Set(y, x, src.At(minX+x, minY+y))
			}
		}
		return dst
	case 6: // Rotate 90° CW
		dst := image.NewNRGBA(image.Rect(0, 0, h, w))
		for y := 0; y < h; y++ {
			for x := 0; x < w; x++ {
				dst.Set(h-1-y, x, src.At(minX+x, minY+y))
			}
		}
		return dst
	case 7: // Transverse (flip horizontal + rotate 90° CW)
		dst := image.NewNRGBA(image.Rect(0, 0, h, w))
		for y := 0; y < h; y++ {
			for x := 0; x < w; x++ {
				dst.Set(h-1-y, w-1-x, src.At(minX+x, minY+y))
			}
		}
		return dst
	case 8: // Rotate 270° CW (90° CCW)
		dst := image.NewNRGBA(image.Rect(0, 0, h, w))
		for y := 0; y < h; y++ {
			for x := 0; x < w; x++ {
				dst.Set(y, w-1-x, src.At(minX+x, minY+y))
			}
		}
		return dst
	default:
		return src
	}
}

// GenerateForFile decrypts file from storageBackend and generates its encrypted thumbnail.
// Concurrent requests for the same object are coalesced via singleflight and bounded by
// the thumbnail worker semaphore to prevent memory exhaustion. Each generated thumbnail
// receives a unique immutable storage key so copy-on-write file versions never alias.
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
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if s.isClosed() {
		return "", context.Canceled
	}

	parentCtx := s.parentWorkContext()
	sfKey := fmt.Sprintf("%d:%s", file.UserID, file.ObjectKey)
	ch := s.sf.DoChan(sfKey, func() (any, error) {
		s.bgMu.Lock()
		if s.closed {
			s.bgMu.Unlock()
			return "", context.Canceled
		}
		s.bgWG.Add(1)
		s.bgMu.Unlock()
		defer s.bgWG.Done()

		workCtx, cancel := context.WithTimeout(parentCtx, sharedThumbWorkTimeout)
		defer cancel()

		// P1-8: Bound concurrent storage GETs, decrypt pipes, and 1 MiB header peek buffers.
		if err := s.acquirePrePeek(workCtx); err != nil {
			return "", err
		}
		defer s.releasePrePeek()

		rc, _, err := s.storageBackend.Get(workCtx, file.ObjectKey)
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

		thumbKey, genErr := s.generateThumbnailWithBudget(workCtx, file.UserID, uuid.New(), pr)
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
			if parentCtx.Err() == nil {
				delCtx, delCancel := context.WithTimeout(parentCtx, 5*time.Second)
				_ = s.storageBackend.Delete(delCtx, thumbKey)
				delCancel()
			}
			return "", fmt.Errorf("thumbnail: source stream decryption failed: %w", decErr)
		}

		return thumbKey, nil
	})

	select {
	case res := <-ch:
		if res.Err != nil {
			return "", res.Err
		}
		key, _ := res.Val.(string)
		return key, nil
	case <-ctx.Done():
		return "", ctx.Err()
	case <-parentCtx.Done():
		return "", parentCtx.Err()
	}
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
