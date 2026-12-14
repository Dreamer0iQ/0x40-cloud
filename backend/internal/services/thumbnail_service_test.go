package services

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/google/uuid"
)

func TestThumbnailGenerateAndDecryptRoundtrip(t *testing.T) {
	backend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}

	masterKey := make([]byte, 32)
	if _, err := rand.Read(masterKey); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	kek, err := crypto.DeriveSubkey(masterKey, crypto.PurposeFileKEK)
	if err != nil {
		t.Fatalf("DeriveSubkey: %v", err)
	}

	svc, err := NewThumbnailService(backend, kek)
	if err != nil {
		t.Fatalf("NewThumbnailService: %v", err)
	}

	// Create a 1200x600 synthetic PNG image
	srcImg := image.NewNRGBA(image.Rect(0, 0, 1200, 600))
	for y := 0; y < 600; y++ {
		for x := 0; x < 1200; x++ {
			srcImg.SetNRGBA(x, y, color.NRGBA{R: uint8(x % 256), G: uint8(y % 256), B: 200, A: 255})
		}
	}
	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, srcImg); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}

	fileID := uuid.New()
	ctx := context.Background()
	thumbKey, err := svc.GenerateThumbnail(ctx, 42, fileID, bytes.NewReader(pngBuf.Bytes()))
	if err != nil {
		t.Fatalf("GenerateThumbnail: %v", err)
	}
	if thumbKey == "" {
		t.Fatalf("expected non-empty thumbnail key")
	}

	var outBuf bytes.Buffer
	file := &models.File{
		ID:           fileID,
		UserID:       42,
		HasThumbnail: true,
		ThumbnailKey: thumbKey,
	}
	if err := svc.GetThumbnail(ctx, file, &outBuf); err != nil {
		t.Fatalf("GetThumbnail: %v", err)
	}

	decoded, err := jpeg.Decode(bytes.NewReader(outBuf.Bytes()))
	if err != nil {
		t.Fatalf("jpeg.Decode: %v", err)
	}
	bounds := decoded.Bounds()
	if bounds.Dx() != 480 || bounds.Dy() != 240 {
		t.Fatalf("expected 480x240 resized thumbnail, got %dx%d", bounds.Dx(), bounds.Dy())
	}
}

func TestThumbnailKeyRingMultiEpochAndE2EERejection(t *testing.T) {
	backend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}

	kek0, err := crypto.GenerateRandomKEK()
	if err != nil {
		t.Fatalf("GenerateRandomKEK(0): %v", err)
	}
	kek1, err := crypto.GenerateRandomKEK()
	if err != nil {
		t.Fatalf("GenerateRandomKEK(1): %v", err)
	}

	kr, err := crypto.NewKeyRing(0, kek0)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	svc, err := NewThumbnailServiceWithKeyRing(backend, kr)
	if err != nil {
		t.Fatalf("NewThumbnailServiceWithKeyRing: %v", err)
	}

	// Build a valid PNG source image encrypted under KEK epoch 0.
	srcImg := image.NewNRGBA(image.Rect(0, 0, 800, 400))
	for y := 0; y < 400; y++ {
		for x := 0; x < 800; x++ {
			srcImg.SetNRGBA(x, y, color.NRGBA{R: 50, G: 150, B: 220, A: 255})
		}
	}
	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, srcImg); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}

	ctx := context.Background()
	fileID := uuid.New()
	objectKey := "users/7/" + fileID.String() + ".enc"
	var encSrc bytes.Buffer
	encSize, _, err := crypto.EncryptStreamWithKeyRing(kr, objectKey, int64(pngBuf.Len()), bytes.NewReader(pngBuf.Bytes()), &encSrc)
	if err != nil {
		t.Fatalf("EncryptStreamWithKeyRing: %v", err)
	}
	if err := backend.Put(ctx, objectKey, bytes.NewReader(encSrc.Bytes()), encSize); err != nil {
		t.Fatalf("backend.Put: %v", err)
	}

	// Rotate KeyRing to epoch 1 before generating thumbnail:
	// GenerateForFile must decrypt source with epoch 0 and encrypt thumbnail with epoch 1.
	if err := kr.Add(1, kek1, true); err != nil {
		t.Fatalf("kr.Add(1): %v", err)
	}

	file := &models.File{
		ID:        fileID,
		UserID:    7,
		ObjectKey: objectKey,
		MimeType:  "image/png",
		Size:      int64(pngBuf.Len()),
	}

	thumbKey, err := svc.GenerateForFile(ctx, file)
	if err != nil {
		t.Fatalf("GenerateForFile across epochs: %v", err)
	}

	// Verify thumbnail header is tagged with KEKID=1.
	hdrRC, err := backend.GetRange(ctx, thumbKey, 0, crypto.HeaderSize)
	if err != nil {
		t.Fatalf("GetRange thumbnail header: %v", err)
	}
	hdrBytes := make([]byte, crypto.HeaderSize)
	if _, err := io.ReadFull(hdrRC, hdrBytes); err != nil {
		_ = hdrRC.Close()
		t.Fatalf("read thumbnail header: %v", err)
	}
	_ = hdrRC.Close()
	hdrMeta, err := crypto.ParseHeaderMetadata(hdrBytes)
	if err != nil {
		t.Fatalf("ParseHeaderMetadata: %v", err)
	}
	if hdrMeta.KEKID != 1 {
		t.Fatalf("expected thumbnail KEKID=1, got %d", hdrMeta.KEKID)
	}

	// Rotate again to epoch 2 and ensure GetThumbnail still decrypts epoch-1 thumbnail.
	kek2, err := crypto.GenerateRandomKEK()
	if err != nil {
		t.Fatalf("GenerateRandomKEK(2): %v", err)
	}
	if err := kr.Add(2, kek2, true); err != nil {
		t.Fatalf("kr.Add(2): %v", err)
	}

	file.HasThumbnail = true
	file.ThumbnailKey = thumbKey
	var thumbOut bytes.Buffer
	if err := svc.GetThumbnail(ctx, file, &thumbOut); err != nil {
		t.Fatalf("GetThumbnail after rotation: %v", err)
	}
	decoded, err := jpeg.Decode(bytes.NewReader(thumbOut.Bytes()))
	if err != nil {
		t.Fatalf("jpeg.Decode: %v", err)
	}
	if decoded.Bounds().Dx() != 480 || decoded.Bounds().Dy() != 240 {
		t.Fatalf("expected 480x240 thumbnail, got %dx%d", decoded.Bounds().Dx(), decoded.Bounds().Dy())
	}

	// Offline E2EE files must be rejected immediately by GenerateForFile.
	e2eeFile := &models.File{
		ID:        uuid.New(),
		UserID:    7,
		ObjectKey: objectKey,
		MimeType:  "image/png",
		Size:      int64(pngBuf.Len()),
		IsE2EE:    true,
	}
	if _, err := svc.GenerateForFile(ctx, e2eeFile); err == nil {
		t.Fatalf("expected error for IsE2EE file in GenerateForFile")
	} else if !errors.Is(err, crypto.ErrE2EEFile) {
		t.Fatalf("expected crypto.ErrE2EEFile, got %v", err)
	}
}

func injectOrientationEXIFJPEG(t *testing.T, img image.Image, orientation uint16) []byte {
	t.Helper()
	var jpgBuf bytes.Buffer
	if err := jpeg.Encode(&jpgBuf, img, &jpeg.Options{Quality: 90}); err != nil {
		t.Fatalf("jpeg.Encode: %v", err)
	}
	raw := jpgBuf.Bytes()

	// Minimal LittleEndian TIFF with 1 IFD0 entry: Orientation (0x0112), SHORT (3), count=1.
	var tiff bytes.Buffer
	tiff.WriteString("II")
	_ = binary.Write(&tiff, binary.LittleEndian, uint16(42))
	_ = binary.Write(&tiff, binary.LittleEndian, uint32(8)) // IFD0 offset
	_ = binary.Write(&tiff, binary.LittleEndian, uint16(1)) // 1 entry
	_ = binary.Write(&tiff, binary.LittleEndian, uint16(0x0112))
	_ = binary.Write(&tiff, binary.LittleEndian, uint16(3))
	_ = binary.Write(&tiff, binary.LittleEndian, uint32(1))
	_ = binary.Write(&tiff, binary.LittleEndian, orientation)
	_ = binary.Write(&tiff, binary.LittleEndian, uint16(0)) // pad inline value to 4 bytes
	_ = binary.Write(&tiff, binary.LittleEndian, uint32(0)) // next IFD offset = 0

	app1 := append([]byte("Exif\x00\x00"), tiff.Bytes()...)
	var out bytes.Buffer
	out.Write(raw[:2]) // SOI
	out.Write([]byte{0xFF, 0xE1})
	_ = binary.Write(&out, binary.BigEndian, uint16(len(app1)+2))
	out.Write(app1)
	out.Write(raw[2:])
	return out.Bytes()
}

func TestThumbnailEXIFOrientation6AutoRotate(t *testing.T) {
	backend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	kek, err := crypto.GenerateRandomKEK()
	if err != nil {
		t.Fatalf("GenerateRandomKEK: %v", err)
	}
	svc, err := NewThumbnailService(backend, kek)
	if err != nil {
		t.Fatalf("NewThumbnailService: %v", err)
	}

	// Encoded as landscape 800x400 with red top-left half (x < 400) and blue right half (x >= 400),
	// tagged with EXIF Orientation=6 (Rotate 90° CW -> visual portrait 400x800, red on top, blue on bottom).
	srcImg := image.NewRGBA(image.Rect(0, 0, 800, 400))
	for y := 0; y < 400; y++ {
		for x := 0; x < 800; x++ {
			if x < 400 {
				srcImg.SetRGBA(x, y, color.RGBA{R: 220, G: 20, B: 20, A: 255})
			} else {
				srcImg.SetRGBA(x, y, color.RGBA{R: 20, G: 20, B: 220, A: 255})
			}
		}
	}
	jpgWithEXIF := injectOrientationEXIFJPEG(t, srcImg, 6)

	ctx := context.Background()
	fileID := uuid.New()
	thumbKey, err := svc.GenerateThumbnail(ctx, 1, fileID, bytes.NewReader(jpgWithEXIF))
	if err != nil {
		t.Fatalf("GenerateThumbnail(orientation=6): %v", err)
	}

	var outBuf bytes.Buffer
	if err := svc.GetThumbnail(ctx, &models.File{
		ID:           fileID,
		UserID:       1,
		HasThumbnail: true,
		ThumbnailKey: thumbKey,
	}, &outBuf); err != nil {
		t.Fatalf("GetThumbnail: %v", err)
	}

	decoded, err := jpeg.Decode(bytes.NewReader(outBuf.Bytes()))
	if err != nil {
		t.Fatalf("jpeg.Decode: %v", err)
	}
	dstW := decoded.Bounds().Dx()
	dstH := decoded.Bounds().Dy()
	if dstH <= dstW || dstW != 240 || dstH != 480 {
		t.Fatalf("expected portrait 240x480 thumbnail (dstH > dstW) after Orientation=6 rotation, got %dx%d", dstW, dstH)
	}

	// Verify 90° CW pixel orientation: top should be predominantly red, bottom predominantly blue.
	topR, _, topB, _ := decoded.At(dstW/2, 40).RGBA()
	botR, _, botB, _ := decoded.At(dstW/2, dstH-40).RGBA()
	if topR <= topB {
		t.Fatalf("expected rotated top region to be red (R > B), got R=%d B=%d", topR, topB)
	}
	if botB <= botR {
		t.Fatalf("expected rotated bottom region to be blue (B > R), got R=%d B=%d", botR, botB)
	}
}

func TestThumbnailFailClosedOnUnparseableConfigHeader(t *testing.T) {
	backend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	kek, err := crypto.GenerateRandomKEK()
	if err != nil {
		t.Fatalf("GenerateRandomKEK: %v", err)
	}
	svc, err := NewThumbnailService(backend, kek)
	if err != nil {
		t.Fatalf("NewThumbnailService: %v", err)
	}

	// Build a valid JPEG whose SOF0 frame is pushed past the 1 MiB header peek budget using
	// 18 x 60 KiB APP2 padding segments (~1.08 MiB). DecodeConfig on the first 1 MiB MUST fail
	// closed instead of falling through blindly to full image.Decode.
	srcImg := image.NewRGBA(image.Rect(0, 0, 64, 64))
	var baseJPG bytes.Buffer
	if err := jpeg.Encode(&baseJPG, srcImg, &jpeg.Options{Quality: 80}); err != nil {
		t.Fatalf("jpeg.Encode: %v", err)
	}
	raw := baseJPG.Bytes()

	var padded bytes.Buffer
	padded.Write(raw[:2]) // SOI
	padPayload := bytes.Repeat([]byte{0x00}, 60*1024)
	for range 18 {
		padded.Write([]byte{0xFF, 0xE2}) // APP2
		_ = binary.Write(&padded, binary.BigEndian, uint16(len(padPayload)+2))
		padded.Write(padPayload)
	}
	padded.Write(raw[2:])

	if _, err := svc.GenerateThumbnail(context.Background(), 1, uuid.New(), bytes.NewReader(padded.Bytes())); err == nil {
		t.Fatalf("expected GenerateThumbnail to fail closed when image config is beyond 1 MiB header peek")
	}
}

type slowCountingStorageBackend struct {
	storage.Backend
	getCalls atomic.Int32
	putCalls atomic.Int32
	delay    time.Duration
}

func (b *slowCountingStorageBackend) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	b.getCalls.Add(1)
	if b.delay > 0 {
		time.Sleep(b.delay)
	}
	return b.Backend.Get(ctx, key)
}

func (b *slowCountingStorageBackend) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	b.putCalls.Add(1)
	return b.Backend.Put(ctx, key, r, size)
}

func TestThumbnailGenerateForFileSingleflightDeduplication(t *testing.T) {
	local, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	kek, err := crypto.GenerateRandomKEK()
	if err != nil {
		t.Fatalf("GenerateRandomKEK: %v", err)
	}
	kr, err := crypto.NewKeyRing(0, kek)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	// Store an encrypted source image directly in local backend before wrapping with slowCountingStorageBackend.
	srcImg := image.NewRGBA(image.Rect(0, 0, 600, 400))
	for y := 0; y < 400; y++ {
		for x := 0; x < 600; x++ {
			srcImg.SetRGBA(x, y, color.RGBA{R: 40, G: 180, B: 90, A: 255})
		}
	}
	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, srcImg); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}

	ctx := context.Background()
	fileID := uuid.New()
	objectKey := "users/9/" + fileID.String() + ".enc"
	var encSrc bytes.Buffer
	encSize, _, err := crypto.EncryptStreamWithKeyRing(kr, objectKey, int64(pngBuf.Len()), bytes.NewReader(pngBuf.Bytes()), &encSrc)
	if err != nil {
		t.Fatalf("EncryptStreamWithKeyRing: %v", err)
	}
	if err := local.Put(ctx, objectKey, bytes.NewReader(encSrc.Bytes()), encSize); err != nil {
		t.Fatalf("local.Put: %v", err)
	}

	counting := &slowCountingStorageBackend{
		Backend: local,
		delay:   60 * time.Millisecond,
	}
	svc, err := NewThumbnailServiceWithKeyRing(counting, kr)
	if err != nil {
		t.Fatalf("NewThumbnailServiceWithKeyRing: %v", err)
	}

	file := &models.File{
		ID:        fileID,
		UserID:    9,
		ObjectKey: objectKey,
		MimeType:  "image/png",
		Size:      int64(pngBuf.Len()),
	}

	const workers = 10
	results := make([]string, workers)
	errs := make([]error, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			results[idx], errs[idx] = svc.GenerateForFile(ctx, file)
		}(i)
	}
	close(start)
	wg.Wait()

	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d failed: %v", i, errs[i])
		}
		if results[i] == "" || results[i] != results[0] {
			t.Fatalf("worker %d got thumbKey=%q, want shared %q", i, results[i], results[0])
		}
	}
	if got := counting.getCalls.Load(); got != 1 {
		t.Fatalf("expected singleflight to coalesce storage Get calls to 1, got %d", got)
	}
	if got := counting.putCalls.Load(); got != 1 {
		t.Fatalf("expected singleflight to coalesce storage Put calls to 1, got %d", got)
	}
}

func buildMinimalPNGHeader(width, height uint32, bitDepth, colorType byte) []byte {
	var buf bytes.Buffer
	// PNG signature
	buf.Write([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'})
	// IHDR chunk (length = 13)
	var ihdr [13]byte
	binary.BigEndian.PutUint32(ihdr[0:4], width)
	binary.BigEndian.PutUint32(ihdr[4:8], height)
	ihdr[8] = bitDepth
	ihdr[9] = colorType
	ihdr[10] = 0 // compression
	ihdr[11] = 0 // filter
	ihdr[12] = 0 // interlace
	_ = binary.Write(&buf, binary.BigEndian, uint32(13))
	buf.WriteString("IHDR")
	buf.Write(ihdr[:])
	// CRC32 over "IHDR" + ihdr data
	crcInput := append([]byte("IHDR"), ihdr[:]...)
	var crc uint32 = 0xffffffff
	for _, b := range crcInput {
		crc ^= uint32(b)
		for range 8 {
			if crc&1 != 0 {
				crc = (crc >> 1) ^ 0xedb88320
			} else {
				crc >>= 1
			}
		}
	}
	_ = binary.Write(&buf, binary.BigEndian, ^crc)
	return buf.Bytes()
}

func TestThumbnailRejectsHuge16BitPNG(t *testing.T) {
	backend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	kek, err := crypto.GenerateRandomKEK()
	if err != nil {
		t.Fatalf("GenerateRandomKEK: %v", err)
	}
	svc, err := NewThumbnailService(backend, kek)
	if err != nil {
		t.Fatalf("NewThumbnailService: %v", err)
	}

	// 8000x8000 16-bit RGBA PNG = 64 MP (within pixel limit) * 8 B/px = 512 MB > 192 MiB cap (SEC-14).
	huge16BitPNG := buildMinimalPNGHeader(8000, 8000, 16, 6) // bitDepth=16, colorType=6 (RGBA64/NRGBA64)
	if _, err := svc.GenerateThumbnail(context.Background(), 1, uuid.New(), bytes.NewReader(huge16BitPNG)); err == nil {
		t.Fatalf("expected 8000x8000 16-bit RGBA PNG (512 MB decoded) to be rejected before full decode")
	} else if !bytes.Contains([]byte(err.Error()), []byte("safety limit")) {
		t.Fatalf("expected safety limit rejection error, got: %v", err)
	}

	// A normal 16-bit NRGBA64 PNG within budget should still succeed cleanly.
	small16 := image.NewNRGBA64(image.Rect(0, 0, 200, 100))
	for y := 0; y < 100; y++ {
		for x := 0; x < 200; x++ {
			small16.SetNRGBA64(x, y, color.NRGBA64{R: 40000, G: 20000, B: 10000, A: 65535})
		}
	}
	var smallBuf bytes.Buffer
	if err := png.Encode(&smallBuf, small16); err != nil {
		t.Fatalf("png.Encode(small16): %v", err)
	}
	if key, err := svc.GenerateThumbnail(context.Background(), 1, uuid.New(), bytes.NewReader(smallBuf.Bytes())); err != nil || key == "" {
		t.Fatalf("expected small 16-bit PNG to succeed, key=%q err=%v", key, err)
	}
}

type concurrencyTrackingBackend struct {
	storage.Backend
	inFlight    atomic.Int32
	maxInFlight atomic.Int32
	delay       time.Duration
}

func (b *concurrencyTrackingBackend) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	cur := b.inFlight.Add(1)
	for {
		prev := b.maxInFlight.Load()
		if cur <= prev || b.maxInFlight.CompareAndSwap(prev, cur) {
			break
		}
	}
	time.Sleep(b.delay)
	rc, size, err := b.Backend.Get(ctx, key)
	if err != nil {
		b.inFlight.Add(-1)
		return nil, 0, err
	}
	return &trackingReadCloser{
		ReadCloser: rc,
		onClose:    func() { b.inFlight.Add(-1) },
	}, size, nil
}

type trackingReadCloser struct {
	io.ReadCloser
	once    sync.Once
	onClose func()
}

func (t *trackingReadCloser) Close() error {
	err := t.ReadCloser.Close()
	t.once.Do(t.onClose)
	return err
}

func TestThumbnailService_PrePeekSemaphoreCapsConcurrentGets(t *testing.T) {
	local, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	kek, err := crypto.GenerateRandomKEK()
	if err != nil {
		t.Fatalf("GenerateRandomKEK: %v", err)
	}
	kr, err := crypto.NewKeyRing(0, kek)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	srcImg := image.NewRGBA(image.Rect(0, 0, 120, 80))
	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, srcImg); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}

	ctx := context.Background()
	const burst = 20
	files := make([]*models.File, burst)
	for i := 0; i < burst; i++ {
		id := uuid.New()
		key := "users/3/" + id.String() + ".enc"
		var enc bytes.Buffer
		encSize, _, encErr := crypto.EncryptStreamWithKeyRing(kr, key, int64(pngBuf.Len()), bytes.NewReader(pngBuf.Bytes()), &enc)
		if encErr != nil {
			t.Fatalf("EncryptStreamWithKeyRing(%d): %v", i, encErr)
		}
		if putErr := local.Put(ctx, key, bytes.NewReader(enc.Bytes()), encSize); putErr != nil {
			t.Fatalf("Put(%d): %v", i, putErr)
		}
		files[i] = &models.File{
			ID:        id,
			UserID:    3,
			ObjectKey: key,
			MimeType:  "image/png",
			Size:      int64(pngBuf.Len()),
		}
	}

	tracker := &concurrencyTrackingBackend{
		Backend: local,
		delay:   35 * time.Millisecond,
	}
	svc, err := NewThumbnailServiceWithKeyRing(tracker, kr)
	if err != nil {
		t.Fatalf("NewThumbnailServiceWithKeyRing: %v", err)
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make([]error, burst)
	for i := 0; i < burst; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			_, errs[idx] = svc.GenerateForFile(ctx, files[idx])
		}(i)
	}
	close(start)
	wg.Wait()

	for i, genErr := range errs {
		if genErr != nil {
			t.Fatalf("burst worker %d failed: %v", i, genErr)
		}
	}
	if peak := tracker.maxInFlight.Load(); peak > maxPrePeekConcurrency {
		t.Fatalf("P1-8: peak concurrent storageBackend.Get = %d, exceeds prePeekSem cap %d", peak, maxPrePeekConcurrency)
	}
}
