package services

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"io"
	"testing"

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
