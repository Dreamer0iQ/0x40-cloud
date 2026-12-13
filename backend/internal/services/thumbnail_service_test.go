package services

import (
	"bytes"
	"context"
	"crypto/rand"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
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
