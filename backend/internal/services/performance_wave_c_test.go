package services

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"image"
	"image/color"
	"image/jpeg"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

type spyBatchStorageBackend struct {
	*storage.LocalBackend
	getRangeCalls    atomic.Int32
	deleteCalls      atomic.Int32
	deleteBatchCalls atomic.Int32
	deleteBatchKeys  atomic.Int32
}

var _ storage.BatchDeleter = (*spyBatchStorageBackend)(nil)

func (b *spyBatchStorageBackend) GetRange(ctx context.Context, key string, offset, length int64) (io.ReadCloser, error) {
	b.getRangeCalls.Add(1)
	return b.LocalBackend.GetRange(ctx, key, offset, length)
}

func (b *spyBatchStorageBackend) Delete(ctx context.Context, key string) error {
	b.deleteCalls.Add(1)
	return b.LocalBackend.Delete(ctx, key)
}

func (b *spyBatchStorageBackend) DeleteBatch(ctx context.Context, keys []string) (int, error) {
	b.deleteBatchCalls.Add(1)
	b.deleteBatchKeys.Add(int32(len(keys)))
	return b.LocalBackend.DeleteBatch(ctx, keys)
}

func setupSQLiteFileAndUploadServices(t *testing.T) (*gorm.DB, *FileService, *UploadService, *spyBatchStorageBackend, *models.User, string) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open(sqlite): %v", err)
	}
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	if err := config.RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}

	user := &models.User{
		Username: "wavec",
		Email:    "wavec@example.com",
		Password: "hash",
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	baseDir := t.TempDir()
	local, err := storage.NewLocalBackend(baseDir)
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	spy := &spyBatchStorageBackend{LocalBackend: local}

	fileRepo := repositories.NewFileRepository(db)
	starRepo := repositories.NewStarredFileRepository(db)
	starFolderRepo := repositories.NewStarredFolderRepository(db)
	userRepo := repositories.NewUserRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)
	cfg := &config.Config{
		Storage: config.StorageConfig{
			Limit:         500 * 1024 * 1024,
			MaxUploadSize: 100 * 1024 * 1024,
		},
	}
	settingsSvc := NewSettingsService(settingsRepo, userRepo, cfg)
	masterKey := makeTestMasterKey(0x77)

	thumbSvc, err := NewThumbnailService(spy, masterKey)
	if err != nil {
		t.Fatalf("NewThumbnailService: %v", err)
	}
	fileSvc, err := NewFileService(fileRepo, starRepo, starFolderRepo, spy, masterKey, settingsSvc, thumbSvc)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}
	uploadSvc, err := NewUploadService(nil, fileSvc, settingsSvc, t.TempDir())
	if err != nil {
		t.Fatalf("NewUploadService: %v", err)
	}
	return db, fileSvc, uploadSvc, spy, user, baseDir
}

func TestFileService_HeaderCacheReducesRangeRoundTrips(t *testing.T) {
	ctx := context.Background()
	_, fileSvc, _, spy, user, _ := setupSQLiteFileAndUploadServices(t)

	// Upload a 150 KiB binary (incompressible) file.
	payload := make([]byte, 150*1024)
	for i := range payload {
		payload[i] = byte((i*31 + 17) & 0xFF)
	}
	f, err := fileSvc.StoreFromReader(ctx, user.ID, "movie.mp4", "/", "", int64(len(payload)), "video/mp4", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("StoreFromReader: %v", err)
	}
	if f.IsCompressed {
		t.Fatalf("video/mp4 must not be compressed")
	}

	// First Range 206 request: cache MISS -> 2 GetRange calls (128B header + ciphertext chunk range).
	spy.getRangeCalls.Store(0)
	var r1 bytes.Buffer
	if err := fileSvc.StreamFile(ctx, f, &utils.ByteRange{Start: 100, End: 500}, &r1); err != nil {
		t.Fatalf("StreamFile range #1: %v", err)
	}
	if !bytes.Equal(r1.Bytes(), payload[100:501]) {
		t.Fatalf("range #1 mismatch")
	}
	if got := spy.getRangeCalls.Load(); got != 2 {
		t.Fatalf("expected 2 GetRange calls on cold HeaderCache, got %d", got)
	}

	// Second & third Range 206 requests: cache HIT -> ONLY 1 GetRange call each!
	for i, br := range []utils.ByteRange{{Start: 65500, End: 70000}, {Start: 140000, End: 150*1024 - 1}} {
		spy.getRangeCalls.Store(0)
		var buf bytes.Buffer
		if err := fileSvc.StreamFile(ctx, f, &br, &buf); err != nil {
			t.Fatalf("StreamFile range #%d: %v", i+2, err)
		}
		if !bytes.Equal(buf.Bytes(), payload[br.Start:br.End+1]) {
			t.Fatalf("range #%d mismatch", i+2)
		}
		if got := spy.getRangeCalls.Load(); got != 1 {
			t.Fatalf("range #%d expected 1 GetRange call on warm HeaderCache, got %d", i+2, got)
		}
	}

	// Deleting the file permanently must evict its key from HeaderCache.
	if err := fileSvc.DeleteFilePermanently(ctx, f.ID, user.ID); err != nil {
		t.Fatalf("DeleteFilePermanently: %v", err)
	}
	if _, ok := fileSvc.headerCache.Get(f.ObjectKey); ok {
		t.Fatalf("expected deleted object key to be evicted from HeaderCache")
	}
}

func TestFileService_AdaptiveZstdUploadAndRange206(t *testing.T) {
	ctx := context.Background()
	_, fileSvc, _, spy, user, _ := setupSQLiteFileAndUploadServices(t)

	// Upload a compressible ~180 KiB JSON file.
	plain := []byte(strings.Repeat(`{"service":"0x40-cloud","wave":"C","ok":true,"index":1234567890}`+"\n", 3000))
	wantSum := sha256.Sum256(plain)
	wantSHA := hex.EncodeToString(wantSum[:])

	f, err := fileSvc.StoreFromReader(ctx, user.ID, "telemetry.json", "/Logs/", "", int64(len(plain)), "application/json", bytes.NewReader(plain))
	if err != nil {
		t.Fatalf("StoreFromReader: %v", err)
	}
	if !f.IsCompressed {
		t.Fatalf("expected IsCompressed=true for compressible JSON upload")
	}
	if f.SHA256 != wantSHA {
		t.Fatalf("SHA256=%s, want uncompressed %s", f.SHA256, wantSHA)
	}
	if f.EncryptedSize >= f.Size/2 {
		t.Fatalf("expected EncryptedSize (%d) << Size (%d)", f.EncryptedSize, f.Size)
	}

	// Full download populates HeaderCache and matches uncompressed plaintext byte-for-byte.
	var fullOut bytes.Buffer
	if err := fileSvc.StreamFile(ctx, f, nil, &fullOut); err != nil {
		t.Fatalf("StreamFile(full): %v", err)
	}
	if !bytes.Equal(fullOut.Bytes(), plain) {
		t.Fatalf("full decrypted output mismatch")
	}

	// P1-7 Security: Range requests on Zstd-compressed streams ignore Range parameters
	// and return the full stream (IsRange() == false) with 1 GetRange call (warm HeaderCache)
	// so tiny byte-range probes cannot trigger Zstd decompression amplification.
	ranges := []utils.ByteRange{
		{Start: 0, End: 0},
		{Start: 0, End: 127},
		{Start: 50000, End: 54321},
		{Start: int64(len(plain)) - 256, End: int64(len(plain)) - 1},
	}
	for _, br := range ranges {
		spy.getRangeCalls.Store(0)
		prepared, err := fileSvc.PrepareFileStream(ctx, f, &br)
		if err != nil {
			t.Fatalf("PrepareFileStream(compressed range %d-%d): %v", br.Start, br.End, err)
		}
		if !prepared.IsCompressed() {
			prepared.Close()
			t.Fatalf("expected IsCompressed()=true for compressed stream")
		}
		if prepared.IsRange() {
			prepared.Close()
			t.Fatalf("expected IsRange()=false when Range requested on compressed stream")
		}
		var part bytes.Buffer
		err = prepared.StreamTo(&part)
		prepared.Close()
		if err != nil {
			t.Fatalf("StreamTo(compressed range %d-%d): %v", br.Start, br.End, err)
		}
		if !bytes.Equal(part.Bytes(), plain) {
			t.Fatalf("compressed range %d-%d expected full stream (%d bytes), got %d bytes", br.Start, br.End, len(plain), part.Len())
		}
		if got := spy.getRangeCalls.Load(); got != 1 {
			t.Fatalf("compressed range %d-%d expected 1 GetRange call with warm HeaderCache, got %d", br.Start, br.End, got)
		}
	}
}

func buildTestEXIFJPEG(t *testing.T, makeStr, modelStr, dateOrig string, orientation uint16, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetRGBA(x, y, color.RGBA{R: 100, G: 150, B: 200, A: 255})
		}
	}
	var jpgBuf bytes.Buffer
	if err := jpeg.Encode(&jpgBuf, img, &jpeg.Options{Quality: 85}); err != nil {
		t.Fatalf("jpeg.Encode: %v", err)
	}
	raw := jpgBuf.Bytes()

	bo := binary.LittleEndian
	var tiff bytes.Buffer
	tiff.WriteString("II")
	_ = binary.Write(&tiff, bo, uint16(42))
	_ = binary.Write(&tiff, bo, uint32(8))

	makeBytes := append([]byte(makeStr), 0)
	modelBytes := append([]byte(modelStr), 0)
	dateBytes := append([]byte(dateOrig), 0)
	latRef := []byte{'N', 0}
	lonRef := []byte{'W', 0}

	// Layout:
	// IFD0 at 8: 5 entries (Make, Model, Orientation, ExifIFD, GPSIFD) -> size = 2 + 5*12 + 4 = 66 (ends at 74)
	// Data area for IFD0 strings (>4 bytes) starts at 74
	makeOff := uint32(74)
	nextOff := makeOff
	if len(makeBytes) > 4 {
		nextOff += uint32(len(makeBytes))
	}
	modelOff := nextOff
	if len(modelBytes) > 4 {
		nextOff += uint32(len(modelBytes))
	}
	exifIFDOff := nextOff
	// ExifIFD: 1 entry (DateTimeOriginal) -> size = 2 + 12 + 4 = 18
	dateOff := exifIFDOff + 18
	gpsIFDOff := dateOff + uint32(len(dateBytes))
	// GPSIFD: 4 entries (LatRef, Lat, LonRef, Lon) -> size = 2 + 4*12 + 4 = 54
	latDataOff := gpsIFDOff + 54
	lonDataOff := latDataOff + 24

	writeValOrOff := func(data []byte, off uint32) {
		if len(data) <= 4 {
			var inline [4]byte
			copy(inline[:], data)
			tiff.Write(inline[:])
		} else {
			_ = binary.Write(&tiff, bo, off)
		}
	}

	// Write IFD0
	_ = binary.Write(&tiff, bo, uint16(5))
	// Make
	_ = binary.Write(&tiff, bo, uint16(0x010F))
	_ = binary.Write(&tiff, bo, uint16(2))
	_ = binary.Write(&tiff, bo, uint32(len(makeBytes)))
	writeValOrOff(makeBytes, makeOff)
	// Model
	_ = binary.Write(&tiff, bo, uint16(0x0110))
	_ = binary.Write(&tiff, bo, uint16(2))
	_ = binary.Write(&tiff, bo, uint32(len(modelBytes)))
	writeValOrOff(modelBytes, modelOff)
	// Orientation
	_ = binary.Write(&tiff, bo, uint16(0x0112))
	_ = binary.Write(&tiff, bo, uint16(3))
	_ = binary.Write(&tiff, bo, uint32(1))
	_ = binary.Write(&tiff, bo, orientation)
	_ = binary.Write(&tiff, bo, uint16(0))
	// ExifIFD ptr
	_ = binary.Write(&tiff, bo, uint16(0x8769))
	_ = binary.Write(&tiff, bo, uint16(4))
	_ = binary.Write(&tiff, bo, uint32(1))
	_ = binary.Write(&tiff, bo, exifIFDOff)
	// GPSIFD ptr
	_ = binary.Write(&tiff, bo, uint16(0x8825))
	_ = binary.Write(&tiff, bo, uint16(4))
	_ = binary.Write(&tiff, bo, uint32(1))
	_ = binary.Write(&tiff, bo, gpsIFDOff)
	_ = binary.Write(&tiff, bo, uint32(0)) // next IFD

	if len(makeBytes) > 4 {
		tiff.Write(makeBytes)
	}
	if len(modelBytes) > 4 {
		tiff.Write(modelBytes)
	}

	// ExifIFD
	_ = binary.Write(&tiff, bo, uint16(1))
	_ = binary.Write(&tiff, bo, uint16(0x9003))
	_ = binary.Write(&tiff, bo, uint16(2))
	_ = binary.Write(&tiff, bo, uint32(len(dateBytes)))
	_ = binary.Write(&tiff, bo, dateOff)
	_ = binary.Write(&tiff, bo, uint32(0))
	tiff.Write(dateBytes)

	// GPSIFD
	_ = binary.Write(&tiff, bo, uint16(4))
	// LatRef
	_ = binary.Write(&tiff, bo, uint16(0x0001))
	_ = binary.Write(&tiff, bo, uint16(2))
	_ = binary.Write(&tiff, bo, uint32(2))
	tiff.Write(latRef)
	tiff.Write([]byte{0, 0})
	// Lat (37 deg 30 min 0 sec = 37.5)
	_ = binary.Write(&tiff, bo, uint16(0x0002))
	_ = binary.Write(&tiff, bo, uint16(5))
	_ = binary.Write(&tiff, bo, uint32(3))
	_ = binary.Write(&tiff, bo, latDataOff)
	// LonRef
	_ = binary.Write(&tiff, bo, uint16(0x0003))
	_ = binary.Write(&tiff, bo, uint16(2))
	_ = binary.Write(&tiff, bo, uint32(2))
	tiff.Write(lonRef)
	tiff.Write([]byte{0, 0})
	// Lon (122 deg 15 min 0 sec = -122.25)
	_ = binary.Write(&tiff, bo, uint16(0x0004))
	_ = binary.Write(&tiff, bo, uint16(5))
	_ = binary.Write(&tiff, bo, uint32(3))
	_ = binary.Write(&tiff, bo, lonDataOff)
	_ = binary.Write(&tiff, bo, uint32(0))

	// Lat rationals
	for _, r := range [][2]uint32{{37, 1}, {30, 1}, {0, 1}} {
		_ = binary.Write(&tiff, bo, r[0])
		_ = binary.Write(&tiff, bo, r[1])
	}
	// Lon rationals
	for _, r := range [][2]uint32{{122, 1}, {15, 1}, {0, 1}} {
		_ = binary.Write(&tiff, bo, r[0])
		_ = binary.Write(&tiff, bo, r[1])
	}

	app1 := append([]byte("Exif\x00\x00"), tiff.Bytes()...)
	var out bytes.Buffer
	out.Write(raw[:2])
	out.Write([]byte{0xFF, 0xE1})
	_ = binary.Write(&out, binary.BigEndian, uint16(len(app1)+2))
	out.Write(app1)
	out.Write(raw[2:])
	return out.Bytes()
}

func TestFileService_EXIFExtractionAndMediaTimeline(t *testing.T) {
	ctx := context.Background()
	_, fileSvc, _, _, user, _ := setupSQLiteFileAndUploadServices(t)

	jpg1 := buildTestEXIFJPEG(t, "Leica", "Q3", "2026:03:10 10:20:30", 6, 320, 200)
	f1, err := fileSvc.StoreFromReader(ctx, user.ID, "street.jpg", "/Photos/", "", int64(len(jpg1)), "image/jpeg", bytes.NewReader(jpg1))
	if err != nil {
		t.Fatalf("StoreFromReader(jpg1): %v", err)
	}
	if f1.CameraMake != "Leica" || f1.CameraModel != "Q3" || f1.Orientation != 6 {
		t.Fatalf("unexpected EXIF camera metadata: make=%q model=%q orientation=%d", f1.CameraMake, f1.CameraModel, f1.Orientation)
	}
	if f1.MediaWidth != 320 || f1.MediaHeight != 200 {
		t.Fatalf("unexpected media dimensions: %dx%d", f1.MediaWidth, f1.MediaHeight)
	}
	if f1.TakenAt == nil || f1.TakenAt.Year() != 2026 || f1.TakenAt.Month() != time.March {
		t.Fatalf("unexpected TakenAt: %v", f1.TakenAt)
	}
	if f1.GPSLat == nil || math.Abs(*f1.GPSLat-37.5) > 1e-6 || f1.GPSLon == nil || math.Abs(*f1.GPSLon-(-122.25)) > 1e-6 {
		t.Fatalf("unexpected GPS: lat=%v lon=%v", f1.GPSLat, f1.GPSLon)
	}

	// Upload a newer photo (EXIF TakenAt 2026-08-01) and a video (no EXIF -> CreatedAt now).
	jpg2 := buildTestEXIFJPEG(t, "Apple", "iPhone", "2026:08:01 08:00:00", 1, 160, 120)
	f2, err := fileSvc.StoreFromReader(ctx, user.ID, "summer.jpg", "/Photos/", "", int64(len(jpg2)), "image/jpeg", bytes.NewReader(jpg2))
	if err != nil {
		t.Fatalf("StoreFromReader(jpg2): %v", err)
	}
	vidData := []byte{0x00, 0x00, 0x00, 0x18, 'f', 't', 'y', 'p', 'm', 'p', '4', '2', 0x00, 0x00, 0x00, 0x00, 'm', 'p', '4', '2', 'i', 's', 'o', 'm'}
	f3, err := fileSvc.StoreFromReader(ctx, user.ID, "clip.mp4", "/Videos/", "", int64(len(vidData)), "video/mp4", bytes.NewReader(vidData))
	if err != nil {
		t.Fatalf("StoreFromReader(vid): %v", err)
	}

	// Page through timeline with limit=2 (video has CreatedAt ~now > jpg2 Aug 2026 > jpg1 Mar 2026).
	p1, err := fileSvc.GetMediaTimeline(user.ID, "all", "", 2)
	if err != nil {
		t.Fatalf("GetMediaTimeline(p1): %v", err)
	}
	if p1.Total != 3 || len(p1.Files) != 2 || !p1.HasMore || p1.NextCursor == "" {
		t.Fatalf("unexpected page 1: total=%d len=%d hasMore=%v cursor=%q", p1.Total, len(p1.Files), p1.HasMore, p1.NextCursor)
	}
	if p1.Files[0].ID != f3.ID || p1.Files[1].ID != f2.ID {
		t.Fatalf("unexpected page 1 order: got [%s, %s], want [%s, %s]", p1.Files[0].ID, p1.Files[1].ID, f3.ID, f2.ID)
	}

	p2, err := fileSvc.GetMediaTimeline(user.ID, "all", p1.NextCursor, 2)
	if err != nil {
		t.Fatalf("GetMediaTimeline(p2): %v", err)
	}
	if p2.Total != 3 || len(p2.Files) != 1 || p2.HasMore || p2.NextCursor != "" {
		t.Fatalf("unexpected page 2: total=%d len=%d hasMore=%v cursor=%q", p2.Total, len(p2.Files), p2.HasMore, p2.NextCursor)
	}
	if p2.Files[0].ID != f1.ID {
		t.Fatalf("unexpected page 2 file: got %s, want %s", p2.Files[0].ID, f1.ID)
	}

	// Invalid cursor must return ErrInvalidInput.
	if _, err := fileSvc.GetMediaTimeline(user.ID, "all", "not-valid-base64!!!", 10); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid cursor, got %v", err)
	}
}

func TestUploadService_PreUploadSHA256Deduplication(t *testing.T) {
	ctx := context.Background()
	_, fileSvc, uploadSvc, _, user, _ := setupSQLiteFileAndUploadServices(t)

	payload := bytes.Repeat([]byte("dedup-payload-0x40-cloud-"), 1024) // ~25 KiB
	sum := sha256.Sum256(payload)
	shaHex := hex.EncodeToString(sum[:])

	orig, err := fileSvc.StoreFromReader(ctx, user.ID, "original.txt", "/Docs/", "", int64(len(payload)), "text/plain", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("StoreFromReader(orig): %v", err)
	}

	// Pre-upload InitUpload with matching SHA256 + Size -> instant server-side CoW dedup!
	res, err := uploadSvc.InitUpload(ctx, user.ID, InitUploadRequest{
		Filename:    "copy-via-dedup.txt",
		Size:        int64(len(payload)),
		MimeType:    "text/plain",
		VirtualPath: "/Backups/",
		SHA256:      shaHex,
	})
	if err != nil {
		t.Fatalf("InitUpload(dedup): %v", err)
	}
	if !res.Deduplicated || res.File == nil {
		t.Fatalf("expected Deduplicated=true with File populated, got %+v", res)
	}
	if res.File.ID == orig.ID || res.File.ObjectKey == orig.ObjectKey {
		t.Fatalf("deduplicated file must have distinct ID & ObjectKey for AAD isolation")
	}
	if res.File.SHA256 != shaHex || res.File.Size != int64(len(payload)) || res.File.VirtualPath != "/Backups/" {
		t.Fatalf("unexpected dedup file metadata: %+v", res.File)
	}

	// Verify deduplicated file decrypts cleanly to identical plaintext.
	var dec bytes.Buffer
	if err := fileSvc.StreamFile(ctx, res.File, nil, &dec); err != nil {
		t.Fatalf("StreamFile(dedup): %v", err)
	}
	if !bytes.Equal(dec.Bytes(), payload) {
		t.Fatalf("deduplicated file plaintext mismatch")
	}

	// Mismatched SHA256 -> normal chunked session (Deduplicated=false, UploadID set).
	miss, err := uploadSvc.InitUpload(ctx, user.ID, InitUploadRequest{
		Filename:    "brand-new.txt",
		Size:        int64(len(payload)),
		MimeType:    "text/plain",
		VirtualPath: "/Backups/",
		SHA256:      strings.Repeat("0", 64),
	})
	if err != nil {
		t.Fatalf("InitUpload(miss): %v", err)
	}
	if miss.Deduplicated || miss.UploadID == "" {
		t.Fatalf("expected normal upload session on SHA miss, got %+v", miss)
	}
	_ = uploadSvc.CancelUpload(ctx, user.ID, miss.UploadID)
}

func TestEmptyTrashAndJanitor_UseDeleteBatch(t *testing.T) {
	ctx := context.Background()
	db, fileSvc, _, spy, user, baseDir := setupSQLiteFileAndUploadServices(t)

	// Upload 3 files, soft-delete them, then EmptyTrash -> must use DeleteBatch!
	for i := 0; i < 3; i++ {
		f, err := fileSvc.StoreFromReader(ctx, user.ID, "trash-"+uuid.New().String()+".bin", "/", "", 64, "application/octet-stream", bytes.NewReader(bytes.Repeat([]byte("Z"), 64)))
		if err != nil {
			t.Fatalf("StoreFromReader(%d): %v", i, err)
		}
		if err := fileSvc.DeleteFile(f.ID, user.ID); err != nil {
			t.Fatalf("DeleteFile(%d): %v", i, err)
		}
	}

	spy.deleteCalls.Store(0)
	spy.deleteBatchCalls.Store(0)
	spy.deleteBatchKeys.Store(0)

	deletedCount, err := fileSvc.EmptyTrash(ctx, user.ID)
	if err != nil {
		t.Fatalf("EmptyTrash: %v", err)
	}
	if deletedCount != 3 {
		t.Fatalf("EmptyTrash deletedCount=%d, want 3", deletedCount)
	}
	if spy.deleteBatchCalls.Load() != 1 || spy.deleteBatchKeys.Load() != 3 {
		t.Fatalf("expected 1 DeleteBatch call with 3 keys, got calls=%d keys=%d", spy.deleteBatchCalls.Load(), spy.deleteBatchKeys.Load())
	}
	if spy.deleteCalls.Load() != 0 {
		t.Fatalf("expected 0 sequential Delete calls during EmptyTrash, got %d", spy.deleteCalls.Load())
	}

	// Now verify JanitorService uses DeleteBatch for both orphan GC and expired trash purge.
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	oldTime := now.Add(-48 * time.Hour)
	for _, k := range []string{"users/1/orphan-a.enc", "users/1/orphan-b.enc"} {
		if err := spy.LocalBackend.Put(ctx, k, bytes.NewReader([]byte("orphan-bytes")), 12); err != nil {
			t.Fatalf("Put(%s): %v", k, err)
		}
		full := filepath.Join(baseDir, filepath.FromSlash(k))
		_ = os.Chtimes(full, oldTime, oldTime)
	}

	fileRepo := repositories.NewFileRepository(db)
	janitor := NewJanitorService(spy, fileRepo, nil, nil, nil, func() int { return 30 }, 24*time.Hour)
	janitor.nowFunc = func() time.Time { return now }

	spy.deleteCalls.Store(0)
	spy.deleteBatchCalls.Store(0)
	spy.deleteBatchKeys.Store(0)

	report, err := janitor.Run(ctx, false)
	if err != nil {
		t.Fatalf("janitor.Run: %v", err)
	}
	if report.OrphansFound != 2 || report.OrphansDeleted != 2 || report.BytesReclaimed != 24 {
		t.Fatalf("unexpected janitor report: %+v", report)
	}
	if spy.deleteBatchCalls.Load() != 1 || spy.deleteBatchKeys.Load() != 2 || spy.deleteCalls.Load() != 0 {
		t.Fatalf("expected janitor orphan GC to use 1 DeleteBatch(2 keys), got batchCalls=%d keys=%d singleDelete=%d",
			spy.deleteBatchCalls.Load(), spy.deleteBatchKeys.Load(), spy.deleteCalls.Load())
	}
}

type putSizeRecordingBackend struct {
	storage.Backend
	lastPutSize atomic.Int64
}

func (p *putSizeRecordingBackend) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	p.lastPutSize.Store(size)
	return p.Backend.Put(ctx, key, r, size)
}

func TestFileService_SmallCompressibleSingleShotPutAndThumbnailOrphanGuard(t *testing.T) {
	ctx := context.Background()
	db, fileSvc, _, spy, user, _ := setupSQLiteFileAndUploadServices(t)

	// 1. Small compressible file (<= 2 MiB) MUST pass exact positive encrypted size (> 0, NOT -1)
	//    to storageBackend.Put so S3 hits single-shot PutObject instead of multipart upload.
	recBackend := &putSizeRecordingBackend{Backend: spy}
	fileSvc.storageBackend = recBackend

	plainText := bytes.Repeat([]byte("compressible-json-payload-line\n"), 400) // ~12 KiB
	f, err := fileSvc.StoreFromReader(ctx, user.ID, "small.json", "/", "", int64(len(plainText)), "application/json", bytes.NewReader(plainText))
	if err != nil {
		t.Fatalf("StoreFromReader(small.json): %v", err)
	}
	if !f.IsCompressed {
		t.Fatalf("expected small.json to be compressed")
	}
	if putSz := recBackend.lastPutSize.Load(); putSz <= 0 || putSz != f.EncryptedSize {
		t.Fatalf("expected positive exact Put size=%d for small compressible file, got %d", f.EncryptedSize, putSz)
	}

	// 2. persistThumbnailIfCurrent MUST delete orphaned thumbKey when file.ObjectKey changed concurrently!
	const orphanThumbKey = "thumbs/1/orphan-stale.jpg.enc"
	if err := spy.LocalBackend.Put(ctx, orphanThumbKey, bytes.NewReader([]byte("stale-thumb")), 11); err != nil {
		t.Fatalf("seed orphan thumb: %v", err)
	}
	matched, err := fileSvc.persistThumbnailIfCurrent(ctx, f.ID, "users/1/old-overwritten-key.enc", orphanThumbKey)
	if err != nil || matched {
		t.Fatalf("persistThumbnailIfCurrent(stale object_key) = (%v, %v), want (false, nil)", matched, err)
	}
	if _, statErr := spy.LocalBackend.Stat(ctx, orphanThumbKey); !errors.Is(statErr, storage.ErrNotFound) {
		t.Fatalf("expected stale orphan thumbnail %q to be deleted from storage, err=%v", orphanThumbKey, statErr)
	}

	// 3. ThumbnailService.Close cancels/rejects new background generations cleanly.
	if err := fileSvc.thumbnailService.Close(ctx); err != nil {
		t.Fatalf("thumbnailService.Close: %v", err)
	}
	imgFile := &models.File{ID: uuid.New(), UserID: user.ID, ObjectKey: f.ObjectKey, MimeType: "image/jpeg", Size: 1024}
	if _, err := fileSvc.thumbnailService.GenerateForFile(ctx, imgFile); !errors.Is(err, context.Canceled) {
		t.Fatalf("GenerateForFile after Close = %v, want context.Canceled", err)
	}

	// 4. SettingsService transactional UpdateSettings + GetUserStorageLimitWithError error propagation.
	userRepo := repositories.NewUserRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)
	settingsSvc := NewSettingsService(settingsRepo, userRepo, &config.Config{
		Storage: config.StorageConfig{Limit: 100 << 20, MaxUploadSize: 50 << 20},
	})
	newLimit := int64(250 << 20)
	newRetention := 45
	updated, err := settingsSvc.UpdateSettings(&models.UpdateSystemSettingsRequest{
		DefaultStorageLimit: &newLimit,
		TrashRetentionDays:  &newRetention,
	})
	if err != nil || updated.DefaultStorageLimit != newLimit || updated.TrashRetentionDays != newRetention {
		t.Fatalf("UpdateSettings = (%+v, %v), want limit=%d retention=%d", updated, err, newLimit, newRetention)
	}
	gotLimit, err := settingsSvc.GetUserStorageLimitWithError(user.ID)
	if err != nil || gotLimit != newLimit {
		t.Fatalf("GetUserStorageLimitWithError(valid) = (%d, %v), want (%d, nil)", gotLimit, err, newLimit)
	}
	// Database failure MUST surface an error rather than silently returning fallback defaults!
	brokenDB, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open(broken): %v", err)
	}
	if brokenSQL, sqlErr := brokenDB.DB(); sqlErr == nil {
		_ = brokenSQL.Close()
	}
	brokenSettingsSvc := NewSettingsService(
		repositories.NewSettingsRepository(brokenDB),
		repositories.NewUserRepository(brokenDB),
		&config.Config{Storage: config.StorageConfig{Limit: 100 << 20}},
	)
	if _, err := brokenSettingsSvc.GetUserStorageLimitWithError(user.ID); err == nil {
		t.Fatalf("GetUserStorageLimitWithError(closed DB) expected error, got nil")
	}
}

func TestNotificationService_CloseCancelsInFlightDelivery(t *testing.T) {
	started := make(chan struct{}, 1)
	canceled := make(chan struct{}, 1)
	svc := NewNotificationServiceWithContext(context.Background(), &staticNotificationConfigProvider{
		cfg: NotificationConfig{
			WebhookURL: "http://127.0.0.1:1/hook",
		},
	})
	// Allow test loopback URL and inject a blocking RoundTripper until req.Context() is canceled.
	svc.AllowPrivateTargets = true
	svc.httpClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			select {
			case started <- struct{}{}:
			default:
			}
			<-req.Context().Done()
			select {
			case canceled <- struct{}{}:
			default:
			}
			return nil, req.Context().Err()
		}),
	}
	svc.Notify("test.event", "title", "msg", nil)

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for in-flight notification delivery to start")
	}

	closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := svc.CloseWithContext(closeCtx); err != nil {
		t.Fatalf("CloseWithContext: %v", err)
	}

	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatalf("expected in-flight notification context to be canceled by Close")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestFileService_SetBaseContextAndAtomicPermanentDeleteWithVersions(t *testing.T) {
	ctx := context.Background()
	db, fileSvc, _, backend, user, _ := setupSQLiteFileAndUploadServices(t)

	// 1. SetBaseContext propagates cancellation to FileService.baseContext().
	baseCtx, baseCancel := context.WithCancel(context.Background())
	fileSvc.SetBaseContext(baseCtx)
	if got := fileSvc.baseContext(); got != baseCtx {
		t.Fatalf("expected baseContext() to return configured ctx")
	}
	baseCancel()
	if fileSvc.baseContext().Err() == nil {
		t.Fatalf("expected canceled baseContext()")
	}
	fileSvc.SetBaseContext(context.Background())

	// 2. Wire versioning, create two files with historical versions, and verify both
	//    DeleteFilePermanently and BatchAction("permanent_delete") atomically remove
	//    all version rows AND all physical storage blobs via DeletePermanentlyWithVersions.
	versionRepo := repositories.NewFileVersionRepository(db)
	fileSvc.SetVersionRepository(versionRepo)
	fileSvc.SetMaxVersionsProvider(func() int { return 5 })

	fA, err := fileSvc.StoreFromReader(ctx, user.ID, "alpha.txt", "/", "", 5, "text/plain", bytes.NewReader([]byte("v1aaa")))
	if err != nil {
		t.Fatalf("StoreFromReader(alpha v1): %v", err)
	}
	v1KeyA := fA.ObjectKey
	fA2, err := fileSvc.StoreFromReader(ctx, user.ID, "alpha.txt", "/", "", 5, "text/plain", bytes.NewReader([]byte("v2aaa")))
	if err != nil {
		t.Fatalf("StoreFromReader(alpha v2): %v", err)
	}
	v2KeyA := fA2.ObjectKey

	fB, err := fileSvc.StoreFromReader(ctx, user.ID, "beta.txt", "/", "", 5, "text/plain", bytes.NewReader([]byte("v1bbb")))
	if err != nil {
		t.Fatalf("StoreFromReader(beta v1): %v", err)
	}
	v1KeyB := fB.ObjectKey
	fB2, err := fileSvc.StoreFromReader(ctx, user.ID, "beta.txt", "/", "", 5, "text/plain", bytes.NewReader([]byte("v2bbb")))
	if err != nil {
		t.Fatalf("StoreFromReader(beta v2): %v", err)
	}
	v2KeyB := fB2.ObjectKey

	// DeleteFilePermanently on alpha removes DB row, version rows, and BOTH physical keys.
	if err := fileSvc.DeleteFilePermanently(ctx, fA2.ID, user.ID); err != nil {
		t.Fatalf("DeleteFilePermanently(alpha): %v", err)
	}
	for _, k := range []string{v1KeyA, v2KeyA} {
		if _, err := backend.Stat(ctx, k); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("expected %q deleted after DeleteFilePermanently, stat err=%v", k, err)
		}
	}
	var alphaVers int64
	_ = db.Model(&models.FileVersion{}).Where("file_id = ?", fA2.ID).Count(&alphaVers).Error
	if alphaVers != 0 {
		t.Fatalf("expected 0 alpha versions remaining, got %d", alphaVers)
	}

	// BatchAction("permanent_delete") on beta removes DB row, version rows, and BOTH physical keys.
	affected, err := fileSvc.BatchAction(ctx, user.ID, "permanent_delete", []uuid.UUID{fB2.ID}, "")
	if err != nil || affected != 1 {
		t.Fatalf("BatchAction(permanent_delete) = (%d, %v), want (1, nil)", affected, err)
	}
	for _, k := range []string{v1KeyB, v2KeyB} {
		if _, err := backend.Stat(ctx, k); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("expected %q deleted after BatchAction(permanent_delete), stat err=%v", k, err)
		}
	}
	var betaVers int64
	_ = db.Model(&models.FileVersion{}).Where("file_id = ?", fB2.ID).Count(&betaVers).Error
	if betaVers != 0 {
		t.Fatalf("expected 0 beta versions remaining, got %d", betaVers)
	}
}

