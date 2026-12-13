package services

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

type memShareFileStore struct {
	files map[uuid.UUID]*models.File
}

func (m *memShareFileStore) FindByID(id uuid.UUID) (*models.File, error) {
	f, ok := m.files[id]
	if !ok {
		return nil, gorm.ErrRecordNotFound
	}
	cp := *f
	return &cp, nil
}

func (m *memShareFileStore) FolderExists(userID uint, parentPath, folderName, folderPrefix string) (bool, error) {
	for _, f := range m.files {
		if f.UserID == userID && strings.HasPrefix(normalizeDirPath(f.VirtualPath), folderPrefix) {
			return true, nil
		}
	}
	return false, nil
}

func (m *memShareFileStore) FindAllRecursively(userID uint, virtualPathPrefix string) ([]models.File, error) {
	var out []models.File
	for _, f := range m.files {
		if f.UserID == userID && strings.HasPrefix(normalizeDirPath(f.VirtualPath), virtualPathPrefix) {
			out = append(out, *f)
		}
	}
	return out, nil
}

type mockShareFileAndThumbSvc struct {
	thumbs map[uuid.UUID][]byte
}

func (m *mockShareFileAndThumbSvc) StreamFile(context.Context, *models.File, *utils.ByteRange, io.Writer) error {
	return nil
}
func (m *mockShareFileAndThumbSvc) DownloadFolderAsZip(context.Context, string, uint, io.Writer) error {
	return nil
}
func (m *mockShareFileAndThumbSvc) StoreRawCiphertext(context.Context, uint, string, int64, int64, io.Reader) error {
	return nil
}
func (m *mockShareFileAndThumbSvc) StatRawObjectKey(context.Context, string) (int64, error) {
	return 0, nil
}
func (m *mockShareFileAndThumbSvc) StreamRawObjectKey(context.Context, string, *utils.ByteRange, io.Writer) error {
	return nil
}
func (m *mockShareFileAndThumbSvc) DeleteRawObjectKey(context.Context, string) error {
	return nil
}
func (m *mockShareFileAndThumbSvc) GetThumbnailBytes(_ context.Context, fileID uuid.UUID, _ uint) ([]byte, error) {
	b, ok := m.thumbs[fileID]
	if !ok {
		return nil, ErrThumbnailNotFound
	}
	return b, nil
}

type staticBrandingProvider struct {
	branding models.PublicBrandingDTO
}

func (p staticBrandingProvider) GetPublicBranding() models.PublicBrandingDTO {
	return p.branding
}

type recordedAlert struct {
	event   string
	title   string
	message string
}

type captureNotifier struct {
	mu     sync.Mutex
	alerts []recordedAlert
}

func (c *captureNotifier) Notify(event, title, message string, _ map[string]any) {
	c.mu.Lock()
	c.alerts = append(c.alerts, recordedAlert{event: event, title: title, message: message})
	c.mu.Unlock()
}

func (c *captureNotifier) list() []recordedAlert {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]recordedAlert, len(c.alerts))
	copy(out, c.alerts)
	return out
}

func TestShareService_SenderNoteBrandingGalleryThumbnailAndOG(t *testing.T) {
	insideID := uuid.New()
	outsideID := uuid.New()

	fileStore := &memShareFileStore{
		files: map[uuid.UUID]*models.File{
			insideID: {
				ID:           insideID,
				UserID:       7,
				OriginalName: "sunset.jpg",
				VirtualPath:  "/photos/trip/",
				MimeType:     "image/jpeg",
				Size:         1024,
				HasThumbnail: true,
			},
			outsideID: {
				ID:           outsideID,
				UserID:       7,
				OriginalName: "private.jpg",
				VirtualPath:  "/secrets/",
				MimeType:     "image/jpeg",
				Size:         2048,
				HasThumbnail: true,
			},
		},
	}

	thumbBytes := []byte{0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10}
	fileSvc := &mockShareFileAndThumbSvc{
		thumbs: map[uuid.UUID][]byte{
			insideID:  thumbBytes,
			outsideID: []byte("should-never-leak"),
		},
	}

	svc := newShareServiceWithStores(newMemShareStore(), fileStore, fileSvc, "jwt-secret-test")
	svc.SetBrandingProvider(staticBrandingProvider{
		branding: models.PublicBrandingDTO{
			InstanceName:    "Acme Studio",
			InstanceTagline: "Private Creative Delivery",
		},
	})
	notifier := &captureNotifier{}
	svc.SetNotifier(notifier)

	// 1. Folder share with >500 rune sender note gets cleanly truncated to 500 runes
	longNote := strings.Repeat("é", 520)
	folderShare, err := svc.CreateFolderShare(7, models.CreateFolderShareRequest{
		Path:       "/photos/trip",
		SenderNote: "  " + longNote + "  ",
	})
	if err != nil {
		t.Fatalf("CreateFolderShare failed: %v", err)
	}
	if utf8.RuneCountInString(folderShare.SenderNote) != 500 {
		t.Fatalf("expected truncated note of 500 runes, got %d", utf8.RuneCountInString(folderShare.SenderNote))
	}

	// 2. PublicShareInfo includes branding and sender note
	info, err := svc.GetPublicShareInfo(folderShare.Token, false)
	if err != nil {
		t.Fatalf("GetPublicShareInfo failed: %v", err)
	}
	if info.InstanceName != "Acme Studio" || info.InstanceTagline != "Private Creative Delivery" {
		t.Fatalf("unexpected branding: %+v", info)
	}
	if utf8.RuneCountInString(info.SenderNote) != 500 {
		t.Fatalf("expected sender note in PublicShareInfo")
	}

	// 3. Thumbnail inside shared folder succeeds, outside shared folder fails with ErrFileNotFound
	gotThumb, err := svc.GetSharedFileThumbnail(context.Background(), folderShare.Token, insideID, false)
	if err != nil {
		t.Fatalf("GetSharedFileThumbnail for inside file failed: %v", err)
	}
	if string(gotThumb) != string(thumbBytes) {
		t.Fatalf("thumbnail bytes mismatch")
	}

	if _, err := svc.GetSharedFileThumbnail(context.Background(), folderShare.Token, outsideID, false); !errors.Is(err, ErrFileNotFound) {
		t.Fatalf("expected ErrFileNotFound for outside file thumbnail, got %v", err)
	}

	// 4. Password-protected share must NOT leak filename or sender note via OG metadata or locked thumbnail
	lockedShare, err := svc.CreateShare(7, insideID, models.CreateShareRequest{
		Password:   "topsecret",
		SenderNote: "Confidential client contract",
	})
	if err != nil {
		t.Fatalf("CreateShare locked failed: %v", err)
	}
	ogTitle, ogDesc, ok := svc.ResolveOGMetadata(lockedShare.Token)
	if !ok {
		t.Fatalf("expected OG metadata for locked share")
	}
	if strings.Contains(ogTitle, "sunset.jpg") || strings.Contains(ogDesc, "Confidential") {
		t.Fatalf("locked OG metadata leaked private info: title=%q desc=%q", ogTitle, ogDesc)
	}
	if _, err := svc.GetSharedFileThumbnail(context.Background(), lockedShare.Token, insideID, false); !errors.Is(err, ErrShareLocked) {
		t.Fatalf("expected ErrShareLocked for locked thumbnail, got %v", err)
	}

	// 5. Burn-after-read download + burn fires share.download and share.burned alerts
	burnShare, err := svc.CreateShare(7, insideID, models.CreateShareRequest{
		BurnAfterRead: true,
	})
	if err != nil {
		t.Fatalf("CreateShare burn failed: %v", err)
	}
	if err := svc.ConsumeDownloadSlot(burnShare.Token); err != nil {
		t.Fatalf("ConsumeDownloadSlot failed: %v", err)
	}
	if err := svc.BurnIfRequired(burnShare.Token); err != nil {
		t.Fatalf("BurnIfRequired failed: %v", err)
	}

	alerts := notifier.list()
	if len(alerts) != 2 {
		t.Fatalf("expected 2 alerts (download + burned), got %d: %+v", len(alerts), alerts)
	}
	if alerts[0].event != "share.download" || alerts[1].event != "share.burned" {
		t.Fatalf("unexpected alert sequence: %+v", alerts)
	}
}
