package repositories

import (
	"fmt"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

func openTestRepoDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open(sqlite): %v", err)
	}
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	if err := db.AutoMigrate(&models.User{}, &models.File{}, &models.StarredFile{}, &models.FileVersion{}, &models.SharedFile{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}
	return db
}

func TestFileRepository_FindMediaTimeline_CursorPaginationAndFiltering(t *testing.T) {
	db := openTestRepoDB(t)
	repo := NewFileRepository(db)

	u1 := &models.User{Username: "alice", Email: "alice@example.com", Password: "h", Role: models.RoleUser, IsActive: true}
	u2 := &models.User{Username: "bob", Email: "bob@example.com", Password: "h", Role: models.RoleUser, IsActive: true}
	if err := db.Create(u1).Error; err != nil {
		t.Fatalf("create u1: %v", err)
	}
	if err := db.Create(u2).Error; err != nil {
		t.Fatalf("create u2: %v", err)
	}

	baseTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	// Insert 215 media items for u1 (150 images + 65 videos) to verify NO 200-item ceiling!
	// Include ties on exact timestamp AND mixed TakenAt != nil vs TakenAt == nil.
	tieTime := baseTime.Add(500 * time.Hour)
	for i := 0; i < 215; i++ {
		mime := "image/jpeg"
		if i >= 150 {
			mime = "video/mp4"
		}
		f := &models.File{
			ID:            uuid.New(),
			UserID:        u1.ID,
			Filename:      fmt.Sprintf("media-%03d", i),
			OriginalName:  fmt.Sprintf("media-%03d", i),
			ObjectKey:     fmt.Sprintf("users/%d/media-%03d.enc", u1.ID, i),
			VirtualPath:   "/",
			SHA256:        fmt.Sprintf("%064x", i+1),
			MimeType:      mime,
			Size:          1024,
			EncryptedSize: 1200,
			CreatedAt:     baseTime.Add(time.Duration(i) * time.Minute),
			UpdatedAt:     baseTime.Add(time.Duration(i) * time.Minute),
		}
		if i < 5 {
			// Exact tie on TakenAt to verify deterministic id DESC tie-breaking.
			tt := tieTime
			f.TakenAt = &tt
		} else if i%2 == 0 {
			tt := baseTime.Add(time.Duration(i) * time.Hour)
			f.TakenAt = &tt
		}
		if err := db.Create(f).Error; err != nil {
			t.Fatalf("create media %d: %v", i, err)
		}
	}

	// Non-media file, soft-deleted image, and another user's image must be excluded.
	if err := db.Create(&models.File{
		ID: uuid.New(), UserID: u1.ID, Filename: "doc.pdf", OriginalName: "doc.pdf",
		ObjectKey: "users/1/doc.enc", MimeType: "application/pdf", SHA256: "aaaa", Size: 100, EncryptedSize: 200,
	}).Error; err != nil {
		t.Fatalf("create pdf: %v", err)
	}
	if err := db.Create(&models.File{
		ID: uuid.New(), UserID: u1.ID, Filename: "trashed.jpg", OriginalName: "trashed.jpg",
		ObjectKey: "users/1/trashed.enc", MimeType: "image/jpeg", SHA256: "bbbb", Size: 100, EncryptedSize: 200,
		DeletedAt: gorm.DeletedAt{Time: baseTime, Valid: true},
	}).Error; err != nil {
		t.Fatalf("create trashed: %v", err)
	}
	if err := db.Create(&models.File{
		ID: uuid.New(), UserID: u2.ID, Filename: "bob.jpg", OriginalName: "bob.jpg",
		ObjectKey: "users/2/bob.enc", MimeType: "image/jpeg", SHA256: "cccc", Size: 100, EncryptedSize: 200,
	}).Error; err != nil {
		t.Fatalf("create bob media: %v", err)
	}

	// Walk ALL pages of size 60 across all 215 items!
	var (
		collected  []models.File
		seenIDs    = make(map[uuid.UUID]bool)
		cursorTime *time.Time
		cursorID   *uuid.UUID
		pages      int
	)
	for {
		batch, total, err := repo.FindMediaTimeline(u1.ID, "all", cursorTime, cursorID, 60)
		if err != nil {
			t.Fatalf("FindMediaTimeline page %d: %v", pages, err)
		}
		if total != 215 {
			t.Fatalf("total = %d, want 215", total)
		}
		if len(batch) == 0 {
			break
		}
		pages++
		for _, f := range batch {
			if seenIDs[f.ID] {
				t.Fatalf("duplicate file ID %s returned across cursor pages", f.ID)
			}
			seenIDs[f.ID] = true
			collected = append(collected, f)
		}
		if len(batch) < 60 {
			break
		}
		last := batch[len(batch)-1]
		lt := last.CreatedAt.UTC()
		if last.TakenAt != nil {
			lt = last.TakenAt.UTC()
		}
		lid := last.ID
		cursorTime = &lt
		cursorID = &lid
	}

	if len(collected) != 215 {
		t.Fatalf("paginated total = %d, want 215 (pages=%d)", len(collected), pages)
	}
	if pages != 4 { // 60 + 60 + 60 + 35
		t.Fatalf("expected 4 pages, got %d", pages)
	}

	// Verify strict descending order by (COALESCE(taken_at, created_at), id).
	effectiveTime := func(f models.File) time.Time {
		if f.TakenAt != nil {
			return f.TakenAt.UTC()
		}
		return f.CreatedAt.UTC()
	}
	for i := 1; i < len(collected); i++ {
		prevT := effectiveTime(collected[i-1])
		curT := effectiveTime(collected[i])
		if curT.After(prevT) {
			t.Fatalf("timeline out of order at idx %d: %v after %v", i, curT, prevT)
		}
		if curT.Equal(prevT) && collected[i].ID.String() >= collected[i-1].ID.String() {
			t.Fatalf("timeline tie-break out of order at idx %d: %s >= %s", i, collected[i].ID, collected[i-1].ID)
		}
	}

	// Verify mediaType filtering ("image" and "video") and limit cap (max 200).
	imgs, imgTotal, err := repo.FindMediaTimeline(u1.ID, "image", nil, nil, 500)
	if err != nil {
		t.Fatalf("FindMediaTimeline(image): %v", err)
	}
	if imgTotal != 150 || len(imgs) != 150 {
		t.Fatalf("image filter: len=%d total=%d, want 150/150", len(imgs), imgTotal)
	}
	vids, vidTotal, err := repo.FindMediaTimeline(u1.ID, "video", nil, nil, 500)
	if err != nil {
		t.Fatalf("FindMediaTimeline(video): %v", err)
	}
	if vidTotal != 65 || len(vids) != 65 {
		t.Fatalf("video filter: len=%d total=%d, want 65/65", len(vids), vidTotal)
	}
	capped, allTotal, err := repo.FindMediaTimeline(u1.ID, "all", nil, nil, 500)
	if err != nil {
		t.Fatalf("FindMediaTimeline(limit=500): %v", err)
	}
	if allTotal != 215 || len(capped) != 200 {
		t.Fatalf("expected page cap 200 (total 215), got len=%d total=%d", len(capped), allTotal)
	}
}

func TestFileRepository_FindExactMatchBySHA256AndSize(t *testing.T) {
	db := openTestRepoDB(t)
	repo := NewFileRepository(db)

	u1 := &models.User{Username: "u1", Email: "u1@example.com", Password: "h", Role: models.RoleUser, IsActive: true}
	u2 := &models.User{Username: "u2", Email: "u2@example.com", Password: "h", Role: models.RoleUser, IsActive: true}
	_ = db.Create(u1).Error
	_ = db.Create(u2).Error

	sha := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	// E2EE file (must NOT match)
	_ = db.Create(&models.File{
		ID: uuid.New(), UserID: u1.ID, Filename: "e2ee.bin", OriginalName: "e2ee.bin",
		ObjectKey: "users/1/e2ee.enc", SHA256: sha, Size: 500, EncryptedSize: 700, MimeType: "application/octet-stream", IsE2EE: true,
	}).Error

	// Soft-deleted file (must NOT match)
	_ = db.Create(&models.File{
		ID: uuid.New(), UserID: u1.ID, Filename: "del.bin", OriginalName: "del.bin",
		ObjectKey: "users/1/del.enc", SHA256: sha, Size: 500, EncryptedSize: 700, MimeType: "application/octet-stream",
		DeletedAt: gorm.DeletedAt{Time: time.Now().UTC(), Valid: true},
	}).Error

	// Other user's file (must NOT match u1)
	_ = db.Create(&models.File{
		ID: uuid.New(), UserID: u2.ID, Filename: "u2.bin", OriginalName: "u2.bin",
		ObjectKey: "users/2/u2.enc", SHA256: sha, Size: 500, EncryptedSize: 700, MimeType: "application/octet-stream",
	}).Error

	if _, err := repo.FindExactMatchBySHA256AndSize(u1.ID, sha, 500); err == nil {
		t.Fatalf("expected no match when only E2EE/deleted/other-user files exist")
	}

	// Valid non-E2EE active file for u1
	good := &models.File{
		ID: uuid.New(), UserID: u1.ID, Filename: "good.bin", OriginalName: "good.bin",
		ObjectKey: "users/1/good.enc", SHA256: sha, Size: 500, EncryptedSize: 700, MimeType: "application/octet-stream",
	}
	if err := db.Create(good).Error; err != nil {
		t.Fatalf("create good: %v", err)
	}

	got, err := repo.FindExactMatchBySHA256AndSize(u1.ID, " "+sha+" ", 500)
	if err != nil {
		t.Fatalf("FindExactMatchBySHA256AndSize: %v", err)
	}
	if got.ID != good.ID {
		t.Fatalf("matched ID=%s, want %s", got.ID, good.ID)
	}

	// Wrong size must not match.
	if _, err := repo.FindExactMatchBySHA256AndSize(u1.ID, sha, 501); err == nil {
		t.Fatalf("expected no match when size differs")
	}
}
