package repositories

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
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
	if err := db.AutoMigrate(
		&models.User{},
		&models.File{},
		&models.StarredFile{},
		&models.StarredFolder{},
		&models.FileVersion{},
		&models.SharedFile{},
		&models.APIToken{},
		&models.Session{},
		&models.DropBox{},
		&models.PasskeyCredential{},
	); err != nil {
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

func TestFileRepository_FindMediaTimelinePage_QueryCount(t *testing.T) {
	db := openTestRepoDB(t)
	var queryCount atomic.Int32
	if err := db.Callback().Query().Before("gorm:query").Register("count_timeline_queries", func(_ *gorm.DB) {
		queryCount.Add(1)
	}); err != nil {
		t.Fatalf("register query callback: %v", err)
	}

	u := &models.User{Username: "qcount", Email: "qc@example.com", Password: "h", Role: models.RoleUser, IsActive: true}
	if err := db.Create(u).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	baseTime := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		if err := db.Create(&models.File{
			ID: uuid.New(), UserID: u.ID, Filename: fmt.Sprintf("img-%d.jpg", i), OriginalName: fmt.Sprintf("img-%d.jpg", i),
			ObjectKey: fmt.Sprintf("users/1/img-%d.enc", i), VirtualPath: "/", MimeType: "image/jpeg",
			Size: 100, EncryptedSize: 244, CreatedAt: baseTime.Add(time.Duration(i) * time.Minute),
		}).Error; err != nil {
			t.Fatalf("create file %d: %v", i, err)
		}
	}

	repo := NewFileRepository(db)
	ctx := context.Background()

	// Single-page fetch (limit 10 >= 5): MUST execute strictly 1 SQL query (skips COUNT(*))!
	queryCount.Store(0)
	rows, total, hasMore, err := repo.FindMediaTimelinePage(ctx, u.ID, "all", nil, nil, 10)
	if err != nil {
		t.Fatalf("FindMediaTimelinePage(single page): %v", err)
	}
	if len(rows) != 5 || total != 5 || hasMore {
		t.Fatalf("single page got len=%d total=%d hasMore=%v, want 5/5/false", len(rows), total, hasMore)
	}
	if q := queryCount.Load(); q != 1 {
		t.Fatalf("P1-7: single-page FindMediaTimelinePage executed %d SQL queries, want 1", q)
	}

	// Page 1 of multi-page (limit 2): 1 LIMIT+1 query + 1 COUNT(*) = 2 queries total.
	queryCount.Store(0)
	p1, total1, hasMore1, err := repo.FindMediaTimelinePage(ctx, u.ID, "all", nil, nil, 2)
	if err != nil {
		t.Fatalf("FindMediaTimelinePage(p1): %v", err)
	}
	if len(p1) != 2 || total1 != 5 || !hasMore1 {
		t.Fatalf("p1 got len=%d total=%d hasMore=%v, want 2/5/true", len(p1), total1, hasMore1)
	}
	if q := queryCount.Load(); q != 2 {
		t.Fatalf("P1-7: multi-page p1 executed %d SQL queries, want 2", q)
	}

	// Page 2 with cursor: strictly 1 LIMIT+1 query (skips redundant COUNT(*) on paginated pages)!
	last := p1[len(p1)-1]
	lastT := last.CreatedAt.UTC()
	lastID := last.ID
	queryCount.Store(0)
	p2, total2, hasMore2, err := repo.FindMediaTimelinePage(ctx, u.ID, "all", &lastT, &lastID, 2)
	if err != nil {
		t.Fatalf("FindMediaTimelinePage(p2): %v", err)
	}
	if len(p2) != 2 || total2 != 0 || !hasMore2 {
		t.Fatalf("p2 got len=%d total=%d hasMore=%v, want 2/0/true", len(p2), total2, hasMore2)
	}
	if q := queryCount.Load(); q != 1 {
		t.Fatalf("v2.8: paginated p2 executed %d SQL queries, want 1 (no COUNT(*))", q)
	}
}

func TestFileRepository_PointLookupSubtreeAndUniqueStarIndexes(t *testing.T) {
	db := openTestRepoDB(t)
	repo := NewFileRepository(db)
	ctx := context.Background()

	u := &models.User{Username: "pluser", Email: "pl@example.com", Password: "h", Role: models.RoleUser, IsActive: true}
	if err := db.Create(u).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	activeFile := &models.File{
		ID: uuid.New(), UserID: u.ID, Filename: "a.txt", OriginalName: "a.txt",
		ObjectKey: "users/1/a.enc", VirtualPath: "/Docs/Sub/", MimeType: "text/plain", Size: 10, EncryptedSize: 154,
	}
	deletedFile := &models.File{
		ID: uuid.New(), UserID: u.ID, Filename: "a.txt", OriginalName: "a.txt",
		ObjectKey: "users/1/a-del.enc", VirtualPath: "/Docs/Sub/", MimeType: "text/plain", Size: 10, EncryptedSize: 154,
		DeletedAt: gorm.DeletedAt{Time: time.Now().UTC(), Valid: true},
	}
	if err := db.Create(activeFile).Error; err != nil {
		t.Fatalf("create activeFile: %v", err)
	}
	if err := db.Create(deletedFile).Error; err != nil {
		t.Fatalf("create deletedFile: %v", err)
	}

	// P1-6: O(1) point lookup returns only active row.
	matches, err := repo.FindActiveByDirAndName(ctx, u.ID, "/Docs/Sub/", "a.txt")
	if err != nil || len(matches) != 1 || matches[0].ID != activeFile.ID {
		t.Fatalf("FindActiveByDirAndName: got %+v err=%v", matches, err)
	}

	// P1-6: HasActiveSubtree detects implicit parent folders (/Docs/ and /Docs/Sub/), rejects missing.
	if ok, err := repo.HasActiveSubtree(ctx, u.ID, "/Docs/"); err != nil || !ok {
		t.Fatalf("HasActiveSubtree(/Docs/) = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := repo.HasActiveSubtree(ctx, u.ID, "/Docs/Sub/"); err != nil || !ok {
		t.Fatalf("HasActiveSubtree(/Docs/Sub/) = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := repo.HasActiveSubtree(ctx, u.ID, "/Nope/"); err != nil || ok {
		t.Fatalf("HasActiveSubtree(/Nope/) = (%v, %v), want (false, nil)", ok, err)
	}

	// P1-10: Unique composite indexes on starred_files and starred_folders reject duplicates at DB level.
	sf1 := &models.StarredFile{UserID: u.ID, FileID: activeFile.ID}
	sf2 := &models.StarredFile{UserID: u.ID, FileID: activeFile.ID}
	if err := db.Create(sf1).Error; err != nil {
		t.Fatalf("create starred_file #1: %v", err)
	}
	if err := db.Create(sf2).Error; err == nil {
		t.Fatalf("P1-10: expected unique constraint error on duplicate StarredFile")
	}

	sfold1 := &models.StarredFolder{UserID: u.ID, FolderPath: "/Docs/"}
	sfold2 := &models.StarredFolder{UserID: u.ID, FolderPath: "/Docs/"}
	if err := db.Create(sfold1).Error; err != nil {
		t.Fatalf("create starred_folder #1: %v", err)
	}
	if err := db.Create(sfold2).Error; err == nil {
		t.Fatalf("P1-10: expected unique constraint error on duplicate StarredFolder")
	}
}

func TestFileRepository_DeleteTrashedPermanentlyLastAdminAndEmptyTrashWithKeys(t *testing.T) {
	db := openTestRepoDB(t)
	repo := NewFileRepository(db)
	ctx := context.Background()

	admin1 := &models.User{Username: "admin1", Email: "a1@example.com", Password: "h", Role: models.RoleAdmin, IsActive: true}
	if err := db.Create(admin1).Error; err != nil {
		t.Fatalf("create admin1: %v", err)
	}

	// P0-1: DeleteTrashedPermanently must refuse to delete an active (non-trashed) file.
	activeF := &models.File{
		ID: uuid.New(), UserID: admin1.ID, Filename: "keep.bin", OriginalName: "keep.bin",
		ObjectKey: "users/1/keep.enc", VirtualPath: "/", MimeType: "application/octet-stream", Size: 100, EncryptedSize: 244,
	}
	if err := db.Create(activeF).Error; err != nil {
		t.Fatalf("create activeF: %v", err)
	}
	if err := db.Create(&models.StarredFile{UserID: admin1.ID, FileID: activeF.ID}).Error; err != nil {
		t.Fatalf("create star: %v", err)
	}
	deleted, err := repo.DeleteTrashedPermanently(ctx, activeF.ID, time.Now().UTC())
	if err != nil || deleted {
		t.Fatalf("P0-1: DeleteTrashedPermanently on active file = (%v, %v), want (false, nil)", deleted, err)
	}
	if _, err := repo.FindByID(activeF.ID); err != nil {
		t.Fatalf("P0-1: active file should still exist: %v", err)
	}
	var starCount int64
	db.Model(&models.StarredFile{}).Where("file_id = ?", activeF.ID).Count(&starCount)
	if starCount != 1 {
		t.Fatalf("P0-1: expected starred_file rollback when DeleteTrashedPermanently returned false, got %d", starCount)
	}

	// P1-10: Global stats and per-user stats bill MAX(size, encrypted_size) and exclude folder markers.
	_ = db.Create(&models.File{
		ID: uuid.New(), UserID: admin1.ID, Filename: "dir", OriginalName: "Docs",
		ObjectKey: "", VirtualPath: "/", MimeType: "inode/directory", Size: 0, EncryptedSize: 0,
	}).Error
	totalFiles, totalUsed, err := repo.GetGlobalFileStats()
	if err != nil || totalFiles != 1 || totalUsed != 244 {
		t.Fatalf("P1-10: GetGlobalFileStats = (%d, %d, %v), want (1, 244, nil)", totalFiles, totalUsed, err)
	}
	perUser, err := repo.GetAllUsersStorageUsage()
	if err != nil || len(perUser) != 1 || perUser[0].FileCount != 1 || perUser[0].UsedBytes != 244 {
		t.Fatalf("P1-10: GetAllUsersStorageUsage = (%+v, %v), want 1 file / 244 bytes", perUser, err)
	}

	// P1-10: EmptyTrashWithKeys collects trashed file + version + ZK share keys inside the same tx.
	trashedF := &models.File{
		ID: uuid.New(), UserID: admin1.ID, Filename: "trash.bin", OriginalName: "trash.bin",
		ObjectKey: "users/1/trash.enc", ThumbnailKey: "thumbs/1/trash.jpg.enc",
		VirtualPath: "/", MimeType: "application/octet-stream", Size: 50, EncryptedSize: 194,
		DeletedAt: gorm.DeletedAt{Time: time.Now().UTC(), Valid: true},
	}
	_ = db.Create(trashedF).Error
	_ = db.Create(&models.FileVersion{
		ID: uuid.New(), FileID: trashedF.ID, UserID: admin1.ID, VersionNumber: 1,
		ObjectKey: "users/1/trash-v1.enc", ThumbnailKey: "thumbs/1/trash-v1.jpg.enc",
		Size: 40, EncryptedSize: 184,
	}).Error
	_ = db.Create(&models.SharedFile{
		Token: "tok-trash-zk", UserID: admin1.ID, FileID: &trashedF.ID, ShareType: models.ShareTypeFile,
		IsZK: true, ZKObjectKey: "users/1/zk/trash-zk.enc",
	}).Error

	delCount, keys, err := repo.EmptyTrashWithKeys(ctx, admin1.ID)
	if err != nil || delCount != 1 {
		t.Fatalf("P1-10: EmptyTrashWithKeys = (%d, %v, %v), want count=1", delCount, keys, err)
	}
	keySet := make(map[string]bool, len(keys))
	for _, k := range keys {
		keySet[k] = true
	}
	for _, want := range []string{
		"users/1/trash.enc",
		"thumbs/1/trash.jpg.enc",
		"users/1/trash-v1.enc",
		"thumbs/1/trash-v1.jpg.enc",
		"users/1/zk/trash-zk.enc",
	} {
		if !keySet[want] {
			t.Fatalf("P1-10: EmptyTrashWithKeys missing key %q in %v", want, keys)
		}
	}

	// P2-1: DeleteAllUserDataAndAccountUnscoped MUST refuse to delete the last active admin inside tx.
	if _, err := repo.DeleteAllUserDataAndAccountUnscoped(admin1.ID); !errors.Is(err, ErrCannotDeleteLastAdmin) {
		t.Fatalf("P2-1: expected ErrCannotDeleteLastAdmin when deleting sole active admin, got %v", err)
	}
	if _, err := repo.FindByID(activeF.ID); err != nil {
		t.Fatalf("P2-1: sole admin's files should remain intact after failed delete: %v", err)
	}

	// Once a second active admin exists, deleting admin1 succeeds cleanly.
	admin2 := &models.User{Username: "admin2", Email: "a2@example.com", Password: "h", Role: models.RoleAdmin, IsActive: true}
	if err := db.Create(admin2).Error; err != nil {
		t.Fatalf("create admin2: %v", err)
	}
	deletedKeys, err := repo.DeleteAllUserDataAndAccountUnscoped(admin1.ID)
	if err != nil {
		t.Fatalf("DeleteAllUserDataAndAccountUnscoped(with 2 admins): %v", err)
	}
	if len(deletedKeys) != 1 || deletedKeys[0] != "users/1/keep.enc" {
		t.Fatalf("expected deletedKeys=[users/1/keep.enc], got %v", deletedKeys)
	}
}

func TestFileRepository_UpdateThumbnailGuardAndBilledStatsConsistency(t *testing.T) {
	db := openTestRepoDB(t)
	repo := NewFileRepository(db)
	ctx := context.Background()

	u := &models.User{Username: "billed_u", Email: "billed@example.com", Password: "h", Role: models.RoleUser, IsActive: true}
	if err := db.Create(u).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	// 1. P1-2: UpdateThumbnailIfObjectKeyMatches succeeds when object_key matches and rejects stale key.
	f := &models.File{
		ID: uuid.New(), UserID: u.ID, Filename: "photo.jpg", OriginalName: "photo.jpg",
		ObjectKey: "users/1/v2.enc", VirtualPath: "/", MimeType: "image/jpeg", Size: 1000, EncryptedSize: 1200,
	}
	if err := db.Create(f).Error; err != nil {
		t.Fatalf("create file: %v", err)
	}
	matched, err := repo.UpdateThumbnailIfObjectKeyMatches(f.ID, "users/1/v1.enc", "thumbs/1/stale.jpg.enc")
	if err != nil || matched {
		t.Fatalf("stale UpdateThumbnailIfObjectKeyMatches = (%v, %v), want (false, nil)", matched, err)
	}
	reloaded, _ := repo.FindByID(f.ID)
	if reloaded.HasThumbnail || reloaded.ThumbnailKey != "" {
		t.Fatalf("stale update must not mutate thumbnail_key, got %+v", reloaded)
	}

	matched, err = repo.UpdateThumbnailIfObjectKeyMatches(f.ID, "users/1/v2.enc", "thumbs/1/v2.jpg.enc")
	if err != nil || !matched {
		t.Fatalf("matching UpdateThumbnailIfObjectKeyMatches = (%v, %v), want (true, nil)", matched, err)
	}
	reloaded, _ = repo.FindByID(f.ID)
	if !reloaded.HasThumbnail || reloaded.ThumbnailKey != "thumbs/1/v2.jpg.enc" {
		t.Fatalf("matching update failed to set thumbnail_key, got %+v", reloaded)
	}

	// 2. P1-6: Active + trashed + file_versions + active ZK shares MUST all align across
	// GetStorageStats, GetGlobalFileStats, GetAllUsersStorageUsage, and GetTotalBilledStorageBytes.
	trashed := &models.File{
		ID: uuid.New(), UserID: u.ID, Filename: "old.bin", OriginalName: "old.bin",
		ObjectKey: "users/1/old.enc", VirtualPath: "/", MimeType: "application/octet-stream",
		Size: 500, EncryptedSize: 644,
		DeletedAt: gorm.DeletedAt{Time: time.Now().UTC().Add(-time.Hour), Valid: true},
	}
	if err := db.Create(trashed).Error; err != nil {
		t.Fatalf("create trashed: %v", err)
	}
	ver := &models.FileVersion{
		ID: uuid.New(), FileID: f.ID, UserID: u.ID, VersionNumber: 1,
		ObjectKey: "users/1/v1.enc", ThumbnailKey: "thumbs/1/v1.jpg.enc", Size: 800, EncryptedSize: 944,
	}
	if err := db.Create(ver).Error; err != nil {
		t.Fatalf("create version: %v", err)
	}
	future := time.Now().UTC().Add(time.Hour)
	zkShare := &models.SharedFile{
		Token: "tok-active-zk", UserID: u.ID, ShareType: models.ShareTypeFile,
		IsZK: true, ZKObjectKey: "users/1/zk/active.enc", ZKSize: 333, ExpiresAt: &future,
	}
	if err := db.Create(zkShare).Error; err != nil {
		t.Fatalf("create zk share: %v", err)
	}
	past := time.Now().UTC().Add(-time.Hour)
	expiredZK := &models.SharedFile{
		Token: "tok-expired-zk", UserID: u.ID, ShareType: models.ShareTypeFile,
		IsZK: true, ZKObjectKey: "users/1/zk/expired.enc", ZKSize: 999, ExpiresAt: &past,
	}
	if err := db.Create(expiredZK).Error; err != nil {
		t.Fatalf("create expired zk share: %v", err)
	}

	// Non-ZK share pointing to an existing file must not be double-counted as ZK storage.
	regularShare := &models.SharedFile{
		Token: "tok-regular-file", UserID: u.ID, ShareType: models.ShareTypeFile,
		FileID: &f.ID, IsZK: false, ZKSize: 0,
	}
	if err := db.Create(regularShare).Error; err != nil {
		t.Fatalf("create regular share: %v", err)
	}

	// All existing ZK share rows (including un-purged expired shares whose ciphertext blobs
	// still occupy storage until Janitor purges them) MUST be billed consistently across
	// GetStorageStats, GetGlobalFileStats, GetAllUsersStorageUsage, and GetTotalBilledStorageBytes.
	wantTotalBilled := int64(1200 + 644 + 944 + 333 + 999)
	stats, err := repo.GetStorageStats(u.ID)
	if err != nil {
		t.Fatalf("GetStorageStats: %v", err)
	}
	userStatsSum := stats.TotalUsed + stats.TrashSize + stats.VersionsSize
	if userStatsSum != wantTotalBilled {
		t.Fatalf("GetStorageStats billed sum = %d (used=%d trash=%d ver=%d), want %d",
			userStatsSum, stats.TotalUsed, stats.TrashSize, stats.VersionsSize, wantTotalBilled)
	}
	globalCount, globalUsed, err := repo.GetGlobalFileStats()
	if err != nil || globalCount != 1 || globalUsed != wantTotalBilled {
		t.Fatalf("GetGlobalFileStats = (%d, %d, %v), want (1, %d, nil)", globalCount, globalUsed, err, wantTotalBilled)
	}
	totalBilled, err := repo.GetTotalBilledStorageBytesContext(ctx)
	if err != nil || totalBilled != wantTotalBilled {
		t.Fatalf("GetTotalBilledStorageBytesContext = (%d, %v), want (%d, nil)", totalBilled, err, wantTotalBilled)
	}
	perUser, err := repo.GetAllUsersStorageUsage()
	if err != nil || len(perUser) != 1 || perUser[0].FileCount != 1 || perUser[0].UsedBytes != wantTotalBilled {
		t.Fatalf("GetAllUsersStorageUsage = (%+v, %v), want 1 file / %d bytes", perUser, err, wantTotalBilled)
	}

	// 3. P1-4: FindExistingReferencedKeys checks files, file_versions, and shared_files in chunks.
	found, err := repo.FindExistingReferencedKeys(ctx, []string{
		f.ObjectKey,
		"thumbs/1/v2.jpg.enc",
		trashed.ObjectKey,
		ver.ObjectKey,
		ver.ThumbnailKey,
		zkShare.ZKObjectKey,
		expiredZK.ZKObjectKey,
		"users/1/not-in-db.enc",
		"thumbs/1/not-in-db.jpg.enc",
	})
	if err != nil {
		t.Fatalf("FindExistingReferencedKeys: %v", err)
	}
	for _, mustExist := range []string{f.ObjectKey, "thumbs/1/v2.jpg.enc", trashed.ObjectKey, ver.ObjectKey, ver.ThumbnailKey, zkShare.ZKObjectKey, expiredZK.ZKObjectKey} {
		if _, ok := found[mustExist]; !ok {
			t.Fatalf("FindExistingReferencedKeys missing %q", mustExist)
		}
	}
	if _, ok := found["users/1/not-in-db.enc"]; ok {
		t.Fatalf("FindExistingReferencedKeys falsely matched unreferenced key")
	}

	// 4. P1-4: DeleteTrashedPermanentlyWithVersions enforces deleted_at < cutoff!
	reTrashedCutoff := time.Now().UTC().Add(-2 * time.Hour)
	deleted, _, err := repo.DeleteTrashedPermanentlyWithVersions(ctx, trashed.ID, reTrashedCutoff)
	if err != nil || deleted {
		t.Fatalf("DeleteTrashedPermanentlyWithVersions must reject file trashed after cutoff, got (%v, %v)", deleted, err)
	}
	// Now pass cutoff AFTER deleted_at -> deletes atomically.
	deleted, _, err = repo.DeleteTrashedPermanentlyWithVersions(ctx, trashed.ID, time.Now().UTC())
	if err != nil || !deleted {
		t.Fatalf("DeleteTrashedPermanentlyWithVersions past cutoff = (%v, %v), want (true, nil)", deleted, err)
	}
}

func TestInitDatabase_SQLiteDSNPragmasAndIndexPruning(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "pragmas.db")
	db, err := config.InitDatabase(&config.Config{
		Server: config.ServerConfig{Env: "test"},
		Database: config.DatabaseConfig{
			Driver:     "sqlite",
			SQLitePath: dbPath,
		},
	})
	if err != nil {
		t.Fatalf("InitDatabase(sqlite): %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("db.DB(): %v", err)
	}
	defer sqlDB.Close()

	// Force connection recycling by setting MaxIdleConns(0) and opening fresh connections.
	sqlDB.SetMaxIdleConns(0)
	sqlDB.SetMaxOpenConns(2)

	for i := 0; i < 3; i++ {
		conn, err := sqlDB.Conn(context.Background())
		if err != nil {
			t.Fatalf("sqlDB.Conn(%d): %v", i, err)
		}
		var fk, busy, syncMode int
		var journal string
		if err := conn.QueryRowContext(context.Background(), "PRAGMA foreign_keys").Scan(&fk); err != nil {
			conn.Close()
			t.Fatalf("PRAGMA foreign_keys: %v", err)
		}
		if err := conn.QueryRowContext(context.Background(), "PRAGMA busy_timeout").Scan(&busy); err != nil {
			conn.Close()
			t.Fatalf("PRAGMA busy_timeout: %v", err)
		}
		if err := conn.QueryRowContext(context.Background(), "PRAGMA synchronous").Scan(&syncMode); err != nil {
			conn.Close()
			t.Fatalf("PRAGMA synchronous: %v", err)
		}
		if err := conn.QueryRowContext(context.Background(), "PRAGMA journal_mode").Scan(&journal); err != nil {
			conn.Close()
			t.Fatalf("PRAGMA journal_mode: %v", err)
		}
		conn.Close()

		if fk != 1 {
			t.Fatalf("conn %d: PRAGMA foreign_keys = %d, want 1", i, fk)
		}
		if busy != 5000 {
			t.Fatalf("conn %d: PRAGMA busy_timeout = %d, want 5000", i, busy)
		}
		if syncMode != 1 { // NORMAL = 1
			t.Fatalf("conn %d: PRAGMA synchronous = %d, want 1 (NORMAL)", i, syncMode)
		}
		if journal != "wal" {
			t.Fatalf("conn %d: PRAGMA journal_mode = %q, want wal", i, journal)
		}
	}

	// Verify redundant single-column indexes were pruned and partial thumbnail indexes exist.
	var indexNames []string
	if err := db.Raw(`SELECT name FROM sqlite_master WHERE type = 'index'`).Scan(&indexNames).Error; err != nil {
		t.Fatalf("list sqlite indexes: %v", err)
	}
	idxSet := make(map[string]bool, len(indexNames))
	for _, name := range indexNames {
		idxSet[name] = true
	}
	for _, pruned := range []string{
		"idx_files_user_id",
		"idx_files_virtual_path",
		"idx_files_sha256",
		"idx_files_taken_at",
		"idx_file_versions_file_id",
	} {
		if idxSet[pruned] {
			t.Fatalf("redundant single-column index %q was not pruned", pruned)
		}
	}
	for _, required := range []string{
		"idx_files_thumbnail_key_nonempty",
		"idx_file_versions_thumbnail_key_nonempty",
		"idx_files_user_deleted_path",
		"idx_files_user_sha256",
	} {
		if !idxSet[required] {
			t.Fatalf("expected index %q to exist in sqlite_master", required)
		}
	}
}
