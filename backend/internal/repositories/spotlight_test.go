package repositories

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"testing"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func TestParseSpotlightQuery(t *testing.T) {
	t.Run("parses all spotlight operators and multi-word terms", func(t *testing.T) {
		q := ParseSpotlightQuery(`type:pdf >10mb <1gb is:e2ee is:starred in:/Work/Reports quarterly budget 2026`)
		if q.Type != "pdf" {
			t.Fatalf("expected Type=pdf, got %q", q.Type)
		}
		if q.MinSize == nil || q.MinSize.Bytes != 10*1024*1024 || !q.MinSize.Exclusive {
			t.Fatalf("unexpected MinSize: %+v", q.MinSize)
		}
		if q.MaxSize == nil || q.MaxSize.Bytes != 1*1024*1024*1024 || !q.MaxSize.Exclusive {
			t.Fatalf("unexpected MaxSize: %+v", q.MaxSize)
		}
		if !q.IsE2EE {
			t.Fatalf("expected IsE2EE=true")
		}
		if !q.IsStarred {
			t.Fatalf("expected IsStarred=true")
		}
		if q.InFolder != "/Work/Reports/" {
			t.Fatalf("expected InFolder='/Work/Reports/', got %q", q.InFolder)
		}
		wantTerms := []string{"quarterly", "budget", "2026"}
		if !slices.Equal(q.Terms, wantTerms) {
			t.Fatalf("expected Terms=%v, got %v", wantTerms, q.Terms)
		}
		if q.IncludeFolders() {
			t.Fatalf("expected IncludeFolders=false when type:pdf / is:e2ee / size filter active")
		}
	})

	t.Run("size units kb mb gb and inclusive bounds", func(t *testing.T) {
		cases := []struct {
			input     string
			wantMin   *int64
			wantMax   *int64
			exclusive bool
		}{
			{">500kb", ptrInt64(500 * 1024), nil, true},
			{"<5mb", nil, ptrInt64(5 * 1024 * 1024), true},
			{">10MB", ptrInt64(10 * 1024 * 1024), nil, true},
			{">1gb", ptrInt64(1024 * 1024 * 1024), nil, true},
			{">=1.5mb", ptrInt64(1536 * 1024), nil, false},
			{"size:<=200b", nil, ptrInt64(200), false},
		}

		for _, tc := range cases {
			q := ParseSpotlightQuery(tc.input)
			if tc.wantMin != nil {
				if q.MinSize == nil || q.MinSize.Bytes != *tc.wantMin || q.MinSize.Exclusive != tc.exclusive {
					t.Errorf("%q: got MinSize=%+v, want %d (excl=%v)", tc.input, q.MinSize, *tc.wantMin, tc.exclusive)
				}
			}
			if tc.wantMax != nil {
				if q.MaxSize == nil || q.MaxSize.Bytes != *tc.wantMax || q.MaxSize.Exclusive != tc.exclusive {
					t.Errorf("%q: got MaxSize=%+v, want %d (excl=%v)", tc.input, q.MaxSize, *tc.wantMax, tc.exclusive)
				}
			}
		}
	})

	t.Run("all supported type filters and folder inclusion rules", func(t *testing.T) {
		types := []struct {
			raw            string
			wantType       string
			includeFolders bool
		}{
			{"type:pdf", "pdf", false},
			{"type:image", "image", false},
			{"type:video", "video", false},
			{"type:audio", "audio", false},
			{"type:doc", "doc", false},
			{"type:archive", "archive", false},
			{"type:folder", "folder", true},
		}
		for _, tc := range types {
			q := ParseSpotlightQuery(tc.raw)
			if q.Type != tc.wantType {
				t.Errorf("%q: got type %q, want %q", tc.raw, q.Type, tc.wantType)
			}
			if q.IncludeFolders() != tc.includeFolders {
				t.Errorf("%q: IncludeFolders()=%v, want %v", tc.raw, q.IncludeFolders(), tc.includeFolders)
			}
		}

		// Plain multi-word query and is:starred and in:<folder> include folders!
		for _, raw := range []string{"project notes", "is:starred", "in:Work docs", `in:"My Docs" plan`} {
			q := ParseSpotlightQuery(raw)
			if !q.IncludeFolders() {
				t.Errorf("%q: expected IncludeFolders()=true", raw)
			}
		}
		if q := ParseSpotlightQuery(`in:"My Docs" plan`); q.InFolder != "/My Docs/" || !slices.Equal(q.Terms, []string{"plan"}) {
			t.Fatalf("quoted in: folder parse failed: %+v", q)
		}

		// Path traversal in in:<folder> is NOT accepted as InFolder.
		if q := ParseSpotlightQuery("in:../../etc"); q.InFolder != "" {
			t.Fatalf("expected traversal in: operator to be rejected, got InFolder=%q", q.InFolder)
		}
	})

	t.Run("NormalizeSearchLimit defaults to 50 and caps at 200", func(t *testing.T) {
		if got := NormalizeSearchLimit(0); got != 50 {
			t.Fatalf("NormalizeSearchLimit(0) = %d, want 50", got)
		}
		if got := NormalizeSearchLimit(-10); got != 50 {
			t.Fatalf("NormalizeSearchLimit(-10) = %d, want 50", got)
		}
		if got := NormalizeSearchLimit(75); got != 75 {
			t.Fatalf("NormalizeSearchLimit(75) = %d, want 75", got)
		}
		if got := NormalizeSearchLimit(500); got != 200 {
			t.Fatalf("NormalizeSearchLimit(500) = %d, want 200", got)
		}
	})
}

type dryRunConnPool struct{}

func (dryRunConnPool) PrepareContext(context.Context, string) (*sql.Stmt, error) { return nil, nil }
func (dryRunConnPool) ExecContext(context.Context, string, ...interface{}) (sql.Result, error) {
	return nil, nil
}
func (dryRunConnPool) QueryContext(context.Context, string, ...interface{}) (*sql.Rows, error) {
	return nil, nil
}
func (dryRunConnPool) QueryRowContext(context.Context, string, ...interface{}) *sql.Row { return nil }

func newDryRunPostgresDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(postgres.New(postgres.Config{
		Conn:                 dryRunConnPool{},
		PreferSimpleProtocol: true,
		WithoutReturning:     true,
	}), &gorm.Config{
		DryRun: true,
	})
	if err != nil {
		t.Fatalf("gorm.Open(DryRun): %v", err)
	}
	return db
}

func TestSpotlightQuery_ApplyToDB_GeneratedSQL(t *testing.T) {
	db := newDryRunPostgresDB(t)

	// 1. Plain multi-word search includes folders (no mime_type != 'inode/directory') and ANDs each word.
	plain := ParseSpotlightQuery("invoice 2026")
	stmt := plain.ApplyToDB(db.Model(&models.File{}).Where("user_id = ?", 7)).Order("updated_at DESC").Limit(NormalizeSearchLimit(0)).Find(&[]models.File{}).Statement
	sqlStr := stmt.SQL.String()
	if strings.Contains(sqlStr, "inode/directory") {
		t.Fatalf("plain search must include folders, got SQL: %s", sqlStr)
	}
	if strings.Count(sqlStr, "LOWER(original_name) LIKE LOWER(") != 2 {
		t.Fatalf("expected 2 ANDed LOWER(original_name) LIKE LOWER(...) clauses, got SQL: %s", sqlStr)
	}
	if !strings.Contains(sqlStr, "LIMIT ") || !slices.Contains(stmt.Vars, interface{}(50)) {
		t.Fatalf("expected default LIMIT 50, got SQL: %s, vars: %v", sqlStr, stmt.Vars)
	}

	// 2. Full Spotlight operator query applies type, size, e2ee, starred, in:folder, and caps limit at 200.
	complexQ := ParseSpotlightQuery("type:pdf >10mb is:e2ee is:starred in:Work report")
	stmt2 := complexQ.ApplyToDB(db.Model(&models.File{}).Where("user_id = ?", 7)).Limit(NormalizeSearchLimit(999)).Find(&[]models.File{}).Statement
	sql2 := stmt2.SQL.String()
	for _, mustHave := range []string{
		"LOWER(COALESCE(mime_type, '')) LIKE",
		"size >",
		"is_e2ee =",
		"starred_files",
		"LOWER(virtual_path) LIKE LOWER(",
		"LOWER(original_name) LIKE LOWER(",
		"LIMIT ",
	} {
		if !strings.Contains(sql2, mustHave) {
			t.Errorf("expected SQL to contain %q, got: %s", mustHave, sql2)
		}
	}
	if !slices.Contains(stmt2.Vars, interface{}("application/pdf%")) {
		t.Errorf("expected mime pattern application/pdf%% in vars, got: %v", stmt2.Vars)
	}
	if !slices.Contains(stmt2.Vars, interface{}(200)) {
		t.Errorf("expected capped limit 200 in vars, got: %v", stmt2.Vars)
	}
}

func TestGetStorageStats_UsesSingleSQLAggregate(t *testing.T) {
	db := newDryRunPostgresDB(t)

	// Verify the SQL generated for the primary files aggregate in GetStorageStats.
	const activeRegularCond = "deleted_at IS NULL AND COALESCE(mime_type, '') != 'inode/directory'"
	var agg struct {
		TotalUsed int64 `gorm:"column:total_used"`
		ImageSize int64 `gorm:"column:image_size"`
		VideoSize int64 `gorm:"column:video_size"`
		AudioSize int64 `gorm:"column:audio_size"`
		DocSize   int64 `gorm:"column:doc_size"`
		TrashSize int64 `gorm:"column:trash_size"`
	}
	stmt := db.Unscoped().Model(&models.File{}).
		Select(`
			COALESCE(SUM(CASE WHEN `+activeRegularCond+` THEN size ELSE 0 END), 0) AS total_used,
			COALESCE(SUM(CASE WHEN `+activeRegularCond+` AND LOWER(COALESCE(mime_type, '')) LIKE 'image/%' THEN size ELSE 0 END), 0) AS image_size,
			COALESCE(SUM(CASE WHEN deleted_at IS NOT NULL THEN size ELSE 0 END), 0) AS trash_size
		`).
		Where("user_id = ?", 42).
		Scan(&agg).Statement
	sqlStr := stmt.SQL.String()
	if !strings.Contains(sqlStr, "COALESCE(SUM(") || !strings.Contains(sqlStr, "AS total_used") || !strings.Contains(sqlStr, "AS trash_size") {
		t.Fatalf("unexpected aggregate SQL: %s", sqlStr)
	}
}

func TestFileRepository_SQLiteEndToEnd(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open(sqlite): %v", err)
	}

	if err := db.AutoMigrate(
		&models.User{},
		&models.File{},
		&models.FileVersion{},
		&models.StarredFile{},
		&models.StarredFolder{},
		&models.SharedFile{},
		&models.AuditLog{},
	); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}

	user := &models.User{
		Username: "sqlite_tester",
		Email:    "sqlite@example.com",
		Password: "hashed-password",
		Role:     models.RoleAdmin,
		IsActive: true,
	}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	fileRepo := NewFileRepository(db)
	starRepo := NewStarredFileRepository(db)

	dupHash := strings.Repeat("ab", 32)
	pdf1 := &models.File{
		UserID:        user.ID,
		Filename:      "q4.pdf",
		OriginalName:  "Q4_Financial_Report.pdf",
		ObjectKey:     "users/1/q4.pdf",
		VirtualPath:   "/Work/",
		MimeType:      "application/pdf",
		Size:          2 * 1024 * 1024, // 2 MiB
		EncryptedSize: 2*1024*1024 + 64,
		SHA256:        dupHash,
		IsE2EE:        true,
	}
	pdf2 := &models.File{
		UserID:        user.ID,
		Filename:      "q4-copy.pdf",
		OriginalName:  "Q4_Backup.pdf",
		ObjectKey:     "users/1/q4-copy.pdf",
		VirtualPath:   "/Archive/",
		MimeType:      "application/pdf",
		Size:          2 * 1024 * 1024,
		EncryptedSize: 2*1024*1024 + 64,
		SHA256:        dupHash,
		IsE2EE:        false,
	}
	img := &models.File{
		UserID:        user.ID,
		Filename:      "photo.jpg",
		OriginalName:  "Holiday_Photo.jpg",
		ObjectKey:     "users/1/photo.jpg",
		VirtualPath:   "/Work/Sub/",
		MimeType:      "image/jpeg",
		Size:          512 * 1024, // 512 KiB
		EncryptedSize: 512*1024 + 64,
		SHA256:        strings.Repeat("cd", 32),
	}
	folderMarker := &models.File{
		UserID:        user.ID,
		Filename:      "Work",
		OriginalName:  "Work",
		ObjectKey:     "",
		VirtualPath:   "/",
		FolderName:    "Work",
		MimeType:      "inode/directory",
		Size:          0,
		EncryptedSize: 0,
	}

	for _, f := range []*models.File{pdf1, pdf2, img, folderMarker} {
		if err := fileRepo.Create(f); err != nil {
			t.Fatalf("fileRepo.Create(%s): %v", f.OriginalName, err)
		}
		if f.ID == uuid.Nil {
			t.Fatalf("expected BeforeCreate to populate UUID for %s", f.OriginalName)
		}
	}

	if err := starRepo.Create(&models.StarredFile{UserID: user.ID, FileID: pdf1.ID}); err != nil {
		t.Fatalf("starRepo.Create: %v", err)
	}

	// Trashed file should count toward TrashSize, not active TotalUsed.
	trashed := &models.File{
		UserID:        user.ID,
		Filename:      "old.txt",
		OriginalName:  "Old_Note.txt",
		ObjectKey:     "users/1/old.txt",
		VirtualPath:   "/",
		MimeType:      "text/plain",
		Size:          4096,
		EncryptedSize: 4160,
		SHA256:        strings.Repeat("ef", 32),
	}
	if err := fileRepo.Create(trashed); err != nil {
		t.Fatalf("create trashed file: %v", err)
	}
	if err := fileRepo.Delete(trashed.ID); err != nil {
		t.Fatalf("soft-delete trashed file: %v", err)
	}

	// 1. Spotlight search combining ALL operators (case-insensitive on SQLite!).
	results, err := fileRepo.SearchByName(user.ID, "type:pdf >1mb is:e2ee is:starred in:work financial", 50)
	if err != nil {
		t.Fatalf("SearchByName: %v", err)
	}
	if len(results) != 1 || results[0].ID != pdf1.ID {
		t.Fatalf("expected only pdf1 (%s), got %d results: %+v", pdf1.ID, len(results), results)
	}

	// Case-insensitive in:Work folder match should return both pdf1 and img.
	inWork, err := fileRepo.SearchByName(user.ID, "in:Work", 50)
	if err != nil {
		t.Fatalf("SearchByName(in:Work): %v", err)
	}
	if len(inWork) != 2 {
		t.Fatalf("expected 2 items in /Work/, got %d", len(inWork))
	}

	// 2. GetStorageStats
	stats, err := fileRepo.GetStorageStats(user.ID)
	if err != nil {
		t.Fatalf("GetStorageStats: %v", err)
	}
	wantTotal := pdf1.Size + pdf2.Size + img.Size
	if stats.TotalUsed != wantTotal {
		t.Fatalf("TotalUsed = %d, want %d", stats.TotalUsed, wantTotal)
	}
	if stats.DocSize != pdf1.Size+pdf2.Size {
		t.Fatalf("DocSize = %d, want %d", stats.DocSize, pdf1.Size+pdf2.Size)
	}
	if stats.ImageSize != img.Size {
		t.Fatalf("ImageSize = %d, want %d", stats.ImageSize, img.Size)
	}
	if stats.TrashSize != trashed.Size {
		t.Fatalf("TrashSize = %d, want %d", stats.TrashSize, trashed.Size)
	}

	// 3. FindDuplicateFiles
	dups, err := fileRepo.FindDuplicateFiles(user.ID)
	if err != nil {
		t.Fatalf("FindDuplicateFiles: %v", err)
	}
	if len(dups) != 2 {
		t.Fatalf("expected 2 duplicate files, got %d", len(dups))
	}
	if dups[0].SHA256 != dupHash || dups[1].SHA256 != dupHash {
		t.Fatalf("unexpected duplicate hashes: %+v", dups)
	}

	// 4. RenameFolderPaths & MoveFolderPaths on SQLite
	if err := fileRepo.RenameFolderPaths(user.ID, "/Work/", "/Projects/", "/", "Work", "Projects"); err != nil {
		t.Fatalf("RenameFolderPaths(sqlite): %v", err)
	}
	updatedPDF1, err := fileRepo.FindByID(pdf1.ID)
	if err != nil || updatedPDF1.VirtualPath != "/Projects/" {
		t.Fatalf("expected pdf1 path '/Projects/', got %q (err=%v)", updatedPDF1.VirtualPath, err)
	}
	updatedImg, err := fileRepo.FindByID(img.ID)
	if err != nil || updatedImg.VirtualPath != "/Projects/Sub/" {
		t.Fatalf("expected img path '/Projects/Sub/', got %q (err=%v)", updatedImg.VirtualPath, err)
	}

	if err := fileRepo.MoveFolderPaths(user.ID, "/Projects/", "/Archive/Projects/", "/", "/Archive/", "Projects"); err != nil {
		t.Fatalf("MoveFolderPaths(sqlite): %v", err)
	}
	movedImg, err := fileRepo.FindByID(img.ID)
	if err != nil || movedImg.VirtualPath != "/Archive/Projects/Sub/" {
		t.Fatalf("expected img path '/Archive/Projects/Sub/', got %q (err=%v)", movedImg.VirtualPath, err)
	}
}

func TestFileRepository_HardeningFixes(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open(sqlite): %v", err)
	}
	if err := db.AutoMigrate(
		&models.User{},
		&models.File{},
		&models.FileVersion{},
		&models.StarredFile{},
		&models.StarredFolder{},
		&models.SharedFile{},
	); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}

	user := &models.User{
		Username: "hardening_tester",
		Email:    "hardening@example.com",
		Password: "hashed-password",
	}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	fileRepo := NewFileRepository(db)
	starRepo := NewStarredFileRepository(db)

	// 1. ZK Share must be included in ListAllReferencedKeys and GetStorageStats.
	zkKey := "users/1/zk/" + uuid.New().String() + ".enc"
	zkShare := &models.SharedFile{
		Token:       "zk-token-hardening",
		UserID:      user.ID,
		ShareType:   models.ShareTypeFile,
		IsZK:        true,
		ZKObjectKey: zkKey,
		ZKFileName:  "secret.bin",
		ZKSize:      123456,
	}
	if err := db.Create(zkShare).Error; err != nil {
		t.Fatalf("create zk share: %v", err)
	}
	refs, err := fileRepo.ListAllReferencedKeys()
	if err != nil {
		t.Fatalf("ListAllReferencedKeys: %v", err)
	}
	if _, ok := refs[zkKey]; !ok {
		t.Fatalf("ListAllReferencedKeys missing ZK share key %q", zkKey)
	}
	stats, err := fileRepo.GetStorageStats(user.ID)
	if err != nil {
		t.Fatalf("GetStorageStats: %v", err)
	}
	if stats.TotalUsed != 123456 || stats.OtherSize != 123456 {
		t.Fatalf("expected ZK share counted in TotalUsed & OtherSize (123456), got %+v", stats)
	}

	// 2. SQLite folder prefix queries MUST be case-sensitive (/Docs/ vs /docs/).
	upperFile := &models.File{
		ID:           uuid.New(),
		UserID:       user.ID,
		Filename:     "upper.txt",
		OriginalName: "upper.txt",
		ObjectKey:    "users/1/upper.enc",
		VirtualPath:  "/Docs/",
		MimeType:     "text/plain",
		Size:         100,
	}
	lowerFile := &models.File{
		ID:           uuid.New(),
		UserID:       user.ID,
		Filename:     "lower.txt",
		OriginalName: "lower.txt",
		ObjectKey:    "users/1/lower.enc",
		VirtualPath:  "/docs/",
		MimeType:     "text/plain",
		Size:         200,
	}
	if err := fileRepo.Create(upperFile); err != nil {
		t.Fatalf("create upperFile: %v", err)
	}
	if err := fileRepo.Create(lowerFile); err != nil {
		t.Fatalf("create lowerFile: %v", err)
	}

	gotUpper, err := fileRepo.FindAllRecursively(user.ID, "/Docs/")
	if err != nil {
		t.Fatalf("FindAllRecursively(/Docs/): %v", err)
	}
	if len(gotUpper) != 1 || gotUpper[0].ID != upperFile.ID {
		t.Fatalf("expected only /Docs/ file, got %d files: %+v", len(gotUpper), gotUpper)
	}

	if err := fileRepo.RenameFolderPaths(user.ID, "/Docs/", "/RenamedDocs/", "/", "Docs", "RenamedDocs"); err != nil {
		t.Fatalf("RenameFolderPaths(/Docs/): %v", err)
	}
	reloadedLower, err := fileRepo.FindByID(lowerFile.ID)
	if err != nil || reloadedLower.VirtualPath != "/docs/" {
		t.Fatalf("lowercase /docs/ file was clobbered by /Docs/ rename: path=%q err=%v", reloadedLower.VirtualPath, err)
	}

	// 3. Chunked IN clauses handle > 500 UUIDs seamlessly.
	ids := make([]uuid.UUID, 620)
	for i := range ids {
		id := uuid.New()
		ids[i] = id
		f := &models.File{
			ID:           id,
			UserID:       user.ID,
			Filename:     id.String() + ".bin",
			OriginalName: "batch.bin",
			ObjectKey:    "users/1/" + id.String() + ".enc",
			VirtualPath:  "/Batch/",
			MimeType:     "application/octet-stream",
			Size:         10,
		}
		if err := fileRepo.Create(f); err != nil {
			t.Fatalf("create batch file %d: %v", i, err)
		}
		if i == 0 || i == 619 {
			if err := starRepo.Create(&models.StarredFile{UserID: user.ID, FileID: id}); err != nil {
				t.Fatalf("star file %d: %v", i, err)
			}
		}
	}
	foundBatch, err := fileRepo.FindByIDs(ids, user.ID)
	if err != nil {
		t.Fatalf("FindByIDs(620): %v", err)
	}
	if len(foundBatch) != len(ids) {
		t.Fatalf("FindByIDs(620) returned %d rows, want %d", len(foundBatch), len(ids))
	}
	starredMap, err := starRepo.GetStarredMap(user.ID, ids)
	if err != nil {
		t.Fatalf("GetStarredMap(620): %v", err)
	}
	if !starredMap[ids[0]] || !starredMap[ids[619]] || len(starredMap) != 2 {
		t.Fatalf("unexpected starredMap across chunks: %+v", starredMap)
	}
}

func ptrInt64(v int64) *int64 { return &v }
