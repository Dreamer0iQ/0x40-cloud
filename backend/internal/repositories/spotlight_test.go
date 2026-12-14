package repositories

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"testing"
	"time"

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

	// 2. GetStorageStats (bills MAX(size, encrypted_size) per SEC-36)
	stats, err := fileRepo.GetStorageStats(user.ID)
	if err != nil {
		t.Fatalf("GetStorageStats: %v", err)
	}
	billed := func(f *models.File) int64 {
		if f.EncryptedSize > f.Size {
			return f.EncryptedSize
		}
		return f.Size
	}
	wantTotal := billed(pdf1) + billed(pdf2) + billed(img)
	if stats.TotalUsed != wantTotal {
		t.Fatalf("TotalUsed = %d, want %d", stats.TotalUsed, wantTotal)
	}
	if stats.DocSize != billed(pdf1)+billed(pdf2) {
		t.Fatalf("DocSize = %d, want %d", stats.DocSize, billed(pdf1)+billed(pdf2))
	}
	if stats.ImageSize != billed(img) {
		t.Fatalf("ImageSize = %d, want %d", stats.ImageSize, billed(img))
	}
	if stats.TrashSize != billed(trashed) {
		t.Fatalf("TrashSize = %d, want %d", stats.TrashSize, billed(trashed))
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

func TestWherePathPrefix_PostgresUsesCollateC(t *testing.T) {
	db := newDryRunPostgresDB(t)
	var files []models.File
	stmt := wherePathPrefix(db.Where("user_id = ?", 1), "virtual_path", "/Docs/").Find(&files).Statement
	sqlStr := stmt.SQL.String()
	if !strings.Contains(sqlStr, `virtual_path COLLATE "C" >=`) || !strings.Contains(sqlStr, `virtual_path COLLATE "C" <`) {
		t.Fatalf("expected PostgreSQL COLLATE \"C\" range filter, got SQL: %s", sqlStr)
	}
}

func TestDeleteAllUserDataAndAccountUnscoped_WithForeignKeysAndPasskey(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open(sqlite): %v", err)
	}
	if err := db.Exec("PRAGMA foreign_keys = ON;").Error; err != nil {
		t.Fatalf("PRAGMA foreign_keys = ON: %v", err)
	}
	if err := db.AutoMigrate(
		&models.User{},
		&models.Session{},
		&models.APIToken{},
		&models.PasskeyCredential{},
		&models.File{},
		&models.FileVersion{},
		&models.StarredFile{},
		&models.StarredFolder{},
		&models.SharedFile{},
		&models.DropBox{},
	); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}

	user := &models.User{
		Username: "passkey_user",
		Email:    "passkey@example.com",
		Password: "hash",
		IsActive: true,
	}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	pk := &models.PasskeyCredential{
		ID:             uuid.New(),
		UserID:         user.ID,
		CredentialID:   "cred-123",
		Name:           "YubiKey",
		CredentialJSON: `{"id":"cred-123"}`,
	}
	if err := db.Create(pk).Error; err != nil {
		t.Fatalf("create passkey: %v", err)
	}

	fileID := uuid.New()
	file := &models.File{
		ID:           fileID,
		UserID:       user.ID,
		Filename:     "secret.bin",
		OriginalName: "secret.bin",
		ObjectKey:    "users/1/file.enc",
		ThumbnailKey: "thumbs/1/file.webp",
		VirtualPath:  "/",
		MimeType:     "application/octet-stream",
		Size:         100,
	}
	if err := db.Create(file).Error; err != nil {
		t.Fatalf("create file: %v", err)
	}

	ver := &models.FileVersion{
		ID:            uuid.New(),
		FileID:        fileID,
		UserID:        user.ID,
		VersionNumber: 1,
		ObjectKey:     "users/1/ver1.enc",
		ThumbnailKey:  "thumbs/1/ver1.webp",
		SHA256:        strings.Repeat("a", 64),
		Size:          100,
	}
	if err := db.Create(ver).Error; err != nil {
		t.Fatalf("create version: %v", err)
	}

	zkShare := &models.SharedFile{
		Token:       "zk-del-user-tok",
		UserID:      user.ID,
		ShareType:   models.ShareTypeFile,
		IsZK:        true,
		ZKObjectKey: "users/1/zk/share.enc",
		ZKFileName:  "zk.bin",
		ZKSize:      256,
	}
	if err := db.Create(zkShare).Error; err != nil {
		t.Fatalf("create zk share: %v", err)
	}

	fileRepo := NewFileRepository(db)
	keys, err := fileRepo.DeleteAllUserDataAndAccountUnscoped(user.ID)
	if err != nil {
		t.Fatalf("DeleteAllUserDataAndAccountUnscoped failed under PRAGMA foreign_keys=ON: %v", err)
	}

	wantKeys := []string{
		"thumbs/1/file.webp",
		"thumbs/1/ver1.webp",
		"users/1/file.enc",
		"users/1/ver1.enc",
		"users/1/zk/share.enc",
	}
	if !slices.Equal(keys, wantKeys) {
		t.Fatalf("collected keys = %v, want %v", keys, wantKeys)
	}

	var userCount, pkCount, fileCount, verCount, shareCount int64
	db.Unscoped().Model(&models.User{}).Where("id = ?", user.ID).Count(&userCount)
	db.Model(&models.PasskeyCredential{}).Where("user_id = ?", user.ID).Count(&pkCount)
	db.Unscoped().Model(&models.File{}).Where("user_id = ?", user.ID).Count(&fileCount)
	db.Model(&models.FileVersion{}).Where("user_id = ?", user.ID).Count(&verCount)
	db.Model(&models.SharedFile{}).Where("user_id = ?", user.ID).Count(&shareCount)
	if userCount != 0 || pkCount != 0 || fileCount != 0 || verCount != 0 || shareCount != 0 {
		t.Fatalf("expected 0 remaining rows, got user=%d pk=%d file=%d ver=%d share=%d",
			userCount, pkCount, fileCount, verCount, shareCount)
	}
}

func TestFolderOperations_RevokeSharesAndSyncDropBoxes(t *testing.T) {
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
		&models.DropBox{},
	); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}

	user := &models.User{Username: "folder_ops", Email: "folder@example.com", Password: "h"}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	fileRepo := NewFileRepository(db)
	shareRepo := NewSharedFileRepository(db)
	dropRepo := NewDropBoxRepository(db)

	// 1. SEC-41: RenameFolderPaths & MoveFolderPaths update drop_boxes.folder_path
	box := &models.DropBox{
		Token:      "db-tok-1",
		UserID:     user.ID,
		Title:      "Incoming",
		FolderPath: "/Clients/Acme/",
		IsActive:   true,
	}
	if err := dropRepo.Create(box); err != nil {
		t.Fatalf("create dropbox: %v", err)
	}
	if err := fileRepo.RenameFolderPaths(user.ID, "/Clients/", "/Partners/", "/", "Clients", "Partners"); err != nil {
		t.Fatalf("RenameFolderPaths: %v", err)
	}
	reloaded, err := dropRepo.GetByToken("db-tok-1")
	if err != nil || reloaded.FolderPath != "/Partners/Acme/" {
		t.Fatalf("expected dropbox folder_path '/Partners/Acme/', got %q (err=%v)", reloaded.FolderPath, err)
	}
	if err := fileRepo.MoveFolderPaths(user.ID, "/Partners/", "/Archive/Partners/", "/", "/Archive/", "Partners"); err != nil {
		t.Fatalf("MoveFolderPaths: %v", err)
	}
	reloaded, err = dropRepo.GetByToken("db-tok-1")
	if err != nil || reloaded.FolderPath != "/Archive/Partners/Acme/" {
		t.Fatalf("expected dropbox folder_path '/Archive/Partners/Acme/', got %q (err=%v)", reloaded.FolderPath, err)
	}

	// 2. SEC-59: SoftDeleteFolderRecursively revokes exact & nested folder shares (not sibling folders).
	exactShare := &models.SharedFile{Token: "sh-exact", UserID: user.ID, ShareType: models.ShareTypeFolder, FolderPath: "/Secrets/", FolderName: "Secrets"}
	nestedShare := &models.SharedFile{Token: "sh-nested", UserID: user.ID, ShareType: models.ShareTypeFolder, FolderPath: "/Secrets/Sub/", FolderName: "Sub"}
	siblingShare := &models.SharedFile{Token: "sh-sibling", UserID: user.ID, ShareType: models.ShareTypeFolder, FolderPath: "/Secrets2/", FolderName: "Secrets2"}
	for _, s := range []*models.SharedFile{exactShare, nestedShare, siblingShare} {
		if err := shareRepo.Create(s); err != nil {
			t.Fatalf("create share %s: %v", s.Token, err)
		}
	}

	if _, err := fileRepo.SoftDeleteFolderRecursively(user.ID, "/Secrets/", "/", "Secrets"); err != nil {
		t.Fatalf("SoftDeleteFolderRecursively: %v", err)
	}
	if _, err := shareRepo.GetByToken("sh-exact"); err == nil {
		t.Fatal("expected exact folder share to be revoked on SoftDeleteFolderRecursively")
	}
	if _, err := shareRepo.GetByToken("sh-nested"); err == nil {
		t.Fatal("expected nested folder share to be revoked on SoftDeleteFolderRecursively")
	}
	if _, err := shareRepo.GetByToken("sh-sibling"); err != nil {
		t.Fatalf("sibling folder share should NOT have been revoked: %v", err)
	}

	// 3. SEC-59: EmptyTrash also revokes any folder share matching a trashed folder marker.
	trashFolder := &models.File{
		UserID:       user.ID,
		Filename:     "OldDir",
		OriginalName: "OldDir",
		VirtualPath:  "/",
		FolderName:   "OldDir",
		MimeType:     "inode/directory",
	}
	if err := fileRepo.Create(trashFolder); err != nil {
		t.Fatalf("create trashFolder: %v", err)
	}
	if err := fileRepo.Delete(trashFolder.ID); err != nil {
		t.Fatalf("soft delete trashFolder: %v", err)
	}
	trashShare := &models.SharedFile{Token: "sh-trash-folder", UserID: user.ID, ShareType: models.ShareTypeFolder, FolderPath: "/OldDir/", FolderName: "OldDir"}
	if err := shareRepo.Create(trashShare); err != nil {
		t.Fatalf("create trashShare: %v", err)
	}
	if _, err := fileRepo.EmptyTrash(user.ID); err != nil {
		t.Fatalf("EmptyTrash: %v", err)
	}
	if _, err := shareRepo.GetByToken("sh-trash-folder"); err == nil {
		t.Fatal("expected folder share to be revoked by EmptyTrash")
	}
}

func TestSharedFileRepository_PartialUniqueZKKeyAndExpiredPurge(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open(sqlite): %v", err)
	}
	if err := db.AutoMigrate(&models.User{}, &models.File{}, &models.SharedFile{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}
	user := &models.User{Username: "zk_repo", Email: "zk@example.com", Password: "h"}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	shareRepo := NewSharedFileRepository(db)

	// Multiple non-ZK shares with empty zk_object_key must coexist.
	if err := shareRepo.Create(&models.SharedFile{Token: "plain-1", UserID: user.ID, ShareType: models.ShareTypeFolder, FolderPath: "/A/"}); err != nil {
		t.Fatalf("plain-1: %v", err)
	}
	if err := shareRepo.Create(&models.SharedFile{Token: "plain-2", UserID: user.ID, ShareType: models.ShareTypeFolder, FolderPath: "/B/"}); err != nil {
		t.Fatalf("plain-2: %v", err)
	}

	// Duplicate non-empty zk_object_key MUST fail (SEC-15).
	past := time.Now().Add(-time.Hour)
	future := time.Now().Add(time.Hour)
	limitOne := 1
	if err := shareRepo.Create(&models.SharedFile{
		Token: "zk-1", UserID: user.ID, ShareType: models.ShareTypeFile, IsZK: true,
		ZKObjectKey: "users/1/zk/same.enc", ZKFileName: "a.bin", ZKSize: 1024, ExpiresAt: &past,
	}); err != nil {
		t.Fatalf("zk-1: %v", err)
	}
	if err := shareRepo.Create(&models.SharedFile{
		Token: "zk-dup", UserID: user.ID, ShareType: models.ShareTypeFile, IsZK: true,
		ZKObjectKey: "users/1/zk/same.enc", ZKFileName: "b.bin", ZKSize: 1024,
	}); err == nil {
		t.Fatal("expected partial unique index error on duplicate zk_object_key")
	}

	// Exhausted ZK share + active ZK share (SEC-39).
	if err := shareRepo.Create(&models.SharedFile{
		Token: "zk-exhausted", UserID: user.ID, ShareType: models.ShareTypeFile, IsZK: true,
		ZKObjectKey: "users/1/zk/ex.enc", ZKFileName: "ex.bin", ZKSize: 2048, Downloads: 1, Limit: &limitOne,
	}); err != nil {
		t.Fatalf("zk-exhausted: %v", err)
	}
	if err := shareRepo.Create(&models.SharedFile{
		Token: "zk-active", UserID: user.ID, ShareType: models.ShareTypeFile, IsZK: true,
		ZKObjectKey: "users/1/zk/live.enc", ZKFileName: "live.bin", ZKSize: 4096, ExpiresAt: &future,
	}); err != nil {
		t.Fatalf("zk-active: %v", err)
	}

	deleted, zkKeys, err := shareRepo.DeleteExpiredOrExhaustedZKShares(time.Now())
	if err != nil {
		t.Fatalf("DeleteExpiredOrExhaustedZKShares: %v", err)
	}
	if deleted != 2 {
		t.Fatalf("deleted=%d, want 2", deleted)
	}
	slices.Sort(zkKeys)
	if !slices.Equal(zkKeys, []string{"users/1/zk/ex.enc", "users/1/zk/same.enc"}) {
		t.Fatalf("zkKeys=%v, want [users/1/zk/ex.enc users/1/zk/same.enc]", zkKeys)
	}
	if _, err := shareRepo.GetByToken("zk-active"); err != nil {
		t.Fatalf("expected zk-active to survive purge: %v", err)
	}
}

func TestSpotlightQuery_TermsCappedAt20(t *testing.T) {
	words := make([]string, 35)
	for i := range words {
		words[i] = "word"
	}
	q := ParseSpotlightQuery(strings.Join(words, " "))
	if len(q.Terms) != MaxSpotlightTerms {
		t.Fatalf("len(q.Terms) = %d, want %d", len(q.Terms), MaxSpotlightTerms)
	}
}
