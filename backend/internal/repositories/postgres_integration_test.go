package repositories

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

func parsePostgresTestConfig(t *testing.T, rawDSN string) config.DatabaseConfig {
	t.Helper()
	rawDSN = strings.TrimSpace(rawDSN)
	cfg := config.DatabaseConfig{
		Driver:  "postgres",
		Host:    "localhost",
		Port:    "5432",
		User:    "postgres",
		DBName:  "0x40_cloud",
		SSLMode: "disable",
	}

	if strings.HasPrefix(rawDSN, "postgres://") || strings.HasPrefix(rawDSN, "postgresql://") {
		u, err := url.Parse(rawDSN)
		if err != nil {
			t.Fatalf("parse TEST_POSTGRES_DSN URL: %v", err)
		}
		if host := u.Hostname(); host != "" {
			cfg.Host = host
		}
		if port := u.Port(); port != "" {
			cfg.Port = port
		}
		if u.User != nil {
			if user := u.User.Username(); user != "" {
				cfg.User = user
			}
			if pass, ok := u.User.Password(); ok {
				cfg.Password = pass
			}
		}
		if dbName := strings.TrimPrefix(u.Path, "/"); dbName != "" {
			cfg.DBName = dbName
		}
		if sslMode := u.Query().Get("sslmode"); sslMode != "" {
			cfg.SSLMode = sslMode
		}
		return cfg
	}

	// Libpq key=value format (supports single-quoted values).
	fields := splitLibpqFields(rawDSN)
	for _, field := range fields {
		k, v, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, "'")
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "host":
			cfg.Host = v
		case "port":
			cfg.Port = v
		case "user":
			cfg.User = v
		case "password":
			cfg.Password = v
		case "dbname":
			cfg.DBName = v
		case "sslmode":
			cfg.SSLMode = v
		}
	}
	return cfg
}

func splitLibpqFields(dsn string) []string {
	var fields []string
	var cur strings.Builder
	inQuote := false
	escaped := false
	for _, r := range dsn {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' && inQuote {
			escaped = true
			continue
		}
		if r == '\'' {
			inQuote = !inQuote
			cur.WriteRune(r)
			continue
		}
		if !inQuote && (r == ' ' || r == '\t' || r == '\n') {
			if cur.Len() > 0 {
				fields = append(fields, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteRune(r)
	}
	if cur.Len() > 0 {
		fields = append(fields, cur.String())
	}
	return fields
}

func openPostgresIntegrationDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("TEST_POSTGRES_DSN"))
	if dsn == "" {
		t.Skip("set TEST_POSTGRES_DSN to run PostgreSQL integration tests")
	}

	dbCfg := parsePostgresTestConfig(t, dsn)
	db, err := config.InitDatabase(&config.Config{
		Server:   config.ServerConfig{Env: "test"},
		Database: dbCfg,
	})
	if err != nil {
		t.Fatalf("config.InitDatabase(postgres): %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("db.DB(): %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	return db
}

func TestPostgresIntegration_InitDatabaseIndexesCollationLocksAndQueries(t *testing.T) {
	db := openPostgresIntegrationDB(t)
	ctx := context.Background()

	// 1. Verify ensureDatabaseIndexes created PostgreSQL partial/expression/COLLATE "C" indexes
	//    and pruned redundant single-column indexes.
	type pgIndexRow struct {
		IndexName string `gorm:"column:indexname"`
		IndexDef  string `gorm:"column:indexdef"`
	}
	var pgIndexes []pgIndexRow
	if err := db.Raw(`SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = current_schema()`).Scan(&pgIndexes).Error; err != nil {
		t.Fatalf("query pg_indexes: %v", err)
	}
	indexMap := make(map[string]string, len(pgIndexes))
	for _, row := range pgIndexes {
		indexMap[row.IndexName] = row.IndexDef
	}

	requiredIndexes := []string{
		"idx_files_user_vpath_c",
		"idx_files_user_vpath_name_active",
		"idx_files_user_media_timeline",
		"idx_files_thumbnail_key_nonempty",
		"idx_file_versions_thumbnail_key_nonempty",
		"idx_users_lower_email",
		"idx_shared_files_expires_at",
	}
	for _, name := range requiredIndexes {
		if _, ok := indexMap[name]; !ok {
			t.Fatalf("expected PostgreSQL index %q to exist after InitDatabase/ensureDatabaseIndexes", name)
		}
	}
	if !strings.Contains(strings.ToUpper(indexMap["idx_files_user_vpath_name_active"]), "UNIQUE") {
		t.Fatalf("expected idx_files_user_vpath_name_active to be UNIQUE, got: %s", indexMap["idx_files_user_vpath_name_active"])
	}
	if !strings.Contains(indexMap["idx_files_user_vpath_c"], `COLLATE "C"`) {
		t.Fatalf("expected idx_files_user_vpath_c to include COLLATE \"C\", got: %s", indexMap["idx_files_user_vpath_c"])
	}
	for _, pruned := range []string{
		"idx_files_user_id",
		"idx_files_virtual_path",
		"idx_files_sha256",
		"idx_files_taken_at",
		"idx_file_versions_file_id",
	} {
		if _, exists := indexMap[pruned]; exists {
			t.Fatalf("redundant single-column index %q should have been pruned by ensureDatabaseIndexes", pruned)
		}
	}

	// Create isolated test users for this test run and clean up on exit.
	runTag := strings.ReplaceAll(uuid.New().String(), "-", "")[:12]
	userRepo := NewUserRepository(db)
	fileRepo := NewFileRepository(db)
	versionRepo := NewFileVersionRepository(db)
	starRepo := NewStarredFileRepository(db)
	auditRepo := NewAuditRepository(db)

	user := &models.User{
		Username: "pg_u_" + runTag,
		Email:    "pg_u_" + runTag + "@example.com",
		Password: "hash",
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create test user: %v", err)
	}
	t.Cleanup(func() {
		_, _ = fileRepo.DeleteAllUserDataAndAccountUnscoped(user.ID)
	})

	// 2. COLLATE "C" strict case-sensitive folder prefix scans (/Docs/ vs /docs/ vs /DocsExtra/).
	upperDoc := &models.File{
		ID: uuid.New(), UserID: user.ID, Filename: "spec.pdf", OriginalName: "Q4 Spec Report.pdf",
		ObjectKey: fmt.Sprintf("users/%d/%s.enc", user.ID, uuid.New()), VirtualPath: "/Docs/",
		MimeType: "application/pdf", Size: 2048, EncryptedSize: 2192, IsE2EE: true,
	}
	nestedDoc := &models.File{
		ID: uuid.New(), UserID: user.ID, Filename: "nested.txt", OriginalName: "nested.txt",
		ObjectKey: fmt.Sprintf("users/%d/%s.enc", user.ID, uuid.New()), VirtualPath: "/Docs/Sub/",
		MimeType: "text/plain", Size: 512, EncryptedSize: 656,
	}
	lowerDoc := &models.File{
		ID: uuid.New(), UserID: user.ID, Filename: "lower.txt", OriginalName: "lower.txt",
		ObjectKey: fmt.Sprintf("users/%d/%s.enc", user.ID, uuid.New()), VirtualPath: "/docs/",
		MimeType: "text/plain", Size: 512, EncryptedSize: 656,
	}
	siblingDoc := &models.File{
		ID: uuid.New(), UserID: user.ID, Filename: "sib.txt", OriginalName: "sib.txt",
		ObjectKey: fmt.Sprintf("users/%d/%s.enc", user.ID, uuid.New()), VirtualPath: "/DocsExtra/",
		MimeType: "text/plain", Size: 512, EncryptedSize: 656,
	}
	for _, f := range []*models.File{upperDoc, nestedDoc, lowerDoc, siblingDoc} {
		if err := fileRepo.Create(f); err != nil {
			t.Fatalf("create file %s: %v", f.OriginalName, err)
		}
	}

	recFiles, err := fileRepo.FindAllRecursively(user.ID, "/Docs/")
	if err != nil {
		t.Fatalf("FindAllRecursively(/Docs/): %v", err)
	}
	if len(recFiles) != 2 {
		t.Fatalf("COLLATE \"C\" FindAllRecursively(/Docs/) returned %d rows, want 2 (/Docs/ + /Docs/Sub/)", len(recFiles))
	}
	hasSub, err := fileRepo.HasActiveSubtree(ctx, user.ID, "/Docs/")
	if err != nil || !hasSub {
		t.Fatalf("HasActiveSubtree(/Docs/) = (%v, %v), want (true, nil)", hasSub, err)
	}

	// 3. Spotlight search on PostgreSQL (type:pdf, size filter, is:e2ee, is:starred, in:/Docs/, multi-word).
	if err := starRepo.Create(&models.StarredFile{UserID: user.ID, FileID: upperDoc.ID}); err != nil {
		t.Fatalf("star upperDoc: %v", err)
	}
	spotResults, err := fileRepo.SearchByName(user.ID, "type:pdf >1kb is:e2ee is:starred in:/Docs/ q4 report", 20)
	if err != nil {
		t.Fatalf("Spotlight SearchByName: %v", err)
	}
	if len(spotResults) != 1 || spotResults[0].ID != upperDoc.ID {
		t.Fatalf("Spotlight search returned %+v, want only upperDoc (%s)", spotResults, upperDoc.ID)
	}

	// 4. FindMediaTimelinePage row-value cursor seek `(COALESCE(taken_at, created_at), id) < (?, ?)`
	//    with identical timestamps to verify deterministic pagination on PostgreSQL.
	sharedTS := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	mediaIDs := make([]uuid.UUID, 0, 5)
	for i := 0; i < 5; i++ {
		ts := sharedTS
		if i == 0 {
			ts = sharedTS.Add(time.Minute)
		}
		mf := &models.File{
			ID: uuid.New(), UserID: user.ID,
			Filename: fmt.Sprintf("img_%d.jpg", i), OriginalName: fmt.Sprintf("img_%d.jpg", i),
			ObjectKey: fmt.Sprintf("users/%d/media-%s.enc", user.ID, uuid.New()),
			VirtualPath: "/Photos/", MimeType: "image/jpeg", Size: 1024, EncryptedSize: 1168,
			TakenAt: &ts,
		}
		if err := fileRepo.Create(mf); err != nil {
			t.Fatalf("create media file %d: %v", i, err)
		}
		mediaIDs = append(mediaIDs, mf.ID)
	}

	seenMedia := make(map[uuid.UUID]bool)
	var cursorTime *time.Time
	var cursorID *uuid.UUID
	pages := 0
	for {
		pageFiles, total, hasMore, err := fileRepo.FindMediaTimelinePage(ctx, user.ID, "all", cursorTime, cursorID, 2)
		if err != nil {
			t.Fatalf("FindMediaTimelinePage(page=%d): %v", pages, err)
		}
		if pages == 0 && total != 5 {
			t.Fatalf("first page total = %d, want 5", total)
		}
		for _, mf := range pageFiles {
			if seenMedia[mf.ID] {
				t.Fatalf("duplicate media row %s returned across cursor pages", mf.ID)
			}
			seenMedia[mf.ID] = true
		}
		pages++
		if !hasMore {
			break
		}
		last := pageFiles[len(pageFiles)-1]
		tVal := last.CreatedAt.UTC()
		if last.TakenAt != nil {
			tVal = last.TakenAt.UTC()
		}
		idVal := last.ID
		cursorTime = &tVal
		cursorID = &idVal
		if pages > 10 {
			t.Fatalf("pagination did not terminate")
		}
	}
	if len(seenMedia) != len(mediaIDs) {
		t.Fatalf("media timeline visited %d unique items, want %d", len(seenMedia), len(mediaIDs))
	}

	// 5. FOR UPDATE + DeleteTrashedPermanentlyWithVersions (enforcing deleted_at < cutoff)
	//    and DeleteVersionForFile (locking parent row FOR UPDATE).
	trashTarget := &models.File{
		ID: uuid.New(), UserID: user.ID, Filename: "old.bin", OriginalName: "old.bin",
		ObjectKey: fmt.Sprintf("users/%d/trash-%s.enc", user.ID, uuid.New()),
		VirtualPath: "/", MimeType: "application/octet-stream", Size: 500, EncryptedSize: 644,
	}
	if err := fileRepo.Create(trashTarget); err != nil {
		t.Fatalf("create trashTarget: %v", err)
	}
	ver1 := &models.FileVersion{
		ID: uuid.New(), FileID: trashTarget.ID, UserID: user.ID, VersionNumber: 1,
		ObjectKey: fmt.Sprintf("users/%d/ver1-%s.enc", user.ID, uuid.New()), Size: 400, EncryptedSize: 544,
	}
	ver2 := &models.FileVersion{
		ID: uuid.New(), FileID: trashTarget.ID, UserID: user.ID, VersionNumber: 2,
		ObjectKey: fmt.Sprintf("users/%d/ver2-%s.enc", user.ID, uuid.New()), Size: 450, EncryptedSize: 594,
	}
	if err := versionRepo.Create(ver1); err != nil {
		t.Fatalf("create ver1: %v", err)
	}
	if err := versionRepo.Create(ver2); err != nil {
		t.Fatalf("create ver2: %v", err)
	}

	// Test FOR UPDATE on parent row via DeleteVersionForFile.
	delVer, foundVer, err := versionRepo.DeleteVersionForFile(trashTarget.ID, ver1.ID, user.ID)
	if err != nil || !foundVer || delVer == nil || delVer.ID != ver1.ID {
		t.Fatalf("DeleteVersionForFile = (%+v, %v, %v), want ver1 deleted", delVer, foundVer, err)
	}

	// Soft-delete trashTarget and test cutoff guard + atomic version collection.
	if err := fileRepo.Delete(trashTarget.ID); err != nil {
		t.Fatalf("soft-delete trashTarget: %v", err)
	}
	deletedBefore, _, err := fileRepo.DeleteTrashedPermanentlyWithVersions(ctx, trashTarget.ID, time.Now().UTC().Add(-time.Hour))
	if err != nil || deletedBefore {
		t.Fatalf("DeleteTrashedPermanentlyWithVersions(before deleted_at) = (%v, %v), want (false, nil)", deletedBefore, err)
	}
	deletedAfter, collectedVersions, err := fileRepo.DeleteTrashedPermanentlyWithVersions(ctx, trashTarget.ID, time.Now().UTC().Add(time.Minute))
	if err != nil || !deletedAfter {
		t.Fatalf("DeleteTrashedPermanentlyWithVersions(after deleted_at) = (%v, %v), want (true, nil)", deletedAfter, err)
	}
	if len(collectedVersions) != 1 || collectedVersions[0].ID != ver2.ID {
		t.Fatalf("expected ver2 collected atomically before purge, got %+v", collectedVersions)
	}

	// 6. pg_advisory_xact_lock serialization:
	//    (a) Concurrent AuditRepository.AppendChained (pg_advisory_xact_lock(40400002))
	//        produces an unbroken monotonic hash chain with zero forks.
	const concurrentAuditWrites = 8
	var auditWG sync.WaitGroup
	auditIDs := make([]uint64, concurrentAuditWrites)
	auditErrs := make([]error, concurrentAuditWrites)
	for i := 0; i < concurrentAuditWrites; i++ {
		auditWG.Add(1)
		go func(idx int) {
			defer auditWG.Done()
			entry := &models.AuditLog{
				ActorID:       user.ID,
				ActorUsername: user.Username,
				Action:        "pg.integration.lock." + runTag,
				Target:        fmt.Sprintf("item-%d", idx),
				IPAddress:     "127.0.0.1",
				MetadataJSON:  "{}",
			}
			auditErrs[idx] = auditRepo.AppendChained(entry, "genesis", func(id uint64, prevHash string) string {
				sum := sha256.Sum256([]byte(fmt.Sprintf("%d|%s|%s", id, prevHash, entry.Target)))
				return hex.EncodeToString(sum[:])
			})
			auditIDs[idx] = entry.ID
		}(i)
	}
	auditWG.Wait()
	for i, aErr := range auditErrs {
		if aErr != nil {
			t.Fatalf("concurrent AppendChained[%d]: %v", i, aErr)
		}
	}
	t.Cleanup(func() {
		_ = db.Where("action = ?", "pg.integration.lock."+runTag).Delete(&models.AuditLog{}).Error
	})

	var chainedRows []models.AuditLog
	if err := db.Where("action = ?", "pg.integration.lock."+runTag).Order("id ASC").Find(&chainedRows).Error; err != nil {
		t.Fatalf("load chained audit rows: %v", err)
	}
	if len(chainedRows) != concurrentAuditWrites {
		t.Fatalf("expected %d chained audit rows, got %d", concurrentAuditWrites, len(chainedRows))
	}
	for i := 1; i < len(chainedRows); i++ {
		if chainedRows[i].ID == chainedRows[i-1].ID+1 && chainedRows[i].PrevHash != chainedRows[i-1].EntryHash {
			t.Fatalf("hash chain fork between ID %d and %d: prev=%q want %q",
				chainedRows[i-1].ID, chainedRows[i].ID, chainedRows[i].PrevHash, chainedRows[i-1].EntryHash)
		}
	}

	//    (b) pg_advisory_xact_lock(40400001) on DeleteAllUserDataAndAccountUnscoped when an
	//        isolated admin check runs (verify sole-admin guard if no other admins exist, or
	//        clean deletion of a newly created non-sole admin).
	adminA := &models.User{
		Username: "pg_admA_" + runTag,
		Email:    "pg_admA_" + runTag + "@example.com",
		Password: "hash",
		Role:     models.RoleAdmin,
		IsActive: true,
	}
	adminB := &models.User{
		Username: "pg_admB_" + runTag,
		Email:    "pg_admB_" + runTag + "@example.com",
		Password: "hash",
		Role:     models.RoleAdmin,
		IsActive: true,
	}
	if err := userRepo.Create(adminA); err != nil {
		t.Fatalf("create adminA: %v", err)
	}
	if err := userRepo.Create(adminB); err != nil {
		t.Fatalf("create adminB: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Unscoped().Where("id IN ?", []uint{adminA.ID, adminB.ID}).Delete(&models.User{}).Error
	})
	// Deleting adminA while adminB is active exercises pg_advisory_xact_lock(40400001) cleanly.
	if _, err := fileRepo.DeleteAllUserDataAndAccountUnscoped(adminA.ID); err != nil && !errors.Is(err, ErrCannotDeleteLastAdmin) {
		t.Fatalf("DeleteAllUserDataAndAccountUnscoped(adminA): %v", err)
	}
}

func TestInitDatabase_NoRedundantIndexRebuildAndUniquePathIndex(t *testing.T) {
	ctx := context.Background()
	dbPath := t.TempDir() + "/schema-regression.db"
	cfg := &config.Config{
		Server: config.ServerConfig{Env: "test"},
		Database: config.DatabaseConfig{
			Driver:     "sqlite",
			SQLitePath: dbPath,
		},
	}

	// First InitDatabase call.
	db1, err := config.InitDatabase(cfg)
	if err != nil {
		t.Fatalf("InitDatabase #1: %v", err)
	}
	sqlDB1, err := db1.DB()
	if err != nil {
		t.Fatalf("db1.DB(): %v", err)
	}
	_ = sqlDB1.Close()

	// Second InitDatabase call (simulating server restart).
	db2, err := config.InitDatabase(cfg)
	if err != nil {
		t.Fatalf("InitDatabase #2: %v", err)
	}
	sqlDB2, err := db2.DB()
	if err != nil {
		t.Fatalf("db2.DB(): %v", err)
	}
	defer sqlDB2.Close()

	// Run bare AutoMigrate directly WITHOUT calling ensureDatabaseIndexes afterwards to prove
	// GORM struct tags themselves NEVER recreate any of the 5 dropped redundant indexes (P0-2).
	if err := db2.AutoMigrate(&models.File{}, &models.FileVersion{}, &models.SharedFile{}, &models.User{}); err != nil {
		t.Fatalf("bare AutoMigrate: %v", err)
	}

	type sqliteIdxRow struct {
		Name string `gorm:"column:name"`
		SQL  string `gorm:"column:sql"`
	}
	var idxRows []sqliteIdxRow
	if err := db2.Raw(`SELECT name, COALESCE(sql, '') AS sql FROM sqlite_master WHERE type = 'index'`).Scan(&idxRows).Error; err != nil {
		t.Fatalf("query sqlite_master indexes: %v", err)
	}
	idxMap := make(map[string]string, len(idxRows))
	for _, row := range idxRows {
		idxMap[row.Name] = row.SQL
	}

	for _, forbidden := range []string{
		"idx_files_user_id",
		"idx_files_virtual_path",
		"idx_files_sha256",
		"idx_files_taken_at",
		"idx_file_versions_file_id",
	} {
		if _, exists := idxMap[forbidden]; exists {
			t.Fatalf("P0-2 regression: redundant index %q was recreated by AutoMigrate/InitDatabase!", forbidden)
		}
	}

	activePathSQL, ok := idxMap["idx_files_user_vpath_name_active"]
	if !ok {
		t.Fatalf("expected idx_files_user_vpath_name_active to exist")
	}
	if !strings.Contains(strings.ToUpper(activePathSQL), "UNIQUE") {
		t.Fatalf("expected idx_files_user_vpath_name_active to be UNIQUE, got: %s", activePathSQL)
	}
	if _, ok := idxMap["idx_users_lower_email"]; !ok {
		t.Fatalf("expected functional index idx_users_lower_email on users(LOWER(email))")
	}
	if _, ok := idxMap["idx_shared_files_expires_at"]; !ok {
		t.Fatalf("expected index idx_shared_files_expires_at on shared_files(expires_at)")
	}

	// Verify legacy non-unique idx_files_user_vpath_name_active upgrades cleanly to UNIQUE on InitDatabase.
	if err := db2.Exec(`DROP INDEX idx_files_user_vpath_name_active`).Error; err != nil {
		t.Fatalf("drop unique index: %v", err)
	}
	if err := db2.Exec(`CREATE INDEX idx_files_user_vpath_name_active ON files (user_id, virtual_path, original_name) WHERE deleted_at IS NULL`).Error; err != nil {
		t.Fatalf("create legacy non-unique index: %v", err)
	}
	if err := config.RunMigrations(db2); err != nil {
		t.Fatalf("RunMigrations upgrade legacy non-unique index: %v", err)
	}
	var upgradedSQL string
	if err := db2.Raw(`SELECT COALESCE(sql, '') FROM sqlite_master WHERE type = 'index' AND name = 'idx_files_user_vpath_name_active'`).Scan(&upgradedSQL).Error; err != nil {
		t.Fatalf("query upgraded index: %v", err)
	}
	if !strings.Contains(strings.ToUpper(upgradedSQL), "UNIQUE") {
		t.Fatalf("expected legacy non-unique index to upgrade to UNIQUE, got: %s", upgradedSQL)
	}

	// Verify UNIQUE partial index rejects duplicate active rows while allowing soft-deleted + new active row.
	u := &models.User{Username: "uniq_u", Email: "Uniq@Example.com", Password: "h", Role: models.RoleUser, IsActive: true}
	if err := db2.Create(u).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	userRepo := NewUserRepository(db2)
	foundUser, err := userRepo.FindByEmail("uniq@example.com")
	if err != nil || foundUser.ID != u.ID {
		t.Fatalf("FindByEmail(case-insensitive) = (%+v, %v), want user %d", foundUser, err, u.ID)
	}

	fileRepo := NewFileRepository(db2)
	versionRepo := NewFileVersionRepository(db2)
	f1 := &models.File{
		ID: uuid.New(), UserID: u.ID, Filename: "a.txt", OriginalName: "report.txt",
		ObjectKey: "users/1/f1.enc", ThumbnailKey: "thumbs/1/f1.enc", VirtualPath: "/Docs/", MimeType: "text/plain", Size: 10,
	}
	if err := fileRepo.Create(f1); err != nil {
		t.Fatalf("create f1: %v", err)
	}
	dup := &models.File{
		ID: uuid.New(), UserID: u.ID, Filename: "b.txt", OriginalName: "report.txt",
		ObjectKey: "users/1/f2.enc", VirtualPath: "/Docs/", MimeType: "text/plain", Size: 10,
	}
	if err := fileRepo.Create(dup); err == nil {
		t.Fatalf("expected UNIQUE partial index to reject duplicate active (user_id, virtual_path, original_name)")
	}

	// Soft-deleting f1 allows inserting a new active file at the same path.
	if err := fileRepo.Delete(f1.ID); err != nil {
		t.Fatalf("soft-delete f1: %v", err)
	}
	if err := fileRepo.Create(dup); err != nil {
		t.Fatalf("expected active insert after soft-delete to succeed, got: %v", err)
	}

	// Verify DeletePermanentlyWithVersions atomically deletes parent + versions and returns all storage keys.
	v1 := &models.FileVersion{
		ID: uuid.New(), FileID: dup.ID, UserID: u.ID, VersionNumber: 1,
		ObjectKey: "users/1/f2-v1.enc", ThumbnailKey: "thumbs/1/f2-v1.enc", Size: 10,
	}
	if err := versionRepo.Create(v1); err != nil {
		t.Fatalf("create v1: %v", err)
	}
	deletedCount, keys, err := fileRepo.DeletePermanentlyWithVersions(ctx, u.ID, []uuid.UUID{f1.ID, dup.ID})
	if err != nil {
		t.Fatalf("DeletePermanentlyWithVersions: %v", err)
	}
	if deletedCount != 2 {
		t.Fatalf("deletedCount = %d, want 2", deletedCount)
	}
	keySet := make(map[string]bool, len(keys))
	for _, k := range keys {
		keySet[k] = true
	}
	for _, wantKey := range []string{"users/1/f1.enc", "thumbs/1/f1.enc", "users/1/f2.enc", "users/1/f2-v1.enc", "thumbs/1/f2-v1.enc"} {
		if !keySet[wantKey] {
			t.Fatalf("DeletePermanentlyWithVersions missing expected storage key %q (got %v)", wantKey, keys)
		}
	}
	var remVersions int64
	if err := db2.Model(&models.FileVersion{}).Where("file_id = ?", dup.ID).Count(&remVersions).Error; err != nil {
		t.Fatalf("count remaining versions: %v", err)
	}
	if remVersions != 0 {
		t.Fatalf("expected 0 remaining file_versions after atomic permanent delete, got %d", remVersions)
	}
}

func TestInitDatabase_DeduplicatesLegacyActivePathsAndEnforcesUniqueIndex(t *testing.T) {
	dbPath := t.TempDir() + "/legacy-dedup.db"
	cfg := &config.Config{
		Server: config.ServerConfig{Env: "test"},
		Database: config.DatabaseConfig{
			Driver:     "sqlite",
			SQLitePath: dbPath,
		},
	}

	db, err := config.InitDatabase(cfg)
	if err != nil {
		t.Fatalf("InitDatabase: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("db.DB(): %v", err)
	}
	defer sqlDB.Close()

	// Downgrade idx_files_user_vpath_name_active to a legacy pre-v2.9.0 non-unique index.
	if err := db.Exec(`DROP INDEX idx_files_user_vpath_name_active`).Error; err != nil {
		t.Fatalf("drop unique index: %v", err)
	}
	if err := db.Exec(`CREATE INDEX idx_files_user_vpath_name_active ON files (user_id, virtual_path, original_name) WHERE deleted_at IS NULL`).Error; err != nil {
		t.Fatalf("create legacy non-unique index: %v", err)
	}

	u1 := &models.User{Username: "leg_u1", Email: "leg_u1@example.com", Password: "h", Role: models.RoleUser, IsActive: true}
	u2 := &models.User{Username: "leg_u2", Email: "leg_u2@example.com", Password: "h", Role: models.RoleUser, IsActive: true}
	if err := db.Create(u1).Error; err != nil {
		t.Fatalf("create u1: %v", err)
	}
	if err := db.Create(u2).Error; err != nil {
		t.Fatalf("create u2: %v", err)
	}

	baseTime := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)

	// 1. 3 duplicate active "report.pdf" rows + an already-existing "report (legacy-1).pdf".
	oldestReport := &models.File{
		ID: uuid.New(), UserID: u1.ID, Filename: "r1.pdf", OriginalName: "report.pdf",
		ObjectKey: "users/1/r1.enc", VirtualPath: "/Docs/", MimeType: "application/pdf", Size: 100,
		CreatedAt: baseTime, UpdatedAt: baseTime,
	}
	middleReport := &models.File{
		ID: uuid.New(), UserID: u1.ID, Filename: "r2.pdf", OriginalName: "report.pdf",
		ObjectKey: "users/1/r2.enc", VirtualPath: "/Docs/", MimeType: "application/pdf", Size: 200,
		CreatedAt: baseTime.Add(time.Minute), UpdatedAt: baseTime.Add(time.Minute),
	}
	newestReport := &models.File{
		ID: uuid.New(), UserID: u1.ID, Filename: "r3.pdf", OriginalName: "report.pdf",
		ObjectKey: "users/1/r3.enc", VirtualPath: "/Docs/", MimeType: "application/pdf", Size: 300,
		CreatedAt: baseTime.Add(2 * time.Minute), UpdatedAt: baseTime.Add(2 * time.Minute),
	}
	existingLegacy1 := &models.File{
		ID: uuid.New(), UserID: u1.ID, Filename: "rl1.pdf", OriginalName: "report (legacy-1).pdf",
		ObjectKey: "users/1/rl1.enc", VirtualPath: "/Docs/", MimeType: "application/pdf", Size: 50,
		CreatedAt: baseTime, UpdatedAt: baseTime,
	}
	// Soft-deleted duplicate must stay untouched.
	trashedReport := &models.File{
		ID: uuid.New(), UserID: u1.ID, Filename: "rdel.pdf", OriginalName: "report.pdf",
		ObjectKey: "users/1/rdel.enc", VirtualPath: "/Docs/", MimeType: "application/pdf", Size: 75,
		CreatedAt: baseTime, UpdatedAt: baseTime, DeletedAt: gorm.DeletedAt{Time: baseTime.Add(3 * time.Minute), Valid: true},
	}
	// Another user with the same path/name must stay untouched.
	otherUserReport := &models.File{
		ID: uuid.New(), UserID: u2.ID, Filename: "ru2.pdf", OriginalName: "report.pdf",
		ObjectKey: "users/2/ru2.enc", VirtualPath: "/Docs/", MimeType: "application/pdf", Size: 90,
		CreatedAt: baseTime, UpdatedAt: baseTime,
	}

	// 2. Max-length 255-byte ASCII duplicate filenames.
	longASCII := strings.Repeat("a", 251) + ".pdf" // 255 bytes
	longASCIIOld := &models.File{
		ID: uuid.New(), UserID: u1.ID, Filename: "la1.pdf", OriginalName: longASCII,
		ObjectKey: "users/1/la1.enc", VirtualPath: "/Long/", MimeType: "application/pdf", Size: 10,
		CreatedAt: baseTime, UpdatedAt: baseTime,
	}
	longASCIINew := &models.File{
		ID: uuid.New(), UserID: u1.ID, Filename: "la2.pdf", OriginalName: longASCII,
		ObjectKey: "users/1/la2.enc", VirtualPath: "/Long/", MimeType: "application/pdf", Size: 20,
		CreatedAt: baseTime.Add(time.Minute), UpdatedAt: baseTime.Add(time.Minute),
	}

	// 3. Multi-byte UTF-8 near-255-byte duplicate filenames (254 bytes: 125 * 2 + 4).
	longUTF8 := strings.Repeat("ж", 125) + ".txt"
	longUTF8Old := &models.File{
		ID: uuid.New(), UserID: u1.ID, Filename: "lu1.txt", OriginalName: longUTF8,
		ObjectKey: "users/1/lu1.enc", VirtualPath: "/Long/", MimeType: "text/plain", Size: 10,
		CreatedAt: baseTime, UpdatedAt: baseTime,
	}
	longUTF8New := &models.File{
		ID: uuid.New(), UserID: u1.ID, Filename: "lu2.txt", OriginalName: longUTF8,
		ObjectKey: "users/1/lu2.enc", VirtualPath: "/Long/", MimeType: "text/plain", Size: 20,
		CreatedAt: baseTime.Add(time.Minute), UpdatedAt: baseTime.Add(time.Minute),
	}

	// 4. Duplicate dotfile (".env").
	dotOld := &models.File{
		ID: uuid.New(), UserID: u1.ID, Filename: "dot1", OriginalName: ".env",
		ObjectKey: "users/1/dot1.enc", VirtualPath: "/Cfg/", MimeType: "text/plain", Size: 10,
		CreatedAt: baseTime, UpdatedAt: baseTime,
	}
	dotNew := &models.File{
		ID: uuid.New(), UserID: u1.ID, Filename: "dot2", OriginalName: ".env",
		ObjectKey: "users/1/dot2.enc", VirtualPath: "/Cfg/", MimeType: "text/plain", Size: 20,
		CreatedAt: baseTime.Add(time.Minute), UpdatedAt: baseTime.Add(time.Minute),
	}

	allSeeds := []*models.File{
		oldestReport, middleReport, newestReport, existingLegacy1, trashedReport, otherUserReport,
		longASCIIOld, longASCIINew, longUTF8Old, longUTF8New, dotOld, dotNew,
	}
	for _, f := range allSeeds {
		if err := db.Create(f).Error; err != nil {
			t.Fatalf("seed legacy file %s (%s): %v", f.ID, f.OriginalName, err)
		}
	}

	// Upgrade via RunMigrations: must disambiguate duplicates cleanly and create UNIQUE index!
	if err := config.RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations on legacy duplicate schema failed: %v", err)
	}

	// Verify zero data loss.
	var totalCount int64
	if err := db.Unscoped().Model(&models.File{}).Count(&totalCount).Error; err != nil {
		t.Fatalf("count files: %v", err)
	}
	if totalCount != int64(len(allSeeds)) {
		t.Fatalf("data loss detected: got %d files, want %d", totalCount, len(allSeeds))
	}

	loadName := func(id uuid.UUID) string {
		var f models.File
		if err := db.Unscoped().Where("id = ?", id).First(&f).Error; err != nil {
			t.Fatalf("load file %s: %v", id, err)
		}
		return f.OriginalName
	}

	if got := loadName(newestReport.ID); got != "report.pdf" {
		t.Fatalf("newest duplicate should remain untouched as report.pdf, got %q", got)
	}
	if got := loadName(existingLegacy1.ID); got != "report (legacy-1).pdf" {
		t.Fatalf("existing legacy-1 row should remain untouched, got %q", got)
	}
	if got := loadName(middleReport.ID); got != "report (legacy-2).pdf" {
		t.Fatalf("middle duplicate should skip existing legacy-1 and become report (legacy-2).pdf, got %q", got)
	}
	if got := loadName(oldestReport.ID); got != "report (legacy-3).pdf" {
		t.Fatalf("oldest duplicate should become report (legacy-3).pdf, got %q", got)
	}
	if got := loadName(trashedReport.ID); got != "report.pdf" {
		t.Fatalf("soft-deleted duplicate should remain untouched as report.pdf, got %q", got)
	}
	if got := loadName(otherUserReport.ID); got != "report.pdf" {
		t.Fatalf("other user's file should remain untouched as report.pdf, got %q", got)
	}

	if got := loadName(longASCIINew.ID); got != longASCII {
		t.Fatalf("newest long ASCII row should remain untouched")
	}
	if got := loadName(longASCIIOld.ID); len(got) > 255 || !strings.HasSuffix(got, " (legacy-1).pdf") {
		t.Fatalf("renamed long ASCII duplicate = %q (len=%d), want <= 255 bytes ending with ' (legacy-1).pdf'", got, len(got))
	}

	if got := loadName(longUTF8New.ID); got != longUTF8 {
		t.Fatalf("newest long UTF-8 row should remain untouched")
	}
	if got := loadName(longUTF8Old.ID); len(got) > 255 || !utf8.ValidString(got) || !strings.HasSuffix(got, " (legacy-1).txt") {
		t.Fatalf("renamed long UTF-8 duplicate = %q (len=%d, validUTF8=%v), want valid UTF-8 <= 255 bytes ending with ' (legacy-1).txt'", got, len(got), utf8.ValidString(got))
	}

	if got := loadName(dotNew.ID); got != ".env" {
		t.Fatalf("newest dotfile should remain untouched as .env, got %q", got)
	}
	if got := loadName(dotOld.ID); got != ".env (legacy-1)" {
		t.Fatalf("older dotfile duplicate = %q, want '.env (legacy-1)'", got)
	}

	// Verify UNIQUE index is now active and rejects new duplicate inserts.
	var idxSQL string
	if err := db.Raw(`SELECT COALESCE(sql, '') FROM sqlite_master WHERE type = 'index' AND name = 'idx_files_user_vpath_name_active'`).Scan(&idxSQL).Error; err != nil {
		t.Fatalf("query unique index: %v", err)
	}
	if !strings.Contains(strings.ToUpper(idxSQL), "UNIQUE") {
		t.Fatalf("expected idx_files_user_vpath_name_active to be UNIQUE, got %q", idxSQL)
	}
	dupInsert := &models.File{
		ID: uuid.New(), UserID: u1.ID, Filename: "dup.pdf", OriginalName: "report.pdf",
		ObjectKey: "users/1/dup-after.enc", VirtualPath: "/Docs/", MimeType: "application/pdf", Size: 10,
	}
	if err := db.Create(dupInsert).Error; err == nil {
		t.Fatalf("expected UNIQUE index to reject duplicate active path after upgrade")
	}
}

func TestRepositories_DeleteExpiredContextAndSettingsDB(t *testing.T) {
	dbPath := t.TempDir() + "/repos-p2.db"
	db, err := config.InitDatabase(&config.Config{
		Server:   config.ServerConfig{Env: "test"},
		Database: config.DatabaseConfig{Driver: "sqlite", SQLitePath: dbPath},
	})
	if err != nil {
		t.Fatalf("InitDatabase: %v", err)
	}
	sqlDB, _ := db.DB()
	defer sqlDB.Close()

	settingsRepo := NewSettingsRepository(db)
	if settingsRepo.DB() != db {
		t.Fatalf("SettingsRepository.DB() = %p, want %p", settingsRepo.DB(), db)
	}
	var nilSettingsRepo *SettingsRepository
	if nilSettingsRepo.DB() != nil {
		t.Fatalf("expected nil SettingsRepository.DB() == nil")
	}

	user := &models.User{Username: "exp_u", Email: "exp_u@example.com", Password: "h", Role: models.RoleUser, IsActive: true}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	sessionRepo := NewSessionRepository(db)
	tokenRepo := NewAPITokenRepository(db)

	past := time.Now().UTC().Add(-time.Hour)
	future := time.Now().UTC().Add(time.Hour)
	if err := sessionRepo.Create(&models.Session{ID: uuid.New(), UserID: user.ID, ExpiresAt: past}); err != nil {
		t.Fatalf("create expired session: %v", err)
	}
	if err := sessionRepo.Create(&models.Session{ID: uuid.New(), UserID: user.ID, ExpiresAt: future}); err != nil {
		t.Fatalf("create live session: %v", err)
	}
	if err := tokenRepo.Create(&models.APIToken{ID: uuid.New(), UserID: user.ID, Name: "old", TokenHash: "hash-old", TokenPrefix: "0x40_old", Scopes: "files:read", ExpiresAt: &past}); err != nil {
		t.Fatalf("create expired token: %v", err)
	}
	if err := tokenRepo.Create(&models.APIToken{ID: uuid.New(), UserID: user.ID, Name: "live", TokenHash: "hash-live", TokenPrefix: "0x40_liv", Scopes: "files:read", ExpiresAt: &future}); err != nil {
		t.Fatalf("create live token: %v", err)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := sessionRepo.DeleteExpiredContext(canceledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("SessionRepository.DeleteExpiredContext(canceled) = %v, want context.Canceled", err)
	}
	if _, err := tokenRepo.DeleteExpiredContext(canceledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("APITokenRepository.DeleteExpiredContext(canceled) = %v, want context.Canceled", err)
	}

	delSess, err := sessionRepo.DeleteExpiredContext(context.Background())
	if err != nil || delSess != 1 {
		t.Fatalf("SessionRepository.DeleteExpiredContext = (%d, %v), want (1, nil)", delSess, err)
	}
	delTok, err := tokenRepo.DeleteExpiredContext(context.Background())
	if err != nil || delTok != 1 {
		t.Fatalf("APITokenRepository.DeleteExpiredContext = (%d, %v), want (1, nil)", delTok, err)
	}
}

func TestPostgresIntegration_DeduplicateLegacyActivePathsAndAdvisoryLock(t *testing.T) {
	db := openPostgresIntegrationDB(t)

	runTag := strings.ReplaceAll(uuid.New().String(), "-", "")[:12]
	fileRepo := NewFileRepository(db)
	user := &models.User{
		Username: "pg_dup_" + runTag,
		Email:    "pg_dup_" + runTag + "@example.com",
		Password: "hash",
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create test user: %v", err)
	}
	t.Cleanup(func() {
		_, _ = fileRepo.DeleteAllUserDataAndAccountUnscoped(user.ID)
	})

	// Simulate a pre-v2.9.0 PostgreSQL schema with a non-unique active-path index.
	if err := db.Exec(`DROP INDEX IF EXISTS idx_files_user_vpath_name_active`).Error; err != nil {
		t.Fatalf("drop unique index: %v", err)
	}
	if err := db.Exec(`CREATE INDEX idx_files_user_vpath_name_active ON files (user_id, virtual_path, original_name) WHERE deleted_at IS NULL`).Error; err != nil {
		t.Fatalf("create legacy non-unique index: %v", err)
	}

	baseTime := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	oldRow := &models.File{
		ID: uuid.New(), UserID: user.ID, Filename: "d1.pdf", OriginalName: "budget.pdf",
		ObjectKey: fmt.Sprintf("users/%d/pg-d1-%s.enc", user.ID, runTag), VirtualPath: "/Finance/",
		MimeType: "application/pdf", Size: 100, CreatedAt: baseTime, UpdatedAt: baseTime,
	}
	newRow := &models.File{
		ID: uuid.New(), UserID: user.ID, Filename: "d2.pdf", OriginalName: "budget.pdf",
		ObjectKey: fmt.Sprintf("users/%d/pg-d2-%s.enc", user.ID, runTag), VirtualPath: "/Finance/",
		MimeType: "application/pdf", Size: 200, CreatedAt: baseTime.Add(time.Minute), UpdatedAt: baseTime.Add(time.Minute),
	}
	existingLeg1 := &models.File{
		ID: uuid.New(), UserID: user.ID, Filename: "dl1.pdf", OriginalName: "budget (legacy-1).pdf",
		ObjectKey: fmt.Sprintf("users/%d/pg-dl1-%s.enc", user.ID, runTag), VirtualPath: "/Finance/",
		MimeType: "application/pdf", Size: 50, CreatedAt: baseTime, UpdatedAt: baseTime,
	}
	longName := strings.Repeat("p", 251) + ".bin"
	longOld := &models.File{
		ID: uuid.New(), UserID: user.ID, Filename: "l1.bin", OriginalName: longName,
		ObjectKey: fmt.Sprintf("users/%d/pg-l1-%s.enc", user.ID, runTag), VirtualPath: "/Finance/",
		MimeType: "application/octet-stream", Size: 10, CreatedAt: baseTime, UpdatedAt: baseTime,
	}
	longNew := &models.File{
		ID: uuid.New(), UserID: user.ID, Filename: "l2.bin", OriginalName: longName,
		ObjectKey: fmt.Sprintf("users/%d/pg-l2-%s.enc", user.ID, runTag), VirtualPath: "/Finance/",
		MimeType: "application/octet-stream", Size: 20, CreatedAt: baseTime.Add(time.Minute), UpdatedAt: baseTime.Add(time.Minute),
	}
	for _, f := range []*models.File{oldRow, newRow, existingLeg1, longOld, longNew} {
		if err := db.Create(f).Error; err != nil {
			t.Fatalf("seed pg legacy row %s: %v", f.OriginalName, err)
		}
	}

	// Simulate 4 replicas booting concurrently: pg_advisory_lock(40400004) must serialize
	// AutoMigrate + deduplicateLegacyActivePaths + CREATE UNIQUE INDEX with zero DDL races!
	const replicas = 4
	var wg sync.WaitGroup
	errs := make([]error, replicas)
	for i := 0; i < replicas; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			errs[idx] = config.RunMigrations(db)
		}(i)
	}
	wg.Wait()
	for i, mErr := range errs {
		if mErr != nil {
			t.Fatalf("concurrent RunMigrations replica[%d] failed: %v", i, mErr)
		}
	}

	// Verify newest rows untouched, older duplicates renamed safely, and zero rows lost.
	loadPGName := func(id uuid.UUID) string {
		var f models.File
		if err := db.Unscoped().Where("id = ?", id).First(&f).Error; err != nil {
			t.Fatalf("load pg file %s: %v", id, err)
		}
		return f.OriginalName
	}
	if got := loadPGName(newRow.ID); got != "budget.pdf" {
		t.Fatalf("newest pg duplicate = %q, want budget.pdf", got)
	}
	if got := loadPGName(oldRow.ID); got != "budget (legacy-2).pdf" {
		t.Fatalf("older pg duplicate = %q, want 'budget (legacy-2).pdf'", got)
	}
	if got := loadPGName(longNew.ID); got != longName {
		t.Fatalf("newest long pg row modified unexpectedly")
	}
	if got := loadPGName(longOld.ID); len(got) > 255 || !strings.HasSuffix(got, " (legacy-1).bin") {
		t.Fatalf("older long pg duplicate = %q (len=%d), want <= 255 bytes ending with ' (legacy-1).bin'", got, len(got))
	}

	// Verify idx_files_user_vpath_name_active is UNIQUE in pg_index.
	var isUnique bool
	if err := db.Raw(`
		SELECT ix.indisunique
		FROM pg_index ix
		JOIN pg_class i ON i.oid = ix.indexrelid
		JOIN pg_namespace n ON n.oid = i.relnamespace
		WHERE n.nspname = current_schema() AND i.relname = 'idx_files_user_vpath_name_active'
		LIMIT 1
	`).Scan(&isUnique).Error; err != nil || !isUnique {
		t.Fatalf("expected idx_files_user_vpath_name_active indisunique=true, got (%v, err=%v)", isUnique, err)
	}

	// Verify session advisory lock 40400004 was cleanly released (not leaked onto a pooled conn).
	if err := db.Connection(func(connDB *gorm.DB) error {
		var acquired bool
		if err := connDB.Raw(`SELECT pg_try_advisory_lock(40400004)`).Scan(&acquired).Error; err != nil {
			return err
		}
		if !acquired {
			return errors.New("advisory lock 40400004 remained held after RunMigrations")
		}
		return connDB.Exec(`SELECT pg_advisory_unlock(40400004)`).Error
	}); err != nil {
		t.Fatalf("verify migration advisory lock release: %v", err)
	}
}

func TestPostgresIntegration_AuditChainRepeatableReadSnapshot(t *testing.T) {
	db := openPostgresIntegrationDB(t)

	runTag := strings.ReplaceAll(uuid.New().String(), "-", "")[:12]
	actionName := "pg.snapshot.audit." + runTag
	auditRepo := NewAuditRepository(db)

	appendOne := func(target string) *models.AuditLog {
		entry := &models.AuditLog{
			ActorID:       1,
			ActorUsername: "pg_snap_" + runTag,
			Action:        actionName,
			Target:        target,
			IPAddress:     "127.0.0.1",
			MetadataJSON:  "{}",
		}
		if err := auditRepo.AppendChained(entry, "genesis", func(id uint64, prevHash string) string {
			sum := sha256.Sum256([]byte(fmt.Sprintf("%d|%s|%s", id, prevHash, target)))
			return hex.EncodeToString(sum[:])
		}); err != nil {
			t.Fatalf("AppendChained(%s): %v", target, err)
		}
		return entry
	}

	t.Cleanup(func() {
		_ = db.Where("action = ?", actionName).Delete(&models.AuditLog{}).Error
	})

	first := appendOne("before-1")
	second := appendOne("before-2")
	if second.PrevHash != first.EntryHash {
		t.Fatalf("chain mismatch before snapshot: second.PrevHash=%q want %q", second.PrevHash, first.EntryHash)
	}

	var third *models.AuditLog
	err := db.Transaction(func(tx *gorm.DB) error {
		// Batch 1 inside REPEATABLE READ READ ONLY establishes the MVCC snapshot.
		var batch1 []models.AuditLog
		if err := tx.Where("action = ? AND id >= ?", actionName, first.ID).Order("id ASC").Limit(1).Find(&batch1).Error; err != nil {
			return fmt.Errorf("snapshot batch1: %w", err)
		}
		if len(batch1) != 1 || batch1[0].ID != first.ID {
			return fmt.Errorf("snapshot batch1 got %+v, want ID %d", batch1, first.ID)
		}

		// Concurrently append a new chained row outside the snapshot transaction.
		third = appendOne("during-snapshot-3")

		// Batch 2 inside the SAME REPEATABLE READ READ ONLY snapshot must see `second`
		// and MUST NOT see `third` (no phantom / torn chain reads!).
		var batch2 []models.AuditLog
		if err := tx.Where("action = ? AND id > ?", actionName, batch1[0].ID).Order("id ASC").Find(&batch2).Error; err != nil {
			return fmt.Errorf("snapshot batch2: %w", err)
		}
		if len(batch2) != 1 || batch2[0].ID != second.ID {
			return fmt.Errorf("REPEATABLE READ violated: batch2 saw %d rows (%+v), want only ID %d (must exclude concurrent ID %d)",
				len(batch2), batch2, second.ID, third.ID)
		}
		return nil
	}, &sql.TxOptions{
		Isolation: sql.LevelRepeatableRead,
		ReadOnly:  true,
	})
	if err != nil {
		t.Fatalf("REPEATABLE READ READ ONLY snapshot tx failed: %v", err)
	}
	if third == nil || third.PrevHash != second.EntryHash {
		t.Fatalf("concurrent third entry chain mismatch: third=%+v", third)
	}

	// Verify PostgreSQL enforces READ ONLY on a REPEATABLE READ READ ONLY transaction.
	readOnlyWriteErr := db.Transaction(func(tx *gorm.DB) error {
		return tx.Exec(`DELETE FROM audit_logs WHERE id = ?`, first.ID).Error
	}, &sql.TxOptions{
		Isolation: sql.LevelRepeatableRead,
		ReadOnly:  true,
	})
	if readOnlyWriteErr == nil {
		t.Fatalf("expected PostgreSQL REPEATABLE READ READ ONLY transaction to reject DELETE")
	}

	// After the snapshot closes, a fresh query sees all 3 rows with unbroken hash linkage.
	var allRows []models.AuditLog
	if err := db.Where("action = ?", actionName).Order("id ASC").Find(&allRows).Error; err != nil {
		t.Fatalf("load all audit rows post-snapshot: %v", err)
	}
	if len(allRows) != 3 {
		t.Fatalf("expected 3 audit rows post-snapshot, got %d", len(allRows))
	}
	if allRows[1].PrevHash != allRows[0].EntryHash || allRows[2].PrevHash != allRows[1].EntryHash {
		t.Fatalf("post-snapshot audit hash chain broken: %+v", allRows)
	}
}

func TestPostgresIntegration_FindExistingReferencedKeys_AtomicSnapshot(t *testing.T) {
	db := openPostgresIntegrationDB(t)
	ctx := context.Background()

	tag := "pg-gc-snap-" + uuid.NewString()[:8]
	user := &models.User{
		Username: tag,
		Email:    tag + "@example.com",
		Password: "hash",
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Unscoped().Where("user_id = ?", user.ID).Delete(&models.FileVersion{}).Error
		_ = db.Unscoped().Where("user_id = ?", user.ID).Delete(&models.File{}).Error
		_ = db.Unscoped().Delete(user).Error
	})

	key1 := fmt.Sprintf("users/%d/%s-k1.enc", user.ID, tag)
	key2 := fmt.Sprintf("users/%d/%s-k2.enc", user.ID, tag)
	orphan := fmt.Sprintf("users/%d/%s-orphan.enc", user.ID, tag)

	file := &models.File{
		ID:           uuid.New(),
		UserID:       user.ID,
		Filename:     "snap.bin",
		OriginalName: "snap.bin",
		ObjectKey:    key1,
		VirtualPath:  "/",
		MimeType:     "application/octet-stream",
		Size:         128,
	}
	if err := db.Create(file).Error; err != nil {
		t.Fatalf("create file: %v", err)
	}
	ver := &models.FileVersion{
		ID:            uuid.New(),
		FileID:        file.ID,
		UserID:        user.ID,
		VersionNumber: 1,
		ObjectKey:     key2,
		SHA256:        strings.Repeat("a", 64),
		MimeType:      "application/octet-stream",
		Size:          128,
		EncryptedSize: 272,
	}
	if err := db.Create(ver).Error; err != nil {
		t.Fatalf("create version: %v", err)
	}

	repo := NewFileRepository(db)
	candidates := []string{key1, key2, orphan}

	var wg sync.WaitGroup
	errCh := make(chan error, 4)
	stopCh := make(chan struct{})

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(stopCh)
		seq := 2
		for i := 0; i < 40; i++ {
			err := db.Transaction(func(tx *gorm.DB) error {
				var curFile models.File
				if err := tx.First(&curFile, "id = ?", file.ID).Error; err != nil {
					return err
				}
				var curVer models.FileVersion
				if err := tx.Where("file_id = ?", file.ID).Order("version_number DESC").First(&curVer).Error; err != nil {
					return err
				}
				snap := &models.FileVersion{
					ID:            uuid.New(),
					FileID:        curFile.ID,
					UserID:        user.ID,
					VersionNumber: seq,
					ObjectKey:     curFile.ObjectKey,
					SHA256:        strings.Repeat("b", 64),
					MimeType:      curFile.MimeType,
					Size:          curFile.Size,
					EncryptedSize: 272,
				}
				seq++
				if err := tx.Create(snap).Error; err != nil {
					return err
				}
				if err := tx.Model(&models.File{}).Where("id = ?", curFile.ID).Update("object_key", curVer.ObjectKey).Error; err != nil {
					return err
				}
				return tx.Delete(&models.FileVersion{}, "id = ?", curVer.ID).Error
			})
			if err != nil {
				errCh <- fmt.Errorf("pg swap %d: %w", i, err)
				return
			}
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopCh:
				return
			default:
			}
			found, err := repo.FindExistingReferencedKeys(ctx, candidates)
			if err != nil {
				errCh <- fmt.Errorf("FindExistingReferencedKeys: %w", err)
				return
			}
			if _, ok := found[key1]; !ok {
				errCh <- fmt.Errorf("key1 vanished during concurrent Postgres RestoreFileVersion")
				return
			}
			if _, ok := found[key2]; !ok {
				errCh <- fmt.Errorf("key2 vanished during concurrent Postgres RestoreFileVersion")
				return
			}
			if _, ok := found[orphan]; ok {
				errCh <- fmt.Errorf("orphan falsely reported referenced")
				return
			}
		}
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

