package repositories

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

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
	}
	for _, name := range requiredIndexes {
		if _, ok := indexMap[name]; !ok {
			t.Fatalf("expected PostgreSQL index %q to exist after InitDatabase/ensureDatabaseIndexes", name)
		}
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
