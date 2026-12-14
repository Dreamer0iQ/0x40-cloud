package repositories

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

func openRepoTestSQLiteDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open(sqlite): %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("db.DB(): %v", err)
	}
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = sqlDB.Close() })

	if err := config.RunMigrations(db); err != nil {
		t.Fatalf("config.RunMigrations: %v", err)
	}
	return db
}

func TestFindExistingReferencedKeys_UsesPartialIndexes(t *testing.T) {
	db := openRepoTestSQLiteDB(t)
	ctx := context.Background()

	user := &models.User{
		Username: "gc_idx_user",
		Email:    "gc_idx@example.com",
		Password: "hash",
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	// Seed files, file_versions, and shared_files with both empty and non-empty partial-index columns.
	fileWithThumb := &models.File{
		ID:           uuid.New(),
		UserID:       user.ID,
		Filename:     "photo.jpg",
		OriginalName: "photo.jpg",
		ObjectKey:    "users/1/photo.enc",
		ThumbnailKey: "thumbnails/1/photo.webp",
		VirtualPath:  "/",
		MimeType:     "image/jpeg",
		Size:         1024,
	}
	fileNoThumb := &models.File{
		ID:           uuid.New(),
		UserID:       user.ID,
		Filename:     "doc.txt",
		OriginalName: "doc.txt",
		ObjectKey:    "users/1/doc.enc",
		ThumbnailKey: "",
		VirtualPath:  "/",
		MimeType:     "text/plain",
		Size:         128,
	}
	for _, f := range []*models.File{fileWithThumb, fileNoThumb} {
		if err := db.Create(f).Error; err != nil {
			t.Fatalf("create file %s: %v", f.OriginalName, err)
		}
	}

	verWithThumb := &models.FileVersion{
		ID:            uuid.New(),
		FileID:        fileWithThumb.ID,
		UserID:        user.ID,
		VersionNumber: 1,
		ObjectKey:     "users/1/photo-v1.enc",
		ThumbnailKey:  "thumbnails/1/photo-v1.webp",
		SHA256:        strings.Repeat("a", 64),
		MimeType:      "image/jpeg",
		Size:          1024,
		EncryptedSize: 1200,
	}
	verNoThumb := &models.FileVersion{
		ID:            uuid.New(),
		FileID:        fileNoThumb.ID,
		UserID:        user.ID,
		VersionNumber: 1,
		ObjectKey:     "users/1/doc-v1.enc",
		ThumbnailKey:  "",
		SHA256:        strings.Repeat("b", 64),
		MimeType:      "text/plain",
		Size:          128,
		EncryptedSize: 272,
	}
	for _, v := range []*models.FileVersion{verWithThumb, verNoThumb} {
		if err := db.Create(v).Error; err != nil {
			t.Fatalf("create file_version: %v", err)
		}
	}

	zkShare := &models.SharedFile{
		Token:       "zk-share-token-1",
		UserID:      user.ID,
		ShareType:   models.ShareTypeFile,
		IsZK:        true,
		ZKObjectKey: "zk/1/secret-blob.enc",
		ZKFileName:  "secret.bin",
		ZKSize:      512,
	}
	normalShare := &models.SharedFile{
		Token:       "normal-share-token-1",
		UserID:      user.ID,
		ShareType:   models.ShareTypeFile,
		FileID:      &fileNoThumb.ID,
		IsZK:        false,
		ZKObjectKey: "",
	}
	for _, s := range []*models.SharedFile{zkShare, normalShare} {
		if err := db.Create(s).Error; err != nil {
			t.Fatalf("create shared_file %s: %v", s.Token, err)
		}
	}

	// Capture every SQL statement executed by FindExistingReferencedKeys so EXPLAIN QUERY PLAN
	// verifies the exact queries emitted by production code.
	type capturedQuery struct {
		sql  string
		vars []any
	}
	var captured []capturedQuery
	captureDB := db.Session(&gorm.Session{NewDB: true})
	if err := captureDB.Callback().Query().After("gorm:query").Register("test:capture_gc_sql", func(tx *gorm.DB) {
		if tx.Statement == nil {
			return
		}
		sqlStr := tx.Statement.SQL.String()
		if sqlStr == "" {
			return
		}
		varsCopy := make([]any, len(tx.Statement.Vars))
		copy(varsCopy, tx.Statement.Vars)
		captured = append(captured, capturedQuery{sql: sqlStr, vars: varsCopy})
	}); err != nil {
		t.Fatalf("register query capture callback: %v", err)
	}
	defer func() {
		_ = captureDB.Callback().Query().Remove("test:capture_gc_sql")
	}()

	repo := NewFileRepository(captureDB)
	candidates := []string{
		fileWithThumb.ThumbnailKey,
		verWithThumb.ThumbnailKey,
		zkShare.ZKObjectKey,
		"users/1/orphan-unreferenced.enc",
	}
	found, err := repo.FindExistingReferencedKeys(ctx, candidates)
	if err != nil {
		t.Fatalf("FindExistingReferencedKeys: %v", err)
	}
	for _, want := range []string{fileWithThumb.ThumbnailKey, verWithThumb.ThumbnailKey, zkShare.ZKObjectKey} {
		if _, ok := found[want]; !ok {
			t.Fatalf("expected referenced key %q to be found, got %v", want, found)
		}
	}
	if _, ok := found["users/1/orphan-unreferenced.enc"]; ok {
		t.Fatalf("unexpected unreferenced key reported as found")
	}

	// Run EXPLAIN QUERY PLAN on each captured lookup query and verify all 3 partial indexes are used!
	usedIndexes := map[string]bool{
		"idx_files_thumbnail_key_nonempty":         false,
		"idx_file_versions_thumbnail_key_nonempty": false,
		"idx_shared_files_zk_object_key":           false,
	}

	type eqpRow struct {
		ID     int    `gorm:"column:id"`
		Parent int    `gorm:"column:parent"`
		NotUsed int   `gorm:"column:notused"`
		Detail string `gorm:"column:detail"`
	}

	var allPlans []string
	for _, q := range captured {
		if !strings.Contains(q.sql, "thumbnail_key") && !strings.Contains(q.sql, "zk_object_key") {
			continue
		}
		var rows []eqpRow
		if err := db.Raw("EXPLAIN QUERY PLAN "+q.sql, q.vars...).Scan(&rows).Error; err != nil {
			t.Fatalf("EXPLAIN QUERY PLAN %q: %v", q.sql, err)
		}
		for _, r := range rows {
			allPlans = append(allPlans, fmt.Sprintf("%s => %s", q.sql, r.Detail))
			for idxName := range usedIndexes {
				if strings.Contains(r.Detail, idxName) {
					usedIndexes[idxName] = true
				}
			}
		}
	}

	for idxName, used := range usedIndexes {
		if !used {
			t.Fatalf("expected SQLite EXPLAIN QUERY PLAN for FindExistingReferencedKeys to use partial index %q;\nplans:\n%s",
				idxName, strings.Join(allPlans, "\n"))
		}
	}
}

func TestEmptyTrash_DeterministicOrderByIDAsc(t *testing.T) {
	db := openRepoTestSQLiteDB(t)
	ctx := context.Background()

	user := &models.User{
		Username: "trash_order_user",
		Email:    "trash_order@example.com",
		Password: "hash",
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	var observedSelects []string
	captureDB := db.Session(&gorm.Session{NewDB: true})
	if err := captureDB.Callback().Query().After("gorm:query").Register("test:capture_trash_order", func(tx *gorm.DB) {
		if tx.Statement != nil {
			s := tx.Statement.SQL.String()
			if strings.Contains(s, "deleted_at IS NOT NULL") {
				observedSelects = append(observedSelects, s)
			}
		}
	}); err != nil {
		t.Fatalf("register callback: %v", err)
	}
	defer func() {
		_ = captureDB.Callback().Query().Remove("test:capture_trash_order")
	}()

	repo := NewFileRepository(captureDB)

	seedTrashed := func(tag string) {
		for i := 0; i < 2; i++ {
			f := &models.File{
				ID:           uuid.New(),
				UserID:       user.ID,
				Filename:     fmt.Sprintf("%s-%d.txt", tag, i),
				OriginalName: fmt.Sprintf("%s-%d.txt", tag, i),
				ObjectKey:    fmt.Sprintf("users/1/%s-%d.enc", tag, i),
				VirtualPath:  "/",
				MimeType:     "text/plain",
				Size:         32,
				DeletedAt:    gorm.DeletedAt{Time: time.Now().UTC(), Valid: true},
			}
			if err := db.Create(f).Error; err != nil {
				t.Fatalf("seed trashed file: %v", err)
			}
		}
	}

	// 1. EmptyTrash
	seedTrashed("legacy")
	observedSelects = nil
	deleted, err := repo.EmptyTrash(user.ID)
	if err != nil || len(deleted) != 2 {
		t.Fatalf("EmptyTrash: len=%d err=%v", len(deleted), err)
	}
	if len(observedSelects) == 0 || !strings.Contains(observedSelects[0], "ORDER BY id ASC") {
		t.Fatalf("EmptyTrash did not order trashed rows deterministically by id ASC: %v", observedSelects)
	}

	// 2. EmptyTrashWithKeys
	seedTrashed("atomic")
	observedSelects = nil
	count, keys, err := repo.EmptyTrashWithKeys(ctx, user.ID)
	if err != nil || count != 2 || len(keys) != 2 {
		t.Fatalf("EmptyTrashWithKeys: count=%d keys=%v err=%v", count, keys, err)
	}
	if len(observedSelects) == 0 || !strings.Contains(observedSelects[0], "ORDER BY id ASC") {
		t.Fatalf("EmptyTrashWithKeys did not order trashed rows deterministically by id ASC: %v", observedSelects)
	}
}
