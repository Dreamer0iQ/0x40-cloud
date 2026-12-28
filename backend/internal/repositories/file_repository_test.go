package repositories

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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
	// verifies the exact atomic UNION ALL query emitted by production code.
	type capturedQuery struct {
		sql  string
		vars []any
	}
	var captured []capturedQuery
	captureDB := db.Session(&gorm.Session{NewDB: true})
	recordSQL := func(tx *gorm.DB) {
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
	}
	if err := captureDB.Callback().Query().After("gorm:query").Register("test:capture_gc_sql_query", recordSQL); err != nil {
		t.Fatalf("register query capture callback: %v", err)
	}
	if err := captureDB.Callback().Raw().After("gorm:raw").Register("test:capture_gc_sql_raw", recordSQL); err != nil {
		t.Fatalf("register raw capture callback: %v", err)
	}
	if err := captureDB.Callback().Row().After("gorm:row").Register("test:capture_gc_sql_row", recordSQL); err != nil {
		t.Fatalf("register row capture callback: %v", err)
	}
	defer func() {
		_ = captureDB.Callback().Query().Remove("test:capture_gc_sql_query")
		_ = captureDB.Callback().Raw().Remove("test:capture_gc_sql_raw")
		_ = captureDB.Callback().Row().Remove("test:capture_gc_sql_row")
	}()

	repo := NewFileRepository(captureDB)
	candidates := []string{
		fileWithThumb.ObjectKey,
		fileWithThumb.ThumbnailKey,
		verWithThumb.ObjectKey,
		verWithThumb.ThumbnailKey,
		zkShare.ZKObjectKey,
		"users/1/orphan-unreferenced.enc",
	}
	found, err := repo.FindExistingReferencedKeys(ctx, candidates)
	if err != nil {
		t.Fatalf("FindExistingReferencedKeys: %v", err)
	}
	for _, want := range []string{
		fileWithThumb.ObjectKey,
		fileWithThumb.ThumbnailKey,
		verWithThumb.ObjectKey,
		verWithThumb.ThumbnailKey,
		zkShare.ZKObjectKey,
	} {
		if _, ok := found[want]; !ok {
			t.Fatalf("expected referenced key %q to be found, got %v", want, found)
		}
	}
	if _, ok := found["users/1/orphan-unreferenced.enc"]; ok {
		t.Fatalf("unexpected unreferenced key reported as found")
	}

	// Verify exactly ONE atomic UNION ALL lookup query was executed for the batch
	// and run EXPLAIN QUERY PLAN to confirm all 3 partial indexes are used!
	usedIndexes := map[string]bool{
		"idx_files_thumbnail_key_nonempty":         false,
		"idx_file_versions_thumbnail_key_nonempty": false,
		"idx_shared_files_zk_object_key":           false,
	}

	type eqpRow struct {
		ID      int    `gorm:"column:id"`
		Parent  int    `gorm:"column:parent"`
		NotUsed int    `gorm:"column:notused"`
		Detail  string `gorm:"column:detail"`
	}

	var (
		allPlans    []string
		unionChecks int
	)
	for _, q := range captured {
		if !strings.Contains(q.sql, "UNION ALL") {
			continue
		}
		unionChecks++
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

	if unionChecks != 1 {
		t.Fatalf("expected exactly 1 atomic UNION ALL query for single batch, got %d (captured=%v)", unionChecks, captured)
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

func TestFindExistingReferencedKeys_ConcurrentRestoreFileVersionSnapshotSafety(t *testing.T) {
	// Use a file-backed WAL SQLite DB with concurrent connections so writer swaps
	// (RestoreFileVersion moving key K2 from file_versions -> files and K1 from files -> file_versions)
	// truly race against FindExistingReferencedKeys across separate connections.
	dbPath := filepath.Join(t.TempDir(), "gc-snapshot-race.db")
	db, err := config.InitDatabase(&config.Config{
		Server: config.ServerConfig{Env: "test"},
		Database: config.DatabaseConfig{
			Driver:     "sqlite",
			SQLitePath: dbPath,
		},
	})
	if err != nil {
		t.Fatalf("InitDatabase: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("db.DB: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })

	user := &models.User{
		Username: "gc_snap_user",
		Email:    "gc_snap@example.com",
		Password: "hash",
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	const (
		key1   = "users/1/k1.enc"
		key2   = "users/1/k2.enc"
		thumb1 = "thumbs/1/t1.enc"
		thumb2 = "thumbs/1/t2.enc"
		orphan = "users/1/truly-orphan.enc"
	)

	file := &models.File{
		ID:           uuid.New(),
		UserID:       user.ID,
		Filename:     "live.bin",
		OriginalName: "live.bin",
		ObjectKey:    key1,
		ThumbnailKey: thumb1,
		VirtualPath:  "/",
		MimeType:     "application/octet-stream",
		Size:         1024,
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
		ThumbnailKey:  thumb2,
		SHA256:        strings.Repeat("a", 64),
		MimeType:      "application/octet-stream",
		Size:          1024,
		EncryptedSize: 1200,
	}
	if err := db.Create(ver).Error; err != nil {
		t.Fatalf("create file_version: %v", err)
	}

	// Build a multi-batch candidate slice (> sqlInBatchSize) with key1 in batch 1 and key2 in batch 3
	// so the single read-only snapshot transaction is also exercised across multiple batches!
	candidates := make([]string, 0, sqlInBatchSize*2+10)
	candidates = append(candidates, key1, thumb1)
	for i := 0; i < sqlInBatchSize*2; i++ {
		candidates = append(candidates, fmt.Sprintf("users/1/filler-%04d.enc", i))
	}
	candidates = append(candidates, key2, thumb2, orphan)

	repo := NewFileRepository(db)
	ctx := context.Background()

	var (
		done     atomic.Bool
		wg       sync.WaitGroup
		errCh    = make(chan error, 4)
		verSeq   = 2
	)

	// Writer goroutine continuously performs atomic RestoreFileVersion pointer swaps
	// between files and file_versions.
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer done.Store(true)
		for i := 0; i < 80; i++ {
			err := db.Transaction(func(tx *gorm.DB) error {
				var curFile models.File
				if err := tx.First(&curFile, "id = ?", file.ID).Error; err != nil {
					return err
				}
				var curVer models.FileVersion
				if err := tx.Where("file_id = ?", file.ID).Order("version_number DESC").First(&curVer).Error; err != nil {
					return err
				}
				// Snapshot current active file into file_versions, promote curVer into files, delete old curVer.
				snap := &models.FileVersion{
					ID:            uuid.New(),
					FileID:        curFile.ID,
					UserID:        user.ID,
					VersionNumber: verSeq,
					ObjectKey:     curFile.ObjectKey,
					ThumbnailKey:  curFile.ThumbnailKey,
					SHA256:        strings.Repeat("b", 64),
					MimeType:      curFile.MimeType,
					Size:          curFile.Size,
					EncryptedSize: 1200,
				}
				verSeq++
				if err := tx.Create(snap).Error; err != nil {
					return err
				}
				if err := tx.Model(&models.File{}).Where("id = ?", curFile.ID).Updates(map[string]any{
					"object_key":    curVer.ObjectKey,
					"thumbnail_key": curVer.ThumbnailKey,
				}).Error; err != nil {
					return err
				}
				return tx.Delete(&models.FileVersion{}, "id = ?", curVer.ID).Error
			})
			if err != nil {
				errCh <- fmt.Errorf("swap %d: %w", i, err)
				return
			}
		}
	}()

	// Reader goroutines continuously run FindExistingReferencedKeys during concurrent swaps.
	for r := 0; r < 2; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !done.Load() {
				found, err := repo.FindExistingReferencedKeys(ctx, candidates)
				if err != nil {
					errCh <- fmt.Errorf("FindExistingReferencedKeys: %w", err)
					return
				}
				for _, mustExist := range []string{key1, key2, thumb1, thumb2} {
					if _, ok := found[mustExist]; !ok {
						errCh <- fmt.Errorf("DATA LOSS RACE: referenced key %q vanished during concurrent RestoreFileVersion (found=%v)", mustExist, found)
						return
					}
				}
				if _, ok := found[orphan]; ok {
					errCh <- fmt.Errorf("unexpected orphan key %q matched", orphan)
					return
				}
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestFindByUserIDPaginated_DeterministicOrderAndCounts(t *testing.T) {
	db := openRepoTestSQLiteDB(t)
	repo := NewFileRepository(db)

	user := &models.User{
		Username: "pager_user",
		Email:    "pager@example.com",
		Password: "hash",
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	seed := []struct {
		vpath string
		name  string
	}{
		{"/z/", "a.txt"},
		{"/", "b.txt"},
		{"/a/", "c.txt"},
		{"/", "a.txt"},
		{"/a/", "a.txt"},
	}
	for i, s := range seed {
		f := &models.File{
			ID:           uuid.New(),
			UserID:       user.ID,
			Filename:     fmt.Sprintf("f-%d.txt", i),
			OriginalName: s.name,
			ObjectKey:    fmt.Sprintf("users/1/p-%d.enc", i),
			VirtualPath:  s.vpath,
			MimeType:     "text/plain",
			Size:         10,
		}
		if err := db.Create(f).Error; err != nil {
			t.Fatalf("seed file %d: %v", i, err)
		}
	}
	// Soft-deleted file must be excluded from both page items and total.
	trashed := &models.File{
		ID:           uuid.New(),
		UserID:       user.ID,
		Filename:     "trashed.txt",
		OriginalName: "trashed.txt",
		ObjectKey:    "users/1/trashed.enc",
		VirtualPath:  "/",
		MimeType:     "text/plain",
		Size:         10,
		DeletedAt:    gorm.DeletedAt{Time: time.Now().UTC(), Valid: true},
	}
	if err := db.Create(trashed).Error; err != nil {
		t.Fatalf("seed trashed: %v", err)
	}

	wantOrder := []string{"/a.txt", "/b.txt", "/a/a.txt", "/a/c.txt", "/z/a.txt"}

	page1, total, err := repo.FindByUserIDPaginated(user.ID, 2, 0)
	if err != nil {
		t.Fatalf("page1: %v", err)
	}
	if total != 5 || len(page1) != 2 {
		t.Fatalf("page1: total=%d len=%d, want 5 and 2", total, len(page1))
	}

	page2, total2, err := repo.FindByUserIDPaginated(user.ID, 2, 2)
	if err != nil {
		t.Fatalf("page2: %v", err)
	}
	if total2 != 5 || len(page2) != 2 {
		t.Fatalf("page2: total=%d len=%d, want 5 and 2", total2, len(page2))
	}

	page3, total3, err := repo.FindByUserIDPaginated(user.ID, 2, 4)
	if err != nil {
		t.Fatalf("page3: %v", err)
	}
	if total3 != 5 || len(page3) != 1 {
		t.Fatalf("page3: total=%d len=%d, want 5 and 1", total3, len(page3))
	}

	page4, total4, err := repo.FindByUserIDPaginated(user.ID, 2, 5)
	if err != nil {
		t.Fatalf("page4: %v", err)
	}
	if total4 != 5 || len(page4) != 0 {
		t.Fatalf("page4: total=%d len=%d, want 5 and 0", total4, len(page4))
	}

	var gotOrder []string
	for _, f := range append(append(page1, page2...), page3...) {
		gotOrder = append(gotOrder, f.VirtualPath+f.OriginalName)
	}
	for i := range wantOrder {
		if gotOrder[i] != wantOrder[i] {
			t.Fatalf("order[%d] = %q, want %q (all=%v)", i, gotOrder[i], wantOrder[i], gotOrder)
		}
	}
}

func TestFolderDeletionRevokesDropBoxesAndSparesSiblingPrefix(t *testing.T) {
	db := openRepoTestSQLiteDB(t)
	fileRepo := NewFileRepository(db)
	dropBoxRepo := NewDropBoxRepository(db)

	user := &models.User{
		Username: "dropbox_folder_del",
		Email:    "dbfd@example.com",
		Password: "hash",
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	makeFolder := func(vpath, name string) *models.File {
		f := &models.File{
			ID:           uuid.New(),
			UserID:       user.ID,
			Filename:     uuid.NewString(),
			OriginalName: name,
			ObjectKey:    "",
			VirtualPath:  vpath,
			FolderName:   name,
			MimeType:     "inode/directory",
		}
		if err := db.Create(f).Error; err != nil {
			t.Fatalf("create folder %s%s: %v", vpath, name, err)
		}
		return f
	}

	_ = makeFolder("/", "docs")
	hardFolder := makeFolder("/", "hard")
	janitorFolder := makeFolder("/", "janitor")
	_ = makeFolder("/", "docs2")

	for _, tc := range []struct {
		token      string
		folderPath string
	}{
		{"db-docs-exact", "/docs/"},
		{"db-docs-nested", "/docs/sub/"},
		{"db-docs2-sibling", "/docs2/"},
		{"db-hard-exact", "/hard/"},
		{"db-janitor-nested", "/janitor/inner/"},
	} {
		if err := dropBoxRepo.Create(&models.DropBox{
			Token:      tc.token,
			UserID:     user.ID,
			Title:      tc.token,
			FolderPath: tc.folderPath,
			IsActive:   true,
		}); err != nil {
			t.Fatalf("create dropbox %s: %v", tc.token, err)
		}
	}

	// 1. SoftDeleteFolderRecursively("/docs/") revokes /docs/ and /docs/sub/, spares /docs2/.
	if _, err := fileRepo.SoftDeleteFolderRecursively(user.ID, "/docs/", "/", "docs"); err != nil {
		t.Fatalf("SoftDeleteFolderRecursively: %v", err)
	}
	if _, err := dropBoxRepo.GetByToken("db-docs-exact"); err == nil {
		t.Fatalf("expected db-docs-exact revoked on folder soft-delete")
	}
	if _, err := dropBoxRepo.GetByToken("db-docs-nested"); err == nil {
		t.Fatalf("expected db-docs-nested revoked on folder soft-delete")
	}
	if _, err := dropBoxRepo.GetByToken("db-docs2-sibling"); err != nil {
		t.Fatalf("expected sibling db-docs2-sibling spared, got %v", err)
	}

	// 2. DeletePermanentlyWithVersions revokes /hard/.
	if _, _, err := fileRepo.DeletePermanentlyWithVersions(context.Background(), user.ID, []uuid.UUID{hardFolder.ID}); err != nil {
		t.Fatalf("DeletePermanentlyWithVersions: %v", err)
	}
	if _, err := dropBoxRepo.GetByToken("db-hard-exact"); err == nil {
		t.Fatalf("expected db-hard-exact revoked on permanent folder delete")
	}

	// 3. DeleteTrashedPermanentlyWithVersions (Janitor purge) revokes /janitor/inner/.
	if err := db.Delete(janitorFolder).Error; err != nil {
		t.Fatalf("soft delete janitorFolder: %v", err)
	}
	deleted, _, err := fileRepo.DeleteTrashedPermanentlyWithVersions(context.Background(), janitorFolder.ID, time.Time{})
	if err != nil || !deleted {
		t.Fatalf("DeleteTrashedPermanentlyWithVersions: deleted=%v err=%v", deleted, err)
	}
	if _, err := dropBoxRepo.GetByToken("db-janitor-nested"); err == nil {
		t.Fatalf("expected db-janitor-nested revoked on janitor purge")
	}
}

func TestRepositoryTimeComparisonsNormalizeNonUTCCutoffs(t *testing.T) {
	db := openRepoTestSQLiteDB(t)
	fileRepo := NewFileRepository(db)

	user := &models.User{
		Username: "tz_repo_user",
		Email:    "tz@example.com",
		Password: "hash",
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	bkk := time.FixedZone("Asia/Bangkok", 7*3600)
	nowUTC := time.Now().UTC()

	// Seed a file deleted 30 minutes ago in UTC, then query FindTrashedOlderThan with
	// an equivalent cutoff formatted in UTC+7. Without cutoff.UTC(), SQLite string
	// comparison against +07:00 breaks timezone normalization.
	oldTrash := &models.File{
		ID:           uuid.New(),
		UserID:       user.ID,
		Filename:     "old-tz.txt",
		OriginalName: "old-tz.txt",
		ObjectKey:    "users/1/old-tz.enc",
		VirtualPath:  "/",
		MimeType:     "text/plain",
		Size:         10,
		DeletedAt:    gorm.DeletedAt{Time: nowUTC.Add(-30 * time.Minute), Valid: true},
	}
	if err := db.Create(oldTrash).Error; err != nil {
		t.Fatalf("create oldTrash: %v", err)
	}

	cutoffBKK := nowUTC.Add(-5 * time.Minute).In(bkk)
	found, err := fileRepo.FindTrashedOlderThan(cutoffBKK)
	if err != nil {
		t.Fatalf("FindTrashedOlderThan(UTC+7): %v", err)
	}
	if len(found) != 1 || found[0].ID != oldTrash.ID {
		t.Fatalf("expected oldTrash to be found regardless of cutoff timezone, got %+v", found)
	}

	earlierBKK := nowUTC.Add(-60 * time.Minute).In(bkk)
	notYet, err := fileRepo.FindTrashedOlderThan(earlierBKK)
	if err != nil {
		t.Fatalf("FindTrashedOlderThan(earlier UTC+7): %v", err)
	}
	if len(notYet) != 0 {
		t.Fatalf("expected 0 rows older than -60m, got %d", len(notYet))
	}
}

