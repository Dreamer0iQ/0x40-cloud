package config

import (
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

func TestBuildPostgresDSN_IncludesConnectTimeoutAndQuoting(t *testing.T) {
	dsn := buildPostgresDSN(DatabaseConfig{
		Host:     "db.internal.local",
		User:     "cloud_user",
		Password: `p'a\ss word=1`,
		DBName:   "0x40_cloud",
		Port:     "5432",
		SSLMode:  "require",
	})

	if !strings.Contains(dsn, "connect_timeout=10") {
		t.Fatalf("expected connect_timeout=10 in Postgres DSN, got %q", dsn)
	}
	if !strings.Contains(dsn, `password='p\'a\\ss word=1'`) {
		t.Fatalf("expected properly escaped password in Postgres DSN, got %q", dsn)
	}
	if !strings.Contains(dsn, "sslmode='require'") {
		t.Fatalf("expected sslmode='require' in Postgres DSN, got %q", dsn)
	}
}

func TestEnsureDatabaseIndexes_SkipsLegacyDedupWhenAlreadyUnique(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "dedup-skip.db")
	db, err := InitDatabase(&Config{
		Server: ServerConfig{Env: "test"},
		Database: DatabaseConfig{
			Driver:     "sqlite",
			SQLitePath: dbPath,
		},
	})
	if err != nil {
		t.Fatalf("InitDatabase: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("db.DB(): %v", err)
	}
	defer sqlDB.Close()

	// Track whether deduplicateLegacyActivePaths runs its GROUP BY scan on files.
	// Note: GORM Raw(...).Scan(...) executes through the Row callback chain.
	var dedupScanCount atomic.Int64
	countDedup := func(tx *gorm.DB) {
		if tx.Statement != nil && strings.Contains(tx.Statement.SQL.String(), "GROUP BY user_id, virtual_path, original_name") {
			dedupScanCount.Add(1)
		}
	}
	if err := db.Callback().Row().Before("gorm:row").Register("test:count_dedup_scan_row", countDedup); err != nil {
		t.Fatalf("register row callback: %v", err)
	}
	if err := db.Callback().Raw().Before("gorm:raw").Register("test:count_dedup_scan_raw", countDedup); err != nil {
		t.Fatalf("register raw callback: %v", err)
	}

	// 1. Subsequent boot when idx_files_user_vpath_name_active ALREADY exists and is UNIQUE
	//    MUST skip deduplicateLegacyActivePaths (0 GROUP BY scans).
	dedupScanCount.Store(0)
	if err := RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations(second boot): %v", err)
	}
	if got := dedupScanCount.Load(); got != 0 {
		t.Fatalf("expected 0 legacy dedup GROUP BY scans when unique index already exists, got %d", got)
	}

	// Seed a user so we can insert legacy duplicate active rows.
	u := &models.User{
		Username: "dedup_user",
		Email:    "dedup@example.com",
		Password: "hash",
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := db.Create(u).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	// 2. Legacy non-unique index: drop unique index, create non-unique index, insert duplicates,
	//    re-run migrations -> MUST run dedup, disambiguate older duplicate, and upgrade to UNIQUE!
	if err := db.Exec(`DROP INDEX IF EXISTS idx_files_user_vpath_name_active`).Error; err != nil {
		t.Fatalf("drop unique index: %v", err)
	}
	if err := db.Exec(`CREATE INDEX idx_files_user_vpath_name_active ON files (user_id, virtual_path, original_name) WHERE deleted_at IS NULL`).Error; err != nil {
		t.Fatalf("create legacy non-unique index: %v", err)
	}

	t0 := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	oldDup := &models.File{
		ID: uuid.New(), UserID: u.ID, Filename: "f1.txt", OriginalName: "notes.txt",
		ObjectKey: "users/1/old.enc", VirtualPath: "/Docs/", MimeType: "text/plain",
		Size: 10, CreatedAt: t0, UpdatedAt: t0,
	}
	newDup := &models.File{
		ID: uuid.New(), UserID: u.ID, Filename: "f2.txt", OriginalName: "notes.txt",
		ObjectKey: "users/1/new.enc", VirtualPath: "/Docs/", MimeType: "text/plain",
		Size: 20, CreatedAt: t0.Add(time.Minute), UpdatedAt: t0.Add(time.Minute),
	}
	for _, f := range []*models.File{oldDup, newDup} {
		if err := db.Create(f).Error; err != nil {
			t.Fatalf("seed legacy duplicate: %v", err)
		}
	}

	dedupScanCount.Store(0)
	if err := RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations(legacy non-unique upgrade): %v", err)
	}
	if got := dedupScanCount.Load(); got == 0 {
		t.Fatalf("expected legacy dedup GROUP BY scan to run when index was non-unique")
	}

	var gotOld, gotNew models.File
	if err := db.First(&gotOld, "id = ?", oldDup.ID).Error; err != nil {
		t.Fatalf("load oldDup: %v", err)
	}
	if err := db.First(&gotNew, "id = ?", newDup.ID).Error; err != nil {
		t.Fatalf("load newDup: %v", err)
	}
	if gotNew.OriginalName != "notes.txt" {
		t.Fatalf("newest duplicate = %q, want notes.txt", gotNew.OriginalName)
	}
	if gotOld.OriginalName != "notes (legacy-1).txt" {
		t.Fatalf("older duplicate = %q, want 'notes (legacy-1).txt'", gotOld.OriginalName)
	}

	// Verify index is UNIQUE again and subsequent RunMigrations skips dedup again.
	var indexSQL string
	if err := db.Raw(`SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_files_user_vpath_name_active'`).Scan(&indexSQL).Error; err != nil {
		t.Fatalf("inspect sqlite_master: %v", err)
	}
	if !strings.Contains(strings.ToUpper(indexSQL), "UNIQUE") {
		t.Fatalf("expected UNIQUE idx_files_user_vpath_name_active after upgrade, got %q", indexSQL)
	}

	dedupScanCount.Store(0)
	if err := RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations(post-upgrade boot): %v", err)
	}
	if got := dedupScanCount.Load(); got != 0 {
		t.Fatalf("expected 0 dedup scans after upgrade to UNIQUE index, got %d", got)
	}

	// 3. Missing index: drop index completely, insert duplicates -> MUST run dedup and recreate UNIQUE!
	if err := db.Exec(`DROP INDEX IF EXISTS idx_files_user_vpath_name_active`).Error; err != nil {
		t.Fatalf("drop index for missing-index test: %v", err)
	}
	oldDup2 := &models.File{
		ID: uuid.New(), UserID: u.ID, Filename: "m1.txt", OriginalName: "missing.txt",
		ObjectKey: "users/1/m1.enc", VirtualPath: "/Docs/", MimeType: "text/plain",
		Size: 10, CreatedAt: t0, UpdatedAt: t0,
	}
	newDup2 := &models.File{
		ID: uuid.New(), UserID: u.ID, Filename: "m2.txt", OriginalName: "missing.txt",
		ObjectKey: "users/1/m2.enc", VirtualPath: "/Docs/", MimeType: "text/plain",
		Size: 20, CreatedAt: t0.Add(time.Minute), UpdatedAt: t0.Add(time.Minute),
	}
	for _, f := range []*models.File{oldDup2, newDup2} {
		if err := db.Create(f).Error; err != nil {
			t.Fatalf("seed missing-index duplicate: %v", err)
		}
	}

	dedupScanCount.Store(0)
	if err := RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations(missing index): %v", err)
	}
	if got := dedupScanCount.Load(); got == 0 {
		t.Fatalf("expected legacy dedup GROUP BY scan to run when index was missing")
	}
	var gotOld2 models.File
	if err := db.First(&gotOld2, "id = ?", oldDup2.ID).Error; err != nil {
		t.Fatalf("load oldDup2: %v", err)
	}
	if gotOld2.OriginalName != "missing (legacy-1).txt" {
		t.Fatalf("older missing-index duplicate = %q, want 'missing (legacy-1).txt'", gotOld2.OriginalName)
	}
}

func TestInitDatabase_ClosesSQLDBOnMigrationFailure(t *testing.T) {
	// Pre-create a valid WAL-mode SQLite DB containing a VIEW named `files` so gorm.Open succeeds,
	// sqlDB is opened, and RunMigrations fails when attempting to create indexes on the view.
	// InitDatabase must close sqlDB before returning the error.
	dbPath := filepath.Join(t.TempDir(), "migration-fail.db")
	seedDB, err := gorm.Open(sqlite.Open(buildSQLiteDSN(dbPath)), &gorm.Config{})
	if err != nil {
		t.Fatalf("seed gorm.Open: %v", err)
	}
	if err := seedDB.Exec("CREATE VIEW files AS SELECT 1 AS id").Error; err != nil {
		t.Fatalf("seed view: %v", err)
	}
	seedSQL, err := seedDB.DB()
	if err != nil {
		t.Fatalf("seed db.DB: %v", err)
	}
	if err := seedSQL.Close(); err != nil {
		t.Fatalf("seed close: %v", err)
	}

	db, err := InitDatabase(&Config{
		Server: ServerConfig{Env: "test"},
		Database: DatabaseConfig{
			Driver:     "sqlite",
			SQLitePath: dbPath,
		},
	})
	if err == nil || db != nil {
		t.Fatalf("expected InitDatabase on conflicting schema to fail migrations, got db=%v err=%v", db, err)
	}
	if !strings.Contains(err.Error(), "failed to run migrations") {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := os.Remove(dbPath); err != nil {
		t.Fatalf("remove db after InitDatabase failure: %v", err)
	}
}

func TestSQLiteWAL_ConcurrentReadsAndWrites(t *testing.T) {
	// Verify DSN construction and memory-mode detection.
	dsn := buildSQLiteDSN("/tmp/test.db")
	if !strings.Contains(dsn, "_txlock=immediate") {
		t.Fatalf("expected _txlock=immediate in SQLite DSN, got %q", dsn)
	}
	if !isInMemorySQLitePath(":memory:") || !isInMemorySQLitePath("file:memdb1?mode=memory&cache=shared") {
		t.Fatalf("expected memory SQLite paths to be detected")
	}
	if isInMemorySQLitePath("/var/lib/0x40/0x40.db") {
		t.Fatalf("file-backed SQLite path must not be treated as in-memory")
	}

	// Verify :memory: keeps MaxOpenConns(1).
	memDB, err := InitDatabase(&Config{
		Server: ServerConfig{Env: "test"},
		Database: DatabaseConfig{
			Driver:     "sqlite",
			SQLitePath: ":memory:",
		},
	})
	if err != nil {
		t.Fatalf("InitDatabase(:memory:): %v", err)
	}
	memSQL, _ := memDB.DB()
	defer memSQL.Close()
	if got := memSQL.Stats().MaxOpenConnections; got != 1 {
		t.Fatalf("expected :memory: MaxOpenConnections=1, got %d", got)
	}

	// Verify file-backed SQLite uses modern pure-Go SQLite (>= 3.49) and concurrent WAL pool.
	dbPath := filepath.Join(t.TempDir(), "wal-concurrent.db")
	db, err := InitDatabase(&Config{
		Server: ServerConfig{Env: "test"},
		Database: DatabaseConfig{
			Driver:     "sqlite",
			SQLitePath: dbPath,
		},
	})
	if err != nil {
		t.Fatalf("InitDatabase(file): %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("db.DB(): %v", err)
	}
	defer sqlDB.Close()

	if got := sqlDB.Stats().MaxOpenConnections; got < 4 {
		t.Fatalf("expected file-backed SQLite MaxOpenConnections >= 4, got %d", got)
	}

	var sqliteVer string
	if err := db.Raw("SELECT sqlite_version()").Scan(&sqliteVer).Error; err != nil {
		t.Fatalf("SELECT sqlite_version(): %v", err)
	}
	parts := strings.Split(sqliteVer, ".")
	if len(parts) < 2 {
		t.Fatalf("unexpected sqlite_version %q", sqliteVer)
	}
	if parts[0] == "3" && len(parts[1]) == 2 && parts[1] < "49" {
		t.Fatalf("expected modern SQLite >= 3.49, got %q", sqliteVer)
	}

	user := &models.User{
		Username: "wal_user",
		Email:    "wal@example.com",
		Password: "hash",
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	// Hammer the WAL-backed SQLite pool concurrently with writers (BEGIN IMMEDIATE)
	// and readers (concurrent read queries + ReadOnly snapshot transactions) under -race.
	const (
		numWriters = 4
		writesEach = 20
		numReaders = 8
		readsEach  = 30
	)
	errCh := make(chan error, numWriters+numReaders)

	for w := 0; w < numWriters; w++ {
		go func(workerID int) {
			for i := 0; i < writesEach; i++ {
				if err := db.Transaction(func(tx *gorm.DB) error {
					f := &models.File{
						ID:           uuid.New(),
						UserID:       user.ID,
						Filename:     "w.txt",
						OriginalName: "w-" + uuid.NewString() + ".txt",
						ObjectKey:    "users/1/" + uuid.NewString() + ".enc",
						VirtualPath:  "/wal/",
						MimeType:     "text/plain",
						Size:         int64(workerID*100 + i),
					}
					return tx.Create(f).Error
				}); err != nil {
					errCh <- err
					return
				}
			}
			errCh <- nil
		}(w)
	}

	for r := 0; r < numReaders; r++ {
		go func() {
			for i := 0; i < readsEach; i++ {
				var count int64
				if err := db.Model(&models.File{}).Where("user_id = ?", user.ID).Count(&count).Error; err != nil {
					errCh <- err
					return
				}
			}
			errCh <- nil
		}()
	}

	for i := 0; i < numWriters+numReaders; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("concurrent WAL read/write error: %v", err)
		}
	}

	var finalCount int64
	if err := db.Model(&models.File{}).Where("user_id = ?", user.ID).Count(&finalCount).Error; err != nil {
		t.Fatalf("final count: %v", err)
	}
	if finalCount != numWriters*writesEach {
		t.Fatalf("final file count = %d, want %d", finalCount, numWriters*writesEach)
	}
}

func TestEnsureDatabaseIndexes_UniqueLowerUsernameAndLegacyUpgrade(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "unique-lower-username.db")
	db, err := InitDatabase(&Config{
		Server: ServerConfig{Env: "test"},
		Database: DatabaseConfig{
			Driver:     "sqlite",
			SQLitePath: dbPath,
		},
	})
	if err != nil {
		t.Fatalf("InitDatabase: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("db.DB(): %v", err)
	}
	defer sqlDB.Close()

	// 1. Fresh DB must create idx_users_lower_username as UNIQUE and reject raw case-duplicate inserts.
	var indexSQL string
	if err := db.Raw(`SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_users_lower_username'`).Scan(&indexSQL).Error; err != nil {
		t.Fatalf("inspect sqlite_master: %v", err)
	}
	if !strings.Contains(strings.ToUpper(indexSQL), "UNIQUE") {
		t.Fatalf("expected UNIQUE idx_users_lower_username, got %q", indexSQL)
	}

	first := &models.User{Username: "AliceCorp", Email: "alice1@example.com", Password: "h", Role: models.RoleUser, IsActive: true}
	if err := db.Create(first).Error; err != nil {
		t.Fatalf("create first user: %v", err)
	}
	collide := &models.User{Username: "alicecorp", Email: "alice2@example.com", Password: "h", Role: models.RoleUser, IsActive: true}
	if err := db.Create(collide).Error; err == nil {
		t.Fatalf("expected DB UNIQUE idx_users_lower_username to reject case-colliding username")
	}

	// 2. Simulate legacy non-unique index with two case-colliding users -> RunMigrations must
	//    disambiguate newer collision and upgrade index back to UNIQUE.
	if err := db.Exec(`DROP INDEX IF EXISTS idx_users_lower_username`).Error; err != nil {
		t.Fatalf("drop unique username index: %v", err)
	}
	if err := db.Exec(`CREATE INDEX idx_users_lower_username ON users (LOWER(username))`).Error; err != nil {
		t.Fatalf("create legacy non-unique username index: %v", err)
	}
	dup := &models.User{Username: "alicecorp", Email: "alice2@example.com", Password: "h", Role: models.RoleUser, IsActive: true}
	if err := db.Create(dup).Error; err != nil {
		t.Fatalf("seed legacy duplicate user: %v", err)
	}

	if err := RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations(legacy lower username upgrade): %v", err)
	}

	var gotFirst, gotDup models.User
	if err := db.First(&gotFirst, first.ID).Error; err != nil {
		t.Fatalf("load first: %v", err)
	}
	if err := db.First(&gotDup, dup.ID).Error; err != nil {
		t.Fatalf("load dup: %v", err)
	}
	if gotFirst.Username != "AliceCorp" {
		t.Fatalf("expected lowest-ID user to keep %q, got %q", "AliceCorp", gotFirst.Username)
	}
	if strings.EqualFold(gotDup.Username, gotFirst.Username) {
		t.Fatalf("expected duplicate user renamed away from %q, still %q", gotFirst.Username, gotDup.Username)
	}

	var upgradedSQL string
	if err := db.Raw(`SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_users_lower_username'`).Scan(&upgradedSQL).Error; err != nil {
		t.Fatalf("inspect upgraded sqlite_master: %v", err)
	}
	if !strings.Contains(strings.ToUpper(upgradedSQL), "UNIQUE") {
		t.Fatalf("expected upgraded UNIQUE idx_users_lower_username, got %q", upgradedSQL)
	}
}

