package config

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/glebarez/sqlite"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const (
	defaultPostgresMaxOpenConns = 25
	defaultPostgresMaxIdleConns = 10
	migrationAdvisoryLockID     = int64(40400004)
	maxLegacyFilenameBytes      = 255
)

func resolvePostgresPoolSizes() (maxOpen, maxIdle int) {
	maxOpen = getEnvAsInt("DB_MAX_OPEN_CONNS", defaultPostgresMaxOpenConns)
	if maxOpen <= 0 {
		maxOpen = defaultPostgresMaxOpenConns
	}
	maxIdle = getEnvAsInt("DB_MAX_IDLE_CONNS", defaultPostgresMaxIdleConns)
	if maxIdle <= 0 {
		maxIdle = defaultPostgresMaxIdleConns
	}
	if maxIdle > maxOpen {
		maxIdle = maxOpen
	}
	return maxOpen, maxIdle
}

func InitDatabase(cfg *Config) (*gorm.DB, error) {
	if cfg == nil {
		return nil, fmt.Errorf("database config is nil")
	}

	logLevel := logger.Silent
	if cfg.Server.Env == "development" {
		logLevel = logger.Info
	}
	gormCfg := &gorm.Config{
		Logger: logger.Default.LogMode(logLevel),
	}

	driver := strings.ToLower(strings.TrimSpace(cfg.Database.Driver))
	if driver == "" {
		driver = "postgres"
	}

	var (
		db    *gorm.DB
		sqlDB *sql.DB
		err   error
	)

	switch driver {
	case "sqlite":
		sqlitePath := strings.TrimSpace(cfg.Database.SQLitePath)
		if sqlitePath == "" {
			sqlitePath = "./data/0x40.db"
		}
		if sqlitePath != ":memory:" && !strings.HasPrefix(sqlitePath, "file:") {
			parentDir := filepath.Dir(sqlitePath)
			if parentDir != "" && parentDir != "." {
				if mkErr := os.MkdirAll(parentDir, 0750); mkErr != nil {
					return nil, fmt.Errorf("failed to create sqlite directory %q: %w", parentDir, mkErr)
				}
			}
		}

		sqliteDSN := buildSQLiteDSN(sqlitePath)
		db, err = gorm.Open(&sqlite.Dialector{DriverName: sqlite.DriverName, DSN: sqliteDSN}, gormCfg)
		if err != nil {
			return nil, fmt.Errorf("failed to open sqlite database: %w", err)
		}

		var sqlErr error
		sqlDB, sqlErr = db.DB()
		if sqlErr != nil {
			return nil, fmt.Errorf("failed to acquire sqlite sql.DB: %w", sqlErr)
		}
		if isInMemorySQLitePath(sqlitePath) {
			sqlDB.SetMaxOpenConns(1)
		} else {
			maxOpen := max(4, runtime.NumCPU())
			sqlDB.SetMaxOpenConns(maxOpen)
			sqlDB.SetMaxIdleConns(4)
		}

		log.Printf("✓ SQLite database connected successfully (%s, WAL mode)", sqlitePath)

	case "postgres":
		dsn := buildPostgresDSN(cfg.Database)

		db, err = gorm.Open(postgres.Open(dsn), gormCfg)
		if err != nil {
			return nil, fmt.Errorf("failed to connect to database: %w", err)
		}

		var sqlErr error
		sqlDB, sqlErr = db.DB()
		if sqlErr != nil {
			return nil, fmt.Errorf("failed to acquire postgres sql.DB: %w", sqlErr)
		}
		maxOpen, maxIdle := resolvePostgresPoolSizes()
		sqlDB.SetMaxOpenConns(maxOpen)
		sqlDB.SetMaxIdleConns(maxIdle)
		sqlDB.SetConnMaxLifetime(30 * time.Minute)
		sqlDB.SetConnMaxIdleTime(10 * time.Minute)

		log.Println("✓ PostgreSQL database connected successfully")

	default:
		return nil, fmt.Errorf("unsupported DB_DRIVER %q: must be 'postgres' or 'sqlite'", driver)
	}

	if err := RunMigrations(db); err != nil {
		if sqlDB != nil {
			_ = sqlDB.Close()
		}
		return nil, fmt.Errorf("failed to run migrations: %w", err)
	}

	return db, nil
}

func isInMemorySQLitePath(sqlitePath string) bool {
	trimmed := strings.TrimSpace(sqlitePath)
	if trimmed == "" || trimmed == ":memory:" || strings.HasPrefix(trimmed, ":memory:?") {
		return true
	}
	lower := strings.ToLower(trimmed)
	return strings.Contains(lower, "mode=memory") || strings.HasPrefix(lower, "file::memory:")
}

// buildSQLiteDSN attaches connection-level PRAGMAs and _txlock=immediate directly in the
// pure-Go SQLite DSN so connection pool recycling preserves foreign_keys, busy_timeout,
// synchronous, and WAL mode while write transactions acquire the WAL write lock cleanly
// and ReadOnly transactions use concurrent WAL readers.
func buildSQLiteDSN(sqlitePath string) string {
	const pragmaQuery = "_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)&_pragma=journal_mode(WAL)&_txlock=immediate"
	if strings.Contains(sqlitePath, "?") {
		return sqlitePath + "&" + pragmaQuery
	}
	return sqlitePath + "?" + pragmaQuery
}

// quotePostgresDSNValue safely quotes a libpq keyword/value DSN parameter so values
// containing spaces, single quotes, backslashes, or '=' characters never break parsing.
func quotePostgresDSNValue(v string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `'`, `\'`)
	return "'" + replacer.Replace(v) + "'"
}

func buildPostgresDSN(dbCfg DatabaseConfig) string {
	return fmt.Sprintf(
		"host=%s user=%s password=%s dbname=%s port=%s sslmode=%s connect_timeout=10",
		quotePostgresDSNValue(dbCfg.Host),
		quotePostgresDSNValue(dbCfg.User),
		quotePostgresDSNValue(dbCfg.Password),
		quotePostgresDSNValue(dbCfg.DBName),
		quotePostgresDSNValue(dbCfg.Port),
		quotePostgresDSNValue(dbCfg.SSLMode),
	)
}

// RunMigrations runs pre-migration schema fixups followed by GORM AutoMigrate for all core models
// and backend-specific performance indexes. On PostgreSQL, the entire migration sequence is
// serialized behind a dedicated-connection session advisory lock (40400004) so concurrent
// multi-replica rolling boots never race on DDL. Exported for integration tests and tooling.
func RunMigrations(db *gorm.DB) error {
	if db == nil {
		return nil
	}
	if db.Dialector != nil && db.Dialector.Name() == "postgres" {
		if db.Statement != nil {
			if _, inTx := db.Statement.ConnPool.(gorm.TxCommitter); inTx {
				if err := db.Exec("SELECT pg_advisory_xact_lock(?)", migrationAdvisoryLockID).Error; err != nil {
					return fmt.Errorf("acquire migration advisory xact lock: %w", err)
				}
				return runMigrationsUnlocked(db)
			}
		}
		return db.Connection(func(connDB *gorm.DB) error {
			pinned := connDB.Session(&gorm.Session{NewDB: true})
			if err := pinned.Exec("SELECT pg_advisory_lock(?)", migrationAdvisoryLockID).Error; err != nil {
				return fmt.Errorf("acquire migration advisory lock: %w", err)
			}
			defer func() {
				unlockDB := pinned.Session(&gorm.Session{Context: context.Background(), NewDB: true})
				if err := unlockDB.Exec("SELECT pg_advisory_unlock(?)", migrationAdvisoryLockID).Error; err != nil {
					log.Printf("Warning: failed to release migration advisory lock: %v", err)
				}
			}()
			return runMigrationsUnlocked(pinned)
		})
	}
	return runMigrationsUnlocked(db)
}

func runMigrationsUnlocked(db *gorm.DB) error {
	log.Println("Running database migrations...")

	if err := migrateLegacyOIDCColumns(db); err != nil {
		return fmt.Errorf("failed to migrate legacy OIDC columns: %w", err)
	}

	if err := db.AutoMigrate(
		&models.User{},
		&models.Session{},
		&models.APIToken{},
		&models.SystemSetting{},
		&models.EncryptionKey{},
		&models.File{},
		&models.FileVersion{},
		&models.StarredFile{},
		&models.StarredFolder{},
		&models.SharedFile{},
		&models.DropBox{},
		&models.PasskeyCredential{},
		&models.AuditLog{},
	); err != nil {
		return err
	}

	if err := ensureDatabaseIndexes(db); err != nil {
		return fmt.Errorf("failed to ensure performance indexes: %w", err)
	}

	log.Println("✓ Migrations completed successfully")
	return nil
}

// ensureDatabaseIndexes idempotently creates partial and expression indexes that GORM tags
// cannot represent portably (PostgreSQL COLLATE "C" prefix scans, unique active-path
// enforcement, case-insensitive user email lookup, media timeline cursor ordering, and
// partial thumbnail-key lookups) and prunes legacy redundant single-column indexes.
func ensureDatabaseIndexes(db *gorm.DB) error {
	if db == nil || db.Dialector == nil {
		return nil
	}

	dialect := db.Dialector.Name()
	alreadyUnique, err := upgradeLegacyNonUniqueActivePathIndex(db, dialect)
	if err != nil {
		return err
	}
	if !alreadyUnique {
		if err := deduplicateLegacyActivePaths(db); err != nil {
			return fmt.Errorf("deduplicate legacy active file paths: %w", err)
		}
	}

	usernameUnique, err := upgradeLegacyNonUniqueLowerUsernameIndex(db, dialect)
	if err != nil {
		return err
	}
	if !usernameUnique {
		if err := deduplicateLegacyLowerUsernames(db); err != nil {
			return fmt.Errorf("deduplicate legacy case-colliding usernames: %w", err)
		}
	}

	var stmts []string
	switch dialect {
	case "postgres":
		stmts = []string{
			`CREATE INDEX IF NOT EXISTS idx_files_user_vpath_c ON files (user_id, virtual_path COLLATE "C") WHERE deleted_at IS NULL`,
			`CREATE UNIQUE INDEX IF NOT EXISTS idx_files_user_vpath_name_active ON files (user_id, virtual_path, original_name) WHERE deleted_at IS NULL`,
			`CREATE INDEX IF NOT EXISTS idx_files_user_media_timeline ON files (user_id, COALESCE(taken_at, created_at) DESC, id DESC) WHERE deleted_at IS NULL`,
			`CREATE INDEX IF NOT EXISTS idx_files_thumbnail_key_nonempty ON files (thumbnail_key) WHERE thumbnail_key != ''`,
			`CREATE INDEX IF NOT EXISTS idx_file_versions_thumbnail_key_nonempty ON file_versions (thumbnail_key) WHERE thumbnail_key != ''`,
			`CREATE INDEX IF NOT EXISTS idx_users_lower_email ON users (LOWER(email))`,
			`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_lower_username ON users (LOWER(username))`,
		}
	case "sqlite":
		stmts = []string{
			`CREATE UNIQUE INDEX IF NOT EXISTS idx_files_user_vpath_name_active ON files (user_id, virtual_path, original_name) WHERE deleted_at IS NULL`,
			`CREATE INDEX IF NOT EXISTS idx_files_user_media_timeline ON files (user_id, COALESCE(taken_at, created_at) DESC, id DESC) WHERE deleted_at IS NULL`,
			`CREATE INDEX IF NOT EXISTS idx_files_thumbnail_key_nonempty ON files (thumbnail_key) WHERE thumbnail_key != ''`,
			`CREATE INDEX IF NOT EXISTS idx_file_versions_thumbnail_key_nonempty ON file_versions (thumbnail_key) WHERE thumbnail_key != ''`,
			`CREATE INDEX IF NOT EXISTS idx_users_lower_email ON users (LOWER(email))`,
			`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_lower_username ON users (LOWER(username))`,
		}
	}

	// Prune legacy redundant single-column indexes left behind by pre-v2.9.0 deployments
	// (model tags no longer declare them, so AutoMigrate will never recreate them).
	redundantDrops := []string{
		`DROP INDEX IF EXISTS idx_files_user_id`,
		`DROP INDEX IF EXISTS idx_files_virtual_path`,
		`DROP INDEX IF EXISTS idx_files_sha256`,
		`DROP INDEX IF EXISTS idx_files_taken_at`,
		`DROP INDEX IF EXISTS idx_file_versions_file_id`,
	}
	if len(stmts) > 0 {
		stmts = append(stmts, redundantDrops...)
	}

	for _, stmt := range stmts {
		if err := db.Exec(stmt).Error; err != nil {
			return fmt.Errorf("exec %q: %w", stmt, err)
		}
	}
	return nil
}

func upgradeLegacyNonUniqueIndex(db *gorm.DB, dialect, indexName string) (bool, error) {
	switch dialect {
	case "postgres":
		var row struct {
			Found    bool `gorm:"column:found"`
			IsUnique bool `gorm:"column:is_unique"`
		}
		if err := db.Raw(`
			SELECT true AS found, (ix.indisunique AND ix.indisvalid) AS is_unique
			FROM pg_index ix
			JOIN pg_class i ON i.oid = ix.indexrelid
			JOIN pg_namespace n ON n.oid = i.relnamespace
			WHERE n.nspname = current_schema() AND i.relname = ?
			LIMIT 1
		`, indexName).Scan(&row).Error; err != nil {
			return false, fmt.Errorf("inspect %s: %w", indexName, err)
		}
		if row.Found {
			if row.IsUnique {
				return true, nil
			}
			if err := db.Exec(`DROP INDEX IF EXISTS ` + indexName).Error; err != nil {
				return false, fmt.Errorf("drop legacy non-unique %s: %w", indexName, err)
			}
		}
	case "sqlite":
		var row struct {
			SQL string `gorm:"column:sql"`
		}
		if err := db.Raw(`SELECT sql FROM sqlite_master WHERE type = 'index' AND name = ? LIMIT 1`, indexName).Scan(&row).Error; err != nil {
			return false, fmt.Errorf("inspect %s: %w", indexName, err)
		}
		if row.SQL != "" {
			if strings.Contains(strings.ToUpper(row.SQL), "UNIQUE") {
				return true, nil
			}
			if err := db.Exec(`DROP INDEX IF EXISTS ` + indexName).Error; err != nil {
				return false, fmt.Errorf("drop legacy non-unique %s: %w", indexName, err)
			}
		}
	}
	return false, nil
}

// upgradeLegacyNonUniqueActivePathIndex drops an existing non-unique
// idx_files_user_vpath_name_active index from pre-v2.9.0 deployments so
// CREATE UNIQUE INDEX IF NOT EXISTS can replace it without touching already-unique indexes.
func upgradeLegacyNonUniqueActivePathIndex(db *gorm.DB, dialect string) (bool, error) {
	return upgradeLegacyNonUniqueIndex(db, dialect, "idx_files_user_vpath_name_active")
}

// upgradeLegacyNonUniqueLowerUsernameIndex drops an existing non-unique
// idx_users_lower_username index so CREATE UNIQUE INDEX IF NOT EXISTS can enforce
// case-insensitive username uniqueness atomically at the DB layer.
func upgradeLegacyNonUniqueLowerUsernameIndex(db *gorm.DB, dialect string) (bool, error) {
	return upgradeLegacyNonUniqueIndex(db, dialect, "idx_users_lower_username")
}

// deduplicateLegacyLowerUsernames disambiguates any pre-existing case-colliding
// usernames BEFORE creating UNIQUE idx_users_lower_username. The lowest-ID row keeps
// its username and newer collisions are renamed to "<stem>_dup<id>".
func deduplicateLegacyLowerUsernames(db *gorm.DB) error {
	if db == nil || !db.Migrator().HasTable("users") {
		return nil
	}

	type dupLower struct {
		LowerUsername string `gorm:"column:lower_username"`
	}
	findDupGroups := func(q *gorm.DB) ([]dupLower, error) {
		var groups []dupLower
		err := q.Raw(`
			SELECT LOWER(username) AS lower_username
			FROM users
			GROUP BY LOWER(username)
			HAVING COUNT(*) > 1
			ORDER BY LOWER(username) ASC
		`).Scan(&groups).Error
		return groups, err
	}

	initialGroups, err := findDupGroups(db)
	if err != nil {
		return fmt.Errorf("scan legacy duplicate usernames: %w", err)
	}
	if len(initialGroups) == 0 {
		return nil
	}

	var renamedCount int
	if err := db.Transaction(func(tx *gorm.DB) error {
		groups, err := findDupGroups(tx)
		if err != nil {
			return fmt.Errorf("reload legacy duplicate usernames: %w", err)
		}
		if len(groups) == 0 {
			return nil
		}

		var existingLower []string
		if err := tx.Raw(`SELECT LOWER(username) FROM users`).Scan(&existingLower).Error; err != nil {
			return fmt.Errorf("load existing lowercase usernames: %w", err)
		}
		taken := make(map[string]struct{}, len(existingLower)+len(groups)*2)
		for _, u := range existingLower {
			taken[u] = struct{}{}
		}

		type dupUser struct {
			ID       uint   `gorm:"column:id"`
			Username string `gorm:"column:username"`
		}
		for _, grp := range groups {
			var rows []dupUser
			if err := tx.Raw(
				`SELECT id, username FROM users WHERE LOWER(username) = ? ORDER BY id ASC`,
				grp.LowerUsername,
			).Scan(&rows).Error; err != nil {
				return fmt.Errorf("load duplicate usernames for %q: %w", grp.LowerUsername, err)
			}
			for i := 1; i < len(rows); i++ {
				row := rows[i]
				candidate := formatLegacyDuplicateUsername(row.Username, row.ID, taken)
				if err := tx.Exec(`UPDATE users SET username = ? WHERE id = ?`, candidate, row.ID).Error; err != nil {
					return fmt.Errorf("disambiguate legacy duplicate username id=%d: %w", row.ID, err)
				}
				log.Printf("Warning: renamed legacy case-colliding user id=%d username=%q -> %q", row.ID, row.Username, candidate)
				taken[strings.ToLower(candidate)] = struct{}{}
				renamedCount++
			}
		}
		return nil
	}); err != nil {
		return err
	}

	if renamedCount > 0 {
		log.Printf("✓ Disambiguated %d legacy case-colliding username(s) before creating unique LOWER(username) index", renamedCount)
	}
	return nil
}

func formatLegacyDuplicateUsername(original string, userID uint, taken map[string]struct{}) string {
	const maxUsernameBytes = 64
	baseSuffix := fmt.Sprintf("_dup%d", userID)
	for seq := 0; seq < 10000; seq++ {
		suffix := baseSuffix
		if seq > 0 {
			suffix = fmt.Sprintf("%s_%d", baseSuffix, seq)
		}
		maxStem := maxUsernameBytes - len(suffix)
		if maxStem <= 0 {
			cand := truncateUTF8Bytes(strings.TrimPrefix(suffix, "_"), maxUsernameBytes)
			if _, exists := taken[strings.ToLower(cand)]; !exists && cand != "" {
				return cand
			}
			continue
		}
		stem := strings.TrimSpace(truncateUTF8Bytes(original, maxStem))
		stem = strings.TrimRight(stem, ".")
		cand := stem + suffix
		if stem == "" {
			cand = fmt.Sprintf("user%s", suffix)
		}
		if _, exists := taken[strings.ToLower(cand)]; !exists {
			return cand
		}
	}
	return fmt.Sprintf("u_%d", userID)
}

// deduplicateLegacyActivePaths disambiguates any pre-v2.9.0 duplicate active
// (user_id, virtual_path, original_name) rows (deleted_at IS NULL) BEFORE creating the
// partial UNIQUE index idx_files_user_vpath_name_active. Within each duplicate group,
// the newest row (by updated_at DESC, created_at DESC, id DESC) is kept untouched and
// older duplicates are atomically renamed to "<stem> (legacy-N)<ext>" (clamped <= 255 bytes)
// without colliding against any existing active entry in the same directory.
func deduplicateLegacyActivePaths(db *gorm.DB) error {
	if db == nil || !db.Migrator().HasTable("files") {
		return nil
	}

	type dupGroup struct {
		UserID       uint   `gorm:"column:user_id"`
		VirtualPath  string `gorm:"column:virtual_path"`
		OriginalName string `gorm:"column:original_name"`
	}

	findDuplicateGroups := func(q *gorm.DB) ([]dupGroup, error) {
		var groups []dupGroup
		err := q.Raw(`
			SELECT user_id, virtual_path, original_name
			FROM files
			WHERE deleted_at IS NULL
			GROUP BY user_id, virtual_path, original_name
			HAVING COUNT(*) > 1
			ORDER BY user_id ASC, virtual_path ASC, original_name ASC
		`).Scan(&groups).Error
		return groups, err
	}

	// Fast path on already-clean databases: single read-only query, zero write transactions.
	initialGroups, err := findDuplicateGroups(db)
	if err != nil {
		return fmt.Errorf("scan legacy duplicate active paths: %w", err)
	}
	if len(initialGroups) == 0 {
		return nil
	}

	type dirKey struct {
		userID      uint
		virtualPath string
	}
	type dupRow struct {
		ID string `gorm:"column:id"`
	}

	var renamedCount int
	if err := db.Transaction(func(tx *gorm.DB) error {
		groups, err := findDuplicateGroups(tx)
		if err != nil {
			return fmt.Errorf("reload legacy duplicate active paths: %w", err)
		}
		if len(groups) == 0 {
			return nil
		}

		existingNamesByDir := make(map[dirKey]map[string]struct{}, len(groups))
		loadDirNames := func(dk dirKey) (map[string]struct{}, error) {
			if m, ok := existingNamesByDir[dk]; ok {
				return m, nil
			}
			var names []string
			if err := tx.Raw(
				`SELECT original_name FROM files WHERE user_id = ? AND virtual_path = ? AND deleted_at IS NULL`,
				dk.userID, dk.virtualPath,
			).Scan(&names).Error; err != nil {
				return nil, fmt.Errorf("load active names for user %d path %q: %w", dk.userID, dk.virtualPath, err)
			}
			m := make(map[string]struct{}, len(names)+4)
			for _, name := range names {
				m[name] = struct{}{}
			}
			existingNamesByDir[dk] = m
			return m, nil
		}

		for _, g := range groups {
			var rows []dupRow
			if err := tx.Raw(`
				SELECT id
				FROM files
				WHERE user_id = ? AND virtual_path = ? AND original_name = ? AND deleted_at IS NULL
				ORDER BY updated_at DESC, created_at DESC, id DESC
			`, g.UserID, g.VirtualPath, g.OriginalName).Scan(&rows).Error; err != nil {
				return fmt.Errorf("load duplicate group for user %d path %q name %q: %w", g.UserID, g.VirtualPath, g.OriginalName, err)
			}
			if len(rows) <= 1 {
				continue
			}

			existingNames, err := loadDirNames(dirKey{userID: g.UserID, virtualPath: g.VirtualPath})
			if err != nil {
				return err
			}

			// rows[0] is the newest row and stays untouched; rename rows[1:].
			seq := 1
			for _, row := range rows[1:] {
				var candidate string
				for {
					candidate = formatLegacyDuplicateName(g.OriginalName, seq)
					seq++
					if _, exists := existingNames[candidate]; !exists {
						break
					}
				}
				existingNames[candidate] = struct{}{}
				if err := tx.Exec(`UPDATE files SET original_name = ? WHERE id = ?`, candidate, row.ID).Error; err != nil {
					return fmt.Errorf("rename legacy duplicate file %s -> %q: %w", row.ID, candidate, err)
				}
				renamedCount++
			}
		}
		return nil
	}); err != nil {
		return err
	}

	if renamedCount > 0 {
		log.Printf("✓ Disambiguated %d legacy duplicate active file path(s) before creating unique active-path index", renamedCount)
	}
	return nil
}

// formatLegacyDuplicateName builds "<stem> (legacy-N)<ext>" while preserving dotfiles,
// valid UTF-8 boundaries, and a strict <= 255-byte ceiling.
func formatLegacyDuplicateName(originalName string, seq int) string {
	suffix := fmt.Sprintf(" (legacy-%d)", seq)
	var stem, ext string
	if dot := strings.LastIndexByte(originalName, '.'); dot > 0 && dot < len(originalName)-1 {
		stem = originalName[:dot]
		ext = originalName[dot:]
	} else {
		stem = originalName
	}

	if len(stem)+len(suffix)+len(ext) <= maxLegacyFilenameBytes {
		return stem + suffix + ext
	}

	maxStemBytes := maxLegacyFilenameBytes - len(suffix) - len(ext)
	if maxStemBytes >= 1 {
		trimmedStem := truncateUTF8Bytes(stem, maxStemBytes)
		if trimmedStem != "" {
			return trimmedStem + suffix + ext
		}
	}

	maxBaseBytes := maxLegacyFilenameBytes - len(suffix)
	if maxBaseBytes <= 0 {
		return truncateUTF8Bytes(suffix, maxLegacyFilenameBytes)
	}
	return truncateUTF8Bytes(originalName, maxBaseBytes) + suffix
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	n := 0
	for n < len(s) {
		_, size := utf8.DecodeRuneInString(s[n:])
		if size <= 0 || n+size > maxBytes {
			break
		}
		n += size
	}
	return s[:n]
}

// migrateLegacyOIDCColumns safely renames legacy GORM-generated columns
// o_id_c_issuer -> oidc_issuer and o_id_c_subject -> oidc_subject on the users table
// if they exist from v2.6.0/v2.6.1 deployments (idempotent on both SQLite and PostgreSQL).
func migrateLegacyOIDCColumns(db *gorm.DB) error {
	if db == nil || !db.Migrator().HasTable("users") {
		return nil
	}

	renames := []struct {
		oldCol string
		newCol string
	}{
		{oldCol: "o_id_c_issuer", newCol: "oidc_issuer"},
		{oldCol: "o_id_c_subject", newCol: "oidc_subject"},
	}

	for _, col := range renames {
		hasOld := db.Migrator().HasColumn("users", col.oldCol)
		if !hasOld {
			continue
		}
		hasNew := db.Migrator().HasColumn("users", col.newCol)
		if !hasNew {
			sql := fmt.Sprintf("ALTER TABLE users RENAME COLUMN %s TO %s", col.oldCol, col.newCol)
			if err := db.Exec(sql).Error; err != nil {
				return fmt.Errorf("rename column %s -> %s: %w", col.oldCol, col.newCol, err)
			}
			log.Printf("✓ Renamed legacy users.%s column to users.%s", col.oldCol, col.newCol)
		} else {
			// Both columns exist (e.g. manual patch); backfill any missing values idempotently.
			sql := fmt.Sprintf(
				"UPDATE users SET %s = %s WHERE (%s IS NULL OR %s = '') AND %s IS NOT NULL AND %s != ''",
				col.newCol, col.oldCol, col.newCol, col.newCol, col.oldCol, col.oldCol,
			)
			if err := db.Exec(sql).Error; err != nil {
				return fmt.Errorf("backfill column %s -> %s: %w", col.oldCol, col.newCol, err)
			}
		}
	}

	return nil
}
