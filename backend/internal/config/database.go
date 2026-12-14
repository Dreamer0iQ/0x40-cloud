package config

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/glebarez/sqlite"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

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
		db  *gorm.DB
		err error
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
		db, err = gorm.Open(sqlite.Open(sqliteDSN), gormCfg)
		if err != nil {
			return nil, fmt.Errorf("failed to open sqlite database: %w", err)
		}

		sqlDB, sqlErr := db.DB()
		if sqlErr != nil {
			return nil, fmt.Errorf("failed to acquire sqlite sql.DB: %w", sqlErr)
		}
		sqlDB.SetMaxOpenConns(1)

		log.Printf("✓ SQLite database connected successfully (%s, WAL mode)", sqlitePath)

	case "postgres":
		dsn := buildPostgresDSN(cfg.Database)

		db, err = gorm.Open(postgres.Open(dsn), gormCfg)
		if err != nil {
			return nil, fmt.Errorf("failed to connect to database: %w", err)
		}

		sqlDB, sqlErr := db.DB()
		if sqlErr != nil {
			return nil, fmt.Errorf("failed to acquire postgres sql.DB: %w", sqlErr)
		}
		sqlDB.SetMaxOpenConns(25)
		sqlDB.SetMaxIdleConns(10)
		sqlDB.SetConnMaxLifetime(30 * time.Minute)
		sqlDB.SetConnMaxIdleTime(10 * time.Minute)

		log.Println("✓ PostgreSQL database connected successfully")

	default:
		return nil, fmt.Errorf("unsupported DB_DRIVER %q: must be 'postgres' or 'sqlite'", driver)
	}

	if err := RunMigrations(db); err != nil {
		return nil, fmt.Errorf("failed to run migrations: %w", err)
	}

	return db, nil
}

// buildSQLiteDSN attaches connection-level PRAGMAs directly in the glebarez/modernc SQLite DSN
// so connection pool recycling never loses foreign_keys, busy_timeout, synchronous, or WAL mode.
func buildSQLiteDSN(sqlitePath string) string {
	const pragmaQuery = "_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)&_pragma=journal_mode(WAL)"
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
		"host=%s user=%s password=%s dbname=%s port=%s sslmode=%s",
		quotePostgresDSNValue(dbCfg.Host),
		quotePostgresDSNValue(dbCfg.User),
		quotePostgresDSNValue(dbCfg.Password),
		quotePostgresDSNValue(dbCfg.DBName),
		quotePostgresDSNValue(dbCfg.Port),
		quotePostgresDSNValue(dbCfg.SSLMode),
	)
}

// RunMigrations runs pre-migration schema fixups followed by GORM AutoMigrate for all core models
// and backend-specific performance indexes. Exported for integration tests and tooling.
func RunMigrations(db *gorm.DB) error {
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
	if err := upgradeLegacyNonUniqueActivePathIndex(db, dialect); err != nil {
		return err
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
		}
	case "sqlite":
		stmts = []string{
			`CREATE UNIQUE INDEX IF NOT EXISTS idx_files_user_vpath_name_active ON files (user_id, virtual_path, original_name) WHERE deleted_at IS NULL`,
			`CREATE INDEX IF NOT EXISTS idx_files_user_media_timeline ON files (user_id, COALESCE(taken_at, created_at) DESC, id DESC) WHERE deleted_at IS NULL`,
			`CREATE INDEX IF NOT EXISTS idx_files_thumbnail_key_nonempty ON files (thumbnail_key) WHERE thumbnail_key != ''`,
			`CREATE INDEX IF NOT EXISTS idx_file_versions_thumbnail_key_nonempty ON file_versions (thumbnail_key) WHERE thumbnail_key != ''`,
			`CREATE INDEX IF NOT EXISTS idx_users_lower_email ON users (LOWER(email))`,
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

// upgradeLegacyNonUniqueActivePathIndex drops an existing non-unique
// idx_files_user_vpath_name_active index from pre-v2.9.0 deployments so
// CREATE UNIQUE INDEX IF NOT EXISTS can replace it without touching already-unique indexes.
func upgradeLegacyNonUniqueActivePathIndex(db *gorm.DB, dialect string) error {
	switch dialect {
	case "postgres":
		var row struct {
			Found    bool `gorm:"column:found"`
			IsUnique bool `gorm:"column:is_unique"`
		}
		if err := db.Raw(`
			SELECT true AS found, ix.indisunique AS is_unique
			FROM pg_index ix
			JOIN pg_class i ON i.oid = ix.indexrelid
			JOIN pg_namespace n ON n.oid = i.relnamespace
			WHERE n.nspname = current_schema() AND i.relname = 'idx_files_user_vpath_name_active'
			LIMIT 1
		`).Scan(&row).Error; err != nil {
			return fmt.Errorf("inspect idx_files_user_vpath_name_active: %w", err)
		}
		if row.Found && !row.IsUnique {
			if err := db.Exec(`DROP INDEX IF EXISTS idx_files_user_vpath_name_active`).Error; err != nil {
				return fmt.Errorf("drop legacy non-unique idx_files_user_vpath_name_active: %w", err)
			}
		}
	case "sqlite":
		var row struct {
			SQL string `gorm:"column:sql"`
		}
		if err := db.Raw(`SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_files_user_vpath_name_active' LIMIT 1`).Scan(&row).Error; err != nil {
			return fmt.Errorf("inspect idx_files_user_vpath_name_active: %w", err)
		}
		if row.SQL != "" && !strings.Contains(strings.ToUpper(row.SQL), "UNIQUE") {
			if err := db.Exec(`DROP INDEX IF EXISTS idx_files_user_vpath_name_active`).Error; err != nil {
				return fmt.Errorf("drop legacy non-unique idx_files_user_vpath_name_active: %w", err)
			}
		}
	}
	return nil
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
