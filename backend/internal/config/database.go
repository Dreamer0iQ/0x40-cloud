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

		db, err = gorm.Open(sqlite.Open(sqlitePath), gormCfg)
		if err != nil {
			return nil, fmt.Errorf("failed to open sqlite database: %w", err)
		}

		sqlDB, sqlErr := db.DB()
		if sqlErr != nil {
			return nil, fmt.Errorf("failed to acquire sqlite sql.DB: %w", sqlErr)
		}
		sqlDB.SetMaxOpenConns(1)

		pragmas := []string{
			"PRAGMA journal_mode=WAL;",
			"PRAGMA foreign_keys=ON;",
			"PRAGMA busy_timeout=5000;",
			"PRAGMA synchronous=NORMAL;",
		}
		for _, pragma := range pragmas {
			if pErr := db.Exec(pragma).Error; pErr != nil {
				return nil, fmt.Errorf("failed to apply sqlite pragma %q: %w", pragma, pErr)
			}
		}

		log.Printf("✓ SQLite database connected successfully (%s, WAL mode)", sqlitePath)

	case "postgres":
		dsn := fmt.Sprintf(
			"host=%s user=%s password=%s dbname=%s port=%s sslmode=%s",
			cfg.Database.Host,
			cfg.Database.User,
			cfg.Database.Password,
			cfg.Database.DBName,
			cfg.Database.Port,
			cfg.Database.SSLMode,
		)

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

		log.Println("✓ PostgreSQL database connected successfully")

	default:
		return nil, fmt.Errorf("unsupported DB_DRIVER %q: must be 'postgres' or 'sqlite'", driver)
	}

	if err := RunMigrations(db); err != nil {
		return nil, fmt.Errorf("failed to run migrations: %w", err)
	}

	return db, nil
}

// RunMigrations runs GORM AutoMigrate for all core database models.
// Exported for integration tests and tooling.
func RunMigrations(db *gorm.DB) error {
	log.Println("Running database migrations...")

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

	log.Println("✓ Migrations completed successfully")
	return nil
}
