package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/joho/godotenv"
	"gorm.io/gorm"
)

func main() {
	var (
		direction    string
		prefix       string
		concurrency  int
		dryRun       bool
		deleteSource bool
		updateDB     bool
	)

	flag.StringVar(&direction, "direction", "", "Migration direction: 'local-to-s3' or 's3-to-local' (required)")
	flag.StringVar(&prefix, "prefix", "", "Optional object key prefix to migrate (default \"\" migrates users/, thumbs/, _0x40/)")
	flag.IntVar(&concurrency, "concurrency", 4, "Number of concurrent transfer workers (1-32)")
	flag.BoolVar(&dryRun, "dry-run", false, "Scan and report actions without copying, deleting, or updating the database")
	flag.BoolVar(&deleteSource, "delete-source", false, "Delete source objects after verified copy (or when already present with matching size)")
	flag.BoolVar(&updateDB, "update-db", false, "Connect to Postgres and update files.storage_backend and file_versions.storage_backend to target backend")
	flag.Parse()

	direction = strings.ToLower(strings.TrimSpace(direction))
	if direction != "local-to-s3" && direction != "s3-to-local" {
		fmt.Fprintf(os.Stderr, "error: --direction must be 'local-to-s3' or 's3-to-local'\n\n")
		flag.Usage()
		os.Exit(2)
	}

	// Load .env if present, without ever reading JWT_SECRET or ENCRYPTION_KEY.
	_ = godotenv.Load()

	storagePath := getEnv("STORAGE_PATH", "./storage")
	s3Cfg := config.S3Config{
		Endpoint:     strings.TrimSpace(getEnv("S3_ENDPOINT", "")),
		Region:       strings.TrimSpace(getEnv("S3_REGION", "us-east-1")),
		Bucket:       strings.TrimSpace(getEnv("S3_BUCKET", "")),
		AccessKey:    strings.TrimSpace(getEnv("S3_ACCESS_KEY", "")),
		SecretKey:    strings.TrimSpace(getEnv("S3_SECRET_KEY", "")),
		UsePathStyle: getEnvAsBool("S3_USE_PATH_STYLE", false),
		Prefix:       strings.Trim(strings.TrimSpace(getEnv("S3_PREFIX", "")), "/"),
	}
	if s3Cfg.Bucket == "" {
		log.Fatal("CRITICAL: S3_BUCKET is required")
	}
	if (s3Cfg.AccessKey == "") != (s3Cfg.SecretKey == "") {
		log.Fatal("CRITICAL: S3_ACCESS_KEY and S3_SECRET_KEY must both be set or both be empty (for IAM role / default AWS credential chain)")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	localBackend, err := storage.NewLocalBackend(storagePath)
	if err != nil {
		log.Fatalf("failed to initialize local backend (%s): %v", storagePath, err)
	}

	s3Backend, err := storage.NewS3Backend(ctx, s3Cfg)
	if err != nil {
		log.Fatalf("failed to initialize s3 backend (bucket=%s): %v", s3Cfg.Bucket, err)
	}

	var src, dst storage.Backend
	var targetBackendName string
	if direction == "local-to-s3" {
		src = localBackend
		dst = s3Backend
		targetBackendName = "s3"
	} else {
		src = s3Backend
		dst = localBackend
		targetBackendName = "local"
	}

	if err := src.HealthCheck(ctx); err != nil {
		log.Fatalf("source backend (%s) health check failed: %v", src.Name(), err)
	}
	if err := dst.HealthCheck(ctx); err != nil {
		log.Fatalf("destination backend (%s) health check failed: %v", dst.Name(), err)
	}

	log.Printf("Starting raw-ciphertext migration: %s -> %s (prefix=%q, concurrency=%d, dry_run=%v, delete_source=%v, update_db=%v)",
		src.Name(), dst.Name(), prefix, concurrency, dryRun, deleteSource, updateDB)

	report, migrateErr := storage.Migrate(ctx, src, dst, storage.MigrateOptions{
		Prefix:       prefix,
		Concurrency:  concurrency,
		DryRun:       dryRun,
		DeleteSource: deleteSource,
		ProgressFn: func(p storage.MigrateProgress) {
			log.Printf("[%s] %s (%d bytes)", p.Action, p.Key, p.Size)
		},
	})

	log.Printf("Migration summary: scanned=%d copied=%d skipped=%d deleted=%d failed=%d bytes_copied=%d duration=%s",
		report.Scanned, report.Copied, report.Skipped, report.Deleted, report.Failed, report.BytesCopied, report.Duration.Round(1e6))

	if migrateErr != nil || report.Failed > 0 {
		log.Fatalf("migration completed with errors (database not updated): %v", migrateErr)
	}

	if updateDB {
		if dryRun {
			log.Println("Dry-run enabled: skipping database storage_backend update")
			return
		}
		if err := updateDatabaseBackend(targetBackendName, prefix); err != nil {
			log.Fatalf("failed to update database storage_backend: %v", err)
		}
	}
}

func updateDatabaseBackend(targetBackendName, prefix string) error {
	dbCfg := &config.Config{
		Server: config.ServerConfig{
			Env: getEnv("ENV", "production"),
		},
		Database: config.DatabaseConfig{
			Driver:     getEnv("DB_DRIVER", "postgres"),
			SQLitePath: getEnv("DB_SQLITE_PATH", "./data/0x40.db"),
			Host:       getEnv("DB_HOST", "localhost"),
			Port:       getEnv("DB_PORT", "5432"),
			User:       getEnv("DB_USER", "postgres"),
			Password:   getEnv("DB_PASSWORD", ""),
			DBName:     getEnv("DB_NAME", "0x40_cloud"),
			SSLMode:    getEnv("DB_SSLMODE", "disable"),
		},
	}

	db, err := config.InitDatabase(dbCfg)
	if err != nil {
		return err
	}
	if sqlDB, sqlErr := db.DB(); sqlErr == nil && sqlDB != nil {
		defer func() {
			if closeErr := sqlDB.Close(); closeErr != nil {
				log.Printf("Warning: failed to close database cleanly: %v", closeErr)
			}
		}()
	}

	cleanPrefix := strings.TrimPrefix(prefix, "/")
	var filesUpdated, versionsUpdated int64

	err = db.Transaction(func(tx *gorm.DB) error {
		fileQ := tx.Unscoped().Model(&models.File{}).Where("storage_backend != ?", targetBackendName)
		versionQ := tx.Model(&models.FileVersion{}).Where("storage_backend != ?", targetBackendName)

		if cleanPrefix != "" {
			fileQ = whereKeyPrefix(fileQ, "object_key", cleanPrefix)
			versionQ = whereKeyPrefix(versionQ, "object_key", cleanPrefix)
		}

		resFiles := fileQ.Update("storage_backend", targetBackendName)
		if resFiles.Error != nil {
			return fmt.Errorf("update files.storage_backend: %w", resFiles.Error)
		}
		filesUpdated = resFiles.RowsAffected

		resVersions := versionQ.Update("storage_backend", targetBackendName)
		if resVersions.Error != nil {
			return fmt.Errorf("update file_versions.storage_backend: %w", resVersions.Error)
		}
		versionsUpdated = resVersions.RowsAffected

		return nil
	})
	if err != nil {
		return err
	}

	log.Printf("✓ Updated database storage_backend=%q (files=%d, file_versions=%d)",
		targetBackendName, filesUpdated, versionsUpdated)
	return nil
}

func prefixUpperBound(prefix string) (string, bool) {
	b := []byte(prefix)
	for i := len(b) - 1; i >= 0; i-- {
		if b[i] < 0xff {
			b[i]++
			return string(b[:i+1]), true
		}
	}
	return "", false
}

func whereKeyPrefix(q *gorm.DB, column, prefix string) *gorm.DB {
	isPostgres := q != nil && q.Dialector != nil && q.Dialector.Name() == "postgres"
	if isPostgres {
		if upper, ok := prefixUpperBound(prefix); ok && utf8.ValidString(upper) {
			return q.Where(column+` COLLATE "C" >= ? AND `+column+` COLLATE "C" < ?`, prefix, upper)
		}
		return q.Where("starts_with("+column+", ?)", prefix)
	}
	if upper, ok := prefixUpperBound(prefix); ok {
		return q.Where(column+" >= ? AND "+column+" < ?", prefix, upper)
	}
	return q.Where(column+" >= ?", prefix)
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func getEnvAsBool(key string, defaultValue bool) bool {
	valueStr := os.Getenv(key)
	if valueStr != "" {
		if value, err := strconv.ParseBool(valueStr); err == nil {
			return value
		}
	}
	return defaultValue
}
