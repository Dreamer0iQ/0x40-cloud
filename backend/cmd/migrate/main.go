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

const migrateDeleteChunkSize = 1000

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
	flag.BoolVar(&deleteSource, "delete-source", false, "Delete source objects after verified copy (and after DB update when --update-db is set)")
	flag.BoolVar(&updateDB, "update-db", false, "Connect to database (PostgreSQL or SQLite) and update files.storage_backend and file_versions.storage_backend to target backend")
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
	s3ChecksumMode, err := config.ParseS3ChecksumMode(getEnv("S3_CHECKSUM_MODE", "when_required"))
	if err != nil {
		log.Fatalf("CRITICAL: %v", err)
	}
	s3Cfg := config.S3Config{
		Endpoint:     strings.TrimSpace(getEnv("S3_ENDPOINT", "")),
		Region:       strings.TrimSpace(getEnv("S3_REGION", "us-east-1")),
		Bucket:       strings.TrimSpace(getEnv("S3_BUCKET", "")),
		AccessKey:    strings.TrimSpace(getEnv("S3_ACCESS_KEY", "")),
		SecretKey:    strings.TrimSpace(getEnv("S3_SECRET_KEY", "")),
		UsePathStyle: getEnvAsBool("S3_USE_PATH_STYLE", false),
		Prefix:       strings.Trim(strings.TrimSpace(getEnv("S3_PREFIX", "")), "/"),
		ChecksumMode: s3ChecksumMode,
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
	defer func() {
		if closeErr := localBackend.Close(); closeErr != nil {
			log.Printf("Warning: failed to close local backend cleanly: %v", closeErr)
		}
	}()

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

	opts := storage.MigrateOptions{
		Prefix:       prefix,
		Concurrency:  concurrency,
		DryRun:       dryRun,
		DeleteSource: deleteSource,
		ProgressFn: func(p storage.MigrateProgress) {
			log.Printf("[%s] %s (%d bytes)", p.Action, p.Key, p.Size)
		},
	}

	report, err := runMigration(ctx, src, dst, opts, updateDB, func() error {
		return updateDatabaseBackend(targetBackendName, prefix)
	})
	if report != nil {
		log.Printf("Migration summary: scanned=%d copied=%d skipped=%d deleted=%d failed=%d bytes_copied=%d duration=%s",
			report.Scanned, report.Copied, report.Skipped, report.Deleted, report.Failed, report.BytesCopied, report.Duration.Round(1e6))
	}
	if err != nil {
		log.Fatalf("migration failed: %v", err)
	}
}

// runMigration executes the migration pipeline with strict crash-safe ordering (P1-5):
// When both updateDB and DeleteSource are enabled (and not dry-run), it performs:
//  1. Copy + SHA-256 verification (DeleteSource=false)
//  2. Database storage_backend update
//  3. Batched source deletion (chunks of 1000 via storage.DeleteBatch) ONLY if step 2 succeeds.
func runMigration(
	ctx context.Context,
	src, dst storage.Backend,
	opts storage.MigrateOptions,
	updateDB bool,
	updateDBFn func() error,
) (*storage.MigrateReport, error) {
	deferDeleteUntilAfterDB := updateDB && opts.DeleteSource && !opts.DryRun

	migrateOpts := opts
	if deferDeleteUntilAfterDB {
		migrateOpts.DeleteSource = false
	}

	report, migrateErr := storage.Migrate(ctx, src, dst, migrateOpts)
	if migrateErr != nil || (report != nil && report.Failed > 0) {
		if migrateErr != nil {
			return report, fmt.Errorf("migration completed with errors (database not updated): %w", migrateErr)
		}
		return report, fmt.Errorf("migration completed with %d failed object(s) (database not updated)", report.Failed)
	}

	if updateDB {
		if opts.DryRun {
			log.Println("Dry-run enabled: skipping database storage_backend update")
			return report, nil
		}
		if updateDBFn == nil {
			return report, fmt.Errorf("update-db enabled but database updater is nil")
		}
		if err := updateDBFn(); err != nil {
			return report, fmt.Errorf("failed to update database storage_backend (source objects preserved): %w", err)
		}
	}

	if deferDeleteUntilAfterDB && report != nil && len(report.VerifiedSourceKeys) > 0 {
		deletedTotal, delFailed, delErr := deleteVerifiedSourceKeys(ctx, src, report.VerifiedSourceKeys, opts.ProgressFn)
		report.Deleted += int64(deletedTotal)
		report.Failed += int64(delFailed)
		if delErr != nil {
			return report, fmt.Errorf("database updated, but post-update source cleanup had errors: %w", delErr)
		}
	}

	return report, nil
}

func deleteVerifiedSourceKeys(
	ctx context.Context,
	src storage.Backend,
	keys []string,
	progressFn func(storage.MigrateProgress),
) (deletedTotal int, failedTotal int, err error) {
	var errs []error
	for start := 0; start < len(keys); start += migrateDeleteChunkSize {
		end := start + migrateDeleteChunkSize
		if end > len(keys) {
			end = len(keys)
		}
		chunk := keys[start:end]
		n, delErr := storage.DeleteBatch(ctx, src, chunk)
		deletedTotal += n
		if delErr != nil {
			errs = append(errs, delErr)
			chunkFailed := len(chunk) - n
			if chunkFailed < 1 {
				chunkFailed = 1
			}
			failedTotal += chunkFailed
			if progressFn != nil {
				for _, k := range chunk {
					progressFn(storage.MigrateProgress{Key: k, Action: "failed"})
				}
			}
			continue
		}
		if progressFn != nil {
			for _, k := range chunk {
				progressFn(storage.MigrateProgress{Key: k, Action: "deleted"})
			}
		}
	}
	if len(errs) > 0 {
		return deletedTotal, failedTotal, fmt.Errorf("%v", errs)
	}
	return deletedTotal, failedTotal, nil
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

	filesUpdated, versionsUpdated, err := updateDatabaseBackendWithDB(db, targetBackendName, prefix)
	if err != nil {
		return err
	}

	log.Printf("✓ Updated database storage_backend=%q (files=%d, file_versions=%d)",
		targetBackendName, filesUpdated, versionsUpdated)
	return nil
}

func updateDatabaseBackendWithDB(db *gorm.DB, targetBackendName, prefix string) (filesUpdated, versionsUpdated int64, err error) {
	cleanPrefix := strings.TrimPrefix(prefix, "/")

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
	return filesUpdated, versionsUpdated, err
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
