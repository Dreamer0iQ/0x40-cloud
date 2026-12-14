package config

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
)

func TestParseEncryptionKey(t *testing.T) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	hexKey := hex.EncodeToString(raw)
	got, err := ParseEncryptionKey(hexKey)
	if err != nil {
		t.Fatalf("valid 64-char hex failed: %v", err)
	}
	if string(got) != string(raw) {
		t.Fatalf("decoded hex mismatch")
	}

	b64Key := base64.StdEncoding.EncodeToString(raw)
	got, err = ParseEncryptionKey(b64Key)
	if err != nil {
		t.Fatalf("valid base64 failed: %v", err)
	}
	if string(got) != string(raw) {
		t.Fatalf("decoded base64 mismatch")
	}

	rawB64Key := base64.RawStdEncoding.EncodeToString(raw)
	got, err = ParseEncryptionKey(rawB64Key)
	if err != nil {
		t.Fatalf("valid raw base64 failed: %v", err)
	}
	if string(got) != string(raw) {
		t.Fatalf("decoded raw base64 mismatch")
	}

	invalid := []string{
		"",
		"short",
		"12345678901234567890123456789012",
		"a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6",
		strings.Repeat("00", 32),
		base64.StdEncoding.EncodeToString(make([]byte, 32)),
		hex.EncodeToString(raw[:16]), // 128-bit old key must be rejected
	}
	for _, k := range invalid {
		if _, err := ParseEncryptionKey(k); err == nil {
			t.Errorf("expected invalid key %q to fail, but succeeded", k)
		}
	}
}

func TestLoad_WaveBFieldsAndDefaults(t *testing.T) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	t.Setenv("JWT_SECRET", strings.Repeat("a", 48))
	t.Setenv("ENCRYPTION_KEY", hex.EncodeToString(raw))
	t.Setenv("DB_DRIVER", "sqlite")
	t.Setenv("DB_SQLITE_PATH", "/tmp/test-0x40.db")
	t.Setenv("REDIS_HOST", "")
	t.Setenv("OIDC_ISSUER_URL", "https://auth.example.com")
	t.Setenv("OIDC_CLIENT_ID", "client-1")
	t.Setenv("OIDC_CLIENT_SECRET", "secret-1")
	t.Setenv("OIDC_REDIRECT_URL", "https://cloud.example.com/api/auth/oidc/callback")
	t.Setenv("TRUSTED_PROXY_AUTH_HEADER", "Remote-User")
	t.Setenv("TRUSTED_PROXY_EMAIL_HEADER", "Remote-Email")
	t.Setenv("TRUSTED_PROXY_CIDRS", "127.0.0.1/32, 10.0.0.0/8")
	t.Setenv("WEBAUTHN_RP_ID", "cloud.example.com")
	t.Setenv("WEBAUTHN_RP_ORIGINS", "https://cloud.example.com, https://alt.example.com")
	t.Setenv("METRICS_TOKEN", "prom-secret-token")
	t.Setenv("SPA_DIR", "/srv/spa")

	cfg := Load()

	if cfg.Database.Driver != "sqlite" {
		t.Fatalf("expected DB_DRIVER=sqlite, got %q", cfg.Database.Driver)
	}
	if cfg.Database.SQLitePath != "/tmp/test-0x40.db" {
		t.Fatalf("expected DB_SQLITE_PATH=/tmp/test-0x40.db, got %q", cfg.Database.SQLitePath)
	}
	if cfg.Redis.Host != "" {
		t.Fatalf("expected empty REDIS_HOST when explicitly set empty, got %q", cfg.Redis.Host)
	}
	if !cfg.OIDC.Enabled() || cfg.OIDC.DisplayName != "SSO" || !cfg.OIDC.AutoRegister {
		t.Fatalf("unexpected OIDC config: %+v", cfg.OIDC)
	}
	if !cfg.ForwardAuth.Enabled() || cfg.ForwardAuth.Header != "Remote-User" || cfg.ForwardAuth.EmailHeader != "Remote-Email" || cfg.ForwardAuth.AutoRegister {
		t.Fatalf("unexpected ForwardAuth config (AutoRegister must default false): %+v", cfg.ForwardAuth)
	}
	if !slices.Equal(cfg.ForwardAuth.TrustedCIDRs, []string{"127.0.0.1/32", "10.0.0.0/8"}) {
		t.Fatalf("unexpected TrustedCIDRs: %v", cfg.ForwardAuth.TrustedCIDRs)
	}
	if !cfg.WebAuthn.Enabled() || cfg.WebAuthn.RPDisplayName != "0x40 Cloud" || cfg.WebAuthn.RPID != "cloud.example.com" {
		t.Fatalf("unexpected WebAuthn config: %+v", cfg.WebAuthn)
	}
	if !slices.Equal(cfg.WebAuthn.RPOrigins, []string{"https://cloud.example.com", "https://alt.example.com"}) {
		t.Fatalf("unexpected RPOrigins: %v", cfg.WebAuthn.RPOrigins)
	}
	if cfg.Server.MetricsToken != "prom-secret-token" || cfg.Metrics.Token != "prom-secret-token" {
		t.Fatalf("unexpected MetricsToken: server=%q metrics=%q", cfg.Server.MetricsToken, cfg.Metrics.Token)
	}
	if cfg.Server.SPADir != "/srv/spa" || cfg.SPA.Dir != "/srv/spa" {
		t.Fatalf("unexpected SPADir: server=%q spa=%q", cfg.Server.SPADir, cfg.SPA.Dir)
	}

	// Verify explicit CACHE_DRIVER=memory and TRUSTED_PROXY_AUTO_REGISTER=true parsing in Load().
	t.Setenv("CACHE_DRIVER", "memory")
	t.Setenv("TRUSTED_PROXY_AUTO_REGISTER", "true")
	cfg2 := Load()
	if cfg2.Redis.CacheDriver != "memory" {
		t.Fatalf("expected Redis.CacheDriver=memory, got %q", cfg2.Redis.CacheDriver)
	}
	if !cfg2.ForwardAuth.AutoRegister {
		t.Fatalf("expected ForwardAuth.AutoRegister=true when TRUSTED_PROXY_AUTO_REGISTER=true")
	}
}

func TestInitDatabase_SQLiteWALAndMigrations(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "nested", "data", "0x40.db")
	cfg := &Config{
		Server: ServerConfig{Env: "test"},
		Database: DatabaseConfig{
			Driver:     "sqlite",
			SQLitePath: dbPath,
		},
	}

	db, err := InitDatabase(cfg)
	if err != nil {
		t.Fatalf("InitDatabase(sqlite): %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("db.DB(): %v", err)
	}
	defer sqlDB.Close()

	var journalMode string
	if err := db.Raw("PRAGMA journal_mode;").Scan(&journalMode).Error; err != nil {
		t.Fatalf("PRAGMA journal_mode: %v", err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		t.Fatalf("expected WAL journal_mode, got %q", journalMode)
	}

	var foreignKeys int
	if err := db.Raw("PRAGMA foreign_keys;").Scan(&foreignKeys).Error; err != nil {
		t.Fatalf("PRAGMA foreign_keys: %v", err)
	}
	if foreignKeys != 1 {
		t.Fatalf("expected foreign_keys=1, got %d", foreignKeys)
	}

	for _, model := range []any{
		&models.User{},
		&models.Session{},
		&models.File{},
		&models.FileVersion{},
		&models.StarredFile{},
		&models.StarredFolder{},
		&models.SharedFile{},
		&models.DropBox{},
		&models.AuditLog{},
	} {
		if !db.Migrator().HasTable(model) {
			t.Errorf("expected table for %T to exist after RunMigrations", model)
		}
	}
}

func TestInitRedis_InMemoryFallback(t *testing.T) {
	client, err := InitRedis(&Config{Redis: RedisConfig{Host: ""}})
	if err != nil || client != nil {
		t.Fatalf("expected (nil, nil) for empty Redis host, got client=%v err=%v", client, err)
	}

	client, err = InitRedis(&Config{Redis: RedisConfig{Host: "127.0.0.1", Port: "6379", CacheDriver: "memory"}})
	if err != nil || client != nil {
		t.Fatalf("expected (nil, nil) for CacheDriver=memory, got client=%v err=%v", client, err)
	}
}
