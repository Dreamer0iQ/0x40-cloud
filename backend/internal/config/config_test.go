package config

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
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
		strings.Repeat("11", 32),
		strings.Repeat("ab", 32),
		base64.StdEncoding.EncodeToString(make([]byte, 32)),
		hex.EncodeToString(raw[:16]), // 128-bit old key must be rejected
	}
	for _, k := range invalid {
		if _, err := ParseEncryptionKey(k); err == nil {
			t.Errorf("expected invalid key %q to fail, but succeeded", k)
		}
	}
}

func TestValidateJWTSecret(t *testing.T) {
	if err := ValidateJWTSecret("Str0ng-Rand0m-JWT-Secret-With-High-Entropy-2026!"); err != nil {
		t.Fatalf("expected strong JWT secret to pass, got %v", err)
	}
	weak := []string{
		"",
		"short-secret",
		strings.Repeat("0", 48),
		strings.Repeat("a", 48),
		"CHANGE-THIS-SUPER-SECRET-JWT-TOKEN-123456",
		"must_change_secret_token_for_testing_12345",
	}
	for _, s := range weak {
		if err := ValidateJWTSecret(s); err == nil {
			t.Errorf("expected weak JWT_SECRET %q to be rejected", s)
		}
	}
}

func TestParseTrustedProxies(t *testing.T) {
	if got := ParseTrustedProxies(""); !slices.Equal(got, []string{"127.0.0.1/8", "::1/128"}) {
		t.Fatalf("default trusted proxies = %v, want loopback only", got)
	}
	if got := ParseTrustedProxies("none"); got != nil {
		t.Fatalf("ParseTrustedProxies(none) = %v, want nil", got)
	}
	if got := ParseTrustedProxies(" NONE "); got != nil {
		t.Fatalf("ParseTrustedProxies(NONE) = %v, want nil", got)
	}
	if got := ParseTrustedProxies("127.0.0.1/32, 172.18.0.2/32"); !slices.Equal(got, []string{"127.0.0.1/32", "172.18.0.2/32"}) {
		t.Fatalf("custom trusted proxies = %v", got)
	}
	// Catch-all wildcards must be stripped to stay 100% symmetric with utils.ParseTrustedProxyCIDRs.
	if got := ParseTrustedProxies("0.0.0.0/0, ::/0, ::ffff:0:0/96"); got != nil {
		t.Fatalf("expected nil when only catch-all wildcards provided, got %v", got)
	}
	if got := ParseTrustedProxies("0.0.0.0/0, 127.0.0.1/32, ::/0, 10.0.0.0/8, ::ffff:0.0.0.0/96"); !slices.Equal(got, []string{"127.0.0.1/32", "10.0.0.0/8"}) {
		t.Fatalf("expected catch-all wildcards stripped while keeping valid CIDRs, got %v", got)
	}
	// Public PKCE OIDC clients (no ClientSecret) must be enabled once IssuerURL + ClientID are set.
	if !(OIDCConfig{IssuerURL: "https://idp.example.com", ClientID: "pkce-public-client"}).Enabled() {
		t.Fatalf("expected OIDCConfig.Enabled() == true for PKCE public client without ClientSecret")
	}
	if (OIDCConfig{IssuerURL: "https://idp.example.com"}).Enabled() {
		t.Fatalf("expected OIDCConfig.Enabled() == false without ClientID")
	}
	if (OIDCConfig{ClientID: "pkce-public-client"}).Enabled() {
		t.Fatalf("expected OIDCConfig.Enabled() == false without IssuerURL")
	}
}

func TestLoad_WaveBFieldsAndDefaults(t *testing.T) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	t.Setenv("JWT_SECRET", "Test-JWT-Secret-High-Entropy-Value-0123456789abcdef")
	t.Setenv("ENCRYPTION_KEY", hex.EncodeToString(raw))
	t.Setenv("DB_DRIVER", "sqlite")
	t.Setenv("DB_SQLITE_PATH", "/tmp/test-0x40.db")
	t.Setenv("REDIS_HOST", "")
	t.Setenv("GIN_TRUSTED_PROXIES", "")
	t.Setenv("OIDC_ISSUER_URL", "https://auth.example.com")
	t.Setenv("OIDC_CLIENT_ID", "client-1")
	t.Setenv("OIDC_CLIENT_SECRET", "secret-1")
	t.Setenv("OIDC_REDIRECT_URL", "https://cloud.example.com/api/auth/oidc/callback")
	t.Setenv("OIDC_AUTO_REGISTER", "")
	t.Setenv("OIDC_AUTO_LINK_BY_EMAIL", "")
	t.Setenv("DISABLE_REGISTRATION", "")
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
	if !slices.Equal(cfg.Server.TrustedProxies, []string{"127.0.0.1/8", "::1/128"}) {
		t.Fatalf("expected default loopback TrustedProxies, got %v", cfg.Server.TrustedProxies)
	}
	// P1-6: DISABLE_REGISTRATION MUST default to true (fail-closed).
	if !cfg.Auth.DisableRegistration {
		t.Fatalf("expected Auth.DisableRegistration to default to true")
	}
	// SEC-07 / P1-5: OIDC_AUTO_REGISTER and OIDC_AUTO_LINK_BY_EMAIL MUST default to false (fail-closed).
	if !cfg.OIDC.Enabled() || cfg.OIDC.DisplayName != "SSO" || cfg.OIDC.AutoRegister || cfg.OIDC.AutoLinkByEmail {
		t.Fatalf("unexpected OIDC config (AutoRegister & AutoLinkByEmail must default false): %+v", cfg.OIDC)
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

	// Verify explicit overrides: CACHE_DRIVER=memory, DISABLE_REGISTRATION=false, OIDC_AUTO_REGISTER=true, OIDC_AUTO_LINK_BY_EMAIL=true, GIN_TRUSTED_PROXIES=none, TRUSTED_PROXY_AUTO_REGISTER=true.
	t.Setenv("CACHE_DRIVER", "memory")
	t.Setenv("DISABLE_REGISTRATION", "false")
	t.Setenv("OIDC_AUTO_REGISTER", "true")
	t.Setenv("OIDC_AUTO_LINK_BY_EMAIL", "true")
	t.Setenv("TRUSTED_PROXY_AUTO_REGISTER", "true")
	t.Setenv("GIN_TRUSTED_PROXIES", "none")
	cfg2 := Load()
	if cfg2.Redis.CacheDriver != "memory" {
		t.Fatalf("expected Redis.CacheDriver=memory, got %q", cfg2.Redis.CacheDriver)
	}
	if cfg2.Auth.DisableRegistration {
		t.Fatalf("expected Auth.DisableRegistration=false when DISABLE_REGISTRATION=false")
	}
	if !cfg2.OIDC.AutoRegister {
		t.Fatalf("expected OIDC.AutoRegister=true when OIDC_AUTO_REGISTER=true")
	}
	if !cfg2.OIDC.AutoLinkByEmail {
		t.Fatalf("expected OIDC.AutoLinkByEmail=true when OIDC_AUTO_LINK_BY_EMAIL=true")
	}
	if !cfg2.ForwardAuth.AutoRegister {
		t.Fatalf("expected ForwardAuth.AutoRegister=true when TRUSTED_PROXY_AUTO_REGISTER=true")
	}
	if cfg2.Server.TrustedProxies != nil {
		t.Fatalf("expected nil TrustedProxies when GIN_TRUSTED_PROXIES=none, got %v", cfg2.Server.TrustedProxies)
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

	// SEC-23: verify explicit oidc_issuer / oidc_subject columns exist (NOT o_id_c_issuer).
	if !db.Migrator().HasColumn("users", "oidc_issuer") || !db.Migrator().HasColumn("users", "oidc_subject") {
		t.Fatalf("expected users table to have oidc_issuer and oidc_subject columns")
	}
	if db.Migrator().HasColumn("users", "o_id_c_issuer") || db.Migrator().HasColumn("users", "o_id_c_subject") {
		t.Fatalf("legacy o_id_c_* columns must not be created on fresh DB")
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
		&models.PasskeyCredential{},
		&models.AuditLog{},
	} {
		if !db.Migrator().HasTable(model) {
			t.Errorf("expected table for %T to exist after RunMigrations", model)
		}
	}
}

func TestRunMigrations_RenamesLegacyOIDCColumnsIdempotently(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy-oidc.db")
	cfg := &Config{
		Server: ServerConfig{Env: "test"},
		Database: DatabaseConfig{
			Driver:     "sqlite",
			SQLitePath: dbPath,
		},
	}

	// Simulate a legacy v2.6.1 SQLite DB with o_id_c_issuer / o_id_c_subject columns and existing user data.
	db, err := InitDatabase(cfg)
	if err != nil {
		t.Fatalf("InitDatabase: %v", err)
	}
	if err := db.Exec("ALTER TABLE users RENAME COLUMN oidc_issuer TO o_id_c_issuer").Error; err != nil {
		t.Fatalf("setup legacy o_id_c_issuer: %v", err)
	}
	if err := db.Exec("ALTER TABLE users RENAME COLUMN oidc_subject TO o_id_c_subject").Error; err != nil {
		t.Fatalf("setup legacy o_id_c_subject: %v", err)
	}
	if err := db.Exec(
		`INSERT INTO users (username, email, password, role, is_active, storage_limit, o_id_c_issuer, o_id_c_subject) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		"legacy_oidc", "legacy@example.com", "hash", "user", 1, 0, "https://idp.example.com", "sub-legacy-1",
	).Error; err != nil {
		t.Fatalf("insert legacy row: %v", err)
	}

	// Re-run migrations: must rename columns back to oidc_issuer/oidc_subject and preserve data.
	if err := RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations(legacy upgrade): %v", err)
	}
	if db.Migrator().HasColumn("users", "o_id_c_issuer") || db.Migrator().HasColumn("users", "o_id_c_subject") {
		t.Fatalf("expected legacy o_id_c_* columns to be renamed")
	}
	if !db.Migrator().HasColumn("users", "oidc_issuer") || !db.Migrator().HasColumn("users", "oidc_subject") {
		t.Fatalf("expected oidc_issuer and oidc_subject columns after migration")
	}

	var got models.User
	if err := db.Where("oidc_issuer = ? AND oidc_subject = ?", "https://idp.example.com", "sub-legacy-1").First(&got).Error; err != nil {
		t.Fatalf("expected migrated OIDC user to be queryable by oidc_issuer/oidc_subject: %v", err)
	}
	if got.Username != "legacy_oidc" {
		t.Fatalf("unexpected migrated user: %+v", got)
	}

	// Running migrations a second time must be completely idempotent.
	if err := RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations(second run): %v", err)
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

func TestLoad_MaxUploadSizeClamp(t *testing.T) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	const wantDefault int64 = 5 * 1024 * 1024 * 1024 // 5 GiB

	t.Setenv("JWT_SECRET", "Test-JWT-Secret-High-Entropy-Value-0123456789abcdef")
	t.Setenv("ENCRYPTION_KEY", hex.EncodeToString(raw))

	for _, invalid := range []string{"0", "-1", "-1048576", ""} {
		t.Setenv("MAX_UPLOAD_SIZE", invalid)
		cfg := Load()
		if cfg.Storage.MaxUploadSize != wantDefault {
			t.Fatalf("MAX_UPLOAD_SIZE=%q: got %d, want default %d (5 GiB)", invalid, cfg.Storage.MaxUploadSize, wantDefault)
		}
	}

	t.Setenv("MAX_UPLOAD_SIZE", "104857600")
	cfgValid := Load()
	if cfgValid.Storage.MaxUploadSize != 104857600 {
		t.Fatalf("MAX_UPLOAD_SIZE=104857600: got %d, want 104857600", cfgValid.Storage.MaxUploadSize)
	}
}

func TestLoad_DropBoxAllowLegacyV1Receipts(t *testing.T) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	t.Setenv("JWT_SECRET", "Test-JWT-Secret-High-Entropy-Value-0123456789abcdef")
	t.Setenv("ENCRYPTION_KEY", hex.EncodeToString(raw))
	t.Setenv("DROPBOX_ALLOW_LEGACY_V1_RECEIPTS", "")

	cfgDefault := Load()
	if cfgDefault.DropBox.AllowLegacyV1Receipts {
		t.Fatalf("expected DropBox.AllowLegacyV1Receipts to default to false")
	}

	t.Setenv("DROPBOX_ALLOW_LEGACY_V1_RECEIPTS", "true")
	cfgEnabled := Load()
	if !cfgEnabled.DropBox.AllowLegacyV1Receipts {
		t.Fatalf("expected DropBox.AllowLegacyV1Receipts=true when DROPBOX_ALLOW_LEGACY_V1_RECEIPTS=true")
	}
}

func TestParseS3ChecksumModeAndLoad(t *testing.T) {
	if got, err := ParseS3ChecksumMode(""); err != nil || got != "when_required" {
		t.Fatalf("ParseS3ChecksumMode(\"\") = (%q, %v), want (\"when_required\", nil)", got, err)
	}
	if got, err := ParseS3ChecksumMode("  WHEN_REQUIRED "); err != nil || got != "when_required" {
		t.Fatalf("ParseS3ChecksumMode(WHEN_REQUIRED) = (%q, %v), want (\"when_required\", nil)", got, err)
	}
	if got, err := ParseS3ChecksumMode("required"); err != nil || got != "required" {
		t.Fatalf("ParseS3ChecksumMode(required) = (%q, %v), want (\"required\", nil)", got, err)
	}
	if _, err := ParseS3ChecksumMode("invalid"); err == nil {
		t.Fatalf("expected error for invalid S3_CHECKSUM_MODE")
	}

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	t.Setenv("JWT_SECRET", "Test-JWT-Secret-High-Entropy-Value-0123456789abcdef")
	t.Setenv("ENCRYPTION_KEY", hex.EncodeToString(raw))
	t.Setenv("S3_CHECKSUM_MODE", "")

	cfgDefault := Load()
	if cfgDefault.Storage.S3.ChecksumMode != "when_required" {
		t.Fatalf("default S3.ChecksumMode = %q, want when_required", cfgDefault.Storage.S3.ChecksumMode)
	}

	t.Setenv("S3_CHECKSUM_MODE", "required")
	cfgReq := Load()
	if cfgReq.Storage.S3.ChecksumMode != "required" {
		t.Fatalf("S3_CHECKSUM_MODE=required: got %q, want required", cfgReq.Storage.S3.ChecksumMode)
	}
}

func TestLoad_TempUploadDirPerUIDDefaultAndOverride(t *testing.T) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	t.Setenv("JWT_SECRET", "Test-JWT-Secret-High-Entropy-Value-0123456789abcdef")
	t.Setenv("ENCRYPTION_KEY", hex.EncodeToString(raw))
	t.Setenv("TEMP_UPLOAD_DIR", "")

	wantDefault := filepath.Join(os.TempDir(), fmt.Sprintf("0x40-uploads-%d", os.Getuid()))
	if got := DefaultTempUploadDir(); got != wantDefault {
		t.Fatalf("DefaultTempUploadDir() = %q, want %q", got, wantDefault)
	}

	cfgDefault := Load()
	if cfgDefault.Storage.TempUploadDir != wantDefault {
		t.Fatalf("default TempUploadDir = %q, want %q", cfgDefault.Storage.TempUploadDir, wantDefault)
	}

	t.Setenv("TEMP_UPLOAD_DIR", "/tmp/0x40-uploads")
	cfgOverride := Load()
	if cfgOverride.Storage.TempUploadDir != "/tmp/0x40-uploads" {
		t.Fatalf("explicit TEMP_UPLOAD_DIR override = %q, want /tmp/0x40-uploads", cfgOverride.Storage.TempUploadDir)
	}
}

