package config

import (
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	appcrypto "github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/joho/godotenv"
)

type Config struct {
	Server      ServerConfig
	Database    DatabaseConfig
	Redis       RedisConfig
	JWT         JWTConfig
	CORS        CORSConfig
	Storage     StorageConfig
	Auth        AuthConfig
	OIDC        OIDCConfig
	ForwardAuth ForwardAuthConfig
	WebAuthn    WebAuthnConfig
	DropBox     DropBoxConfig
	Metrics     MetricsConfig
	SPA         SPAConfig
}

type ServerConfig struct {
	Port           string
	Env            string
	CookieSecure   string // "auto" | "true" | "false"
	MetricsToken   string
	SPADir         string
	TrustedProxies []string
}

type DatabaseConfig struct {
	Driver     string // "postgres" | "sqlite"
	SQLitePath string
	Host       string
	Port       string
	User       string
	Password   string
	DBName     string
	SSLMode    string
}

type RedisConfig struct {
	Host        string
	Port        string
	Password    string
	DB          int
	CacheDriver string
}

type JWTConfig struct {
	Secret     string
	Expiration string
}

type CORSConfig struct {
	AllowedOrigins []string
}

type S3Config struct {
	Endpoint     string
	Region       string
	Bucket       string
	AccessKey    string
	SecretKey    string
	UsePathStyle bool
	Prefix       string
	ChecksumMode string // "when_required" (default) | "required"
}

type StorageConfig struct {
	Backend                    string // "local" | "s3"
	Path                       string
	TempUploadDir              string
	EncryptionKey              string
	EncryptionKeyBytes         []byte
	PreviousEncryptionKey      string
	PreviousEncryptionKeyBytes []byte
	Limit                      int64
	MaxUploadSize              int64
	TrashRetentionDays         int
	MaxVersionsPerFile         int
	S3                         S3Config
}

type AuthConfig struct {
	DisableRegistration bool
}

type OIDCConfig struct {
	IssuerURL       string
	ClientID        string
	ClientSecret    string
	RedirectURL     string
	DisplayName     string
	AutoRegister    bool
	AutoLinkByEmail bool
}

func (c OIDCConfig) Enabled() bool {
	return strings.TrimSpace(c.IssuerURL) != "" && strings.TrimSpace(c.ClientID) != ""
}

type ForwardAuthConfig struct {
	Header       string
	EmailHeader  string
	TrustedCIDRs []string
	AutoRegister bool
}

func (c ForwardAuthConfig) Enabled() bool {
	return c.Header != "" && len(c.TrustedCIDRs) > 0
}

type WebAuthnConfig struct {
	RPDisplayName string
	RPID          string
	RPOrigins     []string
}

func (c WebAuthnConfig) Enabled() bool {
	return c.RPID != ""
}

type DropBoxConfig struct {
	AllowLegacyV1Receipts bool
}

type MetricsConfig struct {
	Token string
}

type SPAConfig struct {
	Dir string
}

// ParseEncryptionKey parses a 256-bit (32-byte) encryption key from either
// a 64-character hex string or a base64-encoded 32-byte string, rejecting
// known weak defaults, all-zero keys, and low-entropy values.
func ParseEncryptionKey(raw string) ([]byte, error) {
	decoded, err := appcrypto.ParseKey(raw)
	if err != nil {
		return nil, fmt.Errorf("ENCRYPTION_KEY invalid (%w); generate with: openssl rand -hex 32", err)
	}
	return decoded, nil
}

// ValidateJWTSecret validates that JWT_SECRET meets minimum length, placeholder, and entropy rules.
func ValidateJWTSecret(raw string) error {
	secret := strings.TrimSpace(raw)
	lower := strings.ToLower(secret)
	if len(secret) < 32 ||
		strings.Contains(lower, "change-this") ||
		strings.Contains(lower, "must_change") ||
		lower == "your-secret-key" {
		return fmt.Errorf("JWT_SECRET must be at least 32 characters and not a default value")
	}
	var seen [256]bool
	distinct := 0
	for i := 0; i < len(secret); i++ {
		b := secret[i]
		if !seen[b] {
			seen[b] = true
			distinct++
		}
	}
	if distinct < 4 {
		return fmt.Errorf("JWT_SECRET has insufficient entropy (at least 4 distinct characters required)")
	}
	return nil
}

// isCatchAllProxyCIDR reports whether raw parses as a catch-all CIDR covering the entire
// IPv4 or IPv6 address space (e.g., 0.0.0.0/0, ::/0, ::ffff:0:0/96), mirroring
// utils.ParseTrustedProxyCIDRs so Gin's SetTrustedProxies and utils stay 100% symmetric.
func isCatchAllProxyCIDR(raw string) bool {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	bits := prefix.Bits()
	if prefix.Addr().Is4In6() && bits >= 96 {
		bits -= 96
	}
	return bits <= 0
}

// ParseTrustedProxies parses GIN_TRUSTED_PROXIES.
// Defaults to loopback only ("127.0.0.1/8", "::1/128") when empty/unset.
// Passing "none" disables proxy header trust completely (returns nil).
// Catch-all wildcards (0.0.0.0/0, ::/0, ::ffff:0:0/96) are stripped to prevent
// X-Forwarded-For / c.ClientIP() spoofing from arbitrary internet peers.
func ParseTrustedProxies(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []string{"127.0.0.1/8", "::1/128"}
	}
	if strings.EqualFold(trimmed, "none") {
		return nil
	}
	items := splitCSV(trimmed)
	filtered := make([]string, 0, len(items))
	for _, item := range items {
		if strings.EqualFold(item, "none") {
			continue
		}
		if isCatchAllProxyCIDR(item) {
			log.Printf("Warning: ignoring catch-all wildcard %q in GIN_TRUSTED_PROXIES", item)
			continue
		}
		filtered = append(filtered, item)
	}
	if len(filtered) == 0 {
		return nil
	}
	return filtered
}

// ParseS3ChecksumMode validates S3_CHECKSUM_MODE ("when_required" | "required").
// Empty values default to "when_required" for broad compatibility with non-AWS S3
// endpoints (Cloudflare R2, Backblaze B2, Yandex Cloud, Selectel, Ceph, MinIO).
func ParseS3ChecksumMode(raw string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(raw))
	if mode == "" {
		return "when_required", nil
	}
	switch mode {
	case "when_required", "required":
		return mode, nil
	default:
		return "", fmt.Errorf("S3_CHECKSUM_MODE must be 'when_required' or 'required', got %q", raw)
	}
}

// DefaultTempUploadDir returns a per-UID staging directory under os.TempDir()
// so concurrent local users on shared hosts do not collide on a single /tmp path.
func DefaultTempUploadDir() string {
	return filepath.Join(os.TempDir(), fmt.Sprintf("0x40-uploads-%d", os.Getuid()))
}

func Load() *Config {
	if err := godotenv.Load(); err != nil {
		log.Println("Info: .env file not found, using environment variables")
	}

	jwtSecret := strings.TrimSpace(getEnv("JWT_SECRET", ""))
	if err := ValidateJWTSecret(jwtSecret); err != nil {
		log.Fatalf("CRITICAL: %v. Generate with: openssl rand -base64 48", err)
	}

	encKeyRaw := getEnv("ENCRYPTION_KEY", "")
	encKeyBytes, err := ParseEncryptionKey(encKeyRaw)
	if err != nil {
		log.Fatalf("CRITICAL: %v", err)
	}

	prevEncKeyRaw := strings.TrimSpace(getEnv("ENCRYPTION_KEY_PREVIOUS", ""))
	var prevEncKeyBytes []byte
	if prevEncKeyRaw != "" {
		prevEncKeyBytes, err = ParseEncryptionKey(prevEncKeyRaw)
		if err != nil {
			log.Fatalf("CRITICAL: invalid ENCRYPTION_KEY_PREVIOUS: %v", err)
		}
	}

	trashRetentionDays := getEnvAsInt("TRASH_RETENTION_DAYS", 30)
	if trashRetentionDays < 0 {
		trashRetentionDays = 0
	}
	maxVersionsPerFile := getEnvAsInt("MAX_VERSIONS_PER_FILE", 10)
	if maxVersionsPerFile < 0 {
		maxVersionsPerFile = 0
	}

	backendType := strings.ToLower(strings.TrimSpace(getEnv("STORAGE_BACKEND", "local")))
	if backendType != "local" && backendType != "s3" {
		log.Fatalf("CRITICAL: STORAGE_BACKEND must be 'local' or 's3', got %q", backendType)
	}

	s3ChecksumMode, err := ParseS3ChecksumMode(getEnv("S3_CHECKSUM_MODE", "when_required"))
	if err != nil {
		log.Fatalf("CRITICAL: %v", err)
	}

	s3Cfg := S3Config{
		Endpoint:     strings.TrimSpace(getEnv("S3_ENDPOINT", "")),
		Region:       strings.TrimSpace(getEnv("S3_REGION", "us-east-1")),
		Bucket:       strings.TrimSpace(getEnv("S3_BUCKET", "")),
		AccessKey:    strings.TrimSpace(getEnv("S3_ACCESS_KEY", "")),
		SecretKey:    strings.TrimSpace(getEnv("S3_SECRET_KEY", "")),
		UsePathStyle: getEnvAsBool("S3_USE_PATH_STYLE", false),
		Prefix:       strings.Trim(strings.TrimSpace(getEnv("S3_PREFIX", "")), "/"),
		ChecksumMode: s3ChecksumMode,
	}

	if backendType == "s3" {
		if s3Cfg.Bucket == "" {
			log.Fatal("CRITICAL: S3_BUCKET is required when STORAGE_BACKEND=s3")
		}
		if (s3Cfg.AccessKey == "") != (s3Cfg.SecretKey == "") {
			log.Fatal("CRITICAL: S3_ACCESS_KEY and S3_SECRET_KEY must both be set or both omitted (for IAM/default AWS credentials)")
		}
	}

	dbDriver := strings.ToLower(strings.TrimSpace(getEnv("DB_DRIVER", "postgres")))
	if dbDriver != "postgres" && dbDriver != "sqlite" {
		log.Fatalf("CRITICAL: DB_DRIVER must be 'postgres' or 'sqlite', got %q", dbDriver)
	}

	rawOrigins := getEnv("ALLOWED_ORIGINS", "http://localhost:5173,http://localhost:3000,http://localhost")
	origins := splitCSV(rawOrigins)

	cacheDriver := strings.ToLower(strings.TrimSpace(getEnv("CACHE_DRIVER", "")))
	redisHost := "localhost"
	if v, ok := os.LookupEnv("REDIS_HOST"); ok {
		redisHost = strings.TrimSpace(v)
	} else if cacheDriver == "memory" {
		redisHost = ""
	}

	metricsToken := strings.TrimSpace(getEnv("METRICS_TOKEN", ""))
	spaDir := strings.TrimSpace(getEnv("SPA_DIR", ""))
	trustedProxies := ParseTrustedProxies(os.Getenv("GIN_TRUSTED_PROXIES"))

	const defaultMaxUploadSize int64 = 5 * 1024 * 1024 * 1024 // 5 GiB
	maxUploadSize := getEnvAsInt64("MAX_UPLOAD_SIZE", defaultMaxUploadSize)
	if maxUploadSize <= 0 {
		log.Printf("Warning: MAX_UPLOAD_SIZE=%d is invalid (must be > 0); clamping to default %d bytes (5 GiB)", maxUploadSize, defaultMaxUploadSize)
		maxUploadSize = defaultMaxUploadSize
	}

	return &Config{
		Server: ServerConfig{
			Port:           getEnv("PORT", "8080"),
			Env:            getEnv("ENV", "development"),
			CookieSecure:   strings.ToLower(getEnv("COOKIE_SECURE", "auto")),
			MetricsToken:   metricsToken,
			SPADir:         spaDir,
			TrustedProxies: trustedProxies,
		},
		Database: DatabaseConfig{
			Driver:     dbDriver,
			SQLitePath: getEnv("DB_SQLITE_PATH", "./data/0x40.db"),
			Host:       getEnv("DB_HOST", "localhost"),
			Port:       getEnv("DB_PORT", "5432"),
			User:       getEnv("DB_USER", "postgres"),
			Password:   getEnv("DB_PASSWORD", ""),
			DBName:     getEnv("DB_NAME", "0x40_cloud"),
			SSLMode:    getEnv("DB_SSLMODE", "disable"),
		},
		JWT: JWTConfig{
			Secret:     jwtSecret,
			Expiration: getEnv("JWT_EXPIRATION", "24h"),
		},
		CORS: CORSConfig{
			AllowedOrigins: origins,
		},
		Storage: StorageConfig{
			Backend:                    backendType,
			Path:                       getEnv("STORAGE_PATH", "./storage"),
			TempUploadDir:              getEnv("TEMP_UPLOAD_DIR", DefaultTempUploadDir()),
			EncryptionKey:              encKeyRaw,
			EncryptionKeyBytes:         encKeyBytes,
			PreviousEncryptionKey:      prevEncKeyRaw,
			PreviousEncryptionKeyBytes: prevEncKeyBytes,
			Limit:                      getEnvAsInt64("STORAGE_LIMIT_BYTES", 10*1024*1024*1024), // 10 GB
			MaxUploadSize:              maxUploadSize,
			TrashRetentionDays:         trashRetentionDays,
			MaxVersionsPerFile:         maxVersionsPerFile,
			S3:                         s3Cfg,
		},
		Redis: RedisConfig{
			Host:        redisHost,
			Port:        getEnv("REDIS_PORT", "6379"),
			Password:    getEnv("REDIS_PASSWORD", ""),
			DB:          getEnvAsInt("REDIS_DB", 0),
			CacheDriver: cacheDriver,
		},
		Auth: AuthConfig{
			DisableRegistration: getEnvAsBool("DISABLE_REGISTRATION", true),
		},
		OIDC: OIDCConfig{
			IssuerURL:       strings.TrimSpace(getEnv("OIDC_ISSUER_URL", "")),
			ClientID:        strings.TrimSpace(getEnv("OIDC_CLIENT_ID", "")),
			ClientSecret:    strings.TrimSpace(getEnv("OIDC_CLIENT_SECRET", "")),
			RedirectURL:     strings.TrimSpace(getEnv("OIDC_REDIRECT_URL", "")),
			DisplayName:     strings.TrimSpace(getEnv("OIDC_DISPLAY_NAME", "SSO")),
			AutoRegister:    getEnvAsBool("OIDC_AUTO_REGISTER", false),
			AutoLinkByEmail: getEnvAsBool("OIDC_AUTO_LINK_BY_EMAIL", false),
		},
		ForwardAuth: ForwardAuthConfig{
			Header:       strings.TrimSpace(getEnv("TRUSTED_PROXY_AUTH_HEADER", "")),
			EmailHeader:  strings.TrimSpace(getEnv("TRUSTED_PROXY_EMAIL_HEADER", "")),
			TrustedCIDRs: splitCSV(getEnv("TRUSTED_PROXY_CIDRS", "")),
			AutoRegister: getEnvAsBool("TRUSTED_PROXY_AUTO_REGISTER", false),
		},
		WebAuthn: WebAuthnConfig{
			RPDisplayName: strings.TrimSpace(getEnv("WEBAUTHN_RP_DISPLAY_NAME", "0x40 Cloud")),
			RPID:          strings.TrimSpace(getEnv("WEBAUTHN_RP_ID", "")),
			RPOrigins:     splitCSV(getEnv("WEBAUTHN_RP_ORIGINS", "")),
		},
		DropBox: DropBoxConfig{
			AllowLegacyV1Receipts: getEnvAsBool("DROPBOX_ALLOW_LEGACY_V1_RECEIPTS", false),
		},
		Metrics: MetricsConfig{
			Token: metricsToken,
		},
		SPA: SPAConfig{
			Dir: spaDir,
		},
	}
}

func splitCSV(raw string) []string {
	items := make([]string, 0)
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item != "" {
			items = append(items, item)
		}
	}
	return items
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func getEnvAsInt(key string, defaultValue int) int {
	valueStr := os.Getenv(key)
	if valueStr != "" {
		if value, err := strconv.Atoi(valueStr); err == nil {
			return value
		}
	}
	return defaultValue
}

func getEnvAsInt64(key string, defaultValue int64) int64 {
	valueStr := os.Getenv(key)
	if valueStr != "" {
		if value, err := strconv.ParseInt(valueStr, 10, 64); err == nil {
			return value
		}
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
