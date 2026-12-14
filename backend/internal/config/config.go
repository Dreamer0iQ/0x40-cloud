package config

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"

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
	Metrics     MetricsConfig
	SPA         SPAConfig
}

type ServerConfig struct {
	Port         string
	Env          string
	CookieSecure string // "auto" | "true" | "false"
	MetricsToken string
	SPADir       string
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
	IssuerURL    string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	DisplayName  string
	AutoRegister bool
}

func (c OIDCConfig) Enabled() bool {
	return c.IssuerURL != "" && c.ClientID != "" && c.ClientSecret != ""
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

type MetricsConfig struct {
	Token string
}

type SPAConfig struct {
	Dir string
}

// ParseEncryptionKey parses a 256-bit (32-byte) encryption key from either
// a 64-character hex string or a base64-encoded 32-byte string.
func ParseEncryptionKey(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("ENCRYPTION_KEY is empty")
	}

	weakKeys := []string{
		"12345678901234567890123456789012",
		"a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6",
		"0000000000000000000000000000000000000000000000000000000000000000",
	}
	for _, weak := range weakKeys {
		if strings.EqualFold(raw, weak) {
			return nil, fmt.Errorf("ENCRYPTION_KEY uses a forbidden default/weak value")
		}
	}

	// 1. 64 hex chars -> 32 raw bytes
	if len(raw) == 64 {
		if decoded, err := hex.DecodeString(raw); err == nil && len(decoded) == 32 {
			if isAllZero(decoded) {
				return nil, fmt.Errorf("ENCRYPTION_KEY must not be all zeros")
			}
			return decoded, nil
		}
	}

	// 2. Base64 -> 32 raw bytes
	if decoded, err := base64.StdEncoding.DecodeString(raw); err == nil && len(decoded) == 32 {
		if isAllZero(decoded) {
			return nil, fmt.Errorf("ENCRYPTION_KEY must not be all zeros")
		}
		return decoded, nil
	}
	if decoded, err := base64.RawStdEncoding.DecodeString(raw); err == nil && len(decoded) == 32 {
		if isAllZero(decoded) {
			return nil, fmt.Errorf("ENCRYPTION_KEY must not be all zeros")
		}
		return decoded, nil
	}

	return nil, fmt.Errorf("ENCRYPTION_KEY must be 64 hex characters (32 raw bytes) or base64 encoding of 32 bytes; generate with: openssl rand -hex 32")
}

func isAllZero(b []byte) bool {
	return bytes.Equal(b, make([]byte, len(b)))
}

func Load() *Config {
	if err := godotenv.Load(); err != nil {
		log.Println("Info: .env file not found, using environment variables")
	}

	jwtSecret := strings.TrimSpace(getEnv("JWT_SECRET", ""))
	if len(jwtSecret) < 32 ||
		strings.Contains(jwtSecret, "change-this") ||
		strings.Contains(jwtSecret, "MUST_CHANGE") ||
		jwtSecret == "your-secret-key" {
		log.Fatal("CRITICAL: JWT_SECRET must be at least 32 characters and not a default value. Generate with: openssl rand -base64 48")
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

	s3Cfg := S3Config{
		Endpoint:     strings.TrimSpace(getEnv("S3_ENDPOINT", "")),
		Region:       strings.TrimSpace(getEnv("S3_REGION", "us-east-1")),
		Bucket:       strings.TrimSpace(getEnv("S3_BUCKET", "")),
		AccessKey:    strings.TrimSpace(getEnv("S3_ACCESS_KEY", "")),
		SecretKey:    strings.TrimSpace(getEnv("S3_SECRET_KEY", "")),
		UsePathStyle: getEnvAsBool("S3_USE_PATH_STYLE", false),
		Prefix:       strings.Trim(strings.TrimSpace(getEnv("S3_PREFIX", "")), "/"),
	}

	if backendType == "s3" {
		if s3Cfg.Bucket == "" {
			log.Fatal("CRITICAL: S3_BUCKET is required when STORAGE_BACKEND=s3")
		}
		if s3Cfg.AccessKey == "" || s3Cfg.SecretKey == "" {
			log.Fatal("CRITICAL: S3_ACCESS_KEY and S3_SECRET_KEY are required when STORAGE_BACKEND=s3")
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

	return &Config{
		Server: ServerConfig{
			Port:         getEnv("PORT", "8080"),
			Env:          getEnv("ENV", "development"),
			CookieSecure: strings.ToLower(getEnv("COOKIE_SECURE", "auto")),
			MetricsToken: metricsToken,
			SPADir:       spaDir,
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
			TempUploadDir:              getEnv("TEMP_UPLOAD_DIR", "/tmp/0x40-uploads"),
			EncryptionKey:              encKeyRaw,
			EncryptionKeyBytes:         encKeyBytes,
			PreviousEncryptionKey:      prevEncKeyRaw,
			PreviousEncryptionKeyBytes: prevEncKeyBytes,
			Limit:                      getEnvAsInt64("STORAGE_LIMIT_BYTES", 10*1024*1024*1024), // 10 GB
			MaxUploadSize:              getEnvAsInt64("MAX_UPLOAD_SIZE", 5*1024*1024*1024),       // 5 GB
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
			DisableRegistration: getEnvAsBool("DISABLE_REGISTRATION", false),
		},
		OIDC: OIDCConfig{
			IssuerURL:    strings.TrimSpace(getEnv("OIDC_ISSUER_URL", "")),
			ClientID:     strings.TrimSpace(getEnv("OIDC_CLIENT_ID", "")),
			ClientSecret: strings.TrimSpace(getEnv("OIDC_CLIENT_SECRET", "")),
			RedirectURL:  strings.TrimSpace(getEnv("OIDC_REDIRECT_URL", "")),
			DisplayName:  strings.TrimSpace(getEnv("OIDC_DISPLAY_NAME", "SSO")),
			AutoRegister: getEnvAsBool("OIDC_AUTO_REGISTER", true),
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
