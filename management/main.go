package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/huh"
	"github.com/joho/godotenv"
)

type containerSpec struct {
	label string
	name  string
}

var managedContainers = []containerSpec{
	{label: "Caddy (Proxy/TLS)", name: "0x40-caddy"},
	{label: "Backend (Go API) ", name: "0x40-backend"},
	{label: "Frontend (SPA)   ", name: "0x40-frontend"},
	{label: "PostgreSQL 16    ", name: "0x40-postgres"},
	{label: "Redis 7          ", name: "0x40-redis"},
}

type s3Preset struct {
	id           string
	label        string
	endpoint     string
	region       string
	usePathStyle bool
	hint         string
}

var s3Presets = []s3Preset{
	{
		id:           "aws",
		label:        "AWS S3",
		endpoint:     "",
		region:       "us-east-1",
		usePathStyle: false,
		hint:         "Leave Endpoint blank to use standard AWS regional endpoints.",
	},
	{
		id:           "r2",
		label:        "Cloudflare R2",
		endpoint:     "https://<ACCOUNT_ID>.r2.cloudflarestorage.com",
		region:       "auto",
		usePathStyle: false,
		hint:         "Replace <ACCOUNT_ID> with your Cloudflare Account ID.",
	},
	{
		id:           "minio",
		label:        "MinIO (Self-Hosted)",
		endpoint:     "http://minio:9000",
		region:       "us-east-1",
		usePathStyle: true,
		hint:         "Path-style URLs are enabled by default for MinIO.",
	},
	{
		id:           "b2",
		label:        "Backblaze B2",
		endpoint:     "https://s3.us-west-004.backblazeb2.com",
		region:       "us-west-004",
		usePathStyle: false,
		hint:         "Match both Endpoint and Region to your B2 bucket region.",
	},
	{
		id:           "yandex",
		label:        "Yandex Cloud Object Storage",
		endpoint:     "https://storage.yandexcloud.net",
		region:       "ru-central1",
		usePathStyle: false,
		hint:         "Use a Yandex Cloud static access key pair with bucket read/write permissions.",
	},
	{
		id:           "selectel",
		label:        "Selectel Object Storage",
		endpoint:     "https://s3.ru-1.storage.selcloud.ru",
		region:       "ru-1",
		usePathStyle: false,
		hint:         "Adjust endpoint and region if your bucket is in another Selectel pool.",
	},
	{
		id:           "custom",
		label:        "Custom S3-Compatible",
		endpoint:     "",
		region:       "us-east-1",
		usePathStyle: false,
		hint:         "Configure any S3-compatible provider (DigitalOcean Spaces, Wasabi, Ceph, Scaleway, etc.).",
	},
}

func main() {
	loadEnv()

	for {
		action := ""
		form := huh.NewForm(
			huh.NewGroup(
				huh.NewSelect[string]().
					Title("0x40 Cloud v2 Management").
					Description("Use ↑/↓ and Enter to select.").
					Options(
						huh.NewOption("Status & Info", "status"),
						huh.NewOption("Configure Storage (Local / S3)", "storage"),
						huh.NewOption("Configure Domain & HTTPS", "domain"),
						huh.NewOption("Toggle Registration", "registration"),
						huh.NewOption("Generate / Rotate Secrets", "secrets"),
						huh.NewOption("Edit Quotas", "quotas"),
						huh.NewOption("Start / Stop Cloud", "toggle_cloud"),
						huh.NewOption("Exit", "exit"),
					).
					Value(&action),
			),
		).WithTheme(huh.ThemeCatppuccin())

		if err := form.Run(); err != nil {
			fmt.Println("Error:", err)
			os.Exit(1)
		}

		switch action {
		case "status":
			showStatus()
		case "storage":
			configureStorage()
		case "domain":
			configureDomain()
		case "registration":
			toggleRegistration()
		case "secrets":
			generateSecrets()
		case "quotas":
			editQuotas()
		case "toggle_cloud":
			toggleCloud()
		case "exit":
			fmt.Println("Bye!")
			os.Exit(0)
		}

		fmt.Println("\nPress Enter to return to menu...")
		fmt.Scanln()
	}
}

func workdirPath() string {
	if _, err := os.Stat("/app/workdir/docker-compose.yml"); err == nil {
		return "/app/workdir"
	}
	if _, err := os.Stat("/app/workdir/.env"); err == nil {
		return "/app/workdir"
	}
	return "."
}

func envFilePath() string {
	return filepath.Join(workdirPath(), ".env")
}

func loadEnv() {
	path := envFilePath()
	if err := godotenv.Overload(path); err != nil {
		fmt.Printf("Warning: .env not found at %s\n", path)
	}
}

func getEnvOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func containerStatus(containerName string) string {
	cmd := exec.Command("docker", "ps", "-a", "--filter", fmt.Sprintf("name=^/%s$", containerName), "--format", "{{.Status}}")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "UNKNOWN (docker error)"
	}
	status := strings.TrimSpace(string(out))
	if status == "" {
		return "STOPPED"
	}
	return status
}

func isCloudRunning() bool {
	cmd := exec.Command("docker", "ps", "--filter", "name=^/0x40-backend$", "--format", "{{.Status}}")
	out, _ := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)) != ""
}

func detectPublicIP() string {
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("https://api.ipify.org")
	if err != nil {
		return "localhost"
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	if err != nil {
		return "localhost"
	}
	ip := strings.TrimSpace(string(body))
	if ip == "" {
		return "localhost"
	}
	return ip
}

func isHTTPSDomain(domain string) bool {
	d := strings.TrimSpace(domain)
	return d != "" && d != ":80" && !strings.HasPrefix(d, ":")
}

func accessURL(domain, httpPort, httpsPort string) string {
	if isHTTPSDomain(domain) {
		if httpsPort != "" && httpsPort != "443" {
			return fmt.Sprintf("https://%s:%s", domain, httpsPort)
		}
		return fmt.Sprintf("https://%s", domain)
	}
	publicIP := detectPublicIP()
	if httpPort != "" && httpPort != "80" {
		return fmt.Sprintf("http://%s:%s", publicIP, httpPort)
	}
	return fmt.Sprintf("http://%s", publicIP)
}

func formatBytes(raw string, fallback int64) string {
	val, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || val <= 0 {
		val = fallback
	}
	const (
		KB = 1024.0
		MB = 1024.0 * KB
		GB = 1024.0 * MB
		TB = 1024.0 * GB
	)
	f := float64(val)
	switch {
	case f >= TB:
		return fmt.Sprintf("%.2f TB (%d bytes)", f/TB, val)
	case f >= GB:
		return fmt.Sprintf("%.2f GB (%d bytes)", f/GB, val)
	case f >= MB:
		return fmt.Sprintf("%.2f MB (%d bytes)", f/MB, val)
	default:
		return fmt.Sprintf("%d bytes", val)
	}
}

func showStatus() {
	loadEnv()

	domain := getEnvOr("DOMAIN", ":80")
	httpPort := getEnvOr("HTTP_PORT", "80")
	httpsPort := getEnvOr("HTTPS_PORT", "443")
	cookieSecure := getEnvOr("COOKIE_SECURE", "auto")
	allowedOrigins := getEnvOr("ALLOWED_ORIGINS", "http://localhost")
	storageBackend := strings.ToLower(getEnvOr("STORAGE_BACKEND", "local"))
	regDisabled := strings.ToLower(getEnvOr("DISABLE_REGISTRATION", "false"))
	diskLimit := os.Getenv("STORAGE_LIMIT_BYTES")
	maxUpload := os.Getenv("MAX_UPLOAD_SIZE")

	fmt.Println("\n=== CONTAINERS ===")
	for _, c := range managedContainers {
		fmt.Printf("  %-20s %s\n", c.label, containerStatus(c.name))
	}

	fmt.Println("\n=== DOMAIN & ACCESS ===")
	if isHTTPSDomain(domain) {
		fmt.Printf("  Mode:            Automatic HTTPS (Caddy 2)\n")
		fmt.Printf("  Domain:          %s\n", domain)
	} else {
		fmt.Printf("  Mode:            HTTP (IP / Port %s)\n", httpPort)
		fmt.Printf("  Domain:          %s\n", domain)
	}
	fmt.Printf("  Access URL:      %s\n", accessURL(domain, httpPort, httpsPort))
	fmt.Printf("  Ports:           HTTP=%s, HTTPS=%s\n", httpPort, httpsPort)
	fmt.Printf("  Cookie Secure:   %s\n", cookieSecure)
	fmt.Printf("  Allowed Origins: %s\n", allowedOrigins)

	fmt.Println("\n=== STORAGE BACKEND ===")
	if storageBackend == "s3" {
		endpoint := getEnvOr("S3_ENDPOINT", "(AWS default)")
		region := getEnvOr("S3_REGION", "us-east-1")
		bucket := getEnvOr("S3_BUCKET", "(not set)")
		pathStyle := getEnvOr("S3_USE_PATH_STYLE", "false")
		prefix := getEnvOr("S3_PREFIX", "(none)")
		fmt.Printf("  Backend:         s3 (AES-256-GCM encrypted before upload)\n")
		fmt.Printf("  Bucket:          %s\n", bucket)
		fmt.Printf("  Endpoint:        %s\n", endpoint)
		fmt.Printf("  Region:          %s\n", region)
		fmt.Printf("  Path-Style:      %s\n", pathStyle)
		fmt.Printf("  Prefix:          %s\n", prefix)
	} else {
		fmt.Printf("  Backend:         local (./backend/storage, AES-256-GCM encrypted)\n")
	}

	fmt.Println("\n=== REGISTRATION & QUOTAS ===")
	if regDisabled == "true" {
		fmt.Printf("  Registration:    Disabled (private instance)\n")
	} else {
		fmt.Printf("  Registration:    Enabled\n")
	}
	fmt.Printf("  Storage Limit:   %s\n", formatBytes(diskLimit, 10*1024*1024*1024))
	fmt.Printf("  Max Upload Size: %s\n", formatBytes(maxUpload, 5*1024*1024*1024))

	fmt.Println("\n=== SECRETS HEALTH ===")
	encKey := strings.TrimSpace(os.Getenv("ENCRYPTION_KEY"))
	jwtSecret := strings.TrimSpace(os.Getenv("JWT_SECRET"))
	dbPass := strings.TrimSpace(os.Getenv("DB_PASSWORD"))
	redisPass := strings.TrimSpace(os.Getenv("REDIS_PASSWORD"))

	if len(encKey) == 64 {
		fmt.Printf("  ENCRYPTION_KEY:  OK (64 hex chars / 256-bit, %s)\n", maskSecret(encKey))
	} else if decoded, err := base64.StdEncoding.DecodeString(encKey); err == nil && len(decoded) == 32 {
		fmt.Printf("  ENCRYPTION_KEY:  OK (32-byte base64 / 256-bit, %s)\n", maskSecret(encKey))
	} else {
		fmt.Printf("  ENCRYPTION_KEY:  WARNING — missing or not 256-bit!\n")
	}

	if len(jwtSecret) >= 32 {
		fmt.Printf("  JWT_SECRET:      OK (%s)\n", maskSecret(jwtSecret))
	} else {
		fmt.Printf("  JWT_SECRET:      WARNING — missing or shorter than 32 chars!\n")
	}

	if dbPass != "" && dbPass != "postgres" {
		fmt.Printf("  DB_PASSWORD:     OK (configured)\n")
	} else {
		fmt.Printf("  DB_PASSWORD:     WARNING — missing or default!\n")
	}

	if redisPass != "" {
		fmt.Printf("  REDIS_PASSWORD:  OK (configured)\n")
	} else {
		fmt.Printf("  REDIS_PASSWORD:  WARNING — missing!\n")
	}
}

func configureStorage() {
	loadEnv()

	currentBackend := strings.ToLower(getEnvOr("STORAGE_BACKEND", "local"))
	fmt.Printf("\nCurrent Storage Backend: %s\n", currentBackend)
	if currentBackend == "s3" {
		fmt.Printf("  Bucket:   %s\n", getEnvOr("S3_BUCKET", "(not set)"))
		fmt.Printf("  Endpoint: %s\n", getEnvOr("S3_ENDPOINT", "(AWS default)"))
		fmt.Printf("  Region:   %s\n", getEnvOr("S3_REGION", "us-east-1"))
	}
	fmt.Println()

	choice := ""
	opts := []huh.Option[string]{
		huh.NewOption("Local Disk (./backend/storage)", "local"),
	}
	for _, p := range s3Presets {
		opts = append(opts, huh.NewOption("S3 — "+p.label, p.id))
	}
	opts = append(opts, huh.NewOption("Cancel", "cancel"))

	err := huh.NewForm(
		huh.NewGroup(
			huh.NewSelect[string]().
				Title("Select Storage Backend / Provider Preset").
				Description("All files are encrypted with per-file AES-256-GCM before storage.").
				Options(opts...).
				Value(&choice),
		),
	).WithTheme(huh.ThemeCatppuccin()).Run()
	if err != nil || choice == "" || choice == "cancel" {
		fmt.Println("Cancelled. No changes made.")
		return
	}

	if choice == "local" {
		updateEnv("STORAGE_BACKEND", "local")
		fmt.Println("✓ Switched STORAGE_BACKEND to local disk.")
		fmt.Println("🔄 Restarting containers to apply changes...")
		restartContainer()
		return
	}

	var preset s3Preset
	for _, p := range s3Presets {
		if p.id == choice {
			preset = p
			break
		}
	}

	endpoint := preset.endpoint
	region := preset.region
	usePathStyle := preset.usePathStyle
	if preset.id == "custom" {
		endpoint = os.Getenv("S3_ENDPOINT")
		region = getEnvOr("S3_REGION", "us-east-1")
		usePathStyle = strings.EqualFold(os.Getenv("S3_USE_PATH_STYLE"), "true")
	}

	bucket := os.Getenv("S3_BUCKET")
	accessKey := os.Getenv("S3_ACCESS_KEY")
	existingSecret := os.Getenv("S3_SECRET_KEY")
	secretKey := ""
	prefix := os.Getenv("S3_PREFIX")

	fmt.Printf("\nPreset: %s\n", preset.label)
	fmt.Printf("Tip: %s\n\n", preset.hint)

	secretDesc := "Required S3 Secret Access Key"
	if existingSecret != "" {
		secretDesc = fmt.Sprintf("Leave empty to keep existing secret (%s)", maskSecret(existingSecret))
	}

	form := huh.NewForm(
		huh.NewGroup(
			huh.NewInput().
				Title("S3 Endpoint URL").
				Description("Leave blank for standard AWS S3; include https:// for R2, MinIO, B2, Yandex, Selectel.").
				Value(&endpoint),
			huh.NewInput().
				Title("S3 Region").
				Description("e.g. us-east-1, auto (R2), ru-central1 (Yandex), ru-1 (Selectel)").
				Value(&region).
				Validate(func(s string) error {
					if strings.TrimSpace(s) == "" {
						return errors.New("region is required")
					}
					return nil
				}),
			huh.NewInput().
				Title("S3 Bucket Name").
				Description("Target bucket (must already exist)").
				Value(&bucket).
				Validate(func(s string) error {
					if strings.TrimSpace(s) == "" {
						return errors.New("bucket name is required")
					}
					return nil
				}),
			huh.NewInput().
				Title("S3 Access Key ID").
				Value(&accessKey).
				Validate(func(s string) error {
					if strings.TrimSpace(s) == "" {
						return errors.New("access key is required")
					}
					return nil
				}),
			huh.NewInput().
				Title("S3 Secret Access Key").
				Description(secretDesc).
				Password(true).
				Value(&secretKey).
				Validate(func(s string) error {
					if strings.TrimSpace(s) == "" && existingSecret == "" {
						return errors.New("secret key is required")
					}
					return nil
				}),
			huh.NewConfirm().
				Title("Use Path-Style URLs (S3_USE_PATH_STYLE)?").
				Description("Enable for MinIO and self-hosted S3 endpoints; disable for AWS/R2/Yandex/Selectel/B2.").
				Affirmative("Yes (true)").
				Negative("No (false)").
				Value(&usePathStyle),
			huh.NewInput().
				Title("Optional Key Prefix (S3_PREFIX)").
				Description("Optional folder prefix inside the bucket (e.g. 0x40-cloud). Leave empty for bucket root.").
				Value(&prefix),
		),
	).WithTheme(huh.ThemeCatppuccin())

	if err := form.Run(); err != nil {
		fmt.Println("Cancelled:", err)
		return
	}

	finalSecret := strings.TrimSpace(secretKey)

	updateEnv("STORAGE_BACKEND", "s3")
	updateEnv("S3_ENDPOINT", strings.TrimSpace(endpoint))
	updateEnv("S3_REGION", strings.TrimSpace(region))
	updateEnv("S3_BUCKET", strings.TrimSpace(bucket))
	updateEnv("S3_ACCESS_KEY", strings.TrimSpace(accessKey))
	if finalSecret != "" {
		updateEnv("S3_SECRET_KEY", finalSecret)
	}
	updateEnv("S3_USE_PATH_STYLE", strconv.FormatBool(usePathStyle))
	updateEnv("S3_PREFIX", strings.Trim(strings.TrimSpace(prefix), "/"))

	fmt.Printf("\n✓ S3 storage configured (%s, bucket: %s).\n", preset.label, strings.TrimSpace(bucket))
	fmt.Println("🔄 Restarting containers to apply changes...")
	restartContainer()
}

func configureDomain() {
	loadEnv()

	currentDomain := getEnvOr("DOMAIN", ":80")
	currentHTTPPort := getEnvOr("HTTP_PORT", "80")
	currentHTTPSPort := getEnvOr("HTTPS_PORT", "443")

	domainInput := currentDomain
	if domainInput == ":80" {
		domainInput = ""
	}
	httpPortInput := currentHTTPPort
	httpsPortInput := currentHTTPSPort

	fmt.Println("\n=== Configure Domain & Automatic HTTPS (Caddy 2) ===")
	fmt.Printf("Current DOMAIN:          %s\n", currentDomain)
	fmt.Printf("Current ALLOWED_ORIGINS: %s\n", getEnvOr("ALLOWED_ORIGINS", "http://localhost"))
	fmt.Println()

	validatePort := func(s string) error {
		p, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil || p < 1 || p > 65535 {
			return errors.New("enter a valid port number (1-65535)")
		}
		return nil
	}

	form := huh.NewForm(
		huh.NewGroup(
			huh.NewInput().
				Title("Domain Name").
				Description("Enter your domain (e.g. cloud.example.com) for automatic Let's Encrypt HTTPS, or leave blank for HTTP mode (:80).").
				Value(&domainInput),
			huh.NewInput().
				Title("HTTP Port").
				Description("Host port mapped to Caddy port 80 (must be 80 for Let's Encrypt HTTP-01 challenge).").
				Value(&httpPortInput).
				Validate(validatePort),
			huh.NewInput().
				Title("HTTPS Port").
				Description("Host port mapped to Caddy port 443 (default: 443).").
				Value(&httpsPortInput).
				Validate(validatePort),
		),
	).WithTheme(huh.ThemeCatppuccin())

	if err := form.Run(); err != nil {
		fmt.Println("Cancelled:", err)
		return
	}

	cleanDomain := strings.TrimSpace(domainInput)
	cleanDomain = strings.TrimPrefix(cleanDomain, "https://")
	cleanDomain = strings.TrimPrefix(cleanDomain, "http://")
	cleanDomain = strings.TrimSuffix(cleanDomain, "/")

	httpPort := strings.TrimSpace(httpPortInput)
	httpsPort := strings.TrimSpace(httpsPortInput)

	var finalDomain string
	var allowedOrigins string

	if cleanDomain != "" && cleanDomain != ":80" {
		finalDomain = cleanDomain
		if httpsPort != "443" {
			allowedOrigins = fmt.Sprintf("https://%s:%s", cleanDomain, httpsPort)
		} else {
			allowedOrigins = fmt.Sprintf("https://%s", cleanDomain)
		}
	} else {
		finalDomain = ":80"
		publicIP := detectPublicIP()
		origins := []string{}
		addOrigin := func(host string) {
			if httpPort != "80" {
				origins = append(origins, fmt.Sprintf("http://%s:%s", host, httpPort))
			} else {
				origins = append(origins, fmt.Sprintf("http://%s", host))
			}
		}
		addOrigin("localhost")
		addOrigin("127.0.0.1")
		if publicIP != "localhost" && publicIP != "127.0.0.1" {
			addOrigin(publicIP)
		}
		allowedOrigins = strings.Join(origins, ",")
	}

	updateEnv("DOMAIN", finalDomain)
	updateEnv("HTTP_PORT", httpPort)
	updateEnv("HTTPS_PORT", httpsPort)
	updateEnv("COOKIE_SECURE", "auto")
	updateEnv("ALLOWED_ORIGINS", allowedOrigins)

	fmt.Printf("\n✓ Updated DOMAIN=%s\n", finalDomain)
	fmt.Printf("✓ Updated ALLOWED_ORIGINS=%s\n", allowedOrigins)
	fmt.Printf("✓ Access URL: %s\n", accessURL(finalDomain, httpPort, httpsPort))
	fmt.Println("🔄 Restarting Caddy and Backend to apply changes...")
	restartServices("backend", "caddy")
}

func toggleRegistration() {
	loadEnv()
	current := strings.ToLower(getEnvOr("DISABLE_REGISTRATION", "false"))
	newVal := "true"
	if current == "true" {
		newVal = "false"
	}
	updateEnv("DISABLE_REGISTRATION", newVal)
	fmt.Printf("DISABLE_REGISTRATION set to %s. Restarting backend...\n", newVal)
	restartServices("backend")
}

func generateSecrets() {
	loadEnv()

	currentJWT := os.Getenv("JWT_SECRET")
	currentEnc := strings.TrimSpace(os.Getenv("ENCRYPTION_KEY"))

	fmt.Println("\n=== Secret Rotation ===")
	if currentJWT != "" {
		fmt.Printf("  Current JWT_SECRET:     %s\n", maskSecret(currentJWT))
	}
	if currentEnc != "" {
		fmt.Printf("  Current ENCRYPTION_KEY: %s (%d chars)\n", maskSecret(currentEnc), len(currentEnc))
	}
	fmt.Println()

	mode := ""
	err := huh.NewForm(
		huh.NewGroup(
			huh.NewSelect[string]().
				Title("Which secrets do you want to rotate?").
				Description("ENCRYPTION_KEY rotation preserves the old key in ENCRYPTION_KEY_PREVIOUS for zero-downtime O(1) KEK re-wrap.").
				Options(
					huh.NewOption("JWT Secret only (logs out active sessions, keeps all files untouched)", "jwt_only"),
					huh.NewOption("ENCRYPTION_KEY only (zero-downtime O(1) KEK re-wrap via ENCRYPTION_KEY_PREVIOUS)", "enc_only"),
					huh.NewOption("ALL Secrets: JWT + ENCRYPTION_KEY (zero-downtime O(1) KEK re-wrap)", "all"),
					huh.NewOption("Cancel", "cancel"),
				).
				Value(&mode),
		),
	).WithTheme(huh.ThemeCatppuccin()).Run()
	if err != nil || mode == "" || mode == "cancel" {
		fmt.Println("Cancelled. No changes made.")
		return
	}

	if mode == "jwt_only" {
		fmt.Println("\n⚠️  Rotating JWT_SECRET will invalidate all active user sessions (users must log in again).")
		fmt.Println("   Your encrypted files will NOT be affected.")
		confirm := false
		_ = huh.NewForm(
			huh.NewGroup(
				huh.NewConfirm().
					Title("Rotate JWT_SECRET now?").
					Affirmative("Yes, rotate JWT").
					Negative("Cancel").
					Value(&confirm),
			),
		).WithTheme(huh.ThemeCatppuccin()).Run()

		if !confirm {
			fmt.Println("Cancelled. No changes made.")
			return
		}

		newJWT, err := generateJWTSecret()
		if err != nil {
			fmt.Printf("❌ Error generating JWT secret: %v\n", err)
			return
		}
		updateEnv("JWT_SECRET", newJWT)
		fmt.Printf("\n✅ New JWT_SECRET generated: %s\n", maskSecret(newJWT))
		fmt.Println("💾 Saved to .env (chmod 600)")
		fmt.Println("🔄 Restarting backend...")
		restartServices("backend")
		fmt.Println("✓ Done! All users will need to log in again.")
		return
	}

	rotateJWT := mode == "all"
	fmt.Println("\nℹ️  Zero-Downtime O(1) Master Key Rotation:")
	if currentEnc != "" {
		fmt.Println("   • Your existing ENCRYPTION_KEY will be preserved in ENCRYPTION_KEY_PREVIOUS.")
		fmt.Println("   • On startup, the backend will re-wrap storage KEKs, TOTP secrets, PAT peppers, and backup codes in O(1) without re-uploading S3 objects.")
		fmt.Println("   • After verifying healthy startup, back up .env and clear ENCRYPTION_KEY_PREVIOUS.")
	} else {
		fmt.Println("   • A fresh 256-bit ENCRYPTION_KEY (64 hex chars) will be generated.")
	}
	if rotateJWT {
		fmt.Println("   • Rotating JWT_SECRET will also invalidate all active user sessions.")
	}
	fmt.Println()

	confirmTitle := "Rotate ENCRYPTION_KEY now (preserving ENCRYPTION_KEY_PREVIOUS)?"
	confirmYes := "Yes, rotate ENCRYPTION_KEY"
	if rotateJWT {
		confirmTitle = "Rotate BOTH JWT_SECRET and ENCRYPTION_KEY now (preserving ENCRYPTION_KEY_PREVIOUS)?"
		confirmYes = "Yes, rotate ALL secrets"
	}

	confirm := false
	_ = huh.NewForm(
		huh.NewGroup(
			huh.NewConfirm().
				Title(confirmTitle).
				Affirmative(confirmYes).
				Negative("No, cancel").
				Value(&confirm),
		),
	).WithTheme(huh.ThemeCatppuccin()).Run()

	if !confirm {
		fmt.Println("Cancelled. No changes made.")
		return
	}

	var newJWT string
	if rotateJWT {
		newJWT, err = generateJWTSecret()
		if err != nil {
			fmt.Printf("❌ Error generating JWT secret: %v\n", err)
			return
		}
	}
	newEnc, err := generateEncryptionKey()
	if err != nil {
		fmt.Printf("❌ Error generating encryption key: %v\n", err)
		return
	}

	envPath := envFilePath()
	if rotateJWT {
		if err := updateEnvFile(envPath, "JWT_SECRET", newJWT); err != nil {
			fmt.Printf("❌ Failed to update JWT_SECRET in %s: %v\n", envPath, err)
			return
		}
		_ = os.Setenv("JWT_SECRET", newJWT)
	}
	if err := rotateEncryptionKeyInEnv(envPath, currentEnc, newEnc); err != nil {
		fmt.Printf("❌ Failed to rotate ENCRYPTION_KEY in %s: %v\n", envPath, err)
		return
	}
	if currentEnc != "" {
		_ = os.Setenv("ENCRYPTION_KEY_PREVIOUS", currentEnc)
	}
	_ = os.Setenv("ENCRYPTION_KEY", newEnc)

	fmt.Println("\n✅ Secrets rotated:")
	if rotateJWT {
		fmt.Printf("   JWT_SECRET:              %s (48 random bytes, base64)\n", maskSecret(newJWT))
	}
	fmt.Printf("   ENCRYPTION_KEY:          %s (64 hex chars, true 256-bit)\n", maskSecret(newEnc))
	if currentEnc != "" {
		fmt.Printf("   ENCRYPTION_KEY_PREVIOUS: %s (preserved for O(1) KEK re-wrap)\n", maskSecret(currentEnc))
	}
	fmt.Println("💾 Secrets saved atomically to .env (chmod 600)")
	fmt.Println("🔄 Restarting backend to apply O(1) KEK re-wrap...")
	restartServices("backend")
	fmt.Println("✓ Done! Verify healthy startup, back up .env securely, then clear ENCRYPTION_KEY_PREVIOUS.")
}

func generateJWTSecret() (string, error) {
	b := make([]byte, 48)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// generateEncryptionKey returns a true 256-bit key (32 random bytes encoded as 64 hex chars).
func generateEncryptionKey() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func maskSecret(secret string) string {
	if len(secret) <= 8 {
		return "****"
	}
	return secret[:4] + "..." + secret[len(secret)-4:]
}

func editQuotas() {
	loadEnv()

	var storageLimit string
	var maxUpload string

	currentStorage := getEnvOr("STORAGE_LIMIT_BYTES", "10737418240")
	currentUpload := getEnvOr("MAX_UPLOAD_SIZE", "5368709120")

	validateOptionalBytes := func(s string) error {
		s = strings.TrimSpace(s)
		if s == "" {
			return nil
		}
		v, err := strconv.ParseInt(s, 10, 64)
		if err != nil || v <= 0 {
			return errors.New("enter a positive integer in bytes (or leave empty to keep)")
		}
		return nil
	}

	err := huh.NewForm(
		huh.NewGroup(
			huh.NewInput().
				Title("Default Per-User Storage Limit (bytes)").
				Description(fmt.Sprintf("Current: %s (10GB = 10737418240; leave empty to keep)", formatBytes(currentStorage, 10737418240))).
				Value(&storageLimit).
				Validate(validateOptionalBytes),
			huh.NewInput().
				Title("Max Single-File Upload Size (bytes)").
				Description(fmt.Sprintf("Current: %s (5GB = 5368709120; leave empty to keep)", formatBytes(currentUpload, 5368709120))).
				Value(&maxUpload).
				Validate(validateOptionalBytes),
		),
	).WithTheme(huh.ThemeCatppuccin()).Run()
	if err != nil {
		fmt.Println("Cancelled:", err)
		return
	}

	storageLimit = strings.TrimSpace(storageLimit)
	maxUpload = strings.TrimSpace(maxUpload)

	if storageLimit != "" {
		updateEnv("STORAGE_LIMIT_BYTES", storageLimit)
	}
	if maxUpload != "" {
		updateEnv("MAX_UPLOAD_SIZE", maxUpload)
	}

	if storageLimit != "" || maxUpload != "" {
		fmt.Println("✓ Quotas updated. Restarting backend...")
		restartServices("backend")
	} else {
		fmt.Println("No changes made.")
	}
}

func toggleCloud() {
	loadEnv()
	dir := workdirPath()

	if isCloudRunning() {
		fmt.Println("Stopping 0x40 Cloud services...")
		runCompose(dir, "down")
		fmt.Println("✓ Cloud stopped.")
		return
	}

	fmt.Println("Pulling latest images (if available)...")
	_ = runCompose(dir, "pull", "--ignore-pull-failures")

	fmt.Println("Starting 0x40 Cloud services...")
	if err := runCompose(dir, "up", "-d", "--remove-orphans"); err != nil {
		fmt.Printf("❌ Error starting cloud: %v\n", err)
		return
	}

	domain := getEnvOr("DOMAIN", ":80")
	httpPort := getEnvOr("HTTP_PORT", "80")
	httpsPort := getEnvOr("HTTPS_PORT", "443")
	fmt.Println("\n✓ 0x40 Cloud started successfully!")
	fmt.Printf("  Access URL: %s\n", accessURL(domain, httpPort, httpsPort))
}

func escapeComposeEnvValue(value string) string {
	cleaned := strings.ReplaceAll(value, "\r", "")
	cleaned = strings.ReplaceAll(cleaned, "\n", "")
	return strings.ReplaceAll(cleaned, "$", "$$")
}

func updateEnv(key, value string) {
	_ = os.Setenv(key, value)
	envPath := envFilePath()
	if err := updateEnvFile(envPath, key, value); err != nil {
		fmt.Printf("❌ Failed to write %s: %v\n", envPath, err)
	}
}

func rotateEncryptionKeyInEnv(envPath, currentEnc, newEnc string) error {
	if trimmedOld := strings.TrimSpace(currentEnc); trimmedOld != "" {
		if err := updateEnvFile(envPath, "ENCRYPTION_KEY_PREVIOUS", trimmedOld); err != nil {
			return err
		}
	}
	return updateEnvFile(envPath, "ENCRYPTION_KEY", strings.TrimSpace(newEnc))
}

// updateEnvFile atomically updates or appends key=value in envPath using a same-directory
// temporary file (chmod 0600, Sync, Close, os.Rename) and escapes literal '$' as '$$' for
// Docker Compose .env interpolation safety.
func updateEnvFile(envPath, key, value string) error {
	escaped := escapeComposeEnvValue(value)

	var newLines []string
	content, err := os.ReadFile(envPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		newLines = []string{fmt.Sprintf("%s=%s", key, escaped)}
	} else {
		trimmed := strings.TrimRight(string(content), "\r\n")
		var rawLines []string
		if trimmed != "" {
			rawLines = strings.Split(trimmed, "\n")
		}
		found := false
		newLines = make([]string, 0, len(rawLines)+1)
		for _, line := range rawLines {
			if strings.HasPrefix(line, key+"=") {
				newLines = append(newLines, fmt.Sprintf("%s=%s", key, escaped))
				found = true
			} else {
				newLines = append(newLines, line)
			}
		}
		if !found {
			newLines = append(newLines, fmt.Sprintf("%s=%s", key, escaped))
		}
	}

	dir := filepath.Dir(envPath)
	tmp, err := os.CreateTemp(dir, ".env.*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		if tmp != nil {
			_ = tmp.Close()
			tmp = nil
		}
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
			tmpPath = ""
		}
	}

	if err := os.Chmod(tmpPath, 0o600); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write([]byte(strings.Join(newLines, "\n") + "\n")); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		tmp = nil
		cleanup()
		return err
	}
	tmp = nil
	if err := os.Rename(tmpPath, envPath); err != nil {
		cleanup()
		return err
	}
	tmpPath = ""
	return nil
}

func runCompose(dir string, args ...string) error {
	fullArgs := append([]string{"compose"}, args...)
	cmd := exec.Command("docker", fullArgs...)
	cmd.Dir = dir
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func restartServices(services ...string) {
	dir := workdirPath()
	if !isCloudRunning() {
		fmt.Println("Cloud is currently stopped. Configuration saved and will apply on next start.")
		return
	}
	args := append([]string{"up", "-d", "--force-recreate", "--no-deps"}, services...)
	if err := runCompose(dir, args...); err != nil {
		fmt.Printf("⚠️  Partial restart failed (%v), performing full restart...\n", err)
		restartContainer()
	}
}

func restartContainer() {
	dir := workdirPath()
	fmt.Println("Recreating containers with updated configuration...")
	if err := runCompose(dir, "up", "-d", "--force-recreate", "--remove-orphans"); err != nil {
		fmt.Println("Standard recreate failed; performing clean down & up...")
		_ = runCompose(dir, "down", "--remove-orphans")
		_ = runCompose(dir, "up", "-d")
	}
}
