package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/huh"
)

// Version is injected at build time via:
// go build -ldflags "-X main.Version=2.13.1" .
var Version = "2.13.1"

const (
	composeProjectName = "0x40-cloud"
	aioContainerName   = "0x40-cloud"
	aioComposeFile     = "docker-compose.aio.yml"

	maxEnvFileBytes int64 = 1 << 20 // 1 MiB safety cap for .env reads

	dockerStatusTimeout  = 30 * time.Second
	composeActionTimeout = 2 * time.Minute
	composePullTimeout   = 5 * time.Minute

	// dbOverriddenSettingsNotice explains which .env values act only as first-boot
	// defaults once PostgreSQL system_settings is initialized.
	dbOverriddenSettingsNotice = "PostgreSQL system_settings overrides .env defaults after first boot for MAX_UPLOAD_SIZE, TRASH_RETENTION_DAYS, MAX_VERSIONS_PER_FILE, DISABLE_REGISTRATION, and DEFAULT_STORAGE_LIMIT (STORAGE_LIMIT_BYTES). Manage live values in Admin → Overview & Users → Cloud Settings."
)

var offlineMode bool

func isTruthyEnv(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func isIPLookupSkipped() bool {
	return offlineMode || isTruthyEnv(os.Getenv("SKIP_IP_LOOKUP"))
}

const maxValidPOSIXID = 2147483647

func parseHostOwnerID(raw string) (int, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "0") {
		return 0, false
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 1 || v > maxValidPOSIXID {
		return 0, false
	}
	return v, true
}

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

var containerInspectNamesFn = defaultInspectAllContainerNames

func defaultInspectAllContainerNames() string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", "ps", "-a", "--format", "{{.Names}}")
	cmd.Env = cleanComposeEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return ""
	}
	return string(out)
}

func hasExactContainerName(namesOutput, target string) bool {
	for _, line := range strings.Split(namesOutput, "\n") {
		if strings.TrimSpace(line) == target {
			return true
		}
	}
	return false
}

func isAIOModeFromNames(dir, namesOutput string) bool {
	switch strings.ToLower(strings.TrimSpace(getEnv("OX40_DEPLOY_MODE"))) {
	case "aio":
		return true
	case "compose", "multi", "standard":
		return false
	}

	stdExists := false
	aioExists := false
	if strings.TrimSpace(dir) != "" {
		if fi, err := os.Stat(filepath.Join(dir, "docker-compose.yml")); err == nil && !fi.IsDir() {
			stdExists = true
		}
		if fi, err := os.Stat(filepath.Join(dir, aioComposeFile)); err == nil && !fi.IsDir() {
			aioExists = true
		}
	}
	if aioExists && !stdExists {
		return true
	}
	if hasExactContainerName(namesOutput, aioContainerName) {
		for _, spec := range managedContainers {
			if hasExactContainerName(namesOutput, spec.name) {
				return false
			}
		}
		return true
	}
	return false
}

func isAIOMode(dir string) bool {
	switch strings.ToLower(strings.TrimSpace(getEnv("OX40_DEPLOY_MODE"))) {
	case "aio":
		return true
	case "compose", "multi", "standard":
		return false
	}
	if strings.TrimSpace(dir) != "" {
		_, stdErr := os.Stat(filepath.Join(dir, "docker-compose.yml"))
		_, aioErr := os.Stat(filepath.Join(dir, aioComposeFile))
		if aioErr == nil && stdErr != nil {
			return true
		}
	}
	return isAIOModeFromNames(dir, containerInspectNamesFn())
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

// envValues holds the parsed .env key/value pairs strictly in memory without mutating
// os.Environ(), so child `docker compose` processes always read .env as the single
// source of truth with Docker Compose's own $$ unescaping semantics (SEC-20).
var envValues = map[string]string{}

var rfc1123HostnameRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$`)

func runEnvWriteSelfTest(envPath string) error {
	if err := updateEnvFile(envPath, "OX40_SELF_TEST", "ok"); err != nil {
		return err
	}
	info, err := os.Lstat(envPath)
	if err != nil {
		return fmt.Errorf("stat written env file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("expected regular file at %s", envPath)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		return fmt.Errorf("expected 0600 permissions on %s, got %04o", envPath, perm)
	}
	return nil
}

func main() {
	for i := 1; i < len(os.Args); i++ {
		switch os.Args[i] {
		case "--version", "-v", "version":
			fmt.Printf("0x40-cloud-management %s\n", Version)
			return
		case "--offline":
			offlineMode = true
		case "--test-env-write":
			if i+1 >= len(os.Args) || strings.TrimSpace(os.Args[i+1]) == "" {
				fmt.Fprintln(os.Stderr, "Error: --test-env-write requires a target .env file path")
				os.Exit(2)
			}
			target := os.Args[i+1]
			if err := runEnvWriteSelfTest(target); err != nil {
				fmt.Fprintf(os.Stderr, "Error: env write self-test failed: %v\n", err)
				os.Exit(1)
			}
			fmt.Printf("OK: atomic 0600 env write verified for %s\n", target)
			return
		}
	}

	loadEnv()

	for {
		action := ""
		form := huh.NewForm(
			huh.NewGroup(
				huh.NewSelect[string]().
					Title(fmt.Sprintf("0x40 Cloud v%s Management", Version)).
					Description("Use ↑/↓ and Enter to select. Live Cloud Settings live in Admin → Overview & Users → Cloud Settings.").
					Options(
						huh.NewOption("Status & Info", "status"),
						huh.NewOption("Configure Storage (Local / S3)", "storage"),
						huh.NewOption("Configure Domain & HTTPS", "domain"),
						huh.NewOption("Toggle Registration (.env first-boot default; live: Admin → Overview & Users → Cloud Settings)", "registration"),
						huh.NewOption("Generate / Rotate Secrets", "secrets"),
						huh.NewOption("Edit Quotas (.env first-boot defaults; live: Admin → Overview & Users → Cloud Settings)", "quotas"),
						huh.NewOption("Start / Stop Cloud", "toggle_cloud"),
						huh.NewOption("Pull Latest Images", "pull_images"),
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
		case "pull_images":
			pullImages()
		case "exit":
			fmt.Println("Bye!")
			os.Exit(0)
		}

		fmt.Println("\nPress Enter to return to menu...")
		fmt.Scanln()
	}
}

func resolveWorkdirPath(envDir string, statFn func(string) (os.FileInfo, error), getwdFn func() (string, error)) string {
	if trimmed := strings.TrimSpace(envDir); trimmed != "" {
		return filepath.Clean(trimmed)
	}
	if statFn != nil {
		if _, err := statFn("/app/workdir/docker-compose.yml"); err == nil {
			return "/app/workdir"
		}
		if _, err := statFn("/app/workdir/.env"); err == nil {
			return "/app/workdir"
		}
	}
	if getwdFn != nil {
		if wd, err := getwdFn(); err == nil && strings.TrimSpace(wd) != "" {
			return filepath.Clean(wd)
		}
	}
	return "."
}

func workdirPath() string {
	return resolveWorkdirPath(os.Getenv("OX40_WORKDIR"), os.Stat, os.Getwd)
}

func envFilePath() string {
	return filepath.Join(workdirPath(), ".env")
}

// loadEnv parses the .env file into the in-memory envValues map without ever mutating
// the process environment (SEC-20).
func loadEnv() {
	path := envFilePath()
	parsed, err := parseEnvFile(path)
	if err != nil {
		envValues = map[string]string{}
		fmt.Printf("Warning: could not load .env at %s: %v\n", path, err)
		return
	}
	envValues = parsed
}

func getEnv(key string) string {
	return envValues[key]
}

func getEnvOr(key, fallback string) string {
	if v := strings.TrimSpace(envValues[key]); v != "" {
		return v
	}
	return fallback
}

// readRegularEnvBytes verifies via os.Lstat that path is a regular file (never a symlink)
// and reads at most maxEnvFileBytes bytes.
func readRegularEnvBytes(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing to read symlink env file %s", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing to read non-regular env file %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxEnvFileBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxEnvFileBytes {
		return nil, fmt.Errorf("env file %s exceeds safety limit of %d bytes", path, maxEnvFileBytes)
	}
	return raw, nil
}

// parseEnvFile reads a Docker Compose .env file into a standalone map without
// modifying os.Environ() or expanding $VAR references (SEC-20).
func parseEnvFile(path string) (map[string]string, error) {
	raw, err := readRegularEnvBytes(path)
	if err != nil {
		return nil, err
	}
	return parseEnvContent(string(raw)), nil
}

// parseEnvContent implements Docker Compose-faithful .env parsing:
//   - Single-quoted values ('...') are strictly literal (no escape processing or $$ unescaping).
//   - Double-quoted values ("...") process \", \\, \n, \r, \t, \$ escapes and unescape $$ -> $.
//   - Unquoted values strip inline comments preceded by horizontal whitespace ( #...) and unescape $$ -> $.
//   - Never expands $VAR references against os.Environ().
func parseEnvContent(content string) map[string]string {
	result := make(map[string]string)
	lines := strings.Split(content, "\n")
	for _, line := range lines {
		line = strings.TrimSuffix(line, "\r")
		trimmed := strings.TrimLeft(line, " \t")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "export ") || strings.HasPrefix(trimmed, "export\t") {
			trimmed = strings.TrimLeft(trimmed[len("export"):], " \t")
		}
		eqIdx := strings.IndexByte(trimmed, '=')
		if eqIdx <= 0 {
			continue
		}
		key := strings.TrimSpace(trimmed[:eqIdx])
		if key == "" {
			continue
		}
		rawVal := trimmed[eqIdx+1:]
		result[key] = parseComposeEnvValue(rawVal)
	}
	return result
}

func parseComposeEnvValue(raw string) string {
	lead := strings.TrimLeft(raw, " \t")
	if len(lead) >= 2 && lead[0] == '\'' {
		if end := strings.IndexByte(lead[1:], '\''); end >= 0 {
			// Single-quoted values in Docker Compose .env are completely literal.
			return lead[1 : 1+end]
		}
	}
	if len(lead) >= 2 && lead[0] == '"' {
		var b strings.Builder
		b.Grow(len(lead))
		closed := false
		for i := 1; i < len(lead); i++ {
			c := lead[i]
			if c == '\\' && i+1 < len(lead) {
				next := lead[i+1]
				switch next {
				case '"', '\\', '$':
					b.WriteByte(next)
				case 'n':
					b.WriteByte('\n')
				case 'r':
					b.WriteByte('\r')
				case 't':
					b.WriteByte('\t')
				default:
					b.WriteByte('\\')
					b.WriteByte(next)
				}
				i++
				continue
			}
			if c == '"' {
				closed = true
				break
			}
			if c == '$' && i+1 < len(lead) && lead[i+1] == '$' {
				b.WriteByte('$')
				i++
				continue
			}
			b.WriteByte(c)
		}
		if closed {
			return b.String()
		}
	}

	// Unquoted value: strip inline comment preceded by horizontal whitespace.
	val := stripUnquotedInlineComment(raw)
	val = strings.TrimSpace(val)
	return unescapeComposeDollars(val)
}

func stripUnquotedInlineComment(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == '#' && i > 0 && (s[i-1] == ' ' || s[i-1] == '\t') {
			return s[:i]
		}
	}
	return s
}

func unescapeComposeDollars(s string) string {
	if !strings.Contains(s, "$$") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '$' && i+1 < len(s) && s[i+1] == '$' {
			b.WriteByte('$')
			i++
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// escapeComposeEnvValue formats value safely for a Docker Compose .env file:
// strips CR/LF to prevent line injection, escapes literal '$' as '$$', and wraps
// values containing quotes, '#', backslashes, or whitespace in double quotes so
// Docker Compose and parseEnvFile both round-trip them identically (SEC-20).
func escapeComposeEnvValue(value string) string {
	cleaned := strings.ReplaceAll(value, "\r", "")
	cleaned = strings.ReplaceAll(cleaned, "\n", "")

	needsQuote := strings.ContainsAny(cleaned, " \t#\"'\\")
	if !needsQuote {
		return strings.ReplaceAll(cleaned, "$", "$$")
	}

	var b strings.Builder
	b.Grow(len(cleaned) + 8)
	b.WriteByte('"')
	for i := 0; i < len(cleaned); i++ {
		switch cleaned[i] {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '$':
			b.WriteString("$$")
		default:
			b.WriteByte(cleaned[i])
		}
	}
	b.WriteByte('"')
	return b.String()
}

// cleanComposeEnv returns a minimal environment for `docker` / `docker compose`
// subprocesses so no application secrets from the TUI process can shadow .env (SEC-20),
// while preserving standard HTTP/HTTPS proxy variables for corporate/proxied deployments.
func cleanComposeEnv() []string {
	allow := []string{
		"PATH",
		"HOME",
		"DOCKER_HOST",
		"DOCKER_CONFIG",
		"DOCKER_CERT_PATH",
		"DOCKER_TLS_VERIFY",
		"HTTP_PROXY",
		"HTTPS_PROXY",
		"NO_PROXY",
		"http_proxy",
		"https_proxy",
		"no_proxy",
		"TERM",
		"USER",
	}
	env := make([]string, 0, len(allow))
	hasPath := false
	for _, k := range allow {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
			if k == "PATH" {
				hasPath = true
			}
		}
	}
	if !hasPath {
		env = append(env, "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	}
	return env
}

func containerStatus(containerName string) string {
	ctx, cancel := context.WithTimeout(context.Background(), dockerStatusTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", "ps", "-a", "--filter", fmt.Sprintf("name=^/%s$", containerName), "--format", "{{.Status}}")
	cmd.Env = cleanComposeEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return "UNKNOWN (docker timeout)"
		}
		return "UNKNOWN (docker error)"
	}
	status := strings.TrimSpace(string(out))
	if status == "" {
		return "STOPPED"
	}
	return status
}

func hasRunningStackContainer(psNamesOutput string) bool {
	for _, line := range strings.Split(psNamesOutput, "\n") {
		name := strings.TrimSpace(line)
		if name == "" {
			continue
		}
		if name == aioContainerName {
			return true
		}
		for _, spec := range managedContainers {
			if name == spec.name {
				return true
			}
		}
	}
	return false
}

func isCloudRunning() bool {
	ctx, cancel := context.WithTimeout(context.Background(), dockerStatusTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", "ps", "--format", "{{.Names}}")
	cmd.Env = cleanComposeEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return false
	}
	return hasRunningStackContainer(string(out))
}

// parsePublicIPResponse strictly validates an external IP lookup HTTP response
// (must be HTTP 200 and a valid IPv4/IPv6 address), falling back safely to "localhost" (SEC-48).
func parsePublicIPResponse(statusCode int, body []byte) string {
	if statusCode != http.StatusOK {
		return "localhost"
	}
	raw := strings.TrimSpace(string(body))
	addr, err := netip.ParseAddr(raw)
	if err != nil || !addr.IsValid() {
		return "localhost"
	}
	return addr.Unmap().String()
}

func detectPublicIPFrom(client *http.Client, endpoint string) string {
	if client == nil {
		client = &http.Client{
			Timeout: 3 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	resp, err := client.Get(endpoint)
	if err != nil {
		return "localhost"
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	if err != nil {
		return "localhost"
	}
	return parsePublicIPResponse(resp.StatusCode, body)
}

func detectPublicIP() string {
	if isIPLookupSkipped() {
		return "localhost"
	}
	return detectPublicIPFrom(nil, "https://api.ipify.org")
}

// formatURLHost wraps IPv6 addresses in square brackets for URL construction (SEC-48).
func formatURLHost(host string) string {
	trimmed := strings.TrimSpace(host)
	if addr, err := netip.ParseAddr(trimmed); err == nil && addr.Is6() {
		return "[" + addr.String() + "]"
	}
	return trimmed
}

// normalizeAndValidateDomain cleans optional http(s):// prefixes and trailing slashes
// and strictly validates RFC 1123 hostnames (rejecting spaces, commas, braces, comments,
// quotes, and Caddyfile injection metacharacters). Empty input or ":80" selects HTTP mode (SEC-48).
func normalizeAndValidateDomain(raw string) (string, error) {
	d := strings.TrimSpace(raw)
	d = strings.TrimPrefix(d, "https://")
	d = strings.TrimPrefix(d, "http://")
	d = strings.TrimSuffix(d, "/")
	if d == "" || d == ":80" {
		return ":80", nil
	}
	if len(d) > 253 {
		return "", errors.New("domain exceeds maximum length of 253 characters")
	}
	if !rfc1123HostnameRe.MatchString(d) {
		return "", errors.New("invalid domain name: must be a valid RFC 1123 hostname (letters, digits, hyphens, and dots only)")
	}
	return d, nil
}

func isHTTPSDomain(domain string) bool {
	d := strings.TrimSpace(domain)
	return d != "" && d != ":80" && !strings.HasPrefix(d, ":")
}

func accessURL(domain, httpPort, httpsPort string) string {
	if isHTTPSDomain(domain) {
		host := formatURLHost(domain)
		if httpsPort != "" && httpsPort != "443" {
			return fmt.Sprintf("https://%s:%s", host, httpsPort)
		}
		return fmt.Sprintf("https://%s", host)
	}
	publicIP := formatURLHost(detectPublicIP())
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

// hasValidKeyEntropy mirrors backend/internal/crypto.validateKeyEntropy:
// rejects all-zero keys and requires at least 4 distinct byte values.
func hasValidKeyEntropy(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	allZero := true
	var seen [256]bool
	distinct := 0
	for _, v := range b {
		if v != 0 {
			allZero = false
		}
		if !seen[v] {
			seen[v] = true
			distinct++
		}
	}
	return !allZero && distinct >= 4
}

// validateEncryptionKey mirrors backend/internal/crypto.ParseKey: verifies that encKey
// decodes to a true 256-bit (32-byte) key via 64 hex chars, 44-char padded base64, or
// 43-char unpadded base64, rejecting known weak defaults, all-zero keys, and low-entropy values.
func validateEncryptionKey(encKey string) (string, bool) {
	key := strings.TrimSpace(encKey)
	if key == "" {
		return "", false
	}
	weakKeys := []string{
		"12345678901234567890123456789012",
		"a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6",
		"0000000000000000000000000000000000000000000000000000000000000000",
	}
	for _, weak := range weakKeys {
		if strings.EqualFold(key, weak) {
			return "", false
		}
	}
	if len(key) == 64 {
		if raw, err := hex.DecodeString(key); err == nil && len(raw) == 32 {
			valid := hasValidKeyEntropy(raw)
			clear(raw)
			if valid {
				return "64 hex chars / 256-bit", true
			}
			return "", false
		}
	}
	if decoded, err := base64.StdEncoding.DecodeString(key); err == nil && len(decoded) == 32 {
		valid := hasValidKeyEntropy(decoded)
		clear(decoded)
		if valid {
			return "32-byte base64 / 256-bit", true
		}
		return "", false
	}
	if decoded, err := base64.RawStdEncoding.DecodeString(key); err == nil && len(decoded) == 32 {
		valid := hasValidKeyEntropy(decoded)
		clear(decoded)
		if valid {
			return "32-byte base64 (unpadded) / 256-bit", true
		}
		return "", false
	}
	return "", false
}

// validateJWTSecret mirrors backend/internal/config.ValidateJWTSecret: enforces
// minimum length (>= 32 chars), rejects known placeholder/default strings, and
// requires at least 4 distinct characters.
func validateJWTSecret(raw string) error {
	secret := strings.TrimSpace(raw)
	lower := strings.ToLower(secret)
	if len(secret) < 32 ||
		strings.Contains(lower, "change-this") ||
		strings.Contains(lower, "must_change") ||
		lower == "your-secret-key" {
		return errors.New("must be at least 32 characters and not a default/placeholder value")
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
		return errors.New("insufficient entropy (at least 4 distinct characters required)")
	}
	return nil
}

// validateS3Endpoint validates an optional S3-compatible endpoint URL, rejecting
// unreplaced template placeholders (e.g. <ACCOUNT_ID>, <REGION>), whitespace,
// userinfo, and invalid schemes. Empty string selects AWS S3 regional defaults.
func validateS3Endpoint(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	if strings.ContainsAny(s, "<>") || strings.Contains(strings.ToUpper(s), "ACCOUNT_ID") {
		return errors.New("replace placeholder values (such as <ACCOUNT_ID>) with your real S3 endpoint URL")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return errors.New("S3 endpoint URL must not contain whitespace")
	}
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("invalid S3 endpoint URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return errors.New("S3 endpoint URL must start with https:// or http://")
	}
	if u.User != nil {
		return errors.New("S3 endpoint URL must not include embedded credentials")
	}
	if u.Host == "" || u.Hostname() == "" {
		return errors.New("S3 endpoint URL must include a valid host")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(s, "#") {
		return errors.New("S3 endpoint URL must not contain query parameters or fragments")
	}
	return nil
}

// validateS3Bucket validates a target S3 bucket name, rejecting template placeholders,
// slashes, whitespace, and invalid DNS-style bucket characters.
func validateS3Bucket(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return errors.New("bucket name is required")
	}
	if strings.ContainsAny(s, "<>") || strings.Contains(strings.ToUpper(s), "ACCOUNT_ID") {
		return errors.New("replace placeholder values with your real bucket name")
	}
	if len(s) < 3 || len(s) > 63 {
		return errors.New("bucket name must be between 3 and 63 characters")
	}
	if strings.Contains(s, "..") {
		return errors.New("bucket name must not contain consecutive dots")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if i == 0 || i == len(s)-1 {
			if !isAlphaNum {
				return errors.New("bucket name must start and end with a lowercase letter or digit")
			}
		} else if !isAlphaNum && c != '-' && c != '.' {
			return errors.New("bucket name may contain only lowercase letters, digits, hyphens, and dots")
		}
	}
	return nil
}

func showStatus() {
	loadEnv()

	domain := getEnvOr("DOMAIN", ":80")
	httpPort := getEnvOr("HTTP_PORT", "80")
	httpsPort := getEnvOr("HTTPS_PORT", "443")
	cookieSecure := getEnvOr("COOKIE_SECURE", "auto")
	allowedOrigins := getEnvOr("ALLOWED_ORIGINS", "http://localhost")
	storageBackend := strings.ToLower(getEnvOr("STORAGE_BACKEND", "local"))
	regDisabled := strings.ToLower(getEnvOr("DISABLE_REGISTRATION", "true"))
	diskLimit := getEnv("STORAGE_LIMIT_BYTES")
	maxUpload := getEnv("MAX_UPLOAD_SIZE")
	trashRetention := getEnvOr("TRASH_RETENTION_DAYS", "30")
	maxVersions := getEnvOr("MAX_VERSIONS_PER_FILE", "10")

	fmt.Println("\n=== CONTAINERS ===")
	if isAIOMode(workdirPath()) {
		fmt.Printf("  %-20s %s\n", "All-in-One (AIO)", containerStatus(aioContainerName))
	} else {
		for _, c := range managedContainers {
			fmt.Printf("  %-20s %s\n", c.label, containerStatus(c.name))
		}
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

	fmt.Println("\n=== REGISTRATION, QUOTAS & RETENTION (.env first-boot defaults — overridden by PostgreSQL system_settings after first boot) ===")
	if regDisabled == "true" {
		fmt.Printf("  DISABLE_REGISTRATION:  true (Disabled — private instance; overridden by DB after first boot)\n")
	} else {
		fmt.Printf("  DISABLE_REGISTRATION:  false (Enabled; overridden by DB after first boot)\n")
	}
	fmt.Printf("  DEFAULT_STORAGE_LIMIT: %s (STORAGE_LIMIT_BYTES; overridden by DB after first boot)\n", formatBytes(diskLimit, 10*1024*1024*1024))
	fmt.Printf("  MAX_UPLOAD_SIZE:       %s (overridden by DB after first boot)\n", formatBytes(maxUpload, 5*1024*1024*1024))
	fmt.Printf("  TRASH_RETENTION_DAYS:  %s days (overridden by DB after first boot)\n", trashRetention)
	fmt.Printf("  MAX_VERSIONS_PER_FILE: %s versions (overridden by DB after first boot)\n", maxVersions)
	fmt.Printf("  Note:                  %s\n", dbOverriddenSettingsNotice)

	fmt.Println("\n=== SECRETS HEALTH ===")
	encKey := strings.TrimSpace(getEnv("ENCRYPTION_KEY"))
	encPrev := strings.TrimSpace(getEnv("ENCRYPTION_KEY_PREVIOUS"))
	jwtSecret := strings.TrimSpace(getEnv("JWT_SECRET"))
	dbPass := strings.TrimSpace(getEnv("DB_PASSWORD"))
	redisPass := strings.TrimSpace(getEnv("REDIS_PASSWORD"))

	if format, ok := validateEncryptionKey(encKey); ok {
		fmt.Printf("  ENCRYPTION_KEY:  OK (%s, %s)\n", format, maskSecret(encKey))
	} else {
		fmt.Printf("  ENCRYPTION_KEY:  WARNING — missing, weak/low-entropy, or not valid 256-bit hex/base64!\n")
	}
	if encPrev != "" {
		fmt.Printf("  ENCRYPTION_KEY_PREVIOUS: SET (%s) — clear after verifying backend /readyz completed KEK re-wrap\n", maskSecret(encPrev))
	}

	if err := validateJWTSecret(jwtSecret); err == nil {
		fmt.Printf("  JWT_SECRET:      OK (%s)\n", maskSecret(jwtSecret))
	} else {
		fmt.Printf("  JWT_SECRET:      WARNING — %v!\n", err)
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
		if err := updateEnv("STORAGE_BACKEND", "local"); err != nil {
			fmt.Printf("❌ Failed to update .env: %v\n", err)
			return
		}
		fmt.Println("✓ Switched STORAGE_BACKEND to local disk.")
		fmt.Println("🔄 Restarting backend to apply storage changes...")
		if err := restartServices("backend"); err != nil {
			fmt.Printf("❌ Backend restart failed: %v\n", err)
		}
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
		endpoint = getEnv("S3_ENDPOINT")
		region = getEnvOr("S3_REGION", "us-east-1")
		usePathStyle = strings.EqualFold(getEnv("S3_USE_PATH_STYLE"), "true")
	}

	bucket := getEnv("S3_BUCKET")
	accessKey := getEnv("S3_ACCESS_KEY")
	existingSecret := getEnv("S3_SECRET_KEY")
	secretKey := ""
	prefix := getEnv("S3_PREFIX")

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
				Value(&endpoint).
				Validate(validateS3Endpoint),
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
				Validate(validateS3Bucket),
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

	if err := validateS3Endpoint(endpoint); err != nil {
		fmt.Printf("❌ Invalid S3 endpoint: %v\n", err)
		return
	}
	if err := validateS3Bucket(bucket); err != nil {
		fmt.Printf("❌ Invalid S3 bucket: %v\n", err)
		return
	}

	finalSecret := strings.TrimSpace(secretKey)
	updates := map[string]string{
		"STORAGE_BACKEND":   "s3",
		"S3_ENDPOINT":       strings.TrimSpace(endpoint),
		"S3_REGION":         strings.TrimSpace(region),
		"S3_BUCKET":         strings.TrimSpace(bucket),
		"S3_ACCESS_KEY":     strings.TrimSpace(accessKey),
		"S3_USE_PATH_STYLE": strconv.FormatBool(usePathStyle),
		"S3_PREFIX":         strings.Trim(strings.TrimSpace(prefix), "/"),
	}
	if finalSecret != "" {
		updates["S3_SECRET_KEY"] = finalSecret
	}

	if err := updateEnvBatch(updates); err != nil {
		fmt.Printf("❌ Failed to save S3 configuration to .env: %v\n", err)
		return
	}

	fmt.Printf("\n✓ S3 storage configured (%s, bucket: %s).\n", preset.label, strings.TrimSpace(bucket))
	fmt.Println("🔄 Restarting backend to apply storage changes...")
	if err := restartServices("backend"); err != nil {
		fmt.Printf("❌ Backend restart failed: %v\n", err)
	}
}

func formatOrigin(scheme, host, port, defaultPort string) string {
	formatted := formatURLHost(host)
	if port != "" && port != defaultPort {
		return fmt.Sprintf("%s://%s:%s", scheme, formatted, port)
	}
	return fmt.Sprintf("%s://%s", scheme, formatted)
}

// isStaleHTTPPublicIPOrigin identifies an auto-generated http://<publicIP>[:prevHTTPPort]
// origin so switching from HTTP mode to an HTTPS domain strips stale public-IP origins
// while leaving private LAN, localhost/127.0.0.1 (if custom), and custom origins intact.
func isStaleHTTPPublicIPOrigin(origin, prevHTTPPort string) bool {
	u, err := url.Parse(strings.TrimSpace(origin))
	if err != nil || !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(u.Hostname()))
	if err != nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsUnspecified() {
		return false
	}
	port := strings.TrimSpace(u.Port())
	if port == "" {
		port = "80"
	}
	normPrev := strings.TrimSpace(prevHTTPPort)
	if normPrev == "" {
		normPrev = "80"
	}
	return port == normPrev || port == "80"
}

// mergeAllowedOrigins replaces only the previously managed domain/HTTP primary origin(s)
// while preserving any additional custom or non-domain origins already present in ALLOWED_ORIGINS.
func mergeAllowedOrigins(existing, prevDomain, prevHTTPPort, prevHTTPSPort, newDomain, newHTTPPort, newHTTPSPort, publicIP string) string {
	dropSet := make(map[string]bool)
	addDrop := func(origin string) {
		if o := strings.ToLower(strings.TrimRight(strings.TrimSpace(origin), "/")); o != "" {
			dropSet[o] = true
		}
	}

	if isHTTPSDomain(prevDomain) {
		addDrop(formatOrigin("https", prevDomain, prevHTTPSPort, "443"))
		addDrop(formatOrigin("https", prevDomain, "443", "443"))
	} else {
		addDrop(formatOrigin("http", "localhost", prevHTTPPort, "80"))
		addDrop(formatOrigin("http", "127.0.0.1", prevHTTPPort, "80"))
		addDrop("http://localhost")
		addDrop("http://127.0.0.1")
		if publicIP != "" && publicIP != "localhost" && publicIP != "127.0.0.1" {
			addDrop(formatOrigin("http", publicIP, prevHTTPPort, "80"))
			addDrop(formatOrigin("http", publicIP, "80", "80"))
		}
	}

	var result []string
	seen := make(map[string]bool)
	appendUnique := func(origin string) {
		o := strings.TrimRight(strings.TrimSpace(origin), "/")
		if o == "" {
			return
		}
		key := strings.ToLower(o)
		if seen[key] {
			return
		}
		seen[key] = true
		result = append(result, o)
	}

	if isHTTPSDomain(newDomain) {
		appendUnique(formatOrigin("https", newDomain, newHTTPSPort, "443"))
	} else {
		appendUnique(formatOrigin("http", "localhost", newHTTPPort, "80"))
		appendUnique(formatOrigin("http", "127.0.0.1", newHTTPPort, "80"))
		if publicIP != "" && publicIP != "localhost" && publicIP != "127.0.0.1" {
			appendUnique(formatOrigin("http", publicIP, newHTTPPort, "80"))
		}
	}

	for _, part := range strings.Split(existing, ",") {
		o := strings.TrimRight(strings.TrimSpace(part), "/")
		if o == "" {
			continue
		}
		if dropSet[strings.ToLower(o)] {
			continue
		}
		if !isHTTPSDomain(prevDomain) && isHTTPSDomain(newDomain) && isStaleHTTPPublicIPOrigin(o, prevHTTPPort) {
			continue
		}
		appendUnique(o)
	}

	return strings.Join(result, ",")
}

func configureDomain() {
	loadEnv()

	currentDomain := getEnvOr("DOMAIN", ":80")
	currentHTTPPort := getEnvOr("HTTP_PORT", "80")
	currentHTTPSPort := getEnvOr("HTTPS_PORT", "443")
	currentAllowedOrigins := getEnv("ALLOWED_ORIGINS")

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

	validateDomainInput := func(s string) error {
		_, err := normalizeAndValidateDomain(s)
		return err
	}

	form := huh.NewForm(
		huh.NewGroup(
			huh.NewInput().
				Title("Domain Name").
				Description("Enter your domain (e.g. cloud.example.com) for automatic Let's Encrypt HTTPS, or leave blank for HTTP mode (:80).").
				Value(&domainInput).
				Validate(validateDomainInput),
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

	finalDomain, err := normalizeAndValidateDomain(domainInput)
	if err != nil {
		fmt.Printf("❌ Invalid domain: %v\n", err)
		return
	}

	httpPort := strings.TrimSpace(httpPortInput)
	httpsPort := strings.TrimSpace(httpsPortInput)

	publicIP := ""
	if !isHTTPSDomain(currentDomain) || !isHTTPSDomain(finalDomain) {
		publicIP = detectPublicIP()
	}
	allowedOrigins := mergeAllowedOrigins(
		currentAllowedOrigins,
		currentDomain,
		currentHTTPPort,
		currentHTTPSPort,
		finalDomain,
		httpPort,
		httpsPort,
		publicIP,
	)

	if err := updateEnvBatch(map[string]string{
		"DOMAIN":          finalDomain,
		"HTTP_PORT":       httpPort,
		"HTTPS_PORT":      httpsPort,
		"COOKIE_SECURE":   "auto",
		"ALLOWED_ORIGINS": allowedOrigins,
	}); err != nil {
		fmt.Printf("❌ Failed to update domain configuration in .env: %v\n", err)
		return
	}

	fmt.Printf("\n✓ Updated DOMAIN=%s\n", finalDomain)
	fmt.Printf("✓ Updated ALLOWED_ORIGINS=%s\n", allowedOrigins)
	fmt.Printf("✓ Access URL: %s\n", accessURL(finalDomain, httpPort, httpsPort))
	fmt.Println("🔄 Restarting Caddy and Backend to apply changes...")
	if err := restartServices("backend", "caddy"); err != nil {
		fmt.Printf("❌ Failed to restart services: %v\n", err)
	}
}

func toggleRegistration() {
	loadEnv()
	current := strings.ToLower(getEnvOr("DISABLE_REGISTRATION", "true"))
	newVal := "true"
	actionDesc := "DISABLE public registration (private instance)"
	if current == "true" {
		newVal = "false"
		actionDesc = "ENABLE public registration (anyone can sign up)"
	}
	fmt.Printf("ℹ️  Note: %s\n", dbOverriddenSettingsNotice)

	confirm := false
	err := huh.NewForm(
		huh.NewGroup(
			huh.NewConfirm().
				Title(fmt.Sprintf("Set DISABLE_REGISTRATION=%s to %s?", newVal, actionDesc)).
				Description("Updates .env first-boot default and restarts backend. After first boot, change live registration in Admin → Overview & Users → Cloud Settings.").
				Affirmative("Yes, apply change").
				Negative("No, cancel").
				Value(&confirm),
		),
	).WithTheme(huh.ThemeCatppuccin()).Run()
	if err != nil || !confirm {
		fmt.Println("Cancelled. DISABLE_REGISTRATION unchanged.")
		return
	}

	if err := updateEnv("DISABLE_REGISTRATION", newVal); err != nil {
		fmt.Printf("❌ Failed to update DISABLE_REGISTRATION in .env: %v\n", err)
		return
	}
	fmt.Printf("DISABLE_REGISTRATION set to %s in .env (note: after first boot, manage live setting in Admin → Overview & Users → Cloud Settings). Restarting backend...\n", newVal)
	if err := restartServices("backend"); err != nil {
		fmt.Printf("❌ Backend restart failed: %v\n", err)
	}
}

func generateSecrets() {
	loadEnv()

	currentJWT := getEnv("JWT_SECRET")
	currentEnc := strings.TrimSpace(getEnv("ENCRYPTION_KEY"))
	currentEncPrev := strings.TrimSpace(getEnv("ENCRYPTION_KEY_PREVIOUS"))

	fmt.Println("\n=== Secret Rotation ===")
	if currentJWT != "" {
		fmt.Printf("  Current JWT_SECRET:     %s\n", maskSecret(currentJWT))
	}
	if currentEnc != "" {
		fmt.Printf("  Current ENCRYPTION_KEY: %s (%d chars)\n", maskSecret(currentEnc), len(currentEnc))
	}
	if currentEncPrev != "" {
		fmt.Printf("  ENCRYPTION_KEY_PREVIOUS: %s (SET — previous rotation pending cleanup)\n", maskSecret(currentEncPrev))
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
		if err := updateEnv("JWT_SECRET", newJWT); err != nil {
			fmt.Printf("❌ Failed to update JWT_SECRET in .env: %v\n", err)
			return
		}
		fmt.Printf("\n✅ New JWT_SECRET generated: %s\n", maskSecret(newJWT))
		fmt.Println("💾 Saved to .env (chmod 600)")
		fmt.Println("🔄 Restarting backend...")
		if err := restartServices("backend"); err != nil {
			fmt.Printf("❌ Backend restart failed: %v\n", err)
			return
		}
		fmt.Println("✓ Done! All users will need to log in again.")
		return
	}

	// Refuse a second ENCRYPTION_KEY rotation while ENCRYPTION_KEY_PREVIOUS is still set (SEC-21).
	if currentEncPrev != "" {
		fmt.Println("\n❌ Refusing ENCRYPTION_KEY rotation: ENCRYPTION_KEY_PREVIOUS is already set in .env!")
		fmt.Println("   Rotating again before the backend completes KEK re-wrap would permanently overwrite the previous master key and lock out encrypted data.")
		fmt.Println("   Steps required before rotating again:")
		fmt.Println("     1. Ensure the backend started cleanly and verify GET /readyz reports healthy re-wrap completion.")
		fmt.Println("     2. Back up your .env file securely offline.")
		fmt.Println("     3. Clear ENCRYPTION_KEY_PREVIOUS in .env and re-run rotation.")
		return
	}

	rotateJWT := mode == "all"
	_, oldEncValid := validateEncryptionKey(currentEnc)
	fmt.Println("\nℹ️  Zero-Downtime O(1) Master Key Rotation:")
	if currentEnc != "" && oldEncValid {
		fmt.Println("   • A 0600 backup (.env.bak.<timestamp>) will be created before modifying .env.")
		fmt.Println("   • Your existing ENCRYPTION_KEY will be preserved in ENCRYPTION_KEY_PREVIOUS in a single atomic rewrite.")
		fmt.Println("   • On startup, the backend will re-wrap storage KEKs, TOTP secrets, PAT peppers, and backup codes in O(1) without re-uploading S3 objects.")
		fmt.Println("   • After verifying healthy startup via /readyz, back up .env and clear ENCRYPTION_KEY_PREVIOUS.")
	} else if currentEnc != "" {
		fmt.Println("   • A 0600 backup (.env.bak.<timestamp>) will be created before modifying .env.")
		fmt.Println("   • Your existing ENCRYPTION_KEY is weak or malformed and will NOT be copied into ENCRYPTION_KEY_PREVIOUS (prevents a backend startup crash-loop; the old value remains in .env.bak.<timestamp>).")
		fmt.Println("   • A fresh 256-bit ENCRYPTION_KEY (64 hex chars) will be generated.")
	} else {
		fmt.Println("   • A fresh 256-bit ENCRYPTION_KEY (64 hex chars) will be generated.")
	}
	if rotateJWT {
		fmt.Println("   • Rotating JWT_SECRET will also invalidate all active user sessions.")
	}
	fmt.Println()

	confirmTitle := "Rotate ENCRYPTION_KEY now (preserving ENCRYPTION_KEY_PREVIOUS)?"
	confirmYes := "Yes, rotate ENCRYPTION_KEY"
	if !oldEncValid {
		confirmTitle = "Replace ENCRYPTION_KEY with a fresh 256-bit key now?"
	}
	if rotateJWT {
		if oldEncValid {
			confirmTitle = "Rotate BOTH JWT_SECRET and ENCRYPTION_KEY now (preserving ENCRYPTION_KEY_PREVIOUS)?"
		} else {
			confirmTitle = "Rotate BOTH JWT_SECRET and ENCRYPTION_KEY now?"
		}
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
	backupPath, err := rotateSecretsInEnv(envPath, currentEnc, newEnc, newJWT, time.Now())
	if err != nil {
		fmt.Printf("❌ Failed to rotate secrets in %s: %v\n", envPath, err)
		return
	}
	loadEnv()

	fmt.Println("\n✅ Secrets rotated:")
	if backupPath != "" {
		fmt.Printf("   Backup created:          %s (chmod 600)\n", backupPath)
	}
	if rotateJWT {
		fmt.Printf("   JWT_SECRET:              %s (48 random bytes, base64)\n", maskSecret(newJWT))
	}
	fmt.Printf("   ENCRYPTION_KEY:          %s (64 hex chars, true 256-bit)\n", maskSecret(newEnc))
	if currentEnc != "" && oldEncValid {
		fmt.Printf("   ENCRYPTION_KEY_PREVIOUS: %s (preserved for O(1) KEK re-wrap)\n", maskSecret(currentEnc))
	} else if currentEnc != "" {
		fmt.Println("   ENCRYPTION_KEY_PREVIOUS: (omitted — prior ENCRYPTION_KEY was weak/malformed; preserved in backup file)")
	}
	fmt.Println("💾 Secrets saved atomically to .env (chmod 600)")
	fmt.Println("🔄 Restarting backend to apply key changes...")
	if err := restartServices("backend"); err != nil {
		fmt.Printf("❌ Backend restart failed: %v\n", err)
		return
	}
	if currentEnc != "" && oldEncValid {
		fmt.Println("✓ Done! Verify healthy startup via /readyz, back up .env securely, then clear ENCRYPTION_KEY_PREVIOUS.")
	} else {
		fmt.Println("✓ Done! Verify healthy startup via /readyz and back up .env securely.")
	}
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

// maskSecret redacts secrets without exposing any plaintext characters, returning
// a constant mask plus a short non-reversible SHA-256 fingerprint for operator comparison (SEC-73).
func maskSecret(secret string) string {
	if secret == "" {
		return "********"
	}
	sum := sha256.Sum256([]byte(secret))
	return fmt.Sprintf("******** (sha256:%x)", sum[:4])
}

func editQuotas() {
	loadEnv()

	var storageLimit string
	var maxUpload string

	currentStorage := getEnvOr("STORAGE_LIMIT_BYTES", "10737418240")
	currentUpload := getEnvOr("MAX_UPLOAD_SIZE", "5368709120")

	fmt.Printf("\nℹ️  Note: %s\n", dbOverriddenSettingsNotice)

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
				Title("Default Per-User Storage Limit (bytes) — DEFAULT_STORAGE_LIMIT / STORAGE_LIMIT_BYTES (.env first-boot default)").
				Description(fmt.Sprintf("Current .env default: %s (10GB = 10737418240; leave empty to keep). Overridden by PostgreSQL system_settings after first boot -> Admin → Overview & Users → Cloud Settings.", formatBytes(currentStorage, 10737418240))).
				Value(&storageLimit).
				Validate(validateOptionalBytes),
			huh.NewInput().
				Title("Max Single-File Upload Size (bytes) — MAX_UPLOAD_SIZE (.env first-boot default)").
				Description(fmt.Sprintf("Current .env default: %s (5GB = 5368709120; leave empty to keep). Overridden by PostgreSQL system_settings after first boot -> Admin → Overview & Users → Cloud Settings.", formatBytes(currentUpload, 5368709120))).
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

	updates := make(map[string]string)
	if storageLimit != "" {
		updates["STORAGE_LIMIT_BYTES"] = storageLimit
	}
	if maxUpload != "" {
		updates["MAX_UPLOAD_SIZE"] = maxUpload
	}

	if len(updates) == 0 {
		fmt.Println("No changes made.")
		return
	}
	if err := updateEnvBatch(updates); err != nil {
		fmt.Printf("❌ Failed to update quotas in .env: %v\n", err)
		return
	}
	fmt.Println("✓ Quotas updated in .env (note: after first boot, live settings are managed in Admin → Overview & Users → Cloud Settings). Restarting backend...")
	if err := restartServices("backend"); err != nil {
		fmt.Printf("❌ Backend restart failed: %v\n", err)
	}
}

func toggleCloud() {
	loadEnv()
	dir := workdirPath()

	if isCloudRunning() {
		stopDesc := "Stops Caddy, Backend, Frontend, PostgreSQL, and Redis and disconnects active users."
		if isAIOMode(dir) {
			stopDesc = "Stops the All-in-One 0x40-cloud container and disconnects active users."
		}
		confirm := false
		err := huh.NewForm(
			huh.NewGroup(
				huh.NewConfirm().
					Title("Stop 0x40 Cloud services (docker compose down)?").
					Description(stopDesc).
					Affirmative("Yes, stop cloud").
					Negative("Cancel").
					Value(&confirm),
			),
		).WithTheme(huh.ThemeCatppuccin()).Run()
		if err != nil || !confirm {
			fmt.Println("Cancelled. Cloud services remain running.")
			return
		}
		fmt.Println("Stopping 0x40 Cloud services...")
		if err := runCompose(dir, "down"); err != nil {
			fmt.Printf("❌ Error stopping cloud: %v\n", err)
			return
		}
		fmt.Println("✓ Cloud stopped.")
		return
	}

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

// pullImages performs an explicit operator-triggered `docker compose pull` instead of
// silently pulling mutable image tags during Start/Stop (SEC-58).
func pullImages() {
	loadEnv()
	dir := workdirPath()

	confirm := false
	err := huh.NewForm(
		huh.NewGroup(
			huh.NewConfirm().
				Title("Pull latest container images for 0x40 Cloud?").
				Description("Downloads updated images configured in docker-compose.yml. Restart services afterward to apply.").
				Affirmative("Yes, pull images").
				Negative("Cancel").
				Value(&confirm),
		),
	).WithTheme(huh.ThemeCatppuccin()).Run()
	if err != nil || !confirm {
		fmt.Println("Cancelled. No images pulled.")
		return
	}

	fmt.Println("Pulling configured Docker images...")
	if err := runCompose(dir, "pull"); err != nil {
		fmt.Printf("❌ Failed to pull images: %v\n", err)
		return
	}
	fmt.Println("✓ Images pulled successfully.")
	if isCloudRunning() {
		fmt.Println("ℹ️  Run Start / Stop or recreate containers to switch running services to the newly pulled images.")
	}
}

func updateEnv(key, value string) error {
	return updateEnvBatch(map[string]string{key: value})
}

func updateEnvBatch(updates map[string]string) error {
	envPath := envFilePath()
	if err := updateEnvVars(envPath, updates); err != nil {
		return err
	}
	if envValues == nil {
		envValues = make(map[string]string)
	}
	for k, v := range updates {
		envValues[k] = v
	}
	return nil
}

// backupEnvFileAtomic creates a 0600 atomic snapshot of envPath at <envPath>.bak.<timestamp>
// before destructive/critical operations like master key rotation (SEC-21).
func backupEnvFileAtomic(envPath string, now time.Time) (string, error) {
	raw, err := readRegularEnvBytes(envPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("read %s for backup: %w", envPath, err)
	}

	ts := now.UTC().Format("20060102T150405Z")
	baseBackup := fmt.Sprintf("%s.bak.%s", envPath, ts)
	backupPath := baseBackup
	for i := 1; i <= 100; i++ {
		if _, stErr := os.Lstat(backupPath); errors.Is(stErr, os.ErrNotExist) {
			break
		}
		backupPath = fmt.Sprintf("%s.%d", baseBackup, i)
	}

	if err := writeFileAtomic0600(backupPath, raw); err != nil {
		return "", fmt.Errorf("write backup %s: %w", backupPath, err)
	}
	return backupPath, nil
}

var errPreviousEncryptionKeySet = errors.New("ENCRYPTION_KEY_PREVIOUS is already set in .env; verify backend /readyz completed KEK re-wrap, back up .env, and clear ENCRYPTION_KEY_PREVIOUS before rotating again")

// rotateEncryptionKeyInEnv safely rotates ENCRYPTION_KEY by refusing if ENCRYPTION_KEY_PREVIOUS
// is already non-empty, writing a 0600 backup .env.bak.<timestamp>, and atomically updating
// both ENCRYPTION_KEY_PREVIOUS and ENCRYPTION_KEY in a single .env rewrite (SEC-21).
func rotateEncryptionKeyInEnv(envPath, currentEnc, newEnc string) error {
	_, err := rotateSecretsInEnv(envPath, currentEnc, newEnc, "", time.Now())
	return err
}

func rotateSecretsInEnv(envPath, currentEnc, newEnc, newJWT string, now time.Time) (string, error) {
	existing, err := parseEnvFile(envPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("read existing .env: %w", err)
	}
	if existing != nil && strings.TrimSpace(existing["ENCRYPTION_KEY_PREVIOUS"]) != "" {
		return "", errPreviousEncryptionKeySet
	}

	backupPath, err := backupEnvFileAtomic(envPath, now)
	if err != nil {
		return "", err
	}

	updates := map[string]string{
		"ENCRYPTION_KEY": strings.TrimSpace(newEnc),
	}
	// Only preserve the prior ENCRYPTION_KEY in ENCRYPTION_KEY_PREVIOUS when it passes
	// backend-equivalent 256-bit key validation; otherwise copying a weak/malformed key
	// into ENCRYPTION_KEY_PREVIOUS would crash-loop backend startup (the prior .env is
	// still preserved intact in .env.bak.<timestamp>).
	if trimmedOld := strings.TrimSpace(currentEnc); trimmedOld != "" {
		if _, valid := validateEncryptionKey(trimmedOld); valid {
			updates["ENCRYPTION_KEY_PREVIOUS"] = trimmedOld
		}
	}
	if strings.TrimSpace(newJWT) != "" {
		updates["JWT_SECRET"] = strings.TrimSpace(newJWT)
	}

	if err := updateEnvVars(envPath, updates); err != nil {
		return backupPath, err
	}
	return backupPath, nil
}

// updateEnvFile atomically updates or appends key=value in envPath using a same-directory
// temporary file (chmod 0600, Sync, Close, os.Rename) and escapes values safely for Docker Compose.
func updateEnvFile(envPath, key, value string) error {
	return updateEnvVars(envPath, map[string]string{key: value})
}

// updateEnvVars atomically updates or appends multiple key=value pairs in envPath
// in a single temp-file write + Sync + Close + os.Rename (SEC-20, SEC-21).
func updateEnvVars(envPath string, updates map[string]string) error {
	if len(updates) == 0 {
		return nil
	}

	escaped := make(map[string]string, len(updates))
	for k, v := range updates {
		escaped[k] = escapeComposeEnvValue(v)
	}

	seen := make(map[string]bool, len(updates))
	var newLines []string

	content, err := readRegularEnvBytes(envPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else {
		trimmed := strings.TrimRight(string(content), "\r\n")
		var rawLines []string
		if trimmed != "" {
			rawLines = strings.Split(trimmed, "\n")
		}
		newLines = make([]string, 0, len(rawLines)+len(updates))
		for _, rawLine := range rawLines {
			line := strings.TrimSuffix(rawLine, "\r")
			if k, ok := envLineKey(line); ok {
				if val, wantUpdate := escaped[k]; wantUpdate {
					if !seen[k] {
						newLines = append(newLines, fmt.Sprintf("%s=%s", k, val))
						seen[k] = true
					}
					continue
				}
			}
			newLines = append(newLines, line)
		}
	}

	missingKeys := make([]string, 0, len(updates))
	for k := range escaped {
		if !seen[k] {
			missingKeys = append(missingKeys, k)
		}
	}
	sort.Strings(missingKeys)
	for _, k := range missingKeys {
		newLines = append(newLines, fmt.Sprintf("%s=%s", k, escaped[k]))
	}

	return writeFileAtomic0600(envPath, []byte(strings.Join(newLines, "\n")+"\n"))
}

func envLineKey(line string) (string, bool) {
	trimmed := strings.TrimLeft(line, " \t")
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return "", false
	}
	if strings.HasPrefix(trimmed, "export ") || strings.HasPrefix(trimmed, "export\t") {
		trimmed = strings.TrimLeft(trimmed[len("export"):], " \t")
	}
	eqIdx := strings.IndexByte(trimmed, '=')
	if eqIdx <= 0 {
		return "", false
	}
	key := strings.TrimSpace(trimmed[:eqIdx])
	if key == "" {
		return "", false
	}
	return key, true
}

var (
	chmodTempFileFn = func(tmp *os.File, mode os.FileMode) error {
		return tmp.Chmod(mode)
	}
	preserveOwnerFn  = preserveOwnerOnTempFile
	isCloudRunningFn = isCloudRunning
)

func writeFileAtomic0600(targetPath string, data []byte) error {
	if info, err := os.Lstat(targetPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite symlink %s", targetPath)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("refusing to overwrite non-regular file %s", targetPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	dir := filepath.Dir(targetPath)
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

	// P0-1: Set 0600 mode BEFORE transferring inode ownership via CAP_CHOWN so uid=0
	// without CAP_FOWNER does not receive EPERM from fchmod on a non-root-owned inode.
	if err := chmodTempFileFn(tmp, 0o600); err != nil {
		cleanup()
		return err
	}
	preserveOwnerFn(tmp, targetPath)
	if _, err := tmp.Write(data); err != nil {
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
	if err := os.Rename(tmpPath, targetPath); err != nil {
		cleanup()
		return err
	}
	tmpPath = ""
	return nil
}

func composeTimeoutForArgs(args []string) time.Duration {
	if len(args) > 0 && args[0] == "pull" {
		return composePullTimeout
	}
	return composeActionTimeout
}

var (
	runComposeFn     = runCompose
	composeCommandFn = exec.CommandContext
)

// buildComposeArgs constructs the canonical `docker compose` argv with explicit
// project name (-p 0x40-cloud) and --project-directory so host and DooD TUI
// invocations always share identical project, volume, and bind-mount paths.
func buildComposeArgs(dir string, args ...string) []string {
	projectDir := strings.TrimSpace(dir)
	if projectDir == "" {
		projectDir = workdirPath()
	}
	if absDir, err := filepath.Abs(projectDir); err == nil {
		projectDir = absDir
	}
	fullArgs := make([]string, 0, 7+len(args))
	fullArgs = append(fullArgs, "compose", "-p", composeProjectName, "--project-directory", projectDir)
	aioPath := filepath.Join(projectDir, aioComposeFile)
	if fi, err := os.Stat(aioPath); err == nil && !fi.IsDir() && isAIOMode(projectDir) {
		fullArgs = append(fullArgs, "-f", aioPath)
	} else {
		fullArgs = append(fullArgs, "-f", filepath.Join(projectDir, "docker-compose.yml"))
	}
	fullArgs = append(fullArgs, args...)
	return fullArgs
}

func runCompose(dir string, args ...string) error {
	return runComposeWithTimeout(dir, composeTimeoutForArgs(args), args...)
}

// validateComposeFileSafety verifies that the compose working directory and any
// present compose/env configuration files are neither symlinks, group/world-writable,
// nor owned by an untrusted UID when running as root (CHAIN 5).
func validateComposeFileSafety(dir string, files ...string) error {
	return validateComposeFileSafetyWithEUid(dir, os.Geteuid(), os.Getenv("HOST_UID"), files...)
}

func validateComposeFileSafetyWithEUid(dir string, euid int, hostUIDRaw string, files ...string) error {
	projectDir := strings.TrimSpace(dir)
	if projectDir == "" {
		projectDir = workdirPath()
	}
	trustedHostUID, hasTrustedHostUID := parseHostOwnerID(hostUIDRaw)

	checkEntry := func(p string, requireExist bool, expectDir bool) error {
		fi, err := os.Lstat(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && !requireExist {
				return nil
			}
			return fmt.Errorf("compose safety check failed for %s: %w", p, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing compose operation: %s is a symlink", p)
		}
		if expectDir && !fi.IsDir() {
			return fmt.Errorf("refusing compose operation: %s is not a directory", p)
		}
		if !expectDir && fi.IsDir() {
			return fmt.Errorf("refusing compose operation: %s is a directory", p)
		}
		if fi.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("refusing compose operation: %s has group/world-writable permissions (%04o); run chmod go-w %s", p, fi.Mode().Perm(), p)
		}
		if euid == 0 {
			if ownerUID, ok := statOwnerUID(fi); ok {
				if ownerUID != 0 && ownerUID != euid && (!hasTrustedHostUID || ownerUID != trustedHostUID) {
					return fmt.Errorf("refusing compose operation: %s is owned by untrusted UID %d when running as root", p, ownerUID)
				}
			}
		}
		return nil
	}

	if err := checkEntry(projectDir, true, true); err != nil {
		return err
	}
	for _, f := range files {
		cleanName := strings.TrimSpace(f)
		if cleanName == "" {
			continue
		}
		if err := checkEntry(filepath.Join(projectDir, cleanName), false, false); err != nil {
			return err
		}
	}
	return nil
}

func runComposeWithTimeout(dir string, timeout time.Duration, args ...string) error {
	projectDir := strings.TrimSpace(dir)
	if projectDir == "" {
		projectDir = workdirPath()
	}
	if err := validateComposeFileSafety(projectDir, "docker-compose.yml", "docker-compose.aio.yml", ".env"); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	fullArgs := buildComposeArgs(projectDir, args...)
	cmd := composeCommandFn(ctx, "docker", fullArgs...)
	cmd.Dir = projectDir
	cmd.Env = cleanComposeEnv()
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	err := cmd.Run()
	if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("docker compose %s timed out after %s: %w", strings.Join(args, " "), timeout, ctx.Err())
	}
	return err
}

func restartServices(services ...string) error {
	dir := workdirPath()
	if !isCloudRunningFn() {
		fmt.Println("Cloud is currently stopped. Configuration saved and will apply on next start.")
		return nil
	}
	targetServices := services
	if isAIOMode(dir) && len(services) > 0 {
		targetServices = []string{aioContainerName}
	}
	args := append([]string{"up", "-d", "--force-recreate", "--no-deps"}, targetServices...)
	if err := runComposeFn(dir, args...); err != nil {
		return fmt.Errorf("docker compose %s failed (no unrelated services were stopped): %w", strings.Join(args, " "), err)
	}
	return nil
}
