package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestGenerateEncryptionKey(t *testing.T) {
	key, err := generateEncryptionKey()
	if err != nil {
		t.Fatalf("generateEncryptionKey failed: %v", err)
	}
	if len(key) != 64 {
		t.Fatalf("expected 64 hex chars, got %d (%q)", len(key), key)
	}
	raw, err := hex.DecodeString(key)
	if err != nil {
		t.Fatalf("expected valid hex string: %v", err)
	}
	if len(raw) != 32 {
		t.Fatalf("expected 32 raw bytes (256-bit), got %d", len(raw))
	}

	key2, err := generateEncryptionKey()
	if err != nil {
		t.Fatalf("second generateEncryptionKey failed: %v", err)
	}
	if key == key2 {
		t.Fatal("expected two generated keys to differ")
	}
}

func TestGenerateJWTSecret(t *testing.T) {
	secret, err := generateJWTSecret()
	if err != nil {
		t.Fatalf("generateJWTSecret failed: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(secret)
	if err != nil {
		t.Fatalf("expected valid base64: %v", err)
	}
	if len(raw) != 48 {
		t.Fatalf("expected 48 raw bytes, got %d", len(raw))
	}
}

func TestIsHTTPSDomain(t *testing.T) {
	cases := []struct {
		input string
		want  bool
	}{
		{"", false},
		{":80", false},
		{":8080", false},
		{"cloud.example.com", true},
		{"  cloud.example.com  ", true},
	}
	for _, tc := range cases {
		if got := isHTTPSDomain(tc.input); got != tc.want {
			t.Errorf("isHTTPSDomain(%q) = %v, want %v", tc.input, got, tc.want)
		}
	}
}

// --- SEC-73: maskSecret full redaction & strict ENCRYPTION_KEY hex/base64 validation ---

func TestMaskSecretRedactsPlaintextCompletely(t *testing.T) {
	if got := maskSecret(""); got != "********" {
		t.Errorf("maskSecret(\"\") = %q, want ********", got)
	}

	secret1 := "SUPERSECRET_PREFIX_1234567890_SUFFIX_XYZ"
	secret2 := "DIFFERENT_SECRET_0987654321_OTHER_ABC"
	m1 := maskSecret(secret1)
	m2 := maskSecret(secret2)

	if !strings.HasPrefix(m1, "********") {
		t.Errorf("maskSecret should start with ********, got %q", m1)
	}
	if m1 == m2 {
		t.Errorf("expected distinct fingerprints for distinct secrets, both got %q", m1)
	}
	for _, leak := range []string{"SUPE", "SUPER", "_XYZ", "XYZ", "1234", "7890"} {
		if strings.Contains(m1, leak) {
			t.Errorf("maskSecret leaked plaintext substring %q in %q", leak, m1)
		}
	}
}

func TestValidateEncryptionKeyStrictHexAndBase64(t *testing.T) {
	validHex, err := generateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := validateEncryptionKey(validHex); !ok {
		t.Fatalf("expected valid 64-char hex key to pass validation")
	}

	rawKey := make([]byte, 32)
	for i := range rawKey {
		rawKey[i] = byte(i + 1)
	}
	validB64 := base64.StdEncoding.EncodeToString(rawKey)
	if _, ok := validateEncryptionKey(validB64); !ok {
		t.Fatalf("expected valid 32-byte padded base64 key to pass validation")
	}

	validRawB64 := base64.RawStdEncoding.EncodeToString(rawKey)
	if len(validRawB64) != 43 {
		t.Fatalf("expected 43-char unpadded base64 key, got %d", len(validRawB64))
	}
	if _, ok := validateEncryptionKey(validRawB64); !ok {
		t.Fatalf("expected valid 43-char unpadded base64 key to pass validation")
	}

	lowEntropy := make([]byte, 32)
	for i := range lowEntropy {
		lowEntropy[i] = byte(i%3 + 1) // only 3 distinct byte values (< 4 required)
	}

	for _, bad := range []string{
		"",
		strings.Repeat("0", 64),                                 // all-zero 256-bit hex
		base64.StdEncoding.EncodeToString(make([]byte, 32)),     // all-zero 256-bit padded base64
		base64.RawStdEncoding.EncodeToString(make([]byte, 32)),  // all-zero 256-bit unpadded base64
		hex.EncodeToString(lowEntropy),                          // low-entropy hex (<4 distinct bytes)
		base64.StdEncoding.EncodeToString(lowEntropy),           // low-entropy padded base64
		base64.RawStdEncoding.EncodeToString(lowEntropy),        // low-entropy unpadded base64
		"12345678901234567890123456789012",                      // forbidden default
		"a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6",                      // forbidden default
		strings.Repeat("z", 64),                                 // 64 chars, NOT valid hex!
		strings.Repeat("g", 64),                                 // 64 chars, NOT valid hex!
		"deadbeef",                                              // too short
		base64.StdEncoding.EncodeToString(rawKey[:16]),          // 128-bit, too short
	} {
		if fmtDesc, ok := validateEncryptionKey(bad); ok {
			t.Errorf("validateEncryptionKey(%q) unexpectedly passed (%s)", bad, fmtDesc)
		}
	}
}

func TestValidateJWTSecretMatchesBackend(t *testing.T) {
	generated, err := generateJWTSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err := validateJWTSecret(generated); err != nil {
		t.Fatalf("expected generated JWT secret to pass, got: %v", err)
	}
	if err := validateJWTSecret(strings.Repeat("abcd", 8)); err != nil {
		t.Fatalf("expected 32-char 4-distinct-char secret to pass, got: %v", err)
	}

	for _, bad := range []string{
		"",
		"short-secret",
		strings.Repeat("a", 48),
		strings.Repeat("ab", 24),
		strings.Repeat("abc", 16),
		"please-change-this-secret-value-in-production-1234",
		"MUST_CHANGE_THIS_JWT_SECRET_BEFORE_DEPLOYMENT_1234",
		"your-secret-key",
	} {
		if err := validateJWTSecret(bad); err == nil {
			t.Errorf("validateJWTSecret(%q) unexpectedly passed", bad)
		}
	}
}

// --- SEC-20: Docker Compose-faithful .env parsing, round-trip escaping, and clean cmd.Env ---

func TestUpdateEnvFileAtomicAndEscapeDollars(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")

	// Create new .env with literal '$' and verify Compose escaping + 0600 perms.
	if err := updateEnvFile(envPath, "S3_SECRET_KEY", "s3$ecret$val\ninjected=1"); err != nil {
		t.Fatalf("updateEnvFile create failed: %v", err)
	}
	st, err := os.Stat(envPath)
	if err != nil {
		t.Fatalf("stat .env: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf(".env permissions = %o, want 0600", perm)
	}
	raw, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "S3_SECRET_KEY=s3$$ecret$$valinjected=1\n" {
		t.Fatalf("unexpected .env content: %q", string(raw))
	}

	// Update existing key and add a second key while preserving original lines.
	if err := updateEnvFile(envPath, "DOMAIN", "cloud.example.com"); err != nil {
		t.Fatalf("updateEnvFile append failed: %v", err)
	}
	if err := updateEnvFile(envPath, "S3_SECRET_KEY", "a$b"); err != nil {
		t.Fatalf("updateEnvFile update failed: %v", err)
	}
	raw2, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	want := "S3_SECRET_KEY=a$$b\nDOMAIN=cloud.example.com\n"
	if string(raw2) != want {
		t.Fatalf(".env after update = %q, want %q", string(raw2), want)
	}

	// Ensure no temporary files remain.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".env.") {
			t.Errorf("leftover temp file in dir: %s", e.Name())
		}
	}
}

func TestSEC20_ComposeEnvRoundTripAndNoEnvironMutation(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")

	// Set a decoy DOMAIN in process environment to prove parseEnvFile never expands $DOMAIN
	// and never overwrites os.Environ().
	t.Setenv("DOMAIN", "outer-process-env.invalid")
	t.Setenv("S3_SECRET_KEY", "outer-stale-secret")

	trickySecrets := map[string]string{
		"SECRET_NUM":     "my$123",
		"SECRET_VAR":     "my$DOMAIN",
		"SECRET_DOUBLE":  "two$$dollars",
		"SECRET_TRIPLE":  "three$$$dollars",
		"SECRET_COMMENT": "pass #comment",
		"SECRET_HASH":    "no-space#hash",
		"SECRET_DQUOTES": `he said "hi" $123`,
		"SECRET_SQUOTES": `it's a $DOMAIN secret`,
		"SECRET_MIXED":   `sec"ret's \ $123 $$ $DOMAIN #not-a-comment`,
		"SECRET_SPACES":  "  leading-and-trailing  ",
		"DOMAIN":         "cloud.example.com",
	}

	if err := updateEnvVars(envPath, trickySecrets); err != nil {
		t.Fatalf("updateEnvVars failed: %v", err)
	}

	// Perform 3 consecutive parse -> re-save cycles and verify ZERO corruption or $$ doubling!
	for cycle := 1; cycle <= 3; cycle++ {
		parsed, err := parseEnvFile(envPath)
		if err != nil {
			t.Fatalf("cycle %d parseEnvFile failed: %v", cycle, err)
		}
		for k, want := range trickySecrets {
			if got := parsed[k]; got != want {
				t.Fatalf("cycle %d key %s = %q, want %q", cycle, k, got, want)
			}
		}
		// Re-write all parsed values back to .env to ensure idempotency (no $$ doubling!).
		if err := updateEnvVars(envPath, parsed); err != nil {
			t.Fatalf("cycle %d re-save updateEnvVars failed: %v", cycle, err)
		}
	}

	// Verify os.Environ() was NEVER mutated by parseEnvFile or updateEnvVars.
	if got := os.Getenv("DOMAIN"); got != "outer-process-env.invalid" {
		t.Errorf("parseEnvFile/updateEnvVars mutated process DOMAIN to %q", got)
	}
	if _, exists := os.LookupEnv("SECRET_NUM"); exists {
		t.Error("parseEnvFile leaked SECRET_NUM into os.Environ()")
	}

	// Verify hand-written single-quoted and inline-comment lines parse with Compose semantics.
	handWritten := strings.Join([]string{
		"# full-line comment",
		"SINGLE='raw$123 $$ $DOMAIN #keep'",
		`DOUBLE="escaped \"quote\" \\ $$val #keep"`,
		"UNQUOTED=plain$$val # trailing inline comment",
		"export EXPORTED=hello$$123",
	}, "\n") + "\n"
	parsedHand := parseEnvContent(handWritten)
	if parsedHand["SINGLE"] != "raw$123 $$ $DOMAIN #keep" {
		t.Errorf("single-quoted parsed = %q", parsedHand["SINGLE"])
	}
	if parsedHand["DOUBLE"] != `escaped "quote" \ $val #keep` {
		t.Errorf("double-quoted parsed = %q", parsedHand["DOUBLE"])
	}
	if parsedHand["UNQUOTED"] != "plain$val" {
		t.Errorf("unquoted parsed = %q", parsedHand["UNQUOTED"])
	}
	if parsedHand["EXPORTED"] != "hello$123" {
		t.Errorf("exported parsed = %q", parsedHand["EXPORTED"])
	}

	// Verify cleanComposeEnv strips application secrets so .env stays the single source of truth.
	t.Setenv("ENCRYPTION_KEY", "should-not-leak")
	t.Setenv("DB_PASSWORD", "should-not-leak")
	t.Setenv("REDIS_PASSWORD", "should-not-leak")
	t.Setenv("JWT_SECRET", "should-not-leak")
	cleanEnv := cleanComposeEnv()
	for _, entry := range cleanEnv {
		for _, forbidden := range []string{"S3_SECRET_KEY=", "ENCRYPTION_KEY=", "DB_PASSWORD=", "REDIS_PASSWORD=", "JWT_SECRET=", "DOMAIN="} {
			if strings.HasPrefix(entry, forbidden) {
				t.Errorf("cleanComposeEnv leaked %q into docker compose subprocess env", entry)
			}
		}
	}
}

// --- SEC-21: Prevent double ENCRYPTION_KEY rotation lockout & create atomic 0600 backup ---

func TestRotateEncryptionKeyPreservesPreviousAndBlocksDoubleRotation(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")

	key1, err := generateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	key2, err := generateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	key3, err := generateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}

	if err := updateEnvVars(envPath, map[string]string{
		"ENCRYPTION_KEY": key1,
		"S3_SECRET_KEY":  "keep$my$secret",
	}); err != nil {
		t.Fatal(err)
	}

	// 1. First rotation succeeds, creates 0600 backup .env.bak.<ts>, and updates both keys atomically.
	fixedNow := time.Date(2026, 12, 14, 16, 0, 0, 0, time.UTC)
	backupPath, err := rotateSecretsInEnv(envPath, key1, key2, "", fixedNow)
	if err != nil {
		t.Fatalf("first rotation failed: %v", err)
	}
	if backupPath == "" {
		t.Fatal("expected atomic backup path to be created")
	}
	bakInfo, err := os.Stat(backupPath)
	if err != nil {
		t.Fatalf("stat backup %s: %v", backupPath, err)
	}
	if perm := bakInfo.Mode().Perm(); perm != 0o600 {
		t.Errorf("backup permissions = %04o, want 0600", perm)
	}
	bakParsed, err := parseEnvFile(backupPath)
	if err != nil || bakParsed["ENCRYPTION_KEY"] != key1 || bakParsed["S3_SECRET_KEY"] != "keep$my$secret" {
		t.Fatalf("backup content mismatch: %+v err=%v", bakParsed, err)
	}

	parsedAfter1, err := parseEnvFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if parsedAfter1["ENCRYPTION_KEY"] != key2 || parsedAfter1["ENCRYPTION_KEY_PREVIOUS"] != key1 {
		t.Fatalf("unexpected keys after first rotation: %+v", parsedAfter1)
	}
	if parsedAfter1["S3_SECRET_KEY"] != "keep$my$secret" {
		t.Fatalf("S3_SECRET_KEY corrupted during rotation: %q", parsedAfter1["S3_SECRET_KEY"])
	}

	// 2. Second rotation while ENCRYPTION_KEY_PREVIOUS is still non-empty MUST BE REFUSED!
	if err := rotateEncryptionKeyInEnv(envPath, key2, key3); !errors.Is(err, errPreviousEncryptionKeySet) {
		t.Fatalf("expected double rotation refusal (%v), got: %v", errPreviousEncryptionKeySet, err)
	}
	parsedAfterBlocked, err := parseEnvFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if parsedAfterBlocked["ENCRYPTION_KEY"] != key2 || parsedAfterBlocked["ENCRYPTION_KEY_PREVIOUS"] != key1 {
		t.Fatalf("blocked double rotation modified .env keys! got %+v", parsedAfterBlocked)
	}

	// 3. Clearing ENCRYPTION_KEY_PREVIOUS allows the next rotation to succeed cleanly.
	if err := updateEnvFile(envPath, "ENCRYPTION_KEY_PREVIOUS", ""); err != nil {
		t.Fatal(err)
	}
	if err := rotateEncryptionKeyInEnv(envPath, key2, key3); err != nil {
		t.Fatalf("rotation after clearing ENCRYPTION_KEY_PREVIOUS failed: %v", err)
	}
	parsedAfter3, err := parseEnvFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if parsedAfter3["ENCRYPTION_KEY"] != key3 || parsedAfter3["ENCRYPTION_KEY_PREVIOUS"] != key2 {
		t.Fatalf("unexpected keys after cleared rotation: %+v", parsedAfter3)
	}
}

// --- SEC-48: ipify response validation, IPv6 bracketing, and RFC 1123 DOMAIN validation ---

func TestSEC48_PublicIPAndDomainValidation(t *testing.T) {
	// 1. parsePublicIPResponse strict status + netip.ParseAddr checks.
	if got := parsePublicIPResponse(http.StatusOK, []byte("203.0.113.42\n")); got != "203.0.113.42" {
		t.Errorf("valid IPv4 = %q", got)
	}
	if got := parsePublicIPResponse(http.StatusOK, []byte("2001:db8::1")); got != "2001:db8::1" {
		t.Errorf("valid IPv6 = %q", got)
	}
	if got := formatURLHost("2001:db8::1"); got != "[2001:db8::1]" {
		t.Errorf("formatURLHost(IPv6) = %q, want [2001:db8::1]", got)
	}
	for _, tc := range []struct {
		status int
		body   string
	}{
		{http.StatusInternalServerError, "203.0.113.42"},
		{http.StatusForbidden, "203.0.113.42"},
		{http.StatusOK, "203.0.113.42,https://evil.example"},
		{http.StatusOK, "<html>captive portal</html>"},
		{http.StatusOK, ""},
	} {
		if got := parsePublicIPResponse(tc.status, []byte(tc.body)); got != "localhost" {
			t.Errorf("parsePublicIPResponse(%d, %q) = %q, want localhost", tc.status, tc.body, got)
		}
	}

	// End-to-end detectPublicIPFrom against mock server returning non-200 / poisoned payload.
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("1.2.3.4"))
	}))
	defer badSrv.Close()
	if got := detectPublicIPFrom(badSrv.Client(), badSrv.URL); got != "localhost" {
		t.Errorf("detectPublicIPFrom non-200 = %q, want localhost", got)
	}

	// 2. normalizeAndValidateDomain RFC 1123 validation.
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"", ":80"},
		{":80", ":80"},
		{"cloud.example.com", "cloud.example.com"},
		{"https://cloud.example.com/", "cloud.example.com"},
		{"http://my-nas-01.internal/", "my-nas-01.internal"},
	} {
		got, err := normalizeAndValidateDomain(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("normalizeAndValidateDomain(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}

	for _, bad := range []string{
		"evil.com,https://attacker.com",
		"evil.com { respond 200 }",
		"evil.com # comment",
		`evil"quote.com`,
		"evil'quote.com",
		"bad space.com",
		"-leading-hyphen.com",
		"trailing-hyphen-.com",
		"double..dot.com",
		"evil.com:8443",
		"evil.com/path",
		"$INJECT",
	} {
		if got, err := normalizeAndValidateDomain(bad); err == nil {
			t.Errorf("normalizeAndValidateDomain(%q) unexpectedly accepted as %q", bad, got)
		}
	}
}

// --- SEC-58: updateEnv propagates errors instead of swallowing them ---

func TestSEC58_UpdateEnvReturnsErrorOnFailure(t *testing.T) {
	// Pointing envPath to an existing directory causes os.ReadFile / os.Rename to fail.
	dirAsFile := t.TempDir()
	if err := updateEnvFile(dirAsFile, "DISABLE_REGISTRATION", "true"); err == nil {
		t.Fatal("expected updateEnvFile to return an error when target is a directory")
	}
}

// --- v2.13.1 Hardening Tests ---

func TestVersionIs2131(t *testing.T) {
	if Version != "2.13.1" {
		t.Fatalf("Version = %q, want 2.13.1", Version)
	}
}

func TestSymlinkEnvRejectedOnReadAndWrite(t *testing.T) {
	dir := t.TempDir()
	secretTarget := filepath.Join(dir, "real-secret.txt")
	if err := os.WriteFile(secretTarget, []byte("JWT_SECRET=real-secret-value-12345678901234567890\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkEnv := filepath.Join(dir, ".env")
	if err := os.Symlink(secretTarget, symlinkEnv); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	if _, err := parseEnvFile(symlinkEnv); err == nil {
		t.Fatal("expected parseEnvFile to reject symlink .env")
	}
	if _, err := backupEnvFileAtomic(symlinkEnv, time.Now()); err == nil {
		t.Fatal("expected backupEnvFileAtomic to reject symlink .env")
	}
	if err := updateEnvFile(symlinkEnv, "DISABLE_REGISTRATION", "true"); err == nil {
		t.Fatal("expected updateEnvFile to reject symlink .env")
	}
	if err := writeFileAtomic0600(symlinkEnv, []byte("X=1\n")); err == nil {
		t.Fatal("expected writeFileAtomic0600 to reject symlink target")
	}
	// Verify original target remained untouched.
	got, err := os.ReadFile(secretTarget)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "real-secret-value") {
		t.Fatalf("symlink target was modified: %q", string(got))
	}
}

func TestResolveTargetOwnerAndHostIDs(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")

	// When HOST_UID/HOST_GID are valid and file does not exist, prefer HOST_UID/HOST_GID.
	uid, gid, ok := resolveTargetOwner(envPath, func(k string) string {
		switch k {
		case "HOST_UID":
			return "1234"
		case "HOST_GID":
			return "5678"
		default:
			return ""
		}
	})
	if !ok || uid != 1234 || gid != 5678 {
		t.Fatalf("resolveTargetOwner(new file with HOST_UID/GID) = (%d, %d, %v), want (1234, 5678, true)", uid, gid, ok)
	}

	// Reject invalid HOST_UID values (0, leading zero, non-digits, > 2147483647).
	for _, bad := range []string{"", "0", "01000", "-1", "abc", "2147483648", "99999999999"} {
		if _, valid := parseHostOwnerID(bad); valid {
			t.Errorf("parseHostOwnerID(%q) unexpectedly succeeded", bad)
		}
	}
	for _, good := range []string{"1", "1000", "100000", "2147483647"} {
		if _, valid := parseHostOwnerID(good); !valid {
			t.Errorf("parseHostOwnerID(%q) unexpectedly failed", good)
		}
	}
}

func TestCleanComposeEnvPreservesProxies(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://proxy.corp:3128")
	t.Setenv("HTTPS_PROXY", "http://proxy.corp:3128")
	t.Setenv("NO_PROXY", "localhost,127.0.0.1")
	t.Setenv("http_proxy", "http://proxy.corp:3128")
	t.Setenv("https_proxy", "http://proxy.corp:3128")
	t.Setenv("no_proxy", "localhost")
	t.Setenv("JWT_SECRET", "must-not-leak")

	env := cleanComposeEnv()
	got := make(map[string]string, len(env))
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			got[k] = v
		}
	}

	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy"} {
		if got[key] == "" {
			t.Errorf("cleanComposeEnv dropped %s", key)
		}
	}
	if _, leaked := got["JWT_SECRET"]; leaked {
		t.Error("cleanComposeEnv leaked JWT_SECRET")
	}
}

func TestValidateS3EndpointAndBucket(t *testing.T) {
	// Valid endpoints
	for _, good := range []string{
		"",
		"https://1234567890abcdef.r2.cloudflarestorage.com",
		"http://minio:9000",
		"https://s3.us-west-004.backblazeb2.com",
		"https://storage.yandexcloud.net",
		"https://s3.ru-1.storage.selcloud.ru",
	} {
		if err := validateS3Endpoint(good); err != nil {
			t.Errorf("validateS3Endpoint(%q) unexpectedly failed: %v", good, err)
		}
	}

	// Invalid endpoints (placeholders, bad schemes, creds, queries, whitespace)
	for _, bad := range []string{
		"https://<ACCOUNT_ID>.r2.cloudflarestorage.com",
		"https://ACCOUNT_ID.r2.cloudflarestorage.com",
		"https://s3.<REGION>.backblazeb2.com",
		"ftp://example.com",
		"https://user:pass@s3.example.com",
		"https://s3.example.com?foo=bar",
		"https://s3.example.com#frag",
		"https://s3.example.com extra",
		"no-scheme.example.com",
	} {
		if err := validateS3Endpoint(bad); err == nil {
			t.Errorf("validateS3Endpoint(%q) unexpectedly succeeded", bad)
		}
	}

	// Valid buckets
	for _, good := range []string{"my-0x40-bucket", "abc", "bucket.with.dots-1"} {
		if err := validateS3Bucket(good); err != nil {
			t.Errorf("validateS3Bucket(%q) unexpectedly failed: %v", good, err)
		}
	}

	// Invalid buckets
	for _, bad := range []string{"", "ab", "<MY_BUCKET>", "my-ACCOUNT_ID-bucket", "MyUpperBucket", "bad..dots", "-leading", "trailing-", "has/slash"} {
		if err := validateS3Bucket(bad); err == nil {
			t.Errorf("validateS3Bucket(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestP0_WriteFileAtomic0600_ChmodBeforeChown(t *testing.T) {
	origChmod := chmodTempFileFn
	origPreserve := preserveOwnerFn
	defer func() {
		chmodTempFileFn = origChmod
		preserveOwnerFn = origPreserve
	}()

	var events []string
	var chmodMode os.FileMode
	chmodTempFileFn = func(tmp *os.File, mode os.FileMode) error {
		events = append(events, "chmod")
		chmodMode = mode
		return tmp.Chmod(mode)
	}
	preserveOwnerFn = func(tmp *os.File, targetPath string) {
		events = append(events, "chown")
		origPreserve(tmp, targetPath)
	}

	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")
	if err := writeFileAtomic0600(envPath, []byte("KEY=val\n")); err != nil {
		t.Fatalf("writeFileAtomic0600 failed: %v", err)
	}
	if len(events) != 2 || events[0] != "chmod" || events[1] != "chown" {
		t.Fatalf("expected strict [chmod, chown] ordering (P0-1 without CAP_FOWNER), got %v", events)
	}
	if chmodMode != 0o600 {
		t.Fatalf("chmod mode = %04o, want 0600", chmodMode)
	}
	info, err := os.Stat(envPath)
	if err != nil {
		t.Fatalf("stat written .env: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf(".env permissions = %04o, want 0600", info.Mode().Perm())
	}
}

func TestRunEnvWriteSelfTest(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")
	if err := os.WriteFile(envPath, []byte("EXISTING=keep\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runEnvWriteSelfTest(envPath); err != nil {
		t.Fatalf("runEnvWriteSelfTest failed: %v", err)
	}
	parsed, err := parseEnvFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if parsed["EXISTING"] != "keep" || parsed["OX40_SELF_TEST"] != "ok" {
		t.Fatalf("unexpected parsed .env after self-test: %+v", parsed)
	}
	info, err := os.Stat(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("self-test .env mode = %04o, want 0600", info.Mode().Perm())
	}
}

func TestRestartServicesDoesNotEscalateToFullRestartOrDown(t *testing.T) {
	origCompose := runComposeFn
	origRunning := isCloudRunningFn
	defer func() {
		runComposeFn = origCompose
		isCloudRunningFn = origRunning
	}()

	isCloudRunningFn = func() bool { return true }

	var calls [][]string
	wantErr := errors.New("backend unhealthy")
	runComposeFn = func(_ string, args ...string) error {
		calls = append(calls, append([]string(nil), args...))
		return wantErr
	}

	err := restartServices("backend")
	if !errors.Is(err, wantErr) {
		t.Fatalf("restartServices() error = %v, want wrapped %v", err, wantErr)
	}
	if len(calls) != 1 {
		t.Fatalf("restartServices must NOT escalate to full stack recreate or down; expected 1 call, got %d: %v", len(calls), calls)
	}
	if strings.Join(calls[0], " ") != "up -d --force-recreate --no-deps backend" {
		t.Fatalf("unexpected compose args: %v", calls[0])
	}
}

func TestComposeTimeoutForArgs(t *testing.T) {
	if got := composeTimeoutForArgs([]string{"pull"}); got != composePullTimeout {
		t.Errorf("pull timeout = %v, want %v", got, composePullTimeout)
	}
	for _, args := range [][]string{{"up", "-d"}, {"down"}, {"restart", "backend"}, nil} {
		if got := composeTimeoutForArgs(args); got != composeActionTimeout {
			t.Errorf("composeTimeoutForArgs(%v) = %v, want %v", args, got, composeActionTimeout)
		}
	}
}

func TestOfflineModeAndSkipIPLookup(t *testing.T) {
	origOffline := offlineMode
	defer func() { offlineMode = origOffline }()

	offlineMode = false
	t.Setenv("SKIP_IP_LOOKUP", "1")
	if !isIPLookupSkipped() {
		t.Fatal("expected SKIP_IP_LOOKUP=1 to skip IP lookup")
	}
	if got := detectPublicIP(); got != "localhost" {
		t.Fatalf("detectPublicIP() with SKIP_IP_LOOKUP=1 = %q, want localhost", got)
	}

	t.Setenv("SKIP_IP_LOOKUP", "")
	offlineMode = true
	if !isIPLookupSkipped() {
		t.Fatal("expected --offline mode to skip IP lookup")
	}
	if got := detectPublicIP(); got != "localhost" {
		t.Fatalf("detectPublicIP() with --offline = %q, want localhost", got)
	}
}

func TestMergeAllowedOriginsPreservesCustomOrigins(t *testing.T) {
	cases := []struct {
		name          string
		existing      string
		prevDomain    string
		prevHTTPPort  string
		prevHTTPSPort string
		newDomain     string
		newHTTPPort   string
		newHTTPSPort  string
		publicIP      string
		want          string
	}{
		{
			name:          "domain change preserves custom non-domain origins",
			existing:      "https://old.example.com,https://nas.tailnet.ts.net,http://localhost:5173",
			prevDomain:    "old.example.com",
			prevHTTPPort:  "80",
			prevHTTPSPort: "443",
			newDomain:     "cloud.example.com",
			newHTTPPort:   "80",
			newHTTPSPort:  "443",
			want:          "https://cloud.example.com,https://nas.tailnet.ts.net,http://localhost:5173",
		},
		{
			name:          "HTTP to HTTPS drops bare default localhost but preserves custom origins",
			existing:      "http://localhost,http://127.0.0.1,https://partner.internal,http://192.168.1.50:8080",
			prevDomain:    ":80",
			prevHTTPPort:  "80",
			prevHTTPSPort: "443",
			newDomain:     "cloud.example.com",
			newHTTPPort:   "80",
			newHTTPSPort:  "443",
			want:          "https://cloud.example.com,https://partner.internal,http://192.168.1.50:8080",
		},
		{
			name:          "HTTPS to HTTP preserves custom origins and deduplicates",
			existing:      "https://cloud.example.com,https://extra.org,http://localhost",
			prevDomain:    "cloud.example.com",
			prevHTTPPort:  "80",
			prevHTTPSPort: "443",
			newDomain:     ":80",
			newHTTPPort:   "80",
			newHTTPSPort:  "443",
			publicIP:      "localhost",
			want:          "http://localhost,http://127.0.0.1,https://extra.org",
		},
		{
			name:          "custom HTTPS port replaces old port origin and preserves others",
			existing:      "https://cloud.example.com,https://app.example.org",
			prevDomain:    "cloud.example.com",
			prevHTTPPort:  "80",
			prevHTTPSPort: "443",
			newDomain:     "cloud.example.com",
			newHTTPPort:   "80",
			newHTTPSPort:  "8443",
			want:          "https://cloud.example.com:8443,https://app.example.org",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := mergeAllowedOrigins(
				tc.existing,
				tc.prevDomain,
				tc.prevHTTPPort,
				tc.prevHTTPSPort,
				tc.newDomain,
				tc.newHTTPPort,
				tc.newHTTPSPort,
				tc.publicIP,
			)
			if got != tc.want {
				t.Fatalf("mergeAllowedOrigins() = %q, want %q", got, tc.want)
			}
		})
	}
}

// --- P0-1: DooD OX40_WORKDIR resolution, canonical -p 0x40-cloud --project-directory args & stack check ---

func TestP0_1_WorkdirPathOX40WorkdirAndFallbacks(t *testing.T) {
	// 1. OX40_WORKDIR takes highest precedence over both /app/workdir and os.Getwd().
	hostDir := t.TempDir()
	t.Setenv("OX40_WORKDIR", "  "+hostDir+string(os.PathSeparator)+"  ")
	if got := workdirPath(); got != filepath.Clean(hostDir) {
		t.Fatalf("workdirPath() with OX40_WORKDIR = %q, want %q", got, filepath.Clean(hostDir))
	}

	// 2. When OX40_WORKDIR is empty, fall back to /app/workdir if docker-compose.yml exists.
	fakeStatCompose := func(name string) (os.FileInfo, error) {
		if name == "/app/workdir/docker-compose.yml" {
			return nil, nil
		}
		return nil, os.ErrNotExist
	}
	if got := resolveWorkdirPath("", fakeStatCompose, func() (string, error) { return "/srv/cwd", nil }); got != "/app/workdir" {
		t.Fatalf("resolveWorkdirPath(/app/workdir/docker-compose.yml) = %q, want /app/workdir", got)
	}

	// 3. When OX40_WORKDIR is empty and /app/workdir has neither docker-compose.yml nor .env, fall back to os.Getwd().
	statMissing := func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	if got := resolveWorkdirPath("", statMissing, func() (string, error) { return "/srv/0x40-cloud", nil }); got != filepath.Clean("/srv/0x40-cloud") {
		t.Fatalf("resolveWorkdirPath(os.Getwd fallback) = %q, want /srv/0x40-cloud", got)
	}

	// 4. When Getwd also fails, fall back cleanly to ".".
	if got := resolveWorkdirPath("", statMissing, func() (string, error) { return "", errors.New("getwd failed") }); got != "." {
		t.Fatalf("resolveWorkdirPath(error fallback) = %q, want .", got)
	}

	// 5. Real workdirPath() with empty OX40_WORKDIR resolves to current working directory when /app/workdir is absent.
	if _, err := os.Stat("/app/workdir/docker-compose.yml"); errors.Is(err, os.ErrNotExist) {
		t.Setenv("OX40_WORKDIR", "")
		cwd, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		if got := workdirPath(); got != filepath.Clean(cwd) {
			t.Fatalf("workdirPath() without OX40_WORKDIR = %q, want cwd %q", got, filepath.Clean(cwd))
		}
	}
}

func TestP0_1_RunComposePassesCanonicalProjectNameAndDirectory(t *testing.T) {
	origCmdFn := composeCommandFn
	defer func() { composeCommandFn = origCmdFn }()

	workDir := t.TempDir()
	absWorkDir, err := filepath.Abs(workDir)
	if err != nil {
		t.Fatal(err)
	}

	// Verify buildComposeArgs directly.
	gotBuilt := buildComposeArgs(workDir, "up", "-d", "--remove-orphans")
	wantBuilt := []string{"compose", "-p", "0x40-cloud", "--project-directory", absWorkDir, "-f", filepath.Join(absWorkDir, "docker-compose.yml"), "up", "-d", "--remove-orphans"}
	if !reflect.DeepEqual(gotBuilt, wantBuilt) {
		t.Fatalf("buildComposeArgs() = %v, want %v", gotBuilt, wantBuilt)
	}

	// Verify runCompose and runComposeWithTimeout pass -p 0x40-cloud --project-directory <workdir>.
	var capturedBin string
	var capturedArgs []string
	composeCommandFn = func(ctx context.Context, name string, arg ...string) *exec.Cmd {
		capturedBin = name
		capturedArgs = append([]string(nil), arg...)
		return exec.CommandContext(ctx, "sh", "-c", ":")
	}

	if err := runCompose(workDir, "down"); err != nil {
		t.Fatalf("runCompose(down) failed: %v", err)
	}
	if capturedBin != "docker" {
		t.Fatalf("runCompose binary = %q, want docker", capturedBin)
	}
	wantDown := []string{"compose", "-p", "0x40-cloud", "--project-directory", absWorkDir, "-f", filepath.Join(absWorkDir, "docker-compose.yml"), "down"}
	if !reflect.DeepEqual(capturedArgs, wantDown) {
		t.Fatalf("runCompose(down) args = %v, want %v", capturedArgs, wantDown)
	}

	if err := runComposeWithTimeout(workDir, 10*time.Second, "pull"); err != nil {
		t.Fatalf("runComposeWithTimeout(pull) failed: %v", err)
	}
	wantPull := []string{"compose", "-p", "0x40-cloud", "--project-directory", absWorkDir, "-f", filepath.Join(absWorkDir, "docker-compose.yml"), "pull"}
	if !reflect.DeepEqual(capturedArgs, wantPull) {
		t.Fatalf("runComposeWithTimeout(pull) args = %v, want %v", capturedArgs, wantPull)
	}
}

func TestHasRunningStackContainerChecksAllServices(t *testing.T) {
	for _, svc := range []string{"0x40-backend", "0x40-postgres", "0x40-redis", "0x40-caddy", "0x40-frontend"} {
		if !hasRunningStackContainer("other-app\n" + svc + "\n") {
			t.Errorf("expected %s to report stack as running", svc)
		}
	}
	for _, nonStack := range []string{"", "   \n", "nginx\npostgres\nredis\n0x40-other\n"} {
		if hasRunningStackContainer(nonStack) {
			t.Errorf("unexpectedly reported stack running for %q", nonStack)
		}
	}
}

func TestV213_RotateSecretsSkipsInvalidPreviousEncryptionKey(t *testing.T) {
	weakKeys := []struct {
		name string
		val  string
	}{
		{name: "known weak default", val: "12345678901234567890123456789012"},
		{name: "all-zero 256-bit hex", val: strings.Repeat("0", 64)},
		{name: "malformed non-hex", val: "not-a-valid-256-bit-encryption-key"},
		{name: "low entropy hex", val: strings.Repeat("aabb", 16)},
	}

	fixedNow := time.Date(2026, 12, 24, 17, 30, 0, 0, time.UTC)

	for _, tc := range weakKeys {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			envPath := filepath.Join(dir, ".env")

			newKey, err := generateEncryptionKey()
			if err != nil {
				t.Fatal(err)
			}
			newJWT, err := generateJWTSecret()
			if err != nil {
				t.Fatal(err)
			}

			if err := updateEnvVars(envPath, map[string]string{
				"ENCRYPTION_KEY": tc.val,
				"JWT_SECRET":     "old-jwt-secret-value-0123456789abcdef",
			}); err != nil {
				t.Fatal(err)
			}

			backupPath, err := rotateSecretsInEnv(envPath, tc.val, newKey, newJWT, fixedNow)
			if err != nil {
				t.Fatalf("rotateSecretsInEnv(%s) failed: %v", tc.name, err)
			}
			if backupPath == "" {
				t.Fatal("expected atomic backup .env.bak.<ts> to be created")
			}

			// Prior .env MUST still be preserved in .env.bak.<ts>.
			bakParsed, err := parseEnvFile(backupPath)
			if err != nil {
				t.Fatalf("parse backup %s: %v", backupPath, err)
			}
			if bakParsed["ENCRYPTION_KEY"] != tc.val {
				t.Fatalf("backup ENCRYPTION_KEY = %q, want %q", bakParsed["ENCRYPTION_KEY"], tc.val)
			}

			// New .env MUST contain the new valid key and MUST NOT copy the invalid old key into ENCRYPTION_KEY_PREVIOUS.
			after, err := parseEnvFile(envPath)
			if err != nil {
				t.Fatalf("parse rotated .env: %v", err)
			}
			if after["ENCRYPTION_KEY"] != newKey {
				t.Fatalf("rotated ENCRYPTION_KEY = %q, want %q", after["ENCRYPTION_KEY"], newKey)
			}
			if after["JWT_SECRET"] != newJWT {
				t.Fatalf("rotated JWT_SECRET = %q, want %q", after["JWT_SECRET"], newJWT)
			}
			if prev, exists := after["ENCRYPTION_KEY_PREVIOUS"]; exists && strings.TrimSpace(prev) != "" {
				t.Fatalf("expected ENCRYPTION_KEY_PREVIOUS to be omitted for invalid old key %q, got %q", tc.val, prev)
			}
		})
	}
}

func TestV213_DBOverriddenSettingsNoticeMentionsAllKeysAndAdminPath(t *testing.T) {
	for _, want := range []string{
		"MAX_UPLOAD_SIZE",
		"TRASH_RETENTION_DAYS",
		"MAX_VERSIONS_PER_FILE",
		"DISABLE_REGISTRATION",
		"DEFAULT_STORAGE_LIMIT",
		"Admin → Overview & Users → Cloud Settings",
	} {
		if !strings.Contains(dbOverriddenSettingsNotice, want) {
			t.Errorf("dbOverriddenSettingsNotice missing %q: %q", want, dbOverriddenSettingsNotice)
		}
	}
}

func TestValidateComposeFileSafety(t *testing.T) {
	dir := t.TempDir()
	composePath := filepath.Join(dir, "docker-compose.yml")
	if err := os.WriteFile(composePath, []byte("services: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	envPath := filepath.Join(dir, ".env")
	if err := os.WriteFile(envPath, []byte("DOMAIN=:80\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Clean dir and 0600 files succeed for non-root euid.
	if err := validateComposeFileSafetyWithEUid(dir, os.Geteuid(), "", "docker-compose.yml", ".env"); err != nil {
		t.Fatalf("expected valid compose files to pass, got %v", err)
	}

	// 2. Group/world-writable compose file must fail closed.
	if err := os.Chmod(composePath, 0o664); err != nil {
		t.Fatal(err)
	}
	if err := validateComposeFileSafetyWithEUid(dir, os.Geteuid(), "", "docker-compose.yml", ".env"); err == nil || !strings.Contains(err.Error(), "group/world-writable") {
		t.Fatalf("expected group/world-writable error, got %v", err)
	}
	_ = os.Chmod(composePath, 0o600)

	// 3. Symlink compose file must fail closed.
	linkPath := filepath.Join(dir, "docker-compose.aio.yml")
	if err := os.Symlink(composePath, linkPath); err != nil {
		t.Fatal(err)
	}
	if err := validateComposeFileSafetyWithEUid(dir, os.Geteuid(), "", "docker-compose.yml", "docker-compose.aio.yml", ".env"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink error, got %v", err)
	}
	_ = os.Remove(linkPath)

	// 4. Untrusted owner UID when running as euid=0 must fail closed (unless HOST_UID matches).
	if os.Geteuid() != 0 {
		if err := validateComposeFileSafetyWithEUid(dir, 0, "", "docker-compose.yml", ".env"); err == nil || !strings.Contains(err.Error(), "untrusted UID") {
			t.Fatalf("expected untrusted UID error for non-root files inspected as euid=0 without HOST_UID, got %v", err)
		}
		trustedStr := fmt.Sprintf("%d", os.Geteuid())
		if err := validateComposeFileSafetyWithEUid(dir, 0, trustedStr, "docker-compose.yml", ".env"); err != nil {
			t.Fatalf("expected matching HOST_UID=%s to be trusted, got %v", trustedStr, err)
		}
	}
}

func TestV2132_AIODetectionComposeAndStalePublicIPOrigins(t *testing.T) {
	// 1. hasRunningStackContainer detects AIO container 0x40-cloud.
	if !hasRunningStackContainer("other\n0x40-cloud\n") {
		t.Fatal("expected hasRunningStackContainer to recognize 0x40-cloud AIO container")
	}

	// 2. AIO compose detection passes -f <dir>/docker-compose.aio.yml and maps restartServices to 0x40-cloud.
	origInspectFn := containerInspectNamesFn
	origRunComposeFn := runComposeFn
	origIsRunningFn := isCloudRunningFn
	defer func() {
		containerInspectNamesFn = origInspectFn
		runComposeFn = origRunComposeFn
		isCloudRunningFn = origIsRunningFn
	}()

	aioDir := t.TempDir()
	absAIODir, _ := filepath.Abs(aioDir)
	aioFile := filepath.Join(aioDir, "docker-compose.aio.yml")
	if err := os.WriteFile(aioFile, []byte("services:\n  0x40-cloud:\n    image: test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	containerInspectNamesFn = func() string { return "0x40-cloud\n" }
	if !isAIOMode(aioDir) {
		t.Fatal("expected isAIOMode=true for AIO compose directory")
	}
	gotArgs := buildComposeArgs(aioDir, "up", "-d")
	wantArgs := []string{"compose", "-p", "0x40-cloud", "--project-directory", absAIODir, "-f", filepath.Join(absAIODir, "docker-compose.aio.yml"), "up", "-d"}
	if !reflect.DeepEqual(gotArgs, wantArgs) {
		t.Fatalf("buildComposeArgs(AIO) = %v, want %v", gotArgs, wantArgs)
	}

	t.Setenv("OX40_WORKDIR", aioDir)
	isCloudRunningFn = func() bool { return true }
	var restarted []string
	runComposeFn = func(_ string, args ...string) error {
		restarted = append([]string(nil), args...)
		return nil
	}
	if err := restartServices("backend", "caddy"); err != nil {
		t.Fatalf("restartServices(AIO) failed: %v", err)
	}
	wantRestart := []string{"up", "-d", "--force-recreate", "--no-deps", "0x40-cloud"}
	if !reflect.DeepEqual(restarted, wantRestart) {
		t.Fatalf("restartServices(AIO) args = %v, want %v", restarted, wantRestart)
	}

	// 3. mergeAllowedOrigins drops stale HTTP public-IP origins when switching HTTP -> HTTPS,
	//    while preserving custom private/LAN origins.
	merged := mergeAllowedOrigins(
		"http://localhost,http://127.0.0.1,http://203.0.113.10,http://203.0.113.10:8080,http://192.168.1.50:8080,https://extra.example",
		":80",
		"8080",
		"443",
		"cloud.example.com",
		"80",
		"443",
		"203.0.113.10",
	)
	wantMerged := "https://cloud.example.com,http://192.168.1.50:8080,https://extra.example"
	if merged != wantMerged {
		t.Fatalf("mergeAllowedOrigins() = %q, want %q", merged, wantMerged)
	}

	// Even when publicIP lookup was skipped (""), public global-unicast http://<ip>[:prevPort] is stripped on HTTPS transition.
	mergedSkipped := mergeAllowedOrigins(
		"http://localhost,http://198.51.100.42:8080,http://192.168.1.50:8080",
		":80",
		"8080",
		"443",
		"cloud.example.com",
		"80",
		"443",
		"",
	)
	wantSkipped := "https://cloud.example.com,http://192.168.1.50:8080"
	if mergedSkipped != wantSkipped {
		t.Fatalf("mergeAllowedOrigins(skipped publicIP) = %q, want %q", mergedSkipped, wantSkipped)
	}
}

