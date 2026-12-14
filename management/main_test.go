package main

import (
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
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

func TestMaskSecret(t *testing.T) {
	if got := maskSecret("short"); got != "****" {
		t.Errorf("expected ****, got %q", got)
	}
	if got := maskSecret("abcdefghijkl"); got != "abcd...ijkl" {
		t.Errorf("expected abcd...ijkl, got %q", got)
	}
}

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

func TestRotateEncryptionKeyPreservesPrevious(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")

	oldKey, err := generateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := generateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}

	if err := updateEnvFile(envPath, "ENCRYPTION_KEY", oldKey); err != nil {
		t.Fatal(err)
	}
	if err := rotateEncryptionKeyInEnv(envPath, oldKey, newKey); err != nil {
		t.Fatalf("rotateEncryptionKeyInEnv failed: %v", err)
	}

	raw, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	content := string(raw)
	if !strings.Contains(content, "ENCRYPTION_KEY="+newKey+"\n") {
		t.Errorf("missing new ENCRYPTION_KEY in .env:\n%s", content)
	}
	if !strings.Contains(content, "ENCRYPTION_KEY_PREVIOUS="+oldKey+"\n") {
		t.Errorf("missing preserved ENCRYPTION_KEY_PREVIOUS in .env:\n%s", content)
	}
}
