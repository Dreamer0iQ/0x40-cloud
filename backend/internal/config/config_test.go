package config

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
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
