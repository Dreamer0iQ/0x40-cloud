package main

import (
	"encoding/base64"
	"encoding/hex"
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
