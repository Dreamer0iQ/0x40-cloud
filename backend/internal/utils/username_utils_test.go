package utils

import (
	"errors"
	"strings"
	"testing"
)

func TestValidateUsername(t *testing.T) {
	valid := []string{
		"alice",
		"Bob_123",
		"user.name-01",
		"a12",
		"0x40user",
		strings.Repeat("a", UsernameMaxLength),
		"  alice  ",
	}
	for _, raw := range valid {
		got, err := ValidateUsername(raw)
		if err != nil {
			t.Fatalf("ValidateUsername(%q) unexpected error: %v", raw, err)
		}
		if got != strings.TrimSpace(raw) {
			t.Fatalf("ValidateUsername(%q) = %q, want %q", raw, got, strings.TrimSpace(raw))
		}
	}

	invalid := []string{
		"",
		"  ",
		"ab",
		strings.Repeat("a", UsernameMaxLength+1),
		"admin@corp.com",
		"_versions",
		"_VERSIONS",
		"_trash",
		"_0x40",
		".alice",
		"-alice",
		"_alice",
		"alice.",
		"al..ice",
		"a/b",
		`a\b`,
		"a:b",
		"a b",
		"alice\nbob",
		"алиса",
		"CON",
		"con",
		"con.txt",
		"PRN",
		"AUX",
		"NUL",
		"nul.tar.gz",
		"COM1",
		"com9.log",
		"LPT1",
		"lpt9",
	}
	for _, raw := range invalid {
		if got, err := ValidateUsername(raw); err == nil {
			t.Fatalf("ValidateUsername(%q) unexpectedly succeeded with %q", raw, got)
		} else if !errors.Is(err, ErrInvalidUsername) {
			t.Fatalf("ValidateUsername(%q) expected ErrInvalidUsername, got %v", raw, err)
		}
	}
}
