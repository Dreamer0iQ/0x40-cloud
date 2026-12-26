package utils

import (
	"errors"
	"fmt"
	"strings"
)

const (
	UsernameMinLength = 3
	UsernameMaxLength = 50
)

var ErrInvalidUsername = errors.New("invalid username")

// ValidateUsername trims surrounding whitespace and enforces strict ASCII username
// invariants: 3-50 ASCII chars, starts with [a-zA-Z0-9], remaining chars [a-zA-Z0-9._-],
// no trailing '.', no consecutive '..', and no reserved system or Windows DOS device names.
func ValidateUsername(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) < UsernameMinLength || len(trimmed) > UsernameMaxLength {
		return "", fmt.Errorf("%w: must be between %d and %d characters", ErrInvalidUsername, UsernameMinLength, UsernameMaxLength)
	}

	if !isASCIIAlphaNum(trimmed[0]) {
		return "", fmt.Errorf("%w: must start with an ASCII letter or digit", ErrInvalidUsername)
	}

	if trimmed[len(trimmed)-1] == '.' {
		return "", fmt.Errorf("%w: must not end with '.'", ErrInvalidUsername)
	}

	if strings.Contains(trimmed, "..") {
		return "", fmt.Errorf("%w: must not contain '..'", ErrInvalidUsername)
	}

	for i := 0; i < len(trimmed); i++ {
		b := trimmed[i]
		if isASCIIAlphaNum(b) || b == '.' || b == '_' || b == '-' {
			continue
		}
		return "", fmt.Errorf("%w: contains unsupported character %q (only ASCII letters, digits, '.', '_', '-' allowed)", ErrInvalidUsername, b)
	}

	if isReservedSystemUsername(trimmed) || isWindowsReservedDeviceName(trimmed) {
		return "", fmt.Errorf("%w: %q is a reserved name", ErrInvalidUsername, trimmed)
	}

	return trimmed, nil
}

func isASCIIAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isReservedSystemUsername(name string) bool {
	switch strings.ToLower(name) {
	case "_versions", "_trash", "_0x40":
		return true
	}
	return false
}

// isWindowsReservedDeviceName reports whether name matches a Windows reserved DOS
// device name (CON, PRN, AUX, NUL, COM1-COM9, LPT1-LPT9), case-insensitively,
// with or without an extension (e.g. "con.txt").
func isWindowsReservedDeviceName(name string) bool {
	base := name
	if dot := strings.IndexByte(base, '.'); dot >= 0 {
		base = base[:dot]
	}
	switch strings.ToUpper(base) {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	default:
		return false
	}
}
