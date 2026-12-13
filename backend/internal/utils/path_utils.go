package utils

import (
	"errors"
	"path"
	"strings"
	"unicode/utf8"
)

var (
	ErrInvalidPath     = errors.New("invalid or dangerous path")
	ErrInvalidFilename = errors.New("invalid filename")
)

// SanitizePath validates and normalizes a virtual folder path, always returning
// a clean Unix-style path rooted at "/".
func SanitizePath(inputPath string) (string, error) {
	if inputPath == "" {
		return "/", nil
	}

	if !utf8.ValidString(inputPath) {
		return "", ErrInvalidPath
	}

	if strings.ContainsRune(inputPath, '\\') || strings.ContainsAny(inputPath, "<>:\"|?*") {
		return "", ErrInvalidPath
	}

	for _, r := range inputPath {
		if r < 0x20 || r == 0x7f {
			return "", ErrInvalidPath
		}
	}

	// Reject any traversal segment before path.Clean can collapse it.
	for _, seg := range strings.Split(inputPath, "/") {
		if seg == ".." {
			return "", ErrInvalidPath
		}
	}

	cleaned := path.Clean("/" + inputPath)
	if !strings.HasPrefix(cleaned, "/") {
		return "", ErrInvalidPath
	}

	return cleaned, nil
}

// ValidatePath reports whether inputPath is a valid virtual path.
func ValidatePath(inputPath string) bool {
	_, err := SanitizePath(inputPath)
	return err == nil
}

// JoinPaths sanitizes base and relative paths and joins them into a clean virtual path.
func JoinPaths(base, relative string) (string, error) {
	cleanBase, err := SanitizePath(base)
	if err != nil {
		return "", err
	}

	cleanRelative, err := SanitizePath(relative)
	if err != nil {
		return "", err
	}

	joined := path.Join(cleanBase, cleanRelative)
	return SanitizePath(joined)
}

// SanitizeFilename validates a single filename (not a path), rejecting empty names,
// "." and "..", path separators ('/', '\'), null bytes, control characters (< 0x20 or 0x7f),
// invalid UTF-8, and names longer than 255 runes.
func SanitizeFilename(name string) (string, error) {
	if !utf8.ValidString(name) {
		return "", ErrInvalidFilename
	}

	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return "", ErrInvalidFilename
		}
		if r == '/' || r == '\\' {
			return "", ErrInvalidFilename
		}
	}

	trimmed := strings.TrimSpace(name)
	if trimmed == "" || trimmed == "." || trimmed == ".." {
		return "", ErrInvalidFilename
	}

	if utf8.RuneCountInString(trimmed) > 255 {
		return "", ErrInvalidFilename
	}

	return trimmed, nil
}
