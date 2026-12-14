package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

var errLockBusy = errors.New("lock held by another process")

// posixShellQuote safely single-quotes s for POSIX shells (sh/bash/zsh), stripping
// NUL, CR, LF, and ANSI escape sequences so server-supplied filenames or object keys
// can never inject shell commands when copy-pasted.
func posixShellQuote(s string) string {
	cleaned := sanitizeTerminalString(s)
	cleaned = strings.ReplaceAll(cleaned, "\x00", "")
	cleaned = strings.ReplaceAll(cleaned, "\r", "")
	cleaned = strings.ReplaceAll(cleaned, "\n", "")
	return "'" + strings.ReplaceAll(cleaned, "'", `'\''`) + "'"
}

// sanitizeTerminalString strips ANSI escape sequences (CSI, OSC, 2-byte ESC sequences,
// and 8-bit C1 control characters) and ASCII control characters from server-supplied
// strings before displaying them on a terminal.
func sanitizeTerminalString(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		c := s[i]
		if c == 0x1b { // ESC
			i++
			if i >= len(s) {
				break
			}
			switch s[i] {
			case '[': // CSI: ESC [ ... final byte 0x40-0x7e
				i++
				for i < len(s) && (s[i] < 0x40 || s[i] > 0x7e) {
					i++
				}
				if i < len(s) {
					i++
				}
			case ']': // OSC: ESC ] ... (BEL or ESC \)
				i++
				for i < len(s) {
					if s[i] == 0x07 {
						i++
						break
					}
					if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '\\' {
						i += 2
						break
					}
					i++
				}
			default:
				// 2-byte escape sequence
				i++
			}
			continue
		}
		if c < 0x20 || c == 0x7f {
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			i++
			continue
		}
		// Strip C1 control block (U+0080..U+009F), including full 8-bit CSI (U+009B) and OSC (U+009D) sequences.
		if r >= 0x80 && r <= 0x9f {
			i += size
			switch r {
			case 0x9b: // 8-bit CSI: ... final byte 0x40-0x7e
				for i < len(s) && (s[i] < 0x40 || s[i] > 0x7e) {
					i++
				}
				if i < len(s) {
					i++
				}
			case 0x9d: // 8-bit OSC: ... BEL, ESC \, or ST (U+009C)
				for i < len(s) {
					if s[i] == 0x07 {
						i++
						break
					}
					if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '\\' {
						i += 2
						break
					}
					nextR, nextSz := utf8.DecodeRuneInString(s[i:])
					i += nextSz
					if nextR == 0x9c {
						break
					}
				}
			}
			continue
		}
		b.WriteRune(r)
		i += size
	}
	return b.String()
}

// isWindowsReservedName reports whether a path segment matches a Windows reserved
// DOS device name (CON, PRN, AUX, NUL, COM1-COM9, LPT1-LPT9), case-insensitively,
// with or without a dot extension (e.g. "NUL" or "con.txt").
func isWindowsReservedName(seg string) bool {
	base := seg
	if dot := strings.IndexByte(base, '.'); dot >= 0 {
		base = base[:dot]
	}
	base = strings.TrimRight(base, " ")
	switch strings.ToUpper(base) {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	default:
		return false
	}
}

// validateSafePathSegment validates a single filename or directory segment against
// path traversal, control characters, Windows forbidden characters (<>:"|?*), and
// Windows reserved device names.
func validateSafePathSegment(seg string) error {
	if !utf8.ValidString(seg) {
		return errors.New("segment is not valid UTF-8")
	}
	if seg == "" || seg == "." || seg == ".." {
		return fmt.Errorf("forbidden path segment %q", seg)
	}
	for _, r := range seg {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' ||
			r == '<' || r == '>' || r == ':' || r == '"' || r == '|' || r == '?' || r == '*' {
			return fmt.Errorf("forbidden character in path segment %q", seg)
		}
	}
	if isWindowsReservedName(seg) {
		return fmt.Errorf("forbidden Windows reserved device name %q", seg)
	}
	return nil
}

// validateAPIPathID rejects empty, traversal ("." / ".."), separator, query/fragment,
// and control characters in API path parameters (fileID, uploadID, versionID) BEFORE
// url.PathEscape is applied.
func validateAPIPathID(kind, id string) error {
	if id == "" || id == "." || id == ".." {
		return fmt.Errorf("invalid %s %q", kind, id)
	}
	if !utf8.ValidString(id) {
		return fmt.Errorf("invalid %s: not valid UTF-8", kind)
	}
	for _, r := range id {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' || r == '?' || r == '#' {
			return fmt.Errorf("invalid %s %q", kind, id)
		}
	}
	return nil
}

// rootCreateTemp creates a unique new file inside root under dirRel ("" or "." for root itself)
// using O_CREATE|O_EXCL|O_RDWR so temp files can never escape the os.Root or follow symlinks.
func rootCreateTemp(root *os.Root, dirRel, prefix, suffix string, perm os.FileMode) (*os.File, string, error) {
	if root == nil {
		return nil, "", errors.New("root directory handle is nil")
	}
	var rnd [8]byte
	for attempt := 0; attempt < 64; attempt++ {
		if _, err := rand.Read(rnd[:]); err != nil {
			return nil, "", fmt.Errorf("generate temp filename entropy: %w", err)
		}
		name := prefix + hex.EncodeToString(rnd[:]) + suffix
		rel := name
		if dirRel != "" && dirRel != "." {
			rel = filepath.Join(dirRel, name)
		}
		f, err := root.OpenFile(rel, os.O_CREATE|os.O_EXCL|os.O_RDWR, perm)
		if err == nil {
			return f, rel, nil
		}
		if errors.Is(err, os.ErrExist) {
			continue
		}
		return nil, "", err
	}
	return nil, "", errors.New("failed to allocate unique temp file name in root")
}

const maxFilenameBytes = 255

// truncateUTF8Bytes returns the longest valid UTF-8 prefix of s whose byte length <= maxBytes.
func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	end := 0
	for idx, r := range s {
		sz := utf8.RuneLen(r)
		if sz < 0 {
			sz = 1
		}
		if idx+sz > maxBytes {
			break
		}
		end = idx + sz
	}
	return s[:end]
}

// clampFilenameWithSuffix constructs stem + suffix + ext guaranteed to be <= maxBytes UTF-8 bytes
// (default 255 for POSIX/NTFS/APFS filename limits), preserving suffix intact and truncating stem
// (and only if unavoidable, ext) cleanly on UTF-8 rune boundaries.
func clampFilenameWithSuffix(stem, suffix, ext string, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = maxFilenameBytes
	}
	if len(stem)+len(suffix)+len(ext) <= maxBytes {
		return stem + suffix + ext
	}

	availForStemAndExt := maxBytes - len(suffix)
	if availForStemAndExt <= 0 {
		return truncateUTF8Bytes(suffix, maxBytes)
	}

	if len(ext) >= availForStemAndExt {
		// Reserve at least 1 byte for stem when possible, otherwise clamp ext to fit.
		if availForStemAndExt > 1 {
			ext = truncateUTF8Bytes(ext, availForStemAndExt-1)
		} else {
			ext = ""
		}
	}

	availForStem := availForStemAndExt - len(ext)
	clampedStem := truncateUTF8Bytes(stem, availForStem)
	clampedStem = strings.TrimRight(clampedStem, " .")
	if clampedStem == "" || clampedStem == "." || clampedStem == ".." {
		if availForStem >= 4 {
			clampedStem = "file"
		} else if availForStem >= 1 {
			clampedStem = "f"
		}
	}
	candidate := clampedStem + suffix + ext
	if isWindowsReservedName(candidate) && len(candidate) < maxBytes {
		candidate = "_" + candidate
	}
	if len(candidate) > maxBytes {
		// Final safety guard if prefixing "_" pushed over maxBytes.
		if availForStem > 1 {
			clampedStem = "_" + truncateUTF8Bytes(clampedStem, availForStem-1)
			candidate = clampedStem + suffix + ext
		}
	}
	return candidate
}
