package main

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	RescueManifestFormat       = "0x40-manifest-v1"
	RescueManifestObjectKey    = "_0x40/manifest.enc"
	RescueManifestContextLabel = "0x40-manifest-v1"

	maxDecompressedManifestBytes = 512 * 1024 * 1024 // 512 MiB gzip bomb guard
)

// RescueManifest mirrors the frozen v2.3.0 _0x40/manifest.enc JSON schema.
type RescueManifest struct {
	Format          string                  `json:"format"`
	GeneratedAt     time.Time               `json:"generated_at"`
	InstanceVersion string                  `json:"instance_version"`
	StorageBackend  string                  `json:"storage_backend"`
	KEKs            []RescueManifestKEK     `json:"keks"`
	Users           []RescueManifestUser    `json:"users"`
	Files           []RescueManifestFile    `json:"files"`
	Versions        []RescueManifestVersion `json:"versions"`
}

// RescueManifestKEK represents an unwrapped 32-byte KEK entry in the encrypted manifest.
type RescueManifestKEK struct {
	KEKID  uint32 `json:"kek_id"`
	KeyB64 string `json:"key_b64"`
}

// RescueManifestUser represents a user record in the encrypted manifest.
type RescueManifestUser struct {
	ID       uint   `json:"id"`
	Username string `json:"username"`
	Email    string `json:"email"`
}

// RescueManifestFile represents an active file record in the encrypted manifest.
type RescueManifestFile struct {
	ID               string    `json:"id"`
	UserID           uint      `json:"user_id"`
	Username         string    `json:"username"`
	VirtualPath      string    `json:"virtual_path"`
	OriginalName     string    `json:"original_name"`
	ObjectKey        string    `json:"object_key"`
	SHA256           string    `json:"sha256"`
	Size             int64     `json:"size"`
	MimeType         string    `json:"mime_type"`
	IsE2EE           bool      `json:"is_e2ee"`
	PQKeyFingerprint string    `json:"pq_key_fingerprint"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// RescueManifestVersion represents a historical file version record in the encrypted manifest.
type RescueManifestVersion struct {
	ID            string    `json:"id"`
	FileID        string    `json:"file_id"`
	UserID        uint      `json:"user_id"`
	Username      string    `json:"username"`
	VersionNumber int       `json:"version_number"`
	VirtualPath   string    `json:"virtual_path"`
	OriginalName  string    `json:"original_name"`
	ObjectKey     string    `json:"object_key"`
	SHA256        string    `json:"sha256"`
	Size          int64     `json:"size"`
	CreatedAt     time.Time `json:"created_at"`
}

// SealRescueManifest JSON-encodes, gzip-compresses, and hybrid-PQ seals a RescueManifest
// into the exact _0x40/manifest.enc wire format.
func SealRescueManifest(pub *HybridPublicKey, m *RescueManifest) ([]byte, error) {
	if m == nil {
		return nil, errors.New("rescue: manifest is nil")
	}
	rawJSON, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("rescue: marshal manifest: %w", err)
	}
	defer clear(rawJSON)

	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	if _, err := gz.Write(rawJSON); err != nil {
		_ = gz.Close()
		return nil, fmt.Errorf("rescue: gzip manifest: %w", err)
	}
	if err := gz.Close(); err != nil {
		return nil, fmt.Errorf("rescue: close manifest gzip: %w", err)
	}
	compressed := gzBuf.Bytes()
	defer clear(compressed)

	return SealHybrid(pub, RescueManifestContextLabel, []byte(RescueManifestObjectKey), compressed)
}

// OpenRescueManifest decrypts, gunzips, and parses an encrypted _0x40/manifest.enc blob.
func OpenRescueManifest(priv *HybridPrivateKey, raw []byte) (*RescueManifest, error) {
	compressed, err := OpenHybrid(priv, RescueManifestContextLabel, []byte(RescueManifestObjectKey), raw)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt %s: %w", RescueManifestObjectKey, err)
	}
	defer clear(compressed)

	gz, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, fmt.Errorf("failed to decompress %s: %w", RescueManifestObjectKey, err)
	}
	defer gz.Close()

	limited := io.LimitReader(gz, maxDecompressedManifestBytes+1)
	plainJSON, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("failed to read decompressed %s: %w", RescueManifestObjectKey, err)
	}
	defer clear(plainJSON)
	if int64(len(plainJSON)) > maxDecompressedManifestBytes {
		return nil, fmt.Errorf("decompressed manifest exceeds safety limit of %d bytes", maxDecompressedManifestBytes)
	}

	var manifest RescueManifest
	if err := json.Unmarshal(plainJSON, &manifest); err != nil {
		return nil, fmt.Errorf("failed to parse manifest JSON: %w", err)
	}
	if manifest.Format != "" && manifest.Format != RescueManifestFormat {
		return nil, fmt.Errorf("unsupported manifest format %q (expected %q)", manifest.Format, RescueManifestFormat)
	}
	return &manifest, nil
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func (a *App) cmdRescue(args []string) error {
	fs := flag.NewFlagSet("rescue", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	sourceFlag := fs.String("source", "", "Path to local storage directory or synced S3 dump containing _0x40/manifest.enc")
	keyFlag := fs.String("key", "", "Post-Quantum private key (0x40_pqsec_..., @/path/to/file, or key/recovery-kit file path)")
	outFlag := fs.String("out", "", "Destination directory for decrypted plaintext files")
	verifyOnlyFlag := fs.Bool("verify-only", false, "Decrypt and verify all files without writing plaintext to disk")
	userFlag := fs.String("user", "", "Only restore/verify files belonging to this username")
	versionsFlag := fs.Bool("versions", false, "Also restore/verify historical file versions under <out>/_versions/")

	if err := parseFlagsInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %s\nusage: 0x40 rescue --source <dir> --key <0x40_pqsec_...|file> [--out <dir>] [--verify-only] [--user <username>] [--versions]", strings.Join(fs.Args(), " "))
	}

	sourceDir := strings.TrimSpace(*sourceFlag)
	if sourceDir == "" {
		return errors.New("--source is required\nusage: 0x40 rescue --source <dir> --key <0x40_pqsec_...|file> [--out <dir>] [--verify-only] [--user <username>] [--versions]")
	}
	if strings.TrimSpace(*keyFlag) == "" {
		return errors.New("--key is required\nusage: 0x40 rescue --source <dir> --key <0x40_pqsec_...|file> [--out <dir>] [--verify-only] [--user <username>] [--versions]")
	}

	verifyOnly := *verifyOnlyFlag
	outDir := strings.TrimSpace(*outFlag)
	if !verifyOnly && outDir == "" {
		return errors.New("--out is required unless --verify-only is set")
	}

	sourceAbs, err := filepath.Abs(sourceDir)
	if err != nil {
		return fmt.Errorf("failed to resolve source path %s: %w", sourceDir, err)
	}
	srcInfo, err := os.Stat(sourceAbs)
	if err != nil {
		return fmt.Errorf("failed to access source directory %s: %w", sourceDir, err)
	}
	if !srcInfo.IsDir() {
		return fmt.Errorf("source path %s is not a directory", sourceDir)
	}

	var outAbs string
	if !verifyOnly {
		outAbs, err = filepath.Abs(outDir)
		if err != nil {
			return fmt.Errorf("failed to resolve output path %s: %w", outDir, err)
		}
		if err := os.MkdirAll(outAbs, 0o755); err != nil {
			return fmt.Errorf("failed to create output directory %s: %w", outDir, err)
		}
	}

	priv, err := LoadPrivateKeyArg(*keyFlag)
	if err != nil {
		return err
	}

	manifestPath := filepath.Join(sourceAbs, "_0x40", "manifest.enc")
	manifestRaw, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("failed to read encrypted manifest %s: %w", manifestPath, err)
	}

	manifest, err := OpenRescueManifest(priv, manifestRaw)
	if err != nil {
		return err
	}

	keks := make(map[uint32][]byte, len(manifest.KEKs))
	defer func() {
		for _, k := range keks {
			clear(k)
		}
	}()
	for _, entry := range manifest.KEKs {
		rawKEK, decErr := decodeBase64Key(entry.KeyB64)
		if decErr != nil {
			return fmt.Errorf("invalid base64 for KEK ID %d in manifest: %w", entry.KEKID, decErr)
		}
		if len(rawKEK) != streamKeySize {
			clear(rawKEK)
			return fmt.Errorf("invalid key length for KEK ID %d in manifest: got %d bytes, want %d", entry.KEKID, len(rawKEK), streamKeySize)
		}
		keks[entry.KEKID] = rawKEK
	}

	userMap := make(map[uint]string, len(manifest.Users))
	for _, u := range manifest.Users {
		if strings.TrimSpace(u.Username) != "" {
			userMap[u.ID] = strings.TrimSpace(u.Username)
		}
	}

	resolveUsername := func(explicit string, userID uint) string {
		if s := strings.TrimSpace(explicit); s != "" {
			return s
		}
		if s := userMap[userID]; s != "" {
			return s
		}
		return fmt.Sprintf("user-%d", userID)
	}

	userFilter := strings.TrimSpace(*userFlag)

	var (
		restoredCount int
		verifiedCount int
		skippedCount  int
		failedCount   int
		totalBytes    int64
	)

	processEntry := func(prefixSegments []string, username, virtualPath, filename, objectKey, expectedSHA256 string, mtime time.Time) {
		relDisplay, dstPath, pathErr := safeResolveRescueDest(outAbs, prefixSegments, username, virtualPath, filename)
		if pathErr != nil {
			failedCount++
			fmt.Fprintf(a.Stderr, "FAILED  %s: unsafe destination path: %v\n", objectKey, pathErr)
			return
		}

		srcPath, srcErr := safeResolveSourceObject(sourceAbs, objectKey)
		if srcErr != nil {
			failedCount++
			fmt.Fprintf(a.Stderr, "FAILED  %s: unsafe object key %q: %v\n", relDisplay, objectKey, srcErr)
			return
		}

		srcFile, openErr := os.Open(srcPath)
		if openErr != nil {
			if errors.Is(openErr, os.ErrNotExist) {
				skippedCount++
				fmt.Fprintf(a.Stderr, "Warning: skipping missing object %s (%s)\n", objectKey, relDisplay)
				return
			}
			failedCount++
			fmt.Fprintf(a.Stderr, "FAILED  %s: open %s: %v\n", relDisplay, srcPath, openErr)
			return
		}
		defer srcFile.Close()

		var (
			dst     io.Writer
			tmpFile *os.File
			tmpPath string
		)
		if verifyOnly {
			dst = io.Discard
		} else {
			if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
				failedCount++
				fmt.Fprintf(a.Stderr, "FAILED  %s: create directory: %v\n", relDisplay, err)
				return
			}
			tmpFile, err = os.CreateTemp(filepath.Dir(dstPath), ".0x40-rescue-*.tmp")
			if err != nil {
				failedCount++
				fmt.Fprintf(a.Stderr, "FAILED  %s: create temp file: %v\n", relDisplay, err)
				return
			}
			tmpPath = tmpFile.Name()
			dst = tmpFile
		}

		cleanupTemp := func() {
			if tmpFile != nil {
				_ = tmpFile.Close()
				tmpFile = nil
			}
			if tmpPath != "" {
				_ = os.Remove(tmpPath)
				tmpPath = ""
			}
		}

		cw := &countingWriter{w: dst}
		actualSHA, decErr := DecryptV2Stream(keks, priv, objectKey, srcFile, cw)
		if decErr != nil {
			cleanupTemp()
			failedCount++
			fmt.Fprintf(a.Stderr, "FAILED  %s: decryption failed: %v\n", relDisplay, decErr)
			return
		}

		if expectedSHA256 != "" && !strings.EqualFold(actualSHA, expectedSHA256) {
			cleanupTemp()
			failedCount++
			fmt.Fprintf(a.Stderr, "FAILED  %s: SHA-256 mismatch (got %s, expected %s)\n", relDisplay, actualSHA, expectedSHA256)
			return
		}

		if !verifyOnly {
			if err := tmpFile.Close(); err != nil {
				tmpFile = nil
				cleanupTemp()
				failedCount++
				fmt.Fprintf(a.Stderr, "FAILED  %s: close temp file: %v\n", relDisplay, err)
				return
			}
			tmpFile = nil
			_ = os.Chmod(tmpPath, 0o644)
			if err := os.Rename(tmpPath, dstPath); err != nil {
				cleanupTemp()
				failedCount++
				fmt.Fprintf(a.Stderr, "FAILED  %s: finalize file: %v\n", relDisplay, err)
				return
			}
			tmpPath = ""
			if !mtime.IsZero() {
				_ = os.Chtimes(dstPath, mtime, mtime)
			}
			restoredCount++
		}

		verifiedCount++
		totalBytes += cw.n
	}

	for _, f := range manifest.Files {
		if f.MimeType == "inode/directory" && strings.TrimSpace(f.ObjectKey) == "" {
			continue
		}
		uname := resolveUsername(f.Username, f.UserID)
		if userFilter != "" && uname != userFilter {
			continue
		}
		mtime := f.UpdatedAt
		if mtime.IsZero() {
			mtime = f.CreatedAt
		}
		processEntry(nil, uname, f.VirtualPath, f.OriginalName, f.ObjectKey, f.SHA256, mtime)
	}

	if *versionsFlag {
		for _, v := range manifest.Versions {
			uname := resolveUsername(v.Username, v.UserID)
			if userFilter != "" && uname != userFilter {
				continue
			}
			versionedName := fmt.Sprintf("%s.v%d", v.OriginalName, v.VersionNumber)
			processEntry([]string{"_versions"}, uname, v.VirtualPath, versionedName, v.ObjectKey, v.SHA256, v.CreatedAt)
		}
	}

	genAt := "-"
	if !manifest.GeneratedAt.IsZero() {
		genAt = manifest.GeneratedAt.UTC().Format(time.RFC3339)
	}
	modeDesc := "restore -> " + outDir
	if verifyOnly {
		modeDesc = "verify-only"
	}

	fmt.Fprintf(a.Stdout, "Manifest generated_at: %s (version=%s, backend=%s)\n", genAt, manifest.InstanceVersion, manifest.StorageBackend)
	fmt.Fprintf(a.Stdout, "Mode:                  %s\n", modeDesc)
	fmt.Fprintf(a.Stdout, "Restored:              %d\n", restoredCount)
	fmt.Fprintf(a.Stdout, "Verified:              %d\n", verifiedCount)
	fmt.Fprintf(a.Stdout, "Skipped:               %d\n", skippedCount)
	fmt.Fprintf(a.Stdout, "Failed:                %d\n", failedCount)
	fmt.Fprintf(a.Stdout, "Total bytes:           %s (%d bytes)\n", humanBytes(totalBytes), totalBytes)

	if failedCount > 0 {
		return fmt.Errorf("rescue finished with %d failed file(s)", failedCount)
	}
	return nil
}

func decodeBase64Key(s string) ([]byte, error) {
	trimmed := strings.TrimSpace(s)
	if decoded, err := base64.StdEncoding.DecodeString(trimmed); err == nil {
		return decoded, nil
	}
	return base64.RawStdEncoding.DecodeString(trimmed)
}

func validateSafePathSegment(seg string) error {
	if !utf8.ValidString(seg) {
		return errors.New("segment is not valid UTF-8")
	}
	if seg == "" || seg == "." || seg == ".." {
		return fmt.Errorf("forbidden path segment %q", seg)
	}
	for _, r := range seg {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' {
			return fmt.Errorf("forbidden character in path segment %q", seg)
		}
	}
	return nil
}

func safeResolveSourceObject(sourceAbs, objectKey string) (string, error) {
	if strings.TrimSpace(objectKey) == "" {
		return "", errors.New("object key is empty")
	}
	if !utf8.ValidString(objectKey) || strings.ContainsRune(objectKey, '\\') {
		return "", fmt.Errorf("invalid object key %q", objectKey)
	}
	var parts []string
	for _, seg := range strings.Split(objectKey, "/") {
		if seg == "" {
			continue
		}
		if err := validateSafePathSegment(seg); err != nil {
			return "", err
		}
		parts = append(parts, seg)
	}
	if len(parts) == 0 {
		return "", fmt.Errorf("object key %q has no path segments", objectKey)
	}

	full := filepath.Join(append([]string{sourceAbs}, parts...)...)
	rel, err := filepath.Rel(sourceAbs, full)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("object key %q escapes source directory", objectKey)
	}
	return full, nil
}

func safeResolveRescueDest(outAbs string, prefixSegments []string, username, virtualPath, filename string) (relDisplay string, absDest string, err error) {
	if err := validateSafePathSegment(username); err != nil {
		return "", "", fmt.Errorf("invalid username %q: %w", username, err)
	}
	if err := validateSafePathSegment(filename); err != nil {
		return "", "", fmt.Errorf("invalid filename %q: %w", filename, err)
	}
	if !utf8.ValidString(virtualPath) || strings.ContainsRune(virtualPath, '\\') {
		return "", "", fmt.Errorf("invalid virtual_path %q", virtualPath)
	}

	parts := make([]string, 0, len(prefixSegments)+4)
	for _, seg := range prefixSegments {
		if err := validateSafePathSegment(seg); err != nil {
			return "", "", err
		}
		parts = append(parts, seg)
	}
	parts = append(parts, username)

	for _, seg := range strings.Split(virtualPath, "/") {
		if seg == "" {
			continue
		}
		if err := validateSafePathSegment(seg); err != nil {
			return "", "", fmt.Errorf("invalid virtual_path %q: %w", virtualPath, err)
		}
		parts = append(parts, seg)
	}
	parts = append(parts, filename)

	relDisplay = strings.Join(parts, "/")
	if outAbs == "" {
		return relDisplay, "", nil
	}

	absDest = filepath.Join(append([]string{outAbs}, parts...)...)
	rel, err := filepath.Rel(outAbs, absDest)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", "", fmt.Errorf("resolved path %q escapes output directory", relDisplay)
	}
	return relDisplay, absDest, nil
}
