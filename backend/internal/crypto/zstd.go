package crypto

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"

	"github.com/klauspost/compress/zstd"
)

const (
	adaptiveCompressMinSize int64 = 1024
	adaptiveCompressMaxSize int64 = 32 * 1024 * 1024
	maxConcurrentZstdBuffer       = 4
)

var (
	// adaptiveZstdSem bounds concurrent in-memory Zstd compression buffers to at most 4
	// simultaneous requests (~256-384 MiB peak worst case); excess callers fall back
	// immediately to O(1) streaming uncompressed encryption without blocking.
	adaptiveZstdSem = make(chan struct{}, maxConcurrentZstdBuffer)

	incompressibleMIMEs = map[string]struct{}{
		"image/jpeg":                   {},
		"image/jpg":                    {},
		"image/png":                    {},
		"image/webp":                   {},
		"image/gif":                    {},
		"image/avif":                   {},
		"image/heic":                   {},
		"image/heif":                   {},
		"application/zip":              {},
		"application/gzip":             {},
		"application/x-gzip":           {},
		"application/zstd":             {},
		"application/x-bzip2":          {},
		"application/x-xz":             {},
		"application/x-7z-compressed":  {},
		"application/vnd.rar":          {},
		"application/pdf":              {},
		"font/woff2":                   {},
	}

	incompressibleExts = map[string]struct{}{
		".jpg":   {},
		".jpeg":  {},
		".png":   {},
		".webp":  {},
		".gif":   {},
		".avif":  {},
		".heic":  {},
		".mp4":   {},
		".mkv":   {},
		".webm":  {},
		".mov":   {},
		".mp3":   {},
		".flac":  {},
		".ogg":   {},
		".zip":   {},
		".gz":    {},
		".zst":   {},
		".bz2":   {},
		".xz":    {},
		".7z":    {},
		".rar":   {},
		".pdf":   {},
		".woff2": {},
	}

	compressibleMIMEs = map[string]struct{}{
		"application/json":         {},
		"application/xml":          {},
		"application/javascript":   {},
		"application/x-javascript": {},
		"application/sql":          {},
		"application/yaml":         {},
		"application/x-yaml":       {},
		"application/toml":         {},
		"application/x-tar":        {},
		"image/svg+xml":            {},
	}

	compressibleExts = map[string]struct{}{
		".txt":  {},
		".md":   {},
		".csv":  {},
		".log":  {},
		".json": {},
		".xml":  {},
		".yaml": {},
		".yml":  {},
		".toml": {},
		".sql":  {},
		".tar":  {},
		".go":   {},
		".ts":   {},
		".tsx":  {},
		".js":   {},
		".py":   {},
		".rs":   {},
		".c":    {},
		".h":    {},
		".cpp":  {},
		".html": {},
		".css":  {},
		".scss": {},
		".svg":  {},
	}

	zstdEncoderPool = sync.Pool{
		New: func() any {
			enc, err := zstd.NewWriter(nil,
				zstd.WithEncoderLevel(zstd.SpeedDefault),
				zstd.WithEncoderConcurrency(1),
			)
			if err != nil {
				return nil
			}
			return enc
		},
	}
)

// ShouldCompressMIME reports whether a file with the given MIME type and filename
// is a good candidate for adaptive Zstd compression before AES-256-GCM encryption.
// Already-compressed media/archive formats always return false.
func ShouldCompressMIME(mimeType, filename string) bool {
	baseMime := strings.TrimSpace(mimeType)
	if idx := strings.IndexByte(baseMime, ';'); idx >= 0 {
		baseMime = baseMime[:idx]
	}
	baseMime = strings.ToLower(strings.TrimSpace(baseMime))

	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(filename)))

	// Always skip already-compressed media, archives, fonts, and PDFs.
	if strings.HasPrefix(baseMime, "video/") || strings.HasPrefix(baseMime, "audio/") {
		return false
	}
	if _, skip := incompressibleMIMEs[baseMime]; skip {
		return false
	}
	if _, skip := incompressibleExts[ext]; skip {
		return false
	}

	// Compress known text/structured/source formats.
	if strings.HasPrefix(baseMime, "text/") {
		return true
	}
	if _, ok := compressibleMIMEs[baseMime]; ok {
		return true
	}
	if _, ok := compressibleExts[ext]; ok {
		return true
	}
	return false
}

// EncryptStreamAdaptiveWithKeyRing encrypts plaintextSize bytes from src into dst using the
// active KEK from kr. For compressible MIME types/extensions in [1 KiB, 32 MiB], it buffers
// the plaintext, computes the SHA-256 of the uncompressed plaintext, compresses with Zstd
// (SpeedDefault), and writes a FlagCompressed 0X40V2 stream only when compression saves at
// least 10% (len(compressed) < plaintextSize*9/10). Otherwise (or when all 4 adaptive
// compression slots are busy) it falls back cleanly to standard uncompressed
// EncryptStreamWithKeyRing with O(1) RAM.
func EncryptStreamAdaptiveWithKeyRing(
	kr *KeyRing,
	objectKey, mimeType, filename string,
	plaintextSize int64,
	src io.Reader,
	dst io.Writer,
) (encryptedSize int64, sha256Hex string, compressed bool, err error) {
	if kr == nil {
		return 0, "", false, ErrInvalidKey
	}
	if plaintextSize < 0 {
		return 0, "", false, fmt.Errorf("%w: negative plaintext size %d", ErrSizeMismatch, plaintextSize)
	}
	if dst == nil {
		return 0, "", false, errors.New("crypto: destination writer is nil")
	}
	if plaintextSize > 0 && src == nil {
		return 0, "", false, errors.New("crypto: source reader is nil")
	}

	if !ShouldCompressMIME(mimeType, filename) ||
		plaintextSize < adaptiveCompressMinSize ||
		plaintextSize > adaptiveCompressMaxSize {
		encSize, shaHex, encErr := EncryptStreamWithKeyRing(kr, objectKey, plaintextSize, src, dst)
		return encSize, shaHex, false, encErr
	}

	select {
	case adaptiveZstdSem <- struct{}{}:
		defer func() { <-adaptiveZstdSem }()
	default:
		// All adaptive buffering slots are occupied; fall back immediately to O(1) streaming.
		encSize, shaHex, encErr := EncryptStreamWithKeyRing(kr, objectKey, plaintextSize, src, dst)
		return encSize, shaHex, false, encErr
	}

	plain := make([]byte, plaintextSize)
	defer clear(plain)
	if _, err := io.ReadFull(src, plain); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, "", false, fmt.Errorf("%w: source shorter than expected %d bytes", ErrSizeMismatch, plaintextSize)
		}
		return 0, "", false, fmt.Errorf("crypto: read plaintext for adaptive compression: %w", err)
	}
	if err := ensureEOF(src); err != nil {
		return 0, "", false, err
	}

	sum := sha256.Sum256(plain)
	plainSHA := hex.EncodeToString(sum[:])

	enc, _ := zstdEncoderPool.Get().(*zstd.Encoder)
	if enc == nil {
		enc, err = zstd.NewWriter(nil,
			zstd.WithEncoderLevel(zstd.SpeedDefault),
			zstd.WithEncoderConcurrency(1),
		)
		if err != nil {
			// Fall back cleanly to uncompressed encryption if encoder init fails.
			encSize, gotSHA, encErr := EncryptStreamWithKeyRing(kr, objectKey, plaintextSize, bytes.NewReader(plain), dst)
			return encSize, gotSHA, false, encErr
		}
	}
	compressedBytes := enc.EncodeAll(plain, make([]byte, 0, len(plain)/2))
	defer clear(compressedBytes)
	zstdEncoderPool.Put(enc)

	if int64(len(compressedBytes)) < plaintextSize*9/10 {
		kekID, kek := kr.Active()
		if len(kek) != keySize {
			clear(kek)
			return 0, "", false, ErrInvalidKey
		}
		defer clear(kek)

		encSize, _, encErr := encryptStreamInternal(
			kek,
			kekID,
			FlagCompressed,
			nil,
			objectKey,
			int64(len(compressedBytes)),
			bytes.NewReader(compressedBytes),
			dst,
		)
		if encErr != nil {
			return 0, "", false, encErr
		}
		return encSize, plainSHA, true, nil
	}

	encSize, gotSHA, encErr := EncryptStreamWithKeyRing(kr, objectKey, plaintextSize, bytes.NewReader(plain), dst)
	if encErr != nil {
		return 0, "", false, encErr
	}
	return encSize, gotSHA, false, nil
}
