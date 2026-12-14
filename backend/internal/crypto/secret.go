package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
)

// ParseKey parses a 256-bit (32-byte) key from either a 64-character hex string
// or a base64-encoded 32-byte string, rejecting known weak defaults and all-zero keys.
func ParseKey(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("crypto: key is empty")
	}

	weakKeys := []string{
		"12345678901234567890123456789012",
		"a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6",
		"0000000000000000000000000000000000000000000000000000000000000000",
	}
	for _, weak := range weakKeys {
		if strings.EqualFold(raw, weak) {
			return nil, fmt.Errorf("crypto: key uses a forbidden default/weak value")
		}
	}

	if len(raw) == 64 {
		if decoded, err := hex.DecodeString(raw); err == nil && len(decoded) == keySize {
			if err := validateKeyEntropy(decoded); err != nil {
				return nil, err
			}
			return decoded, nil
		}
	}

	if decoded, err := base64.StdEncoding.DecodeString(raw); err == nil && len(decoded) == keySize {
		if err := validateKeyEntropy(decoded); err != nil {
			return nil, err
		}
		return decoded, nil
	}

	if decoded, err := base64.RawStdEncoding.DecodeString(raw); err == nil && len(decoded) == keySize {
		if err := validateKeyEntropy(decoded); err != nil {
			return nil, err
		}
		return decoded, nil
	}

	return nil, fmt.Errorf("crypto: key must be 64 hex chars or base64 encoding of 32 bytes")
}

func validateKeyEntropy(b []byte) error {
	if isAllZero(b) {
		return fmt.Errorf("crypto: key must not be all zeros")
	}
	var seen [256]bool
	distinct := 0
	for _, v := range b {
		if !seen[v] {
			seen[v] = true
			distinct++
		}
	}
	if distinct < 4 {
		return fmt.Errorf("crypto: key has insufficient entropy (at least 4 distinct byte values required)")
	}
	return nil
}

func isAllZero(b []byte) bool {
	return bytes.Equal(b, make([]byte, len(b)))
}

// EncryptBytes encrypts small secrets (such as TOTP secrets at rest) with AES-256-GCM,
// prepending a fresh random 12-byte nonce and returning a base64-encoded string.
func EncryptBytes(kek []byte, aad string, plaintext []byte) (string, error) {
	if len(kek) != keySize {
		return "", ErrInvalidKey
	}

	gcm, err := newAESGCM(kek)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("crypto: generate nonce: %w", err)
	}

	sealed := gcm.Seal(nonce, nonce, plaintext, []byte(aad))
	return base64.StdEncoding.EncodeToString(sealed), nil
}

// DecryptBytes decodes a base64 string produced by EncryptBytes and decrypts it with AES-256-GCM.
func DecryptBytes(kek []byte, aad string, encoded string) ([]byte, error) {
	if len(kek) != keySize {
		return nil, ErrInvalidKey
	}

	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("crypto: decode base64 ciphertext: %w", err)
	}

	gcm, err := newAESGCM(kek)
	if err != nil {
		return nil, err
	}

	minLen := gcm.NonceSize() + gcm.Overhead()
	if len(raw) < minLen {
		return nil, fmt.Errorf("%w: ciphertext too short", ErrAuthFailed)
	}

	nonce := raw[:gcm.NonceSize()]
	ciphertext := raw[gcm.NonceSize():]

	plaintext, err := gcm.Open(nil, nonce, ciphertext, []byte(aad))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAuthFailed, err)
	}
	if plaintext == nil {
		return []byte{}, nil
	}
	return plaintext, nil
}
