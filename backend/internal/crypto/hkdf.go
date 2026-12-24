package crypto

import (
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
)

const (
	// HKDF-SHA256 domain separation purpose labels (info parameter).
	PurposeFileKEK        = "file-kek"
	PurposeTOTPSecret     = "totp-secret"
	PurposeBackupPepper   = "backup-pepper"
	PurposePATPepper      = "pat-pepper"
	PurposeKEKWrap        = "kek-wrap"
	PurposeAuditChain     = "audit-chain-v1"
	PurposeSettingsSecret = "settings-secret-v1"
	PurposeOIDCState      = "oidc-state-v1"
	PurposePasskeyDummyID     = "passkey-dummy-id"
	PurposeDropBoxReceipt     = "dropbox-receipt-v2"
	PurposeUploadChunkStaging = "upload-chunk-staging-v1"

	hkdfSalt = "0x40-cloud-v2-hkdf-salt"
)

var ErrInvalidPurpose = errors.New("crypto: HKDF purpose must not be empty")

// DeriveSubkey derives a domain-separated 32-byte subkey from a 32-byte masterKey
// using HKDF-SHA256 (RFC 5869) with a fixed protocol salt and the given purpose label.
func DeriveSubkey(masterKey []byte, purpose string) ([]byte, error) {
	if len(masterKey) != keySize {
		return nil, ErrInvalidKey
	}
	if strings.TrimSpace(purpose) == "" {
		return nil, ErrInvalidPurpose
	}
	subkey, err := hkdf.Key(sha256.New, masterKey, []byte(hkdfSalt), purpose, keySize)
	if err != nil {
		return nil, fmt.Errorf("crypto: derive subkey for %q: %w", purpose, err)
	}
	return subkey, nil
}

// DeriveDropBoxReceiptKey derives the domain-separated 32-byte HKDF-SHA256 HMAC key
// ("dropbox-receipt-v2") for Drop-Box delivery receipts from the 32-byte ENCRYPTION_KEY.
func DeriveDropBoxReceiptKey(masterKey []byte) ([]byte, error) {
	return DeriveSubkey(masterKey, PurposeDropBoxReceipt)
}

// DeriveSubkeyFromSecret derives a domain-separated 32-byte subkey from an arbitrary-length
// non-empty secret (such as JWT_SECRET) using HKDF-SHA256 with the protocol salt.
func DeriveSubkeyFromSecret(secret []byte, purpose string) ([]byte, error) {
	if len(secret) == 0 {
		return nil, ErrInvalidKey
	}
	if strings.TrimSpace(purpose) == "" {
		return nil, ErrInvalidPurpose
	}
	subkey, err := hkdf.Key(sha256.New, secret, []byte(hkdfSalt), purpose, keySize)
	if err != nil {
		return nil, fmt.Errorf("crypto: derive subkey for %q: %w", purpose, err)
	}
	return subkey, nil
}
