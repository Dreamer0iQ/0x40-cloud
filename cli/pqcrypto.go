package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
)

const (
	PQPublicKeyPrefix  = "0x40_pqpub_"
	PQPrivateKeyPrefix = "0x40_pqsec_"

	pqFormatVersion        uint16 = 1
	HybridKEMVersion       uint16 = 1
	HybridKEMVersionV2     uint16 = 2
	maxPrivateKeyFileBytes int64  = 1 << 20 // 1 MiB safety cap for key/recovery-kit file reads

	pqX25519KeySize     = 32
	pqPublicKeyRawSize  = 8 + 2 + pqX25519KeySize + mlkem.EncapsulationKeySize768 // 1226 bytes
	pqPrivateKeyRawSize = 8 + 2 + pqX25519KeySize + mlkem.SeedSize                // 106 bytes
	pqKEMCiphertextSize = 2 + pqX25519KeySize + mlkem.CiphertextSize768           // 1122 bytes
	pqEnvelopeNonceSize = 12
	pqEnvelopeHdrSize   = 8 + 2 + pqKEMCiphertextSize + pqEnvelopeNonceSize // 1144 bytes
	pqGCMTagSize        = 16
	pqSharedKeySize     = 32

	pqKEMSaltDomain   = "0x40-hybrid-kem-v1:"
	pqKEMHKDFInfo     = "0x40-x25519-mlkem768-v1"
	pqKEMV2SaltDomain = "0x40-hybrid-kem-v2-salt"
	pqEnvAADPrefix    = "0x40-pqenv-v1:"
	pqStreamKEMLabel  = "0x40-pq-stream-v1"
)

var (
	pqPubMagic  = [8]byte{'0', 'X', '4', '0', 'P', 'Q', 'P', 'K'}
	pqSecMagic  = [8]byte{'0', 'X', '4', '0', 'P', 'Q', 'S', 'K'}
	pqEnvMagic  = [8]byte{'0', 'X', '4', '0', 'P', 'Q', 'E', 'N'}
	pqKEMV2Salt = sha256.Sum256([]byte(pqKEMV2SaltDomain))

	ErrInvalidPQPublicKey  = errors.New("pqcrypto: invalid hybrid public key")
	ErrInvalidPQPrivateKey = errors.New("pqcrypto: invalid hybrid private key")
	ErrInvalidKEMCipher    = errors.New("pqcrypto: invalid hybrid KEM ciphertext")
	ErrInvalidPQEnvelope   = errors.New("pqcrypto: invalid hybrid PQ envelope")
	ErrPQAuthFailed        = errors.New("pqcrypto: hybrid PQ authentication failed")
)

// HybridPublicKey holds an X25519 + ML-KEM-768 hybrid post-quantum public key.
type HybridPublicKey struct {
	x25519 *ecdh.PublicKey
	mlkem  *mlkem.EncapsulationKey768
}

// HybridPrivateKey holds an X25519 + ML-KEM-768 hybrid post-quantum private key.
type HybridPrivateKey struct {
	x25519 *ecdh.PrivateKey
	mlkem  *mlkem.DecapsulationKey768
}

// GenerateHybridKeypair generates a fresh X25519 + ML-KEM-768 hybrid keypair using
// Go stdlib cryptographic randomness.
func GenerateHybridKeypair() (*HybridPublicKey, *HybridPrivateKey, error) {
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("pqcrypto: generate X25519 key: %w", err)
	}
	mPriv, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, fmt.Errorf("pqcrypto: generate ML-KEM-768 key: %w", err)
	}
	priv := &HybridPrivateKey{
		x25519: xPriv,
		mlkem:  mPriv,
	}
	return priv.PublicKey(), priv, nil
}

// PublicKey derives the corresponding HybridPublicKey from a HybridPrivateKey.
func (k *HybridPrivateKey) PublicKey() *HybridPublicKey {
	if k == nil || k.x25519 == nil || k.mlkem == nil {
		return nil
	}
	return &HybridPublicKey{
		x25519: k.x25519.PublicKey(),
		mlkem:  k.mlkem.EncapsulationKey(),
	}
}

// Zeroize drops references to internal key material so the private key can no longer be used.
func (k *HybridPrivateKey) Zeroize() {
	if k == nil {
		return
	}
	k.x25519 = nil
	k.mlkem = nil
}

// Bytes returns the canonical 1226-byte wire representation of the hybrid public key:
// "0X40PQPK" || uint16(1) BE || X25519Pub(32) || MLKEM768EncapKey(1184).
func (k *HybridPublicKey) Bytes() []byte {
	if k == nil || k.x25519 == nil || k.mlkem == nil {
		return nil
	}
	raw := make([]byte, pqPublicKeyRawSize)
	copy(raw[0:8], pqPubMagic[:])
	binary.BigEndian.PutUint16(raw[8:10], pqFormatVersion)
	copy(raw[10:42], k.x25519.Bytes())
	copy(raw[42:1226], k.mlkem.Bytes())
	return raw
}

// Encode returns the textual encoding ("0x40_pqpub_" + base64url without padding).
func (k *HybridPublicKey) Encode() string {
	raw := k.Bytes()
	if len(raw) == 0 {
		return ""
	}
	return PQPublicKeyPrefix + base64.RawURLEncoding.EncodeToString(raw)
}

// String implements fmt.Stringer using Encode.
func (k *HybridPublicKey) String() string {
	return k.Encode()
}

// FingerprintBytes returns the first 8 bytes of SHA-256 over the canonical 1226-byte public key.
func (k *HybridPublicKey) FingerprintBytes() [8]byte {
	var fp [8]byte
	raw := k.Bytes()
	if len(raw) == 0 {
		return fp
	}
	sum := sha256.Sum256(raw)
	copy(fp[:], sum[:8])
	return fp
}

// Fingerprint returns the 16-character lowercase hex public key fingerprint.
func (k *HybridPublicKey) Fingerprint() string {
	fp := k.FingerprintBytes()
	return hex.EncodeToString(fp[:])
}

// Bytes returns the canonical 106-byte wire representation of the hybrid private key:
// "0X40PQSK" || uint16(1) BE || X25519Priv(32) || MLKEM768Seed(64).
func (k *HybridPrivateKey) Bytes() []byte {
	if k == nil || k.x25519 == nil || k.mlkem == nil {
		return nil
	}
	xBytes := k.x25519.Bytes()
	defer clear(xBytes)
	mSeed := k.mlkem.Bytes()
	defer clear(mSeed)

	raw := make([]byte, pqPrivateKeyRawSize)
	copy(raw[0:8], pqSecMagic[:])
	binary.BigEndian.PutUint16(raw[8:10], pqFormatVersion)
	copy(raw[10:42], xBytes)
	copy(raw[42:106], mSeed)
	return raw
}

// Encode returns the textual encoding ("0x40_pqsec_" + base64url without padding).
func (k *HybridPrivateKey) Encode() string {
	raw := k.Bytes()
	if len(raw) == 0 {
		return ""
	}
	defer clear(raw)
	return PQPrivateKeyPrefix + base64.RawURLEncoding.EncodeToString(raw)
}

// FingerprintBytes returns the 8-byte fingerprint of the corresponding public key.
func (k *HybridPrivateKey) FingerprintBytes() [8]byte {
	pub := k.PublicKey()
	if pub == nil {
		return [8]byte{}
	}
	return pub.FingerprintBytes()
}

// Fingerprint returns the 16-character lowercase hex fingerprint of the corresponding public key.
func (k *HybridPrivateKey) Fingerprint() string {
	pub := k.PublicKey()
	if pub == nil {
		return ""
	}
	return pub.Fingerprint()
}

// ParseHybridPublicKey parses a "0x40_pqpub_..." encoded hybrid public key.
func ParseHybridPublicKey(encoded string) (*HybridPublicKey, error) {
	s := strings.TrimSpace(encoded)
	if !strings.HasPrefix(s, PQPublicKeyPrefix) {
		return nil, fmt.Errorf("%w: missing %q prefix", ErrInvalidPQPublicKey, PQPublicKeyPrefix)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(s, PQPublicKeyPrefix))
	if err != nil {
		return nil, fmt.Errorf("%w: base64url decode: %v", ErrInvalidPQPublicKey, err)
	}
	if len(raw) != pqPublicKeyRawSize {
		return nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidPQPublicKey, pqPublicKeyRawSize, len(raw))
	}
	if !bytes.Equal(raw[0:8], pqPubMagic[:]) {
		return nil, fmt.Errorf("%w: bad magic", ErrInvalidPQPublicKey)
	}
	ver := binary.BigEndian.Uint16(raw[8:10])
	if ver != pqFormatVersion {
		return nil, fmt.Errorf("%w: unsupported version %d", ErrInvalidPQPublicKey, ver)
	}

	xPub, err := ecdh.X25519().NewPublicKey(raw[10:42])
	if err != nil {
		return nil, fmt.Errorf("%w: X25519 key: %v", ErrInvalidPQPublicKey, err)
	}
	mPub, err := mlkem.NewEncapsulationKey768(raw[42:1226])
	if err != nil {
		return nil, fmt.Errorf("%w: ML-KEM-768 key: %v", ErrInvalidPQPublicKey, err)
	}
	pub := &HybridPublicKey{
		x25519: xPub,
		mlkem:  mPub,
	}
	if err := ValidateHybridPublicKey(pub); err != nil {
		return nil, err
	}
	return pub, nil
}

// ValidateHybridPublicKey performs a trial hybrid encapsulation to verify the public key
// is usable and rejects low-order X25519 points (matching backend SEC-62 validation).
func ValidateHybridPublicKey(pub *HybridPublicKey) error {
	if pub == nil || pub.x25519 == nil || pub.mlkem == nil {
		return ErrInvalidPQPublicKey
	}
	trialCT, trialShared, err := EncapsulateHybrid(pub, "0x40-pq-validate-v1")
	clear(trialShared)
	clear(trialCT)
	if err != nil {
		return fmt.Errorf("%w: public key validation failed: %v", ErrInvalidPQPublicKey, err)
	}
	return nil
}

// ParseHybridPrivateKey parses a "0x40_pqsec_..." encoded hybrid private key.
func ParseHybridPrivateKey(encoded string) (*HybridPrivateKey, error) {
	s := strings.TrimSpace(encoded)
	if !strings.HasPrefix(s, PQPrivateKeyPrefix) {
		return nil, fmt.Errorf("%w: missing %q prefix", ErrInvalidPQPrivateKey, PQPrivateKeyPrefix)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(s, PQPrivateKeyPrefix))
	if err != nil {
		return nil, fmt.Errorf("%w: base64url decode: %v", ErrInvalidPQPrivateKey, err)
	}
	defer clear(raw)

	if len(raw) != pqPrivateKeyRawSize {
		return nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidPQPrivateKey, pqPrivateKeyRawSize, len(raw))
	}
	if !bytes.Equal(raw[0:8], pqSecMagic[:]) {
		return nil, fmt.Errorf("%w: bad magic", ErrInvalidPQPrivateKey)
	}
	ver := binary.BigEndian.Uint16(raw[8:10])
	if ver != pqFormatVersion {
		return nil, fmt.Errorf("%w: unsupported version %d", ErrInvalidPQPrivateKey, ver)
	}

	xPriv, err := ecdh.X25519().NewPrivateKey(raw[10:42])
	if err != nil {
		return nil, fmt.Errorf("%w: X25519 key: %v", ErrInvalidPQPrivateKey, err)
	}
	mPriv, err := mlkem.NewDecapsulationKey768(raw[42:106])
	if err != nil {
		return nil, fmt.Errorf("%w: ML-KEM-768 seed: %v", ErrInvalidPQPrivateKey, err)
	}
	return &HybridPrivateKey{
		x25519: xPriv,
		mlkem:  mPriv,
	}, nil
}

// LoadPrivateKeyArg loads a hybrid PQ private key from:
//   - a direct "0x40_pqsec_..." string
//   - "@/path/to/file"
//   - an existing file path (extracting "0x40_pqsec_..." even from a multi-line Recovery Kit text file)
func LoadPrivateKeyArg(arg string) (*HybridPrivateKey, error) {
	return LoadPrivateKeyArgWithWarn(arg, os.Stderr)
}

// LoadPrivateKeyArgWithWarn loads a hybrid PQ private key and writes any file-permission
// warnings to warnOut (if non-nil).
func LoadPrivateKeyArgWithWarn(arg string, warnOut io.Writer) (*HybridPrivateKey, error) {
	s := strings.TrimSpace(arg)
	if s == "" {
		return nil, errors.New("pq private key is required")
	}
	if strings.HasPrefix(s, PQPrivateKeyPrefix) {
		return ParseHybridPrivateKey(s)
	}

	filePath := s
	explicitFile := false
	if strings.HasPrefix(s, "@") {
		filePath = strings.TrimSpace(strings.TrimPrefix(s, "@"))
		explicitFile = true
		if filePath == "" {
			return nil, errors.New("pq private key file path after '@' is empty")
		}
	}

	f, err := os.Open(filePath)
	if err != nil {
		if explicitFile {
			return nil, fmt.Errorf("failed to read pq private key file %s: %w", filePath, err)
		}
		return nil, fmt.Errorf("invalid pq private key (expected %q token or readable key file %q)", PQPrivateKeyPrefix+"...", s)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("failed to stat pq private key file %s: %w", filePath, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("pq private key path %s is a directory", filePath)
	}
	if runtime.GOOS != "windows" && warnOut != nil && info.Mode().Perm()&0o077 != 0 {
		fmt.Fprintf(warnOut, "Warning: private key file %s has overly permissive permissions (%04o); recommend chmod 600\n", sanitizeTerminalString(filePath), info.Mode().Perm())
	}

	data, err := io.ReadAll(io.LimitReader(f, maxPrivateKeyFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read pq private key file %s: %w", filePath, err)
	}
	defer clear(data)
	if int64(len(data)) > maxPrivateKeyFileBytes {
		return nil, fmt.Errorf("pq private key file %s exceeds safety limit of %d bytes", filePath, maxPrivateKeyFileBytes)
	}

	return extractPrivateKeyFromText(string(data))
}

func extractPrivateKeyFromText(content string) (*HybridPrivateKey, error) {
	var lastErr error
	search := content
	for {
		idx := strings.Index(search, PQPrivateKeyPrefix)
		if idx < 0 {
			break
		}
		rest := search[idx+len(PQPrivateKeyPrefix):]
		end := 0
		for end < len(rest) && isBase64URLChar(rest[end]) {
			end++
		}
		if end > 0 {
			candidate := PQPrivateKeyPrefix + rest[:end]
			priv, err := ParseHybridPrivateKey(candidate)
			if err == nil {
				return priv, nil
			}
			lastErr = err
		}
		search = rest[end:]
	}
	if lastErr != nil {
		return nil, fmt.Errorf("failed to parse %s token from file: %w", PQPrivateKeyPrefix, lastErr)
	}
	return nil, fmt.Errorf("no %s private key token found in file", PQPrivateKeyPrefix)
}

func isBase64URLChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '-' || c == '_'
}

// EncapsulateHybrid performs hybrid X25519 + ML-KEM-768 encapsulation against pub,
// returning the 1122-byte v2 KEM ciphertext and a 32-byte RFC 5869 HKDF-SHA256 combined shared key.
func EncapsulateHybrid(pub *HybridPublicKey, contextLabel string) (kemCiphertext []byte, sharedKey []byte, err error) {
	if pub == nil || pub.x25519 == nil || pub.mlkem == nil {
		return nil, nil, ErrInvalidPQPublicKey
	}

	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("pqcrypto: generate ephemeral X25519 key: %w", err)
	}

	ssX25519, err := ephPriv.ECDH(pub.x25519)
	if err != nil {
		return nil, nil, fmt.Errorf("pqcrypto: X25519 ECDH: %w", err)
	}
	defer clear(ssX25519)

	ssMLKEM, mlkemCT := pub.mlkem.Encapsulate()
	defer clear(ssMLKEM)

	ephPubBytes := ephPriv.PublicKey().Bytes()
	recipPubBytes := pub.x25519.Bytes()
	if len(ephPubBytes) != pqX25519KeySize || len(recipPubBytes) != pqX25519KeySize || len(mlkemCT) != mlkem.CiphertextSize768 {
		return nil, nil, errors.New("pqcrypto: unexpected hybrid KEM component length")
	}

	sharedKey, err = combineHybridSecretsV2(contextLabel, ssX25519, ssMLKEM, ephPubBytes, recipPubBytes, mlkemCT)
	if err != nil {
		return nil, nil, err
	}

	kemCiphertext = make([]byte, pqKEMCiphertextSize)
	binary.BigEndian.PutUint16(kemCiphertext[0:2], HybridKEMVersionV2)
	copy(kemCiphertext[2:34], ephPubBytes)
	copy(kemCiphertext[34:1122], mlkemCT)

	return kemCiphertext, sharedKey, nil
}

// DecapsulateHybrid decapsulates a 1122-byte hybrid X25519 + ML-KEM-768 KEM ciphertext
// using priv and contextLabel, transparently supporting both legacy v1 and RFC 5869 v2 combiners.
func DecapsulateHybrid(priv *HybridPrivateKey, contextLabel string, kemCiphertext []byte) ([]byte, error) {
	if priv == nil || priv.x25519 == nil || priv.mlkem == nil {
		return nil, ErrInvalidPQPrivateKey
	}
	if len(kemCiphertext) != pqKEMCiphertextSize {
		return nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidKEMCipher, pqKEMCiphertextSize, len(kemCiphertext))
	}
	ver := binary.BigEndian.Uint16(kemCiphertext[0:2])
	if ver != HybridKEMVersion && ver != HybridKEMVersionV2 {
		return nil, fmt.Errorf("%w: unsupported version %d", ErrInvalidKEMCipher, ver)
	}

	ephPubBytes := kemCiphertext[2:34]
	mlkemCT := kemCiphertext[34:1122]

	ephPub, err := ecdh.X25519().NewPublicKey(ephPubBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: ephemeral X25519 key: %v", ErrInvalidKEMCipher, err)
	}
	ssX25519, err := priv.x25519.ECDH(ephPub)
	if err != nil {
		return nil, fmt.Errorf("%w: X25519 ECDH: %v", ErrInvalidKEMCipher, err)
	}
	defer clear(ssX25519)

	ssMLKEM, err := priv.mlkem.Decapsulate(mlkemCT)
	if err != nil {
		return nil, fmt.Errorf("%w: ML-KEM-768 decapsulate: %v", ErrInvalidKEMCipher, err)
	}
	defer clear(ssMLKEM)

	recipPubBytes := priv.x25519.PublicKey().Bytes()
	switch ver {
	case HybridKEMVersion:
		return combineHybridSecretsV1(contextLabel, ssX25519, ssMLKEM, ephPubBytes, recipPubBytes, mlkemCT)
	case HybridKEMVersionV2:
		return combineHybridSecretsV2(contextLabel, ssX25519, ssMLKEM, ephPubBytes, recipPubBytes, mlkemCT)
	default:
		return nil, fmt.Errorf("%w: unsupported version %d", ErrInvalidKEMCipher, ver)
	}
}

func combineHybridSecretsV1(contextLabel string, ssX25519, ssMLKEM, ephX25519Pub, recipX25519Pub, mlkemCT []byte) ([]byte, error) {
	if len(ssX25519) != pqX25519KeySize || len(ssMLKEM) != mlkem.SharedKeySize {
		return nil, errors.New("pqcrypto: unexpected shared secret length")
	}

	ikm := make([]byte, len(ssX25519)+len(ssMLKEM))
	defer clear(ikm)
	copy(ikm[0:32], ssX25519)
	copy(ikm[32:64], ssMLKEM)

	h := sha256.New()
	h.Write([]byte(pqKEMSaltDomain))
	h.Write([]byte(contextLabel))
	h.Write(ephX25519Pub)
	h.Write(recipX25519Pub)
	h.Write(mlkemCT)
	var saltHash [32]byte
	h.Sum(saltHash[:0])

	sharedKey, err := hkdf.Key(sha256.New, ikm, saltHash[:], pqKEMHKDFInfo, pqSharedKeySize)
	if err != nil {
		return nil, fmt.Errorf("pqcrypto: HKDF combiner: %w", err)
	}
	return sharedKey, nil
}

func buildHybridKEMV2Info(contextLabel string, ephX25519Pub, recipX25519Pub, mlkemCT []byte) string {
	totalLen := 4 + len(contextLabel) +
		4 + len(ephX25519Pub) +
		4 + len(recipX25519Pub) +
		4 + len(mlkemCT)
	buf := make([]byte, 0, totalLen)
	appendLP := func(b []byte) {
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(b)))
		buf = append(buf, lenBuf[:]...)
		buf = append(buf, b...)
	}
	appendLP([]byte(contextLabel))
	appendLP(ephX25519Pub)
	appendLP(recipX25519Pub)
	appendLP(mlkemCT)
	return string(buf)
}

// combineHybridSecretsV2 mirrors backend/internal/crypto.combineHybridSecretsV2:
// HKDF-Extract uses fixed constant salt = SHA-256("0x40-hybrid-kem-v2-salt") and
// HKDF-Expand binds the 4-byte BE length-prefixed transcript
// (contextLabel || ephX25519Pub || recipX25519Pub || mlkemCT) in info.
func combineHybridSecretsV2(contextLabel string, ssX25519, ssMLKEM, ephX25519Pub, recipX25519Pub, mlkemCT []byte) ([]byte, error) {
	if len(ssX25519) != pqX25519KeySize || len(ssMLKEM) != mlkem.SharedKeySize {
		return nil, errors.New("pqcrypto: unexpected shared secret length")
	}

	ikm := make([]byte, len(ssX25519)+len(ssMLKEM))
	defer clear(ikm)
	copy(ikm[0:32], ssX25519)
	copy(ikm[32:64], ssMLKEM)

	info := buildHybridKEMV2Info(contextLabel, ephX25519Pub, recipX25519Pub, mlkemCT)
	sharedKey, err := hkdf.Key(sha256.New, ikm, pqKEMV2Salt[:], info, pqSharedKeySize)
	if err != nil {
		return nil, fmt.Errorf("pqcrypto: HKDF v2 combiner: %w", err)
	}
	return sharedKey, nil
}

func buildPQEnvelopeAAD(header1144 []byte, contextLabel string, callerAAD []byte) []byte {
	aad := make([]byte, len(pqEnvAADPrefix)+len(header1144)+len(contextLabel)+len(callerAAD))
	off := copy(aad, pqEnvAADPrefix)
	off += copy(aad[off:], header1144)
	off += copy(aad[off:], contextLabel)
	copy(aad[off:], callerAAD)
	return aad
}

// SealHybrid encrypts plaintext into a v2 "0X40PQEN" hybrid X25519 + ML-KEM-768 + AES-256-GCM envelope.
func SealHybrid(pub *HybridPublicKey, contextLabel string, callerAAD, plaintext []byte) ([]byte, error) {
	kemCT, sharedKey, err := EncapsulateHybrid(pub, contextLabel)
	if err != nil {
		return nil, err
	}
	defer clear(sharedKey)

	var nonce [pqEnvelopeNonceSize]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, fmt.Errorf("pqcrypto: generate nonce: %w", err)
	}

	out := make([]byte, pqEnvelopeHdrSize, pqEnvelopeHdrSize+len(plaintext)+pqGCMTagSize)
	copy(out[0:8], pqEnvMagic[:])
	binary.BigEndian.PutUint16(out[8:10], HybridKEMVersionV2)
	copy(out[10:1132], kemCT)
	copy(out[1132:1144], nonce[:])

	block, err := aes.NewCipher(sharedKey)
	if err != nil {
		return nil, fmt.Errorf("pqcrypto: AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("pqcrypto: AES-GCM: %w", err)
	}

	aad := buildPQEnvelopeAAD(out[0:pqEnvelopeHdrSize], contextLabel, callerAAD)
	out = gcm.Seal(out, nonce[:], plaintext, aad)
	return out, nil
}

// OpenHybrid authenticates and decrypts a "0X40PQEN" hybrid PQ envelope,
// accepting both legacy v1 and RFC 5869 v2 envelopes.
func OpenHybrid(priv *HybridPrivateKey, contextLabel string, callerAAD, envelope []byte) ([]byte, error) {
	if priv == nil || priv.x25519 == nil || priv.mlkem == nil {
		return nil, ErrInvalidPQPrivateKey
	}
	if len(envelope) < pqEnvelopeHdrSize+pqGCMTagSize {
		return nil, fmt.Errorf("%w: envelope too short (%d bytes)", ErrInvalidPQEnvelope, len(envelope))
	}
	if !bytes.Equal(envelope[0:8], pqEnvMagic[:]) {
		return nil, fmt.Errorf("%w: bad magic", ErrInvalidPQEnvelope)
	}
	ver := binary.BigEndian.Uint16(envelope[8:10])
	if ver != HybridKEMVersion && ver != HybridKEMVersionV2 {
		return nil, fmt.Errorf("%w: unsupported version %d", ErrInvalidPQEnvelope, ver)
	}

	kemCT := envelope[10:1132]
	if kemVer := binary.BigEndian.Uint16(kemCT[0:2]); kemVer != ver {
		return nil, fmt.Errorf("%w: envelope version %d does not match KEM ciphertext version %d", ErrInvalidPQEnvelope, ver, kemVer)
	}
	nonce := envelope[1132:1144]
	ciphertext := envelope[1144:]

	sharedKey, err := DecapsulateHybrid(priv, contextLabel, kemCT)
	if err != nil {
		return nil, err
	}
	defer clear(sharedKey)

	block, err := aes.NewCipher(sharedKey)
	if err != nil {
		return nil, fmt.Errorf("pqcrypto: AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("pqcrypto: AES-GCM: %w", err)
	}

	aad := buildPQEnvelopeAAD(envelope[0:pqEnvelopeHdrSize], contextLabel, callerAAD)
	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPQAuthFailed, err)
	}
	if plaintext == nil {
		return []byte{}, nil
	}
	return plaintext, nil
}
