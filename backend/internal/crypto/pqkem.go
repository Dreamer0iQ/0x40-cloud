package crypto

import (
	"bytes"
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
	"strings"
)

const (
	HybridPubPrefix  = "0x40_pqpub_"
	HybridPrivPrefix = "0x40_pqsec_"

	HybridKEMVersion        = uint16(1)
	HybridKEMVersionV2      = uint16(2)
	HybridKEMCiphertextSize = 1122 // version(2) + ephX25519Pub(32) + mlkem768CT(1088)
	HybridPubKeyBinarySize  = 1226 // magic(8) + version(2) + x25519Pub(32) + mlkem768EK(1184)
	HybridPrivKeyBinarySize = 106  // magic(8) + version(2) + x25519Priv(32) + mlkem768Seed(64)

	PQStreamKEMContext   = "0x40-pq-stream-v1"
	PQManifestKEMContext = "0x40-manifest-v1"

	x25519KeySize            = 32
	hybridKEMSaltPrefix      = "0x40-hybrid-kem-v1:"
	hybridKEMHKDFInfo        = "0x40-x25519-mlkem768-v1"
	hybridKEMV2SaltDomain    = "0x40-hybrid-kem-v2-salt"
	hybridEnvelopeAADPrefix  = "0x40-pqenv-v1:"
	hybridEnvelopeHeaderSize = 8 + 2 + HybridKEMCiphertextSize + nonceSize // 1144 bytes
)

var (
	hybridPubMagic      = [8]byte{'0', 'X', '4', '0', 'P', 'Q', 'P', 'K'}
	hybridPrivMagic     = [8]byte{'0', 'X', '4', '0', 'P', 'Q', 'S', 'K'}
	hybridEnvelopeMagic = [8]byte{'0', 'X', '4', '0', 'P', 'Q', 'E', 'N'}
	hybridKEMV2Salt     = sha256.Sum256([]byte(hybridKEMV2SaltDomain))

	ErrInvalidPQKey        = errors.New("crypto: invalid hybrid post-quantum key")
	ErrInvalidPQCiphertext = errors.New("crypto: invalid hybrid post-quantum ciphertext")
	ErrInvalidPQEnvelope   = errors.New("crypto: invalid hybrid post-quantum envelope")
)

// HybridPublicKey holds a combined X25519 + ML-KEM-768 public encapsulation key.
type HybridPublicKey struct {
	x25519 *ecdh.PublicKey
	mlkem  *mlkem.EncapsulationKey768
}

// HybridPrivateKey holds a combined X25519 + ML-KEM-768 private decapsulation key.
type HybridPrivateKey struct {
	x25519 *ecdh.PrivateKey
	mlkem  *mlkem.DecapsulationKey768
}

// GenerateHybridKeypair generates a fresh X25519 + ML-KEM-768 hybrid keypair using crypto/rand.
func GenerateHybridKeypair() (*HybridPrivateKey, *HybridPublicKey, error) {
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: generate X25519 key: %w", err)
	}
	mlPriv, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: generate ML-KEM-768 key: %w", err)
	}
	priv := &HybridPrivateKey{
		x25519: xPriv,
		mlkem:  mlPriv,
	}
	return priv, priv.Public(), nil
}

// Bytes serializes the hybrid public key into its frozen 1226-byte binary layout:
// [Magic "0X40PQPK" (8B) | Version=1 (2B BE) | X25519 pub (32B) | ML-KEM-768 EK (1184B)].
func (p *HybridPublicKey) Bytes() []byte {
	if p == nil || p.x25519 == nil || p.mlkem == nil {
		return nil
	}
	out := make([]byte, HybridPubKeyBinarySize)
	copy(out[0:8], hybridPubMagic[:])
	binary.BigEndian.PutUint16(out[8:10], HybridKEMVersion)
	copy(out[10:42], p.x25519.Bytes())
	copy(out[42:HybridPubKeyBinarySize], p.mlkem.Bytes())
	return out
}

// String encodes the hybrid public key as "0x40_pqpub_" + base64.RawURLEncoding.
func (p *HybridPublicKey) String() string {
	raw := p.Bytes()
	if len(raw) == 0 {
		return ""
	}
	return HybridPubPrefix + base64.RawURLEncoding.EncodeToString(raw)
}

// FingerprintBytes returns the first 8 bytes of SHA-256 over the serialized public key.
func (p *HybridPublicKey) FingerprintBytes() [8]byte {
	var fp [8]byte
	raw := p.Bytes()
	if len(raw) == 0 {
		return fp
	}
	sum := sha256.Sum256(raw)
	copy(fp[:], sum[:8])
	return fp
}

// Fingerprint returns the 16-character lowercase hex fingerprint of the public key.
func (p *HybridPublicKey) Fingerprint() string {
	raw := p.Bytes()
	if len(raw) == 0 {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

// Bytes serializes the hybrid private key into its frozen 106-byte binary layout:
// [Magic "0X40PQSK" (8B) | Version=1 (2B BE) | X25519 priv (32B) | ML-KEM-768 seed (64B)].
func (s *HybridPrivateKey) Bytes() []byte {
	if s == nil || s.x25519 == nil || s.mlkem == nil {
		return nil
	}
	xBytes := s.x25519.Bytes()
	defer clear(xBytes)
	mlSeed := s.mlkem.Bytes()
	defer clear(mlSeed)

	out := make([]byte, HybridPrivKeyBinarySize)
	copy(out[0:8], hybridPrivMagic[:])
	binary.BigEndian.PutUint16(out[8:10], HybridKEMVersion)
	copy(out[10:42], xBytes)
	copy(out[42:HybridPrivKeyBinarySize], mlSeed)
	return out
}

// String encodes the hybrid private key as "0x40_pqsec_" + base64.RawURLEncoding.
func (s *HybridPrivateKey) String() string {
	raw := s.Bytes()
	if len(raw) == 0 {
		return ""
	}
	defer clear(raw)
	return HybridPrivPrefix + base64.RawURLEncoding.EncodeToString(raw)
}

// Public derives the corresponding HybridPublicKey.
func (s *HybridPrivateKey) Public() *HybridPublicKey {
	if s == nil || s.x25519 == nil || s.mlkem == nil {
		return nil
	}
	return &HybridPublicKey{
		x25519: s.x25519.PublicKey(),
		mlkem:  s.mlkem.EncapsulationKey(),
	}
}

// Zeroize drops references to internal key material so the key can no longer be used.
// Note: Go stdlib crypto/ecdh and crypto/mlkem keys do not expose mutable secret backing
// slices; all temporary buffers used during serialization and decapsulation are explicitly cleared.
func (s *HybridPrivateKey) Zeroize() {
	if s == nil {
		return
	}
	s.x25519 = nil
	s.mlkem = nil
}

// ParseHybridPublicKey parses a text-encoded hybrid public key ("0x40_pqpub_...").
func ParseHybridPublicKey(encoded string) (*HybridPublicKey, error) {
	trimmed := strings.TrimSpace(encoded)
	if !strings.HasPrefix(trimmed, HybridPubPrefix) {
		return nil, fmt.Errorf("%w: missing %q prefix", ErrInvalidPQKey, HybridPubPrefix)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(trimmed, HybridPubPrefix))
	if err != nil {
		return nil, fmt.Errorf("%w: decode base64: %v", ErrInvalidPQKey, err)
	}
	return ParseHybridPublicKeyBytes(raw)
}

// ParseHybridPublicKeyBytes parses a 1226-byte binary hybrid public key.
func ParseHybridPublicKeyBytes(raw []byte) (*HybridPublicKey, error) {
	if len(raw) != HybridPubKeyBinarySize {
		return nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidPQKey, HybridPubKeyBinarySize, len(raw))
	}
	if !bytes.Equal(raw[0:8], hybridPubMagic[:]) {
		return nil, fmt.Errorf("%w: bad public key magic", ErrInvalidPQKey)
	}
	ver := binary.BigEndian.Uint16(raw[8:10])
	if ver != HybridKEMVersion {
		return nil, fmt.Errorf("%w: unsupported public key version %d", ErrUnsupportedFormat, ver)
	}
	xPub, err := ecdh.X25519().NewPublicKey(raw[10:42])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid X25519 public key: %v", ErrInvalidPQKey, err)
	}
	mlPub, err := mlkem.NewEncapsulationKey768(raw[42:HybridPubKeyBinarySize])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ML-KEM-768 public key: %v", ErrInvalidPQKey, err)
	}
	pub := &HybridPublicKey{
		x25519: xPub,
		mlkem:  mlPub,
	}
	if err := ValidateHybridPublicKey(pub); err != nil {
		return nil, err
	}
	return pub, nil
}

// ValidateHybridPublicKey performs a trial hybrid encapsulation to verify the public key
// is usable and rejects low-order X25519 points before registration or storage (SEC-62).
func ValidateHybridPublicKey(pub *HybridPublicKey) error {
	if pub == nil || pub.x25519 == nil || pub.mlkem == nil {
		return ErrInvalidPQKey
	}
	trialShared, trialCT, err := EncapsulateHybrid(pub, "0x40-pq-validate-v1")
	clear(trialShared)
	clear(trialCT)
	if err != nil {
		return fmt.Errorf("%w: public key validation failed: %v", ErrInvalidPQKey, err)
	}
	return nil
}

// ParseHybridPrivateKey parses a text-encoded hybrid private key ("0x40_pqsec_...").
func ParseHybridPrivateKey(encoded string) (*HybridPrivateKey, error) {
	trimmed := strings.TrimSpace(encoded)
	if !strings.HasPrefix(trimmed, HybridPrivPrefix) {
		return nil, fmt.Errorf("%w: missing %q prefix", ErrInvalidPQKey, HybridPrivPrefix)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(trimmed, HybridPrivPrefix))
	if err != nil {
		return nil, fmt.Errorf("%w: decode base64: %v", ErrInvalidPQKey, err)
	}
	defer clear(raw)
	return ParseHybridPrivateKeyBytes(raw)
}

// ParseHybridPrivateKeyBytes parses a 106-byte binary hybrid private key.
func ParseHybridPrivateKeyBytes(raw []byte) (*HybridPrivateKey, error) {
	if len(raw) != HybridPrivKeyBinarySize {
		return nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidPQKey, HybridPrivKeyBinarySize, len(raw))
	}
	if !bytes.Equal(raw[0:8], hybridPrivMagic[:]) {
		return nil, fmt.Errorf("%w: bad private key magic", ErrInvalidPQKey)
	}
	ver := binary.BigEndian.Uint16(raw[8:10])
	if ver != HybridKEMVersion {
		return nil, fmt.Errorf("%w: unsupported private key version %d", ErrUnsupportedFormat, ver)
	}
	xPriv, err := ecdh.X25519().NewPrivateKey(raw[10:42])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid X25519 private key: %v", ErrInvalidPQKey, err)
	}
	mlPriv, err := mlkem.NewDecapsulationKey768(raw[42:HybridPrivKeyBinarySize])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ML-KEM-768 private seed: %v", ErrInvalidPQKey, err)
	}
	return &HybridPrivateKey{
		x25519: xPriv,
		mlkem:  mlPriv,
	}, nil
}

// EncapsulateHybrid performs hybrid X25519 + ML-KEM-768 encapsulation against pub,
// returning a 32-byte HKDF-SHA256 combined shared key and a 1122-byte v2 KEM ciphertext.
func EncapsulateHybrid(pub *HybridPublicKey, contextLabel string) (sharedKey []byte, kemCiphertext []byte, err error) {
	if pub == nil || pub.x25519 == nil || pub.mlkem == nil {
		return nil, nil, ErrInvalidPQKey
	}

	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: generate ephemeral X25519 key: %w", err)
	}

	ssX25519, err := ephPriv.ECDH(pub.x25519)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: X25519 ECDH: %w", err)
	}
	defer clear(ssX25519)

	ssMLKEM, mlCT := pub.mlkem.Encapsulate()
	defer clear(ssMLKEM)

	ephPubBytes := ephPriv.PublicKey().Bytes()
	recipientPubBytes := pub.x25519.Bytes()
	if len(ephPubBytes) != x25519KeySize || len(recipientPubBytes) != x25519KeySize || len(mlCT) != mlkem.CiphertextSize768 {
		return nil, nil, errors.New("crypto: unexpected hybrid KEM component length")
	}

	sharedKey, err = combineHybridSecretsV2(ssX25519, ssMLKEM, contextLabel, ephPubBytes, recipientPubBytes, mlCT)
	if err != nil {
		return nil, nil, err
	}

	kemCiphertext = make([]byte, HybridKEMCiphertextSize)
	binary.BigEndian.PutUint16(kemCiphertext[0:2], HybridKEMVersionV2)
	copy(kemCiphertext[2:34], ephPubBytes)
	copy(kemCiphertext[34:HybridKEMCiphertextSize], mlCT)

	return sharedKey, kemCiphertext, nil
}

// DecapsulateHybrid recovers the 32-byte hybrid shared key from a 1122-byte KEM ciphertext,
// delegating to DecapsulateHybridMinVersion with minVersion = HybridKEMVersion (v1) to preserve
// backward compatibility with pre-v2.13 .0x40enc Drop-Box streams and legacy v1 envelopes.
// Callers that require the RFC 5869 / HPKE-aligned v2 combiner exclusively should call
// DecapsulateHybridMinVersion(..., HybridKEMVersionV2).
func DecapsulateHybrid(priv *HybridPrivateKey, kemCiphertext []byte, contextLabel string) (sharedKey []byte, err error) {
	return DecapsulateHybridMinVersion(priv, kemCiphertext, contextLabel, HybridKEMVersion)
}

// DecapsulateHybridMinVersion recovers the 32-byte hybrid shared key from a 1122-byte KEM
// ciphertext, rejecting any unsupported KEM version or any version below minVersion with
// ErrUnsupportedFormat before performing X25519/ML-KEM decapsulation.
func DecapsulateHybridMinVersion(priv *HybridPrivateKey, kemCiphertext []byte, contextLabel string, minVersion uint16) (sharedKey []byte, err error) {
	if priv == nil || priv.x25519 == nil || priv.mlkem == nil {
		return nil, ErrInvalidPQKey
	}
	if len(kemCiphertext) != HybridKEMCiphertextSize {
		return nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidPQCiphertext, HybridKEMCiphertextSize, len(kemCiphertext))
	}
	ver := binary.BigEndian.Uint16(kemCiphertext[0:2])
	if ver != HybridKEMVersion && ver != HybridKEMVersionV2 {
		return nil, fmt.Errorf("%w: unsupported KEM ciphertext version %d", ErrUnsupportedFormat, ver)
	}
	if ver < minVersion {
		return nil, fmt.Errorf("%w: KEM ciphertext version %d is below minimum required version %d", ErrUnsupportedFormat, ver, minVersion)
	}

	ephPubBytes := kemCiphertext[2:34]
	mlCT := kemCiphertext[34:HybridKEMCiphertextSize]

	ephPub, err := ecdh.X25519().NewPublicKey(ephPubBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ephemeral X25519 public key: %v", ErrInvalidPQCiphertext, err)
	}

	ssX25519, err := priv.x25519.ECDH(ephPub)
	if err != nil {
		return nil, fmt.Errorf("%w: X25519 ECDH failed: %v", ErrInvalidPQCiphertext, err)
	}
	defer clear(ssX25519)

	ssMLKEM, err := priv.mlkem.Decapsulate(mlCT)
	if err != nil {
		return nil, fmt.Errorf("%w: ML-KEM-768 decapsulate failed: %v", ErrInvalidPQCiphertext, err)
	}
	defer clear(ssMLKEM)

	recipientPubBytes := priv.x25519.PublicKey().Bytes()
	switch ver {
	case HybridKEMVersion:
		return combineHybridSecretsV1(ssX25519, ssMLKEM, contextLabel, ephPubBytes, recipientPubBytes, mlCT)
	case HybridKEMVersionV2:
		return combineHybridSecretsV2(ssX25519, ssMLKEM, contextLabel, ephPubBytes, recipientPubBytes, mlCT)
	default:
		return nil, fmt.Errorf("%w: unsupported KEM ciphertext version %d", ErrUnsupportedFormat, ver)
	}
}

func combineHybridSecretsV1(ssX25519, ssMLKEM []byte, contextLabel string, ephX25519Pub, recipientX25519Pub, mlkemCiphertext []byte) ([]byte, error) {
	if len(ssX25519) != x25519KeySize || len(ssMLKEM) != mlkem.SharedKeySize {
		return nil, errors.New("crypto: unexpected hybrid shared secret length")
	}

	var ikm [x25519KeySize + mlkem.SharedKeySize]byte
	defer clear(ikm[:])
	copy(ikm[0:x25519KeySize], ssX25519)
	copy(ikm[x25519KeySize:], ssMLKEM)

	h := sha256.New()
	h.Write([]byte(hybridKEMSaltPrefix))
	h.Write([]byte(contextLabel))
	h.Write(ephX25519Pub)
	h.Write(recipientX25519Pub)
	h.Write(mlkemCiphertext)
	var saltHash [sha256.Size]byte
	h.Sum(saltHash[:0])

	sharedKey, err := hkdf.Key(sha256.New, ikm[:], saltHash[:], hybridKEMHKDFInfo, keySize)
	if err != nil {
		return nil, fmt.Errorf("crypto: derive hybrid shared key: %w", err)
	}
	return sharedKey, nil
}

func buildHybridKEMV2Info(contextLabel string, ephX25519Pub, recipientX25519Pub, mlkemCiphertext []byte) string {
	totalLen := 4 + len(contextLabel) +
		4 + len(ephX25519Pub) +
		4 + len(recipientX25519Pub) +
		4 + len(mlkemCiphertext)
	buf := make([]byte, 0, totalLen)
	appendLP := func(b []byte) {
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(b)))
		buf = append(buf, lenBuf[:]...)
		buf = append(buf, b...)
	}
	appendLP([]byte(contextLabel))
	appendLP(ephX25519Pub)
	appendLP(recipientX25519Pub)
	appendLP(mlkemCiphertext)
	return string(buf)
}

// combineHybridSecretsV2 implements an RFC 5869 / HPKE-aligned hybrid KEM combiner:
// HKDF-Extract uses a fixed constant salt = SHA-256("0x40-hybrid-kem-v2-salt") (never
// attacker-controlled ciphertexts or public keys in the salt), and HKDF-Expand binds the
// length-prefixed transcript (contextLabel || ephX25519Pub || recipientX25519Pub || mlkemCT) in info.
func combineHybridSecretsV2(ssX25519, ssMLKEM []byte, contextLabel string, ephX25519Pub, recipientX25519Pub, mlkemCiphertext []byte) ([]byte, error) {
	if len(ssX25519) != x25519KeySize || len(ssMLKEM) != mlkem.SharedKeySize {
		return nil, errors.New("crypto: unexpected hybrid shared secret length")
	}

	var ikm [x25519KeySize + mlkem.SharedKeySize]byte
	defer clear(ikm[:])
	copy(ikm[0:x25519KeySize], ssX25519)
	copy(ikm[x25519KeySize:], ssMLKEM)

	info := buildHybridKEMV2Info(contextLabel, ephX25519Pub, recipientX25519Pub, mlkemCiphertext)
	sharedKey, err := hkdf.Key(sha256.New, ikm[:], hybridKEMV2Salt[:], info, keySize)
	if err != nil {
		return nil, fmt.Errorf("crypto: derive hybrid v2 shared key: %w", err)
	}
	return sharedKey, nil
}

func buildHybridEnvelopeAAD(header []byte, contextLabel string, callerAAD []byte) []byte {
	out := make([]byte, 0, len(hybridEnvelopeAADPrefix)+len(header)+len(contextLabel)+len(callerAAD))
	out = append(out, hybridEnvelopeAADPrefix...)
	out = append(out, header...)
	out = append(out, contextLabel...)
	out = append(out, callerAAD...)
	return out
}

// SealHybrid encrypts plaintext into a self-contained post-quantum hybrid envelope:
// [Magic "0X40PQEN" (8B) | Version=2 (2B BE) | kemCT (1122B) | nonce (12B) | gcmCT+tag].
func SealHybrid(pub *HybridPublicKey, contextLabel string, aad, plaintext []byte) ([]byte, error) {
	sharedKey, kemCT, err := EncapsulateHybrid(pub, contextLabel)
	if err != nil {
		return nil, err
	}
	defer clear(sharedKey)

	gcm, err := newAESGCM(sharedKey)
	if err != nil {
		return nil, err
	}

	var nonce [nonceSize]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, fmt.Errorf("crypto: generate hybrid envelope nonce: %w", err)
	}

	envelope := make([]byte, hybridEnvelopeHeaderSize, hybridEnvelopeHeaderSize+len(plaintext)+GCMTagSize)
	copy(envelope[0:8], hybridEnvelopeMagic[:])
	binary.BigEndian.PutUint16(envelope[8:10], HybridKEMVersionV2)
	copy(envelope[10:10+HybridKEMCiphertextSize], kemCT)
	copy(envelope[10+HybridKEMCiphertextSize:hybridEnvelopeHeaderSize], nonce[:])

	envAAD := buildHybridEnvelopeAAD(envelope[:hybridEnvelopeHeaderSize], contextLabel, aad)
	envelope = gcm.Seal(envelope, nonce[:], plaintext, envAAD)
	return envelope, nil
}

// OpenHybrid validates, decapsulates, authenticates, and decrypts a hybrid envelope
// produced by SealHybrid (accepting both legacy v1 and RFC 5869 v2 envelopes).
func OpenHybrid(priv *HybridPrivateKey, contextLabel string, aad, envelope []byte) ([]byte, error) {
	if priv == nil || priv.x25519 == nil || priv.mlkem == nil {
		return nil, ErrInvalidPQKey
	}
	if len(envelope) < hybridEnvelopeHeaderSize+GCMTagSize {
		return nil, fmt.Errorf("%w: envelope too short (%d bytes)", ErrInvalidPQEnvelope, len(envelope))
	}
	if !bytes.Equal(envelope[0:8], hybridEnvelopeMagic[:]) {
		return nil, fmt.Errorf("%w: bad envelope magic", ErrInvalidPQEnvelope)
	}
	ver := binary.BigEndian.Uint16(envelope[8:10])
	if ver != HybridKEMVersion && ver != HybridKEMVersionV2 {
		return nil, fmt.Errorf("%w: unsupported envelope version %d", ErrUnsupportedFormat, ver)
	}

	kemCT := envelope[10 : 10+HybridKEMCiphertextSize]
	if kemVer := binary.BigEndian.Uint16(kemCT[0:2]); kemVer != ver {
		return nil, fmt.Errorf("%w: envelope version %d does not match KEM ciphertext version %d", ErrInvalidPQEnvelope, ver, kemVer)
	}
	nonce := envelope[10+HybridKEMCiphertextSize : hybridEnvelopeHeaderSize]
	ciphertext := envelope[hybridEnvelopeHeaderSize:]

	minKEMVersion := HybridKEMVersion
	if ver == HybridKEMVersionV2 {
		minKEMVersion = HybridKEMVersionV2
	}
	sharedKey, err := DecapsulateHybridMinVersion(priv, kemCT, contextLabel, minKEMVersion)
	if err != nil {
		return nil, err
	}
	defer clear(sharedKey)

	gcm, err := newAESGCM(sharedKey)
	if err != nil {
		return nil, err
	}

	envAAD := buildHybridEnvelopeAAD(envelope[:hybridEnvelopeHeaderSize], contextLabel, aad)
	plaintext, err := gcm.Open(nil, nonce, ciphertext, envAAD)
	if err != nil {
		return nil, fmt.Errorf("%w: open hybrid envelope: %v", ErrAuthFailed, err)
	}
	if plaintext == nil {
		return []byte{}, nil
	}
	return plaintext, nil
}
