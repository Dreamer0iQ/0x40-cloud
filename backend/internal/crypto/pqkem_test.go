package crypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestHybridKeypairRoundtripAndFingerprint(t *testing.T) {
	priv, pub, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair failed: %v", err)
	}

	pubBytes := pub.Bytes()
	if len(pubBytes) != HybridPubKeyBinarySize {
		t.Fatalf("pub.Bytes() len=%d, want %d", len(pubBytes), HybridPubKeyBinarySize)
	}
	if string(pubBytes[0:8]) != "0X40PQPK" {
		t.Fatalf("pub magic=%q, want 0X40PQPK", pubBytes[0:8])
	}
	if gotVer := binary.BigEndian.Uint16(pubBytes[8:10]); gotVer != HybridKEMVersion {
		t.Fatalf("pub version=%d, want %d", gotVer, HybridKEMVersion)
	}

	privBytes := priv.Bytes()
	if len(privBytes) != HybridPrivKeyBinarySize {
		t.Fatalf("priv.Bytes() len=%d, want %d", len(privBytes), HybridPrivKeyBinarySize)
	}
	if string(privBytes[0:8]) != "0X40PQSK" {
		t.Fatalf("priv magic=%q, want 0X40PQSK", privBytes[0:8])
	}
	if gotVer := binary.BigEndian.Uint16(privBytes[8:10]); gotVer != HybridKEMVersion {
		t.Fatalf("priv version=%d, want %d", gotVer, HybridKEMVersion)
	}

	// Text encoding checks.
	pubStr := pub.String()
	if !strings.HasPrefix(pubStr, HybridPubPrefix) {
		t.Fatalf("pub.String() missing prefix %q: %q", HybridPubPrefix, pubStr)
	}
	if strings.Contains(pubStr, "=") {
		t.Fatalf("pub.String() must use RawURLEncoding without padding")
	}
	privStr := priv.String()
	if !strings.HasPrefix(privStr, HybridPrivPrefix) {
		t.Fatalf("priv.String() missing prefix %q: %q", HybridPrivPrefix, privStr)
	}
	if strings.Contains(privStr, "=") {
		t.Fatalf("priv.String() must use RawURLEncoding without padding")
	}

	// Parse round-trip (text + whitespace tolerance + binary).
	pub2, err := ParseHybridPublicKey("  " + pubStr + "\n")
	if err != nil {
		t.Fatalf("ParseHybridPublicKey failed: %v", err)
	}
	if !bytes.Equal(pub2.Bytes(), pubBytes) {
		t.Fatal("parsed public key bytes mismatch")
	}
	pub3, err := ParseHybridPublicKeyBytes(pubBytes)
	if err != nil {
		t.Fatalf("ParseHybridPublicKeyBytes failed: %v", err)
	}
	if !bytes.Equal(pub3.Bytes(), pubBytes) {
		t.Fatal("parsed binary public key mismatch")
	}

	priv2, err := ParseHybridPrivateKey(" " + privStr + "\t")
	if err != nil {
		t.Fatalf("ParseHybridPrivateKey failed: %v", err)
	}
	if !bytes.Equal(priv2.Bytes(), privBytes) {
		t.Fatal("parsed private key bytes mismatch")
	}
	if !bytes.Equal(priv2.Public().Bytes(), pubBytes) {
		t.Fatal("priv2.Public() does not match original public key")
	}
	priv3, err := ParseHybridPrivateKeyBytes(privBytes)
	if err != nil {
		t.Fatalf("ParseHybridPrivateKeyBytes failed: %v", err)
	}
	if !bytes.Equal(priv3.Public().Bytes(), pubBytes) {
		t.Fatal("priv3.Public() does not match original public key")
	}

	// Fingerprint stability & exact SHA-256[:8] spec match.
	sum := sha256.Sum256(pubBytes)
	wantFP := hex.EncodeToString(sum[:8])
	if len(wantFP) != 16 {
		t.Fatalf("expected 16 hex chars, got %d", len(wantFP))
	}
	if got := pub.Fingerprint(); got != wantFP {
		t.Fatalf("Fingerprint()=%q, want %q", got, wantFP)
	}
	if got := pub2.Fingerprint(); got != wantFP {
		t.Fatalf("pub2.Fingerprint()=%q, want %q", got, wantFP)
	}
	if got := priv2.Public().Fingerprint(); got != wantFP {
		t.Fatalf("priv2.Public().Fingerprint()=%q, want %q", got, wantFP)
	}
	fpBytes := pub.FingerprintBytes()
	if !bytes.Equal(fpBytes[:], sum[:8]) {
		t.Fatalf("FingerprintBytes()=%x, want %x", fpBytes, sum[:8])
	}
}

func TestHybridKeyParseRejections(t *testing.T) {
	priv, pub, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	pubRaw := pub.Bytes()
	privRaw := priv.Bytes()

	t.Run("public key errors", func(t *testing.T) {
		badMagic := append([]byte(nil), pubRaw...)
		badMagic[0] = 'X'

		badVer := append([]byte(nil), pubRaw...)
		binary.BigEndian.PutUint16(badVer[8:10], 2)

		badCases := []string{
			"",
			"0x40_pqsec_" + base64.RawURLEncoding.EncodeToString(pubRaw),
			HybridPubPrefix + "!!!not-base64!!!",
			HybridPubPrefix + base64.URLEncoding.EncodeToString(pubRaw), // padded
			HybridPubPrefix + base64.RawURLEncoding.EncodeToString(pubRaw[:len(pubRaw)-1]),
			HybridPubPrefix + base64.RawURLEncoding.EncodeToString(append(append([]byte(nil), pubRaw...), 0x00)),
			HybridPubPrefix + base64.RawURLEncoding.EncodeToString(badMagic),
			HybridPubPrefix + base64.RawURLEncoding.EncodeToString(badVer),
		}
		for i, tc := range badCases {
			if _, err := ParseHybridPublicKey(tc); err == nil {
				t.Fatalf("case %d: expected ParseHybridPublicKey to fail", i)
			}
		}
		if _, err := ParseHybridPublicKeyBytes(badVer); !errors.Is(err, ErrUnsupportedFormat) {
			t.Fatalf("expected ErrUnsupportedFormat for version 2 pubkey, got %v", err)
		}
	})

	t.Run("private key errors", func(t *testing.T) {
		badMagic := append([]byte(nil), privRaw...)
		badMagic[7] = 'X'

		badVer := append([]byte(nil), privRaw...)
		binary.BigEndian.PutUint16(badVer[8:10], 99)

		badCases := []string{
			"",
			"0x40_pqpub_" + base64.RawURLEncoding.EncodeToString(privRaw),
			HybridPrivPrefix + "%%%bad%%%",
			HybridPrivPrefix + base64.URLEncoding.EncodeToString(privRaw), // padded
			HybridPrivPrefix + base64.RawURLEncoding.EncodeToString(privRaw[:len(privRaw)-1]),
			HybridPrivPrefix + base64.RawURLEncoding.EncodeToString(append(append([]byte(nil), privRaw...), 0x00)),
			HybridPrivPrefix + base64.RawURLEncoding.EncodeToString(badMagic),
			HybridPrivPrefix + base64.RawURLEncoding.EncodeToString(badVer),
		}
		for i, tc := range badCases {
			if _, err := ParseHybridPrivateKey(tc); err == nil {
				t.Fatalf("case %d: expected ParseHybridPrivateKey to fail", i)
			}
		}
		if _, err := ParseHybridPrivateKeyBytes(badVer); !errors.Is(err, ErrUnsupportedFormat) {
			t.Fatalf("expected ErrUnsupportedFormat for version 99 privkey, got %v", err)
		}
	})
}

func TestHybridKEMEncapDecap(t *testing.T) {
	priv, pub, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	otherPriv, _, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair(other): %v", err)
	}

	ss1, ct1, err := EncapsulateHybrid(pub, PQStreamKEMContext)
	if err != nil {
		t.Fatalf("EncapsulateHybrid failed: %v", err)
	}
	if len(ss1) != 32 {
		t.Fatalf("sharedKey len=%d, want 32", len(ss1))
	}
	if len(ct1) != HybridKEMCiphertextSize {
		t.Fatalf("kemCT len=%d, want %d", len(ct1), HybridKEMCiphertextSize)
	}
	if gotVer := binary.BigEndian.Uint16(ct1[0:2]); gotVer != HybridKEMVersionV2 {
		t.Fatalf("kemCT version=%d, want %d", gotVer, HybridKEMVersionV2)
	}

	// Second encapsulation must produce distinct ciphertext & shared secret.
	ss2, ct2, err := EncapsulateHybrid(pub, PQStreamKEMContext)
	if err != nil {
		t.Fatalf("EncapsulateHybrid second call failed: %v", err)
	}
	if bytes.Equal(ct1, ct2) || bytes.Equal(ss1, ss2) {
		t.Fatal("expected distinct encapsulations")
	}

	// Valid decapsulation must match exactly.
	gotSS, err := DecapsulateHybrid(priv, ct1, PQStreamKEMContext)
	if err != nil {
		t.Fatalf("DecapsulateHybrid failed: %v", err)
	}
	if !bytes.Equal(gotSS, ss1) {
		t.Fatal("decapsulated shared key mismatch")
	}

	// Different context label must derive a completely different shared key.
	diffCtxSS, err := DecapsulateHybrid(priv, ct1, PQManifestKEMContext)
	if err != nil {
		t.Fatalf("DecapsulateHybrid(diff context) unexpected error: %v", err)
	}
	if bytes.Equal(diffCtxSS, ss1) {
		t.Fatal("different contextLabel must not yield identical shared key")
	}

	// Wrong private key must not recover the shared key.
	wrongKeySS, err := DecapsulateHybrid(otherPriv, ct1, PQStreamKEMContext)
	if err == nil && bytes.Equal(wrongKeySS, ss1) {
		t.Fatal("wrong private key recovered sender shared key")
	}

	// Tampered X25519 ephemeral pubkey must alter shared key.
	tamperedX := append([]byte(nil), ct1...)
	tamperedX[10] ^= 0x01
	if ssBad, err := DecapsulateHybrid(priv, tamperedX, PQStreamKEMContext); err == nil && bytes.Equal(ssBad, ss1) {
		t.Fatal("tampered X25519 pubkey recovered identical shared key")
	}

	// Tampered ML-KEM ciphertext must alter shared key (implicit rejection + transcript info).
	tamperedML := append([]byte(nil), ct1...)
	tamperedML[100] ^= 0x80
	if ssBad, err := DecapsulateHybrid(priv, tamperedML, PQStreamKEMContext); err == nil && bytes.Equal(ssBad, ss1) {
		t.Fatal("tampered ML-KEM ciphertext recovered identical shared key")
	}

	// Bad version / length rejected.
	badVer := append([]byte(nil), ct1...)
	binary.BigEndian.PutUint16(badVer[0:2], 3)
	if _, err := DecapsulateHybrid(priv, badVer, PQStreamKEMContext); !errors.Is(err, ErrUnsupportedFormat) {
		t.Fatalf("expected ErrUnsupportedFormat for version 3 ciphertext, got %v", err)
	}
	if _, err := DecapsulateHybrid(priv, ct1[:HybridKEMCiphertextSize-1], PQStreamKEMContext); !errors.Is(err, ErrInvalidPQCiphertext) {
		t.Fatalf("expected ErrInvalidPQCiphertext for short ciphertext, got %v", err)
	}

	// Nil / zeroized key handling.
	if _, _, err := EncapsulateHybrid(nil, PQStreamKEMContext); !errors.Is(err, ErrInvalidPQKey) {
		t.Fatalf("expected ErrInvalidPQKey for nil pub, got %v", err)
	}
	priv.Zeroize()
	if priv.Bytes() != nil || priv.String() != "" || priv.Public() != nil {
		t.Fatal("zeroized private key should not return key material")
	}
	if _, err := DecapsulateHybrid(priv, ct1, PQStreamKEMContext); !errors.Is(err, ErrInvalidPQKey) {
		t.Fatalf("expected ErrInvalidPQKey after Zeroize, got %v", err)
	}
}

func TestSealOpenHybrid(t *testing.T) {
	priv, pub, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	wrongPriv, _, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair(wrong): %v", err)
	}

	aad := []byte("_0x40/manifest.enc")

	for _, tc := range []struct {
		name      string
		plaintext []byte
	}{
		{name: "empty", plaintext: []byte{}},
		{name: "small", plaintext: []byte(`{"format":"0x40-rescue-manifest-v2"}`)},
		{name: "large", plaintext: mustRandomBytes(t, 128*1024+17)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, err := SealHybrid(pub, PQManifestKEMContext, aad, tc.plaintext)
			if err != nil {
				t.Fatalf("SealHybrid failed: %v", err)
			}

			wantLen := hybridEnvelopeHeaderSize + len(tc.plaintext) + GCMTagSize
			if len(env) != wantLen {
				t.Fatalf("envelope len=%d, want %d", len(env), wantLen)
			}
			if string(env[0:8]) != "0X40PQEN" {
				t.Fatalf("envelope magic=%q, want 0X40PQEN", env[0:8])
			}
			if gotVer := binary.BigEndian.Uint16(env[8:10]); gotVer != HybridKEMVersionV2 {
				t.Fatalf("envelope version=%d, want %d", gotVer, HybridKEMVersionV2)
			}

			got, err := OpenHybrid(priv, PQManifestKEMContext, aad, env)
			if err != nil {
				t.Fatalf("OpenHybrid failed: %v", err)
			}
			if !bytes.Equal(got, tc.plaintext) {
				t.Fatalf("plaintext mismatch (got %d bytes, want %d)", len(got), len(tc.plaintext))
			}

			// Wrong private key.
			if _, err := OpenHybrid(wrongPriv, PQManifestKEMContext, aad, env); !errors.Is(err, ErrAuthFailed) {
				t.Fatalf("wrong priv: expected ErrAuthFailed, got %v", err)
			}
			// Wrong context label.
			if _, err := OpenHybrid(priv, PQStreamKEMContext, aad, env); !errors.Is(err, ErrAuthFailed) {
				t.Fatalf("wrong context: expected ErrAuthFailed, got %v", err)
			}
			// Wrong AAD.
			if _, err := OpenHybrid(priv, PQManifestKEMContext, []byte("_0x40/other.enc"), env); !errors.Is(err, ErrAuthFailed) {
				t.Fatalf("wrong AAD: expected ErrAuthFailed, got %v", err)
			}

			// Tamper positions across envelope.
			for _, pos := range []struct {
				label string
				idx   int
			}{
				{"magic", 0},
				{"version", 9},
				{"kem version", 11},
				{"ephemeral X25519", 20},
				{"mlkem ct", 500},
				{"nonce", 1135},
				{"ciphertext/tag", len(env) - 1},
			} {
				bad := append([]byte(nil), env...)
				bad[pos.idx] ^= 0x01
				if _, err := OpenHybrid(priv, PQManifestKEMContext, aad, bad); err == nil {
					t.Fatalf("expected OpenHybrid to reject tampered %s (byte %d)", pos.label, pos.idx)
				}
			}

			// Truncated envelope.
			if _, err := OpenHybrid(priv, PQManifestKEMContext, aad, env[:hybridEnvelopeHeaderSize+GCMTagSize-1]); !errors.Is(err, ErrInvalidPQEnvelope) {
				t.Fatalf("expected ErrInvalidPQEnvelope for truncated envelope, got %v", err)
			}
		})
	}
}

func TestHybridWireFormatSpecConformance(t *testing.T) {
	priv, pub, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}

	contextLabel := PQManifestKEMContext
	callerAAD := []byte("_0x40/manifest.enc")
	plaintext := []byte("v2.13.0 RFC 5869 wire-format verification payload")

	env, err := SealHybrid(pub, contextLabel, callerAAD, plaintext)
	if err != nil {
		t.Fatalf("SealHybrid: %v", err)
	}

	// Independently parse raw binary keys and v2 envelope.
	pubRaw := pub.Bytes()
	privRaw := priv.Bytes()
	if len(pubRaw) != 1226 || len(privRaw) != 106 {
		t.Fatalf("unexpected raw key sizes: pub=%d priv=%d", len(pubRaw), len(privRaw))
	}
	if string(env[0:8]) != "0X40PQEN" || binary.BigEndian.Uint16(env[8:10]) != 2 {
		t.Fatal("envelope magic/version mismatch (want v2)")
	}

	kemCT := env[10:1132]
	nonce := env[1132:1144]
	gcmCT := env[1144:]

	if binary.BigEndian.Uint16(kemCT[0:2]) != 2 {
		t.Fatal("kemCT version mismatch (want v2)")
	}
	ephXPubBytes := kemCT[2:34]
	mlCT := kemCT[34:1122]

	// Independent X25519 + ML-KEM-768 decapsulation from raw private key bytes.
	xPriv, err := ecdh.X25519().NewPrivateKey(privRaw[10:42])
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}
	ephXPub, err := ecdh.X25519().NewPublicKey(ephXPubBytes)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	ssX, err := xPriv.ECDH(ephXPub)
	if err != nil {
		t.Fatalf("ECDH: %v", err)
	}
	mlPriv, err := mlkem.NewDecapsulationKey768(privRaw[42:106])
	if err != nil {
		t.Fatalf("NewDecapsulationKey768: %v", err)
	}
	ssML, err := mlPriv.Decapsulate(mlCT)
	if err != nil {
		t.Fatalf("ML-KEM Decapsulate: %v", err)
	}

	// Independent v2 RFC 5869 combiner:
	// ikm = ssX25519(32B) || ssMLKEM(32B)
	// salt = SHA-256("0x40-hybrid-kem-v2-salt") (fixed constant salt; never attacker-controlled transcript)
	// info = lp32(contextLabel) || lp32(ephX25519Pub) || lp32(recipientX25519Pub) || lp32(mlkemCT)
	ikm := append(append([]byte(nil), ssX...), ssML...)
	fixedSalt := sha256.Sum256([]byte("0x40-hybrid-kem-v2-salt"))
	var infoBuf bytes.Buffer
	writeLP := func(b []byte) {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(b)))
		infoBuf.Write(l[:])
		infoBuf.Write(b)
	}
	writeLP([]byte(contextLabel))
	writeLP(ephXPubBytes)
	writeLP(pubRaw[10:42])
	writeLP(mlCT)

	expectedSharedKey, err := hkdf.Key(sha256.New, ikm, fixedSalt[:], infoBuf.String(), 32)
	if err != nil {
		t.Fatalf("HKDF: %v", err)
	}

	gotSharedKey, err := DecapsulateHybrid(priv, kemCT, contextLabel)
	if err != nil {
		t.Fatalf("DecapsulateHybrid: %v", err)
	}
	if !bytes.Equal(gotSharedKey, expectedSharedKey) {
		t.Fatal("DecapsulateHybrid shared key does not match independent RFC 5869 v2 derivation")
	}

	// Independent GCM open with spec AAD:
	// "0x40-pqenv-v1:" || envelope[0:1144] || contextLabel || callerAAD
	specAAD := append([]byte("0x40-pqenv-v1:"), env[0:1144]...)
	specAAD = append(specAAD, []byte(contextLabel)...)
	specAAD = append(specAAD, callerAAD...)

	gcm, err := newAESGCM(expectedSharedKey)
	if err != nil {
		t.Fatalf("newAESGCM: %v", err)
	}
	gotPlain, err := gcm.Open(nil, nonce, gcmCT, specAAD)
	if err != nil {
		t.Fatalf("independent GCM open failed: %v", err)
	}
	if !bytes.Equal(gotPlain, plaintext) {
		t.Fatalf("independent plaintext=%q, want %q", gotPlain, plaintext)
	}
}

func TestHybridKEMV1BackwardCompatibility(t *testing.T) {
	priv, pub, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	defer priv.Zeroize()

	contextLabel := PQManifestKEMContext
	callerAAD := []byte("_0x40/manifest.enc")
	plaintext := []byte("legacy v1 hybrid envelope must remain 100% decryptable in v2.13.0")

	// Construct a legacy v1 KEM ciphertext and v1 0X40PQEN envelope explicitly.
	ephPriv, err := ecdh.X25519().GenerateKey(bytes.NewReader(bytes.Repeat([]byte{0x5A}, 32)))
	if err != nil {
		t.Fatalf("generate eph X25519: %v", err)
	}
	ssX, err := ephPriv.ECDH(pub.x25519)
	if err != nil {
		t.Fatalf("ECDH: %v", err)
	}
	ssML, mlCT := pub.mlkem.Encapsulate()
	ephPubBytes := ephPriv.PublicKey().Bytes()
	recipPubBytes := pub.x25519.Bytes()

	v1SharedKey, err := combineHybridSecretsV1(ssX, ssML, contextLabel, ephPubBytes, recipPubBytes, mlCT)
	if err != nil {
		t.Fatalf("combineHybridSecretsV1: %v", err)
	}
	v2SharedKey, err := combineHybridSecretsV2(ssX, ssML, contextLabel, ephPubBytes, recipPubBytes, mlCT)
	if err != nil {
		t.Fatalf("combineHybridSecretsV2: %v", err)
	}
	if bytes.Equal(v1SharedKey, v2SharedKey) {
		t.Fatal("v1 and v2 combiners must produce domain-separated distinct keys")
	}

	v1KemCT := make([]byte, HybridKEMCiphertextSize)
	binary.BigEndian.PutUint16(v1KemCT[0:2], HybridKEMVersion)
	copy(v1KemCT[2:34], ephPubBytes)
	copy(v1KemCT[34:], mlCT)

	decappedV1, err := DecapsulateHybrid(priv, v1KemCT, contextLabel)
	if err != nil {
		t.Fatalf("DecapsulateHybrid(v1): %v", err)
	}
	if !bytes.Equal(decappedV1, v1SharedKey) {
		t.Fatal("DecapsulateHybrid(v1) shared key mismatch")
	}

	gcm, err := newAESGCM(v1SharedKey)
	if err != nil {
		t.Fatalf("newAESGCM: %v", err)
	}
	nonce := bytes.Repeat([]byte{0x12}, nonceSize)
	v1Env := make([]byte, hybridEnvelopeHeaderSize, hybridEnvelopeHeaderSize+len(plaintext)+GCMTagSize)
	copy(v1Env[0:8], hybridEnvelopeMagic[:])
	binary.BigEndian.PutUint16(v1Env[8:10], HybridKEMVersion)
	copy(v1Env[10:10+HybridKEMCiphertextSize], v1KemCT)
	copy(v1Env[10+HybridKEMCiphertextSize:hybridEnvelopeHeaderSize], nonce)
	envAAD := buildHybridEnvelopeAAD(v1Env[:hybridEnvelopeHeaderSize], contextLabel, callerAAD)
	v1Env = gcm.Seal(v1Env, nonce, plaintext, envAAD)

	gotPlain, err := OpenHybrid(priv, contextLabel, callerAAD, v1Env)
	if err != nil {
		t.Fatalf("OpenHybrid(v1): %v", err)
	}
	if !bytes.Equal(gotPlain, plaintext) {
		t.Fatalf("OpenHybrid(v1) plaintext=%q, want %q", gotPlain, plaintext)
	}

	// Mismatched envelope version (v2) wrapping a v1 KEM ciphertext MUST be rejected.
	mismatched := append([]byte(nil), v1Env...)
	binary.BigEndian.PutUint16(mismatched[8:10], HybridKEMVersionV2)
	if _, err := OpenHybrid(priv, contextLabel, callerAAD, mismatched); !errors.Is(err, ErrInvalidPQEnvelope) {
		t.Fatalf("expected ErrInvalidPQEnvelope for version mismatch, got %v", err)
	}
}

func TestParseHybridPublicKey_RejectsLowOrderX25519Points(t *testing.T) {
	priv, pub, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	defer priv.Zeroize()

	lowOrderPoints := [][]byte{
		make([]byte, 32), // all-zero point
		func() []byte {
			b := make([]byte, 32)
			b[0] = 1
			return b
		}(),
	}

	for i, badX := range lowOrderPoints {
		raw := pub.Bytes()
		copy(raw[10:42], badX)
		if _, err := ParseHybridPublicKeyBytes(raw); !errors.Is(err, ErrInvalidPQKey) {
			t.Fatalf("low-order point #%d: expected ErrInvalidPQKey, got %v", i, err)
		}
		encoded := HybridPubPrefix + base64.RawURLEncoding.EncodeToString(raw)
		if _, err := ParseHybridPublicKey(encoded); !errors.Is(err, ErrInvalidPQKey) {
			t.Fatalf("encoded low-order point #%d: expected ErrInvalidPQKey, got %v", i, err)
		}
	}
}

func TestDecapsulateHybridMinVersion(t *testing.T) {
	priv, pub, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	defer priv.Zeroize()

	// Construct a valid legacy v1 KEM ciphertext.
	ephPriv, err := ecdh.X25519().GenerateKey(bytes.NewReader(bytes.Repeat([]byte{0x3C}, 32)))
	if err != nil {
		t.Fatalf("generate eph X25519: %v", err)
	}
	ssX, err := ephPriv.ECDH(pub.x25519)
	if err != nil {
		t.Fatalf("ECDH: %v", err)
	}
	ssML, mlCT := pub.mlkem.Encapsulate()
	ephPubBytes := ephPriv.PublicKey().Bytes()
	recipPubBytes := pub.x25519.Bytes()

	wantV1Key, err := combineHybridSecretsV1(ssX, ssML, PQStreamKEMContext, ephPubBytes, recipPubBytes, mlCT)
	if err != nil {
		t.Fatalf("combineHybridSecretsV1: %v", err)
	}
	v1KemCT := make([]byte, HybridKEMCiphertextSize)
	binary.BigEndian.PutUint16(v1KemCT[0:2], HybridKEMVersion)
	copy(v1KemCT[2:34], ephPubBytes)
	copy(v1KemCT[34:], mlCT)

	// Legacy v1 ciphertext succeeds under minVersion=HybridKEMVersion (and DecapsulateHybrid).
	gotV1, err := DecapsulateHybridMinVersion(priv, v1KemCT, PQStreamKEMContext, HybridKEMVersion)
	if err != nil {
		t.Fatalf("DecapsulateHybridMinVersion(v1, min=v1): %v", err)
	}
	if !bytes.Equal(gotV1, wantV1Key) {
		t.Fatalf("v1 shared key mismatch")
	}

	// Legacy v1 ciphertext MUST be rejected with ErrUnsupportedFormat under minVersion=HybridKEMVersionV2.
	if _, err := DecapsulateHybridMinVersion(priv, v1KemCT, PQStreamKEMContext, HybridKEMVersionV2); !errors.Is(err, ErrUnsupportedFormat) {
		t.Fatalf("DecapsulateHybridMinVersion(v1, min=v2) = %v, want ErrUnsupportedFormat", err)
	}

	// Modern v2 ciphertext succeeds under minVersion=HybridKEMVersionV2.
	wantV2Key, v2KemCT, err := EncapsulateHybrid(pub, PQStreamKEMContext)
	if err != nil {
		t.Fatalf("EncapsulateHybrid: %v", err)
	}
	gotV2, err := DecapsulateHybridMinVersion(priv, v2KemCT, PQStreamKEMContext, HybridKEMVersionV2)
	if err != nil {
		t.Fatalf("DecapsulateHybridMinVersion(v2, min=v2): %v", err)
	}
	if !bytes.Equal(gotV2, wantV2Key) {
		t.Fatalf("v2 shared key mismatch")
	}

	// Requiring a version higher than v2 rejects v2 with ErrUnsupportedFormat.
	if _, err := DecapsulateHybridMinVersion(priv, v2KemCT, PQStreamKEMContext, HybridKEMVersionV2+1); !errors.Is(err, ErrUnsupportedFormat) {
		t.Fatalf("DecapsulateHybridMinVersion(v2, min=v3) = %v, want ErrUnsupportedFormat", err)
	}
}
