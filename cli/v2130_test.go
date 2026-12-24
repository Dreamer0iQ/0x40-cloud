package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// sealHybridV1ForTest builds a legacy v1 "0X40PQEN" hybrid PQ envelope using
// combineHybridSecretsV1 so tests can verify backward-compatible v1 decapsulation/opening.
func sealHybridV1ForTest(t *testing.T, pub *HybridPublicKey, contextLabel string, callerAAD, plaintext []byte) ([]byte, []byte, []byte) {
	t.Helper()
	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate eph X25519: %v", err)
	}
	ssX25519, err := ephPriv.ECDH(pub.x25519)
	if err != nil {
		t.Fatalf("X25519 ECDH: %v", err)
	}
	ssMLKEM, mlCT := pub.mlkem.Encapsulate()
	ephPubBytes := ephPriv.PublicKey().Bytes()
	recipPubBytes := pub.x25519.Bytes()

	sharedKey, err := combineHybridSecretsV1(contextLabel, ssX25519, ssMLKEM, ephPubBytes, recipPubBytes, mlCT)
	if err != nil {
		t.Fatalf("combineHybridSecretsV1: %v", err)
	}

	kemCT := make([]byte, pqKEMCiphertextSize)
	binary.BigEndian.PutUint16(kemCT[0:2], HybridKEMVersion)
	copy(kemCT[2:34], ephPubBytes)
	copy(kemCT[34:1122], mlCT)

	var nonce [pqEnvelopeNonceSize]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		t.Fatalf("nonce: %v", err)
	}

	out := make([]byte, pqEnvelopeHdrSize, pqEnvelopeHdrSize+len(plaintext)+pqGCMTagSize)
	copy(out[0:8], pqEnvMagic[:])
	binary.BigEndian.PutUint16(out[8:10], HybridKEMVersion)
	copy(out[10:1132], kemCT)
	copy(out[1132:1144], nonce[:])

	block, err := aes.NewCipher(sharedKey)
	if err != nil {
		t.Fatalf("aes: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("gcm: %v", err)
	}
	aad := buildPQEnvelopeAAD(out[0:pqEnvelopeHdrSize], contextLabel, callerAAD)
	out = gcm.Seal(out, nonce[:], plaintext, aad)
	return kemCT, sharedKey, out
}

func TestV213_PQHybridV2CombinerAndV1Compat(t *testing.T) {
	pub, priv, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}

	// 1. EncapsulateHybrid emits HybridKEMVersionV2 (2) and matches RFC 5869 v2 HKDF wire format.
	const ctxLabel = "0x40-manifest-v1"
	kemCT, ssEnc, err := EncapsulateHybrid(pub, ctxLabel)
	if err != nil {
		t.Fatalf("EncapsulateHybrid: %v", err)
	}
	if gotVer := binary.BigEndian.Uint16(kemCT[0:2]); gotVer != HybridKEMVersionV2 {
		t.Fatalf("KEM ciphertext version = %d, want %d", gotVer, HybridKEMVersionV2)
	}
	ssDec, err := DecapsulateHybrid(priv, ctxLabel, kemCT)
	if err != nil {
		t.Fatalf("DecapsulateHybrid(v2): %v", err)
	}
	if !bytes.Equal(ssEnc, ssDec) {
		t.Fatalf("v2 shared secret mismatch")
	}

	// Cross-verify exact RFC 5869 v2 combiner transcript layout manually.
	ephPubBytes := kemCT[2:34]
	mlCT := kemCT[34:1122]
	ephPub, err := ecdh.X25519().NewPublicKey(ephPubBytes)
	if err != nil {
		t.Fatalf("parse ephPub: %v", err)
	}
	ssX, err := priv.x25519.ECDH(ephPub)
	if err != nil {
		t.Fatalf("ECDH: %v", err)
	}
	ssM, err := priv.mlkem.Decapsulate(mlCT)
	if err != nil {
		t.Fatalf("ML-KEM decapsulate: %v", err)
	}
	var manualIKM [64]byte
	copy(manualIKM[0:32], ssX)
	copy(manualIKM[32:64], ssM)
	manualSalt := sha256.Sum256([]byte("0x40-hybrid-kem-v2-salt"))
	var manualInfo bytes.Buffer
	writeLP := func(b []byte) {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(b)))
		manualInfo.Write(l[:])
		manualInfo.Write(b)
	}
	writeLP([]byte(ctxLabel))
	writeLP(ephPubBytes)
	writeLP(pub.x25519.Bytes())
	writeLP(mlCT)
	wantKey, err := hkdf.Key(sha256.New, manualIKM[:], manualSalt[:], manualInfo.String(), 32)
	if err != nil {
		t.Fatalf("manual hkdf.Key: %v", err)
	}
	if !bytes.Equal(ssEnc, wantKey) {
		t.Fatalf("v2 combiner output does not match RFC 5869 spec:\n got=%x\nwant=%x", ssEnc, wantKey)
	}

	// Ensure v1 and v2 derive distinct keys for identical raw inputs (domain separation).
	v1KeySameInputs, err := combineHybridSecretsV1(ctxLabel, ssX, ssM, ephPubBytes, pub.x25519.Bytes(), mlCT)
	if err != nil {
		t.Fatalf("combineHybridSecretsV1: %v", err)
	}
	if bytes.Equal(v1KeySameInputs, ssEnc) {
		t.Fatal("v1 and v2 combiners must derive distinct keys")
	}

	// 2. SealHybrid emits v2 envelope header (2) and OpenHybrid opens it.
	plaintext := []byte("post-quantum v2 payload for 0x40 Cloud v2.13.0")
	aad := []byte("_0x40/manifest.enc")
	envV2, err := SealHybrid(pub, ctxLabel, aad, plaintext)
	if err != nil {
		t.Fatalf("SealHybrid(v2): %v", err)
	}
	if gotEnvVer := binary.BigEndian.Uint16(envV2[8:10]); gotEnvVer != HybridKEMVersionV2 {
		t.Fatalf("envelope version = %d, want %d", gotEnvVer, HybridKEMVersionV2)
	}
	if gotKEMVer := binary.BigEndian.Uint16(envV2[10:12]); gotKEMVer != HybridKEMVersionV2 {
		t.Fatalf("embedded KEM version = %d, want %d", gotKEMVer, HybridKEMVersionV2)
	}
	gotV2, err := OpenHybrid(priv, ctxLabel, aad, envV2)
	if err != nil {
		t.Fatalf("OpenHybrid(v2): %v", err)
	}
	if !bytes.Equal(gotV2, plaintext) {
		t.Fatalf("OpenHybrid(v2) plaintext = %q, want %q", gotV2, plaintext)
	}

	// 3. Backward compatibility: legacy v1 KEM ciphertext and v1 envelope still decapsulate & open cleanly.
	kemCTV1, ssV1, envV1 := sealHybridV1ForTest(t, pub, ctxLabel, aad, plaintext)
	decV1, err := DecapsulateHybrid(priv, ctxLabel, kemCTV1)
	if err != nil {
		t.Fatalf("DecapsulateHybrid(v1): %v", err)
	}
	if !bytes.Equal(decV1, ssV1) {
		t.Fatal("v1 decapsulated shared secret mismatch")
	}
	gotV1, err := OpenHybrid(priv, ctxLabel, aad, envV1)
	if err != nil {
		t.Fatalf("OpenHybrid(v1): %v", err)
	}
	if !bytes.Equal(gotV1, plaintext) {
		t.Fatalf("OpenHybrid(v1) plaintext = %q, want %q", gotV1, plaintext)
	}

	// 4. Reject mismatched envelope/KEM version and unsupported versions (e.g. v3).
	mismatchEnv := append([]byte(nil), envV2...)
	binary.BigEndian.PutUint16(mismatchEnv[10:12], HybridKEMVersion) // env=2, kem=1
	if _, err := OpenHybrid(priv, ctxLabel, aad, mismatchEnv); !errors.Is(err, ErrInvalidPQEnvelope) {
		t.Fatalf("expected ErrInvalidPQEnvelope for version mismatch, got: %v", err)
	}
	v3KEM := append([]byte(nil), kemCT...)
	binary.BigEndian.PutUint16(v3KEM[0:2], 3)
	if _, err := DecapsulateHybrid(priv, ctxLabel, v3KEM); !errors.Is(err, ErrInvalidKEMCipher) {
		t.Fatalf("expected ErrInvalidKEMCipher for unsupported version 3, got: %v", err)
	}
}

func TestV213_RescueManifestV2AndV1Compat(t *testing.T) {
	pub, priv, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	kekBytes := bytes.Repeat([]byte{0x42}, 32)
	kekB64 := base64.StdEncoding.EncodeToString(kekBytes)
	now := time.Date(2026, 12, 24, 17, 0, 0, 0, time.UTC)

	manifest := &RescueManifest{
		Format:          RescueManifestFormatV2,
		GeneratedAt:     now,
		InstanceVersion: Version,
		StorageBackend:  "local",
		KEKs: []RescueManifestKEK{
			{KEKID: 1, KeyB64: kekB64},
		},
		Users: []RescueManifestUser{
			{ID: 7, Username: "alice", Email: "alice@example.com"},
		},
		Files: []RescueManifestFile{
			{
				ID:           "f-1",
				UserID:       7,
				Username:     "alice",
				VirtualPath:  "/docs/",
				OriginalName: "report.pdf",
				ObjectKey:    "users/7/report.0x40enc",
				SHA256:       strings.Repeat("ab", 32),
				Size:         123,
			},
		},
	}

	// 1. SealRescueManifest emits CRIME/BREACH-safe 0X40RMV2 layout (uncompressed KEKs + gzipped metadata).
	sealedV2, err := SealRescueManifest(pub, manifest)
	if err != nil {
		t.Fatalf("SealRescueManifest: %v", err)
	}
	rawDecrypted, err := OpenHybrid(priv, RescueManifestContextLabel, []byte(RescueManifestObjectKey), sealedV2)
	if err != nil {
		t.Fatalf("OpenHybrid raw v2 manifest: %v", err)
	}
	if !bytes.HasPrefix(rawDecrypted, []byte("0X40RMV2")) {
		t.Fatalf("expected decrypted v2 manifest to start with 0X40RMV2, got %q", rawDecrypted[:min(8, len(rawDecrypted))])
	}
	kekLen := binary.BigEndian.Uint32(rawDecrypted[8:12])
	kekSlice := rawDecrypted[12 : 12+kekLen]
	gzSlice := rawDecrypted[12+kekLen:]
	if !bytes.Contains(kekSlice, []byte(kekB64)) {
		t.Fatalf("expected uncompressed KEK JSON section to contain KEK base64")
	}
	// Verify KEK secret is NOT compressed into the gzip metadata section (CRIME/BREACH isolation).
	gzr, err := gzip.NewReader(bytes.NewReader(gzSlice))
	if err != nil {
		t.Fatalf("gzip.NewReader on v2 metadata section: %v", err)
	}
	metaPlain, err := io.ReadAll(gzr)
	_ = gzr.Close()
	if err != nil {
		t.Fatalf("read v2 metadata section: %v", err)
	}
	if bytes.Contains(metaPlain, []byte(kekB64)) {
		t.Fatalf("KEK secret must NOT appear inside gzipped metadata section (CRIME/BREACH leak)")
	}

	parsedV2, err := OpenRescueManifest(priv, sealedV2)
	if err != nil {
		t.Fatalf("OpenRescueManifest(v2): %v", err)
	}
	if parsedV2.Format != RescueManifestFormatV2 || parsedV2.InstanceVersion != Version || parsedV2.StorageBackend != "local" || !parsedV2.GeneratedAt.Equal(now) {
		t.Fatalf("parsed v2 header metadata mismatch: %+v", parsedV2)
	}
	if len(parsedV2.KEKs) != 1 || parsedV2.KEKs[0].KeyB64 != kekB64 || len(parsedV2.Files) != 1 || parsedV2.Files[0].OriginalName != "report.pdf" {
		t.Fatalf("parsed v2 manifest mismatch: %+v", parsedV2)
	}

	// 2. Also support v2 manifest whose uncompressed KEK JSON uses a raw JSON array [...].
	arrKEKJSON, _ := json.Marshal(manifest.KEKs)
	var arrPayload bytes.Buffer
	arrPayload.WriteString("0X40RMV2")
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(arrKEKJSON)))
	arrPayload.Write(lb[:])
	arrPayload.Write(arrKEKJSON)
	arrPayload.Write(gzSlice)
	sealedV2Arr, err := SealHybrid(pub, RescueManifestContextLabel, []byte(RescueManifestObjectKey), arrPayload.Bytes())
	if err != nil {
		t.Fatalf("SealHybrid(v2 arr): %v", err)
	}
	parsedV2Arr, err := OpenRescueManifest(priv, sealedV2Arr)
	if err != nil {
		t.Fatalf("OpenRescueManifest(v2 arr): %v", err)
	}
	if len(parsedV2Arr.KEKs) != 1 || parsedV2Arr.KEKs[0].KeyB64 != kekB64 {
		t.Fatalf("parsed v2 array KEKs mismatch: %+v", parsedV2Arr.KEKs)
	}

	// 3. Legacy v1 gzipped manifest sealed in legacy v1 PQ envelope opens seamlessly.
	legacyManifest := *manifest
	legacyManifest.Format = RescueManifestFormat
	rawV1JSON, _ := json.Marshal(&legacyManifest)
	var gzV1 bytes.Buffer
	gzw := gzip.NewWriter(&gzV1)
	_, _ = gzw.Write(rawV1JSON)
	_ = gzw.Close()
	_, _, sealedV1EnvV1 := sealHybridV1ForTest(t, pub, RescueManifestContextLabel, []byte(RescueManifestObjectKey), gzV1.Bytes())

	parsedV1, err := OpenRescueManifest(priv, sealedV1EnvV1)
	if err != nil {
		t.Fatalf("OpenRescueManifest(legacy v1): %v", err)
	}
	if len(parsedV1.KEKs) != 1 || parsedV1.KEKs[0].KeyB64 != kekB64 || len(parsedV1.Files) != 1 {
		t.Fatalf("parsed legacy v1 manifest mismatch: %+v", parsedV1)
	}

	// 4. Malformed v2 manifest with out-of-bounds KEK length fails closed.
	badPayload := []byte("0X40RMV2\x00\x0f\xff\xff{}notenough")
	sealedBad, err := SealHybrid(pub, RescueManifestContextLabel, []byte(RescueManifestObjectKey), badPayload)
	if err != nil {
		t.Fatalf("SealHybrid(bad): %v", err)
	}
	if _, err := OpenRescueManifest(priv, sealedBad); err == nil {
		t.Fatal("expected OpenRescueManifest to reject out-of-bounds v2 KEK length")
	}
}

func TestV213_RescueTrashedVersionCollisionAvoidance(t *testing.T) {
	pub, priv, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}

	kek := make([]byte, 32)
	for i := range kek {
		kek[i] = byte(0x10 + i)
	}

	srcDir := t.TempDir()
	outDir := t.TempDir()

	writeEncryptedObj := func(objKey string, plain []byte) string {
		t.Helper()
		full := filepath.Join(srcDir, filepath.FromSlash(objKey))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		var enc bytes.Buffer
		_, shaHex, err := EncryptV2StreamForTest(kek, 1, objKey, int64(len(plain)), bytes.NewReader(plain), &enc)
		if err != nil {
			t.Fatalf("EncryptV2StreamForTest(%s): %v", objKey, err)
		}
		if err := os.WriteFile(full, enc.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		return shaHex
	}

	p1 := []byte("first trashed file v1 content")
	p2 := []byte("second trashed file v1 content")
	p3 := []byte("third trashed file sharing 8-char UUID prefix v1 content")

	sha1 := writeEncryptedObj("users/1/v1_a.0x40enc", p1)
	sha2 := writeEncryptedObj("users/1/v1_b.0x40enc", p2)
	sha3 := writeEncryptedObj("users/1/v1_c.0x40enc", p3)

	fixedNow := time.Date(2026, 12, 24, 17, 15, 0, 0, time.UTC)
	manifest := &RescueManifest{
		Format:          RescueManifestFormat,
		GeneratedAt:     fixedNow,
		InstanceVersion: "2.12.0",
		StorageBackend:  "local",
		KEKs: []RescueManifestKEK{
			{KEKID: 1, KeyB64: base64.StdEncoding.EncodeToString(kek)},
		},
		Users: []RescueManifestUser{
			{ID: 1, Username: "alice", Email: "alice@example.com"},
		},
		Versions: []RescueManifestVersion{
			{
				ID:            "ver-a",
				FileID:        "11111111-aaaa-4444-8888-111111111111",
				UserID:        1,
				Username:      "alice",
				VersionNumber: 1,
				VirtualPath:   "/",
				OriginalName:  "", // legacy manifest trashed parent -> empty OriginalName
				ObjectKey:     "users/1/v1_a.0x40enc",
				SHA256:        sha1,
				Size:          int64(len(p1)),
				CreatedAt:     fixedNow,
			},
			{
				ID:            "ver-b",
				FileID:        "22222222-bbbb-4444-8888-222222222222",
				UserID:        1,
				Username:      "alice",
				VersionNumber: 1,
				VirtualPath:   "/",
				OriginalName:  "", // previously collided on _versions/alice/.v1!
				ObjectKey:     "users/1/v1_b.0x40enc",
				SHA256:        sha2,
				Size:          int64(len(p2)),
				CreatedAt:     fixedNow,
			},
			{
				ID:            "ver-c",
				FileID:        "11111111-cccc-4444-8888-333333333333", // shares 8-char prefix with ver-a!
				UserID:        1,
				Username:      "alice",
				VersionNumber: 1,
				VirtualPath:   "/",
				OriginalName:  "",
				ObjectKey:     "users/1/v1_c.0x40enc",
				SHA256:        sha3,
				Size:          int64(len(p3)),
				CreatedAt:     fixedNow,
			},
		},
	}

	sealedManifest, err := SealRescueManifestV1(pub, manifest)
	if err != nil {
		t.Fatalf("SealRescueManifestV1: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(srcDir, "_0x40"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "_0x40", "manifest.enc"), sealedManifest, 0o600); err != nil {
		t.Fatal(err)
	}

	app, stdout, stderr := newTestApp("", "", nil, fixedNow)
	if err := app.Run([]string{"rescue", "--source", srcDir, "--key", priv.Encode(), "--out", outDir, "--versions", "--json"}); err != nil {
		t.Fatalf("rescue --versions failed: %v (stderr=%s)", err, stderr.String())
	}

	var summary rescueSummary
	if err := json.Unmarshal(stdout.Bytes(), &summary); err != nil {
		t.Fatalf("unmarshal rescue summary: %v (%s)", err, stdout.String())
	}
	if summary.Restored != 3 || summary.Failed != 0 {
		t.Fatalf("rescue summary = %+v, want restored=3 failed=0 (stderr=%s)", summary, stderr.String())
	}

	checkRestored := func(rel string, want []byte) {
		t.Helper()
		got, err := os.ReadFile(filepath.Join(outDir, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read restored %s: %v", rel, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("restored %s = %q, want %q", rel, got, want)
		}
	}

	checkRestored("_versions/alice/_Trash/11111111_v1", p1)
	checkRestored("_versions/alice/_Trash/22222222_v1", p2)
	checkRestored("_versions/alice/_Trash/11111111-cccc-4444-8888-333333333333_v1", p3)
}

func TestV213_RescueE2EEClientAssertedSHA256MismatchNonFatalWarning(t *testing.T) {
	pub, priv, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	kek := bytes.Repeat([]byte{0x77}, 32)
	fixedNow := time.Date(2026, 12, 24, 17, 20, 0, 0, time.UTC)

	t.Run("IsE2EE Drop-Box file warns on untrusted SHA-256 mismatch and still writes authenticated plaintext", func(t *testing.T) {
		srcDir := t.TempDir()
		outDir := t.TempDir()

		objKey := "users/1/dropbox-secret.0x40enc"
		plain := []byte("authentic GCM-verified Drop-Box document payload")
		var enc bytes.Buffer
		_, actualSHA, err := EncryptV2StreamPQForTest(pub, objKey, int64(len(plain)), bytes.NewReader(plain), &enc)
		if err != nil {
			t.Fatalf("EncryptV2StreamPQForTest: %v", err)
		}
		fullObj := filepath.Join(srcDir, filepath.FromSlash(objKey))
		if err := os.MkdirAll(filepath.Dir(fullObj), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fullObj, enc.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}

		untrustedWrongSHA := strings.Repeat("deadbeef", 8)
		manifest := &RescueManifest{
			Format:          RescueManifestFormatV2,
			GeneratedAt:     fixedNow,
			InstanceVersion: Version,
			StorageBackend:  "local",
			KEKs:            []RescueManifestKEK{{KEKID: 1, KeyB64: base64.StdEncoding.EncodeToString(kek)}},
			Users:           []RescueManifestUser{{ID: 1, Username: "alice"}},
			Files: []RescueManifestFile{
				{
					ID:           "dropbox-1",
					UserID:       1,
					Username:     "alice",
					VirtualPath:  "/DropBox/",
					OriginalName: "secret.txt",
					ObjectKey:    objKey,
					SHA256:       untrustedWrongSHA,
					Size:         int64(len(plain)),
					IsE2EE:       true,
				},
			},
		}
		sealed, err := SealRescueManifest(pub, manifest)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(srcDir, "_0x40"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(srcDir, "_0x40", "manifest.enc"), sealed, 0o600); err != nil {
			t.Fatal(err)
		}

		app, stdout, stderr := newTestApp("", "", nil, fixedNow)
		if err := app.Run([]string{"rescue", "--source", srcDir, "--key", priv.Encode(), "--out", outDir, "--json"}); err != nil {
			t.Fatalf("expected non-fatal warning for IsE2EE SHA-256 mismatch, got error: %v (stderr=%s)", err, stderr.String())
		}

		var summary rescueSummary
		if err := json.Unmarshal(stdout.Bytes(), &summary); err != nil {
			t.Fatalf("unmarshal summary: %v", err)
		}
		if summary.Restored != 1 || summary.Failed != 0 || summary.Verified != 1 {
			t.Fatalf("summary = %+v, want restored=1 verified=1 failed=0", summary)
		}

		warnOut := stderr.String()
		if !strings.Contains(warnOut, "Warning:") || !strings.Contains(warnOut, actualSHA) || !strings.Contains(warnOut, untrustedWrongSHA) {
			t.Errorf("expected clear stderr warning containing actual and manifest SHA-256, got: %q", warnOut)
		}

		gotPlain, err := os.ReadFile(filepath.Join(outDir, "alice", "DropBox", "secret.txt"))
		if err != nil {
			t.Fatalf("read rescued E2EE file: %v", err)
		}
		if !bytes.Equal(gotPlain, plain) {
			t.Fatalf("rescued E2EE plaintext = %q, want %q", gotPlain, plain)
		}
	})

	t.Run("non-E2EE server-encrypted file still fails hard on SHA-256 mismatch", func(t *testing.T) {
		srcDir := t.TempDir()
		outDir := t.TempDir()

		objKey := "users/1/regular.0x40enc"
		plain := []byte("regular server-encrypted file")
		var enc bytes.Buffer
		if _, _, err := EncryptV2StreamForTest(kek, 1, objKey, int64(len(plain)), bytes.NewReader(plain), &enc); err != nil {
			t.Fatalf("EncryptV2StreamForTest: %v", err)
		}
		fullObj := filepath.Join(srcDir, filepath.FromSlash(objKey))
		if err := os.MkdirAll(filepath.Dir(fullObj), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fullObj, enc.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}

		manifest := &RescueManifest{
			Format:          RescueManifestFormatV2,
			GeneratedAt:     fixedNow,
			InstanceVersion: Version,
			StorageBackend:  "local",
			KEKs:            []RescueManifestKEK{{KEKID: 1, KeyB64: base64.StdEncoding.EncodeToString(kek)}},
			Users:           []RescueManifestUser{{ID: 1, Username: "alice"}},
			Files: []RescueManifestFile{
				{
					ID:           "reg-1",
					UserID:       1,
					Username:     "alice",
					VirtualPath:  "/",
					OriginalName: "regular.txt",
					ObjectKey:    objKey,
					SHA256:       strings.Repeat("00", 32),
					Size:         int64(len(plain)),
					IsE2EE:       false,
				},
			},
		}
		sealed, err := SealRescueManifest(pub, manifest)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(srcDir, "_0x40"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(srcDir, "_0x40", "manifest.enc"), sealed, 0o600); err != nil {
			t.Fatal(err)
		}

		app, _, stderr := newTestApp("", "", nil, fixedNow)
		if err := app.Run([]string{"rescue", "--source", srcDir, "--key", priv.Encode(), "--out", outDir}); err == nil {
			t.Fatalf("expected rescue to fail on non-E2EE SHA-256 mismatch (stderr=%s)", stderr.String())
		}
		if _, err := os.Stat(filepath.Join(outDir, "alice", "regular.txt")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("mismatched non-E2EE file must not be finalized to output dir")
		}
	})
}

func TestV213_RescueS3WarningTextAndLoginRetryBaseDelay(t *testing.T) {
	pub, priv, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatal(err)
	}
	fixedNow := time.Date(2026, 12, 24, 17, 25, 0, 0, time.UTC)
	sealedManifest, err := SealRescueManifest(pub, &RescueManifest{
		Format:          RescueManifestFormatV2,
		GeneratedAt:     fixedNow,
		InstanceVersion: Version,
		StorageBackend:  "s3",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Plaintext HTTP S3 rescue warning must talk about S3 SigV4/object traffic, NOT Personal Access Token.
	app, _, stderr := newTestApp("", "", nil, fixedNow)
	app.HTTPClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(bytes.NewReader(sealedManifest)),
				Request:    req,
			}, nil
		}),
	}
	if err := app.Run([]string{
		"rescue", "--s3",
		"--s3-bucket", "bucket-a",
		"--s3-endpoint", "http://s3.remote.example.com:9000",
		"--s3-path-style",
		"--s3-access-key", "AKIAEXAMPLE",
		"--s3-secret-key", "SECRETEXAMPLE",
		"--key", priv.Encode(),
		"--verify-only",
	}); err != nil {
		t.Fatalf("rescue --s3 failed: %v", err)
	}
	warn := stderr.String()
	if strings.Contains(warn, "Personal Access Token") {
		t.Errorf("S3 plaintext HTTP warning must not mention Personal Access Token: %q", warn)
	}
	if !strings.Contains(warn, "SigV4") || !strings.Contains(warn, "plaintext HTTP") {
		t.Errorf("S3 plaintext HTTP warning missing SigV4/plaintext HTTP text: %q", warn)
	}

	// 2. cmdLogin forwards App.RetryBaseDelay to Client.RetryBaseDelay.
	var loginAttempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/auth/me" {
			if loginAttempts.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"error":"temporarily unavailable"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":1,"username":"alice","email":"alice@example.com","role":"admin"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	loginApp, _, loginStderr := newTestApp("", "", nil, fixedNow)
	loginApp.ConfigPath = filepath.Join(t.TempDir(), "config.json")
	loginApp.HTTPClient = srv.Client()
	loginApp.RetryBaseDelay = 40 * time.Millisecond
	var (
		mu     sync.Mutex
		sleeps []time.Duration
	)
	loginApp.Sleep = func(d time.Duration) {
		mu.Lock()
		sleeps = append(sleeps, d)
		mu.Unlock()
	}

	if err := loginApp.Run([]string{"login", "--url", srv.URL, "--token", "0x40_pat_login_retry"}); err != nil {
		t.Fatalf("login failed: %v (stderr=%s)", err, loginStderr.String())
	}
	if loginAttempts.Load() != 2 {
		t.Fatalf("login attempts = %d, want 2", loginAttempts.Load())
	}
	if len(sleeps) != 1 || sleeps[0] < 20*time.Millisecond || sleeps[0] > 40*time.Millisecond {
		t.Fatalf("expected forwarded RetryBaseDelay sleep in [20ms, 40ms], got %v", sleeps)
	}
}

func TestV213_ListFilesPaginationAndLegacyFallback(t *testing.T) {
	t.Run("paginates across multiple 1000-item pages and deduplicates boundary overlap", func(t *testing.T) {
		const totalItems = 2350
		allItems := make([]FileItem, totalItems)
		for i := 0; i < totalItems; i++ {
			allItems[i] = FileItem{
				ID:           fmt.Sprintf("file-%04d", i),
				VirtualPath:  "/",
				OriginalName: fmt.Sprintf("f-%04d.txt", i),
				SHA256:       fmt.Sprintf("%064x", i+1),
				Size:         int64(i + 1),
			}
		}

		var (
			mu        sync.Mutex
			seenQuery []string
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Path != "/api/files" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			mu.Lock()
			seenQuery = append(seenQuery, r.URL.RawQuery)
			mu.Unlock()

			limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
			offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
			if limit <= 0 {
				limit = 1000
			}
			end := offset + limit
			if end > totalItems {
				end = totalItems
			}
			page := append([]FileItem(nil), allItems[offset:end]...)
			// Simulate concurrent page-boundary duplicate on page 2.
			if offset == 1000 && len(page) > 0 {
				page = append([]FileItem{allItems[999]}, page[:len(page)-1]...)
			}
			hasMore := end < totalItems
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"files":    page,
				"total":    totalItems,
				"has_more": hasMore,
			})
		}))
		defer srv.Close()

		client, err := NewClient(srv.URL, "0x40_pat_paginate", srv.Client())
		if err != nil {
			t.Fatal(err)
		}
		got, err := client.ListFiles()
		if err != nil {
			t.Fatalf("ListFiles failed: %v", err)
		}
		if len(got) != totalItems-1 { // page 2 shifted 1 item back and truncated its last item
			// Wait: allItems[999] duplicated & page[:999] returned 1000..1998; offset advanced by 1000 -> 2000..2349 -> 1000 + 999 + 350 = 2349 unique
			t.Fatalf("len(got) = %d, want %d", len(got), totalItems-1)
		}
		if len(seenQuery) != 3 {
			t.Fatalf("expected 3 paginated requests, got %d (%v)", len(seenQuery), seenQuery)
		}
		for i, wantOff := range []string{"offset=0", "offset=1000", "offset=2000"} {
			if !strings.Contains(seenQuery[i], "limit=1000") || !strings.Contains(seenQuery[i], wantOff) {
				t.Errorf("request %d query = %q, want limit=1000 and %s", i, seenQuery[i], wantOff)
			}
		}
	})

	t.Run("falls back cleanly when legacy server omits has_more", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"files": []FileItem{
					{ID: "legacy-1", VirtualPath: "/", OriginalName: "a.txt", Size: 5},
					{ID: "legacy-2", VirtualPath: "/", OriginalName: "b.txt", Size: 6},
				},
			})
		}))
		defer srv.Close()

		client, err := NewClient(srv.URL, "0x40_pat_legacy", srv.Client())
		if err != nil {
			t.Fatal(err)
		}
		got, err := client.ListFiles()
		if err != nil {
			t.Fatalf("ListFiles(legacy): %v", err)
		}
		if calls.Load() != 1 {
			t.Fatalf("legacy calls = %d, want 1", calls.Load())
		}
		if len(got) != 2 || got[0].ID != "legacy-1" || got[1].ID != "legacy-2" {
			t.Fatalf("legacy files = %+v", got)
		}
	})
}

func TestV213_ClientPreconditionHeadersAndErrPreconditionFailed(t *testing.T) {
	const wantSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	var (
		mu      sync.Mutex
		headers []http.Header
	)
	recordHeaders := func(h http.Header) {
		mu.Lock()
		headers = append(headers, h.Clone())
		mu.Unlock()
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recordHeaders(r.Header)
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/files/upload":
			w.WriteHeader(http.StatusPreconditionFailed)
			_, _ = w.Write([]byte(`{"error":"remote file changed concurrently"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/files/uploads/init":
			if r.Header.Get("If-None-Match") == "*" {
				w.WriteHeader(http.StatusPreconditionFailed)
				_, _ = w.Write([]byte(`{"error":"file already exists"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(UploadStatusResponse{
				UploadID:    "up-precond-1",
				ChunkSize:   1024,
				TotalChunks: 2,
			})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/files/uploads/up-precond-1/chunks/"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"chunk_index":0,"uploaded_count":1,"total_chunks":2}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/files/uploads/up-precond-1/complete":
			w.WriteHeader(http.StatusPreconditionFailed)
			_, _ = w.Write([]byte(`{"error":"etag mismatch at complete"}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api/files/f-del-1":
			w.WriteHeader(http.StatusPreconditionFailed)
			_, _ = w.Write([]byte(`{"error":"remote file changed before delete"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := NewClient(srv.URL, "0x40_pat_precond", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	client.ChunkThreshold = 1024
	client.ChunkSize = 1024

	dir := t.TempDir()
	smallPath := filepath.Join(dir, "small.txt")
	if err := os.WriteFile(smallPath, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Direct upload with ExpectedRemoteSHA256 -> If-Match + X-Expected-SHA256 -> ErrPreconditionFailed
	f, _ := os.Open(smallPath)
	_, err = client.UploadFileWithOptions(f, "small.txt", "/", 5, UploadOptions{ExpectedRemoteSHA256: wantSHA}, nil)
	_ = f.Close()
	if !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("direct If-Match err = %v, want ErrPreconditionFailed", err)
	}

	// 2. Direct upload with RequireNotExists -> If-None-Match: * -> ErrPreconditionFailed
	f, _ = os.Open(smallPath)
	_, err = client.UploadFileWithOptions(f, "small.txt", "/", 5, UploadOptions{RequireNotExists: true}, nil)
	_ = f.Close()
	if !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("direct If-None-Match err = %v, want ErrPreconditionFailed", err)
	}

	// 3. Chunked upload with RequireNotExists -> 412 on /init
	bigPath := filepath.Join(dir, "big.bin")
	if err := os.WriteFile(bigPath, bytes.Repeat([]byte("A"), 2048), 0o600); err != nil {
		t.Fatal(err)
	}
	f, _ = os.Open(bigPath)
	_, err = client.UploadFileWithOptions(f, "big.bin", "/", 2048, UploadOptions{RequireNotExists: true}, nil)
	_ = f.Close()
	if !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("chunked init If-None-Match err = %v, want ErrPreconditionFailed", err)
	}

	// 4. Chunked upload with ExpectedRemoteSHA256 -> headers on /init and /complete -> 412 on /complete
	f, _ = os.Open(bigPath)
	_, err = client.UploadFileWithOptions(f, "big.bin", "/", 2048, UploadOptions{ExpectedRemoteSHA256: wantSHA}, nil)
	_ = f.Close()
	if !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("chunked complete If-Match err = %v, want ErrPreconditionFailed", err)
	}

	// 5. Conditional delete -> If-Match + X-Expected-SHA256 -> ErrPreconditionFailed
	err = client.DeleteFileIfMatch("f-del-1", wantSHA)
	if !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("DeleteFileIfMatch err = %v, want ErrPreconditionFailed", err)
	}

	// Inspect captured headers.
	mu.Lock()
	defer mu.Unlock()
	if headers[0].Get("If-Match") != `"`+wantSHA+`"` || headers[0].Get("X-Expected-SHA256") != wantSHA {
		t.Errorf("direct overwrite headers = If-Match:%q X-Expected-SHA256:%q", headers[0].Get("If-Match"), headers[0].Get("X-Expected-SHA256"))
	}
	if headers[1].Get("If-None-Match") != "*" {
		t.Errorf("direct new headers = If-None-Match:%q, want *", headers[1].Get("If-None-Match"))
	}
	if headers[2].Get("If-None-Match") != "*" {
		t.Errorf("chunked init new headers = If-None-Match:%q, want *", headers[2].Get("If-None-Match"))
	}
	// headers[3] = /init, [4..5] = chunks, [6] = /complete, [7] = DELETE
	if headers[3].Get("If-Match") != `"`+wantSHA+`"` || headers[3].Get("X-Expected-SHA256") != wantSHA {
		t.Errorf("chunked init If-Match headers = %v", headers[3])
	}
	if headers[6].Get("If-Match") != `"`+wantSHA+`"` || headers[6].Get("X-Expected-SHA256") != wantSHA {
		t.Errorf("chunked complete If-Match headers = %v", headers[6])
	}
	if headers[7].Get("If-Match") != `"`+wantSHA+`"` || headers[7].Get("X-Expected-SHA256") != wantSHA {
		t.Errorf("delete If-Match headers = %v", headers[7])
	}
}

// newPreconditionEnforcingMock wraps mockServer to enforce If-Match / X-Expected-SHA256
// and If-None-Match: * on POST /api/files/upload and DELETE /api/files/:id, returning HTTP 412
// when remote state changed since the client's snapshot.
func newPreconditionEnforcingMock(mock *mockServer, onBeforeRequest func(r *http.Request)) http.Handler {
	base := mock.handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if onBeforeRequest != nil {
			onBeforeRequest(r)
		}
		if r.Method == http.MethodPost && r.URL.Path == "/api/files/upload" {
			ifMatch := strings.Trim(strings.TrimSpace(r.Header.Get("If-Match")), `"`)
			expSHA := strings.TrimSpace(r.Header.Get("X-Expected-SHA256"))
			if expSHA == "" {
				expSHA = ifMatch
			}
			ifNoneMatch := strings.TrimSpace(r.Header.Get("If-None-Match"))
			if expSHA != "" || ifNoneMatch == "*" {
				// Peek multipart form to identify target (virtual_path, filename) without mutating r.MultipartForm.
				bodyBytes, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
				var vpath, fname string
				if _, params, mtErr := mime.ParseMediaType(r.Header.Get("Content-Type")); mtErr == nil && params["boundary"] != "" {
					mr := multipart.NewReader(bytes.NewReader(bodyBytes), params["boundary"])
					for {
						part, pErr := mr.NextPart()
						if pErr != nil {
							break
						}
						switch part.FormName() {
						case "virtual_path":
							b, _ := io.ReadAll(part)
							vpath = normalizeDirPath(string(b))
						case "file":
							fname = part.FileName()
						}
						_ = part.Close()
					}
				}

				mock.mu.Lock()
				var current *FileItem
				for _, f := range mock.files {
					if !f.IsDir() && normalizeDirPath(f.VirtualPath) == vpath && f.OriginalName == fname {
						if current == nil || f.CreatedAt.After(current.CreatedAt) || f.UpdatedAt.After(current.UpdatedAt) {
							cp := *f
							current = &cp
						}
					}
				}
				mock.mu.Unlock()

				if ifNoneMatch == "*" && current != nil {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusPreconditionFailed)
					_, _ = w.Write([]byte(`{"error":"remote file created concurrently"}`))
					return
				}
				if expSHA != "" && (current == nil || !strings.EqualFold(current.SHA256, expSHA)) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusPreconditionFailed)
					_, _ = w.Write([]byte(`{"error":"remote file modified concurrently"}`))
					return
				}
			}
		}
		if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/files/") && !strings.HasPrefix(r.URL.Path, "/api/files/folder") && !strings.HasPrefix(r.URL.Path, "/api/files/uploads/") {
			ifMatch := strings.Trim(strings.TrimSpace(r.Header.Get("If-Match")), `"`)
			expSHA := strings.TrimSpace(r.Header.Get("X-Expected-SHA256"))
			if expSHA == "" {
				expSHA = ifMatch
			}
			if expSHA != "" {
				id := strings.TrimPrefix(r.URL.Path, "/api/files/")
				mock.mu.Lock()
				var current *FileItem
				if f, ok := mock.files[id]; ok {
					cp := *f
					current = &cp
				}
				mock.mu.Unlock()
				if current != nil && !strings.EqualFold(current.SHA256, expSHA) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusPreconditionFailed)
					_, _ = w.Write([]byte(`{"error":"remote file modified concurrently before delete"}`))
					return
				}
			}
		}
		base.ServeHTTP(w, r)
	})
}

func v213SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestV213_Bisync412ConflictHandling(t *testing.T) {
	const token = "0x40_pat_bisync_412"
	baseNow := time.Date(2026, 12, 24, 17, 30, 0, 0, time.UTC)

	t.Run("overwrite upload 412 with --conflict=keep-both preserves concurrent remote edit without clobbering", func(t *testing.T) {
		mock := newMockServer(token)
		localDir := t.TempDir()
		cfgPath := filepath.Join(t.TempDir(), "config.json")

		v1 := []byte("version-1-common")
		localV2 := []byte("local-edit-version-2")
		remoteConcurrentV2 := []byte("remote-concurrent-edit-version-2")

		// Seed v1 locally and run initial bisync.
		docPath := filepath.Join(localDir, "doc.txt")
		if err := os.WriteFile(docPath, v1, 0o600); err != nil {
			t.Fatal(err)
		}

		var injectOnce atomic.Bool
		srv := httptest.NewServer(newPreconditionEnforcingMock(mock, func(r *http.Request) {
			// Right as the client attempts its first overwrite upload, simulate another client
			// concurrently editing doc.txt on the server!
			if r.Method == http.MethodPost && r.URL.Path == "/api/files/upload" && injectOnce.Swap(false) {
				mock.mu.Lock()
				for i := range mock.files {
					if mock.files[i].OriginalName == "doc.txt" {
						mock.files[i].SHA256 = v213SHA256Hex(remoteConcurrentV2)
						mock.files[i].Size = int64(len(remoteConcurrentV2))
						mock.files[i].UpdatedAt = baseNow.Add(10 * time.Second)
						mock.contents[mock.files[i].ID] = append([]byte(nil), remoteConcurrentV2...)
					}
				}
				mock.mu.Unlock()
			}
		}))
		defer srv.Close()

		app, _, stderr := newTestApp(srv.URL, token, nil, baseNow)
		app.ConfigPath = cfgPath
		if err := app.Run([]string{"bisync", localDir, "/sync"}); err != nil {
			t.Fatalf("initial bisync: %v (stderr=%s)", err, stderr.String())
		}

		// Edit doc.txt locally and arm concurrent remote edit injection.
		if err := os.WriteFile(docPath, localV2, 0o600); err != nil {
			t.Fatal(err)
		}
		injectOnce.Store(true)

		app2, stdout2, stderr2 := newTestApp(srv.URL, token, nil, baseNow.Add(time.Minute))
		app2.ConfigPath = cfgPath
		if err := app2.Run([]string{"bisync", localDir, "/sync", "--conflict", "keep-both", "--json"}); err != nil {
			t.Fatalf("bisync with 412 conflict failed: %v (stderr=%s)", err, stderr2.String())
		}

		var sum bisyncSummary
		if err := json.Unmarshal(stdout2.Bytes(), &sum); err != nil {
			t.Fatalf("unmarshal summary: %v (%s)", err, stdout2.String())
		}
		if sum.Conflicts != 1 {
			t.Fatalf("summary.Conflicts = %d, want 1 (actions=%+v)", sum.Conflicts, sum.Actions)
		}

		// Local canonical doc.txt has localV2 AND concurrent remote edit was preserved in doc.conflict-*.txt!
		gotLocal, _ := os.ReadFile(docPath)
		if !bytes.Equal(gotLocal, localV2) {
			t.Fatalf("local doc.txt = %q, want %q", gotLocal, localV2)
		}
		matches, _ := filepath.Glob(filepath.Join(localDir, "doc.conflict-*.txt"))
		if len(matches) != 1 {
			t.Fatalf("expected 1 preserved remote conflict file, got %v", matches)
		}
		gotConflict, _ := os.ReadFile(matches[0])
		if !bytes.Equal(gotConflict, remoteConcurrentV2) {
			t.Fatalf("conflict file = %q, want %q", gotConflict, remoteConcurrentV2)
		}
	})

	t.Run("overwrite upload 412 with --conflict=remote downloads concurrent remote edit", func(t *testing.T) {
		mock := newMockServer(token)
		localDir := t.TempDir()
		cfgPath := filepath.Join(t.TempDir(), "config.json")

		v1 := []byte("v1-data")
		localV2 := []byte("local-edit-loses")
		remoteV2 := []byte("remote-concurrent-wins")

		docPath := filepath.Join(localDir, "doc.txt")
		if err := os.WriteFile(docPath, v1, 0o600); err != nil {
			t.Fatal(err)
		}

		var injectOnce atomic.Bool
		srv := httptest.NewServer(newPreconditionEnforcingMock(mock, func(r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/api/files/upload" && injectOnce.Swap(false) {
				mock.mu.Lock()
				for i := range mock.files {
					if mock.files[i].OriginalName == "doc.txt" {
						mock.files[i].SHA256 = v213SHA256Hex(remoteV2)
						mock.files[i].Size = int64(len(remoteV2))
						mock.files[i].UpdatedAt = baseNow.Add(10 * time.Second)
						mock.contents[mock.files[i].ID] = append([]byte(nil), remoteV2...)
					}
				}
				mock.mu.Unlock()
			}
		}))
		defer srv.Close()

		app, _, _ := newTestApp(srv.URL, token, nil, baseNow)
		app.ConfigPath = cfgPath
		if err := app.Run([]string{"bisync", localDir, "/sync"}); err != nil {
			t.Fatalf("initial bisync: %v", err)
		}

		if err := os.WriteFile(docPath, localV2, 0o600); err != nil {
			t.Fatal(err)
		}
		injectOnce.Store(true)

		app2, stdout2, stderr2 := newTestApp(srv.URL, token, nil, baseNow.Add(time.Minute))
		app2.ConfigPath = cfgPath
		if err := app2.Run([]string{"bisync", localDir, "/sync", "--conflict", "remote", "--json"}); err != nil {
			t.Fatalf("bisync --conflict=remote failed: %v (stderr=%s)", err, stderr2.String())
		}
		var sum bisyncSummary
		if err := json.Unmarshal(stdout2.Bytes(), &sum); err != nil {
			t.Fatal(err)
		}
		if sum.Conflicts != 1 || sum.Downloaded != 1 {
			t.Fatalf("summary = %+v, want conflicts=1 downloaded=1", sum)
		}
		gotLocal, _ := os.ReadFile(docPath)
		if !bytes.Equal(gotLocal, remoteV2) {
			t.Fatalf("local doc.txt = %q, want %q", gotLocal, remoteV2)
		}
	})

	t.Run("brand-new upload If-None-Match 412 preserves concurrent remote creation", func(t *testing.T) {
		mock := newMockServer(token)
		localDir := t.TempDir()
		cfgPath := filepath.Join(t.TempDir(), "config.json")

		localNew := []byte("local-brand-new")
		remoteNew := []byte("remote-brand-new-concurrent")

		newPath := filepath.Join(localDir, "fresh.txt")
		if err := os.WriteFile(newPath, localNew, 0o600); err != nil {
			t.Fatal(err)
		}

		var injectOnce atomic.Bool
		injectOnce.Store(true)
		srv := httptest.NewServer(newPreconditionEnforcingMock(mock, func(r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/api/files/upload" && injectOnce.Swap(false) {
				mock.seedFile("concurrent-new-id", "/sync/", "fresh.txt", remoteNew, baseNow.Add(time.Second))
			}
		}))
		defer srv.Close()

		app, stdout, stderr := newTestApp(srv.URL, token, nil, baseNow)
		app.ConfigPath = cfgPath
		if err := app.Run([]string{"bisync", localDir, "/sync", "--conflict", "keep-both", "--json"}); err != nil {
			t.Fatalf("bisync new file 412 failed: %v (stderr=%s)", err, stderr.String())
		}
		var sum bisyncSummary
		if err := json.Unmarshal(stdout.Bytes(), &sum); err != nil {
			t.Fatal(err)
		}
		if sum.Conflicts != 1 {
			t.Fatalf("summary.Conflicts = %d, want 1", sum.Conflicts)
		}
		matches, _ := filepath.Glob(filepath.Join(localDir, "fresh.conflict-*.txt"))
		if len(matches) != 1 {
			t.Fatalf("expected 1 preserved conflict file for concurrent creation, got %v", matches)
		}
		gotConflict, _ := os.ReadFile(matches[0])
		if !bytes.Equal(gotConflict, remoteNew) {
			t.Fatalf("conflict file = %q, want %q", gotConflict, remoteNew)
		}
	})

	t.Run("remote delete If-Match 412 preserves concurrently modified remote file under keep-both", func(t *testing.T) {
		mock := newMockServer(token)
		localDir := t.TempDir()
		cfgPath := filepath.Join(t.TempDir(), "config.json")

		v1 := []byte("note-v1")
		remoteEdited := []byte("note-concurrently-edited-on-remote")

		notePath := filepath.Join(localDir, "note.txt")
		if err := os.WriteFile(notePath, v1, 0o600); err != nil {
			t.Fatal(err)
		}

		var injectDeleteRace atomic.Bool
		srv := httptest.NewServer(newPreconditionEnforcingMock(mock, func(r *http.Request) {
			if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/files/") && injectDeleteRace.Swap(false) {
				mock.mu.Lock()
				for i := range mock.files {
					if mock.files[i].OriginalName == "note.txt" {
						mock.files[i].SHA256 = v213SHA256Hex(remoteEdited)
						mock.files[i].Size = int64(len(remoteEdited))
						mock.files[i].UpdatedAt = baseNow.Add(15 * time.Second)
						mock.contents[mock.files[i].ID] = append([]byte(nil), remoteEdited...)
					}
				}
				mock.mu.Unlock()
			}
		}))
		defer srv.Close()

		app, _, _ := newTestApp(srv.URL, token, nil, baseNow)
		app.ConfigPath = cfgPath
		if err := app.Run([]string{"bisync", localDir, "/sync"}); err != nil {
			t.Fatalf("initial bisync: %v", err)
		}

		// Delete locally, then race with remote modification right before DELETE hits server.
		if err := os.Remove(notePath); err != nil {
			t.Fatal(err)
		}
		injectDeleteRace.Store(true)

		app2, stdout2, stderr2 := newTestApp(srv.URL, token, nil, baseNow.Add(time.Minute))
		app2.ConfigPath = cfgPath
		if err := app2.Run([]string{"bisync", localDir, "/sync", "--conflict", "keep-both", "--json"}); err != nil {
			t.Fatalf("bisync delete 412 failed: %v (stderr=%s)", err, stderr2.String())
		}
		var sum bisyncSummary
		if err := json.Unmarshal(stdout2.Bytes(), &sum); err != nil {
			t.Fatal(err)
		}
		if sum.Conflicts != 1 || sum.DeletedRemote != 0 || sum.Downloaded != 1 {
			t.Fatalf("summary = %+v, want conflicts=1 deleted_remote=0 downloaded=1", sum)
		}
		gotLocal, err := os.ReadFile(notePath)
		if err != nil {
			t.Fatalf("expected concurrent remote edit to be restored locally: %v", err)
		}
		if !bytes.Equal(gotLocal, remoteEdited) {
			t.Fatalf("restored local note.txt = %q, want %q", gotLocal, remoteEdited)
		}
	})
}

func TestV213_BisyncIncrementalStateOnMidSyncErrorAndCancel(t *testing.T) {
	const token = "0x40_pat_bisync_inc"
	baseNow := time.Date(2026, 12, 24, 17, 40, 0, 0, time.UTC)

	t.Run("mid-sync server error preserves already-completed uploads in state", func(t *testing.T) {
		mock := newMockServer(token)
		localDir := t.TempDir()
		cfgPath := filepath.Join(t.TempDir(), "config.json")

		for _, name := range []string{"a.txt", "b.txt", "c.txt", "d.txt"} {
			if err := os.WriteFile(filepath.Join(localDir, name), []byte("payload-"+name), 0o600); err != nil {
				t.Fatal(err)
			}
		}

		var uploadCount atomic.Int32
		var failThird atomic.Bool
		failThird.Store(true)

		baseHandler := mock.handler()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/api/files/upload" {
				n := uploadCount.Add(1)
				if n == 3 && failThird.Load() {
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = w.Write([]byte(`{"error":"simulated mid-sync server error"}`))
					return
				}
			}
			baseHandler.ServeHTTP(w, r)
		}))
		defer srv.Close()

		app, _, _ := newTestApp(srv.URL, token, nil, baseNow)
		app.ConfigPath = cfgPath
		if err := app.Run([]string{"bisync", localDir, "/sync"}); err == nil {
			t.Fatal("expected mid-sync error on 3rd file, got nil")
		}

		// Verify .0x40-bisync-state.json ALREADY persisted a.txt and b.txt!
		st, err := loadBisyncState(filepath.Join(localDir, BisyncStateFilename))
		if err != nil {
			t.Fatalf("loadBisyncState after mid-sync error: %v", err)
		}
		if _, ok := st.Files["a.txt"]; !ok {
			t.Fatalf("expected a.txt to be persisted incrementally, got %+v", st.Files)
		}
		if _, ok := st.Files["b.txt"]; !ok {
			t.Fatalf("expected b.txt to be persisted incrementally, got %+v", st.Files)
		}
		if _, ok := st.Files["c.txt"]; ok {
			t.Fatalf("failed file c.txt must NOT be persisted in state: %+v", st.Files)
		}

		// Server recovers: next bisync resumes cleanly, skipping a.txt and b.txt with 0 conflicts!
		failThird.Store(false)
		app2, stdout2, stderr2 := newTestApp(srv.URL, token, nil, baseNow.Add(time.Minute))
		app2.ConfigPath = cfgPath
		if err := app2.Run([]string{"bisync", localDir, "/sync", "--json"}); err != nil {
			t.Fatalf("resume bisync failed: %v (stderr=%s)", err, stderr2.String())
		}
		var sum bisyncSummary
		if err := json.Unmarshal(stdout2.Bytes(), &sum); err != nil {
			t.Fatal(err)
		}
		if sum.Uploaded != 2 || sum.Skipped != 2 || sum.Conflicts != 0 {
			t.Fatalf("resume summary = %+v, want uploaded=2 skipped=2 conflicts=0", sum)
		}
	})

	t.Run("mid-sync cancellation preserves completed progress AND untouched prevState baselines", func(t *testing.T) {
		mock := newMockServer(token)
		localDir := t.TempDir()
		cfgPath := filepath.Join(t.TempDir(), "config.json")

		// Establish baseline with z_keep.txt first.
		zData := []byte("baseline-file-must-survive-cancel")
		if err := os.WriteFile(filepath.Join(localDir, "z_keep.txt"), zData, 0o600); err != nil {
			t.Fatal(err)
		}

		var (
			uploads   atomic.Int32
			cancelCtx context.CancelFunc
			armCancel atomic.Bool
		)
		done := make(chan struct{})
		baseHandler := mock.handler()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/api/files/upload" && armCancel.Load() {
				if uploads.Add(1) == 3 && cancelCtx != nil {
					cancelCtx()
					select {
					case <-r.Context().Done():
					case <-done:
					}
					return
				}
			}
			baseHandler.ServeHTTP(w, r)
		}))
		defer func() {
			close(done)
			srv.Close()
		}()

		app1, _, _ := newTestApp(srv.URL, token, nil, baseNow)
		app1.ConfigPath = cfgPath
		if err := app1.Run([]string{"bisync", localDir, "/sync"}); err != nil {
			t.Fatalf("baseline bisync: %v", err)
		}

		// Add a.txt, b.txt, c.txt; cancel WatchCtx immediately after b.txt uploads.
		for _, name := range []string{"a.txt", "b.txt", "c.txt"} {
			if err := os.WriteFile(filepath.Join(localDir, name), []byte("new-"+name), 0o600); err != nil {
				t.Fatal(err)
			}
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		cancelCtx = cancel
		armCancel.Store(true)

		app2, _, _ := newTestApp(srv.URL, token, nil, baseNow.Add(time.Minute))
		app2.ConfigPath = cfgPath
		app2.WatchCtx = ctx
		err := app2.Run([]string{"bisync", localDir, "/sync"})
		if err == nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled on interrupted bisync, got: %v", err)
		}

		st, err := loadBisyncState(filepath.Join(localDir, BisyncStateFilename))
		if err != nil {
			t.Fatalf("loadBisyncState after cancel: %v", err)
		}
		for _, want := range []string{"a.txt", "b.txt", "z_keep.txt"} {
			if _, ok := st.Files[want]; !ok {
				t.Fatalf("expected %s to be preserved in state after mid-sync cancel, got %+v", want, st.Files)
			}
		}
		if _, ok := st.Files["c.txt"]; ok {
			t.Fatalf("unprocessed c.txt must not be in state yet: %+v", st.Files)
		}

		// Resume cleanly: only c.txt should upload!
		armCancel.Store(false)
		app3, stdout3, stderr3 := newTestApp(srv.URL, token, nil, baseNow.Add(2*time.Minute))
		app3.ConfigPath = cfgPath
		if err := app3.Run([]string{"bisync", localDir, "/sync", "--json"}); err != nil {
			t.Fatalf("resumed bisync failed: %v (stderr=%s)", err, stderr3.String())
		}
		var sum bisyncSummary
		if err := json.Unmarshal(stdout3.Bytes(), &sum); err != nil {
			t.Fatal(err)
		}
		if sum.Uploaded != 1 || sum.Skipped != 3 || sum.Conflicts != 0 {
			t.Fatalf("resumed summary = %+v, want uploaded=1 skipped=3 conflicts=0", sum)
		}
	})
}
