package crypto

import (
	"bytes"
	"testing"
)

func TestPQBytesAndInspectHeaderRoundTrip(t *testing.T) {
	priv, pub, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	defer priv.Zeroize()

	objectKey := "users/42/e2ee-test-object.enc"
	plaintext := []byte("0x40 Cloud v2.5.0 true browser WASM post-quantum E2EE payload!")

	ct, shaHex, err := EncryptPQBytes(pub.String(), objectKey, plaintext)
	if err != nil {
		t.Fatalf("EncryptPQBytes: %v", err)
	}

	inspected, err := InspectStreamHeader(bytes.NewReader(ct))
	if err != nil {
		t.Fatalf("InspectStreamHeader: %v", err)
	}
	if inspected.Header.Flags&FlagE2EE == 0 || inspected.Header.Flags&FlagExtHeader == 0 {
		t.Fatalf("expected FlagE2EE|FlagExtHeader, got flags=0x%x", inspected.Header.Flags)
	}
	if !inspected.HasHybridKEM {
		t.Fatalf("expected HasHybridKEM=true")
	}
	if inspected.RecipientFP != pub.Fingerprint() {
		t.Fatalf("fingerprint mismatch: got %q, want %q", inspected.RecipientFP, pub.Fingerprint())
	}
	expectedSize := EncryptedSizeWithExt(int64(inspected.Header.PlaintextSize), inspected.Header.ChunkSize, inspected.Header.ExtHeaderLen)
	if int64(len(ct)) != expectedSize {
		t.Fatalf("ciphertext size mismatch: got %d, want %d", len(ct), expectedSize)
	}

	dec, decSha, err := DecryptPQBytes(priv.String(), objectKey, ct)
	if err != nil {
		t.Fatalf("DecryptPQBytes: %v", err)
	}
	if !bytes.Equal(dec, plaintext) {
		t.Fatalf("plaintext mismatch")
	}
	if decSha != shaHex {
		t.Fatalf("sha256 mismatch: got %q, want %q", decSha, shaHex)
	}

	// Wrong objectKey must fail AEAD authentication.
	if _, _, err := DecryptPQBytes(priv.String(), "users/42/other.enc", ct); err == nil {
		t.Fatalf("expected auth failure on wrong objectKey")
	}
}

func TestZKBytesRoundTrip(t *testing.T) {
	objectKey := "users/7/zk/abc123.enc"
	plaintext := bytes.Repeat([]byte("zero-knowledge-fragment-key-"), 4096)

	ct, keyB64, shaHex, err := EncryptZKBytes(objectKey, plaintext)
	if err != nil {
		t.Fatalf("EncryptZKBytes: %v", err)
	}
	if keyB64 == "" {
		t.Fatalf("expected non-empty base64url key")
	}

	inspected, err := InspectStreamHeader(bytes.NewReader(ct))
	if err != nil {
		t.Fatalf("InspectStreamHeader: %v", err)
	}
	if int64(inspected.Header.PlaintextSize) != int64(len(plaintext)) {
		t.Fatalf("plaintext size header mismatch: got %d, want %d", inspected.Header.PlaintextSize, len(plaintext))
	}

	dec, decSha, err := DecryptZKBytes(keyB64, objectKey, ct)
	if err != nil {
		t.Fatalf("DecryptZKBytes: %v", err)
	}
	if !bytes.Equal(dec, plaintext) {
		t.Fatalf("ZK plaintext mismatch")
	}
	if decSha != shaHex {
		t.Fatalf("ZK sha256 mismatch")
	}

	// Wrong key must fail.
	if _, _, err := DecryptZKBytes("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", objectKey, ct); err == nil {
		t.Fatalf("expected auth failure with wrong ZK key")
	}
}
