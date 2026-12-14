package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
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

func TestInspectStreamHeader_StrictTLVValidation(t *testing.T) {
	makeBlobWithExt := func(entries []TLVEntry) []byte {
		ext, err := EncodeTLV(entries)
		if err != nil {
			t.Fatalf("EncodeTLV: %v", err)
		}
		var hdr [HeaderSize]byte
		copy(hdr[0:8], streamMagic[:])
		binary.BigEndian.PutUint16(hdr[8:10], StreamVersion)
		binary.BigEndian.PutUint32(hdr[10:14], DefaultChunkSize)
		binary.BigEndian.PutUint16(hdr[14:16], FlagE2EE|FlagExtHeader)
		binary.BigEndian.PutUint32(hdr[100:104], uint32(len(ext)))
		return append(hdr[:], ext...)
	}

	validKEM := make([]byte, HybridKEMCiphertextSize)
	validFP := []byte{1, 2, 3, 4, 5, 6, 7, 8}

	// Duplicate HybridKEM TLV must be rejected.
	dupKEM := makeBlobWithExt([]TLVEntry{
		{Type: TLVTypeHybridKEM, Value: validKEM},
		{Type: TLVTypeHybridKEM, Value: validKEM},
	})
	if _, err := InspectStreamHeader(bytes.NewReader(dupKEM)); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("expected ErrInvalidHeader for duplicate HybridKEM TLV, got %v", err)
	}

	// Duplicate RecipientFP TLV must be rejected.
	dupFP := makeBlobWithExt([]TLVEntry{
		{Type: TLVTypeHybridKEM, Value: validKEM},
		{Type: TLVTypeRecipientFP, Value: validFP},
		{Type: TLVTypeRecipientFP, Value: validFP},
	})
	if _, err := InspectStreamHeader(bytes.NewReader(dupFP)); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("expected ErrInvalidHeader for duplicate RecipientFP TLV, got %v", err)
	}

	// Non-8-byte RecipientFP TLV must be rejected.
	badFP := makeBlobWithExt([]TLVEntry{
		{Type: TLVTypeHybridKEM, Value: validKEM},
		{Type: TLVTypeRecipientFP, Value: []byte{1, 2, 3, 4}},
	})
	if _, err := InspectStreamHeader(bytes.NewReader(badFP)); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("expected ErrInvalidHeader for non-8-byte RecipientFP TLV, got %v", err)
	}
}

func TestDecryptPQAndZKBytes_RejectCompressedStreams(t *testing.T) {
	priv, pub, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	defer priv.Zeroize()

	// Build a valid FlagCompressed stream using encryptStreamInternal.
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	var compressedZK bytes.Buffer
	if _, _, err := encryptStreamInternal(key, 0, FlagCompressed, nil, "zk/compressed.enc", 5, bytes.NewReader([]byte("hello")), &compressedZK); err != nil {
		t.Fatalf("encryptStreamInternal(ZK compressed): %v", err)
	}
	keyB64 := base64.RawURLEncoding.EncodeToString(key)
	if _, _, err := DecryptZKBytes(keyB64, "zk/compressed.enc", compressedZK.Bytes()); !errors.Is(err, ErrUnsupportedFormat) {
		t.Fatalf("DecryptZKBytes(FlagCompressed): expected ErrUnsupportedFormat, got %v", err)
	}

	wrapKey, kemCT, err := EncapsulateHybrid(pub, PQStreamKEMContext)
	if err != nil {
		t.Fatalf("EncapsulateHybrid: %v", err)
	}
	defer clear(wrapKey)
	fp := pub.FingerprintBytes()
	extHeader, err := EncodeTLV([]TLVEntry{
		{Type: TLVTypeHybridKEM, Value: kemCT},
		{Type: TLVTypeRecipientFP, Value: fp[:]},
	})
	if err != nil {
		t.Fatalf("EncodeTLV: %v", err)
	}
	var compressedPQ bytes.Buffer
	if _, _, err := encryptStreamInternal(wrapKey, 0, FlagE2EE|FlagExtHeader|FlagCompressed, extHeader, "pq/compressed.enc", 5, bytes.NewReader([]byte("hello")), &compressedPQ); err != nil {
		t.Fatalf("encryptStreamInternal(PQ compressed): %v", err)
	}
	if _, _, err := DecryptPQBytes(priv.String(), "pq/compressed.enc", compressedPQ.Bytes()); !errors.Is(err, ErrUnsupportedFormat) {
		t.Fatalf("DecryptPQBytes(FlagCompressed): expected ErrUnsupportedFormat, got %v", err)
	}
}
