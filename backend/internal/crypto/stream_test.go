package crypto

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	mathrand "math/rand"
	"testing"
	"testing/iotest"
)

func mustRandomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		t.Fatalf("random bytes: %v", err)
	}
	return b
}

func sha256HexOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestEncryptDecryptStreamSizes(t *testing.T) {
	kek := mustRandomBytes(t, 32)
	objectKey := "users/42/550e8400-e29b-41d4-a716-446655440000.enc"

	sizes := []int{
		0,
		1,
		DefaultChunkSize - 1,
		DefaultChunkSize,
		DefaultChunkSize + 1,
		200 * 1024,
	}

	for _, sz := range sizes {
		plain := mustRandomBytes(t, sz)
		var encBuf bytes.Buffer

		encSize, gotSHA, err := EncryptStream(kek, objectKey, int64(sz), bytes.NewReader(plain), &encBuf)
		if err != nil {
			t.Fatalf("size=%d: EncryptStream failed: %v", sz, err)
		}

		wantEncSize := EncryptedSize(int64(sz), DefaultChunkSize)
		if encSize != wantEncSize {
			t.Fatalf("size=%d: encSize=%d, want %d", sz, encSize, wantEncSize)
		}
		if int64(encBuf.Len()) != wantEncSize {
			t.Fatalf("size=%d: written bytes=%d, want %d", sz, encBuf.Len(), wantEncSize)
		}
		if wantSHA := sha256HexOf(plain); gotSHA != wantSHA {
			t.Fatalf("size=%d: sha256=%s, want %s", sz, gotSHA, wantSHA)
		}

		// Verify header fields explicitly.
		hdr, dek, err := ReadHeader(kek, objectKey, encBuf.Bytes()[:HeaderSize])
		if err != nil {
			t.Fatalf("size=%d: ReadHeader failed: %v", sz, err)
		}
		if hdr.Version != StreamVersion {
			t.Fatalf("size=%d: header version=%d, want %d", sz, hdr.Version, StreamVersion)
		}
		if hdr.ChunkSize != DefaultChunkSize {
			t.Fatalf("size=%d: header chunkSize=%d, want %d", sz, hdr.ChunkSize, DefaultChunkSize)
		}
		if hdr.Flags != 0 {
			t.Fatalf("size=%d: header flags=%d, want 0", sz, hdr.Flags)
		}
		if hdr.PlaintextSize != uint64(sz) {
			t.Fatalf("size=%d: header plaintextSize=%d, want %d", sz, hdr.PlaintextSize, sz)
		}
		if len(dek) != 32 {
			t.Fatalf("size=%d: dek len=%d, want 32", sz, len(dek))
		}

		// Decrypt entire stream.
		var decBuf bytes.Buffer
		if err := DecryptStream(kek, objectKey, bytes.NewReader(encBuf.Bytes()), &decBuf); err != nil {
			t.Fatalf("size=%d: DecryptStream failed: %v", sz, err)
		}
		if !bytes.Equal(decBuf.Bytes(), plain) {
			t.Fatalf("size=%d: decrypted plaintext mismatch (got %d bytes, want %d)", sz, decBuf.Len(), len(plain))
		}
	}
}

func TestOneByteReaderStreaming(t *testing.T) {
	kek := mustRandomBytes(t, 32)
	objectKey := "users/7/short-reader.enc"
	plain := mustRandomBytes(t, DefaultChunkSize+1234)

	var encBuf bytes.Buffer
	encSize, gotSHA, err := EncryptStream(kek, objectKey, int64(len(plain)), iotest.OneByteReader(bytes.NewReader(plain)), &encBuf)
	if err != nil {
		t.Fatalf("EncryptStream with OneByteReader failed: %v", err)
	}
	if encSize != EncryptedSize(int64(len(plain)), DefaultChunkSize) {
		t.Fatalf("encSize=%d, want %d", encSize, EncryptedSize(int64(len(plain)), DefaultChunkSize))
	}
	if gotSHA != sha256HexOf(plain) {
		t.Fatalf("sha256 mismatch")
	}

	var decBuf bytes.Buffer
	if err := DecryptStream(kek, objectKey, iotest.OneByteReader(bytes.NewReader(encBuf.Bytes())), &decBuf); err != nil {
		t.Fatalf("DecryptStream with OneByteReader failed: %v", err)
	}
	if !bytes.Equal(decBuf.Bytes(), plain) {
		t.Fatalf("plaintext mismatch after OneByteReader decrypt")
	}

	// Also verify DecryptChunkRange with OneByteReader.
	hdr, dek, err := ReadHeader(kek, objectKey, encBuf.Bytes()[:HeaderSize])
	if err != nil {
		t.Fatalf("ReadHeader failed: %v", err)
	}
	start, end := int64(DefaultChunkSize-50), int64(DefaultChunkSize+100)
	cOff, cLen, sChunk, eChunk, skip := CipherRangeForPlainRange(hdr, start, end)
	var rangeOut bytes.Buffer
	sliceReader := iotest.OneByteReader(bytes.NewReader(encBuf.Bytes()[cOff : cOff+cLen]))
	if err := DecryptChunkRange(hdr, dek, objectKey, sChunk, eChunk, skip, end-start+1, sliceReader, &rangeOut); err != nil {
		t.Fatalf("DecryptChunkRange with OneByteReader failed: %v", err)
	}
	if !bytes.Equal(rangeOut.Bytes(), plain[start:end+1]) {
		t.Fatalf("range output mismatch")
	}
}

func TestRandomByteRanges(t *testing.T) {
	kek := mustRandomBytes(t, 32)
	objectKey := "users/99/range-test.enc"
	plain := mustRandomBytes(t, 200*1024+37)

	var encBuf bytes.Buffer
	if _, _, err := EncryptStream(kek, objectKey, int64(len(plain)), bytes.NewReader(plain), &encBuf); err != nil {
		t.Fatalf("EncryptStream failed: %v", err)
	}
	cipherBytes := encBuf.Bytes()

	hdr, dek, err := ReadHeader(kek, objectKey, cipherBytes[:HeaderSize])
	if err != nil {
		t.Fatalf("ReadHeader failed: %v", err)
	}

	// Deterministic edge ranges: start, middle, end, single byte, chunk boundary, cross-chunk, full file.
	ranges := [][2]int64{
		{0, 0},
		{0, 100},
		{0, DefaultChunkSize - 1},
		{0, DefaultChunkSize},
		{DefaultChunkSize - 1, DefaultChunkSize - 1},
		{DefaultChunkSize - 1, DefaultChunkSize},
		{DefaultChunkSize, DefaultChunkSize},
		{DefaultChunkSize, DefaultChunkSize*2 - 1},
		{DefaultChunkSize - 17, DefaultChunkSize*2 + 23},
		{int64(len(plain)) - 1, int64(len(plain)) - 1},
		{int64(len(plain)) - 500, int64(len(plain)) - 1},
		{0, int64(len(plain)) - 1},
	}

	// Add 50 pseudo-random ranges for broad coverage.
	rng := mathrand.New(mathrand.NewSource(42))
	for i := 0; i < 50; i++ {
		a := rng.Int63n(int64(len(plain)))
		b := rng.Int63n(int64(len(plain)))
		if a > b {
			a, b = b, a
		}
		ranges = append(ranges, [2]int64{a, b})
	}

	for _, r := range ranges {
		start, end := r[0], r[1]
		cOff, cLen, sChunk, eChunk, skip := CipherRangeForPlainRange(hdr, start, end)
		if cOff < HeaderSize || cOff+cLen > int64(len(cipherBytes)) {
			t.Fatalf("range [%d,%d]: invalid cipher slice [%d, %d) for total %d", start, end, cOff, cOff+cLen, len(cipherBytes))
		}

		var out bytes.Buffer
		err := DecryptChunkRange(hdr, dek, objectKey, sChunk, eChunk, skip, end-start+1, bytes.NewReader(cipherBytes[cOff:cOff+cLen]), &out)
		if err != nil {
			t.Fatalf("range [%d,%d]: DecryptChunkRange failed: %v", start, end, err)
		}
		if !bytes.Equal(out.Bytes(), plain[start:end+1]) {
			t.Fatalf("range [%d,%d]: decrypted mismatch (got %d bytes, want %d)", start, end, out.Len(), end-start+1)
		}
	}
}

func TestTamperingTruncationAndWrongCredentials(t *testing.T) {
	kek := mustRandomBytes(t, 32)
	wrongKEK := mustRandomBytes(t, 32)
	objectKey := "users/1/secret.enc"
	wrongKey := "users/2/secret.enc"
	plain := mustRandomBytes(t, DefaultChunkSize+500)

	var encBuf bytes.Buffer
	if _, _, err := EncryptStream(kek, objectKey, int64(len(plain)), bytes.NewReader(plain), &encBuf); err != nil {
		t.Fatalf("EncryptStream failed: %v", err)
	}
	cipherBytes := encBuf.Bytes()

	t.Run("wrong KEK", func(t *testing.T) {
		var out bytes.Buffer
		if err := DecryptStream(wrongKEK, objectKey, bytes.NewReader(cipherBytes), &out); err == nil {
			t.Fatal("expected error with wrong KEK")
		}
	})

	t.Run("wrong objectKey", func(t *testing.T) {
		var out bytes.Buffer
		if err := DecryptStream(kek, wrongKey, bytes.NewReader(cipherBytes), &out); err == nil {
			t.Fatal("expected error with wrong objectKey")
		}
	})

	t.Run("wrong objectKey in DecryptChunkRange with valid DEK", func(t *testing.T) {
		hdr, dek, err := ReadHeader(kek, objectKey, cipherBytes[:HeaderSize])
		if err != nil {
			t.Fatalf("ReadHeader failed: %v", err)
		}
		cOff, cLen, sChunk, eChunk, skip := CipherRangeForPlainRange(hdr, 0, 100)
		var out bytes.Buffer
		if err := DecryptChunkRange(hdr, dek, wrongKey, sChunk, eChunk, skip, 101, bytes.NewReader(cipherBytes[cOff:cOff+cLen]), &out); err == nil {
			t.Fatal("expected error when chunk AAD objectKey differs")
		}
	})

	t.Run("tampered ciphertext payload", func(t *testing.T) {
		tampered := append([]byte(nil), cipherBytes...)
		tampered[HeaderSize+10] ^= 0x01
		var out bytes.Buffer
		if err := DecryptStream(kek, objectKey, bytes.NewReader(tampered), &out); err == nil {
			t.Fatal("expected error on tampered ciphertext byte")
		}
	})

	t.Run("tampered header wrapped DEK", func(t *testing.T) {
		tampered := append([]byte(nil), cipherBytes...)
		tampered[40] ^= 0x80
		var out bytes.Buffer
		if err := DecryptStream(kek, objectKey, bytes.NewReader(tampered), &out); err == nil {
			t.Fatal("expected error on tampered wrapped DEK")
		}
	})

	t.Run("tampered magic", func(t *testing.T) {
		tampered := append([]byte(nil), cipherBytes...)
		tampered[0] = 'X'
		if _, _, err := ReadHeader(kek, objectKey, tampered[:HeaderSize]); err == nil {
			t.Fatal("expected error on bad magic")
		}
	})

	t.Run("truncated header", func(t *testing.T) {
		var out bytes.Buffer
		if err := DecryptStream(kek, objectKey, bytes.NewReader(cipherBytes[:64]), &out); err == nil {
			t.Fatal("expected error on truncated header")
		}
	})

	t.Run("truncated stream", func(t *testing.T) {
		var out bytes.Buffer
		if err := DecryptStream(kek, objectKey, bytes.NewReader(cipherBytes[:len(cipherBytes)-1]), &out); err == nil {
			t.Fatal("expected error on truncated ciphertext")
		}
	})

	t.Run("truncated at chunk boundary", func(t *testing.T) {
		var out bytes.Buffer
		firstChunkEnd := HeaderSize + DefaultChunkSize + GCMTagSize
		if err := DecryptStream(kek, objectKey, bytes.NewReader(cipherBytes[:firstChunkEnd]), &out); err == nil {
			t.Fatal("expected error when final chunk is missing")
		}
	})

	t.Run("trailing bytes", func(t *testing.T) {
		withTrailing := append(append([]byte(nil), cipherBytes...), 0x00)
		var out bytes.Buffer
		if err := DecryptStream(kek, objectKey, bytes.NewReader(withTrailing), &out); err == nil {
			t.Fatal("expected error on trailing bytes")
		}
	})

	t.Run("trailing bytes on 0-byte file", func(t *testing.T) {
		var emptyEnc bytes.Buffer
		if _, _, err := EncryptStream(kek, objectKey, 0, bytes.NewReader(nil), &emptyEnc); err != nil {
			t.Fatalf("EncryptStream(0) failed: %v", err)
		}
		withTrailing := append(append([]byte(nil), emptyEnc.Bytes()...), 0x42)
		var out bytes.Buffer
		if err := DecryptStream(kek, objectKey, bytes.NewReader(withTrailing), &out); err == nil {
			t.Fatal("expected error on trailing bytes after 0-byte stream")
		}
	})

	t.Run("EncryptStream size mismatch shorter source", func(t *testing.T) {
		var buf bytes.Buffer
		if _, _, err := EncryptStream(kek, objectKey, 100, bytes.NewReader(make([]byte, 50)), &buf); err == nil {
			t.Fatal("expected error when source is shorter than plaintextSize")
		}
	})

	t.Run("EncryptStream size mismatch longer source", func(t *testing.T) {
		var buf bytes.Buffer
		if _, _, err := EncryptStream(kek, objectKey, 50, bytes.NewReader(make([]byte, 100)), &buf); err == nil {
			t.Fatal("expected error when source is longer than plaintextSize")
		}
	})
}

func TestEncryptDecryptBytes(t *testing.T) {
	kek := mustRandomBytes(t, 32)
	wrongKEK := mustRandomBytes(t, 32)
	aad := "totp:user:42"

	for _, secret := range [][]byte{
		[]byte("JBSWY3DPEHPK3PXP"),
		[]byte(""),
		mustRandomBytes(t, 128),
	} {
		enc1, err := EncryptBytes(kek, aad, secret)
		if err != nil {
			t.Fatalf("EncryptBytes failed: %v", err)
		}
		enc2, err := EncryptBytes(kek, aad, secret)
		if err != nil {
			t.Fatalf("EncryptBytes second call failed: %v", err)
		}
		if enc1 == enc2 {
			t.Fatal("expected distinct ciphertexts due to random nonce")
		}

		dec, err := DecryptBytes(kek, aad, enc1)
		if err != nil {
			t.Fatalf("DecryptBytes failed: %v", err)
		}
		if !bytes.Equal(dec, secret) {
			t.Fatalf("roundtrip mismatch: got %q, want %q", dec, secret)
		}

		if _, err := DecryptBytes(wrongKEK, aad, enc1); err == nil {
			t.Fatal("expected error with wrong KEK")
		}
		if _, err := DecryptBytes(kek, "totp:user:99", enc1); err == nil {
			t.Fatal("expected error with wrong AAD")
		}
	}

	if _, err := DecryptBytes(kek, aad, "not-valid-base64!!!"); err == nil {
		t.Fatal("expected error on invalid base64")
	}
	if _, err := DecryptBytes(kek, aad, base64.StdEncoding.EncodeToString([]byte("short"))); err == nil {
		t.Fatal("expected error on too-short ciphertext")
	}
}

func TestParseKey(t *testing.T) {
	rawKey := mustRandomBytes(t, 32)

	if got, err := ParseKey(hex.EncodeToString(rawKey)); err != nil || !bytes.Equal(got, rawKey) {
		t.Fatalf("hex ParseKey failed: err=%v", err)
	}
	if got, err := ParseKey(base64.StdEncoding.EncodeToString(rawKey)); err != nil || !bytes.Equal(got, rawKey) {
		t.Fatalf("base64 ParseKey failed: err=%v", err)
	}
	if got, err := ParseKey(base64.RawStdEncoding.EncodeToString(rawKey)); err != nil || !bytes.Equal(got, rawKey) {
		t.Fatalf("raw base64 ParseKey failed: err=%v", err)
	}

	for _, bad := range []string{
		"",
		"12345678901234567890123456789012",
		"a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6",
		"0000000000000000000000000000000000000000000000000000000000000000",
		base64.StdEncoding.EncodeToString(make([]byte, 32)),
		"too-short",
	} {
		if _, err := ParseKey(bad); err == nil {
			t.Fatalf("expected ParseKey(%q) to fail", bad)
		}
	}
}
