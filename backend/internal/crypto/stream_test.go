package crypto

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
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

func TestHeaderMetadataTampering(t *testing.T) {
	kek := mustRandomBytes(t, 32)
	objectKey := "users/77/header-auth.enc"

	cases := []struct {
		name string
		size int
	}{
		{name: "zero-byte file", size: 0},
		{name: "multi-chunk file", size: DefaultChunkSize + 321},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plain := mustRandomBytes(t, tc.size)
			var encBuf bytes.Buffer
			if _, _, err := EncryptStream(kek, objectKey, int64(len(plain)), bytes.NewReader(plain), &encBuf); err != nil {
				t.Fatalf("EncryptStream: %v", err)
			}
			orig := encBuf.Bytes()

			mutations := []struct {
				field  string
				mutate func([]byte)
			}{
				{
					field: "ChunkSize",
					mutate: func(b []byte) {
						binary.BigEndian.PutUint32(b[10:14], DefaultChunkSize/2)
					},
				},
				{
					field: "Flags (FlagE2EE)",
					mutate: func(b []byte) {
						binary.BigEndian.PutUint16(b[14:16], FlagE2EE)
					},
				},
				{
					field: "Flags (FlagExtHeader without len)",
					mutate: func(b []byte) {
						binary.BigEndian.PutUint16(b[14:16], FlagExtHeader)
					},
				},
				{
					field: "Flags (unknown bit)",
					mutate: func(b []byte) {
						binary.BigEndian.PutUint16(b[14:16], 1<<4)
					},
				},
				{
					field: "BaseNonce",
					mutate: func(b []byte) {
						b[76] ^= 0x01
					},
				},
				{
					field: "PlaintextSize",
					mutate: func(b []byte) {
						cur := binary.BigEndian.Uint64(b[88:96])
						binary.BigEndian.PutUint64(b[88:96], cur+1)
					},
				},
				{
					field: "KEKID",
					mutate: func(b []byte) {
						binary.BigEndian.PutUint32(b[96:100], 1)
					},
				},
				{
					field: "ExtHeaderLen (without flag)",
					mutate: func(b []byte) {
						binary.BigEndian.PutUint32(b[100:104], 16)
					},
				},
				{
					field: "ExtHeaderLen + FlagExtHeader together",
					mutate: func(b []byte) {
						binary.BigEndian.PutUint16(b[14:16], FlagExtHeader)
						binary.BigEndian.PutUint32(b[100:104], 16)
					},
				},
				{
					field: "ExtHeaderLen exceeds MaxExtHeaderSize",
					mutate: func(b []byte) {
						binary.BigEndian.PutUint16(b[14:16], FlagExtHeader)
						binary.BigEndian.PutUint32(b[100:104], MaxExtHeaderSize+1)
					},
				},
				{
					field: "Reserved byte",
					mutate: func(b []byte) {
						b[104] ^= 0x01
					},
				},
			}

			for _, m := range mutations {
				t.Run(m.field, func(t *testing.T) {
					tampered := append([]byte(nil), orig...)
					m.mutate(tampered)

					if _, _, err := ReadHeader(kek, objectKey, tampered[:HeaderSize]); err == nil {
						t.Fatalf("ReadHeader succeeded despite tampered %s", m.field)
					}

					var out bytes.Buffer
					if err := DecryptStream(kek, objectKey, bytes.NewReader(tampered), &out); err == nil {
						t.Fatalf("DecryptStream succeeded despite tampered %s", m.field)
					}
				})
			}
		})
	}
}

// buildTestStreamWithExt builds a valid 0X40V2 encrypted stream carrying an extended TLV header
// (e.g. a future ML-KEM-1024 hybrid encapsulation block) to test forward compatibility.
func buildTestStreamWithExt(t *testing.T, kek []byte, objectKey string, kekID uint32, flags uint16, extHeader []byte, plain []byte) []byte {
	t.Helper()

	kekGCM, err := newAESGCM(kek)
	if err != nil {
		t.Fatalf("newAESGCM(kek): %v", err)
	}
	dek := mustRandomBytes(t, keySize)
	var headerNonce, baseNonce [nonceSize]byte
	copy(headerNonce[:], mustRandomBytes(t, nonceSize))
	copy(baseNonce[:], mustRandomBytes(t, nonceSize))

	extLen := uint32(len(extHeader))
	var extHash []byte
	if extLen > 0 {
		flags |= FlagExtHeader
		sum := sha256.Sum256(extHeader)
		extHash = sum[:]
	}

	aad := buildHeaderAAD(objectKey, StreamVersion, DefaultChunkSize, flags, baseNonce, uint64(len(plain)), kekID, extLen, extHash)
	wrappedDEK := kekGCM.Seal(nil, headerNonce[:], dek, aad)

	var hdr [HeaderSize]byte
	copy(hdr[0:8], streamMagic[:])
	binary.BigEndian.PutUint16(hdr[8:10], StreamVersion)
	binary.BigEndian.PutUint32(hdr[10:14], DefaultChunkSize)
	binary.BigEndian.PutUint16(hdr[14:16], flags)
	copy(hdr[16:28], headerNonce[:])
	copy(hdr[28:76], wrappedDEK)
	copy(hdr[76:88], baseNonce[:])
	binary.BigEndian.PutUint64(hdr[88:96], uint64(len(plain)))
	binary.BigEndian.PutUint32(hdr[96:100], kekID)
	binary.BigEndian.PutUint32(hdr[100:104], extLen)

	var out bytes.Buffer
	out.Write(hdr[:])
	out.Write(extHeader)

	if len(plain) > 0 {
		dekGCM, err := newAESGCM(dek)
		if err != nil {
			t.Fatalf("newAESGCM(dek): %v", err)
		}
		var chunkIdx uint64
		for off := 0; off < len(plain); off += DefaultChunkSize {
			end := off + DefaultChunkSize
			if end > len(plain) {
				end = len(plain)
			}
			isFinal := end == len(plain)
			nonce := deriveChunkNonce(baseNonce, chunkIdx)
			chunkAAD := buildChunkAAD(StreamVersion, chunkIdx, isFinal, objectKey)
			out.Write(dekGCM.Seal(nil, nonce[:], plain[off:end], chunkAAD))
			chunkIdx++
		}
	}

	return out.Bytes()
}

func TestExtHeaderRoundtripAndRange(t *testing.T) {
	kek := mustRandomBytes(t, 32)
	objectKey := "users/12/pqc-hybrid.enc"
	// Simulated ML-KEM-1024 TLV extended header (1568 bytes payload + 4 bytes TLV framing)
	extHeader := mustRandomBytes(t, 1572)
	plain := mustRandomBytes(t, DefaultChunkSize*2+1234)
	const kekID uint32 = 42

	streamBytes := buildTestStreamWithExt(t, kek, objectKey, kekID, FlagExtHeader, extHeader, plain)

	wantEncSize := EncryptedSizeWithExt(int64(len(plain)), DefaultChunkSize, uint32(len(extHeader)))
	if int64(len(streamBytes)) != wantEncSize {
		t.Fatalf("stream size=%d, want EncryptedSizeWithExt=%d", len(streamBytes), wantEncSize)
	}

	// ReadHeader (without ext bytes) must reject ExtHeaderLen > 0.
	if _, _, err := ReadHeader(kek, objectKey, streamBytes[:HeaderSize]); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("expected ErrInvalidHeader from ReadHeader when ExtHeaderLen > 0, got %v", err)
	}

	// ReadHeaderWithExt must succeed and parse KEKID and ExtHeaderLen.
	hdr, dek, err := ReadHeaderWithExt(kek, objectKey, streamBytes[:HeaderSize], extHeader)
	if err != nil {
		t.Fatalf("ReadHeaderWithExt failed: %v", err)
	}
	if hdr.KEKID != kekID {
		t.Fatalf("KEKID=%d, want %d", hdr.KEKID, kekID)
	}
	if hdr.ExtHeaderLen != uint32(len(extHeader)) {
		t.Fatalf("ExtHeaderLen=%d, want %d", hdr.ExtHeaderLen, len(extHeader))
	}
	if hdr.Flags&FlagExtHeader == 0 {
		t.Fatalf("expected FlagExtHeader to be set")
	}

	// Tampered ext header bytes must fail ReadHeaderWithExt and DecryptStream.
	badExt := append([]byte(nil), extHeader...)
	badExt[100] ^= 0xFF
	if _, _, err := ReadHeaderWithExt(kek, objectKey, streamBytes[:HeaderSize], badExt); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed on tampered extHeader in ReadHeaderWithExt, got %v", err)
	}

	badStream := append([]byte(nil), streamBytes...)
	badStream[HeaderSize+100] ^= 0xFF
	var badOut bytes.Buffer
	if err := DecryptStream(kek, objectKey, bytes.NewReader(badStream), &badOut); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed on tampered extHeader in DecryptStream, got %v", err)
	}

	// Full DecryptStream must succeed with extended header.
	var decBuf bytes.Buffer
	if err := DecryptStream(kek, objectKey, bytes.NewReader(streamBytes), &decBuf); err != nil {
		t.Fatalf("DecryptStream with extHeader failed: %v", err)
	}
	if !bytes.Equal(decBuf.Bytes(), plain) {
		t.Fatalf("DecryptStream with extHeader plaintext mismatch")
	}

	// CipherRangeForPlainRange must offset past HeaderSize + ExtHeaderLen and decrypt exact range.
	start, end := int64(DefaultChunkSize-100), int64(DefaultChunkSize+500)
	cOff, cLen, sChunk, eChunk, skip := CipherRangeForPlainRange(hdr, start, end)
	expectedFirstChunkOff := int64(HeaderSize) + int64(len(extHeader))
	if cOff != expectedFirstChunkOff {
		t.Fatalf("cOff=%d, want %d (HeaderSize + ExtHeaderLen)", cOff, expectedFirstChunkOff)
	}

	var rangeBuf bytes.Buffer
	if err := DecryptChunkRange(hdr, dek, objectKey, sChunk, eChunk, skip, end-start+1, bytes.NewReader(streamBytes[cOff:cOff+cLen]), &rangeBuf); err != nil {
		t.Fatalf("DecryptChunkRange with extHeader failed: %v", err)
	}
	if !bytes.Equal(rangeBuf.Bytes(), plain[start:end+1]) {
		t.Fatalf("DecryptChunkRange output mismatch with extHeader")
	}

	// Also test chunk > 0 offset.
	start2, end2 := int64(DefaultChunkSize*2+10), int64(len(plain)-1)
	cOff2, cLen2, sChunk2, eChunk2, skip2 := CipherRangeForPlainRange(hdr, start2, end2)
	wantOff2 := int64(HeaderSize) + int64(len(extHeader)) + 2*(int64(DefaultChunkSize)+GCMTagSize)
	if cOff2 != wantOff2 {
		t.Fatalf("cOff2=%d, want %d", cOff2, wantOff2)
	}
	var rangeBuf2 bytes.Buffer
	if err := DecryptChunkRange(hdr, dek, objectKey, sChunk2, eChunk2, skip2, end2-start2+1, bytes.NewReader(streamBytes[cOff2:cOff2+cLen2]), &rangeBuf2); err != nil {
		t.Fatalf("DecryptChunkRange tail chunk failed: %v", err)
	}
	if !bytes.Equal(rangeBuf2.Bytes(), plain[start2:end2+1]) {
		t.Fatalf("DecryptChunkRange tail chunk mismatch")
	}
}

func TestDeriveSubkey(t *testing.T) {
	masterKey := mustRandomBytes(t, 32)
	otherMaster := mustRandomBytes(t, 32)

	purposes := []string{
		PurposeFileKEK,
		PurposeTOTPSecret,
		PurposeBackupPepper,
		PurposePATPepper,
		PurposeKEKWrap,
		PurposeAuditChain,
		PurposeSettingsSecret,
		PurposeOIDCState,
		PurposePasskeyDummyID,
	}

	derived := make(map[string][]byte, len(purposes))
	for _, p := range purposes {
		k1, err := DeriveSubkey(masterKey, p)
		if err != nil {
			t.Fatalf("DeriveSubkey(%q) failed: %v", p, err)
		}
		if len(k1) != 32 {
			t.Fatalf("DeriveSubkey(%q) len=%d, want 32", p, len(k1))
		}
		if bytes.Equal(k1, masterKey) {
			t.Fatalf("DeriveSubkey(%q) must not equal masterKey", p)
		}

		// Must be deterministic.
		k2, err := DeriveSubkey(masterKey, p)
		if err != nil {
			t.Fatalf("DeriveSubkey(%q) second call failed: %v", p, err)
		}
		if !bytes.Equal(k1, k2) {
			t.Fatalf("DeriveSubkey(%q) is not deterministic", p)
		}

		// Different master key must produce a different subkey.
		kOther, err := DeriveSubkey(otherMaster, p)
		if err != nil {
			t.Fatalf("DeriveSubkey(other, %q) failed: %v", p, err)
		}
		if bytes.Equal(k1, kOther) {
			t.Fatalf("DeriveSubkey(%q) produced identical keys for different masters", p)
		}

		// Distinct across all purposes.
		for prevPurpose, prevKey := range derived {
			if bytes.Equal(k1, prevKey) {
				t.Fatalf("DeriveSubkey(%q) collided with DeriveSubkey(%q)", p, prevPurpose)
			}
		}
		derived[p] = k1
	}

	// Reject invalid master key lengths.
	for _, badKey := range [][]byte{nil, {}, make([]byte, 16), make([]byte, 31), make([]byte, 33)} {
		if _, err := DeriveSubkey(badKey, PurposeFileKEK); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("DeriveSubkey(len=%d): expected ErrInvalidKey, got %v", len(badKey), err)
		}
	}

	// Reject empty/blank purpose.
	for _, badPurpose := range []string{"", "   ", "\t\n"} {
		if _, err := DeriveSubkey(masterKey, badPurpose); !errors.Is(err, ErrInvalidPurpose) {
			t.Fatalf("DeriveSubkey(purpose=%q): expected ErrInvalidPurpose, got %v", badPurpose, err)
		}
	}
}

func TestTLVEncodeParse(t *testing.T) {
	// Empty slice round-trip.
	emptyEncoded, err := EncodeTLV(nil)
	if err != nil {
		t.Fatalf("EncodeTLV(nil) failed: %v", err)
	}
	if len(emptyEncoded) != 0 {
		t.Fatalf("expected empty encoded TLV, got %d bytes", len(emptyEncoded))
	}
	emptyParsed, err := ParseTLV(emptyEncoded)
	if err != nil || len(emptyParsed) != 0 {
		t.Fatalf("ParseTLV(empty) failed: entries=%v err=%v", emptyParsed, err)
	}

	// Multiple entries round-trip.
	want := []TLVEntry{
		{Type: TLVTypeHybridKEM, Value: mustRandomBytes(t, HybridKEMCiphertextSize)},
		{Type: TLVTypeRecipientFP, Value: mustRandomBytes(t, 8)},
		{Type: 0x1234, Value: []byte{}},
	}
	encoded, err := EncodeTLV(want)
	if err != nil {
		t.Fatalf("EncodeTLV failed: %v", err)
	}
	if len(encoded) != (4+HybridKEMCiphertextSize)+(4+8)+(4+0) {
		t.Fatalf("encoded len=%d, unexpected", len(encoded))
	}

	got, err := ParseTLV(encoded)
	if err != nil {
		t.Fatalf("ParseTLV failed: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("parsed count=%d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].Type != want[i].Type || !bytes.Equal(got[i].Value, want[i].Value) {
			t.Fatalf("entry %d mismatch", i)
		}
	}

	// Strict bounds checks: truncated header, truncated value, trailing garbage.
	for _, bad := range [][]byte{
		{0x00},
		{0x00, 0x01},
		{0x00, 0x01, 0x00},
		{0x00, 0x01, 0x00, 0x05, 0xAA, 0xBB}, // declares 5 bytes, only 2 present
		append(append([]byte(nil), encoded...), 0xFF),          // 1 trailing byte
		append(append([]byte(nil), encoded...), 0x00, 0x01, 0), // 3 trailing bytes
	} {
		if _, err := ParseTLV(bad); !errors.Is(err, ErrInvalidHeader) {
			t.Fatalf("ParseTLV(%x): expected ErrInvalidHeader, got %v", bad, err)
		}
	}

	// Oversized value / total length rejected.
	if _, err := EncodeTLV([]TLVEntry{{Type: 1, Value: make([]byte, 65536)}}); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("expected ErrInvalidHeader for value > uint16 max, got %v", err)
	}
	if _, err := EncodeTLV([]TLVEntry{
		{Type: 1, Value: make([]byte, 40000)},
		{Type: 2, Value: make([]byte, 30000)},
	}); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("expected ErrInvalidHeader when total exceeds MaxExtHeaderSize, got %v", err)
	}
}

func TestMultiKEKEpochsAndKeyRingStreams(t *testing.T) {
	k0 := mustRandomBytes(t, 32)
	k1 := mustRandomBytes(t, 32)
	k2 := mustRandomBytes(t, 32)

	kr, err := NewKeyRing(0, k0)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	type epochStream struct {
		kekID     uint32
		objectKey string
		plain     []byte
		cipher    []byte
	}

	var streams []epochStream

	// Epoch 0 via EncryptStreamWithKEK.
	plain0 := mustRandomBytes(t, DefaultChunkSize+777)
	var buf0 bytes.Buffer
	if _, _, err := EncryptStreamWithKEK(k0, 0, "users/1/epoch0.enc", int64(len(plain0)), bytes.NewReader(plain0), &buf0); err != nil {
		t.Fatalf("EncryptStreamWithKEK(0): %v", err)
	}
	streams = append(streams, epochStream{kekID: 0, objectKey: "users/1/epoch0.enc", plain: plain0, cipher: buf0.Bytes()})

	// Rotate to KEK 1 and encrypt via EncryptStreamWithKeyRing.
	if err := kr.Add(1, k1, true); err != nil {
		t.Fatalf("kr.Add(1): %v", err)
	}
	plain1 := mustRandomBytes(t, DefaultChunkSize*2+13)
	var buf1 bytes.Buffer
	if _, _, err := EncryptStreamWithKeyRing(kr, "users/1/epoch1.enc", int64(len(plain1)), bytes.NewReader(plain1), &buf1); err != nil {
		t.Fatalf("EncryptStreamWithKeyRing(1): %v", err)
	}
	streams = append(streams, epochStream{kekID: 1, objectKey: "users/1/epoch1.enc", plain: plain1, cipher: buf1.Bytes()})

	// Rotate to KEK 2 and encrypt via EncryptStreamWithKEK.
	if err := kr.Add(2, k2, true); err != nil {
		t.Fatalf("kr.Add(2): %v", err)
	}
	plain2 := mustRandomBytes(t, 4096)
	var buf2 bytes.Buffer
	if _, _, err := EncryptStreamWithKEK(k2, 2, "users/1/epoch2.enc", int64(len(plain2)), bytes.NewReader(plain2), &buf2); err != nil {
		t.Fatalf("EncryptStreamWithKEK(2): %v", err)
	}
	streams = append(streams, epochStream{kekID: 2, objectKey: "users/1/epoch2.enc", plain: plain2, cipher: buf2.Bytes()})

	// All epochs (0, 1, 2) must inspect, full-decrypt, and range-decrypt seamlessly via KeyRing.
	for _, s := range streams {
		meta, err := ParseHeaderMetadata(s.cipher[:HeaderSize])
		if err != nil {
			t.Fatalf("epoch %d: ParseHeaderMetadata failed: %v", s.kekID, err)
		}
		if meta.KEKID != s.kekID {
			t.Fatalf("epoch %d: meta.KEKID=%d, want %d", s.kekID, meta.KEKID, s.kekID)
		}
		if meta.Flags != 0 {
			t.Fatalf("epoch %d: meta.Flags=0x%04x, want 0", s.kekID, meta.Flags)
		}

		var decBuf bytes.Buffer
		if err := DecryptStreamWithKeyRing(kr, s.objectKey, bytes.NewReader(s.cipher), &decBuf); err != nil {
			t.Fatalf("epoch %d: DecryptStreamWithKeyRing failed: %v", s.kekID, err)
		}
		if !bytes.Equal(decBuf.Bytes(), s.plain) {
			t.Fatalf("epoch %d: plaintext mismatch", s.kekID)
		}

		hdr, dek, err := ReadHeaderWithKeyRing(kr, s.objectKey, s.cipher[:HeaderSize], nil)
		if err != nil {
			t.Fatalf("epoch %d: ReadHeaderWithKeyRing failed: %v", s.kekID, err)
		}
		start := int64(17)
		end := int64(len(s.plain) - 19)
		cOff, cLen, sChunk, eChunk, skip := CipherRangeForPlainRange(hdr, start, end)
		var rangeOut bytes.Buffer
		if err := DecryptChunkRange(hdr, dek, s.objectKey, sChunk, eChunk, skip, end-start+1, bytes.NewReader(s.cipher[cOff:cOff+cLen]), &rangeOut); err != nil {
			t.Fatalf("epoch %d: DecryptChunkRange failed: %v", s.kekID, err)
		}
		if !bytes.Equal(rangeOut.Bytes(), s.plain[start:end+1]) {
			t.Fatalf("epoch %d: range plaintext mismatch", s.kekID)
		}
	}

	// Unknown KEKID returns ErrUnknownKEKID.
	krOnlyZero, err := NewKeyRing(0, k0)
	if err != nil {
		t.Fatalf("NewKeyRing(only 0): %v", err)
	}
	if _, _, err := ReadHeaderWithKeyRing(krOnlyZero, streams[2].objectKey, streams[2].cipher[:HeaderSize], nil); !errors.Is(err, ErrUnknownKEKID) {
		t.Fatalf("ReadHeaderWithKeyRing unknown KEKID: expected ErrUnknownKEKID, got %v", err)
	}
	var out bytes.Buffer
	if err := DecryptStreamWithKeyRing(krOnlyZero, streams[2].objectKey, bytes.NewReader(streams[2].cipher), &out); !errors.Is(err, ErrUnknownKEKID) {
		t.Fatalf("DecryptStreamWithKeyRing unknown KEKID: expected ErrUnknownKEKID, got %v", err)
	}

	// Tampering KEKID in header (pointing epoch 1 stream at valid KEK 2) must fail GCM AAD authentication.
	tampered := append([]byte(nil), streams[1].cipher...)
	binary.BigEndian.PutUint32(tampered[96:100], 2)
	if _, _, err := ReadHeaderWithKeyRing(kr, streams[1].objectKey, tampered[:HeaderSize], nil); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("tampered KEKID: expected ErrAuthFailed, got %v", err)
	}
}

func TestPQStreamEncryptDecryptAndRange(t *testing.T) {
	priv, pub, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	wrongPriv, _, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair(wrong): %v", err)
	}

	kek := mustRandomBytes(t, 32)
	kr, err := NewKeyRing(0, kek)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	objectKey := "users/42/pq-secret-document.enc"
	const expectedPQExtLen = (4 + HybridKEMCiphertextSize) + (4 + 8) // 1138 bytes

	sizes := []int{
		0,
		1,
		DefaultChunkSize - 1,
		DefaultChunkSize,
		DefaultChunkSize + 1,
		150 * 1024, // >128 KiB multi-chunk
	}

	for _, sz := range sizes {
		plain := mustRandomBytes(t, sz)
		var encBuf bytes.Buffer

		encSize, gotSHA, err := EncryptStreamPQ(pub, objectKey, int64(sz), bytes.NewReader(plain), &encBuf)
		if err != nil {
			t.Fatalf("size=%d: EncryptStreamPQ failed: %v", sz, err)
		}

		wantEncSize := EncryptedSizeWithExt(int64(sz), DefaultChunkSize, expectedPQExtLen)
		if encSize != wantEncSize {
			t.Fatalf("size=%d: encSize=%d, want %d", sz, encSize, wantEncSize)
		}
		if int64(encBuf.Len()) != wantEncSize {
			t.Fatalf("size=%d: written=%d, want %d", sz, encBuf.Len(), wantEncSize)
		}
		if gotSHA != sha256HexOf(plain) {
			t.Fatalf("size=%d: sha256 mismatch", sz)
		}

		cipherBytes := encBuf.Bytes()

		// Verify fixed header metadata.
		meta, err := ParseHeaderMetadata(cipherBytes[:HeaderSize])
		if err != nil {
			t.Fatalf("size=%d: ParseHeaderMetadata failed: %v", sz, err)
		}
		if meta.Flags != FlagE2EE|FlagExtHeader {
			t.Fatalf("size=%d: flags=0x%04x, want 0x%04x", sz, meta.Flags, FlagE2EE|FlagExtHeader)
		}
		if meta.KEKID != 0 {
			t.Fatalf("size=%d: KEKID=%d, want 0", sz, meta.KEKID)
		}
		if meta.ExtHeaderLen != expectedPQExtLen {
			t.Fatalf("size=%d: ExtHeaderLen=%d, want %d", sz, meta.ExtHeaderLen, expectedPQExtLen)
		}
		if meta.PlaintextSize != uint64(sz) {
			t.Fatalf("size=%d: PlaintextSize=%d, want %d", sz, meta.PlaintextSize, sz)
		}

		// Verify TLV contents.
		extBytes := cipherBytes[HeaderSize : HeaderSize+expectedPQExtLen]
		tlvs, err := ParseTLV(extBytes)
		if err != nil {
			t.Fatalf("size=%d: ParseTLV failed: %v", sz, err)
		}
		if len(tlvs) != 2 || tlvs[0].Type != TLVTypeHybridKEM || len(tlvs[0].Value) != HybridKEMCiphertextSize || tlvs[1].Type != TLVTypeRecipientFP || len(tlvs[1].Value) != 8 {
			t.Fatalf("size=%d: unexpected TLV structure: %+v", sz, tlvs)
		}
		wantFP := pub.FingerprintBytes()
		if !bytes.Equal(tlvs[1].Value, wantFP[:]) {
			t.Fatalf("size=%d: TLV recipient fingerprint mismatch", sz)
		}

		// Server KeyRing decryption must reject PQ E2EE streams with ErrE2EEFile.
		if _, _, err := ReadHeaderWithKeyRing(kr, objectKey, cipherBytes[:HeaderSize], extBytes); !errors.Is(err, ErrE2EEFile) {
			t.Fatalf("size=%d: ReadHeaderWithKeyRing expected ErrE2EEFile, got %v", sz, err)
		}
		var krOut bytes.Buffer
		if err := DecryptStreamWithKeyRing(kr, objectKey, bytes.NewReader(cipherBytes), &krOut); !errors.Is(err, ErrE2EEFile) {
			t.Fatalf("size=%d: DecryptStreamWithKeyRing expected ErrE2EEFile, got %v", sz, err)
		}

		// Full PQ decryption (including 1-byte streaming reader for larger file).
		var decBuf bytes.Buffer
		var reader io.Reader = bytes.NewReader(cipherBytes)
		if sz == DefaultChunkSize+1 {
			reader = iotest.OneByteReader(reader)
		}
		if err := DecryptStreamPQ(priv, objectKey, reader, &decBuf); err != nil {
			t.Fatalf("size=%d: DecryptStreamPQ failed: %v", sz, err)
		}
		if !bytes.Equal(decBuf.Bytes(), plain) {
			t.Fatalf("size=%d: DecryptStreamPQ plaintext mismatch", sz)
		}

		// Wrong PQ key must fail with ErrAuthFailed.
		var wrongOut bytes.Buffer
		if err := DecryptStreamPQ(wrongPriv, objectKey, bytes.NewReader(cipherBytes), &wrongOut); !errors.Is(err, ErrAuthFailed) {
			t.Fatalf("size=%d: DecryptStreamPQ(wrongPriv) expected ErrAuthFailed, got %v", sz, err)
		}
		if _, _, err := ReadHeaderPQ(wrongPriv, objectKey, cipherBytes[:HeaderSize], extBytes); !errors.Is(err, ErrAuthFailed) {
			t.Fatalf("size=%d: ReadHeaderPQ(wrongPriv) expected ErrAuthFailed, got %v", sz, err)
		}

		// Wrong objectKey must fail with ErrAuthFailed.
		if err := DecryptStreamPQ(priv, "users/99/wrong.enc", bytes.NewReader(cipherBytes), &wrongOut); !errors.Is(err, ErrAuthFailed) {
			t.Fatalf("size=%d: DecryptStreamPQ(wrong objectKey) expected ErrAuthFailed, got %v", sz, err)
		}

		// Range decryption on PQ stream via ReadHeaderPQ + CipherRangeForPlainRange + DecryptChunkRange.
		if sz > 0 {
			hdr, dek, err := ReadHeaderPQ(priv, objectKey, cipherBytes[:HeaderSize], extBytes)
			if err != nil {
				t.Fatalf("size=%d: ReadHeaderPQ failed: %v", sz, err)
			}

			testRanges := [][2]int64{
				{0, 0},
				{int64(sz) - 1, int64(sz) - 1},
				{0, int64(sz) - 1},
			}
			if sz > DefaultChunkSize+100 {
				testRanges = append(testRanges,
					[2]int64{DefaultChunkSize - 50, DefaultChunkSize + 50},
					[2]int64{DefaultChunkSize, int64(sz) - 1},
				)
			}

			for _, r := range testRanges {
				start, end := r[0], r[1]
				cOff, cLen, sChunk, eChunk, skip := CipherRangeForPlainRange(hdr, start, end)
				if cOff < int64(HeaderSize)+int64(expectedPQExtLen) || cOff+cLen > int64(len(cipherBytes)) {
					t.Fatalf("size=%d range [%d,%d]: bad cipher bounds [%d,%d)", sz, start, end, cOff, cOff+cLen)
				}
				var rangeOut bytes.Buffer
				if err := DecryptChunkRange(hdr, dek, objectKey, sChunk, eChunk, skip, end-start+1, bytes.NewReader(cipherBytes[cOff:cOff+cLen]), &rangeOut); err != nil {
					t.Fatalf("size=%d range [%d,%d]: DecryptChunkRange failed: %v", sz, start, end, err)
				}
				if !bytes.Equal(rangeOut.Bytes(), plain[start:end+1]) {
					t.Fatalf("size=%d range [%d,%d]: range output mismatch", sz, start, end)
				}
			}
		}
	}

	// Tampered KEM TLV & tampered fingerprint TLV & trailing byte checks.
	plain := mustRandomBytes(t, DefaultChunkSize+200)
	var encBuf bytes.Buffer
	if _, _, err := EncryptStreamPQ(pub, objectKey, int64(len(plain)), bytes.NewReader(plain), &encBuf); err != nil {
		t.Fatalf("EncryptStreamPQ: %v", err)
	}
	cipherBytes := encBuf.Bytes()

	t.Run("tampered KEM TLV byte", func(t *testing.T) {
		bad := append([]byte(nil), cipherBytes...)
		bad[HeaderSize+20] ^= 0x01
		var out bytes.Buffer
		if err := DecryptStreamPQ(priv, objectKey, bytes.NewReader(bad), &out); !errors.Is(err, ErrAuthFailed) {
			t.Fatalf("expected ErrAuthFailed, got %v", err)
		}
	})

	t.Run("tampered FP TLV byte", func(t *testing.T) {
		bad := append([]byte(nil), cipherBytes...)
		bad[HeaderSize+expectedPQExtLen-1] ^= 0x01
		var out bytes.Buffer
		if err := DecryptStreamPQ(priv, objectKey, bytes.NewReader(bad), &out); !errors.Is(err, ErrAuthFailed) {
			t.Fatalf("expected ErrAuthFailed, got %v", err)
		}
	})

	t.Run("trailing byte on PQ stream", func(t *testing.T) {
		bad := append(append([]byte(nil), cipherBytes...), 0x00)
		var out bytes.Buffer
		if err := DecryptStreamPQ(priv, objectKey, bytes.NewReader(bad), &out); !errors.Is(err, ErrTrailingData) {
			t.Fatalf("expected ErrTrailingData, got %v", err)
		}
	})

	t.Run("non-E2EE stream rejected by DecryptStreamPQ and ReadHeaderPQ", func(t *testing.T) {
		var stdBuf bytes.Buffer
		if _, _, err := EncryptStream(kek, objectKey, int64(len(plain)), bytes.NewReader(plain), &stdBuf); err != nil {
			t.Fatalf("EncryptStream: %v", err)
		}
		if _, _, err := ReadHeaderPQ(priv, objectKey, stdBuf.Bytes()[:HeaderSize], nil); !errors.Is(err, ErrUnsupportedFormat) {
			t.Fatalf("ReadHeaderPQ on standard stream: expected ErrUnsupportedFormat, got %v", err)
		}
		var out bytes.Buffer
		if err := DecryptStreamPQ(priv, objectKey, bytes.NewReader(stdBuf.Bytes()), &out); !errors.Is(err, ErrUnsupportedFormat) {
			t.Fatalf("DecryptStreamPQ on standard stream: expected ErrUnsupportedFormat, got %v", err)
		}
	})

	t.Run("PQ stream without optional RecipientFP TLV still decrypts and rejects wrong key", func(t *testing.T) {
		wrapKey, kemCT, err := EncapsulateHybrid(pub, PQStreamKEMContext)
		if err != nil {
			t.Fatalf("EncapsulateHybrid: %v", err)
		}
		defer clear(wrapKey)

		extOnlyKEM, err := EncodeTLV([]TLVEntry{
			{Type: TLVTypeHybridKEM, Value: kemCT},
			{Type: 0x9999, Value: []byte("future-ext")}, // unknown TLV ignored for forward compat
		})
		if err != nil {
			t.Fatalf("EncodeTLV: %v", err)
		}

		streamBytes := buildTestStreamWithExt(t, wrapKey, objectKey, 0, FlagE2EE|FlagExtHeader, extOnlyKEM, plain)

		var out bytes.Buffer
		if err := DecryptStreamPQ(priv, objectKey, bytes.NewReader(streamBytes), &out); err != nil {
			t.Fatalf("DecryptStreamPQ without FP TLV failed: %v", err)
		}
		if !bytes.Equal(out.Bytes(), plain) {
			t.Fatal("plaintext mismatch")
		}

		var wrongOut bytes.Buffer
		if err := DecryptStreamPQ(wrongPriv, objectKey, bytes.NewReader(streamBytes), &wrongOut); !errors.Is(err, ErrAuthFailed) {
			t.Fatalf("wrongPriv without FP TLV: expected ErrAuthFailed, got %v", err)
		}
	})
}

func TestDecryptStream_CompressedTrailingPlaintextReturnsErrTrailingData(t *testing.T) {
	kek := mustRandomBytes(t, 32)
	objectKey := "users/7/zstd-trailing-plaintext.enc"

	validPlain := bytes.Repeat([]byte("0x40-cloud zstd compressed stream payload line\n"), 64)
	validFrame := mustCompressZstd(t, validPlain)

	// Control: exact valid zstd frame decrypts cleanly.
	var cleanEnc bytes.Buffer
	if _, _, err := encryptStreamInternal(kek, 0, FlagCompressed, nil, objectKey, int64(len(validFrame)), bytes.NewReader(validFrame), &cleanEnc); err != nil {
		t.Fatalf("encryptStreamInternal(clean): %v", err)
	}
	var cleanOut bytes.Buffer
	if err := DecryptStream(kek, objectKey, bytes.NewReader(cleanEnc.Bytes()), &cleanOut); err != nil {
		t.Fatalf("DecryptStream(clean): %v", err)
	}
	if !bytes.Equal(cleanOut.Bytes(), validPlain) {
		t.Fatalf("clean decompressed plaintext mismatch")
	}

	// Regression: valid zstd frame followed by extra plaintext bytes MUST fail closed with ErrTrailingData.
	withExtraPlain := append(append([]byte(nil), validFrame...), []byte("trailing-plaintext-after-zstd-eof")...)
	var badEnc bytes.Buffer
	if _, _, err := encryptStreamInternal(kek, 0, FlagCompressed, nil, objectKey, int64(len(withExtraPlain)), bytes.NewReader(withExtraPlain), &badEnc); err != nil {
		t.Fatalf("encryptStreamInternal(withExtraPlain): %v", err)
	}

	var out bytes.Buffer
	err := DecryptStream(kek, objectKey, bytes.NewReader(badEnc.Bytes()), &out)
	if !errors.Is(err, ErrTrailingData) {
		t.Fatalf("DecryptStream(zstd frame + extra plaintext) = %v, want ErrTrailingData", err)
	}
}
