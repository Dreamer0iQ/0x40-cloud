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
		PurposeManifest,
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
