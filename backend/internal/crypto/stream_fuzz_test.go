package crypto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/klauspost/compress/zstd"
)

type countingDiscardWriter struct {
	n int64
}

func (w *countingDiscardWriter) Write(p []byte) (int, error) {
	w.n += int64(len(p))
	return len(p), nil
}

func FuzzDecryptStreamHeader(f *testing.F) {
	kek := bytes.Repeat([]byte{0x42}, 32)
	kr, err := NewKeyRing(0, kek)
	if err != nil {
		f.Fatalf("NewKeyRing: %v", err)
	}

	// Seed 1: valid uncompressed 0X40V2 stream
	var validBuf bytes.Buffer
	plain := []byte("hello 0x40-cloud fuzz seed payload")
	if _, _, err := EncryptStream(kek, "users/1/fuzz.enc", int64(len(plain)), bytes.NewReader(plain), &validBuf); err != nil {
		f.Fatalf("EncryptStream seed: %v", err)
	}
	f.Add(validBuf.Bytes())

	// Seed 2: valid compressed 0X40V2 stream
	var compBuf bytes.Buffer
	compPlain := bytes.Repeat([]byte("compressible-fuzz-seed-line\n"), 128)
	if _, _, _, err := EncryptStreamAdaptiveWithKeyRing(kr, "users/1/fuzz.enc", "text/plain", "seed.txt", int64(len(compPlain)), bytes.NewReader(compPlain), &compBuf); err != nil {
		f.Fatalf("EncryptStreamAdaptiveWithKeyRing seed: %v", err)
	}
	f.Add(compBuf.Bytes())

	// Seed 3: valid PQ stream with TLV extended header
	_, pub, err := GenerateHybridKeypair()
	if err != nil {
		f.Fatalf("GenerateHybridKeypair: %v", err)
	}
	var pqBuf bytes.Buffer
	if _, _, err := EncryptStreamPQ(pub, "users/1/fuzz.enc", int64(len(plain)), bytes.NewReader(plain), &pqBuf); err != nil {
		f.Fatalf("EncryptStreamPQ seed: %v", err)
	}
	f.Add(pqBuf.Bytes())

	// Seed 4-7: boundary / malformed headers
	f.Add([]byte{})
	f.Add(make([]byte, HeaderSize-1))
	f.Add(make([]byte, HeaderSize))
	badFlags := make([]byte, HeaderSize)
	copy(badFlags[0:8], streamMagic[:])
	binary.BigEndian.PutUint16(badFlags[8:10], StreamVersion)
	binary.BigEndian.PutUint32(badFlags[10:14], DefaultChunkSize)
	binary.BigEndian.PutUint16(badFlags[14:16], 0xFFFF)
	f.Add(badFlags)

	badExt := make([]byte, HeaderSize+12)
	copy(badExt[0:8], streamMagic[:])
	binary.BigEndian.PutUint16(badExt[8:10], StreamVersion)
	binary.BigEndian.PutUint32(badExt[10:14], DefaultChunkSize)
	binary.BigEndian.PutUint16(badExt[14:16], FlagExtHeader)
	binary.BigEndian.PutUint32(badExt[100:104], 12)
	f.Add(badExt)

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 256*1024 {
			data = data[:256*1024]
		}

		// 1. Header parser must never panic on any slice length or byte sequence.
		h, parseErr := ParseHeaderMetadata(data)
		if parseErr == nil {
			if h.Version != StreamVersion {
				t.Fatalf("ParseHeaderMetadata accepted invalid version %d", h.Version)
			}
			if h.ChunkSize < minChunkSize || h.ChunkSize > maxChunkSize {
				t.Fatalf("ParseHeaderMetadata accepted out-of-range chunk size %d", h.ChunkSize)
			}
			if h.ExtHeaderLen > MaxExtHeaderSize {
				t.Fatalf("ParseHeaderMetadata accepted excessive extHeaderLen %d", h.ExtHeaderLen)
			}
		}

		// 2. Standalone TLV parser must never panic.
		_, _ = ParseTLV(data)

		// 3. Stream header inspector (fixed + TLV) must never panic.
		_, _ = InspectStreamHeader(bytes.NewReader(data))

		// 4. Header unwrap + full DecryptStream / DecryptStreamWithKeyRing must never panic.
		if len(data) >= HeaderSize {
			_, _, _ = ReadHeader(kek, "users/1/fuzz.enc", data[:HeaderSize])
			_, _, _ = ReadHeaderWithKeyRing(kr, "users/1/fuzz.enc", data[:HeaderSize], nil)
		}

		_ = DecryptStream(kek, "users/1/fuzz.enc", bytes.NewReader(data), io.Discard)
		_ = DecryptStreamWithKeyRing(kr, "users/1/fuzz.enc", bytes.NewReader(data), io.Discard)
	})
}

func FuzzDecryptZstdBounded(f *testing.F) {
	kek := bytes.Repeat([]byte{0x5A}, 32)

	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault), zstd.WithEncoderConcurrency(1))
	if err != nil {
		f.Fatalf("zstd.NewWriter: %v", err)
	}
	defer enc.Close()

	// Seed 1: small valid Zstd frame
	f.Add(enc.EncodeAll([]byte("valid compressed text payload"), nil))
	// Seed 2: high-ratio repetitive Zstd payload exceeding a small 64 KiB cap (decompression bomb)
	f.Add(enc.EncodeAll(bytes.Repeat([]byte{0x00}, 256*1024), nil))
	// Seed 3: empty & garbage frames
	f.Add([]byte{})
	f.Add([]byte{0x28, 0xB5, 0x2F, 0xFD})
	f.Add([]byte{0x28, 0xB5, 0x2F, 0xFD, 0xFF, 0xFF, 0xFF, 0xFF})
	f.Add([]byte("not-a-zstd-frame"))

	prevFloor := zstdDecompressFloor
	zstdDecompressFloor = 64 * 1024
	f.Cleanup(func() {
		zstdDecompressFloor = prevFloor
	})

	f.Fuzz(func(t *testing.T, zstdPayload []byte) {
		if len(zstdPayload) > 16*1024 {
			zstdPayload = zstdPayload[:16*1024]
		}

		// Wrap the fuzzed Zstd payload inside a genuinely authenticated FlagCompressed
		// 0X40V2 stream so fuzzing directly exercises the bounded Zstd decompression path.
		var ct bytes.Buffer
		if _, _, err := encryptStreamInternal(
			kek,
			0,
			FlagCompressed,
			nil,
			"users/1/fuzz-zstd.enc",
			int64(len(zstdPayload)),
			bytes.NewReader(zstdPayload),
			&ct,
		); err != nil {
			t.Fatalf("encryptStreamInternal: %v", err)
		}

		limit := maxDecompressedBytes(uint64(len(zstdPayload)))
		out := &countingDiscardWriter{}
		decErr := DecryptStream(kek, "users/1/fuzz-zstd.enc", bytes.NewReader(ct.Bytes()), out)

		// Safety invariant: decompressed output written to dst must NEVER exceed maxDecompressedBytes.
		if out.n > limit {
			t.Fatalf("bounded zstd decoder exceeded safety cap: wrote %d bytes > limit %d (err=%v)", out.n, limit, decErr)
		}
		if errors.Is(decErr, ErrAuthFailed) {
			t.Fatalf("unexpected authentication failure on freshly sealed fuzz stream: %v", decErr)
		}
	})
}
