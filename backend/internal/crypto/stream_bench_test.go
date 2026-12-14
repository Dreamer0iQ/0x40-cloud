package crypto

import (
	"bytes"
	"crypto/rand"
	"io"
	"testing"
)

func BenchmarkEncryptStream64KB(b *testing.B) {
	kek := bytes.Repeat([]byte{0x11}, 32)
	plain := make([]byte, DefaultChunkSize)
	if _, err := rand.Read(plain); err != nil {
		b.Fatalf("rand.Read: %v", err)
	}
	const objectKey = "users/1/bench-64k.enc"

	b.ReportAllocs()
	b.SetBytes(int64(len(plain)))
	b.ResetTimer()

	var reader bytes.Reader
	for i := 0; i < b.N; i++ {
		reader.Reset(plain)
		if _, _, err := EncryptStream(kek, objectKey, int64(len(plain)), &reader, io.Discard); err != nil {
			b.Fatalf("EncryptStream: %v", err)
		}
	}
}

func BenchmarkDecryptStream64KB(b *testing.B) {
	kek := bytes.Repeat([]byte{0x22}, 32)
	plain := make([]byte, DefaultChunkSize)
	if _, err := rand.Read(plain); err != nil {
		b.Fatalf("rand.Read: %v", err)
	}
	const objectKey = "users/1/bench-dec-64k.enc"

	var ctBuf bytes.Buffer
	if _, _, err := EncryptStream(kek, objectKey, int64(len(plain)), bytes.NewReader(plain), &ctBuf); err != nil {
		b.Fatalf("EncryptStream: %v", err)
	}
	ciphertext := ctBuf.Bytes()

	b.ReportAllocs()
	b.SetBytes(int64(len(plain)))
	b.ResetTimer()

	var reader bytes.Reader
	for i := 0; i < b.N; i++ {
		reader.Reset(ciphertext)
		if err := DecryptStream(kek, objectKey, &reader, io.Discard); err != nil {
			b.Fatalf("DecryptStream: %v", err)
		}
	}
}

func BenchmarkDecryptRangeSeek(b *testing.B) {
	kek := bytes.Repeat([]byte{0x33}, 32)
	const totalPlainSize = 4 * 1024 * 1024 // 4 MiB (64 chunks of 64 KiB)
	plain := make([]byte, totalPlainSize)
	if _, err := rand.Read(plain); err != nil {
		b.Fatalf("rand.Read: %v", err)
	}
	const objectKey = "users/1/bench-seek-4m.enc"

	var ctBuf bytes.Buffer
	if _, _, err := EncryptStream(kek, objectKey, int64(len(plain)), bytes.NewReader(plain), &ctBuf); err != nil {
		b.Fatalf("EncryptStream: %v", err)
	}
	ciphertext := ctBuf.Bytes()

	hdr, dek, err := ReadHeader(kek, objectKey, ciphertext[:HeaderSize])
	if err != nil {
		b.Fatalf("ReadHeader: %v", err)
	}
	defer clear(dek)

	// Unaligned 64 KiB read spanning two chunks near the 2 MiB midpoint.
	const rangeStart int64 = 2*1024*1024 + 12345
	const rangeLen int64 = DefaultChunkSize
	const rangeEnd int64 = rangeStart + rangeLen - 1

	b.ReportAllocs()
	b.SetBytes(rangeLen)
	b.ResetTimer()

	var reader bytes.Reader
	for i := 0; i < b.N; i++ {
		cipherOff, cipherLen, startChunk, endChunk, skipFirst := CipherRangeForPlainRange(hdr, rangeStart, rangeEnd)
		reader.Reset(ciphertext[cipherOff : cipherOff+cipherLen])
		if err := DecryptChunkRange(hdr, dek, objectKey, startChunk, endChunk, skipFirst, rangeLen, &reader, io.Discard); err != nil {
			b.Fatalf("DecryptChunkRange: %v", err)
		}
	}
}
