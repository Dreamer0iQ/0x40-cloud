package crypto

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestShouldCompressMIME(t *testing.T) {
	compressible := [][2]string{
		{"text/plain", "notes.txt"},
		{"text/plain; charset=utf-8", "readme.md"},
		{"text/markdown", "doc.md"},
		{"text/csv", "data.csv"},
		{"application/json", "payload.json"},
		{"application/xml", "feed.xml"},
		{"application/javascript", "app.js"},
		{"application/sql", "dump.sql"},
		{"image/svg+xml", "diagram.svg"},
		{"application/octet-stream", "main.go"},
		{"application/octet-stream", "component.tsx"},
		{"application/octet-stream", "archive.tar"},
		{"application/octet-stream", "style.scss"},
		{"application/octet-stream", "config.yaml"},
		{"application/octet-stream", "config.yml"},
		{"application/octet-stream", "config.toml"},
		{"application/octet-stream", "script.py"},
		{"application/octet-stream", "lib.rs"},
		{"application/octet-stream", "header.h"},
		{"application/octet-stream", "impl.cpp"},
		{"application/octet-stream", "page.html"},
		{"application/octet-stream", "sheet.css"},
		{"application/octet-stream", "server.log"},
	}
	for _, tc := range compressible {
		if !ShouldCompressMIME(tc[0], tc[1]) {
			t.Errorf("ShouldCompressMIME(%q, %q) = false, want true", tc[0], tc[1])
		}
	}

	incompressible := [][2]string{
		{"video/mp4", "clip.mp4"},
		{"video/webm", "clip.webm"},
		{"video/x-matroska", "movie.mkv"},
		{"audio/mpeg", "track.mp3"},
		{"audio/flac", "lossless.flac"},
		{"audio/ogg", "voice.ogg"},
		{"image/jpeg", "photo.jpg"},
		{"image/jpg", "photo.jpeg"},
		{"image/png", "screenshot.png"},
		{"image/webp", "banner.webp"},
		{"image/gif", "anim.gif"},
		{"image/avif", "hdr.avif"},
		{"image/heic", "iphone.heic"},
		{"application/zip", "bundle.zip"},
		{"application/gzip", "backup.gz"},
		{"application/zstd", "data.zst"},
		{"application/x-bzip2", "data.bz2"},
		{"application/x-xz", "data.xz"},
		{"application/x-7z-compressed", "archive.7z"},
		{"application/vnd.rar", "archive.rar"},
		{"application/pdf", "paper.pdf"},
		{"application/octet-stream", "font.woff2"},
		{"application/octet-stream", "unknown.bin"},
		// Mismatched MIME/extension where either marks already-compressed must skip.
		{"image/jpeg", "disguised.txt"},
		{"text/plain", "already.gz"},
		{"text/plain", "video.mov"},
	}
	for _, tc := range incompressible {
		if ShouldCompressMIME(tc[0], tc[1]) {
			t.Errorf("ShouldCompressMIME(%q, %q) = true, want false", tc[0], tc[1])
		}
	}
}

func TestEncryptStreamAdaptive_RoundTripAndMultiDecryptPaths(t *testing.T) {
	kek0, err := GenerateRandomKEK()
	if err != nil {
		t.Fatalf("GenerateRandomKEK(0): %v", err)
	}
	kek1, err := GenerateRandomKEK()
	if err != nil {
		t.Fatalf("GenerateRandomKEK(1): %v", err)
	}
	kr, err := NewKeyRing(0, kek0)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	if err := kr.Add(1, kek1, true); err != nil {
		t.Fatalf("kr.Add(1): %v", err)
	}

	// Highly compressible JSON payload > 128 KiB (spans multiple chunks uncompressed).
	plain := []byte(strings.Repeat(`{"event":"sync","status":"ok","user":"alice","items":[1,2,3,4,5,6,7,8,9,10]}`+"\n", 2500))
	wantSHA := sha256HexOf(plain)
	objectKey := "users/42/adaptive-log.enc"

	var encBuf bytes.Buffer
	encSize, gotSHA, compressed, err := EncryptStreamAdaptiveWithKeyRing(
		kr,
		objectKey,
		"application/json",
		"events.json",
		int64(len(plain)),
		bytes.NewReader(plain),
		&encBuf,
	)
	if err != nil {
		t.Fatalf("EncryptStreamAdaptiveWithKeyRing: %v", err)
	}
	if !compressed {
		t.Fatalf("expected compressed=true for highly repetitive JSON payload")
	}
	if gotSHA != wantSHA {
		t.Fatalf("sha256 mismatch: got %s, want uncompressed %s", gotSHA, wantSHA)
	}
	if encSize != int64(encBuf.Len()) {
		t.Fatalf("encSize=%d != buffer len=%d", encSize, encBuf.Len())
	}
	if encSize >= int64(len(plain))/2 {
		t.Fatalf("expected significant compression savings, encSize=%d plain=%d", encSize, len(plain))
	}

	// Verify FlagCompressed & KEKID in 128B header.
	hdr, err := ParseHeaderMetadata(encBuf.Bytes()[:HeaderSize])
	if err != nil {
		t.Fatalf("ParseHeaderMetadata: %v", err)
	}
	if hdr.Flags&FlagCompressed == 0 {
		t.Fatalf("expected FlagCompressed set in stream header, got 0x%04x", hdr.Flags)
	}
	if hdr.KEKID != 1 {
		t.Fatalf("expected KEKID=1, got %d", hdr.KEKID)
	}

	// Decrypt via DecryptStreamWithKeyRing.
	var decKR bytes.Buffer
	if err := DecryptStreamWithKeyRing(kr, objectKey, bytes.NewReader(encBuf.Bytes()), &decKR); err != nil {
		t.Fatalf("DecryptStreamWithKeyRing: %v", err)
	}
	if !bytes.Equal(decKR.Bytes(), plain) {
		t.Fatalf("DecryptStreamWithKeyRing mismatch: got %d bytes, want %d bytes", decKR.Len(), len(plain))
	}

	// Decrypt via direct DecryptStream with kek1.
	var decDirect bytes.Buffer
	if err := DecryptStream(kek1, objectKey, bytes.NewReader(encBuf.Bytes()), &decDirect); err != nil {
		t.Fatalf("DecryptStream: %v", err)
	}
	if !bytes.Equal(decDirect.Bytes(), plain) {
		t.Fatalf("DecryptStream mismatch: got %d bytes, want %d bytes", decDirect.Len(), len(plain))
	}

	// Decrypt via DecryptStreamPQ when a PQ stream has FlagCompressed set.
	priv, pub, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	wrapKey, kemCT, err := EncapsulateHybrid(pub, PQStreamKEMContext)
	if err != nil {
		t.Fatalf("EncapsulateHybrid: %v", err)
	}
	fp := pub.FingerprintBytes()
	extHeader, err := EncodeTLV([]TLVEntry{
		{Type: TLVTypeHybridKEM, Value: kemCT},
		{Type: TLVTypeRecipientFP, Value: fp[:]},
	})
	if err != nil {
		t.Fatalf("EncodeTLV: %v", err)
	}
	var pqBuf bytes.Buffer
	compPayload := mustCompressZstd(t, plain)
	pqKey := "users/42/pq-compressed.enc"
	if _, _, err := encryptStreamInternal(wrapKey, 0, FlagE2EE|FlagExtHeader|FlagCompressed, extHeader, pqKey, int64(len(compPayload)), bytes.NewReader(compPayload), &pqBuf); err != nil {
		t.Fatalf("encryptStreamInternal(PQ+Compressed): %v", err)
	}
	var decPQ bytes.Buffer
	if err := DecryptStreamPQ(priv, pqKey, bytes.NewReader(pqBuf.Bytes()), &decPQ); err != nil {
		t.Fatalf("DecryptStreamPQ(FlagCompressed): %v", err)
	}
	if !bytes.Equal(decPQ.Bytes(), plain) {
		t.Fatalf("DecryptStreamPQ(FlagCompressed) plaintext mismatch")
	}
}

func mustCompressZstd(t *testing.T, data []byte) []byte {
	t.Helper()
	kek, err := GenerateRandomKEK()
	if err != nil {
		t.Fatalf("GenerateRandomKEK: %v", err)
	}
	kr, err := NewKeyRing(0, kek)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	var encBuf bytes.Buffer
	_, _, compressed, err := EncryptStreamAdaptiveWithKeyRing(kr, "tmp/k.enc", "text/plain", "a.txt", int64(len(data)), bytes.NewReader(data), &encBuf)
	if err != nil || !compressed {
		t.Fatalf("mustCompressZstd helper failed: compressed=%v err=%v", compressed, err)
	}
	// Unwrap raw compressed payload by clearing FlagCompressed before decryptChunksRaw.
	hdr, dek, err := ReadHeaderWithKeyRing(kr, "tmp/k.enc", encBuf.Bytes()[:HeaderSize], nil)
	if err != nil {
		t.Fatalf("ReadHeaderWithKeyRing: %v", err)
	}
	defer clear(dek)
	var rawZstd bytes.Buffer
	if err := decryptChunksRaw(hdr, dek, "tmp/k.enc", bytes.NewReader(encBuf.Bytes()[HeaderSize:]), &rawZstd); err != nil {
		t.Fatalf("decryptChunksRaw: %v", err)
	}
	return rawZstd.Bytes()
}

func TestEncryptStreamAdaptive_SkipsIncompressibleAndSmallFiles(t *testing.T) {
	kek := mustRandomBytes(t, 32)
	kr, err := NewKeyRing(0, kek)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	t.Run("incompressible media MIME skipped", func(t *testing.T) {
		// Even repetitive bytes with image/jpeg must skip compression.
		payload := bytes.Repeat([]byte("A"), 16*1024)
		var encBuf bytes.Buffer
		encSize, gotSHA, compressed, err := EncryptStreamAdaptiveWithKeyRing(
			kr, "users/1/photo.enc", "image/jpeg", "photo.jpg", int64(len(payload)), bytes.NewReader(payload), &encBuf,
		)
		if err != nil {
			t.Fatalf("EncryptStreamAdaptiveWithKeyRing: %v", err)
		}
		if compressed {
			t.Fatalf("expected compressed=false for image/jpeg")
		}
		if gotSHA != sha256HexOf(payload) {
			t.Fatalf("sha256 mismatch")
		}
		if encSize != EncryptedSize(int64(len(payload)), DefaultChunkSize) {
			t.Fatalf("expected exact uncompressed EncryptedSize, got %d", encSize)
		}
		hdr, err := ParseHeaderMetadata(encBuf.Bytes()[:HeaderSize])
		if err != nil || hdr.Flags&FlagCompressed != 0 {
			t.Fatalf("expected FlagCompressed=0, hdr=%+v err=%v", hdr, err)
		}
	})

	t.Run("small text file below 1024B skipped", func(t *testing.T) {
		payload := bytes.Repeat([]byte("hello "), 100) // 600 bytes < 1024
		var encBuf bytes.Buffer
		_, gotSHA, compressed, err := EncryptStreamAdaptiveWithKeyRing(
			kr, "users/1/small.enc", "text/plain", "small.txt", int64(len(payload)), bytes.NewReader(payload), &encBuf,
		)
		if err != nil {
			t.Fatalf("EncryptStreamAdaptiveWithKeyRing: %v", err)
		}
		if compressed {
			t.Fatalf("expected compressed=false for <1024B file")
		}
		if gotSHA != sha256HexOf(payload) {
			t.Fatalf("sha256 mismatch")
		}
	})

	t.Run("insufficient savings (<=10%) falls back to uncompressed", func(t *testing.T) {
		// High-entropy random bytes labeled text/plain will not save >= 10%.
		randomPayload := mustRandomBytes(t, 32*1024)
		var encBuf bytes.Buffer
		encSize, gotSHA, compressed, err := EncryptStreamAdaptiveWithKeyRing(
			kr, "users/1/random-txt.enc", "text/plain", "random.txt", int64(len(randomPayload)), bytes.NewReader(randomPayload), &encBuf,
		)
		if err != nil {
			t.Fatalf("EncryptStreamAdaptiveWithKeyRing: %v", err)
		}
		if compressed {
			t.Fatalf("expected compressed=false when compression saves <10%%")
		}
		if gotSHA != sha256HexOf(randomPayload) {
			t.Fatalf("sha256 mismatch")
		}
		if encSize != EncryptedSize(int64(len(randomPayload)), DefaultChunkSize) {
			t.Fatalf("expected standard uncompressed encrypted size %d, got %d", EncryptedSize(int64(len(randomPayload)), DefaultChunkSize), encSize)
		}
		var dec bytes.Buffer
		if err := DecryptStreamWithKeyRing(kr, "users/1/random-txt.enc", bytes.NewReader(encBuf.Bytes()), &dec); err != nil {
			t.Fatalf("DecryptStreamWithKeyRing: %v", err)
		}
		if !bytes.Equal(dec.Bytes(), randomPayload) {
			t.Fatalf("decrypted fallback payload mismatch")
		}
	})
}

func TestDecryptStream_CorruptedCompressedPayloadAndTampering(t *testing.T) {
	kek := mustRandomBytes(t, 32)
	kr, err := NewKeyRing(0, kek)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	objectKey := "users/5/corrupt-zstd.enc"

	t.Run("authenticated corrupted zstd payload returns decompression error", func(t *testing.T) {
		// Encrypt garbage bytes with FlagCompressed set: GCM auth succeeds, Zstd decode MUST fail.
		garbage := bytes.Repeat([]byte{0xDE, 0xAD, 0xBE, 0xEF}, 1024)
		var encBuf bytes.Buffer
		if _, _, err := encryptStreamInternal(kek, 0, FlagCompressed, nil, objectKey, int64(len(garbage)), bytes.NewReader(garbage), &encBuf); err != nil {
			t.Fatalf("encryptStreamInternal: %v", err)
		}
		var out bytes.Buffer
		err := DecryptStreamWithKeyRing(kr, objectKey, bytes.NewReader(encBuf.Bytes()), &out)
		if err == nil {
			t.Fatalf("expected zstd decompression error for corrupted compressed payload")
		}
		if errors.Is(err, ErrAuthFailed) {
			t.Fatalf("expected zstd error (not ErrAuthFailed) for valid GCM ciphertext with invalid zstd bytes, got: %v", err)
		}
	})

	t.Run("tampered ciphertext byte on compressed stream returns ErrAuthFailed", func(t *testing.T) {
		plain := []byte(strings.Repeat("0x40 cloud adaptive zstd encryption test line\n", 500))
		var encBuf bytes.Buffer
		_, _, compressed, err := EncryptStreamAdaptiveWithKeyRing(kr, objectKey, "text/plain", "notes.txt", int64(len(plain)), bytes.NewReader(plain), &encBuf)
		if err != nil || !compressed {
			t.Fatalf("setup adaptive encrypt: compressed=%v err=%v", compressed, err)
		}
		tampered := append([]byte(nil), encBuf.Bytes()...)
		tampered[HeaderSize+5] ^= 0xFF
		var out bytes.Buffer
		err = DecryptStreamWithKeyRing(kr, objectKey, bytes.NewReader(tampered), &out)
		if !errors.Is(err, ErrAuthFailed) {
			t.Fatalf("expected ErrAuthFailed on tampered compressed ciphertext, got %v", err)
		}
	})

	t.Run("trailing data on compressed stream returns ErrTrailingData", func(t *testing.T) {
		plain := []byte(strings.Repeat("0x40 cloud trailing test line\n", 400))
		var encBuf bytes.Buffer
		_, _, compressed, err := EncryptStreamAdaptiveWithKeyRing(kr, objectKey, "text/plain", "notes.txt", int64(len(plain)), bytes.NewReader(plain), &encBuf)
		if err != nil || !compressed {
			t.Fatalf("setup adaptive encrypt: compressed=%v err=%v", compressed, err)
		}
		withTrailing := append(append([]byte(nil), encBuf.Bytes()...), 0x42)
		var out bytes.Buffer
		err = DecryptStreamWithKeyRing(kr, objectKey, bytes.NewReader(withTrailing), &out)
		if !errors.Is(err, ErrTrailingData) {
			t.Fatalf("expected ErrTrailingData, got %v", err)
		}
	})

	t.Run("chunkSize below 4 KiB rejected by ParseHeaderMetadata", func(t *testing.T) {
		plain := []byte("chunk floor test")
		var encBuf bytes.Buffer
		if _, _, err := EncryptStream(kek, objectKey, int64(len(plain)), bytes.NewReader(plain), &encBuf); err != nil {
			t.Fatalf("EncryptStream: %v", err)
		}
		hdrBytes := append([]byte(nil), encBuf.Bytes()[:HeaderSize]...)
		for _, badCS := range []uint32{0, 1, 512, minChunkSize - 1} {
			hdrBytes[10] = byte(badCS >> 24)
			hdrBytes[11] = byte(badCS >> 16)
			hdrBytes[12] = byte(badCS >> 8)
			hdrBytes[13] = byte(badCS)
			if _, err := ParseHeaderMetadata(hdrBytes); !errors.Is(err, ErrInvalidHeader) {
				t.Fatalf("chunkSize=%d: expected ErrInvalidHeader, got %v", badCS, err)
			}
		}
	})

	t.Run("DecryptChunkRange rejects FlagCompressed with ErrUnsupportedFormat", func(t *testing.T) {
		h := &StreamHeader{
			Version:       StreamVersion,
			ChunkSize:     DefaultChunkSize,
			Flags:         FlagCompressed,
			PlaintextSize: 1024,
		}
		var out bytes.Buffer
		err := DecryptChunkRange(h, kek, objectKey, 0, 0, 0, 10, bytes.NewReader(nil), &out)
		if !errors.Is(err, ErrUnsupportedFormat) {
			t.Fatalf("expected ErrUnsupportedFormat, got %v", err)
		}
	})

	t.Run("zstd decompression bomb returns ErrSizeMismatch", func(t *testing.T) {
		origFloor := zstdDecompressFloor
		zstdDecompressFloor = 64 * 1024 // 64 KiB cap for fast deterministic bomb test
		defer func() { zstdDecompressFloor = origFloor }()

		// 1 MiB of zeros compresses to ~100 bytes; 100 * 100 < 64 KiB floor -> cap is 64 KiB.
		bombPlain := make([]byte, 1024*1024)
		compBomb := mustCompressZstd(t, bombPlain)
		var encBuf bytes.Buffer
		if _, _, err := encryptStreamInternal(kek, 0, FlagCompressed, nil, objectKey, int64(len(compBomb)), bytes.NewReader(compBomb), &encBuf); err != nil {
			t.Fatalf("encryptStreamInternal(bomb): %v", err)
		}
		var out bytes.Buffer
		err := DecryptStreamWithKeyRing(kr, objectKey, bytes.NewReader(encBuf.Bytes()), &out)
		if !errors.Is(err, ErrSizeMismatch) {
			t.Fatalf("expected ErrSizeMismatch for zstd decompression bomb, got %v (decompressed=%d)", err, out.Len())
		}
		if out.Len() > 64*1024 {
			t.Fatalf("zstd bomb wrote %d bytes exceeding 64 KiB cap", out.Len())
		}
	})
}

func TestHeaderCache_LRUEvictionAndConcurrency(t *testing.T) {
	// Default capacity when <= 0
	defCache := NewHeaderCache(0)
	if defCache.capacity != DefaultHeaderCacheCapacity {
		t.Fatalf("expected default capacity %d, got %d", DefaultHeaderCacheCapacity, defCache.capacity)
	}

	// LRU eviction with capacity=3
	cache := NewHeaderCache(3)
	h1 := StreamHeader{Version: StreamVersion, ChunkSize: DefaultChunkSize, PlaintextSize: 100, KEKID: 1}
	h2 := StreamHeader{Version: StreamVersion, ChunkSize: DefaultChunkSize, PlaintextSize: 200, KEKID: 2}
	h3 := StreamHeader{Version: StreamVersion, ChunkSize: DefaultChunkSize, PlaintextSize: 300, KEKID: 3}
	h4 := StreamHeader{Version: StreamVersion, ChunkSize: DefaultChunkSize, PlaintextSize: 400, KEKID: 4}

	ext1 := []byte{1, 2, 3, 4}
	cache.Put("k1", h1, ext1)
	ext1[0] = 99 // Mutating input slice must NOT corrupt cache
	cache.Put("k2", h2, nil)
	cache.Put("k3", h3, nil)

	// Touch k1 so k2 becomes least-recently used.
	got1, ok := cache.Get("k1")
	if !ok || got1.Header.PlaintextSize != 100 || !bytes.Equal(got1.RawExt, []byte{1, 2, 3, 4}) {
		t.Fatalf("unexpected k1 entry: ok=%v got=%+v", ok, got1)
	}
	got1.RawExt[1] = 88 // Mutating returned slice must NOT corrupt cache
	got1Again, _ := cache.Get("k1")
	if !bytes.Equal(got1Again.RawExt, []byte{1, 2, 3, 4}) {
		t.Fatalf("cache RawExt was mutated by caller: %v", got1Again.RawExt)
	}

	// Inserting k4 should evict k2 (LRU).
	cache.Put("k4", h4, nil)
	if cache.Len() != 3 {
		t.Fatalf("expected Len=3, got %d", cache.Len())
	}
	if _, ok := cache.Get("k2"); ok {
		t.Fatalf("expected k2 to be evicted")
	}
	for _, k := range []string{"k1", "k3", "k4"} {
		if _, ok := cache.Get(k); !ok {
			t.Fatalf("expected %s to remain cached", k)
		}
	}

	// Delete removes entry cleanly.
	cache.Delete("k3")
	if _, ok := cache.Get("k3"); ok {
		t.Fatalf("expected k3 to be deleted")
	}
	if cache.Len() != 2 {
		t.Fatalf("expected Len=2 after delete, got %d", cache.Len())
	}

	// Concurrency stress under -race.
	concurrentCache := NewHeaderCache(64)
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				key := fmt.Sprintf("users/%d/obj-%d.enc", id%4, i%100)
				concurrentCache.Put(key, StreamHeader{
					Version:       StreamVersion,
					ChunkSize:     DefaultChunkSize,
					PlaintextSize: uint64(i),
					KEKID:         uint32(id),
				}, []byte{byte(id), byte(i)})
				if got, ok := concurrentCache.Get(key); ok {
					_ = got.Header.PlaintextSize
				}
				if i%7 == 0 {
					concurrentCache.Delete(key)
				}
			}
		}(g)
	}
	wg.Wait()
	if concurrentCache.Len() > 64 {
		t.Fatalf("cache exceeded capacity 64: len=%d", concurrentCache.Len())
	}
}

func TestEncryptStreamAdaptive_BoundedConcurrencyFallback(t *testing.T) {
	kek := make([]byte, 32)
	for i := range kek {
		kek[i] = byte(i + 7)
	}
	kr, err := NewKeyRing(1, kek)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	plain := bytes.Repeat([]byte("0x40-cloud-compressible-text-line\n"), 400) // ~13.6 KiB, very compressible

	// Saturate all 4 adaptive Zstd slots to force immediate O(1) streaming fallback.
	for i := 0; i < maxConcurrentZstdBuffer; i++ {
		adaptiveZstdSem <- struct{}{}
	}
	var fallbackBuf bytes.Buffer
	_, shaFallback, compressedFallback, err := EncryptStreamAdaptiveWithKeyRing(
		kr,
		"users/1/fallback.txt",
		"text/plain",
		"fallback.txt",
		int64(len(plain)),
		bytes.NewReader(plain),
		&fallbackBuf,
	)
	for i := 0; i < maxConcurrentZstdBuffer; i++ {
		<-adaptiveZstdSem
	}
	if err != nil {
		t.Fatalf("fallback EncryptStreamAdaptiveWithKeyRing failed: %v", err)
	}
	if compressedFallback {
		t.Fatalf("expected compressed=false fallback when all %d adaptive Zstd slots are busy", maxConcurrentZstdBuffer)
	}
	var dec bytes.Buffer
	if err := DecryptStreamWithKeyRing(kr, "users/1/fallback.txt", bytes.NewReader(fallbackBuf.Bytes()), &dec); err != nil {
		t.Fatalf("DecryptStreamWithKeyRing(fallback): %v", err)
	}
	if !bytes.Equal(dec.Bytes(), plain) {
		t.Fatalf("fallback decrypted plaintext mismatch")
	}

	// Now verify concurrent calls with released slots all succeed without races and release slots cleanly.
	var wg sync.WaitGroup
	errCh := make(chan error, 12)
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			objKey := fmt.Sprintf("users/1/concurrent-%d.txt", idx)
			var out bytes.Buffer
			_, shaHex, _, encErr := EncryptStreamAdaptiveWithKeyRing(
				kr, objKey, "text/plain", "note.txt", int64(len(plain)), bytes.NewReader(plain), &out,
			)
			if encErr != nil {
				errCh <- encErr
				return
			}
			if shaHex != shaFallback {
				errCh <- fmt.Errorf("sha mismatch: got %q want %q", shaHex, shaFallback)
				return
			}
			var gotPlain bytes.Buffer
			if decErr := DecryptStreamWithKeyRing(kr, objKey, bytes.NewReader(out.Bytes()), &gotPlain); decErr != nil {
				errCh <- decErr
				return
			}
			if !bytes.Equal(gotPlain.Bytes(), plain) {
				errCh <- fmt.Errorf("plaintext mismatch for goroutine %d", idx)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatalf("concurrent adaptive zstd error: %v", e)
	}
	if got := len(adaptiveZstdSem); got != 0 {
		t.Fatalf("expected adaptiveZstdSem drained (0), got %d", got)
	}
}
