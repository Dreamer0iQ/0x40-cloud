package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
)

const (
	HeaderSize       = 128
	DefaultChunkSize = 64 * 1024
	GCMTagSize       = 16
	StreamVersion    = uint16(2)

	keySize          = 32
	nonceSize        = 12
	wrappedDEKSize   = keySize + GCMTagSize // 48 bytes
	maxChunkSize     = 16 * 1024 * 1024     // 16 MiB safety cap against corrupted headers
	headerAADPrefix  = "0x40-v2-hdr:"
)

var (
	streamMagic = [8]byte{'0', 'X', '4', '0', 'V', '2', 0x00, 0x00}

	ErrInvalidKey        = errors.New("crypto: invalid key length (expected 32 bytes)")
	ErrInvalidHeader     = errors.New("crypto: invalid stream header")
	ErrUnsupportedFormat = errors.New("crypto: unsupported stream version or flags")
	ErrAuthFailed        = errors.New("crypto: authentication failed")
	ErrSizeMismatch      = errors.New("crypto: plaintext size mismatch")
	ErrTrailingData      = errors.New("crypto: unexpected trailing data in stream")
	ErrInvalidRange      = errors.New("crypto: invalid decrypt chunk range")
)

type StreamHeader struct {
	Version       uint16
	ChunkSize     uint32
	Flags         uint16
	HeaderNonce   [12]byte
	WrappedDEK    [48]byte
	BaseNonce     [12]byte
	PlaintextSize uint64
}

// EncryptedSize returns the exact ciphertext size in bytes (including the 128-byte header)
// for a stream with the given plaintextSize and chunkSize.
func EncryptedSize(plaintextSize int64, chunkSize uint32) int64 {
	if plaintextSize <= 0 {
		return int64(HeaderSize)
	}
	if chunkSize == 0 {
		chunkSize = DefaultChunkSize
	}
	cs := int64(chunkSize)
	numChunks := (plaintextSize-1)/cs + 1
	return int64(HeaderSize) + plaintextSize + numChunks*int64(GCMTagSize)
}

// EncryptStream encrypts plaintextSize bytes from src into dst using v2 envelope
// chunked AES-256-GCM encryption bound to objectKey. It simultaneously computes the
// plaintext SHA-256 hex digest and verifies that src yields exactly plaintextSize bytes.
func EncryptStream(kek []byte, objectKey string, plaintextSize int64, src io.Reader, dst io.Writer) (encryptedSize int64, sha256Hex string, err error) {
	if len(kek) != keySize {
		return 0, "", ErrInvalidKey
	}
	if plaintextSize < 0 {
		return 0, "", fmt.Errorf("%w: negative plaintext size %d", ErrSizeMismatch, plaintextSize)
	}
	if dst == nil {
		return 0, "", errors.New("crypto: destination writer is nil")
	}
	if plaintextSize > 0 && src == nil {
		return 0, "", errors.New("crypto: source reader is nil")
	}

	kekGCM, err := newAESGCM(kek)
	if err != nil {
		return 0, "", err
	}

	dek := make([]byte, keySize)
	defer clear(dek)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return 0, "", fmt.Errorf("crypto: generate DEK: %w", err)
	}

	var headerNonce [nonceSize]byte
	if _, err := io.ReadFull(rand.Reader, headerNonce[:]); err != nil {
		return 0, "", fmt.Errorf("crypto: generate header nonce: %w", err)
	}

	var baseNonce [nonceSize]byte
	if _, err := io.ReadFull(rand.Reader, baseNonce[:]); err != nil {
		return 0, "", fmt.Errorf("crypto: generate base nonce: %w", err)
	}

	wrappedDEK := kekGCM.Seal(nil, headerNonce[:], dek, headerAAD(objectKey))
	if len(wrappedDEK) != wrappedDEKSize {
		return 0, "", errors.New("crypto: unexpected wrapped DEK length")
	}

	var hdr [HeaderSize]byte
	copy(hdr[0:8], streamMagic[:])
	binary.BigEndian.PutUint16(hdr[8:10], StreamVersion)
	binary.BigEndian.PutUint32(hdr[10:14], DefaultChunkSize)
	binary.BigEndian.PutUint16(hdr[14:16], 0)
	copy(hdr[16:28], headerNonce[:])
	copy(hdr[28:76], wrappedDEK)
	copy(hdr[76:88], baseNonce[:])
	binary.BigEndian.PutUint64(hdr[88:96], uint64(plaintextSize))
	// hdr[96:128] remains 32 zero bytes (Reserved).

	hasher := sha256.New()

	if plaintextSize == 0 {
		if src != nil {
			if err := ensureEOF(src); err != nil {
				return 0, "", err
			}
		}
		if err := writeAll(dst, hdr[:]); err != nil {
			return 0, "", fmt.Errorf("crypto: write header: %w", err)
		}
		return int64(HeaderSize), hex.EncodeToString(hasher.Sum(nil)), nil
	}

	if err := writeAll(dst, hdr[:]); err != nil {
		return 0, "", fmt.Errorf("crypto: write header: %w", err)
	}
	written := int64(HeaderSize)

	dekGCM, err := newAESGCM(dek)
	if err != nil {
		return 0, "", err
	}

	plainBuf := make([]byte, DefaultChunkSize)
	cipherBuf := make([]byte, 0, DefaultChunkSize+GCMTagSize)

	remaining := plaintextSize
	var chunkIndex uint64

	for remaining > 0 {
		toRead := int64(DefaultChunkSize)
		if remaining < toRead {
			toRead = remaining
		}
		chunk := plainBuf[:toRead]
		if _, err := io.ReadFull(src, chunk); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return 0, "", fmt.Errorf("%w: source shorter than expected %d bytes", ErrSizeMismatch, plaintextSize)
			}
			return 0, "", fmt.Errorf("crypto: read plaintext chunk %d: %w", chunkIndex, err)
		}

		hasher.Write(chunk)
		remaining -= toRead
		isFinal := remaining == 0

		nonce := deriveChunkNonce(baseNonce, chunkIndex)
		aad := buildChunkAAD(StreamVersion, chunkIndex, isFinal, objectKey)
		sealed := dekGCM.Seal(cipherBuf[:0], nonce[:], chunk, aad)

		if err := writeAll(dst, sealed); err != nil {
			return 0, "", fmt.Errorf("crypto: write ciphertext chunk %d: %w", chunkIndex, err)
		}
		written += int64(len(sealed))
		chunkIndex++
	}

	if err := ensureEOF(src); err != nil {
		return 0, "", err
	}

	return written, hex.EncodeToString(hasher.Sum(nil)), nil
}

// ReadHeader validates a 128-byte v2 stream header and unwraps the 32-byte DEK using kek and objectKey.
func ReadHeader(kek []byte, objectKey string, headerBytes []byte) (*StreamHeader, []byte, error) {
	if len(kek) != keySize {
		return nil, nil, ErrInvalidKey
	}
	if len(headerBytes) != HeaderSize {
		return nil, nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidHeader, HeaderSize, len(headerBytes))
	}
	if !bytes.Equal(headerBytes[0:8], streamMagic[:]) {
		return nil, nil, fmt.Errorf("%w: bad magic", ErrInvalidHeader)
	}

	version := binary.BigEndian.Uint16(headerBytes[8:10])
	if version != StreamVersion {
		return nil, nil, fmt.Errorf("%w: version %d", ErrUnsupportedFormat, version)
	}

	chunkSize := binary.BigEndian.Uint32(headerBytes[10:14])
	if chunkSize == 0 || chunkSize > maxChunkSize {
		return nil, nil, fmt.Errorf("%w: invalid chunk size %d", ErrInvalidHeader, chunkSize)
	}

	flags := binary.BigEndian.Uint16(headerBytes[14:16])
	if flags != 0 {
		return nil, nil, fmt.Errorf("%w: unsupported flags %d", ErrUnsupportedFormat, flags)
	}

	h := &StreamHeader{
		Version:       version,
		ChunkSize:     chunkSize,
		Flags:         flags,
		PlaintextSize: binary.BigEndian.Uint64(headerBytes[88:96]),
	}
	if h.PlaintextSize > math.MaxInt64 {
		return nil, nil, fmt.Errorf("%w: plaintext size exceeds int64", ErrInvalidHeader)
	}

	copy(h.HeaderNonce[:], headerBytes[16:28])
	copy(h.WrappedDEK[:], headerBytes[28:76])
	copy(h.BaseNonce[:], headerBytes[76:88])

	kekGCM, err := newAESGCM(kek)
	if err != nil {
		return nil, nil, err
	}

	dek, err := kekGCM.Open(nil, h.HeaderNonce[:], h.WrappedDEK[:], headerAAD(objectKey))
	if err != nil {
		return nil, nil, fmt.Errorf("%w: unwrap DEK: %v", ErrAuthFailed, err)
	}
	if len(dek) != keySize {
		clear(dek)
		return nil, nil, fmt.Errorf("%w: invalid unwrapped DEK length %d", ErrInvalidHeader, len(dek))
	}

	return h, dek, nil
}

// DecryptStream reads a complete v2 encrypted stream from src, authenticates and decrypts
// every chunk, writes plaintext to dst, and verifies that no trailing bytes remain in src.
func DecryptStream(kek []byte, objectKey string, src io.Reader, dst io.Writer) error {
	if len(kek) != keySize {
		return ErrInvalidKey
	}
	if src == nil || dst == nil {
		return errors.New("crypto: source or destination is nil")
	}

	var hdrBuf [HeaderSize]byte
	if _, err := io.ReadFull(src, hdrBuf[:]); err != nil {
		return fmt.Errorf("crypto: read header: %w", err)
	}

	h, dek, err := ReadHeader(kek, objectKey, hdrBuf[:])
	if err != nil {
		return err
	}
	defer clear(dek)

	if h.PlaintextSize == 0 {
		return ensureStreamEOF(src)
	}

	dekGCM, err := newAESGCM(dek)
	if err != nil {
		return err
	}

	cs := uint64(h.ChunkSize)
	cipherBuf := make([]byte, int(h.ChunkSize)+GCMTagSize)
	plainBuf := make([]byte, 0, int(h.ChunkSize))

	remaining := h.PlaintextSize
	var chunkIndex uint64

	for remaining > 0 {
		plainLen := cs
		if remaining < plainLen {
			plainLen = remaining
		}
		cipherLen := int(plainLen) + GCMTagSize
		ct := cipherBuf[:cipherLen]

		if _, err := io.ReadFull(src, ct); err != nil {
			return fmt.Errorf("crypto: read ciphertext chunk %d: %w", chunkIndex, err)
		}

		remaining -= plainLen
		isFinal := remaining == 0

		nonce := deriveChunkNonce(h.BaseNonce, chunkIndex)
		aad := buildChunkAAD(h.Version, chunkIndex, isFinal, objectKey)
		pt, err := dekGCM.Open(plainBuf[:0], nonce[:], ct, aad)
		if err != nil {
			return fmt.Errorf("%w: decrypt chunk %d: %v", ErrAuthFailed, chunkIndex, err)
		}

		if err := writeAll(dst, pt); err != nil {
			return fmt.Errorf("crypto: write plaintext chunk %d: %w", chunkIndex, err)
		}
		chunkIndex++
	}

	return ensureStreamEOF(src)
}

// CipherRangeForPlainRange computes the exact ciphertext byte offset, ciphertext byte length,
// chunk bounds, and initial plaintext skip offset required to decrypt the inclusive plaintext
// byte range [start, end].
func CipherRangeForPlainRange(h *StreamHeader, start, end int64) (cipherOffset int64, cipherLength int64, startChunk uint64, endChunk uint64, skipFirst int64) {
	if h == nil || h.ChunkSize == 0 || h.PlaintextSize == 0 || start < 0 || end < start || uint64(start) >= h.PlaintextSize {
		return 0, 0, 0, 0, 0
	}

	plainSize := int64(h.PlaintextSize)
	if end >= plainSize {
		end = plainSize - 1
	}

	cs := int64(h.ChunkSize)
	encChunkSize := cs + int64(GCMTagSize)

	startChunk = uint64(start / cs)
	endChunk = uint64(end / cs)
	skipFirst = start % cs

	cipherOffset = int64(HeaderSize) + int64(startChunk)*encChunkSize

	startChunkPlainStart := int64(startChunk) * cs
	endChunkPlainEnd := (int64(endChunk) + 1) * cs
	if endChunkPlainEnd > plainSize {
		endChunkPlainEnd = plainSize
	}

	plainBytesInChunks := endChunkPlainEnd - startChunkPlainStart
	numChunks := int64(endChunk-startChunk) + 1
	cipherLength = plainBytesInChunks + numChunks*int64(GCMTagSize)

	return cipherOffset, cipherLength, startChunk, endChunk, skipFirst
}

// DecryptChunkRange decrypts ciphertext chunks startChunk..endChunk from cipherSrc (positioned
// at cipherOffset) and writes exactly plainLen plaintext bytes starting at skipFirst to dst.
func DecryptChunkRange(h *StreamHeader, dek []byte, objectKey string, startChunk, endChunk uint64, skipFirst, plainLen int64, cipherSrc io.Reader, dst io.Writer) error {
	if h == nil {
		return ErrInvalidHeader
	}
	if len(dek) != keySize {
		return ErrInvalidKey
	}
	if h.ChunkSize == 0 || h.ChunkSize > maxChunkSize {
		return fmt.Errorf("%w: invalid chunk size %d", ErrInvalidHeader, h.ChunkSize)
	}
	if plainLen < 0 || skipFirst < 0 {
		return fmt.Errorf("%w: negative skipFirst or plainLen", ErrInvalidRange)
	}
	if plainLen == 0 {
		return nil
	}
	if cipherSrc == nil || dst == nil {
		return errors.New("crypto: source or destination is nil")
	}
	if h.PlaintextSize == 0 {
		return fmt.Errorf("%w: empty file cannot satisfy non-zero range", ErrInvalidRange)
	}

	cs := uint64(h.ChunkSize)
	totalChunks := (h.PlaintextSize-1)/cs + 1
	lastChunkIndex := totalChunks - 1

	if startChunk > endChunk || endChunk > lastChunkIndex {
		return fmt.Errorf("%w: chunk bounds [%d, %d] out of range [0, %d]", ErrInvalidRange, startChunk, endChunk, lastChunkIndex)
	}
	if uint64(skipFirst) >= cs {
		return fmt.Errorf("%w: skipFirst %d >= chunkSize %d", ErrInvalidRange, skipFirst, cs)
	}

	startPlainOffset := startChunk*cs + uint64(skipFirst)
	if startPlainOffset > h.PlaintextSize || uint64(plainLen) > h.PlaintextSize-startPlainOffset {
		return fmt.Errorf("%w: requested range exceeds plaintext size", ErrInvalidRange)
	}

	dekGCM, err := newAESGCM(dek)
	if err != nil {
		return err
	}

	cipherBuf := make([]byte, int(h.ChunkSize)+GCMTagSize)
	plainBuf := make([]byte, 0, int(h.ChunkSize))
	remainingToWrite := plainLen

	for chunkIdx := startChunk; chunkIdx <= endChunk; chunkIdx++ {
		chunkPlainLen := cs
		if chunkIdx == lastChunkIndex {
			chunkPlainLen = h.PlaintextSize - chunkIdx*cs
		}
		chunkCipherLen := int(chunkPlainLen) + GCMTagSize
		ct := cipherBuf[:chunkCipherLen]

		if _, err := io.ReadFull(cipherSrc, ct); err != nil {
			return fmt.Errorf("crypto: read range chunk %d: %w", chunkIdx, err)
		}

		isFinal := chunkIdx == lastChunkIndex
		nonce := deriveChunkNonce(h.BaseNonce, chunkIdx)
		aad := buildChunkAAD(h.Version, chunkIdx, isFinal, objectKey)

		pt, err := dekGCM.Open(plainBuf[:0], nonce[:], ct, aad)
		if err != nil {
			return fmt.Errorf("%w: decrypt range chunk %d: %v", ErrAuthFailed, chunkIdx, err)
		}

		sliceStart := int64(0)
		if chunkIdx == startChunk {
			sliceStart = skipFirst
		}
		if sliceStart > int64(len(pt)) {
			return fmt.Errorf("%w: skipFirst %d exceeds chunk plaintext length %d", ErrInvalidRange, sliceStart, len(pt))
		}

		avail := int64(len(pt)) - sliceStart
		toWrite := remainingToWrite
		if avail < toWrite {
			toWrite = avail
		}
		if toWrite > 0 {
			if err := writeAll(dst, pt[sliceStart:sliceStart+toWrite]); err != nil {
				return fmt.Errorf("crypto: write range chunk %d: %w", chunkIdx, err)
			}
			remainingToWrite -= toWrite
		}
	}

	if remainingToWrite != 0 {
		return fmt.Errorf("%w: %d bytes remaining unwritten after endChunk %d", ErrInvalidRange, remainingToWrite, endChunk)
	}
	return nil
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: create AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto: create GCM: %w", err)
	}
	return gcm, nil
}

func headerAAD(objectKey string) []byte {
	aad := make([]byte, len(headerAADPrefix)+len(objectKey))
	copy(aad, headerAADPrefix)
	copy(aad[len(headerAADPrefix):], objectKey)
	return aad
}

func deriveChunkNonce(baseNonce [nonceSize]byte, chunkIndex uint64) [nonceSize]byte {
	var nonce [nonceSize]byte
	copy(nonce[:], baseNonce[:])
	var idxBuf [8]byte
	binary.BigEndian.PutUint64(idxBuf[:], chunkIndex)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= idxBuf[i]
	}
	return nonce
}

func buildChunkAAD(version uint16, chunkIndex uint64, isFinal bool, objectKey string) []byte {
	aad := make([]byte, 2+8+1+len(objectKey))
	binary.BigEndian.PutUint16(aad[0:2], version)
	binary.BigEndian.PutUint64(aad[2:10], chunkIndex)
	if isFinal {
		aad[10] = 1
	}
	copy(aad[11:], objectKey)
	return aad
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

// ensureEOF checks that a plaintext source has no additional bytes beyond plaintextSize.
func ensureEOF(r io.Reader) error {
	var extra [1]byte
	n, err := io.ReadFull(r, extra[:])
	if n > 0 {
		return fmt.Errorf("%w: source longer than declared plaintext size", ErrSizeMismatch)
	}
	if errors.Is(err, io.EOF) {
		return nil
	}
	return fmt.Errorf("crypto: verify plaintext EOF: %w", err)
}

// ensureStreamEOF checks that a ciphertext stream has no trailing bytes after the final chunk.
func ensureStreamEOF(r io.Reader) error {
	var extra [1]byte
	n, err := io.ReadFull(r, extra[:])
	if n > 0 {
		return ErrTrailingData
	}
	if errors.Is(err, io.EOF) {
		return nil
	}
	return fmt.Errorf("crypto: verify stream EOF: %w", err)
}
