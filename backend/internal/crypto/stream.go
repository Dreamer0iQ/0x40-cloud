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
	"sync"

	"github.com/klauspost/compress/zstd"
)

const (
	HeaderSize       = 128
	DefaultChunkSize = 64 * 1024
	GCMTagSize       = 16
	StreamVersion    = uint16(2)

	// Header flag bitmask definitions for the frozen 0X40V2 binary format.
	FlagE2EE         uint16 = 1 << 0
	FlagExtHeader    uint16 = 1 << 1
	FlagCompressed   uint16 = 1 << 2
	MaxExtHeaderSize uint32 = 64 * 1024

	// Extended header TLV entry types.
	TLVTypeHybridKEM   uint16 = 0x0001
	TLVTypeRecipientFP uint16 = 0x0002

	keySize         = 32
	nonceSize       = 12
	wrappedDEKSize  = keySize + GCMTagSize // 48 bytes
	minChunkSize    = 4 * 1024             // 4 KiB floor prevents 17x tiny-chunk ciphertext amplification
	maxChunkSize    = 16 * 1024 * 1024     // 16 MiB safety cap against corrupted headers
	headerAADPrefix = "0x40-v2-hdr:"

	zstdDecompressRatio uint64 = 100
	zstdDecompressCap   int64  = 4 << 30 // 4 GiB hard ceiling
	zstdDecoderMaxWin   uint64 = 64 << 20
)

// zstdDecompressFloor is a package variable so unit tests can exercise the bomb cap quickly.
var zstdDecompressFloor int64 = 128 << 20 // 128 MiB minimum allowance

var (
	plainChunkPool = sync.Pool{
		New: func() any {
			b := make([]byte, DefaultChunkSize)
			return &b
		},
	}
	cipherChunkPool = sync.Pool{
		New: func() any {
			b := make([]byte, DefaultChunkSize+GCMTagSize)
			return &b
		},
	}
)

func getPlainChunkBuf(size int) ([]byte, *[]byte) {
	if size == DefaultChunkSize {
		bp := plainChunkPool.Get().(*[]byte)
		return (*bp)[:size], bp
	}
	return make([]byte, size), nil
}

func putPlainChunkBuf(buf []byte, bp *[]byte) {
	clear(buf)
	if bp != nil {
		b := (*bp)[:cap(*bp)]
		clear(b)
		*bp = b[:DefaultChunkSize]
		plainChunkPool.Put(bp)
	}
}

func getCipherChunkBuf(size int) ([]byte, *[]byte) {
	if size == DefaultChunkSize+GCMTagSize {
		bp := cipherChunkPool.Get().(*[]byte)
		return (*bp)[:size], bp
	}
	return make([]byte, size), nil
}

func putCipherChunkBuf(buf []byte, bp *[]byte) {
	clear(buf)
	if bp != nil {
		b := (*bp)[:cap(*bp)]
		clear(b)
		*bp = b[:DefaultChunkSize+GCMTagSize]
		cipherChunkPool.Put(bp)
	}
}

var (
	streamMagic = [8]byte{'0', 'X', '4', '0', 'V', '2', 0x00, 0x00}

	ErrInvalidKey        = errors.New("crypto: invalid key length (expected 32 bytes)")
	ErrInvalidHeader     = errors.New("crypto: invalid stream header")
	ErrUnsupportedFormat = errors.New("crypto: unsupported stream version or flags")
	ErrAuthFailed        = errors.New("crypto: authentication failed")
	ErrSizeMismatch      = errors.New("crypto: plaintext size mismatch")
	ErrTrailingData      = errors.New("crypto: unexpected trailing data in stream")
	ErrInvalidRange      = errors.New("crypto: invalid decrypt chunk range")
	ErrE2EEFile          = errors.New("crypto: file is encrypted with an offline E2EE/PQ key")
	ErrUnknownKEKID      = errors.New("crypto: unknown KEK ID")
)

// TLVEntry represents a single Type-Length-Value item in the extended 0X40V2 header.
type TLVEntry struct {
	Type  uint16
	Value []byte
}

// EncodeTLV encodes TLV entries into the wire format:
// repeated [type uint16 BE | length uint16 BE | value (length bytes)].
func EncodeTLV(entries []TLVEntry) ([]byte, error) {
	total := 0
	for i, e := range entries {
		if len(e.Value) > math.MaxUint16 {
			return nil, fmt.Errorf("%w: TLV entry %d value length %d exceeds uint16 max", ErrInvalidHeader, i, len(e.Value))
		}
		entryLen := 4 + len(e.Value)
		if entryLen > int(MaxExtHeaderSize)-total {
			return nil, fmt.Errorf("%w: encoded TLV exceeds max extended header size %d", ErrInvalidHeader, MaxExtHeaderSize)
		}
		total += entryLen
	}
	out := make([]byte, total)
	off := 0
	for _, e := range entries {
		binary.BigEndian.PutUint16(out[off:off+2], e.Type)
		binary.BigEndian.PutUint16(out[off+2:off+4], uint16(len(e.Value)))
		off += 4
		off += copy(out[off:], e.Value)
	}
	return out, nil
}

// ParseTLV decodes a TLV byte sequence with strict bounds checking, rejecting
// truncated headers, truncated values, and trailing bytes.
func ParseTLV(data []byte) ([]TLVEntry, error) {
	var entries []TLVEntry
	off := 0
	for off < len(data) {
		if len(data)-off < 4 {
			return nil, fmt.Errorf("%w: truncated TLV entry header at offset %d", ErrInvalidHeader, off)
		}
		t := binary.BigEndian.Uint16(data[off : off+2])
		l := int(binary.BigEndian.Uint16(data[off+2 : off+4]))
		off += 4
		if len(data)-off < l {
			return nil, fmt.Errorf("%w: truncated TLV value for type 0x%04x (expected %d bytes, got %d)", ErrInvalidHeader, t, l, len(data)-off)
		}
		val := make([]byte, l)
		copy(val, data[off:off+l])
		entries = append(entries, TLVEntry{
			Type:  t,
			Value: val,
		})
		off += l
	}
	return entries, nil
}

type StreamHeader struct {
	Version       uint16
	ChunkSize     uint32
	Flags         uint16
	HeaderNonce   [12]byte
	WrappedDEK    [48]byte
	BaseNonce     [12]byte
	PlaintextSize uint64
	KEKID         uint32
	ExtHeaderLen  uint32
}

// EncryptedSize returns the exact ciphertext size in bytes (including the 128-byte header)
// for a stream with the given plaintextSize and chunkSize.
func EncryptedSize(plaintextSize int64, chunkSize uint32) int64 {
	return EncryptedSizeWithExt(plaintextSize, chunkSize, 0)
}

// EncryptedSizeWithExt returns the exact ciphertext size in bytes (including the 128-byte
// fixed header and extHeaderLen-byte extended TLV header) for a stream with the given
// plaintextSize and chunkSize.
func EncryptedSizeWithExt(plaintextSize int64, chunkSize uint32, extHeaderLen uint32) int64 {
	base := int64(HeaderSize) + int64(extHeaderLen)
	if plaintextSize <= 0 {
		return base
	}
	if chunkSize == 0 {
		chunkSize = DefaultChunkSize
	}
	cs := int64(chunkSize)
	numChunks := (plaintextSize-1)/cs + 1
	return base + plaintextSize + numChunks*int64(GCMTagSize)
}

// EncryptStream encrypts plaintextSize bytes from src into dst using v2 envelope
// chunked AES-256-GCM encryption bound to objectKey with KEKID=0. It simultaneously
// computes the plaintext SHA-256 hex digest and verifies that src yields exactly plaintextSize bytes.
func EncryptStream(kek []byte, objectKey string, plaintextSize int64, src io.Reader, dst io.Writer) (encryptedSize int64, sha256Hex string, err error) {
	return EncryptStreamWithKEK(kek, 0, objectKey, plaintextSize, src, dst)
}

// EncryptStreamWithKEK encrypts plaintextSize bytes from src into dst using v2 envelope
// chunked AES-256-GCM encryption bound to objectKey and tagged with kekID in hdr[96:100]
// and authenticated via buildHeaderAAD.
func EncryptStreamWithKEK(kek []byte, kekID uint32, objectKey string, plaintextSize int64, src io.Reader, dst io.Writer) (encryptedSize int64, sha256Hex string, err error) {
	return encryptStreamInternal(kek, kekID, 0, nil, objectKey, plaintextSize, src, dst)
}

// EncryptStreamWithKeyRing encrypts plaintextSize bytes from src into dst using the
// currently active KEK and KEKID from kr.
func EncryptStreamWithKeyRing(kr *KeyRing, objectKey string, plaintextSize int64, src io.Reader, dst io.Writer) (int64, string, error) {
	if kr == nil {
		return 0, "", ErrInvalidKey
	}
	kekID, kek := kr.Active()
	if len(kek) != keySize {
		clear(kek)
		return 0, "", ErrInvalidKey
	}
	defer clear(kek)
	return EncryptStreamWithKEK(kek, kekID, objectKey, plaintextSize, src, dst)
}

// EncryptStreamPQ encrypts plaintextSize bytes from src into dst as a 0X40V2 stream
// protected by a hybrid X25519 + ML-KEM-768 encapsulation to recipientPub stored in
// the extended TLV header (FlagE2EE | FlagExtHeader).
func EncryptStreamPQ(recipientPub *HybridPublicKey, objectKey string, plaintextSize int64, src io.Reader, dst io.Writer) (encryptedSize int64, sha256Hex string, err error) {
	if recipientPub == nil || recipientPub.x25519 == nil || recipientPub.mlkem == nil {
		return 0, "", ErrInvalidPQKey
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

	wrapKey, kemCT, err := EncapsulateHybrid(recipientPub, PQStreamKEMContext)
	if err != nil {
		return 0, "", err
	}
	defer clear(wrapKey)

	fp := recipientPub.FingerprintBytes()
	extHeader, err := EncodeTLV([]TLVEntry{
		{Type: TLVTypeHybridKEM, Value: kemCT},
		{Type: TLVTypeRecipientFP, Value: fp[:]},
	})
	if err != nil {
		return 0, "", err
	}

	return encryptStreamInternal(wrapKey, 0, FlagE2EE|FlagExtHeader, extHeader, objectKey, plaintextSize, src, dst)
}

func encryptStreamInternal(wrapKey []byte, kekID uint32, flags uint16, extHeader []byte, objectKey string, plaintextSize int64, src io.Reader, dst io.Writer) (encryptedSize int64, sha256Hex string, err error) {
	if len(wrapKey) != keySize {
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
	if len(extHeader) > int(MaxExtHeaderSize) {
		return 0, "", fmt.Errorf("%w: extended header length %d exceeds max %d", ErrInvalidHeader, len(extHeader), MaxExtHeaderSize)
	}
	extHeaderLen := uint32(len(extHeader))
	if (extHeaderLen > 0) != ((flags & FlagExtHeader) != 0) {
		return 0, "", fmt.Errorf("%w: inconsistent FlagExtHeader (0x%04x) and extHeaderLen (%d)", ErrInvalidHeader, flags, extHeaderLen)
	}

	kekGCM, err := newAESGCM(wrapKey)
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

	var extHeaderHash []byte
	if extHeaderLen > 0 {
		sum := sha256.Sum256(extHeader)
		extHeaderHash = sum[:]
	}

	aad := buildHeaderAAD(objectKey, StreamVersion, DefaultChunkSize, flags, baseNonce, uint64(plaintextSize), kekID, extHeaderLen, extHeaderHash)
	wrappedDEK := kekGCM.Seal(nil, headerNonce[:], dek, aad)
	if len(wrappedDEK) != wrappedDEKSize {
		return 0, "", errors.New("crypto: unexpected wrapped DEK length")
	}

	var hdr [HeaderSize]byte
	copy(hdr[0:8], streamMagic[:])
	binary.BigEndian.PutUint16(hdr[8:10], StreamVersion)
	binary.BigEndian.PutUint32(hdr[10:14], DefaultChunkSize)
	binary.BigEndian.PutUint16(hdr[14:16], flags)
	copy(hdr[16:28], headerNonce[:])
	copy(hdr[28:76], wrappedDEK)
	copy(hdr[76:88], baseNonce[:])
	binary.BigEndian.PutUint64(hdr[88:96], uint64(plaintextSize))
	binary.BigEndian.PutUint32(hdr[96:100], kekID)
	binary.BigEndian.PutUint32(hdr[100:104], extHeaderLen)
	// hdr[104:128] remains 24 zero bytes (Reserved).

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
		if extHeaderLen > 0 {
			if err := writeAll(dst, extHeader); err != nil {
				return 0, "", fmt.Errorf("crypto: write extended header: %w", err)
			}
		}
		return int64(HeaderSize) + int64(extHeaderLen), hex.EncodeToString(hasher.Sum(nil)), nil
	}

	if err := writeAll(dst, hdr[:]); err != nil {
		return 0, "", fmt.Errorf("crypto: write header: %w", err)
	}
	if extHeaderLen > 0 {
		if err := writeAll(dst, extHeader); err != nil {
			return 0, "", fmt.Errorf("crypto: write extended header: %w", err)
		}
	}
	written := int64(HeaderSize) + int64(extHeaderLen)

	dekGCM, err := newAESGCM(dek)
	if err != nil {
		return 0, "", err
	}

	plainBuf, plainBP := getPlainChunkBuf(DefaultChunkSize)
	defer putPlainChunkBuf(plainBuf, plainBP)
	cipherBacking, cipherBP := getCipherChunkBuf(DefaultChunkSize + GCMTagSize)
	defer putCipherChunkBuf(cipherBacking, cipherBP)
	cipherBuf := cipherBacking[:0]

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
		chunkAAD := buildChunkAAD(StreamVersion, chunkIndex, isFinal, objectKey)
		sealed := dekGCM.Seal(cipherBuf[:0], nonce[:], chunk, chunkAAD)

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

// ParseHeaderMetadata parses and validates the fixed 128-byte 0X40V2 header without
// unwrapping the DEK, allowing callers to inspect Flags, KEKID, and ExtHeaderLen first.
func ParseHeaderMetadata(headerBytes []byte) (*StreamHeader, error) {
	return parseHeaderFields(headerBytes)
}

// ReadHeader validates a 128-byte v2 stream header (with ExtHeaderLen == 0) and unwraps
// the 32-byte DEK using kek and objectKey.
func ReadHeader(kek []byte, objectKey string, headerBytes []byte) (*StreamHeader, []byte, error) {
	return ReadHeaderWithExt(kek, objectKey, headerBytes, nil)
}

// ReadHeaderWithExt validates a 128-byte v2 stream header together with any extended TLV
// header bytes (when ExtHeaderLen > 0), authenticates all header metadata (and SHA-256 of
// extHeaderBytes when present) via GCM AAD, and unwraps the 32-byte DEK.
func ReadHeaderWithExt(kek []byte, objectKey string, headerBytes []byte, extHeaderBytes []byte) (*StreamHeader, []byte, error) {
	if len(kek) != keySize {
		return nil, nil, ErrInvalidKey
	}

	h, err := parseHeaderFields(headerBytes)
	if err != nil {
		return nil, nil, err
	}

	dek, err := unwrapHeaderDEK(kek, objectKey, h, extHeaderBytes)
	if err != nil {
		return nil, nil, err
	}

	return h, dek, nil
}

// ReadHeaderWithKeyRing parses a 128-byte 0X40V2 header, rejects offline E2EE files with
// ErrE2EEFile, selects the KEK matching h.KEKID from kr (returning ErrUnknownKEKID if absent),
// and unwraps the 32-byte DEK.
func ReadHeaderWithKeyRing(kr *KeyRing, objectKey string, headerBytes, extHeaderBytes []byte) (*StreamHeader, []byte, error) {
	if kr == nil {
		return nil, nil, ErrInvalidKey
	}

	h, err := parseHeaderFields(headerBytes)
	if err != nil {
		return nil, nil, err
	}
	if h.Flags&FlagE2EE != 0 {
		return nil, nil, ErrE2EEFile
	}

	kek, ok := kr.Key(h.KEKID)
	if !ok {
		return nil, nil, fmt.Errorf("%w: %d", ErrUnknownKEKID, h.KEKID)
	}
	defer clear(kek)

	dek, err := unwrapHeaderDEK(kek, objectKey, h, extHeaderBytes)
	if err != nil {
		return nil, nil, err
	}
	return h, dek, nil
}

// UnwrapDEKWithKeyRing rejects offline E2EE headers with ErrE2EEFile, selects the KEK
// matching h.KEKID from kr (returning ErrUnknownKEKID if absent), and unwraps the 32-byte DEK
// directly from an already-parsed StreamHeader (e.g., from HeaderCache).
func UnwrapDEKWithKeyRing(kr *KeyRing, objectKey string, h *StreamHeader, extHeaderBytes []byte) ([]byte, error) {
	if kr == nil {
		return nil, ErrInvalidKey
	}
	if h == nil {
		return nil, ErrInvalidHeader
	}
	if h.Flags&FlagE2EE != 0 {
		return nil, ErrE2EEFile
	}

	kek, ok := kr.Key(h.KEKID)
	if !ok {
		return nil, fmt.Errorf("%w: %d", ErrUnknownKEKID, h.KEKID)
	}
	defer clear(kek)

	return unwrapHeaderDEK(kek, objectKey, h, extHeaderBytes)
}

// ReadHeaderPQ validates a 128-byte 0X40V2 header and extended TLV header for a PQ E2EE stream,
// decapsulates the hybrid X25519 + ML-KEM-768 ciphertext using recipientPriv, and unwraps the DEK.
func ReadHeaderPQ(recipientPriv *HybridPrivateKey, objectKey string, headerBytes, extHeaderBytes []byte) (*StreamHeader, []byte, error) {
	if recipientPriv == nil || recipientPriv.x25519 == nil || recipientPriv.mlkem == nil {
		return nil, nil, ErrInvalidPQKey
	}

	h, err := parseHeaderFields(headerBytes)
	if err != nil {
		return nil, nil, err
	}

	dek, err := unwrapHeaderPQ(recipientPriv, objectKey, h, extHeaderBytes)
	if err != nil {
		return nil, nil, err
	}
	return h, dek, nil
}

func parseHeaderFields(headerBytes []byte) (*StreamHeader, error) {
	if len(headerBytes) != HeaderSize {
		return nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidHeader, HeaderSize, len(headerBytes))
	}
	if !bytes.Equal(headerBytes[0:8], streamMagic[:]) {
		return nil, fmt.Errorf("%w: bad magic", ErrInvalidHeader)
	}

	version := binary.BigEndian.Uint16(headerBytes[8:10])
	if version != StreamVersion {
		return nil, fmt.Errorf("%w: version %d", ErrUnsupportedFormat, version)
	}

	chunkSize := binary.BigEndian.Uint32(headerBytes[10:14])
	if chunkSize < minChunkSize || chunkSize > maxChunkSize {
		return nil, fmt.Errorf("%w: invalid chunk size %d", ErrInvalidHeader, chunkSize)
	}

	flags := binary.BigEndian.Uint16(headerBytes[14:16])
	const knownFlags = FlagE2EE | FlagExtHeader | FlagCompressed
	if flags&^knownFlags != 0 {
		return nil, fmt.Errorf("%w: unsupported flags 0x%04x", ErrUnsupportedFormat, flags)
	}

	plaintextSize := binary.BigEndian.Uint64(headerBytes[88:96])
	if plaintextSize > math.MaxInt64 {
		return nil, fmt.Errorf("%w: plaintext size exceeds int64", ErrInvalidHeader)
	}

	kekID := binary.BigEndian.Uint32(headerBytes[96:100])
	extHeaderLen := binary.BigEndian.Uint32(headerBytes[100:104])
	if extHeaderLen > MaxExtHeaderSize {
		return nil, fmt.Errorf("%w: extended header length %d exceeds max %d", ErrInvalidHeader, extHeaderLen, MaxExtHeaderSize)
	}
	if (extHeaderLen > 0) != ((flags & FlagExtHeader) != 0) {
		return nil, fmt.Errorf("%w: inconsistent FlagExtHeader (0x%04x) and extHeaderLen (%d)", ErrInvalidHeader, flags, extHeaderLen)
	}
	if !isAllZero(headerBytes[104:128]) {
		return nil, fmt.Errorf("%w: non-zero reserved header bytes", ErrInvalidHeader)
	}

	h := &StreamHeader{
		Version:       version,
		ChunkSize:     chunkSize,
		Flags:         flags,
		PlaintextSize: plaintextSize,
		KEKID:         kekID,
		ExtHeaderLen:  extHeaderLen,
	}
	copy(h.HeaderNonce[:], headerBytes[16:28])
	copy(h.WrappedDEK[:], headerBytes[28:76])
	copy(h.BaseNonce[:], headerBytes[76:88])

	return h, nil
}

func unwrapHeaderDEK(kek []byte, objectKey string, h *StreamHeader, extHeaderBytes []byte) ([]byte, error) {
	var extHeaderHash []byte
	if h.ExtHeaderLen > 0 {
		if uint32(len(extHeaderBytes)) != h.ExtHeaderLen {
			return nil, fmt.Errorf("%w: extended header length mismatch (expected %d, got %d)", ErrInvalidHeader, h.ExtHeaderLen, len(extHeaderBytes))
		}
		sum := sha256.Sum256(extHeaderBytes)
		extHeaderHash = sum[:]
	} else if len(extHeaderBytes) != 0 {
		return nil, fmt.Errorf("%w: unexpected extended header bytes (%d) when extHeaderLen is 0", ErrInvalidHeader, len(extHeaderBytes))
	}

	kekGCM, err := newAESGCM(kek)
	if err != nil {
		return nil, err
	}

	aad := buildHeaderAAD(objectKey, h.Version, h.ChunkSize, h.Flags, h.BaseNonce, h.PlaintextSize, h.KEKID, h.ExtHeaderLen, extHeaderHash)
	dek, err := kekGCM.Open(nil, h.HeaderNonce[:], h.WrappedDEK[:], aad)
	if err != nil {
		return nil, fmt.Errorf("%w: unwrap DEK: %v", ErrAuthFailed, err)
	}
	if len(dek) != keySize {
		clear(dek)
		return nil, fmt.Errorf("%w: invalid unwrapped DEK length %d", ErrInvalidHeader, len(dek))
	}
	return dek, nil
}

func unwrapHeaderPQ(recipientPriv *HybridPrivateKey, objectKey string, h *StreamHeader, extHeaderBytes []byte) ([]byte, error) {
	if h.Flags&FlagE2EE == 0 {
		return nil, fmt.Errorf("%w: stream is not E2EE/PQ encrypted", ErrUnsupportedFormat)
	}
	if h.Flags&FlagExtHeader == 0 || h.ExtHeaderLen == 0 {
		return nil, fmt.Errorf("%w: PQ stream missing extended TLV header", ErrInvalidHeader)
	}
	if uint32(len(extHeaderBytes)) != h.ExtHeaderLen {
		return nil, fmt.Errorf("%w: extended header length mismatch (expected %d, got %d)", ErrInvalidHeader, h.ExtHeaderLen, len(extHeaderBytes))
	}

	entries, err := ParseTLV(extHeaderBytes)
	if err != nil {
		return nil, err
	}

	var (
		kemCT      []byte
		hasKEM     bool
		recipFP    []byte
		hasRecipFP bool
	)
	for _, entry := range entries {
		switch entry.Type {
		case TLVTypeHybridKEM:
			if hasKEM {
				return nil, fmt.Errorf("%w: duplicate hybrid KEM TLV entry", ErrInvalidHeader)
			}
			kemCT = entry.Value
			hasKEM = true
		case TLVTypeRecipientFP:
			if hasRecipFP {
				return nil, fmt.Errorf("%w: duplicate recipient fingerprint TLV entry", ErrInvalidHeader)
			}
			recipFP = entry.Value
			hasRecipFP = true
		}
	}
	if !hasKEM {
		return nil, fmt.Errorf("%w: missing hybrid KEM TLV entry", ErrInvalidHeader)
	}
	if hasRecipFP {
		if len(recipFP) != 8 {
			return nil, fmt.Errorf("%w: invalid recipient fingerprint TLV length %d", ErrInvalidHeader, len(recipFP))
		}
		wantFP := recipientPriv.Public().FingerprintBytes()
		if !bytes.Equal(recipFP, wantFP[:]) {
			return nil, fmt.Errorf("%w: recipient key fingerprint mismatch", ErrAuthFailed)
		}
	}

	wrapKey, err := DecapsulateHybrid(recipientPriv, kemCT, PQStreamKEMContext)
	if err != nil {
		return nil, err
	}
	defer clear(wrapKey)

	return unwrapHeaderDEK(wrapKey, objectKey, h, extHeaderBytes)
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

	h, err := parseHeaderFields(hdrBuf[:])
	if err != nil {
		return err
	}

	var extHeaderBytes []byte
	if h.ExtHeaderLen > 0 {
		extHeaderBytes = make([]byte, h.ExtHeaderLen)
		if _, err := io.ReadFull(src, extHeaderBytes); err != nil {
			return fmt.Errorf("crypto: read extended header: %w", err)
		}
	}

	dek, err := unwrapHeaderDEK(kek, objectKey, h, extHeaderBytes)
	if err != nil {
		return err
	}
	defer clear(dek)

	return decryptChunks(h, dek, objectKey, src, dst)
}

// DecryptStreamWithKeyRing reads a complete 0X40V2 encrypted stream from src, rejects
// offline E2EE files with ErrE2EEFile, selects the KEK for h.KEKID from kr, and decrypts
// every chunk to dst while verifying no trailing bytes remain in src.
func DecryptStreamWithKeyRing(kr *KeyRing, objectKey string, src io.Reader, dst io.Writer) error {
	if kr == nil {
		return ErrInvalidKey
	}
	if src == nil || dst == nil {
		return errors.New("crypto: source or destination is nil")
	}

	var hdrBuf [HeaderSize]byte
	if _, err := io.ReadFull(src, hdrBuf[:]); err != nil {
		return fmt.Errorf("crypto: read header: %w", err)
	}

	h, err := parseHeaderFields(hdrBuf[:])
	if err != nil {
		return err
	}
	if h.Flags&FlagE2EE != 0 {
		return ErrE2EEFile
	}

	var extHeaderBytes []byte
	if h.ExtHeaderLen > 0 {
		extHeaderBytes = make([]byte, h.ExtHeaderLen)
		if _, err := io.ReadFull(src, extHeaderBytes); err != nil {
			return fmt.Errorf("crypto: read extended header: %w", err)
		}
	}

	kek, ok := kr.Key(h.KEKID)
	if !ok {
		return fmt.Errorf("%w: %d", ErrUnknownKEKID, h.KEKID)
	}
	defer clear(kek)

	dek, err := unwrapHeaderDEK(kek, objectKey, h, extHeaderBytes)
	if err != nil {
		return err
	}
	defer clear(dek)

	return decryptChunks(h, dek, objectKey, src, dst)
}

// DecryptStreamPQ reads a complete PQ E2EE 0X40V2 stream from src, decapsulates the
// hybrid X25519 + ML-KEM-768 TLV header using recipientPriv, unwraps the DEK, and
// authenticates/decrypts every chunk to dst while verifying no trailing bytes remain.
func DecryptStreamPQ(recipientPriv *HybridPrivateKey, objectKey string, src io.Reader, dst io.Writer) error {
	if recipientPriv == nil || recipientPriv.x25519 == nil || recipientPriv.mlkem == nil {
		return ErrInvalidPQKey
	}
	if src == nil || dst == nil {
		return errors.New("crypto: source or destination is nil")
	}

	var hdrBuf [HeaderSize]byte
	if _, err := io.ReadFull(src, hdrBuf[:]); err != nil {
		return fmt.Errorf("crypto: read header: %w", err)
	}

	h, err := parseHeaderFields(hdrBuf[:])
	if err != nil {
		return err
	}
	if h.Flags&FlagE2EE == 0 {
		return fmt.Errorf("%w: stream is not E2EE/PQ encrypted", ErrUnsupportedFormat)
	}
	if h.Flags&FlagExtHeader == 0 || h.ExtHeaderLen == 0 {
		return fmt.Errorf("%w: PQ stream missing extended TLV header", ErrInvalidHeader)
	}

	extHeaderBytes := make([]byte, h.ExtHeaderLen)
	if _, err := io.ReadFull(src, extHeaderBytes); err != nil {
		return fmt.Errorf("crypto: read extended header: %w", err)
	}

	dek, err := unwrapHeaderPQ(recipientPriv, objectKey, h, extHeaderBytes)
	if err != nil {
		return err
	}
	defer clear(dek)

	return decryptChunks(h, dek, objectKey, src, dst)
}

// DecryptChunksWithDEK authenticates and decrypts all ciphertext chunks from src
// (positioned right after the fixed/extended headers) using an already-validated header
// and unwrapped DEK, transparently decompressing Zstd streams when FlagCompressed is set.
func DecryptChunksWithDEK(h *StreamHeader, dek []byte, objectKey string, src io.Reader, dst io.Writer) error {
	if h == nil {
		return ErrInvalidHeader
	}
	if len(dek) != keySize {
		return ErrInvalidKey
	}
	if h.ChunkSize < minChunkSize || h.ChunkSize > maxChunkSize {
		return fmt.Errorf("%w: invalid chunk size %d", ErrInvalidHeader, h.ChunkSize)
	}
	if src == nil || dst == nil {
		return errors.New("crypto: source or destination is nil")
	}
	return decryptChunks(h, dek, objectKey, src, dst)
}

func maxDecompressedBytes(compressedSize uint64) int64 {
	floor := zstdDecompressFloor
	if floor <= 0 {
		floor = 128 << 20
	}
	if compressedSize >= uint64(zstdDecompressCap)/zstdDecompressRatio {
		return zstdDecompressCap
	}
	limit := int64(compressedSize * zstdDecompressRatio)
	if limit < floor {
		return floor
	}
	if limit > zstdDecompressCap {
		return zstdDecompressCap
	}
	return limit
}

func decryptChunks(h *StreamHeader, dek []byte, objectKey string, src io.Reader, dst io.Writer) error {
	if h.Flags&FlagCompressed == 0 {
		return decryptChunksRaw(h, dek, objectKey, src, dst)
	}
	return decryptChunksCompressed(h, dek, objectKey, src, dst)
}

func decryptChunksCompressed(h *StreamHeader, dek []byte, objectKey string, src io.Reader, dst io.Writer) error {
	pr, pw := io.Pipe()
	decErrCh := make(chan error, 1)
	go func() {
		err := decryptChunksRaw(h, dek, objectKey, src, pw)
		_ = pw.CloseWithError(err)
		decErrCh <- err
	}()

	zr, err := zstd.NewReader(pr,
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderMaxWindow(zstdDecoderMaxWin),
	)
	if err != nil {
		_ = pr.CloseWithError(err)
		<-decErrCh
		return fmt.Errorf("crypto: init zstd decoder: %w", err)
	}
	defer zr.Close()

	maxDecomp := maxDecompressedBytes(h.PlaintextSize)
	limited := io.LimitReader(zr, maxDecomp)
	written, copyErr := io.Copy(dst, limited)
	if copyErr == nil && written == maxDecomp {
		var probe [1]byte
		for {
			n, probeErr := zr.Read(probe[:])
			if n > 0 {
				copyErr = fmt.Errorf("%w: decompressed stream exceeds safety limit of %d bytes", ErrSizeMismatch, maxDecomp)
				break
			}
			if errors.Is(probeErr, io.EOF) {
				break
			}
			if probeErr != nil {
				copyErr = probeErr
				break
			}
		}
	}

	var trailingDecrypted int64
	if copyErr != nil {
		_ = pr.CloseWithError(copyErr)
	} else {
		// Drain pipe to guarantee decryptChunksRaw completes EOF verification before returning,
		// and fail closed if any unread decrypted bytes remain after zstd EOF.
		trailingDecrypted, _ = io.Copy(io.Discard, pr)
		_ = pr.Close()
	}

	decErr := <-decErrCh
	if decErr != nil {
		if errors.Is(decErr, ErrAuthFailed) || errors.Is(decErr, ErrTrailingData) || errors.Is(decErr, ErrInvalidHeader) {
			return decErr
		}
		if copyErr == nil {
			return decErr
		}
	}
	if copyErr != nil {
		if errors.Is(copyErr, ErrSizeMismatch) {
			return copyErr
		}
		if written > 0 && errors.Is(copyErr, zstd.ErrMagicMismatch) {
			return fmt.Errorf("%w: trailing non-zstd bytes after compressed frame: %v", ErrTrailingData, copyErr)
		}
		return fmt.Errorf("crypto: zstd decompress: %w", copyErr)
	}
	if trailingDecrypted > 0 {
		return fmt.Errorf("%w: %d unread compressed stream bytes after zstd EOF", ErrTrailingData, trailingDecrypted)
	}
	return nil
}

func decryptChunksRaw(h *StreamHeader, dek []byte, objectKey string, src io.Reader, dst io.Writer) error {
	if h.PlaintextSize == 0 {
		return ensureStreamEOF(src)
	}

	dekGCM, err := newAESGCM(dek)
	if err != nil {
		return err
	}

	cs := uint64(h.ChunkSize)
	cipherBuf, cipherBP := getCipherChunkBuf(int(h.ChunkSize) + GCMTagSize)
	defer putCipherChunkBuf(cipherBuf, cipherBP)
	plainBacking, plainBP := getPlainChunkBuf(int(h.ChunkSize))
	defer putPlainChunkBuf(plainBacking, plainBP)
	plainBuf := plainBacking[:0]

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
	if h == nil || h.Flags&FlagCompressed != 0 || h.ChunkSize < minChunkSize || h.ChunkSize > maxChunkSize || h.PlaintextSize == 0 || h.ExtHeaderLen > MaxExtHeaderSize || start < 0 || end < start || uint64(start) >= h.PlaintextSize {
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

	cipherOffset = int64(HeaderSize) + int64(h.ExtHeaderLen) + int64(startChunk)*encChunkSize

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
	if h.Flags&FlagCompressed != 0 {
		return fmt.Errorf("%w: range decryption is not supported for compressed streams", ErrUnsupportedFormat)
	}
	if len(dek) != keySize {
		return ErrInvalidKey
	}
	if h.ChunkSize < minChunkSize || h.ChunkSize > maxChunkSize {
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

	cipherBuf, cipherBP := getCipherChunkBuf(int(h.ChunkSize) + GCMTagSize)
	defer putCipherChunkBuf(cipherBuf, cipherBP)
	plainBacking, plainBP := getPlainChunkBuf(int(h.ChunkSize))
	defer putPlainChunkBuf(plainBacking, plainBP)
	plainBuf := plainBacking[:0]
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

// buildHeaderAAD constructs the GCM additional authenticated data for the wrapped DEK,
// binding all stream header metadata (plus SHA-256 of any extended TLV header) and objectKey:
// "0x40-v2-hdr:" || version(2) || chunkSize(4) || flags(2) || baseNonce(12) ||
// plaintextSize(8) || kekID(4) || extHeaderLen(4) || [extHeaderHash(32) if extHeaderLen>0] || objectKey.
func buildHeaderAAD(
	objectKey string,
	version uint16,
	chunkSize uint32,
	flags uint16,
	baseNonce [nonceSize]byte,
	plaintextSize uint64,
	kekID uint32,
	extHeaderLen uint32,
	extHeaderHash []byte,
) []byte {
	size := len(headerAADPrefix) + 2 + 4 + 2 + nonceSize + 8 + 4 + 4 + len(objectKey)
	if extHeaderLen > 0 {
		size += len(extHeaderHash)
	}
	aad := make([]byte, size)
	off := copy(aad, headerAADPrefix)
	binary.BigEndian.PutUint16(aad[off:off+2], version)
	off += 2
	binary.BigEndian.PutUint32(aad[off:off+4], chunkSize)
	off += 4
	binary.BigEndian.PutUint16(aad[off:off+2], flags)
	off += 2
	off += copy(aad[off:off+nonceSize], baseNonce[:])
	binary.BigEndian.PutUint64(aad[off:off+8], plaintextSize)
	off += 8
	binary.BigEndian.PutUint32(aad[off:off+4], kekID)
	off += 4
	binary.BigEndian.PutUint32(aad[off:off+4], extHeaderLen)
	off += 4
	if extHeaderLen > 0 {
		off += copy(aad[off:], extHeaderHash)
	}
	copy(aad[off:], objectKey)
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
