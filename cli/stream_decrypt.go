package main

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

	"github.com/klauspost/compress/zstd"
)

const (
	HeaderSize             = 128
	StreamDefaultChunkSize = 64 * 1024
	GCMTagSize             = 16
	StreamVersion          = uint16(2)

	// Header flag bitmask definitions for the frozen 0X40V2 binary format.
	FlagE2EE         uint16 = 1 << 0
	FlagExtHeader    uint16 = 1 << 1
	FlagCompressed   uint16 = 1 << 2
	MaxExtHeaderSize uint32 = 64 * 1024

	// Extended TLV header type identifiers.
	TLVTypeHybridKEM   uint16 = 0x0001
	TLVTypeRecipientFP uint16 = 0x0002

	streamKeySize         = 32
	streamNonceSize       = 12
	streamWrappedDEKSize  = streamKeySize + GCMTagSize // 48 bytes
	streamMinChunkSize    = 4 * 1024                   // 4 KiB floor prevents 17x tiny-chunk ciphertext amplification
	streamMaxChunkSize    = 16 * 1024 * 1024           // 16 MiB safety cap
	streamHeaderAADPrefix = "0x40-v2-hdr:"

	streamZstdDecompressRatio uint64 = 100
	streamZstdDecompressCap   int64  = 4 << 30 // 4 GiB hard ceiling
	streamZstdDecoderMaxWin   uint64 = 64 << 20
)

// streamZstdDecompressFloor is a package variable so unit tests can exercise the bomb cap quickly.
var streamZstdDecompressFloor int64 = 128 << 20 // 128 MiB minimum allowance

var (
	v2StreamMagic = [8]byte{'0', 'X', '4', '0', 'V', '2', 0x00, 0x00}

	ErrStreamInvalidKey        = errors.New("stream: invalid key length (expected 32 bytes)")
	ErrStreamInvalidHeader     = errors.New("stream: invalid 0X40V2 header")
	ErrStreamUnsupportedFormat = errors.New("stream: unsupported stream version or flags")
	ErrStreamAuthFailed        = errors.New("stream: authentication failed")
	ErrStreamSizeMismatch      = errors.New("stream: plaintext size mismatch")
	ErrStreamTrailingData      = errors.New("stream: unexpected trailing data after final chunk")
)

func maxStreamDecompressedBytes(compressedSize uint64) int64 {
	floor := streamZstdDecompressFloor
	if floor <= 0 {
		floor = 128 << 20
	}
	if compressedSize >= uint64(streamZstdDecompressCap)/streamZstdDecompressRatio {
		return streamZstdDecompressCap
	}
	limit := int64(compressedSize * streamZstdDecompressRatio)
	if limit < floor {
		return floor
	}
	if limit > streamZstdDecompressCap {
		return streamZstdDecompressCap
	}
	return limit
}

// StreamHeader holds the parsed fields of a 128-byte 0X40V2 stream header.
type StreamHeader struct {
	Version       uint16
	ChunkSize     uint32
	Flags         uint16
	HeaderNonce   [streamNonceSize]byte
	WrappedDEK    [streamWrappedDEKSize]byte
	BaseNonce     [streamNonceSize]byte
	PlaintextSize uint64
	KEKID         uint32
	ExtHeaderLen  uint32
}

type parsedExtTLVs struct {
	kemCiphertext  []byte
	hasKEM         bool
	recipientFP    [8]byte
	hasRecipientFP bool
}

// v2ChunkDecryptReader streams authenticated plaintext chunks from a 0X40V2
// ciphertext reader, verifying every AES-256-GCM tag and checking EOF after the
// final chunk.
type v2ChunkDecryptReader struct {
	h          *StreamHeader
	dekGCM     cipher.AEAD
	objectKey  string
	src        io.Reader
	cipherBuf  []byte
	plainBuf   []byte
	cur        []byte
	remaining  uint64
	chunkIndex uint64
	eofChecked bool
	err        error
}

func newV2ChunkDecryptReader(h *StreamHeader, dekGCM cipher.AEAD, objectKey string, src io.Reader) *v2ChunkDecryptReader {
	return &v2ChunkDecryptReader{
		h:         h,
		dekGCM:    dekGCM,
		objectKey: objectKey,
		src:       src,
		cipherBuf: make([]byte, int(h.ChunkSize)+GCMTagSize),
		plainBuf:  make([]byte, 0, int(h.ChunkSize)),
		remaining: h.PlaintextSize,
	}
}

func (r *v2ChunkDecryptReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	for len(r.cur) == 0 {
		if r.remaining == 0 {
			if !r.eofChecked {
				r.eofChecked = true
				if err := ensureV2StreamEOF(r.src); err != nil {
					r.err = err
					return 0, err
				}
			}
			return 0, io.EOF
		}

		cs := uint64(r.h.ChunkSize)
		plainLen := cs
		if r.remaining < plainLen {
			plainLen = r.remaining
		}
		cipherLen := int(plainLen) + GCMTagSize
		ct := r.cipherBuf[:cipherLen]

		if _, err := io.ReadFull(r.src, ct); err != nil {
			r.err = fmt.Errorf("stream: read ciphertext chunk %d: %w", r.chunkIndex, err)
			return 0, r.err
		}

		r.remaining -= plainLen
		isFinal := r.remaining == 0

		nonce := deriveV2ChunkNonce(r.h.BaseNonce, r.chunkIndex)
		aad := buildV2ChunkAAD(r.h.Version, r.chunkIndex, isFinal, r.objectKey)
		pt, err := r.dekGCM.Open(r.plainBuf[:0], nonce[:], ct, aad)
		if err != nil {
			r.err = fmt.Errorf("%w: decrypt chunk %d: %v", ErrStreamAuthFailed, r.chunkIndex, err)
			return 0, r.err
		}
		r.cur = pt
		r.chunkIndex++
	}

	n := copy(p, r.cur)
	r.cur = r.cur[n:]
	return n, nil
}

// DecryptV2Stream reads a complete 0X40V2 encrypted stream from src (either server-KEK
// encrypted or hybrid Post-Quantum E2EE encrypted with FlagE2EE|FlagExtHeader, and
// optionally Zstd-compressed with FlagCompressed), authenticates the header, extended TLV
// header, and every chunk, writes plaintext to dst, verifies there are no trailing bytes,
// and returns the lowercase hex SHA-256 of the restored plaintext.
func DecryptV2Stream(keks map[uint32][]byte, pqPriv *HybridPrivateKey, objectKey string, src io.Reader, dst io.Writer) (string, error) {
	if src == nil || dst == nil {
		return "", errors.New("stream: source or destination is nil")
	}

	var hdrBuf [HeaderSize]byte
	if _, err := io.ReadFull(src, hdrBuf[:]); err != nil {
		return "", fmt.Errorf("stream: read header: %w", err)
	}

	h, err := parseV2HeaderFields(hdrBuf[:])
	if err != nil {
		return "", err
	}

	var extHeaderBytes []byte
	if h.ExtHeaderLen > 0 {
		extHeaderBytes = make([]byte, h.ExtHeaderLen)
		if _, err := io.ReadFull(src, extHeaderBytes); err != nil {
			return "", fmt.Errorf("stream: read extended header: %w", err)
		}
	}

	var wrapKey []byte
	var clearWrapKey bool

	if h.Flags&FlagE2EE != 0 {
		if pqPriv == nil {
			return "", errors.New("stream: file is Post-Quantum E2EE encrypted and requires a PQ private key")
		}
		if len(extHeaderBytes) == 0 {
			return "", fmt.Errorf("%w: FlagE2EE set without extended TLV header", ErrStreamInvalidHeader)
		}

		tlvs, err := parseExtHeaderTLVs(extHeaderBytes)
		if err != nil {
			return "", err
		}
		if !tlvs.hasKEM {
			return "", fmt.Errorf("%w: missing TLVTypeHybridKEM (0x0001) in E2EE extended header", ErrStreamInvalidHeader)
		}
		if tlvs.hasRecipientFP {
			actualFP := pqPriv.FingerprintBytes()
			if tlvs.recipientFP != actualFP {
				return "", fmt.Errorf("%w: PQ key fingerprint mismatch (stream expects %s, key has %s)",
					ErrStreamAuthFailed, hex.EncodeToString(tlvs.recipientFP[:]), hex.EncodeToString(actualFP[:]))
			}
		}

		sharedKey, err := DecapsulateHybrid(pqPriv, pqStreamKEMLabel, tlvs.kemCiphertext)
		if err != nil {
			return "", fmt.Errorf("stream: hybrid PQ decapsulate: %w", err)
		}
		wrapKey = sharedKey
		clearWrapKey = true
	} else {
		kek, ok := keks[h.KEKID]
		if !ok {
			return "", fmt.Errorf("stream: missing KEK ID %d", h.KEKID)
		}
		if len(kek) != streamKeySize {
			return "", fmt.Errorf("%w: KEK ID %d has %d bytes", ErrStreamInvalidKey, h.KEKID, len(kek))
		}
		wrapKey = kek
	}
	if clearWrapKey {
		defer clear(wrapKey)
	}

	dek, err := unwrapV2HeaderDEK(wrapKey, objectKey, h, extHeaderBytes)
	if err != nil {
		return "", err
	}
	defer clear(dek)

	hasher := sha256.New()

	if h.PlaintextSize == 0 {
		if err := ensureV2StreamEOF(src); err != nil {
			return "", err
		}
		return hex.EncodeToString(hasher.Sum(nil)), nil
	}

	dekGCM, err := newStreamAESGCM(dek)
	if err != nil {
		return "", err
	}

	if h.Flags&FlagCompressed != 0 {
		cr := newV2ChunkDecryptReader(h, dekGCM, objectKey, src)
		zr, err := zstd.NewReader(cr,
			zstd.WithDecoderConcurrency(1),
			zstd.WithDecoderMaxWindow(streamZstdDecoderMaxWin),
		)
		if err != nil {
			return "", fmt.Errorf("stream: init zstd decoder: %w", err)
		}
		defer zr.Close()

		maxOut := maxStreamDecompressedBytes(h.PlaintextSize)
		limited := io.LimitReader(zr, maxOut+1)
		written, copyErr := io.Copy(io.MultiWriter(dst, hasher), limited)
		if copyErr != nil {
			if cr.err != nil {
				return "", cr.err
			}
			return "", fmt.Errorf("stream: zstd decompress: %w", copyErr)
		}
		if written > maxOut {
			return "", fmt.Errorf("%w: decompressed stream exceeds safety limit of %d bytes", ErrStreamSizeMismatch, maxOut)
		}
		if cr.err != nil {
			return "", cr.err
		}
		if cr.remaining != 0 || len(cr.cur) != 0 {
			return "", fmt.Errorf("%w: unread compressed stream payload after zstd EOF", ErrStreamTrailingData)
		}
		if !cr.eofChecked {
			if err := ensureV2StreamEOF(src); err != nil {
				return "", err
			}
		}
		return hex.EncodeToString(hasher.Sum(nil)), nil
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
			return "", fmt.Errorf("stream: read ciphertext chunk %d: %w", chunkIndex, err)
		}

		remaining -= plainLen
		isFinal := remaining == 0

		nonce := deriveV2ChunkNonce(h.BaseNonce, chunkIndex)
		aad := buildV2ChunkAAD(h.Version, chunkIndex, isFinal, objectKey)
		pt, err := dekGCM.Open(plainBuf[:0], nonce[:], ct, aad)
		if err != nil {
			return "", fmt.Errorf("%w: decrypt chunk %d: %v", ErrStreamAuthFailed, chunkIndex, err)
		}

		hasher.Write(pt)
		if err := writeAllStream(dst, pt); err != nil {
			return "", fmt.Errorf("stream: write plaintext chunk %d: %w", chunkIndex, err)
		}
		chunkIndex++
	}

	if err := ensureV2StreamEOF(src); err != nil {
		return "", err
	}

	return hex.EncodeToString(hasher.Sum(nil)), nil
}

// EncryptV2StreamForTest encrypts plaintext from src into dst as a 0X40V2 stream
// using the given 32-byte KEK and kekID (used by unit/integration tests).
func EncryptV2StreamForTest(kek []byte, kekID uint32, objectKey string, plaintextSize int64, src io.Reader, dst io.Writer) (int64, string, error) {
	if len(kek) != streamKeySize {
		return 0, "", ErrStreamInvalidKey
	}
	return encryptV2StreamInternal(kek, kekID, 0, nil, objectKey, plaintextSize, src, dst)
}

// EncryptV2StreamCompressedForTest compresses plaintext with Zstd and encrypts it as a
// 0X40V2 stream with FlagCompressed set, returning ciphertext bytes written and the
// uncompressed plaintext SHA-256 hex digest.
func EncryptV2StreamCompressedForTest(kek []byte, kekID uint32, objectKey string, src io.Reader, dst io.Writer) (int64, string, error) {
	if len(kek) != streamKeySize {
		return 0, "", ErrStreamInvalidKey
	}
	compressed, plainSHA, err := compressForTest(src)
	if err != nil {
		return 0, "", err
	}
	written, _, err := encryptV2StreamInternal(kek, kekID, FlagCompressed, nil, objectKey, int64(len(compressed)), bytes.NewReader(compressed), dst)
	if err != nil {
		return 0, "", err
	}
	return written, plainSHA, nil
}

// EncryptV2StreamPQForTest encrypts plaintext from src into dst as a 0X40V2 stream
// with FlagE2EE|FlagExtHeader using the recipient's hybrid Post-Quantum public key.
func EncryptV2StreamPQForTest(pub *HybridPublicKey, objectKey string, plaintextSize int64, src io.Reader, dst io.Writer) (int64, string, error) {
	if pub == nil {
		return 0, "", ErrInvalidPQPublicKey
	}
	kemCT, sharedKey, err := EncapsulateHybrid(pub, pqStreamKEMLabel)
	if err != nil {
		return 0, "", err
	}
	defer clear(sharedKey)

	extHeader := encodePQExtHeader(kemCT, pub.FingerprintBytes())
	return encryptV2StreamInternal(sharedKey, 0, FlagE2EE|FlagExtHeader, extHeader, objectKey, plaintextSize, src, dst)
}

// EncryptV2StreamPQCompressedForTest compresses plaintext with Zstd and encrypts it as a
// hybrid PQ E2EE 0X40V2 stream with FlagE2EE|FlagExtHeader|FlagCompressed.
func EncryptV2StreamPQCompressedForTest(pub *HybridPublicKey, objectKey string, src io.Reader, dst io.Writer) (int64, string, error) {
	if pub == nil {
		return 0, "", ErrInvalidPQPublicKey
	}
	compressed, plainSHA, err := compressForTest(src)
	if err != nil {
		return 0, "", err
	}
	kemCT, sharedKey, err := EncapsulateHybrid(pub, pqStreamKEMLabel)
	if err != nil {
		return 0, "", err
	}
	defer clear(sharedKey)

	extHeader := encodePQExtHeader(kemCT, pub.FingerprintBytes())
	written, _, err := encryptV2StreamInternal(sharedKey, 0, FlagE2EE|FlagExtHeader|FlagCompressed, extHeader, objectKey, int64(len(compressed)), bytes.NewReader(compressed), dst)
	if err != nil {
		return 0, "", err
	}
	return written, plainSHA, nil
}

func compressForTest(src io.Reader) ([]byte, string, error) {
	hasher := sha256.New()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf, zstd.WithEncoderConcurrency(1))
	if err != nil {
		return nil, "", fmt.Errorf("stream: init zstd encoder: %w", err)
	}
	if src != nil {
		if _, err := io.Copy(zw, io.TeeReader(src, hasher)); err != nil {
			_ = zw.Close()
			return nil, "", fmt.Errorf("stream: zstd compress: %w", err)
		}
	}
	if err := zw.Close(); err != nil {
		return nil, "", fmt.Errorf("stream: close zstd encoder: %w", err)
	}
	return buf.Bytes(), hex.EncodeToString(hasher.Sum(nil)), nil
}

func encryptV2StreamInternal(wrapKey []byte, kekID uint32, flags uint16, extHeaderBytes []byte, objectKey string, plaintextSize int64, src io.Reader, dst io.Writer) (int64, string, error) {
	if len(wrapKey) != streamKeySize {
		return 0, "", ErrStreamInvalidKey
	}
	if plaintextSize < 0 {
		return 0, "", fmt.Errorf("%w: negative plaintext size %d", ErrStreamSizeMismatch, plaintextSize)
	}
	if dst == nil {
		return 0, "", errors.New("stream: destination writer is nil")
	}
	if plaintextSize > 0 && src == nil {
		return 0, "", errors.New("stream: source reader is nil")
	}

	wrapGCM, err := newStreamAESGCM(wrapKey)
	if err != nil {
		return 0, "", err
	}

	dek := make([]byte, streamKeySize)
	defer clear(dek)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return 0, "", fmt.Errorf("stream: generate DEK: %w", err)
	}

	var headerNonce [streamNonceSize]byte
	if _, err := io.ReadFull(rand.Reader, headerNonce[:]); err != nil {
		return 0, "", fmt.Errorf("stream: generate header nonce: %w", err)
	}

	var baseNonce [streamNonceSize]byte
	if _, err := io.ReadFull(rand.Reader, baseNonce[:]); err != nil {
		return 0, "", fmt.Errorf("stream: generate base nonce: %w", err)
	}

	extHeaderLen := uint32(len(extHeaderBytes))
	var extHeaderHash []byte
	if extHeaderLen > 0 {
		sum := sha256.Sum256(extHeaderBytes)
		extHeaderHash = sum[:]
	}

	aad := buildV2HeaderAAD(objectKey, StreamVersion, StreamDefaultChunkSize, flags, baseNonce, uint64(plaintextSize), kekID, extHeaderLen, extHeaderHash)
	wrappedDEK := wrapGCM.Seal(nil, headerNonce[:], dek, aad)
	if len(wrappedDEK) != streamWrappedDEKSize {
		return 0, "", errors.New("stream: unexpected wrapped DEK length")
	}

	var hdr [HeaderSize]byte
	copy(hdr[0:8], v2StreamMagic[:])
	binary.BigEndian.PutUint16(hdr[8:10], StreamVersion)
	binary.BigEndian.PutUint32(hdr[10:14], StreamDefaultChunkSize)
	binary.BigEndian.PutUint16(hdr[14:16], flags)
	copy(hdr[16:28], headerNonce[:])
	copy(hdr[28:76], wrappedDEK)
	copy(hdr[76:88], baseNonce[:])
	binary.BigEndian.PutUint64(hdr[88:96], uint64(plaintextSize))
	binary.BigEndian.PutUint32(hdr[96:100], kekID)
	binary.BigEndian.PutUint32(hdr[100:104], extHeaderLen)

	hasher := sha256.New()

	if err := writeAllStream(dst, hdr[:]); err != nil {
		return 0, "", fmt.Errorf("stream: write header: %w", err)
	}
	written := int64(HeaderSize)

	if len(extHeaderBytes) > 0 {
		if err := writeAllStream(dst, extHeaderBytes); err != nil {
			return 0, "", fmt.Errorf("stream: write extended header: %w", err)
		}
		written += int64(len(extHeaderBytes))
	}

	if plaintextSize == 0 {
		if src != nil {
			if err := ensureV2PlainEOF(src); err != nil {
				return 0, "", err
			}
		}
		return written, hex.EncodeToString(hasher.Sum(nil)), nil
	}

	dekGCM, err := newStreamAESGCM(dek)
	if err != nil {
		return 0, "", err
	}

	plainBuf := make([]byte, StreamDefaultChunkSize)
	cipherBuf := make([]byte, 0, StreamDefaultChunkSize+GCMTagSize)

	remaining := plaintextSize
	var chunkIndex uint64

	for remaining > 0 {
		toRead := int64(StreamDefaultChunkSize)
		if remaining < toRead {
			toRead = remaining
		}
		chunk := plainBuf[:toRead]
		if _, err := io.ReadFull(src, chunk); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return 0, "", fmt.Errorf("%w: source shorter than expected %d bytes", ErrStreamSizeMismatch, plaintextSize)
			}
			return 0, "", fmt.Errorf("stream: read plaintext chunk %d: %w", chunkIndex, err)
		}

		hasher.Write(chunk)
		remaining -= toRead
		isFinal := remaining == 0

		nonce := deriveV2ChunkNonce(baseNonce, chunkIndex)
		chunkAAD := buildV2ChunkAAD(StreamVersion, chunkIndex, isFinal, objectKey)
		sealed := dekGCM.Seal(cipherBuf[:0], nonce[:], chunk, chunkAAD)

		if err := writeAllStream(dst, sealed); err != nil {
			return 0, "", fmt.Errorf("stream: write ciphertext chunk %d: %w", chunkIndex, err)
		}
		written += int64(len(sealed))
		chunkIndex++
	}

	if err := ensureV2PlainEOF(src); err != nil {
		return 0, "", err
	}

	return written, hex.EncodeToString(hasher.Sum(nil)), nil
}

func encodePQExtHeader(kemCT []byte, recipientFP [8]byte) []byte {
	buf := make([]byte, 4+len(kemCT)+4+len(recipientFP))
	off := 0
	binary.BigEndian.PutUint16(buf[off:off+2], TLVTypeHybridKEM)
	binary.BigEndian.PutUint16(buf[off+2:off+4], uint16(len(kemCT)))
	off += 4
	off += copy(buf[off:], kemCT)

	binary.BigEndian.PutUint16(buf[off:off+2], TLVTypeRecipientFP)
	binary.BigEndian.PutUint16(buf[off+2:off+4], uint16(len(recipientFP)))
	off += 4
	copy(buf[off:], recipientFP[:])
	return buf
}

func parseV2HeaderFields(headerBytes []byte) (*StreamHeader, error) {
	if len(headerBytes) != HeaderSize {
		return nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrStreamInvalidHeader, HeaderSize, len(headerBytes))
	}
	if !bytes.Equal(headerBytes[0:8], v2StreamMagic[:]) {
		return nil, fmt.Errorf("%w: bad magic", ErrStreamInvalidHeader)
	}

	version := binary.BigEndian.Uint16(headerBytes[8:10])
	if version != StreamVersion {
		return nil, fmt.Errorf("%w: version %d", ErrStreamUnsupportedFormat, version)
	}

	chunkSize := binary.BigEndian.Uint32(headerBytes[10:14])
	if chunkSize < streamMinChunkSize || chunkSize > streamMaxChunkSize {
		return nil, fmt.Errorf("%w: invalid chunk size %d", ErrStreamInvalidHeader, chunkSize)
	}

	flags := binary.BigEndian.Uint16(headerBytes[14:16])
	const knownFlags = FlagE2EE | FlagExtHeader | FlagCompressed
	if flags&^knownFlags != 0 {
		return nil, fmt.Errorf("%w: unsupported flags 0x%04x", ErrStreamUnsupportedFormat, flags)
	}

	plaintextSize := binary.BigEndian.Uint64(headerBytes[88:96])
	if plaintextSize > math.MaxInt64 {
		return nil, fmt.Errorf("%w: plaintext size exceeds int64", ErrStreamInvalidHeader)
	}

	kekID := binary.BigEndian.Uint32(headerBytes[96:100])
	extHeaderLen := binary.BigEndian.Uint32(headerBytes[100:104])
	if extHeaderLen > MaxExtHeaderSize {
		return nil, fmt.Errorf("%w: extended header length %d exceeds max %d", ErrStreamInvalidHeader, extHeaderLen, MaxExtHeaderSize)
	}
	if (extHeaderLen > 0) != ((flags & FlagExtHeader) != 0) {
		return nil, fmt.Errorf("%w: inconsistent FlagExtHeader (0x%04x) and extHeaderLen (%d)", ErrStreamInvalidHeader, flags, extHeaderLen)
	}
	if !allZeroBytes(headerBytes[104:128]) {
		return nil, fmt.Errorf("%w: non-zero reserved header bytes", ErrStreamInvalidHeader)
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

func parseExtHeaderTLVs(extHeaderBytes []byte) (*parsedExtTLVs, error) {
	out := &parsedExtTLVs{}
	off := 0
	for off < len(extHeaderBytes) {
		if len(extHeaderBytes)-off < 4 {
			return nil, fmt.Errorf("%w: truncated TLV header at offset %d", ErrStreamInvalidHeader, off)
		}
		tlvType := binary.BigEndian.Uint16(extHeaderBytes[off : off+2])
		tlvLen := int(binary.BigEndian.Uint16(extHeaderBytes[off+2 : off+4]))
		off += 4
		if len(extHeaderBytes)-off < tlvLen {
			return nil, fmt.Errorf("%w: truncated TLV 0x%04x value (need %d bytes, have %d)", ErrStreamInvalidHeader, tlvType, tlvLen, len(extHeaderBytes)-off)
		}
		val := extHeaderBytes[off : off+tlvLen]
		off += tlvLen

		switch tlvType {
		case TLVTypeHybridKEM:
			if out.hasKEM {
				return nil, fmt.Errorf("%w: duplicate TLVTypeHybridKEM", ErrStreamInvalidHeader)
			}
			if len(val) != pqKEMCiphertextSize {
				return nil, fmt.Errorf("%w: invalid TLVTypeHybridKEM length %d (expected %d)", ErrStreamInvalidHeader, len(val), pqKEMCiphertextSize)
			}
			out.kemCiphertext = val
			out.hasKEM = true
		case TLVTypeRecipientFP:
			if out.hasRecipientFP {
				return nil, fmt.Errorf("%w: duplicate TLVTypeRecipientFP", ErrStreamInvalidHeader)
			}
			if len(val) != 8 {
				return nil, fmt.Errorf("%w: invalid TLVTypeRecipientFP length %d (expected 8)", ErrStreamInvalidHeader, len(val))
			}
			copy(out.recipientFP[:], val)
			out.hasRecipientFP = true
		}
	}
	return out, nil
}

func unwrapV2HeaderDEK(wrapKey []byte, objectKey string, h *StreamHeader, extHeaderBytes []byte) ([]byte, error) {
	var extHeaderHash []byte
	if h.ExtHeaderLen > 0 {
		if uint32(len(extHeaderBytes)) != h.ExtHeaderLen {
			return nil, fmt.Errorf("%w: extended header length mismatch (expected %d, got %d)", ErrStreamInvalidHeader, h.ExtHeaderLen, len(extHeaderBytes))
		}
		sum := sha256.Sum256(extHeaderBytes)
		extHeaderHash = sum[:]
	} else if len(extHeaderBytes) != 0 {
		return nil, fmt.Errorf("%w: unexpected extended header bytes (%d) when extHeaderLen is 0", ErrStreamInvalidHeader, len(extHeaderBytes))
	}

	wrapGCM, err := newStreamAESGCM(wrapKey)
	if err != nil {
		return nil, err
	}

	aad := buildV2HeaderAAD(objectKey, h.Version, h.ChunkSize, h.Flags, h.BaseNonce, h.PlaintextSize, h.KEKID, h.ExtHeaderLen, extHeaderHash)
	dek, err := wrapGCM.Open(nil, h.HeaderNonce[:], h.WrappedDEK[:], aad)
	if err != nil {
		return nil, fmt.Errorf("%w: unwrap DEK: %v", ErrStreamAuthFailed, err)
	}
	if len(dek) != streamKeySize {
		clear(dek)
		return nil, fmt.Errorf("%w: invalid unwrapped DEK length %d", ErrStreamInvalidHeader, len(dek))
	}
	return dek, nil
}

// buildV2HeaderAAD matches backend/internal/crypto/stream.go byte-for-byte:
// "0x40-v2-hdr:" || version(2) || chunkSize(4) || flags(2) || baseNonce(12) ||
// plaintextSize(8) || kekID(4) || extHeaderLen(4) || [extHeaderHash(32) if extHeaderLen>0] || objectKey.
func buildV2HeaderAAD(
	objectKey string,
	version uint16,
	chunkSize uint32,
	flags uint16,
	baseNonce [streamNonceSize]byte,
	plaintextSize uint64,
	kekID uint32,
	extHeaderLen uint32,
	extHeaderHash []byte,
) []byte {
	size := len(streamHeaderAADPrefix) + 2 + 4 + 2 + streamNonceSize + 8 + 4 + 4 + len(objectKey)
	if extHeaderLen > 0 {
		size += len(extHeaderHash)
	}
	aad := make([]byte, size)
	off := copy(aad, streamHeaderAADPrefix)
	binary.BigEndian.PutUint16(aad[off:off+2], version)
	off += 2
	binary.BigEndian.PutUint32(aad[off:off+4], chunkSize)
	off += 4
	binary.BigEndian.PutUint16(aad[off:off+2], flags)
	off += 2
	off += copy(aad[off:off+streamNonceSize], baseNonce[:])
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

func deriveV2ChunkNonce(baseNonce [streamNonceSize]byte, chunkIndex uint64) [streamNonceSize]byte {
	var nonce [streamNonceSize]byte
	copy(nonce[:], baseNonce[:])
	var idxBuf [8]byte
	binary.BigEndian.PutUint64(idxBuf[:], chunkIndex)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= idxBuf[i]
	}
	return nonce
}

func buildV2ChunkAAD(version uint16, chunkIndex uint64, isFinal bool, objectKey string) []byte {
	aad := make([]byte, 2+8+1+len(objectKey))
	binary.BigEndian.PutUint16(aad[0:2], version)
	binary.BigEndian.PutUint64(aad[2:10], chunkIndex)
	if isFinal {
		aad[10] = 1
	}
	copy(aad[11:], objectKey)
	return aad
}

func newStreamAESGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("stream: create AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("stream: create GCM: %w", err)
	}
	return gcm, nil
}

func writeAllStream(w io.Writer, data []byte) error {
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

func ensureV2PlainEOF(r io.Reader) error {
	var extra [1]byte
	n, err := io.ReadFull(r, extra[:])
	if n > 0 {
		return fmt.Errorf("%w: source longer than declared plaintext size", ErrStreamSizeMismatch)
	}
	if errors.Is(err, io.EOF) {
		return nil
	}
	return fmt.Errorf("stream: verify plaintext EOF: %w", err)
}

func ensureV2StreamEOF(r io.Reader) error {
	var extra [1]byte
	n, err := io.ReadFull(r, extra[:])
	if n > 0 {
		return ErrStreamTrailingData
	}
	if errors.Is(err, io.EOF) {
		return nil
	}
	return fmt.Errorf("stream: verify stream EOF: %w", err)
}

func allZeroBytes(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}
