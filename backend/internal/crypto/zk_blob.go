package crypto

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
)

// InspectedHeader holds the parsed 0X40V2 header plus any raw extended TLV bytes
// read from the start of a stream without requiring decryption keys.
type InspectedHeader struct {
	Header         *StreamHeader
	RawHeader      [HeaderSize]byte
	ExtHeaderBytes []byte
	TLVEntries     []TLVEntry
	RecipientFP    string
	HasHybridKEM   bool
}

// InspectStreamHeader parses and structurally validates the 128-byte 0X40V2 header
// and optional TLV extension header from r. The server uses this to validate
// client-encrypted PQ Drop-Box and Zero-Knowledge share blobs without possessing
// any decryption key.
func InspectStreamHeader(r io.Reader) (*InspectedHeader, error) {
	var rawHdr [HeaderSize]byte
	if _, err := io.ReadFull(r, rawHdr[:]); err != nil {
		return nil, fmt.Errorf("%w: unable to read 128-byte 0X40V2 header: %v", ErrInvalidHeader, err)
	}

	hdr, err := ParseHeaderMetadata(rawHdr[:])
	if err != nil {
		return nil, err
	}

	res := &InspectedHeader{
		Header:    hdr,
		RawHeader: rawHdr,
	}

	if hdr.ExtHeaderLen > 0 {
		if hdr.ExtHeaderLen > MaxExtHeaderSize {
			return nil, fmt.Errorf("%w: ext header length %d exceeds max %d", ErrInvalidHeader, hdr.ExtHeaderLen, MaxExtHeaderSize)
		}
		ext := make([]byte, hdr.ExtHeaderLen)
		if _, err := io.ReadFull(r, ext); err != nil {
			return nil, fmt.Errorf("%w: unable to read extended header (%d bytes): %v", ErrInvalidHeader, hdr.ExtHeaderLen, err)
		}
		entries, err := ParseTLV(ext)
		if err != nil {
			return nil, err
		}
		res.ExtHeaderBytes = ext
		res.TLVEntries = entries
		hasRecipFP := false
		for _, e := range entries {
			switch e.Type {
			case TLVTypeHybridKEM:
				if res.HasHybridKEM {
					return nil, fmt.Errorf("%w: duplicate hybrid KEM TLV entry", ErrInvalidHeader)
				}
				if len(e.Value) != HybridKEMCiphertextSize {
					return nil, fmt.Errorf("%w: invalid hybrid KEM ciphertext length %d", ErrInvalidPQCiphertext, len(e.Value))
				}
				res.HasHybridKEM = true
			case TLVTypeRecipientFP:
				if hasRecipFP {
					return nil, fmt.Errorf("%w: duplicate recipient fingerprint TLV entry", ErrInvalidHeader)
				}
				if len(e.Value) != 8 {
					return nil, fmt.Errorf("%w: invalid recipient fingerprint TLV length %d", ErrInvalidHeader, len(e.Value))
				}
				res.RecipientFP = hex.EncodeToString(e.Value)
				hasRecipFP = true
			}
		}
	}

	return res, nil
}

// EncryptPQBytes encrypts plaintext in memory using the frozen 0X40V2 hybrid PQ format
// (X25519 + ML-KEM-768 + AES-256-GCM 64 KiB chunks) bound to objectKey.
func EncryptPQBytes(recipientPubEncoded, objectKey string, plaintext []byte) (ciphertext []byte, plaintextSHA256 string, err error) {
	pub, err := ParseHybridPublicKey(recipientPubEncoded)
	if err != nil {
		return nil, "", err
	}
	var out bytes.Buffer
	out.Grow(int(EncryptedSizeWithExt(int64(len(plaintext)), DefaultChunkSize, 1200)))
	_, shaHex, err := EncryptStreamPQ(pub, objectKey, int64(len(plaintext)), bytes.NewReader(plaintext), &out)
	if err != nil {
		return nil, "", err
	}
	return out.Bytes(), shaHex, nil
}

// DecryptPQBytes decrypts a 0X40V2 PQ-E2EE ciphertext in memory using an offline
// 0x40_pqsec_... private key and returns the plaintext bytes and verified SHA-256 hex.
// Rejects FlagCompressed streams to prevent in-memory WASM decompression bombs (SEC-43).
func DecryptPQBytes(recipientPrivEncoded, objectKey string, ciphertext []byte) (plaintext []byte, sha256Hex string, err error) {
	if len(ciphertext) < HeaderSize {
		return nil, "", fmt.Errorf("%w: ciphertext shorter than %d-byte header", ErrInvalidHeader, HeaderSize)
	}
	hdr, err := ParseHeaderMetadata(ciphertext[:HeaderSize])
	if err != nil {
		return nil, "", err
	}
	if hdr.Flags&FlagCompressed != 0 {
		return nil, "", fmt.Errorf("%w: compressed streams are not permitted in in-memory PQ decryption", ErrUnsupportedFormat)
	}

	priv, err := ParseHybridPrivateKey(recipientPrivEncoded)
	if err != nil {
		return nil, "", err
	}
	defer priv.Zeroize()

	var out bytes.Buffer
	if err := DecryptStreamPQ(priv, objectKey, bytes.NewReader(ciphertext), &out); err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(out.Bytes())
	return out.Bytes(), hex.EncodeToString(sum[:]), nil
}

// EncryptZKBytes generates a fresh 256-bit random share key (base64url-encoded for a URL
// #key= fragment that is never transmitted to the server) and encrypts plaintext in the
// standard 0X40V2 AES-256-GCM format bound to objectKey.
func EncryptZKBytes(objectKey string, plaintext []byte) (ciphertext []byte, keyB64 string, plaintextSHA256 string, err error) {
	key := make([]byte, keySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, "", "", fmt.Errorf("crypto: generate ZK share key: %w", err)
	}
	defer clear(key)

	var out bytes.Buffer
	out.Grow(int(EncryptedSize(int64(len(plaintext)), DefaultChunkSize)))
	_, shaHex, err := EncryptStream(key, objectKey, int64(len(plaintext)), bytes.NewReader(plaintext), &out)
	if err != nil {
		return nil, "", "", err
	}
	return out.Bytes(), base64.RawURLEncoding.EncodeToString(key), shaHex, nil
}

// DecryptZKBytes decrypts a Zero-Knowledge 0X40V2 ciphertext blob using the base64url
// 256-bit key extracted from the URL #key= fragment.
// Rejects FlagCompressed streams to prevent in-memory WASM decompression bombs (SEC-43).
func DecryptZKBytes(keyB64, objectKey string, ciphertext []byte) (plaintext []byte, sha256Hex string, err error) {
	if len(ciphertext) < HeaderSize {
		return nil, "", fmt.Errorf("%w: ciphertext shorter than %d-byte header", ErrInvalidHeader, HeaderSize)
	}
	hdr, err := ParseHeaderMetadata(ciphertext[:HeaderSize])
	if err != nil {
		return nil, "", err
	}
	if hdr.Flags&FlagCompressed != 0 {
		return nil, "", fmt.Errorf("%w: compressed streams are not permitted in in-memory ZK decryption", ErrUnsupportedFormat)
	}

	key, err := base64.RawURLEncoding.DecodeString(keyB64)
	if err != nil || len(key) != keySize {
		return nil, "", ErrInvalidKey
	}
	defer clear(key)

	var out bytes.Buffer
	if err := DecryptStream(key, objectKey, bytes.NewReader(ciphertext), &out); err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(out.Bytes())
	return out.Bytes(), hex.EncodeToString(sum[:]), nil
}
