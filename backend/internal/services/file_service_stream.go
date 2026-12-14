package services

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
)

type rangeSliceWriter struct {
	dst       io.Writer
	skip      int64
	remaining int64
}

func (w *rangeSliceWriter) Write(p []byte) (int, error) {
	origLen := len(p)
	if w.skip > 0 {
		if int64(len(p)) <= w.skip {
			w.skip -= int64(len(p))
			return origLen, nil
		}
		p = p[w.skip:]
		w.skip = 0
	}
	if w.remaining > 0 && len(p) > 0 {
		toWrite := p
		if int64(len(toWrite)) > w.remaining {
			toWrite = toWrite[:w.remaining]
		}
		for len(toWrite) > 0 {
			n, err := w.dst.Write(toWrite)
			if err != nil {
				return 0, err
			}
			if n <= 0 {
				return 0, io.ErrShortWrite
			}
			toWrite = toWrite[n:]
			w.remaining -= int64(n)
		}
	}
	return origLen, nil
}

// PreparedStream holds an opened and header-authenticated storage stream so HTTP handlers
// can surface missing/corrupt storage errors as clean JSON responses BEFORE writing HTTP 200/206 headers.
type PreparedStream struct {
	streamFn   func(dst io.Writer) error
	closeFn    func()
	compressed bool
}

// IsCompressed reports whether the underlying 0X40V2 stream carries FlagCompressed (SEC-63).
func (p *PreparedStream) IsCompressed() bool {
	return p != nil && p.compressed
}

// StreamTo copies or decrypts the prepared stream into dst.
func (p *PreparedStream) StreamTo(dst io.Writer) error {
	if p == nil || p.streamFn == nil {
		return nil
	}
	return p.streamFn(dst)
}

// Close releases the underlying storage reader and zeroizes any unwrapped DEK.
func (p *PreparedStream) Close() {
	if p != nil && p.closeFn != nil {
		fn := p.closeFn
		p.closeFn = nil
		fn()
	}
}

// PrepareFileStream opens the storage object and authenticates the 0X40V2 header & DEK
// BEFORE returning, enabling handlers to return 404/500 JSON before committing HTTP 200/206 headers.
func (s *FileService) PrepareFileStream(ctx context.Context, file *models.File, byteRange *utils.ByteRange) (*PreparedStream, error) {
	if file == nil || file.MimeType == "inode/directory" || file.ObjectKey == "" {
		return nil, fmt.Errorf("%w: cannot stream directory or empty object key", ErrInvalidInput)
	}
	if file.IsE2EE {
		return nil, crypto.ErrE2EEFile
	}

	keyRing := s.getKeyRing()

	if byteRange == nil {
		rc, _, err := s.storageBackend.Get(ctx, file.ObjectKey)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				return nil, ErrFileNotFound
			}
			return nil, fmt.Errorf("failed to open encrypted object: %w", err)
		}

		var headerBytes [crypto.HeaderSize]byte
		if _, err := io.ReadFull(rc, headerBytes[:]); err != nil {
			_ = rc.Close()
			return nil, fmt.Errorf("failed to decrypt file stream: read header: %w", err)
		}

		header, err := crypto.ParseHeaderMetadata(headerBytes[:])
		if err != nil {
			_ = rc.Close()
			return nil, fmt.Errorf("failed to decrypt file stream: %w", err)
		}
		if header.Flags&crypto.FlagE2EE != 0 {
			_ = rc.Close()
			return nil, crypto.ErrE2EEFile
		}

		var extHeaderBytes []byte
		if header.ExtHeaderLen > 0 {
			extHeaderBytes = make([]byte, header.ExtHeaderLen)
			if _, err := io.ReadFull(rc, extHeaderBytes); err != nil {
				_ = rc.Close()
				return nil, fmt.Errorf("failed to decrypt file stream: read extended header: %w", err)
			}
		}

		dek, err := crypto.UnwrapDEKWithKeyRing(keyRing, file.ObjectKey, header, extHeaderBytes)
		if err != nil {
			_ = rc.Close()
			if errors.Is(err, crypto.ErrE2EEFile) {
				return nil, crypto.ErrE2EEFile
			}
			return nil, fmt.Errorf("failed to decrypt file stream: %w", err)
		}

		s.headerCache.Put(file.ObjectKey, *header, extHeaderBytes)
		objectKey := file.ObjectKey

		return &PreparedStream{
			compressed: header.Flags&crypto.FlagCompressed != 0,
			streamFn: func(dst io.Writer) error {
				if err := crypto.DecryptChunksWithDEK(header, dek, objectKey, rc, dst); err != nil {
					return fmt.Errorf("failed to decrypt file stream: %w", err)
				}
				return nil
			},
			closeFn: func() {
				clear(dek)
				_ = rc.Close()
			},
		}, nil
	}

	if byteRange.Start < 0 || byteRange.End < byteRange.Start || byteRange.End >= file.Size {
		return nil, fmt.Errorf("%w: byte range %d-%d out of bounds for size %d", ErrInvalidInput, byteRange.Start, byteRange.End, file.Size)
	}

	var (
		header *crypto.StreamHeader
		dek    []byte
	)

	if cached, ok := s.headerCache.Get(file.ObjectKey); ok {
		hdrCopy := cached.Header
		if hdrCopy.Flags&crypto.FlagE2EE != 0 {
			return nil, crypto.ErrE2EEFile
		}
		unwrapped, unwrapErr := crypto.UnwrapDEKWithKeyRing(keyRing, file.ObjectKey, &hdrCopy, cached.RawExt)
		if unwrapErr == nil {
			header = &hdrCopy
			dek = unwrapped
		} else if errors.Is(unwrapErr, crypto.ErrE2EEFile) {
			return nil, crypto.ErrE2EEFile
		} else if errors.Is(unwrapErr, crypto.ErrAuthFailed) {
			// Evict stale cached header and re-fetch from storage.
			s.headerCache.Delete(file.ObjectKey)
		} else {
			return nil, fmt.Errorf("failed to authenticate stream header: %w", unwrapErr)
		}
	}

	if header == nil {
		headerRC, err := s.storageBackend.GetRange(ctx, file.ObjectKey, 0, crypto.HeaderSize)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				return nil, ErrFileNotFound
			}
			return nil, fmt.Errorf("failed to read encrypted header: %w", err)
		}
		headerBytes := make([]byte, crypto.HeaderSize)
		_, readErr := io.ReadFull(headerRC, headerBytes)
		_ = headerRC.Close()
		if readErr != nil {
			return nil, fmt.Errorf("failed to read full encrypted header: %w", readErr)
		}

		flags := binary.BigEndian.Uint16(headerBytes[14:16])
		if flags&crypto.FlagE2EE != 0 {
			return nil, crypto.ErrE2EEFile
		}

		var extHeaderBytes []byte
		if flags&crypto.FlagExtHeader != 0 {
			if extLen := binary.BigEndian.Uint32(headerBytes[100:104]); extLen > 0 && extLen <= crypto.MaxExtHeaderSize {
				extRC, extErr := s.storageBackend.GetRange(ctx, file.ObjectKey, crypto.HeaderSize, int64(extLen))
				if extErr != nil {
					if errors.Is(extErr, storage.ErrNotFound) {
						return nil, ErrFileNotFound
					}
					return nil, fmt.Errorf("failed to read extended stream header: %w", extErr)
				}
				extHeaderBytes = make([]byte, extLen)
				_, extReadErr := io.ReadFull(extRC, extHeaderBytes)
				_ = extRC.Close()
				if extReadErr != nil {
					return nil, fmt.Errorf("failed to read full extended stream header: %w", extReadErr)
				}
			}
		}

		var errAuth error
		header, dek, errAuth = crypto.ReadHeaderWithKeyRing(keyRing, file.ObjectKey, headerBytes, extHeaderBytes)
		if errAuth != nil {
			if errors.Is(errAuth, crypto.ErrE2EEFile) {
				return nil, crypto.ErrE2EEFile
			}
			return nil, fmt.Errorf("failed to authenticate stream header: %w", errAuth)
		}
		s.headerCache.Put(file.ObjectKey, *header, extHeaderBytes)
	}

	plainLen := byteRange.End - byteRange.Start + 1
	rangeStart := byteRange.Start
	objectKey := file.ObjectKey

	if header.Flags&crypto.FlagCompressed != 0 {
		payloadOffset := int64(crypto.HeaderSize) + int64(header.ExtHeaderLen)
		totalEnc := crypto.EncryptedSizeWithExt(int64(header.PlaintextSize), header.ChunkSize, header.ExtHeaderLen)
		payloadLen := totalEnc - payloadOffset

		cipherRC, err := s.storageBackend.GetRange(ctx, objectKey, payloadOffset, payloadLen)
		if err != nil {
			clear(dek)
			if errors.Is(err, storage.ErrNotFound) {
				return nil, ErrFileNotFound
			}
			return nil, fmt.Errorf("failed to read compressed encrypted stream: %w", err)
		}

		return &PreparedStream{
			compressed: true,
			streamFn: func(dst io.Writer) error {
				sw := &rangeSliceWriter{
					dst:       dst,
					skip:      rangeStart,
					remaining: plainLen,
				}
				if err := crypto.DecryptChunksWithDEK(header, dek, objectKey, cipherRC, sw); err != nil {
					return fmt.Errorf("failed to decrypt compressed range: %w", err)
				}
				if sw.remaining != 0 {
					return fmt.Errorf("%w: decompressed stream shorter than requested range (%d bytes remaining)", ErrInvalidInput, sw.remaining)
				}
				return nil
			},
			closeFn: func() {
				clear(dek)
				_ = cipherRC.Close()
			},
		}, nil
	}

	cipherOffset, cipherLength, startChunk, endChunk, skipFirst := crypto.CipherRangeForPlainRange(header, byteRange.Start, byteRange.End)

	cipherRC, err := s.storageBackend.GetRange(ctx, objectKey, cipherOffset, cipherLength)
	if err != nil {
		clear(dek)
		if errors.Is(err, storage.ErrNotFound) {
			return nil, ErrFileNotFound
		}
		return nil, fmt.Errorf("failed to read encrypted range: %w", err)
	}

	return &PreparedStream{
		compressed: false,
		streamFn: func(dst io.Writer) error {
			if err := crypto.DecryptChunkRange(header, dek, objectKey, startChunk, endChunk, skipFirst, plainLen, cipherRC, dst); err != nil {
				return fmt.Errorf("failed to decrypt chunk range: %w", err)
			}
			return nil
		},
		closeFn: func() {
			clear(dek)
			_ = cipherRC.Close()
		},
	}, nil
}

// StreamFile streams decrypted plaintext for either a full object (byteRange == nil)
// or an inclusive plaintext byte range (HTTP 206 Partial Content) across Local and S3 backends.
// Uses HeaderCache to avoid repeated 128-byte header round-trips on Range 206 requests and
// transparently decompresses FlagCompressed streams (including slicing compressed ranges).
// Offline E2EE/PQ files cannot be decrypted by the server and immediately return crypto.ErrE2EEFile.
func (s *FileService) StreamFile(ctx context.Context, file *models.File, byteRange *utils.ByteRange, dst io.Writer) error {
	prepared, err := s.PrepareFileStream(ctx, file, byteRange)
	if err != nil {
		return err
	}
	defer prepared.Close()
	return prepared.StreamTo(dst)
}

// PrepareRawObjectStream opens the raw encrypted 0X40V2 ciphertext object BEFORE HTTP headers
// are written so missing storage objects return clean 404 errors.
func (s *FileService) PrepareRawObjectStream(ctx context.Context, file *models.File) (*PreparedStream, error) {
	if file == nil || file.MimeType == "inode/directory" || file.ObjectKey == "" {
		return nil, fmt.Errorf("%w: cannot stream directory or empty object key", ErrInvalidInput)
	}

	rc, _, err := s.storageBackend.Get(ctx, file.ObjectKey)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, ErrFileNotFound
		}
		return nil, fmt.Errorf("failed to open raw encrypted object: %w", err)
	}

	return &PreparedStream{
		streamFn: func(dst io.Writer) error {
			if dst == nil {
				return fmt.Errorf("%w: destination writer is nil", ErrInvalidInput)
			}
			if _, err := io.Copy(dst, rc); err != nil {
				return fmt.Errorf("failed to stream raw encrypted object: %w", err)
			}
			return nil
		},
		closeFn: func() {
			_ = rc.Close()
		},
	}, nil
}

// StreamRawObject streams the raw encrypted 0X40V2 ciphertext object directly from storage
// without server-side decryption (used when an authenticated owner downloads an IsE2EE file
// for local offline decryption via `0x40 decrypt`).
func (s *FileService) StreamRawObject(ctx context.Context, file *models.File, dst io.Writer) error {
	if dst == nil {
		return fmt.Errorf("%w: destination writer is nil", ErrInvalidInput)
	}
	prepared, err := s.PrepareRawObjectStream(ctx, file)
	if err != nil {
		return err
	}
	defer prepared.Close()
	return prepared.StreamTo(dst)
}
