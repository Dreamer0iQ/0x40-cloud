package webdav

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"os"
	"path"
	"sync"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	xwebdav "golang.org/x/net/webdav"
)

type davFileInfo struct {
	name         string
	size         int64
	mode         os.FileMode
	modTime      time.Time
	hasModTime   bool
	isDir        bool
	isCompressed bool
	mimeType     string
	sha256       string
}

var (
	_ os.FileInfo          = (*davFileInfo)(nil)
	_ xwebdav.ContentTyper = (*davFileInfo)(nil)
	_ xwebdav.ETager       = (*davFileInfo)(nil)
)

func (fi *davFileInfo) Name() string       { return fi.name }
func (fi *davFileInfo) Size() int64        { return fi.size }
func (fi *davFileInfo) Mode() os.FileMode  { return fi.mode }
func (fi *davFileInfo) ModTime() time.Time { return fi.modTime }
func (fi *davFileInfo) IsDir() bool        { return fi.isDir }
func (fi *davFileInfo) Sys() any           { return nil }

func (fi *davFileInfo) ContentType(_ context.Context) (string, error) {
	if fi.isDir || fi.mimeType == "" {
		return "", xwebdav.ErrNotImplemented
	}
	return fi.mimeType, nil
}

func (fi *davFileInfo) ETag(_ context.Context) (string, error) {
	if fi.isDir || fi.sha256 == "" {
		return "", xwebdav.ErrNotImplemented
	}
	return fmt.Sprintf(`"%s"`, fi.sha256), nil
}

func fileInfoFromModel(file *models.File, isDir bool, cleanPath string, fallbackModTime time.Time) *davFileInfo {
	modTime := fallbackModTime
	if modTime.IsZero() {
		modTime = time.Now().UTC().Truncate(time.Second)
	}
	hasModTime := false
	if file != nil {
		if !file.UpdatedAt.IsZero() {
			modTime = file.UpdatedAt
			hasModTime = true
		} else if !file.CreatedAt.IsZero() {
			modTime = file.CreatedAt
			hasModTime = true
		}
	}

	if isDir {
		name := "/"
		if cleanPath != "/" {
			name = path.Base(cleanPath)
		}
		if file != nil && file.OriginalName != "" {
			name = file.OriginalName
		}
		return &davFileInfo{
			name:       name,
			size:       0,
			mode:       0755 | os.ModeDir,
			modTime:    modTime,
			hasModTime: hasModTime,
			isDir:      true,
		}
	}

	return &davFileInfo{
		name:         file.OriginalName,
		size:         file.Size,
		mode:         0644,
		modTime:      modTime,
		hasModTime:   hasModTime,
		isDir:        false,
		isCompressed: file.IsCompressed,
		mimeType:     file.MimeType,
		sha256:       file.SHA256,
	}
}

// davDirFile implements webdav.File for virtual directories.
type davDirFile struct {
	ctx             context.Context
	files           FileBackend
	userID          uint
	dirPath         string
	info            *davFileInfo
	fallbackModTime time.Time

	loaded  bool
	entries []os.FileInfo
	offset  int
	closed  bool
}

var _ xwebdav.File = (*davDirFile)(nil)

func newDavDirFile(ctx context.Context, files FileBackend, userID uint, dirPath string, info *davFileInfo, fallbackModTime time.Time) *davDirFile {
	return &davDirFile{
		ctx:             ctx,
		files:           files,
		userID:          userID,
		dirPath:         dirPath,
		info:            info,
		fallbackModTime: fallbackModTime,
	}
}

func (d *davDirFile) Close() error {
	d.closed = true
	return nil
}

func (d *davDirFile) Read([]byte) (int, error) {
	return 0, os.ErrInvalid
}

func (d *davDirFile) Write([]byte) (int, error) {
	return 0, os.ErrPermission
}

func (d *davDirFile) Seek(offset int64, whence int) (int64, error) {
	if d.closed {
		return 0, os.ErrClosed
	}
	if offset == 0 && whence == io.SeekStart {
		d.offset = 0
		return 0, nil
	}
	return 0, os.ErrInvalid
}

func (d *davDirFile) Stat() (os.FileInfo, error) {
	if d.closed {
		return nil, os.ErrClosed
	}
	return d.info, nil
}

func (d *davDirFile) Readdir(count int) ([]os.FileInfo, error) {
	if d.closed {
		return nil, os.ErrClosed
	}
	if !d.loaded {
		var (
			items []models.File
			err   error
		)
		if cb, ok := d.files.(contextGetFilesByPathBackend); ok && d.ctx != nil {
			items, err = cb.GetFilesByPathContext(d.ctx, d.userID, d.dirPath)
		} else {
			items, err = d.files.GetFilesByPath(d.userID, d.dirPath)
		}
		if err != nil {
			return nil, mapServiceErr(err)
		}

		// Deduplicate entries by OriginalName while preserving order, preferring
		// directory entries or the most recently updated file.
		indexByName := make(map[string]int, len(items))
		deduped := make([]models.File, 0, len(items))
		for _, item := range items {
			if item.OriginalName == "" {
				continue
			}
			if idx, exists := indexByName[item.OriginalName]; exists {
				existing := deduped[idx]
				if existing.MimeType == "inode/directory" {
					continue
				}
				if item.MimeType == "inode/directory" || item.UpdatedAt.After(existing.UpdatedAt) {
					deduped[idx] = item
				}
				continue
			}
			indexByName[item.OriginalName] = len(deduped)
			deduped = append(deduped, item)
		}

		d.entries = make([]os.FileInfo, 0, len(deduped))
		for i := range deduped {
			item := deduped[i]
			isDir := item.MimeType == "inode/directory"
			childPath := path.Join(d.dirPath, item.OriginalName)
			d.entries = append(d.entries, fileInfoFromModel(&item, isDir, childPath, d.fallbackModTime))
		}
		d.loaded = true
	}

	if count <= 0 {
		if d.offset >= len(d.entries) {
			return []os.FileInfo{}, nil
		}
		rest := d.entries[d.offset:]
		d.offset = len(d.entries)
		return rest, nil
	}

	if d.offset >= len(d.entries) {
		return nil, io.EOF
	}
	end := d.offset + count
	if end > len(d.entries) {
		end = len(d.entries)
	}
	batch := d.entries[d.offset:end]
	d.offset = end
	return batch, nil
}

// davStreamReader wraps an io.PipeReader backed by a cancellable StreamFile goroutine
// so closing the reader promptly cancels any in-flight storage read and waits cleanly
// for the producer goroutine to release its underlying reader.
type davStreamReader struct {
	pr     *io.PipeReader
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
}

func (s *davStreamReader) Read(p []byte) (int, error) {
	return s.pr.Read(p)
}

func (s *davStreamReader) Close() error {
	var err error
	s.once.Do(func() {
		s.cancel()
		err = s.pr.Close()
		<-s.done
	})
	return err
}

const davSniffBufferSize = 512

// davReadFile implements a seekable, O(1)-memory read-only webdav.File backed by a
// lazy persistent sequential io.ReadCloser opened on the first Read() (streaming from
// current offset to EOF in a single storage GET). The first 512 bytes read from offset 0
// are buffered in memory so http.ServeContent's MIME-sniff Read(512) + Seek(0) on
// extensionless files does not tear down and re-open the underlying storage stream.
type davReadFile struct {
	ctx   context.Context
	files FileBackend
	file  *models.File
	info  *davFileInfo

	pos       int64
	stream    io.ReadCloser
	streamPos int64
	headBuf   []byte
	closed    bool
}

var _ xwebdav.File = (*davReadFile)(nil)

func newDavReadFile(ctx context.Context, files FileBackend, file *models.File, info *davFileInfo) *davReadFile {
	return &davReadFile{
		ctx:   ctx,
		files: files,
		file:  file,
		info:  info,
	}
}

func (r *davReadFile) openStream(startOffset int64) io.ReadCloser {
	parentCtx := r.ctx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	streamCtx, cancel := context.WithCancel(parentCtx)
	pr, pw := io.Pipe()
	done := make(chan struct{})

	var byteRange *utils.ByteRange
	if startOffset > 0 && !r.file.IsCompressed {
		byteRange = &utils.ByteRange{Start: startOffset, End: r.file.Size - 1}
	}

	go func() {
		defer close(done)
		err := r.files.StreamFile(streamCtx, r.file, byteRange, pw)
		if err != nil {
			_ = pw.CloseWithError(mapServiceErr(err))
			return
		}
		_ = pw.Close()
	}()

	return &davStreamReader{
		pr:     pr,
		cancel: cancel,
		done:   done,
	}
}

func (r *davReadFile) closeStream() error {
	if r.stream == nil {
		return nil
	}
	s := r.stream
	r.stream = nil
	return s.Close()
}

func (r *davReadFile) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	return r.closeStream()
}

func (r *davReadFile) Write([]byte) (int, error) {
	return 0, os.ErrPermission
}

func (r *davReadFile) Readdir(int) ([]os.FileInfo, error) {
	return nil, os.ErrInvalid
}

func (r *davReadFile) Stat() (os.FileInfo, error) {
	if r.closed {
		return nil, os.ErrClosed
	}
	return r.info, nil
}

func (r *davReadFile) Seek(offset int64, whence int) (int64, error) {
	if r.closed {
		return 0, os.ErrClosed
	}
	var next int64
	switch whence {
	case io.SeekStart:
		next = offset
	case io.SeekCurrent:
		next = r.pos + offset
	case io.SeekEnd:
		next = r.file.Size + offset
	default:
		return 0, os.ErrInvalid
	}
	if next < 0 {
		return 0, os.ErrInvalid
	}
	// Do not eagerly tear down r.stream here: http.ServeContent performs
	// Read(512) -> Seek(0, SeekStart) -> Seek(0, SeekEnd) -> Seek(0, SeekStart)
	// for extensionless files. Read() reuses r.stream if pos realigns with streamPos
	// (directly or after draining headBuf) and only reopens on true discontinuous reads.
	r.pos = next
	return r.pos, nil
}

func (r *davReadFile) Read(p []byte) (int, error) {
	if r.closed {
		return 0, os.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	if r.pos >= r.file.Size {
		return 0, io.EOF
	}
	if r.pos < int64(len(r.headBuf)) {
		if !r.file.IsCompressed || int64(len(r.headBuf)) >= r.file.Size || (r.stream != nil && r.streamPos == int64(len(r.headBuf))) {
			n := copy(p, r.headBuf[r.pos:])
			r.pos += int64(n)
			return n, nil
		}
		if r.pos == 0 {
			_ = r.closeStream()
			r.headBuf = nil
		}
	}
	if r.stream != nil && r.pos != r.streamPos {
		_ = r.closeStream()
	}
	if r.stream == nil && r.file.IsCompressed && r.pos > 0 {
		// Refuse arbitrary offset reads on Zstd-compressed streams to prevent decompression amplification.
		return 0, os.ErrInvalid
	}

	if r.stream == nil {
		r.stream = r.openStream(r.pos)
		r.streamPos = r.pos
	}

	n, err := r.stream.Read(p)
	if n > 0 {
		if r.streamPos == int64(len(r.headBuf)) && len(r.headBuf) < davSniffBufferSize {
			need := davSniffBufferSize - len(r.headBuf)
			if n < need {
				need = n
			}
			r.headBuf = append(r.headBuf, p[:need]...)
		}
		r.pos += int64(n)
		r.streamPos += int64(n)
	}
	if err != nil {
		_ = r.closeStream()
	}
	return n, err
}

// davWriteFile buffers a WebDAV PUT/COPY payload to a 0600 temporary file while
// enforcing maxFileSize (ErrFileTooLarge -> 413) and maxQuotaBytes (ErrQuotaExceeded -> 507)
// independently, then encrypts and stores it atomically on Close().
type davWriteFile struct {
	ctx            context.Context
	files          FileBackend
	userID         uint
	virtualDir     string
	filename       string
	tmpFile        *os.File
	tmpPath        string
	maxFileSize    int64
	hasMaxFileSize bool
	maxQuotaBytes  int64
	hasMaxQuota    bool
	onErr          func(error)

	written     int64
	modTime     time.Time
	hasher      hash.Hash
	closed      bool
	writeFailed bool
}

var _ xwebdav.File = (*davWriteFile)(nil)

func newDavWriteFile(
	ctx context.Context,
	files FileBackend,
	userID uint,
	virtualDir string,
	filename string,
	tempDir string,
	maxFileSize int64,
	hasMaxFileSize bool,
	maxQuotaBytes int64,
	hasMaxQuota bool,
	onErr func(error),
) (*davWriteFile, error) {
	if tempDir != "" {
		if err := os.MkdirAll(tempDir, 0700); err != nil {
			return nil, fmt.Errorf("webdav: create temp dir: %w", err)
		}
	}
	tmpFile, err := os.CreateTemp(tempDir, "dav-upload-*")
	if err != nil {
		return nil, fmt.Errorf("webdav: create temp upload file: %w", err)
	}
	tmpPath := tmpFile.Name()
	if err := os.Chmod(tmpPath, 0600); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("webdav: chmod temp upload file: %w", err)
	}

	return &davWriteFile{
		ctx:            ctx,
		files:          files,
		userID:         userID,
		virtualDir:     virtualDir,
		filename:       filename,
		tmpFile:        tmpFile,
		tmpPath:        tmpPath,
		maxFileSize:    maxFileSize,
		hasMaxFileSize: hasMaxFileSize,
		maxQuotaBytes:  maxQuotaBytes,
		hasMaxQuota:    hasMaxQuota,
		onErr:          onErr,
		modTime:        time.Now().UTC(),
		hasher:         sha256.New(),
	}, nil
}

func (w *davWriteFile) recordErr(err error) {
	if err != nil && w.onErr != nil {
		w.onErr(err)
	}
}

func estimatedBilledEncryptedSize(plaintextSize int64) int64 {
	if plaintextSize < 0 {
		return 0
	}
	encSize := crypto.EncryptedSize(plaintextSize, crypto.DefaultChunkSize)
	if encSize > plaintextSize {
		return encSize
	}
	return plaintextSize
}

func (w *davWriteFile) checkLimits(newSize int64) error {
	if w.hasMaxFileSize && newSize > w.maxFileSize {
		return services.ErrFileTooLarge
	}
	if w.hasMaxQuota && estimatedBilledEncryptedSize(newSize) > w.maxQuotaBytes {
		return services.ErrQuotaExceeded
	}
	return nil
}

func (w *davWriteFile) Write(p []byte) (int, error) {
	if w.closed {
		return 0, os.ErrClosed
	}
	if limitErr := w.checkLimits(w.written + int64(len(p))); limitErr != nil {
		w.writeFailed = true
		w.recordErr(limitErr)
		return 0, limitErr
	}

	n, err := w.tmpFile.Write(p)
	if n > 0 {
		w.written += int64(n)
		_, _ = w.hasher.Write(p[:n])
		w.modTime = time.Now().UTC()
	}
	if err != nil {
		w.writeFailed = true
		w.recordErr(err)
		return n, err
	}
	return n, nil
}

func (w *davWriteFile) Read(p []byte) (int, error) {
	if w.closed {
		return 0, os.ErrClosed
	}
	return w.tmpFile.Read(p)
}

func (w *davWriteFile) Seek(offset int64, whence int) (int64, error) {
	if w.closed {
		return 0, os.ErrClosed
	}
	return w.tmpFile.Seek(offset, whence)
}

func (w *davWriteFile) Readdir(int) ([]os.FileInfo, error) {
	return nil, os.ErrInvalid
}

func (w *davWriteFile) Stat() (os.FileInfo, error) {
	if w.closed {
		return nil, os.ErrClosed
	}
	return &davFileInfo{
		name:    w.filename,
		size:    w.written,
		mode:    0644,
		modTime: w.modTime,
		isDir:   false,
		sha256:  hex.EncodeToString(w.hasher.Sum(nil)),
	}, nil
}

func (w *davWriteFile) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true

	defer func() {
		_ = w.tmpFile.Close()
		_ = os.Remove(w.tmpPath)
	}()

	if w.writeFailed {
		return nil
	}
	if err := w.ctx.Err(); err != nil {
		w.recordErr(err)
		return err
	}

	fi, err := w.tmpFile.Stat()
	if err != nil {
		w.recordErr(err)
		return fmt.Errorf("webdav: stat temp upload file: %w", err)
	}
	size := fi.Size()
	if limitErr := w.checkLimits(size); limitErr != nil {
		w.recordErr(limitErr)
		return limitErr
	}

	if _, err := w.tmpFile.Seek(0, io.SeekStart); err != nil {
		w.recordErr(err)
		return fmt.Errorf("webdav: rewind temp upload file: %w", err)
	}

	if _, err := w.files.ReplaceOrUploadStream(w.ctx, w.userID, w.virtualDir, w.filename, size, w.tmpFile); err != nil {
		mapped := mapServiceErr(err)
		w.recordErr(mapped)
		return mapped
	}
	return nil
}
