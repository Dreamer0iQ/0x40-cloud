package webdav

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	xwebdav "golang.org/x/net/webdav"
)

// memEncryptedBackend implements FileBackend using an in-memory metadata catalog
// backed by a real storage.LocalBackend and real 0X40V2 AES-256-GCM streaming crypto.
type memEncryptedBackend struct {
	mu            sync.Mutex
	store         storage.Backend
	storageRoot   string
	kek           []byte
	maxUploadSize int64
	userQuota     int64
	files         map[uuid.UUID]*models.File
}

var _ FileBackend = (*memEncryptedBackend)(nil)

func newMemEncryptedBackend(t *testing.T, maxUploadSize, userQuota int64) *memEncryptedBackend {
	t.Helper()
	storageRoot := t.TempDir()
	localBackend, err := storage.NewLocalBackend(storageRoot)
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	masterKey := make([]byte, 32)
	if _, err := rand.Read(masterKey); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	kek, err := crypto.DeriveSubkey(masterKey, crypto.PurposeFileKEK)
	if err != nil {
		t.Fatalf("DeriveSubkey: %v", err)
	}
	return &memEncryptedBackend{
		store:         localBackend,
		storageRoot:   storageRoot,
		kek:           kek,
		maxUploadSize: maxUploadSize,
		userQuota:     userQuota,
		files:         make(map[uuid.UUID]*models.File),
	}
}

func normDir(p string) string {
	if p == "" || p == "/" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	return p
}

func (b *memEncryptedBackend) GetMaxUploadSize() int64 { return b.maxUploadSize }

func (b *memEncryptedBackend) GetFilesByPath(userID uint, virtualPath string) ([]models.File, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	clean, err := utils.SanitizePath(virtualPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", services.ErrInvalidInput, err)
	}
	dir := normDir(clean)
	var out []models.File
	explicitDirs := make(map[string]bool)
	for _, f := range b.files {
		if f.UserID != userID {
			continue
		}
		if f.VirtualPath == dir {
			cp := *f
			out = append(out, cp)
			if f.MimeType == "inode/directory" {
				explicitDirs[f.OriginalName] = true
			}
		}
	}
	// Synthesize implicit folders from deeper virtual paths.
	implicit := make(map[string]bool)
	for _, f := range b.files {
		if f.UserID != userID || !strings.HasPrefix(f.VirtualPath, dir) || f.VirtualPath == dir {
			continue
		}
		rest := f.VirtualPath[len(dir):]
		if slash := strings.IndexByte(rest, '/'); slash > 0 {
			name := rest[:slash]
			if !explicitDirs[name] && !implicit[name] {
				implicit[name] = true
				out = append(out, models.File{
					UserID:       userID,
					OriginalName: name,
					VirtualPath:  dir,
					FolderName:   name,
					MimeType:     "inode/directory",
				})
			}
		}
	}
	return out, nil
}

func (b *memEncryptedBackend) FindByFullPath(userID uint, fullPath string) (*models.File, bool, error) {
	cleaned, err := utils.SanitizePath(fullPath)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %v", services.ErrInvalidInput, err)
	}
	if cleaned == "/" {
		return nil, true, nil
	}
	parent, base := path.Split(cleaned)
	entries, err := b.GetFilesByPath(userID, parent)
	if err != nil {
		return nil, false, err
	}
	for i := range entries {
		if entries[i].OriginalName == base {
			cp := entries[i]
			return &cp, cp.MimeType == "inode/directory", nil
		}
	}
	return nil, false, services.ErrFileNotFound
}

func (b *memEncryptedBackend) CreateFolder(userID uint, virtualPath, folderName string) (*models.File, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	cleanPath, err := utils.SanitizePath(virtualPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", services.ErrInvalidInput, err)
	}
	cleanName, err := utils.SanitizeFilename(folderName)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", services.ErrInvalidInput, err)
	}
	dir := normDir(cleanPath)
	prefix := dir + cleanName + "/"
	for _, f := range b.files {
		if f.UserID != userID {
			continue
		}
		if (f.VirtualPath == dir && f.OriginalName == cleanName && f.MimeType == "inode/directory") ||
			strings.HasPrefix(f.VirtualPath, prefix) {
			return nil, services.ErrFolderExists
		}
	}
	now := time.Now().UTC()
	id := uuid.New()
	m := &models.File{
		ID:             id,
		CreatedAt:      now,
		UpdatedAt:      now,
		UserID:         userID,
		Filename:       id.String(),
		OriginalName:   cleanName,
		StorageBackend: b.store.Name(),
		VirtualPath:    dir,
		FolderName:     cleanName,
		MimeType:       "inode/directory",
	}
	b.files[id] = m
	cp := *m
	return &cp, nil
}

func (b *memEncryptedBackend) DeleteFile(fileID uuid.UUID, userID uint) error {
	b.mu.Lock()
	f, ok := b.files[fileID]
	if !ok {
		b.mu.Unlock()
		return services.ErrFileNotFound
	}
	if f.UserID != userID {
		b.mu.Unlock()
		return services.ErrAccessDenied
	}
	if f.MimeType == "inode/directory" {
		folderPath := normDir(f.VirtualPath) + f.OriginalName
		b.mu.Unlock()
		return b.DeleteFolder(folderPath, userID)
	}
	delete(b.files, fileID)
	b.mu.Unlock()
	if f.ObjectKey != "" {
		_ = b.store.Delete(context.Background(), f.ObjectKey)
	}
	return nil
}

func (b *memEncryptedBackend) DeleteFolder(virtualPath string, userID uint) error {
	b.mu.Lock()
	clean, err := utils.SanitizePath(virtualPath)
	if err != nil || clean == "/" {
		b.mu.Unlock()
		return services.ErrInvalidInput
	}
	parent, name := path.Split(clean)
	parent = normDir(parent)
	prefix := normDir(clean)
	var keysToDelete []string
	for id, f := range b.files {
		if f.UserID != userID {
			continue
		}
		if strings.HasPrefix(f.VirtualPath, prefix) ||
			(f.VirtualPath == parent && f.OriginalName == name && f.MimeType == "inode/directory") {
			if f.ObjectKey != "" {
				keysToDelete = append(keysToDelete, f.ObjectKey)
			}
			delete(b.files, id)
		}
	}
	b.mu.Unlock()
	for _, k := range keysToDelete {
		_ = b.store.Delete(context.Background(), k)
	}
	return nil
}

func (b *memEncryptedBackend) RenameFile(fileID uuid.UUID, userID uint, newName string) (*models.File, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	f, ok := b.files[fileID]
	if !ok {
		return nil, services.ErrFileNotFound
	}
	if f.UserID != userID {
		return nil, services.ErrAccessDenied
	}
	cleanName, err := utils.SanitizeFilename(newName)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", services.ErrInvalidInput, err)
	}
	f.OriginalName = cleanName
	f.UpdatedAt = time.Now().UTC()
	cp := *f
	return &cp, nil
}

func (b *memEncryptedBackend) RenameFolder(userID uint, folderPath, newName string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	clean, err := utils.SanitizePath(folderPath)
	if err != nil || clean == "/" {
		return "", services.ErrInvalidInput
	}
	cleanNew, err := utils.SanitizeFilename(newName)
	if err != nil {
		return "", services.ErrInvalidInput
	}
	parent, oldName := path.Split(clean)
	parent = normDir(parent)
	oldPrefix := normDir(clean)
	newPrefix := parent + cleanNew + "/"

	for _, f := range b.files {
		if f.UserID != userID {
			continue
		}
		if (f.VirtualPath == parent && f.OriginalName == cleanNew && f.MimeType == "inode/directory") ||
			strings.HasPrefix(f.VirtualPath, newPrefix) {
			return "", services.ErrFolderExists
		}
	}
	for _, f := range b.files {
		if f.UserID != userID {
			continue
		}
		if f.VirtualPath == parent && f.OriginalName == oldName && f.MimeType == "inode/directory" {
			f.OriginalName = cleanNew
			f.FolderName = cleanNew
			f.UpdatedAt = time.Now().UTC()
		} else if strings.HasPrefix(f.VirtualPath, oldPrefix) {
			f.VirtualPath = newPrefix + strings.TrimPrefix(f.VirtualPath, oldPrefix)
		}
	}
	return newPrefix, nil
}

func (b *memEncryptedBackend) MoveFile(fileID uuid.UUID, userID uint, newPath string) (*models.File, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	f, ok := b.files[fileID]
	if !ok {
		return nil, services.ErrFileNotFound
	}
	if f.UserID != userID {
		return nil, services.ErrAccessDenied
	}
	clean, err := utils.SanitizePath(newPath)
	if err != nil {
		return nil, services.ErrInvalidInput
	}
	f.VirtualPath = normDir(clean)
	f.UpdatedAt = time.Now().UTC()
	cp := *f
	return &cp, nil
}

func (b *memEncryptedBackend) MoveFolder(userID uint, folderPath, newParentPath string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	clean, err := utils.SanitizePath(folderPath)
	if err != nil || clean == "/" {
		return "", services.ErrInvalidInput
	}
	cleanParent, err := utils.SanitizePath(newParentPath)
	if err != nil {
		return "", services.ErrInvalidInput
	}
	oldParent, folderName := path.Split(clean)
	oldParent = normDir(oldParent)
	newParent := normDir(cleanParent)
	oldPrefix := normDir(clean)
	newPrefix := newParent + folderName + "/"

	if oldParent == newParent {
		return newPrefix, nil
	}
	if strings.HasPrefix(newParent, oldPrefix) {
		return "", services.ErrInvalidInput
	}
	for _, f := range b.files {
		if f.UserID != userID {
			continue
		}
		if (f.VirtualPath == newParent && f.OriginalName == folderName && f.MimeType == "inode/directory") ||
			strings.HasPrefix(f.VirtualPath, newPrefix) {
			return "", services.ErrFolderExists
		}
	}
	for _, f := range b.files {
		if f.UserID != userID {
			continue
		}
		if f.VirtualPath == oldParent && f.OriginalName == folderName && f.MimeType == "inode/directory" {
			f.VirtualPath = newParent
			f.UpdatedAt = time.Now().UTC()
		} else if strings.HasPrefix(f.VirtualPath, oldPrefix) {
			f.VirtualPath = newPrefix + strings.TrimPrefix(f.VirtualPath, oldPrefix)
		}
	}
	return newPrefix, nil
}

func (b *memEncryptedBackend) StreamFile(ctx context.Context, file *models.File, byteRange *utils.ByteRange, dst io.Writer) error {
	if file == nil || file.MimeType == "inode/directory" || file.ObjectKey == "" {
		return services.ErrInvalidInput
	}
	if byteRange == nil {
		rc, _, err := b.store.Get(ctx, file.ObjectKey)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				return services.ErrFileNotFound
			}
			return err
		}
		defer rc.Close()
		return crypto.DecryptStream(b.kek, file.ObjectKey, rc, dst)
	}

	headerRC, err := b.store.GetRange(ctx, file.ObjectKey, 0, crypto.HeaderSize)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return services.ErrFileNotFound
		}
		return err
	}
	headerBytes := make([]byte, crypto.HeaderSize)
	_, readErr := io.ReadFull(headerRC, headerBytes)
	_ = headerRC.Close()
	if readErr != nil {
		return readErr
	}

	var extHeaderBytes []byte
	if flags := binary.BigEndian.Uint16(headerBytes[14:16]); flags&crypto.FlagExtHeader != 0 {
		if extLen := binary.BigEndian.Uint32(headerBytes[100:104]); extLen > 0 && extLen <= crypto.MaxExtHeaderSize {
			extRC, extErr := b.store.GetRange(ctx, file.ObjectKey, crypto.HeaderSize, int64(extLen))
			if extErr != nil {
				return extErr
			}
			extHeaderBytes = make([]byte, extLen)
			_, extReadErr := io.ReadFull(extRC, extHeaderBytes)
			_ = extRC.Close()
			if extReadErr != nil {
				return extReadErr
			}
		}
	}

	header, dek, err := crypto.ReadHeaderWithExt(b.kek, file.ObjectKey, headerBytes, extHeaderBytes)
	if err != nil {
		return err
	}
	defer clear(dek)

	cipherOff, cipherLen, startChunk, endChunk, skipFirst := crypto.CipherRangeForPlainRange(header, byteRange.Start, byteRange.End)
	plainLen := byteRange.End - byteRange.Start + 1
	cipherRC, err := b.store.GetRange(ctx, file.ObjectKey, cipherOff, cipherLen)
	if err != nil {
		return err
	}
	defer cipherRC.Close()
	return crypto.DecryptChunkRange(header, dek, file.ObjectKey, startChunk, endChunk, skipFirst, plainLen, cipherRC, dst)
}

func (b *memEncryptedBackend) ReplaceOrUploadStream(
	ctx context.Context,
	userID uint,
	fullVirtualDir, filename string,
	size int64,
	src io.ReadSeeker,
) (*models.File, error) {
	cleanName, err := utils.SanitizeFilename(filename)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", services.ErrInvalidInput, err)
	}
	cleanPath, err := utils.SanitizePath(fullVirtualDir)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", services.ErrInvalidInput, err)
	}
	dir := normDir(cleanPath)

	if b.maxUploadSize > 0 && size > b.maxUploadSize {
		return nil, services.ErrFileTooLarge
	}

	b.mu.Lock()
	var totalUsed int64
	var reclaimed int64
	var existing []*models.File
	for _, f := range b.files {
		if f.UserID != userID {
			continue
		}
		if f.MimeType != "inode/directory" {
			totalUsed += f.Size
		}
		if f.VirtualPath == dir && f.OriginalName == cleanName {
			if f.MimeType == "inode/directory" {
				b.mu.Unlock()
				return nil, services.ErrInvalidInput
			}
			existing = append(existing, f)
			reclaimed += f.Size
		}
	}
	if b.userQuota > 0 && totalUsed-reclaimed+size > b.userQuota {
		b.mu.Unlock()
		return nil, services.ErrQuotaExceeded
	}
	b.mu.Unlock()

	var sample []byte
	var plainReader io.Reader
	if size > 0 {
		if _, err := src.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		sniffSize := int64(512)
		if size < sniffSize {
			sniffSize = size
		}
		sample = make([]byte, sniffSize)
		n, readErr := io.ReadFull(src, sample)
		if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
			return nil, readErr
		}
		sample = sample[:n]
		if _, err := src.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		plainReader = src
	} else {
		plainReader = bytes.NewReader(nil)
	}

	mimeType := utils.DetectSafeMimeType(sample, cleanName, "")
	fileID := uuid.New()
	objectKey := fmt.Sprintf("users/%d/%s.enc", userID, fileID.String())
	expectedEncSize := crypto.EncryptedSize(size, crypto.DefaultChunkSize)

	pr, pw := io.Pipe()
	type encRes struct {
		encSize int64
		sha     string
		err     error
	}
	ch := make(chan encRes, 1)
	go func() {
		encSize, shaHex, encErr := crypto.EncryptStream(b.kek, objectKey, size, plainReader, pw)
		_ = pw.CloseWithError(encErr)
		ch <- encRes{encSize: encSize, sha: shaHex, err: encErr}
	}()

	putErr := b.store.Put(ctx, objectKey, pr, expectedEncSize)
	_ = pr.Close()
	res := <-ch
	if putErr != nil {
		_ = b.store.Delete(context.Background(), objectKey)
		return nil, putErr
	}
	if res.err != nil {
		_ = b.store.Delete(context.Background(), objectKey)
		return nil, res.err
	}

	now := time.Now().UTC()
	m := &models.File{
		ID:             fileID,
		CreatedAt:      now,
		UpdatedAt:      now,
		UserID:         userID,
		Filename:       fileID.String() + filepath.Ext(cleanName),
		OriginalName:   cleanName,
		ObjectKey:      objectKey,
		StorageBackend: b.store.Name(),
		VirtualPath:    dir,
		SHA256:         res.sha,
		MimeType:       mimeType,
		Size:           size,
		EncryptedSize:  res.encSize,
	}

	b.mu.Lock()
	b.files[fileID] = m
	for _, old := range existing {
		delete(b.files, old.ID)
	}
	b.mu.Unlock()

	for _, old := range existing {
		if old.ObjectKey != "" {
			_ = b.store.Delete(context.Background(), old.ObjectKey)
		}
	}

	cp := *m
	return &cp, nil
}

type mockQuotaProvider struct {
	userLimit     int64
	maxUploadSize int64
}

func (m *mockQuotaProvider) GetUserStorageLimit(uint) int64 { return m.userLimit }
func (m *mockQuotaProvider) GetMaxUploadSize() int64        { return m.maxUploadSize }

type memRateLimiter struct {
	mu       sync.Mutex
	limit    int64
	failures map[string]int64
}

func newMemRateLimiter(limit int64) *memRateLimiter {
	return &memRateLimiter{
		limit:    limit,
		failures: make(map[string]int64),
	}
}

func (l *memRateLimiter) IsLimited(_ context.Context, ip string) (bool, int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failures[ip] > l.limit {
		return true, 60
	}
	return false, 0
}

func (l *memRateLimiter) RecordFailure(_ context.Context, ip string) (bool, int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.failures[ip]++
	if l.failures[ip] > l.limit {
		return true, 60
	}
	return false, 0
}

type testEnv struct {
	backend *memEncryptedBackend
	handler *Handler
	server  *httptest.Server
	tempDir string
}

func newTestEnv(t *testing.T, maxUploadSize, userQuota int64, limiter authRateLimiter) *testEnv {
	t.Helper()
	gin.SetMode(gin.TestMode)

	backend := newMemEncryptedBackend(t, maxUploadSize, userQuota)
	tempDir := t.TempDir()

	authFn := func(_ context.Context, username, password string) (uint, bool, error) {
		switch {
		case username == "alice" && password == "0x40_pat_alice_rw":
			return 1, true, nil
		case username == "alice" && password == "0x40_pat_alice_ro":
			return 1, false, nil
		case username == "bob" && password == "0x40_pat_bob_rw":
			return 2, true, nil
		default:
			return 0, false, errors.New("invalid credentials")
		}
	}

	qp := &mockQuotaProvider{userLimit: userQuota, maxUploadSize: maxUploadSize}
	h := newHandlerWithBackend(backend, authFn, qp, limiter, tempDir)

	router := gin.New()
	h.RegisterRoutes(router)

	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)

	return &testEnv{
		backend: backend,
		handler: h,
		server:  srv,
		tempDir: tempDir,
	}
}

func (e *testEnv) doReq(t *testing.T, method, urlPath, user, pass string, body io.Reader, headers map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, e.server.URL+urlPath, body)
	if err != nil {
		t.Fatalf("NewRequest(%s %s): %v", method, urlPath, err)
	}
	if user != "" || pass != "" {
		req.SetBasicAuth(user, pass)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := e.server.Client().Do(req)
	if err != nil {
		t.Fatalf("Do(%s %s): %v", method, urlPath, err)
	}
	return resp
}

func TestWebDAVBasicAuthAndRateLimiting(t *testing.T) {
	limiter := newMemRateLimiter(davAuthRateLimitMax)
	env := newTestEnv(t, 10*1024*1024, 50*1024*1024, limiter)

	// 1. Missing credentials -> 401 with Basic realm & DAV headers
	resp := env.doReq(t, "PROPFIND", "/dav/", "", "", nil, map[string]string{"Depth": "1"})
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing auth, got %d", resp.StatusCode)
	}
	if got := resp.Header.Get("WWW-Authenticate"); got != davRealm {
		t.Fatalf("expected WWW-Authenticate %q, got %q", davRealm, got)
	}
	if got := resp.Header.Get("DAV"); got != "1, 2" {
		t.Fatalf("expected DAV header '1, 2', got %q", got)
	}

	// 2. 19 more bad attempts -> still 401 (total 20 failures)
	for i := 2; i <= davAuthRateLimitMax; i++ {
		r := env.doReq(t, "GET", "/dav/missing.txt", "alice", "wrong-token", nil, nil)
		r.Body.Close()
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i, r.StatusCode)
		}
	}

	// 3. 21st failure -> 429 Too Many Requests with Retry-After
	r21 := env.doReq(t, "GET", "/dav/missing.txt", "alice", "wrong-token", nil, nil)
	r21.Body.Close()
	if r21.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after exceeding auth failure limit, got %d", r21.StatusCode)
	}
	if r21.Header.Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429 response")
	}

	// 4. Subsequent request from same rate-limited IP is immediately blocked with 429
	rBlocked := env.doReq(t, "PROPFIND", "/dav/", "alice", "0x40_pat_alice_rw", nil, map[string]string{"Depth": "0"})
	rBlocked.Body.Close()
	if rBlocked.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected rate-limited IP to remain blocked with 429, got %d", rBlocked.StatusCode)
	}
}

func TestWebDAVReadOnlyPATEnforcement(t *testing.T) {
	env := newTestEnv(t, 10*1024*1024, 50*1024*1024, nil)

	// Seed a file as read-write alice
	putResp := env.doReq(t, http.MethodPut, "/dav/hello.txt", "alice", "0x40_pat_alice_rw", strings.NewReader("hello world"), nil)
	putResp.Body.Close()
	if putResp.StatusCode != http.StatusCreated {
		t.Fatalf("seed PUT failed: %d", putResp.StatusCode)
	}

	// Read-only PAT: OPTIONS, PROPFIND, GET, HEAD succeed
	optResp := env.doReq(t, http.MethodOptions, "/dav/", "alice", "0x40_pat_alice_ro", nil, nil)
	optResp.Body.Close()
	if optResp.StatusCode != http.StatusOK {
		t.Fatalf("read-only OPTIONS expected 200, got %d", optResp.StatusCode)
	}
	if allow := optResp.Header.Get("Allow"); strings.Contains(allow, "PUT") || strings.Contains(allow, "DELETE") {
		t.Fatalf("read-only OPTIONS Allow header should not advertise write methods, got %q", allow)
	}

	pfResp := env.doReq(t, "PROPFIND", "/dav/", "alice", "0x40_pat_alice_ro", nil, map[string]string{"Depth": "1"})
	pfBody, _ := io.ReadAll(pfResp.Body)
	pfResp.Body.Close()
	if pfResp.StatusCode != 207 || !strings.Contains(string(pfBody), "/dav/hello.txt") {
		t.Fatalf("read-only PROPFIND failed: status=%d body=%s", pfResp.StatusCode, string(pfBody))
	}

	getResp := env.doReq(t, http.MethodGet, "/dav/hello.txt", "alice", "0x40_pat_alice_ro", nil, nil)
	getBody, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK || string(getBody) != "hello world" {
		t.Fatalf("read-only GET failed: status=%d body=%q", getResp.StatusCode, string(getBody))
	}

	// Read-only PAT: all write methods rejected with 403 Forbidden
	writeCases := []struct {
		method  string
		path    string
		headers map[string]string
	}{
		{http.MethodPut, "/dav/new.txt", nil},
		{http.MethodPost, "/dav/new.txt", nil},
		{http.MethodDelete, "/dav/hello.txt", nil},
		{"MKCOL", "/dav/NewDir", nil},
		{"COPY", "/dav/hello.txt", map[string]string{"Destination": "/dav/copy.txt"}},
		{"MOVE", "/dav/hello.txt", map[string]string{"Destination": "/dav/moved.txt"}},
		{"LOCK", "/dav/hello.txt", nil},
		{"UNLOCK", "/dav/hello.txt", map[string]string{"Lock-Token": "<opaquelocktoken:fake>"}},
		{"PROPPATCH", "/dav/hello.txt", nil},
	}
	for _, tc := range writeCases {
		resp := env.doReq(t, tc.method, tc.path, "alice", "0x40_pat_alice_ro", strings.NewReader("x"), tc.headers)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("read-only %s %s: expected 403 Forbidden, got %d", tc.method, tc.path, resp.StatusCode)
		}
	}
}

func TestWebDAVFullLifecycleEncryptedOnDiskAndRange206(t *testing.T) {
	env := newTestEnv(t, 10*1024*1024, 50*1024*1024, nil)

	// 1. MKCOL /dav/Docs and /dav/Docs/Sub
	r := env.doReq(t, "MKCOL", "/dav/Docs", "alice", "0x40_pat_alice_rw", nil, nil)
	r.Body.Close()
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("MKCOL /dav/Docs expected 201, got %d", r.StatusCode)
	}

	// Duplicate MKCOL -> 405
	rDup := env.doReq(t, "MKCOL", "/dav/Docs", "alice", "0x40_pat_alice_rw", nil, nil)
	rDup.Body.Close()
	if rDup.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("duplicate MKCOL expected 405, got %d", rDup.StatusCode)
	}

	// Missing parent MKCOL -> 409 Conflict
	rMissing := env.doReq(t, "MKCOL", "/dav/NoSuchParent/Sub", "alice", "0x40_pat_alice_rw", nil, nil)
	rMissing.Body.Close()
	if rMissing.StatusCode != http.StatusConflict {
		t.Fatalf("MKCOL under missing parent expected 409, got %d", rMissing.StatusCode)
	}

	rSub := env.doReq(t, "MKCOL", "/dav/Docs/Sub", "alice", "0x40_pat_alice_rw", nil, nil)
	rSub.Body.Close()
	if rSub.StatusCode != http.StatusCreated {
		t.Fatalf("MKCOL /dav/Docs/Sub expected 201, got %d", rSub.StatusCode)
	}

	// 2. PUT a 320 KiB deterministic payload spanning multiple 64 KiB AES-GCM chunks AND the 256 KiB read window
	payload := make([]byte, 320*1024+137)
	marker := []byte("0X40_SECRET_PLAINTEXT_SENTINEL_DO_NOT_LEAK_ON_DISK")
	for i := range payload {
		payload[i] = byte((i*31 + 17) % 251)
	}
	copy(payload[1024:], marker)
	copy(payload[270000:], marker)
	expectedSum := sha256.Sum256(payload)
	expectedETag := fmt.Sprintf(`"%s"`, hex.EncodeToString(expectedSum[:]))

	putResp := env.doReq(t, http.MethodPut, "/dav/Docs/payload.bin", "alice", "0x40_pat_alice_rw", bytes.NewReader(payload), nil)
	putResp.Body.Close()
	if putResp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT payload.bin expected 201, got %d", putResp.StatusCode)
	}
	if gotETag := putResp.Header.Get("ETag"); gotETag != expectedETag {
		t.Fatalf("PUT ETag mismatch: got %q, want %q", gotETag, expectedETag)
	}

	// Verify temp upload staging directory has zero leaked temp files
	leftover, err := os.ReadDir(env.tempDir)
	if err != nil {
		t.Fatalf("ReadDir tempDir: %v", err)
	}
	if len(leftover) != 0 {
		t.Fatalf("expected 0 leftover temp files in %s, found %d", env.tempDir, len(leftover))
	}

	// 3. Verify ciphertext on disk (0X40V2 magic, exact encrypted length, no plaintext leakage!)
	fileRec, isDir, err := env.backend.FindByFullPath(1, "/Docs/payload.bin")
	if err != nil || isDir || fileRec == nil {
		t.Fatalf("FindByFullPath(/Docs/payload.bin): file=%v isDir=%v err=%v", fileRec, isDir, err)
	}
	rawDiskPath := filepath.Join(env.backend.storageRoot, filepath.FromSlash(fileRec.ObjectKey))
	diskBytes, err := os.ReadFile(rawDiskPath)
	if err != nil {
		t.Fatalf("ReadFile encrypted object %s: %v", rawDiskPath, err)
	}
	expectedEncSize := crypto.EncryptedSize(int64(len(payload)), crypto.DefaultChunkSize)
	if int64(len(diskBytes)) != expectedEncSize {
		t.Fatalf("encrypted disk size mismatch: got %d, want %d", len(diskBytes), expectedEncSize)
	}
	if !bytes.HasPrefix(diskBytes, []byte{'0', 'X', '4', '0', 'V', '2', 0x00, 0x00}) {
		t.Fatalf("encrypted object missing 0X40V2 magic header: got %x", diskBytes[:8])
	}
	if bytes.Contains(diskBytes, marker) {
		t.Fatalf("SECURITY FAILURE: plaintext marker leaked in ciphertext on disk!")
	}

	// 4. PROPFIND on /dav and /dav/Docs/ (Depth: 1)
	for _, propPath := range []string{"/dav", "/dav/"} {
		pf := env.doReq(t, "PROPFIND", propPath, "alice", "0x40_pat_alice_rw", nil, map[string]string{"Depth": "1"})
		body, _ := io.ReadAll(pf.Body)
		pf.Body.Close()
		if pf.StatusCode != 207 {
			t.Fatalf("PROPFIND %s expected 207, got %d", propPath, pf.StatusCode)
		}
		if !strings.Contains(string(body), "/dav/Docs/") {
			t.Fatalf("PROPFIND %s missing /dav/Docs/: %s", propPath, string(body))
		}
	}

	pfDocs := env.doReq(t, "PROPFIND", "/dav/Docs/", "alice", "0x40_pat_alice_rw", nil, map[string]string{"Depth": "1"})
	pfDocsBody, _ := io.ReadAll(pfDocs.Body)
	pfDocs.Body.Close()
	if pfDocs.StatusCode != 207 || !strings.Contains(string(pfDocsBody), "/dav/Docs/payload.bin") || !strings.Contains(string(pfDocsBody), "/dav/Docs/Sub/") {
		t.Fatalf("PROPFIND /dav/Docs/ unexpected: status=%d body=%s", pfDocs.StatusCode, string(pfDocsBody))
	}

	// 5. Full GET -> 200 OK with exact decrypted plaintext (crosses 256 KiB read-ahead window)
	getResp := env.doReq(t, http.MethodGet, "/dav/Docs/payload.bin", "alice", "0x40_pat_alice_rw", nil, nil)
	gotBytes, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET payload.bin expected 200, got %d", getResp.StatusCode)
	}
	if !bytes.Equal(gotBytes, payload) {
		t.Fatalf("GET payload.bin content mismatch (got %d bytes, want %d bytes)", len(gotBytes), len(payload))
	}
	if gotETag := getResp.Header.Get("ETag"); gotETag != expectedETag {
		t.Fatalf("GET ETag mismatch: got %q, want %q", gotETag, expectedETag)
	}

	// 6. Range GET crossing multiple 64 KiB encryption chunk boundaries AND the 256 KiB read window -> 206 Partial Content
	rangeStart, rangeEnd := 250000, 310000
	rangeHdr := fmt.Sprintf("bytes=%d-%d", rangeStart, rangeEnd)
	rResp := env.doReq(t, http.MethodGet, "/dav/Docs/payload.bin", "alice", "0x40_pat_alice_rw", nil, map[string]string{"Range": rangeHdr})
	rBytes, _ := io.ReadAll(rResp.Body)
	rResp.Body.Close()
	if rResp.StatusCode != http.StatusPartialContent {
		t.Fatalf("Range GET expected 206, got %d", rResp.StatusCode)
	}
	wantRange := payload[rangeStart : rangeEnd+1]
	if !bytes.Equal(rBytes, wantRange) {
		t.Fatalf("Range GET bytes mismatch: got %d bytes, want %d bytes", len(rBytes), len(wantRange))
	}
	wantContentRange := fmt.Sprintf("bytes %d-%d/%d", rangeStart, rangeEnd, len(payload))
	if gotCR := rResp.Header.Get("Content-Range"); gotCR != wantContentRange {
		t.Fatalf("Content-Range mismatch: got %q, want %q", gotCR, wantContentRange)
	}

	// Suffix Range GET (last 128 bytes) -> 206 Partial Content
	sufResp := env.doReq(t, http.MethodGet, "/dav/Docs/payload.bin", "alice", "0x40_pat_alice_rw", nil, map[string]string{"Range": "bytes=-128"})
	sufBytes, _ := io.ReadAll(sufResp.Body)
	sufResp.Body.Close()
	if sufResp.StatusCode != http.StatusPartialContent || !bytes.Equal(sufBytes, payload[len(payload)-128:]) {
		t.Fatalf("suffix Range GET failed: status=%d len=%d", sufResp.StatusCode, len(sufBytes))
	}

	// 7. 0-byte placeholder PUT (Finder behavior), followed by overwrite PUT
	zeroResp := env.doReq(t, http.MethodPut, "/dav/Docs/note.txt", "alice", "0x40_pat_alice_rw", bytes.NewReader(nil), nil)
	zeroResp.Body.Close()
	if zeroResp.StatusCode != http.StatusCreated {
		t.Fatalf("0-byte PUT expected 201, got %d", zeroResp.StatusCode)
	}
	zeroRec, _, err := env.backend.FindByFullPath(1, "/Docs/note.txt")
	if err != nil {
		t.Fatalf("lookup 0-byte file: %v", err)
	}
	oldNoteKey := zeroRec.ObjectKey

	zeroGet := env.doReq(t, http.MethodGet, "/dav/Docs/note.txt", "alice", "0x40_pat_alice_rw", nil, nil)
	zeroBody, _ := io.ReadAll(zeroGet.Body)
	zeroGet.Body.Close()
	if zeroGet.StatusCode != http.StatusOK || len(zeroBody) != 0 {
		t.Fatalf("0-byte GET expected 200 empty, got status=%d len=%d", zeroGet.StatusCode, len(zeroBody))
	}

	owResp := env.doReq(t, http.MethodPut, "/dav/Docs/note.txt", "alice", "0x40_pat_alice_rw", strings.NewReader("updated note v2"), nil)
	owResp.Body.Close()
	if owResp.StatusCode != http.StatusCreated {
		t.Fatalf("overwrite PUT expected 201, got %d", owResp.StatusCode)
	}
	// Old encrypted object should have been deleted from disk
	if _, statErr := os.Stat(filepath.Join(env.backend.storageRoot, filepath.FromSlash(oldNoteKey))); !os.IsNotExist(statErr) {
		t.Fatalf("expected replaced object %s to be deleted from disk, statErr=%v", oldNoteKey, statErr)
	}

	// 8. MOVE (same-directory rename, cross-directory move+rename, and folder move+rename)
	mvSame := env.doReq(t, "MOVE", "/dav/Docs/note.txt", "alice", "0x40_pat_alice_rw", nil, map[string]string{
		"Destination": env.server.URL + "/dav/Docs/note-renamed.txt",
	})
	mvSame.Body.Close()
	if mvSame.StatusCode != http.StatusCreated {
		t.Fatalf("same-dir MOVE expected 201, got %d", mvSame.StatusCode)
	}

	mvCross := env.doReq(t, "MOVE", "/dav/Docs/note-renamed.txt", "alice", "0x40_pat_alice_rw", nil, map[string]string{
		"Destination": env.server.URL + "/dav/Docs/Sub/final-note.txt",
	})
	mvCross.Body.Close()
	if mvCross.StatusCode != http.StatusCreated {
		t.Fatalf("cross-dir MOVE expected 201, got %d", mvCross.StatusCode)
	}

	// Move+rename directory /dav/Docs/Sub -> /dav/Archive
	mvDir := env.doReq(t, "MOVE", "/dav/Docs/Sub", "alice", "0x40_pat_alice_rw", nil, map[string]string{
		"Destination": env.server.URL + "/dav/Archive",
	})
	mvDir.Body.Close()
	if mvDir.StatusCode != http.StatusCreated {
		t.Fatalf("folder MOVE expected 201, got %d", mvDir.StatusCode)
	}

	movedGet := env.doReq(t, http.MethodGet, "/dav/Archive/final-note.txt", "alice", "0x40_pat_alice_rw", nil, nil)
	movedBody, _ := io.ReadAll(movedGet.Body)
	movedGet.Body.Close()
	if movedGet.StatusCode != http.StatusOK || string(movedBody) != "updated note v2" {
		t.Fatalf("GET after folder MOVE failed: status=%d body=%q", movedGet.StatusCode, string(movedBody))
	}

	// 9. COPY file
	cpResp := env.doReq(t, "COPY", "/dav/Archive/final-note.txt", "alice", "0x40_pat_alice_rw", nil, map[string]string{
		"Destination": env.server.URL + "/dav/copied-note.txt",
	})
	cpResp.Body.Close()
	if cpResp.StatusCode != http.StatusCreated {
		t.Fatalf("COPY expected 201, got %d", cpResp.StatusCode)
	}
	cpGet := env.doReq(t, http.MethodGet, "/dav/copied-note.txt", "alice", "0x40_pat_alice_rw", nil, nil)
	cpBody, _ := io.ReadAll(cpGet.Body)
	cpGet.Body.Close()
	if cpGet.StatusCode != http.StatusOK || string(cpBody) != "updated note v2" {
		t.Fatalf("GET copied file failed: status=%d body=%q", cpGet.StatusCode, string(cpBody))
	}

	// 10. DELETE file, DELETE non-empty folder, DELETE missing, DELETE root
	delFile := env.doReq(t, http.MethodDelete, "/dav/copied-note.txt", "alice", "0x40_pat_alice_rw", nil, nil)
	delFile.Body.Close()
	if delFile.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE file expected 204, got %d", delFile.StatusCode)
	}
	getDeleted := env.doReq(t, http.MethodGet, "/dav/copied-note.txt", "alice", "0x40_pat_alice_rw", nil, nil)
	getDeleted.Body.Close()
	if getDeleted.StatusCode != http.StatusNotFound {
		t.Fatalf("GET deleted file expected 404, got %d", getDeleted.StatusCode)
	}

	delDir := env.doReq(t, http.MethodDelete, "/dav/Archive", "alice", "0x40_pat_alice_rw", nil, nil)
	delDir.Body.Close()
	if delDir.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE folder expected 204, got %d", delDir.StatusCode)
	}
	getDeletedChild := env.doReq(t, http.MethodGet, "/dav/Archive/final-note.txt", "alice", "0x40_pat_alice_rw", nil, nil)
	getDeletedChild.Body.Close()
	if getDeletedChild.StatusCode != http.StatusNotFound {
		t.Fatalf("GET file inside deleted folder expected 404, got %d", getDeletedChild.StatusCode)
	}

	delMissing := env.doReq(t, http.MethodDelete, "/dav/never-existed.txt", "alice", "0x40_pat_alice_rw", nil, nil)
	delMissing.Body.Close()
	if delMissing.StatusCode != http.StatusNotFound {
		t.Fatalf("DELETE missing file expected 404, got %d", delMissing.StatusCode)
	}

	delRoot := env.doReq(t, http.MethodDelete, "/dav/", "alice", "0x40_pat_alice_rw", nil, nil)
	delRoot.Body.Close()
	if delRoot.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE root expected 405, got %d", delRoot.StatusCode)
	}
}

func TestWebDAVQuotaMaxUploadAndUserIsolation(t *testing.T) {
	// Max upload 1024 bytes, per-user quota 1200 bytes
	env := newTestEnv(t, 1024, 1200, nil)

	// 1. Upload exceeding maxUploadSize with Content-Length -> 413
	bigPayload := bytes.Repeat([]byte("A"), 2048)
	bigResp := env.doReq(t, http.MethodPut, "/dav/big.bin", "alice", "0x40_pat_alice_rw", bytes.NewReader(bigPayload), nil)
	bigResp.Body.Close()
	if bigResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized PUT expected 413, got %d", bigResp.StatusCode)
	}

	// 2. Upload 700 bytes -> succeeds
	p700 := bytes.Repeat([]byte("B"), 700)
	r1 := env.doReq(t, http.MethodPut, "/dav/data.bin", "alice", "0x40_pat_alice_rw", bytes.NewReader(p700), nil)
	r1.Body.Close()
	if r1.StatusCode != http.StatusCreated {
		t.Fatalf("700-byte PUT expected 201, got %d", r1.StatusCode)
	}

	// 3. Overwrite same file with 900 bytes -> succeeds because old 700 bytes are reclaimed (900 <= 1200)
	p900 := bytes.Repeat([]byte("C"), 900)
	r2 := env.doReq(t, http.MethodPut, "/dav/data.bin", "alice", "0x40_pat_alice_rw", bytes.NewReader(p900), nil)
	r2.Body.Close()
	if r2.StatusCode != http.StatusCreated {
		t.Fatalf("900-byte overwrite PUT expected 201 (quota reclaimed), got %d", r2.StatusCode)
	}

	// 4. Upload a second 500-byte file -> fails quota (900 + 500 = 1400 > 1200)
	p500 := bytes.Repeat([]byte("D"), 500)
	r3 := env.doReq(t, http.MethodPut, "/dav/second.bin", "alice", "0x40_pat_alice_rw", bytes.NewReader(p500), nil)
	r3.Body.Close()
	if r3.StatusCode == http.StatusCreated || r3.StatusCode == http.StatusOK {
		t.Fatalf("quota-exceeding PUT should have failed, got %d", r3.StatusCode)
	}

	// 5. Multi-user isolation: bob cannot read alice's file, and bob's LOCK/PUT on same path is isolated
	lockXML := `<?xml version="1.0" encoding="utf-8" ?>
<D:lockinfo xmlns:D='DAV:'>
  <D:lockscope><D:exclusive/></D:lockscope>
  <D:locktype><D:write/></D:locktype>
  <D:owner><D:href>alice</D:href></D:owner>
</D:lockinfo>`
	lockResp := env.doReq(t, "LOCK", "/dav/data.bin", "alice", "0x40_pat_alice_rw", strings.NewReader(lockXML), map[string]string{
		"Content-Type": "application/xml",
		"Timeout":      "Second-300",
	})
	lockToken := lockResp.Header.Get("Lock-Token")
	lockResp.Body.Close()
	if lockResp.StatusCode != http.StatusOK || lockToken == "" {
		t.Fatalf("LOCK expected 200 + Lock-Token, got status=%d token=%q", lockResp.StatusCode, lockToken)
	}

	// Bob should NOT see alice's /dav/data.bin
	bobGet := env.doReq(t, http.MethodGet, "/dav/data.bin", "bob", "0x40_pat_bob_rw", nil, nil)
	bobGet.Body.Close()
	if bobGet.StatusCode != http.StatusNotFound {
		t.Fatalf("bob should not see alice's file, expected 404 got %d", bobGet.StatusCode)
	}

	// Bob CAN write his own /dav/data.bin even while alice holds a lock on /dav/data.bin
	bobPut := env.doReq(t, http.MethodPut, "/dav/data.bin", "bob", "0x40_pat_bob_rw", strings.NewReader("bob-owned"), nil)
	bobPut.Body.Close()
	if bobPut.StatusCode != http.StatusCreated {
		t.Fatalf("bob PUT on same path should succeed independently of alice's lock, got %d", bobPut.StatusCode)
	}

	// Unlock alice's lock
	unlockResp := env.doReq(t, "UNLOCK", "/dav/data.bin", "alice", "0x40_pat_alice_rw", nil, map[string]string{
		"Lock-Token": lockToken,
	})
	unlockResp.Body.Close()
	if unlockResp.StatusCode != http.StatusNoContent {
		t.Fatalf("UNLOCK expected 204, got %d", unlockResp.StatusCode)
	}

	// Verify no temp files leaked
	leftover, err := os.ReadDir(env.tempDir)
	if err != nil {
		t.Fatalf("ReadDir tempDir: %v", err)
	}
	if len(leftover) != 0 {
		t.Fatalf("expected 0 leftover temp files, found %d", len(leftover))
	}
}

func TestWebDAVEdgeCasesPropPatchChunkedLimitAndReaddirPagination(t *testing.T) {
	env := newTestEnv(t, 1024, 50*1024, nil)

	// Seed a file and a folder
	seed := "precious-content-must-not-be-truncated"
	r := env.doReq(t, http.MethodPut, "/dav/keep.txt", "alice", "0x40_pat_alice_rw", strings.NewReader(seed), nil)
	r.Body.Close()
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("seed PUT expected 201, got %d", r.StatusCode)
	}
	mk := env.doReq(t, "MKCOL", "/dav/Folder", "alice", "0x40_pat_alice_rw", nil, nil)
	mk.Body.Close()
	if mk.StatusCode != http.StatusCreated {
		t.Fatalf("MKCOL expected 201, got %d", mk.StatusCode)
	}

	// 1. PROPPATCH opens file with O_RDWR (no O_TRUNC/O_CREATE) and MUST NOT truncate keep.txt
	propPatchXML := `<?xml version="1.0" encoding="utf-8" ?>
<D:propertyupdate xmlns:D="DAV:" xmlns:Z="http://example.com/ns/">
  <D:set><D:prop><Z:custom>val</Z:custom></D:prop></D:set>
</D:propertyupdate>`
	pp := env.doReq(t, "PROPPATCH", "/dav/keep.txt", "alice", "0x40_pat_alice_rw", strings.NewReader(propPatchXML), map[string]string{
		"Content-Type": "application/xml",
	})
	pp.Body.Close()
	if pp.StatusCode != 207 {
		t.Fatalf("PROPPATCH expected 207 Multi-Status, got %d", pp.StatusCode)
	}
	getAfterPP := env.doReq(t, http.MethodGet, "/dav/keep.txt", "alice", "0x40_pat_alice_rw", nil, nil)
	bodyAfterPP, _ := io.ReadAll(getAfterPP.Body)
	getAfterPP.Body.Close()
	if getAfterPP.StatusCode != http.StatusOK || string(bodyAfterPP) != seed {
		t.Fatalf("PROPPATCH corrupted file content: status=%d body=%q", getAfterPP.StatusCode, string(bodyAfterPP))
	}

	// 2. Chunked PUT (unknown Content-Length) exceeding maxUploadSize is rejected without leaking temp files
	chunkedBody := io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("Z"), 2048)))
	chunkReq, err := http.NewRequest(http.MethodPut, env.server.URL+"/dav/chunked-too-big.bin", chunkedBody)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	chunkReq.ContentLength = -1
	chunkReq.SetBasicAuth("alice", "0x40_pat_alice_rw")
	chunkResp, err := env.server.Client().Do(chunkReq)
	if err != nil {
		t.Fatalf("chunked PUT Do: %v", err)
	}
	chunkResp.Body.Close()
	if chunkResp.StatusCode == http.StatusCreated || chunkResp.StatusCode == http.StatusOK {
		t.Fatalf("chunked oversized PUT should fail, got %d", chunkResp.StatusCode)
	}
	checkMissing := env.doReq(t, http.MethodGet, "/dav/chunked-too-big.bin", "alice", "0x40_pat_alice_rw", nil, nil)
	checkMissing.Body.Close()
	if checkMissing.StatusCode != http.StatusNotFound {
		t.Fatalf("rejected chunked file should not exist, got %d", checkMissing.StatusCode)
	}

	// 3. PUT over existing directory must fail and keep directory intact
	putOverDir := env.doReq(t, http.MethodPut, "/dav/Folder", "alice", "0x40_pat_alice_rw", strings.NewReader("nope"), nil)
	putOverDir.Body.Close()
	if putOverDir.StatusCode == http.StatusCreated || putOverDir.StatusCode == http.StatusOK {
		t.Fatalf("PUT over directory should fail, got %d", putOverDir.StatusCode)
	}

	// 4. MOVE Overwrite semantics: Overwrite: F -> 412, omitted Overwrite -> defaults to T (204)
	rOther := env.doReq(t, http.MethodPut, "/dav/other.txt", "alice", "0x40_pat_alice_rw", strings.NewReader("other-data"), nil)
	rOther.Body.Close()
	if rOther.StatusCode != http.StatusCreated {
		t.Fatalf("PUT other.txt expected 201, got %d", rOther.StatusCode)
	}
	mvNoOverwrite := env.doReq(t, "MOVE", "/dav/other.txt", "alice", "0x40_pat_alice_rw", nil, map[string]string{
		"Destination": env.server.URL + "/dav/keep.txt",
		"Overwrite":   "F",
	})
	mvNoOverwrite.Body.Close()
	if mvNoOverwrite.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("MOVE with Overwrite: F over existing file expected 412, got %d", mvNoOverwrite.StatusCode)
	}
	mvDefaultOverwrite := env.doReq(t, "MOVE", "/dav/other.txt", "alice", "0x40_pat_alice_rw", nil, map[string]string{
		"Destination": env.server.URL + "/dav/keep.txt",
	})
	mvDefaultOverwrite.Body.Close()
	if mvDefaultOverwrite.StatusCode != http.StatusNoContent {
		t.Fatalf("MOVE with omitted Overwrite (RFC 4918 default T) expected 204, got %d", mvDefaultOverwrite.StatusCode)
	}
	getReplaced := env.doReq(t, http.MethodGet, "/dav/keep.txt", "alice", "0x40_pat_alice_rw", nil, nil)
	replacedBody, _ := io.ReadAll(getReplaced.Body)
	getReplaced.Body.Close()
	if getReplaced.StatusCode != http.StatusOK || string(replacedBody) != "other-data" {
		t.Fatalf("expected replaced keep.txt to contain 'other-data', got status=%d body=%q", getReplaced.StatusCode, string(replacedBody))
	}

	// 5. davDirFile.Readdir pagination + Seek(0, SeekStart) rewind
	for i := 1; i <= 4; i++ {
		resp := env.doReq(t, http.MethodPut, fmt.Sprintf("/dav/Folder/f%d.txt", i), "alice", "0x40_pat_alice_rw", strings.NewReader("x"), nil)
		resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("PUT f%d.txt failed: %d", i, resp.StatusCode)
		}
	}
	ufs := newUserFileSystem(env.backend, nil, 1, env.tempDir)
	dirHandle, err := ufs.OpenFile(context.Background(), "/Folder", os.O_RDONLY, 0)
	if err != nil {
		t.Fatalf("OpenFile /Folder: %v", err)
	}
	defer dirHandle.Close()

	b1, err := dirHandle.Readdir(2)
	if err != nil || len(b1) != 2 {
		t.Fatalf("Readdir(2) #1: len=%d err=%v", len(b1), err)
	}
	b2, err := dirHandle.Readdir(2)
	if err != nil || len(b2) != 2 {
		t.Fatalf("Readdir(2) #2: len=%d err=%v", len(b2), err)
	}
	b3, err := dirHandle.Readdir(2)
	if !errors.Is(err, io.EOF) || len(b3) != 0 {
		t.Fatalf("Readdir(2) #3 expected EOF, got len=%d err=%v", len(b3), err)
	}
	if _, err := dirHandle.Seek(0, io.SeekStart); err != nil {
		t.Fatalf("dir Seek(0, SeekStart): %v", err)
	}
	all, err := dirHandle.Readdir(-1)
	if err != nil || len(all) != 4 {
		t.Fatalf("Readdir(-1) after rewind expected 4 entries, got len=%d err=%v", len(all), err)
	}

	// Verify temp dir clean
	leftover, err := os.ReadDir(env.tempDir)
	if err != nil {
		t.Fatalf("ReadDir tempDir: %v", err)
	}
	if len(leftover) != 0 {
		t.Fatalf("expected 0 leftover temp files, found %d", len(leftover))
	}
}

type quotaAwareMemBackend struct {
	*memEncryptedBackend
	versioningEnabled bool
}

func (q *quotaAwareMemBackend) IsVersioningEnabled() bool {
	return q.versioningEnabled
}

func (q *quotaAwareMemBackend) GetStorageStats(_ context.Context, userID uint) (*models.StorageStats, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	var used int64
	for _, f := range q.files {
		if f.UserID == userID && f.MimeType != "inode/directory" {
			billed := f.Size
			if f.EncryptedSize > billed {
				billed = f.EncryptedSize
			}
			used += billed
		}
	}
	return &models.StorageStats{
		TotalUsed: used,
	}, nil
}

func TestWebDAV_OverwriteReclaimAndChunkedPut413(t *testing.T) {
	gin.SetMode(gin.TestMode)

	// 1. Overwrite near quota with versioning disabled MUST succeed because overwritten file size is reclaimed
	// in effectiveMaxUploadSize (P1-6).
	base := newMemEncryptedBackend(t, 1024, 1200)
	qaBackend := &quotaAwareMemBackend{memEncryptedBackend: base, versioningEnabled: false}
	quota := &mockQuotaProvider{maxUploadSize: 1024, userLimit: 1200}
	tempDir := t.TempDir()
	h := newHandlerWithBackend(qaBackend, func(_ context.Context, user, pass string) (uint, bool, error) {
		if user == "alice" && pass == "pw" {
			return 1, true, nil
		}
		return 0, false, errors.New("denied")
	}, quota, nil, tempDir)
	r := gin.New()
	h.RegisterRoutes(r)
	srv := httptest.NewServer(r)
	defer srv.Close()

	put := func(path string, body io.Reader, contentLen int64) *http.Response {
		req, err := http.NewRequest(http.MethodPut, srv.URL+path, body)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.SetBasicAuth("alice", "pw")
		req.ContentLength = contentLen
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("Do PUT %s: %v", path, err)
		}
		return resp
	}

	// Upload initial 700B file (stored encrypted ~844B <= 1200B quota).
	p700 := bytes.Repeat([]byte("A"), 700)
	r1 := put("/dav/report.bin", bytes.NewReader(p700), int64(len(p700)))
	r1.Body.Close()
	if r1.StatusCode != http.StatusCreated {
		t.Fatalf("initial 700B PUT expected 201, got %d", r1.StatusCode)
	}

	// Overwrite same file with 900B while versioning is disabled: without reclaim remaining was 1200-844=356 < 900!
	// With P1-6 reclaim, remaining becomes 1200 >= 900 -> succeeds with 201!
	p900 := bytes.Repeat([]byte("B"), 900)
	r2 := put("/dav/report.bin", bytes.NewReader(p900), int64(len(p900)))
	r2.Body.Close()
	if r2.StatusCode != http.StatusCreated {
		t.Fatalf("P1-6: 900B overwrite PUT (versioning disabled) expected 201, got %d", r2.StatusCode)
	}

	// 2. Chunked PUT (Content-Length = -1) exceeding maxUploadSize MUST map services.ErrFileTooLarge -> HTTP 413 (never 405!).
	bigChunked := bytes.Repeat([]byte("X"), 2048)
	rChunked := put("/dav/chunked-too-big.bin", io.NopCloser(bytes.NewReader(bigChunked)), -1)
	rChunked.Body.Close()
	if rChunked.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("P1-6: chunked oversized PUT expected 413 Request Entity Too Large, got %d", rChunked.StatusCode)
	}

	// 3. When versioning IS enabled, overwriting near quota does NOT reclaim old version size -> returns 507 Insufficient Storage.
	qaBackend.versioningEnabled = true
	p800 := bytes.Repeat([]byte("V"), 800)
	rVer := put("/dav/report.bin", bytes.NewReader(p800), int64(len(p800)))
	rVer.Body.Close()
	if rVer.StatusCode != http.StatusInsufficientStorage {
		t.Fatalf("P2: overwrite with versioning enabled near quota expected 507 Insufficient Storage, got %d", rVer.StatusCode)
	}
}

func TestWebDAV_CompressedRangeDisabledAnd507Vs413(t *testing.T) {
	gin.SetMode(gin.TestMode)

	base := newMemEncryptedBackend(t, 2048, 1200)
	qaBackend := &quotaAwareMemBackend{memEncryptedBackend: base, versioningEnabled: false}
	quota := &mockQuotaProvider{maxUploadSize: 2048, userLimit: 1200}
	h := newHandlerWithBackend(qaBackend, func(_ context.Context, user, pass string) (uint, bool, error) {
		if user == "alice" && pass == "pw" {
			return 1, true, nil
		}
		return 0, false, errors.New("denied")
	}, quota, nil, t.TempDir())
	r := gin.New()
	h.RegisterRoutes(r)
	srv := httptest.NewServer(r)
	defer srv.Close()

	// 1. Seed a real Zstd-compressed 0X40V2 file directly in storage + catalog.
	plain := bytes.Repeat([]byte("webdav-compressible-line-0123456789\n"), 200)
	kr, err := crypto.NewKeyRing(0, base.kek)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	fileID := uuid.New()
	objKey := fmt.Sprintf("users/1/%s.enc", fileID)
	var ctBuf bytes.Buffer
	encSize, shaHex, compressed, err := crypto.EncryptStreamAdaptiveWithKeyRing(kr, objKey, "text/plain", "notes.txt", int64(len(plain)), bytes.NewReader(plain), &ctBuf)
	if err != nil || !compressed {
		t.Fatalf("EncryptStreamAdaptiveWithKeyRing: compressed=%v err=%v", compressed, err)
	}
	if err := base.store.Put(context.Background(), objKey, bytes.NewReader(ctBuf.Bytes()), int64(ctBuf.Len())); err != nil {
		t.Fatalf("store.Put: %v", err)
	}
	now := time.Now().UTC()
	base.mu.Lock()
	base.files[fileID] = &models.File{
		ID:             fileID,
		CreatedAt:      now,
		UpdatedAt:      now,
		UserID:         1,
		Filename:       fileID.String() + ".txt",
		OriginalName:   "notes.txt",
		ObjectKey:      objKey,
		StorageBackend: base.store.Name(),
		VirtualPath:    "/",
		SHA256:         shaHex,
		MimeType:       "text/plain",
		Size:           int64(len(plain)),
		EncryptedSize:  encSize,
		IsCompressed:   true,
	}
	base.mu.Unlock()

	// GET with Range on compressed file MUST bypass Range -> 200 OK full body + Accept-Ranges: none.
	getReq, err := http.NewRequest(http.MethodGet, srv.URL+"/dav/notes.txt", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	getReq.SetBasicAuth("alice", "pw")
	getReq.Header.Set("Range", "bytes=0-15")
	getResp, err := srv.Client().Do(getReq)
	if err != nil {
		t.Fatalf("Do GET: %v", err)
	}
	body, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()

	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("compressed WebDAV Range GET status = %d, want 200 OK", getResp.StatusCode)
	}
	if got := getResp.Header.Get("Accept-Ranges"); got != "none" {
		t.Fatalf("Accept-Ranges = %q, want none", got)
	}
	if !bytes.Equal(body, plain) {
		t.Fatalf("compressed WebDAV GET body mismatch: got %d bytes, want %d", len(body), len(plain))
	}

	// 2. PUT <= maxUploadSize (2048) but > remaining quota -> 507 Insufficient Storage.
	//    PUT > maxUploadSize (2048) -> 413 Request Entity Too Large.
	putStatus := func(name string, sz int) int {
		req, err := http.NewRequest(http.MethodPut, srv.URL+"/dav/"+name, bytes.NewReader(bytes.Repeat([]byte("Q"), sz)))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.SetBasicAuth("alice", "pw")
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("Do PUT: %v", err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := putStatus("over-quota.bin", 1500); code != http.StatusInsufficientStorage {
		t.Fatalf("PUT exceeding user quota (<= maxUploadSize) status = %d, want 507", code)
	}
	if code := putStatus("over-maxfile.bin", 2500); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("PUT exceeding maxUploadSize status = %d, want 413", code)
	}
}

type reservedQuotaMemBackend struct {
	*memEncryptedBackend
	reserved int64
}

func (r *reservedQuotaMemBackend) GetStorageStats(_ context.Context, _ uint) (*models.StorageStats, error) {
	return &models.StorageStats{TotalUsed: 0}, nil
}

func (r *reservedQuotaMemBackend) GetReservedQuota(_ uint) int64 {
	return r.reserved
}

func TestWebDAV_EffectiveUploadLimitsSubtractsReservedQuotaAndEncryptedOverhead(t *testing.T) {
	base := newMemEncryptedBackend(t, 4096, 1000)
	rb := &reservedQuotaMemBackend{
		memEncryptedBackend: base,
		reserved:            600, // 400 bytes remaining quota
	}
	quota := &mockQuotaProvider{maxUploadSize: 4096, userLimit: 1000}

	h := newHandlerWithBackend(rb, func(_ context.Context, username, password string) (uint, bool, error) {
		if username == "alice" && password == "pw" {
			return 1, true, nil
		}
		return 0, false, services.ErrAccessDenied
	}, quota, nil, t.TempDir())
	srv := httptest.NewServer(h)
	defer srv.Close()

	// 300B plaintext -> 128 + 300 + 16 = 444B billed encrypted size > 400B remaining (1000 - 600 reserved) -> MUST fail fast with 507!
	reqFail, _ := http.NewRequest(http.MethodPut, srv.URL+"/dav/too-big-encrypted.bin", bytes.NewReader(bytes.Repeat([]byte("A"), 300)))
	reqFail.SetBasicAuth("alice", "pw")
	respFail, err := srv.Client().Do(reqFail)
	if err != nil {
		t.Fatalf("Do PUT (over encrypted quota): %v", err)
	}
	respFail.Body.Close()
	if respFail.StatusCode != http.StatusInsufficientStorage {
		t.Fatalf("PUT 300B plaintext (444B billed > 400B remaining) status = %d, want 507", respFail.StatusCode)
	}

	// 200B plaintext -> 128 + 200 + 16 = 344B billed <= 400B remaining -> MUST succeed!
	reqOK, _ := http.NewRequest(http.MethodPut, srv.URL+"/dav/fits-encrypted.bin", bytes.NewReader(bytes.Repeat([]byte("B"), 200)))
	reqOK.SetBasicAuth("alice", "pw")
	respOK, err := srv.Client().Do(reqOK)
	if err != nil {
		t.Fatalf("Do PUT (within encrypted quota): %v", err)
	}
	respOK.Body.Close()
	if respOK.StatusCode != http.StatusCreated && respOK.StatusCode != http.StatusNoContent {
		t.Fatalf("PUT 200B plaintext (344B billed <= 400B remaining) status = %d, want 201/204", respOK.StatusCode)
	}
}

func TestWebDAV_RedisLockSystemLifecycleAndHierarchy(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	// Two independent LockSystem instances (simulating 2 pods) sharing the same Redis key.
	lsA := NewRedisLockSystem(rdb)
	lsB := NewRedisLockSystem(rdb)
	now := time.Now().UTC().Truncate(time.Millisecond)

	// 1. OwnerXML cap rejection.
	if _, err := lsA.Create(now, xwebdav.LockDetails{
		Root:     "/a.txt",
		Duration: time.Minute,
		OwnerXML: strings.Repeat("x", davMaxLockOwnerBytes+1),
	}); !errors.Is(err, errLockOwnerTooLarge) {
		t.Fatalf("expected errLockOwnerTooLarge, got %v", err)
	}

	// 2. Infinite-depth lock on /docs blocks child /docs/sub/file.txt on peer pod B.
	tokDir, err := lsA.Create(now, xwebdav.LockDetails{
		Root:      "/docs",
		Duration:  10 * time.Minute,
		OwnerXML:  "<owner>podA|special</owner>",
		ZeroDepth: false,
	})
	if err != nil || !strings.HasPrefix(tokDir, "urn:uuid:") {
		t.Fatalf("Create(/docs): tok=%q err=%v", tokDir, err)
	}
	if _, err := lsB.Create(now, xwebdav.LockDetails{
		Root:      "/docs/sub/file.txt",
		Duration:  time.Minute,
		ZeroDepth: true,
	}); !errors.Is(err, xwebdav.ErrLocked) {
		t.Fatalf("peer Create(/docs/sub/file.txt) under infinite lock = %v, want ErrLocked", err)
	}

	// 3. Confirm on peer pod B matches descendant via ancestor infinite-depth lock and holds exclusively.
	release, err := lsB.Confirm(now, "/docs/sub/file.txt", "", xwebdav.Condition{Token: tokDir})
	if err != nil {
		t.Fatalf("peer Confirm(/docs/sub/file.txt): %v", err)
	}
	// While held, a second Confirm, Refresh, and Unlock must all reject cleanly.
	if _, err := lsA.Confirm(now, "/docs/sub/file.txt", "", xwebdav.Condition{Token: tokDir}); !errors.Is(err, xwebdav.ErrConfirmationFailed) {
		t.Fatalf("Confirm while held = %v, want ErrConfirmationFailed", err)
	}
	if _, err := lsA.Refresh(now, tokDir, 5*time.Minute); !errors.Is(err, xwebdav.ErrLocked) {
		t.Fatalf("Refresh while held = %v, want ErrLocked", err)
	}
	if err := lsA.Unlock(now, tokDir); !errors.Is(err, xwebdav.ErrLocked) {
		t.Fatalf("Unlock while held = %v, want ErrLocked", err)
	}

	// Release hold -> Refresh succeeds and preserves OwnerXML (including '|') and Root.
	release()
	details, err := lsB.Refresh(now.Add(time.Second), tokDir, 2*time.Hour) // clamped to davMaxLockDuration (1h)
	if err != nil {
		t.Fatalf("Refresh after release: %v", err)
	}
	if details.Root != "/docs" || details.OwnerXML != "<owner>podA|special</owner>" || details.ZeroDepth || details.Duration != davMaxLockDuration {
		t.Fatalf("unexpected refreshed details: %+v", details)
	}

	// Unlock on peer pod B succeeds; second Unlock returns ErrNoSuchLock.
	if err := lsB.Unlock(now.Add(2*time.Second), tokDir); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	if err := lsA.Unlock(now.Add(2*time.Second), tokDir); !errors.Is(err, xwebdav.ErrNoSuchLock) {
		t.Fatalf("second Unlock = %v, want ErrNoSuchLock", err)
	}

	// 4. Zero-depth lock on /dir does NOT block child /dir/child.txt, and expires cleanly past TTL.
	tokZero, err := lsA.Create(now, xwebdav.LockDetails{
		Root:      "/dir",
		Duration:  30 * time.Second,
		ZeroDepth: true,
	})
	if err != nil {
		t.Fatalf("Create(/dir zero-depth): %v", err)
	}
	tokChild, err := lsB.Create(now, xwebdav.LockDetails{
		Root:      "/dir/child.txt",
		Duration:  30 * time.Second,
		ZeroDepth: true,
	})
	if err != nil {
		t.Fatalf("Create(/dir/child.txt) under zero-depth /dir failed: %v", err)
	}
	// After TTL elapses, both locks auto-prune and /dir can be re-locked immediately.
	future := now.Add(31 * time.Second)
	if err := lsA.Unlock(future, tokZero); !errors.Is(err, xwebdav.ErrNoSuchLock) {
		t.Fatalf("expected expired zero-depth lock pruned, got %v", err)
	}
	if _, err := lsB.Create(future, xwebdav.LockDetails{Root: "/dir", Duration: time.Minute}); err != nil {
		t.Fatalf("re-lock /dir after expiry (tokChild=%s): %v", tokChild, err)
	}
}

func TestWebDAV_CopyQuotaAndSizeErrorsReturn507And413(t *testing.T) {
	gin.SetMode(gin.TestMode)

	// Seed a 1000-byte source file (1144B billed) inside a 1800-byte quota with maxUploadSize=2048.
	// Copying it requires another 1144B -> exceeds remaining quota (656B) while <= maxUploadSize -> 507!
	base := newMemEncryptedBackend(t, 2048, 1800)
	qaBackend := &quotaAwareMemBackend{memEncryptedBackend: base, versioningEnabled: false}
	quota := &mockQuotaProvider{maxUploadSize: 2048, userLimit: 1800}
	h := newHandlerWithBackend(qaBackend, func(_ context.Context, user, pass string) (uint, bool, error) {
		if user == "alice" && pass == "pw" {
			return 1, true, nil
		}
		return 0, false, errors.New("denied")
	}, quota, nil, t.TempDir())
	r := gin.New()
	h.RegisterRoutes(r)
	srv := httptest.NewServer(r)
	defer srv.Close()

	if _, err := base.ReplaceOrUploadStream(context.Background(), 1, "/", "source.bin", 1000, bytes.NewReader(bytes.Repeat([]byte("S"), 1000))); err != nil {
		t.Fatalf("seed source.bin: %v", err)
	}

	// 1. COPY exceeding remaining quota -> 507 Insufficient Storage!
	copyOverQuota, err := http.NewRequest("COPY", srv.URL+"/dav/source.bin", nil)
	if err != nil {
		t.Fatalf("NewRequest COPY: %v", err)
	}
	copyOverQuota.SetBasicAuth("alice", "pw")
	copyOverQuota.Header.Set("Destination", srv.URL+"/dav/source-copy.bin")
	respQuota, err := srv.Client().Do(copyOverQuota)
	if err != nil {
		t.Fatalf("Do COPY (over quota): %v", err)
	}
	respQuota.Body.Close()
	if respQuota.StatusCode != http.StatusInsufficientStorage {
		t.Fatalf("P2: COPY exceeding user quota status = %d, want 507 Insufficient Storage", respQuota.StatusCode)
	}

	// 2. Lower maxUploadSize below source size while raising quota -> COPY must return 413 Request Entity Too Large!
	quota.userLimit = 100 * 1024
	quota.maxUploadSize = 500
	base.userQuota = 100 * 1024
	base.maxUploadSize = 500

	copyTooLarge, err := http.NewRequest("COPY", srv.URL+"/dav/source.bin", nil)
	if err != nil {
		t.Fatalf("NewRequest COPY (too large): %v", err)
	}
	copyTooLarge.SetBasicAuth("alice", "pw")
	copyTooLarge.Header.Set("Destination", srv.URL+"/dav/source-copy2.bin")
	respLarge, err := srv.Client().Do(copyTooLarge)
	if err != nil {
		t.Fatalf("Do COPY (over maxUploadSize): %v", err)
	}
	respLarge.Body.Close()
	if respLarge.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("P2: COPY exceeding maxUploadSize status = %d, want 413 Request Entity Too Large", respLarge.StatusCode)
	}
}

func TestWebDAV_RedisLockHoldHeartbeatRenewal(t *testing.T) {
	var rdb *redis.Client
	if addr := strings.TrimSpace(os.Getenv("TEST_REDIS_ADDR")); addr != "" {
		rdb = redis.NewClient(&redis.Options{Addr: addr})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := rdb.Ping(ctx).Err(); err != nil {
			_ = rdb.Close()
			t.Fatalf("connect TEST_REDIS_ADDR (%s): %v", addr, err)
		}
		t.Cleanup(func() { _ = rdb.Close() })
	} else {
		mr := miniredis.RunT(t)
		rdb = redis.NewClient(&redis.Options{Addr: mr.Addr()})
		t.Cleanup(func() { _ = rdb.Close() })
	}

	key := "webdav:locks:test:hb:" + uuid.NewString()
	t.Cleanup(func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = rdb.Del(cleanCtx, key).Err()
		cancel()
	})

	const shortHoldTTL = 120 * time.Millisecond
	lsA := newRedisLockSystem(rdb, key, davMaxLocksPerUser, davMaxLockOwnerBytes, davMaxLockDuration, shortHoldTTL)
	lsB := newRedisLockSystem(rdb, key, davMaxLocksPerUser, davMaxLockOwnerBytes, davMaxLockDuration, shortHoldTTL)

	now := time.Now().UTC().Truncate(time.Millisecond)
	tok, err := lsA.Create(now, xwebdav.LockDetails{
		Root:      "/large-put.bin",
		Duration:  10 * time.Minute,
		ZeroDepth: true,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	release, err := lsA.Confirm(now, "/large-put.bin", "", xwebdav.Condition{Token: tok})
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}

	// Sleep past 2.5x shortHoldTTL (300ms > 120ms): background heartbeat (every 40ms) MUST keep
	// the hold active so peer Pod B still observes ErrConfirmationFailed and ErrLocked!
	time.Sleep(300 * time.Millisecond)
	later := time.Now().UTC()
	if _, err := lsB.Confirm(later, "/large-put.bin", "", xwebdav.Condition{Token: tok}); !errors.Is(err, xwebdav.ErrConfirmationFailed) {
		release()
		t.Fatalf("peer Confirm after 2.5x holdTTL = %v, want ErrConfirmationFailed (heartbeat failed to renew hold)", err)
	}
	if err := lsB.Unlock(later, tok); !errors.Is(err, xwebdav.ErrLocked) {
		release()
		t.Fatalf("peer Unlock after 2.5x holdTTL = %v, want ErrLocked (heartbeat failed to renew hold)", err)
	}

	// Releasing stops the heartbeat cleanly and unlocks the hold immediately.
	release()
	if err := lsB.Unlock(time.Now().UTC(), tok); err != nil {
		t.Fatalf("peer Unlock after release = %v, want nil", err)
	}
}

func TestWebDAV_RegularFileVsDirectoryConflictReturns409(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := config.InitDatabase(&config.Config{
		Database: config.DatabaseConfig{
			Driver:     "sqlite",
			SQLitePath: filepath.Join(t.TempDir(), "webdav_conflict.db"),
		},
	})
	if err != nil {
		t.Fatalf("InitDatabase: %v", err)
	}
	sqlDB, _ := db.DB()
	t.Cleanup(func() { _ = sqlDB.Close() })

	userRepo := repositories.NewUserRepository(db)
	if err := userRepo.Create(&models.User{
		Username: "alice",
		Email:    "alice@example.com",
		Password: "hashed-password",
		Role:     models.RoleUser,
		IsActive: true,
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}

	store, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	qp := &mockQuotaProvider{userLimit: 50 << 20, maxUploadSize: 10 << 20}
	fileSvc, err := services.NewFileService(
		repositories.NewFileRepository(db),
		repositories.NewStarredFileRepository(db),
		repositories.NewStarredFolderRepository(db),
		store,
		kek,
		qp,
		nil,
	)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}

	authFn := func(_ context.Context, username, password string) (uint, bool, error) {
		if username == "alice" && password == "0x40_pat_alice_rw" {
			return 1, true, nil
		}
		return 0, false, errors.New("invalid credentials")
	}
	h := newHandlerWithBackend(fileSvc, authFn, qp, nil, t.TempDir())
	router := gin.New()
	h.RegisterRoutes(router)
	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)

	doReq := func(method, urlPath string, body io.Reader) int {
		req, err := http.NewRequest(method, srv.URL+urlPath, body)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.SetBasicAuth("alice", "0x40_pat_alice_rw")
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("Do(%s %s): %v", method, urlPath, err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	// 1. PUT /dav/docs succeeds, then MKCOL /dav/docs fails and PUT /dav/docs/note.txt returns 409 Conflict.
	if code := doReq(http.MethodPut, "/dav/docs", strings.NewReader("regular")); code != http.StatusCreated {
		t.Fatalf("PUT /dav/docs = %d, want 201", code)
	}
	if code := doReq("MKCOL", "/dav/docs", nil); code != http.StatusMethodNotAllowed && code != http.StatusConflict {
		t.Fatalf("MKCOL /dav/docs = %d, want 405 or 409", code)
	}
	if code := doReq(http.MethodPut, "/dav/docs/note.txt", strings.NewReader("nested")); code != http.StatusConflict {
		t.Fatalf("PUT /dav/docs/note.txt = %d, want 409", code)
	}

	// 2. Implicit folder /sub/a.txt blocks PUT /dav/sub with 409 Conflict.
	if _, err := fileSvc.StoreFromReader(context.Background(), 1, "a.txt", "/sub/", "", 1, "text/plain", strings.NewReader("x")); err != nil {
		t.Fatalf("StoreFromReader(/sub/a.txt): %v", err)
	}
	if code := doReq(http.MethodPut, "/dav/sub", strings.NewReader("shadow")); code != http.StatusConflict {
		t.Fatalf("PUT /dav/sub = %d, want 409", code)
	}
}


