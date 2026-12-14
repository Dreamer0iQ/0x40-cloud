package services

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// --- In-memory test repositories implementing fileRepositoryStore & fileVersionStore ---

type memVersionRepo struct {
	mu       sync.Mutex
	versions map[uuid.UUID]*models.FileVersion
}

func newMemVersionRepo() *memVersionRepo {
	return &memVersionRepo{
		versions: make(map[uuid.UUID]*models.FileVersion),
	}
}

func (r *memVersionRepo) Create(v *models.FileVersion) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if v.ID == uuid.Nil {
		v.ID = uuid.New()
	}
	if v.CreatedAt.IsZero() {
		v.CreatedAt = time.Now().UTC()
	}
	cp := *v
	r.versions[cp.ID] = &cp
	return nil
}

func (r *memVersionRepo) NextVersionNumber(fileID uuid.UUID) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	maxVer := 0
	for _, v := range r.versions {
		if v.FileID == fileID && v.VersionNumber > maxVer {
			maxVer = v.VersionNumber
		}
	}
	return maxVer + 1, nil
}

func (r *memVersionRepo) FindByFileID(fileID uuid.UUID) ([]models.FileVersion, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []models.FileVersion
	for _, v := range r.versions {
		if v.FileID == fileID {
			out = append(out, *v)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].VersionNumber > out[j].VersionNumber
	})
	return out, nil
}

func (r *memVersionRepo) FindByID(id uuid.UUID) (*models.FileVersion, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok := r.versions[id]
	if !ok {
		return nil, gorm.ErrRecordNotFound
	}
	cp := *v
	return &cp, nil
}

func (r *memVersionRepo) Delete(id uuid.UUID) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.versions, id)
	return nil
}

func (r *memVersionRepo) DeleteVersionForFile(fileID, versionID uuid.UUID, userID uint) (*models.FileVersion, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok := r.versions[versionID]
	if !ok || v.FileID != fileID || v.UserID != userID {
		return nil, false, nil
	}
	cp := *v
	delete(r.versions, versionID)
	return &cp, true, nil
}

func (r *memVersionRepo) DeleteByFileID(fileID uuid.UUID) ([]models.FileVersion, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var deleted []models.FileVersion
	for id, v := range r.versions {
		if v.FileID == fileID {
			deleted = append(deleted, *v)
			delete(r.versions, id)
		}
	}
	sort.Slice(deleted, func(i, j int) bool {
		return deleted[i].VersionNumber < deleted[j].VersionNumber
	})
	return deleted, nil
}

func (r *memVersionRepo) PruneOldest(fileID uuid.UUID, keep int) ([]models.FileVersion, error) {
	if keep < 0 {
		keep = 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var all []models.FileVersion
	for _, v := range r.versions {
		if v.FileID == fileID {
			all = append(all, *v)
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].VersionNumber != all[j].VersionNumber {
			return all[i].VersionNumber > all[j].VersionNumber
		}
		return all[i].CreatedAt.After(all[j].CreatedAt)
	})
	if len(all) <= keep {
		return nil, nil
	}
	pruned := all[keep:]
	for _, v := range pruned {
		delete(r.versions, v.ID)
	}
	return pruned, nil
}

func (r *memVersionRepo) FindAll() ([]models.FileVersion, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []models.FileVersion
	for _, v := range r.versions {
		out = append(out, *v)
	}
	return out, nil
}

func (r *memVersionRepo) GetTotalSizeByUserID(userID uint) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var total int64
	for _, v := range r.versions {
		if v.UserID == userID {
			total += v.Size
		}
	}
	return total, nil
}

type memFileRepo struct {
	mu          sync.Mutex
	files       map[uuid.UUID]*models.File
	versionRepo *memVersionRepo
}

func newMemFileRepo(versionRepo *memVersionRepo) *memFileRepo {
	return &memFileRepo{
		files:       make(map[uuid.UUID]*models.File),
		versionRepo: versionRepo,
	}
}

func (r *memFileRepo) Create(file *models.File) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if file.ID == uuid.Nil {
		file.ID = uuid.New()
	}
	now := time.Now().UTC()
	if file.CreatedAt.IsZero() {
		file.CreatedAt = now
	}
	if file.UpdatedAt.IsZero() {
		file.UpdatedAt = now
	}
	cp := *file
	r.files[cp.ID] = &cp
	return nil
}

func (r *memFileRepo) FindByID(id uuid.UUID) (*models.File, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, ok := r.files[id]
	if !ok || f.DeletedAt.Valid {
		return nil, gorm.ErrRecordNotFound
	}
	cp := *f
	return &cp, nil
}

func (r *memFileRepo) FindByIDUnscoped(id uuid.UUID) (*models.File, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, ok := r.files[id]
	if !ok {
		return nil, gorm.ErrRecordNotFound
	}
	cp := *f
	return &cp, nil
}

func (r *memFileRepo) FindByUserID(userID uint) ([]models.File, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []models.File
	for _, f := range r.files {
		if f.UserID == userID && !f.DeletedAt.Valid {
			out = append(out, *f)
		}
	}
	return out, nil
}

func (r *memFileRepo) FindAllByUserIDUnscoped(userID uint) ([]models.File, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []models.File
	for _, f := range r.files {
		if f.UserID == userID {
			out = append(out, *f)
		}
	}
	return out, nil
}

func (r *memFileRepo) FindByIDs(fileIDs []uuid.UUID, userID uint) ([]models.File, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	want := make(map[uuid.UUID]struct{}, len(fileIDs))
	for _, id := range fileIDs {
		want[id] = struct{}{}
	}
	var out []models.File
	for _, f := range r.files {
		if _, ok := want[f.ID]; ok && f.UserID == userID && !f.DeletedAt.Valid {
			out = append(out, *f)
		}
	}
	return out, nil
}

func (r *memFileRepo) FindByIDsUnscoped(fileIDs []uuid.UUID, userID uint) ([]models.File, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	want := make(map[uuid.UUID]struct{}, len(fileIDs))
	for _, id := range fileIDs {
		want[id] = struct{}{}
	}
	var out []models.File
	for _, f := range r.files {
		if _, ok := want[f.ID]; ok && f.UserID == userID {
			out = append(out, *f)
		}
	}
	return out, nil
}

func (r *memFileRepo) FindRecentByUserID(userID uint, limit int) ([]models.File, error) {
	return r.FindByUserID(userID)
}

func (r *memFileRepo) Update(file *models.File) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.files[file.ID]; !ok {
		return gorm.ErrRecordNotFound
	}
	cp := *file
	r.files[cp.ID] = &cp
	return nil
}

func (r *memFileRepo) UpdateThumbnail(fileID uuid.UUID, thumbnailKey string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, ok := r.files[fileID]
	if !ok {
		return gorm.ErrRecordNotFound
	}
	f.HasThumbnail = thumbnailKey != ""
	f.ThumbnailKey = thumbnailKey
	return nil
}

func (r *memFileRepo) UpdateThumbnailIfObjectKeyMatches(fileID uuid.UUID, expectedObjectKey, thumbnailKey string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, ok := r.files[fileID]
	if !ok || f.DeletedAt.Valid || f.ObjectKey != expectedObjectKey {
		return false, nil
	}
	f.HasThumbnail = thumbnailKey != ""
	f.ThumbnailKey = thumbnailKey
	return true, nil
}

func (r *memFileRepo) Delete(id uuid.UUID) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if f, ok := r.files[id]; ok {
		f.DeletedAt = gorm.DeletedAt{Time: time.Now().UTC(), Valid: true}
	}
	return nil
}

func (r *memFileRepo) DeleteBatch(ids []uuid.UUID, userID uint) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var count int64
	now := time.Now().UTC()
	for _, id := range ids {
		if f, ok := r.files[id]; ok && f.UserID == userID && !f.DeletedAt.Valid {
			f.DeletedAt = gorm.DeletedAt{Time: now, Valid: true}
			count++
		}
	}
	return count, nil
}

func (r *memFileRepo) RestoreBatch(ids []uuid.UUID, userID uint) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var count int64
	for _, id := range ids {
		if f, ok := r.files[id]; ok && f.UserID == userID && f.DeletedAt.Valid {
			f.DeletedAt = gorm.DeletedAt{}
			count++
		}
	}
	return count, nil
}

func (r *memFileRepo) MoveBatch(ids []uuid.UUID, userID uint, newPath string) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	newPath = normalizeDirPath(newPath)
	var count int64
	for _, id := range ids {
		if f, ok := r.files[id]; ok && f.UserID == userID && !f.DeletedAt.Valid && f.MimeType != "inode/directory" {
			f.VirtualPath = newPath
			count++
		}
	}
	return count, nil
}

func (r *memFileRepo) FindByUserIDAndPath(userID uint, virtualPath string) ([]models.File, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	virtualPath = normalizeDirPath(virtualPath)
	var out []models.File
	for _, f := range r.files {
		if f.UserID == userID && !f.DeletedAt.Valid && normalizeDirPath(f.VirtualPath) == virtualPath {
			out = append(out, *f)
		}
	}
	return out, nil
}

func (r *memFileRepo) FindExistingRegularFile(userID uint, virtualPath, originalName string) (*models.File, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	virtualPath = normalizeDirPath(virtualPath)
	var matches []models.File
	for _, f := range r.files {
		if f.UserID == userID && !f.DeletedAt.Valid && normalizeDirPath(f.VirtualPath) == virtualPath &&
			f.OriginalName == originalName && f.MimeType != "inode/directory" {
			matches = append(matches, *f)
		}
	}
	if len(matches) == 0 {
		return nil, gorm.ErrRecordNotFound
	}
	sort.Slice(matches, func(i, j int) bool {
		if !matches[i].UpdatedAt.Equal(matches[j].UpdatedAt) {
			return matches[i].UpdatedAt.After(matches[j].UpdatedAt)
		}
		return matches[i].CreatedAt.After(matches[j].CreatedAt)
	})
	cp := matches[0]
	return &cp, nil
}

func (r *memFileRepo) FindExactMatchBySHA256AndSize(userID uint, sha256Hex string, size int64) (*models.File, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	sha256Hex = strings.ToLower(strings.TrimSpace(sha256Hex))
	if sha256Hex == "" || size <= 0 {
		return nil, gorm.ErrRecordNotFound
	}
	var matches []models.File
	for _, f := range r.files {
		if f.UserID == userID && !f.DeletedAt.Valid && !f.IsE2EE && f.ObjectKey != "" &&
			f.MimeType != "inode/directory" && f.SHA256 == sha256Hex && f.Size == size {
			matches = append(matches, *f)
		}
	}
	if len(matches) == 0 {
		return nil, gorm.ErrRecordNotFound
	}
	sort.Slice(matches, func(i, j int) bool {
		if !matches[i].UpdatedAt.Equal(matches[j].UpdatedAt) {
			return matches[i].UpdatedAt.After(matches[j].UpdatedAt)
		}
		return matches[i].CreatedAt.After(matches[j].CreatedAt)
	})
	cp := matches[0]
	return &cp, nil
}

func (r *memFileRepo) FindMediaTimeline(userID uint, mediaType string, cursorTime *time.Time, cursorID *uuid.UUID, limit int) ([]models.File, int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if limit <= 0 {
		limit = 60
	}
	if limit > 200 {
		limit = 200
	}
	mt := strings.ToLower(strings.TrimSpace(mediaType))
	var all []models.File
	for _, f := range r.files {
		if f.UserID != userID || f.DeletedAt.Valid {
			continue
		}
		m := strings.ToLower(f.MimeType)
		switch mt {
		case "image", "images":
			if !strings.HasPrefix(m, "image/") {
				continue
			}
		case "video", "videos":
			if !strings.HasPrefix(m, "video/") {
				continue
			}
		default:
			if !strings.HasPrefix(m, "image/") && !strings.HasPrefix(m, "video/") {
				continue
			}
		}
		all = append(all, *f)
	}
	total := int64(len(all))

	effTime := func(f models.File) time.Time {
		if f.TakenAt != nil {
			return f.TakenAt.UTC()
		}
		return f.CreatedAt.UTC()
	}
	sort.Slice(all, func(i, j int) bool {
		ti, tj := effTime(all[i]), effTime(all[j])
		if !ti.Equal(tj) {
			return ti.After(tj)
		}
		return all[i].ID.String() > all[j].ID.String()
	})

	var filtered []models.File
	for _, f := range all {
		if cursorTime != nil {
			ct := cursorTime.UTC()
			ft := effTime(f)
			if ft.After(ct) {
				continue
			}
			if ft.Equal(ct) {
				if cursorID == nil || f.ID.String() >= cursorID.String() {
					continue
				}
			}
		}
		filtered = append(filtered, f)
		if len(filtered) >= limit {
			break
		}
	}
	return filtered, total, nil
}

func (r *memFileRepo) FolderExists(uint, string, string, string) (bool, error) { return false, nil }

func (r *memFileRepo) FindDeletedByUserID(userID uint) ([]models.File, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []models.File
	for _, f := range r.files {
		if f.UserID == userID && f.DeletedAt.Valid {
			out = append(out, *f)
		}
	}
	return out, nil
}

func (r *memFileRepo) Restore(id uuid.UUID) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if f, ok := r.files[id]; ok {
		f.DeletedAt = gorm.DeletedAt{}
	}
	return nil
}

func (r *memFileRepo) DeletePermanently(id uuid.UUID) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.files, id)
	if r.versionRepo != nil {
		_, _ = r.versionRepo.DeleteByFileID(id)
	}
	return nil
}

func (r *memFileRepo) EmptyTrash(userID uint) ([]models.File, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var deleted []models.File
	for id, f := range r.files {
		if f.UserID == userID && f.DeletedAt.Valid {
			deleted = append(deleted, *f)
			delete(r.files, id)
			if r.versionRepo != nil {
				_, _ = r.versionRepo.DeleteByFileID(id)
			}
		}
	}
	return deleted, nil
}

func (r *memFileRepo) DeleteAllByUserIDUnscoped(userID uint) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, f := range r.files {
		if f.UserID == userID {
			delete(r.files, id)
			if r.versionRepo != nil {
				_, _ = r.versionRepo.DeleteByFileID(id)
			}
		}
	}
	return nil
}

func (r *memFileRepo) FindImagesByUserID(uint, int) ([]models.File, error)   { return nil, nil }
func (r *memFileRepo) SearchByName(uint, string, int) ([]models.File, error) { return nil, nil }
func (r *memFileRepo) FindDuplicateFiles(userID uint) ([]models.File, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	counts := make(map[string]int)
	for _, f := range r.files {
		if f.UserID == userID && !f.DeletedAt.Valid && f.MimeType != "inode/directory" && f.SHA256 != "" {
			counts[f.SHA256]++
		}
	}
	var out []models.File
	for _, f := range r.files {
		if f.UserID == userID && !f.DeletedAt.Valid && f.MimeType != "inode/directory" && counts[f.SHA256] > 1 {
			out = append(out, *f)
		}
	}
	return out, nil
}
func (r *memFileRepo) FindAllRecursively(userID uint, prefix string) ([]models.File, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	prefix = normalizeDirPath(prefix)
	var out []models.File
	for _, f := range r.files {
		if f.UserID == userID && !f.DeletedAt.Valid && strings.HasPrefix(normalizeDirPath(f.VirtualPath), prefix) {
			out = append(out, *f)
		}
	}
	return out, nil
}
func (r *memFileRepo) SoftDeleteFolderRecursively(uint, string, string, string) (int64, error) {
	return 0, nil
}
func (r *memFileRepo) RenameFolderPaths(uint, string, string, string, string, string) error {
	return nil
}
func (r *memFileRepo) MoveFolderPaths(uint, string, string, string, string, string) error {
	return nil
}

func (r *memFileRepo) GetStorageStats(userID uint) (*models.StorageStats, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	stats := &models.StorageStats{}
	for _, f := range r.files {
		if f.UserID != userID || f.MimeType == "inode/directory" {
			continue
		}
		if f.DeletedAt.Valid {
			stats.TrashSize += f.Size
		} else {
			stats.TotalUsed += f.Size
		}
	}
	if r.versionRepo != nil {
		vs, _ := r.versionRepo.GetTotalSizeByUserID(userID)
		stats.VersionsSize = vs
	}
	return stats, nil
}

func (r *memFileRepo) GetGlobalFileStats() (int64, int64, error) { return 0, 0, nil }
func (r *memFileRepo) GetAllUsersStorageUsage() ([]repositories.UserStorageUsageRow, error) {
	return nil, nil
}

type mockVersionQuotaProvider struct {
	userLimit     int64
	maxUploadSize int64
	maxVersions   int
}

func (m *mockVersionQuotaProvider) GetUserStorageLimit(uint) int64 { return m.userLimit }
func (m *mockVersionQuotaProvider) GetMaxUploadSize() int64        { return m.maxUploadSize }
func (m *mockVersionQuotaProvider) GetMaxVersionsPerFile() int     { return m.maxVersions }

func newTestFileServiceWithVersioning(t *testing.T, maxVersions int) (*FileService, *storage.LocalBackend, *crypto.KeyRing, *memFileRepo, *memVersionRepo, *mockVersionQuotaProvider) {
	t.Helper()

	backend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	kek0, err := crypto.GenerateRandomKEK()
	if err != nil {
		t.Fatalf("GenerateRandomKEK: %v", err)
	}
	kr, err := crypto.NewKeyRing(0, kek0)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	thumbSvc, err := NewThumbnailServiceWithKeyRing(backend, kr)
	if err != nil {
		t.Fatalf("NewThumbnailServiceWithKeyRing: %v", err)
	}

	versionRepo := newMemVersionRepo()
	fileRepo := newMemFileRepo(versionRepo)
	quota := &mockVersionQuotaProvider{
		userLimit:     100 * 1024 * 1024,
		maxUploadSize: 50 * 1024 * 1024,
		maxVersions:   maxVersions,
	}

	svc, err := NewFileService(nil, nil, nil, backend, kek0, quota, thumbSvc)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}
	svc.fileRepo = fileRepo
	svc.versionRepo = versionRepo
	svc.SetKeyRing(kr)

	return svc, backend, kr, fileRepo, versionRepo, quota
}

func mustObjectExists(t *testing.T, backend storage.Backend, key string, want bool) {
	t.Helper()
	_, err := backend.Stat(context.Background(), key)
	exists := err == nil
	if err != nil && !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("backend.Stat(%q): %v", key, err)
	}
	if exists != want {
		t.Fatalf("object %q exists=%v, want %v", key, exists, want)
	}
}

func mustStreamFileBytes(t *testing.T, svc *FileService, file *models.File, br *utils.ByteRange) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := svc.StreamFile(context.Background(), file, br, &buf); err != nil {
		t.Fatalf("StreamFile(%s): %v", file.ID, err)
	}
	return buf.Bytes()
}

func mustStreamVersionBytes(t *testing.T, svc *FileService, ver *models.FileVersion) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := svc.StreamFileVersion(context.Background(), ver, &buf); err != nil {
		t.Fatalf("StreamFileVersion(%s): %v", ver.ID, err)
	}
	return buf.Bytes()
}

func makeMultipartHeader(t *testing.T, filename string, data []byte) *multipart.FileHeader {
	t.Helper()
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	part, err := w.CreateFormFile("file", filename)
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	if _, err := part.Write(data); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/upload", &body)
	req.Header.Set("Content-Type", w.FormDataContentType())
	if err := req.ParseMultipartForm(10 << 20); err != nil {
		t.Fatalf("ParseMultipartForm: %v", err)
	}
	_, hdr, err := req.FormFile("file")
	if err != nil {
		t.Fatalf("FormFile: %v", err)
	}
	return hdr
}

func makeSyntheticPNG(t *testing.T, width, height int, c color.NRGBA) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, width, height))
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			img.SetNRGBA(x, y, c)
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}
	return buf.Bytes()
}

func TestCoWVersioningMultiEpochKeyRingRestoreAndPrune(t *testing.T) {
	ctx := context.Background()
	svc, backend, kr, _, _, _ := newTestFileServiceWithVersioning(t, 2)

	// 1. Upload v1 under KEK epoch 0 (> 64 KiB to span multiple GCM chunks for range testing).
	v1Data := bytes.Repeat([]byte("version-1-payload-"), 6000) // ~108 KiB
	f1, err := svc.StoreFromReader(ctx, 1, "report.txt", "/Docs/", "", int64(len(v1Data)), "text/plain", bytes.NewReader(v1Data))
	if err != nil {
		t.Fatalf("StoreFromReader v1: %v", err)
	}
	origID := f1.ID
	v1ObjKey := f1.ObjectKey
	mustObjectExists(t, backend, v1ObjKey, true)

	// 2. Uploading identical content must NOT create a redundant version and must clean up duplicate blob.
	f1Dup, err := svc.StoreFromReader(ctx, 1, "report.txt", "/Docs/", "", int64(len(v1Data)), "text/plain", bytes.NewReader(v1Data))
	if err != nil {
		t.Fatalf("StoreFromReader duplicate: %v", err)
	}
	if f1Dup.ID != origID || f1Dup.ObjectKey != v1ObjKey {
		t.Fatalf("duplicate upload altered ID or ObjectKey: got id=%s key=%s", f1Dup.ID, f1Dup.ObjectKey)
	}
	_, vers, err := svc.ListFileVersions(origID, 1)
	if err != nil || len(vers) != 0 {
		t.Fatalf("expected 0 versions after identical upload, got %d (err=%v)", len(vers), err)
	}

	// 3. Rotate KEK to epoch 1 and upload v2 -> snapshots v1, keeps File.ID.
	kek1, err := crypto.GenerateRandomKEK()
	if err != nil {
		t.Fatalf("GenerateRandomKEK(1): %v", err)
	}
	if err := kr.Add(1, kek1, true); err != nil {
		t.Fatalf("kr.Add(1): %v", err)
	}

	v2Data := bytes.Repeat([]byte("version-2-rotated-kek-"), 4000) // ~88 KiB
	f2, err := svc.StoreFromReader(ctx, 1, "report.txt", "/Docs/", "", int64(len(v2Data)), "text/plain", bytes.NewReader(v2Data))
	if err != nil {
		t.Fatalf("StoreFromReader v2: %v", err)
	}
	if f2.ID != origID {
		t.Fatalf("expected File.ID preserved on overwrite: got %s want %s", f2.ID, origID)
	}
	v2ObjKey := f2.ObjectKey
	if v2ObjKey == v1ObjKey {
		t.Fatalf("expected new immutable ObjectKey for v2")
	}

	// Verify active stream returns v2 (compressed text ignores Range and returns full stream),
	// and verify cross-chunk byte range slicing on an uncompressed binary file under KEK epoch 1.
	if got := mustStreamFileBytes(t, svc, f2, nil); !bytes.Equal(got, v2Data) {
		t.Fatalf("active v2 plaintext mismatch")
	}
	if f2.IsCompressed {
		prep, prepErr := svc.PrepareFileStream(ctx, f2, &utils.ByteRange{Start: 65000, End: 70000})
		if prepErr != nil {
			t.Fatalf("PrepareFileStream compressed range: %v", prepErr)
		}
		if prep.IsRange() {
			prep.Close()
			t.Fatalf("expected compressed stream to ignore Range (IsRange=false)")
		}
		var fullBuf bytes.Buffer
		err = prep.StreamTo(&fullBuf)
		prep.Close()
		if err != nil || !bytes.Equal(fullBuf.Bytes(), v2Data) {
			t.Fatalf("compressed stream full fallback mismatch: err=%v len=%d", err, fullBuf.Len())
		}
	}
	binData := make([]byte, 88*1024)
	if _, err := rand.Read(binData); err != nil {
		t.Fatalf("rand.Read(binData): %v", err)
	}
	binFile, err := svc.StoreFromReader(ctx, 1, "chunked.bin", "/Docs/", "", int64(len(binData)), "application/octet-stream", bytes.NewReader(binData))
	if err != nil {
		t.Fatalf("StoreFromReader(chunked.bin): %v", err)
	}
	if binFile.IsCompressed {
		t.Fatalf("expected random binary payload to be stored uncompressed")
	}
	rangeSlice := mustStreamFileBytes(t, svc, binFile, &utils.ByteRange{Start: 65000, End: 70000})
	if !bytes.Equal(rangeSlice, binData[65000:70001]) {
		t.Fatalf("cross-chunk byte range mismatch under KEK epoch 1")
	}

	_, vers, err = svc.ListFileVersions(origID, 1)
	if err != nil || len(vers) != 1 || vers[0].VersionNumber != 1 || vers[0].ObjectKey != v1ObjKey {
		t.Fatalf("expected 1 version (v1), got %+v err=%v", vers, err)
	}
	if got := mustStreamVersionBytes(t, svc, &vers[0]); !bytes.Equal(got, v1Data) {
		t.Fatalf("v1 snapshot plaintext mismatch after KEK rotation")
	}

	// 4. Rotate KEK to epoch 2 and upload v3 -> versions [v2, v1].
	kek2, err := crypto.GenerateRandomKEK()
	if err != nil {
		t.Fatalf("GenerateRandomKEK(2): %v", err)
	}
	if err := kr.Add(2, kek2, true); err != nil {
		t.Fatalf("kr.Add(2): %v", err)
	}

	v3Data := []byte("version-3-under-kek-epoch-2")
	f3, err := svc.StoreFromReader(ctx, 1, "report.txt", "/Docs/", "", int64(len(v3Data)), "text/plain", bytes.NewReader(v3Data))
	if err != nil {
		t.Fatalf("StoreFromReader v3: %v", err)
	}
	v3ObjKey := f3.ObjectKey
	_, vers, err = svc.ListFileVersions(origID, 1)
	if err != nil || len(vers) != 2 {
		t.Fatalf("expected 2 versions ([v2, v1]), got %d (err=%v)", len(vers), err)
	}
	if vers[0].VersionNumber != 2 || vers[1].VersionNumber != 1 {
		t.Fatalf("unexpected version ordering: %+v", vers)
	}

	// 5. Upload v4 with maxVersions=2 -> prunes v1 (DB row AND physical object deleted!).
	v4Data := []byte("version-4-triggers-prune-of-v1")
	f4, err := svc.StoreFromReader(ctx, 1, "report.txt", "/Docs/", "", int64(len(v4Data)), "text/plain", bytes.NewReader(v4Data))
	if err != nil {
		t.Fatalf("StoreFromReader v4: %v", err)
	}
	v4ObjKey := f4.ObjectKey
	mustObjectExists(t, backend, v1ObjKey, false) // pruned physically!
	mustObjectExists(t, backend, v2ObjKey, true)
	mustObjectExists(t, backend, v3ObjKey, true)
	mustObjectExists(t, backend, v4ObjKey, true)

	_, vers, err = svc.ListFileVersions(origID, 1)
	if err != nil || len(vers) != 2 {
		t.Fatalf("expected 2 versions after prune, got %d (err=%v)", len(vers), err)
	}
	if vers[0].VersionNumber != 3 || vers[1].VersionNumber != 2 {
		t.Fatalf("expected versions [3, 2], got [%d, %d]", vers[0].VersionNumber, vers[1].VersionNumber)
	}
	v2Version := vers[1]

	// 6. O(1) CoW Restore of v2: promotes v2 to active, snapshots v4 as v4, removes v2 row.
	// Also verify access control checks first.
	if _, err := svc.RestoreFileVersion(ctx, origID, v2Version.ID, 999); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("expected ErrAccessDenied for non-owner restore, got %v", err)
	}
	if _, err := svc.RestoreFileVersion(ctx, origID, uuid.New(), 1); !errors.Is(err, ErrVersionNotFound) {
		t.Fatalf("expected ErrVersionNotFound for missing version, got %v", err)
	}

	restored, err := svc.RestoreFileVersion(ctx, origID, v2Version.ID, 1)
	if err != nil {
		t.Fatalf("RestoreFileVersion(v2): %v", err)
	}
	if restored.ID != origID || restored.ObjectKey != v2ObjKey {
		t.Fatalf("expected O(1) pointer swap to v2ObjKey=%q, got id=%s key=%q", v2ObjKey, restored.ID, restored.ObjectKey)
	}
	if got := mustStreamFileBytes(t, svc, restored, nil); !bytes.Equal(got, v2Data) {
		t.Fatalf("restored active content does not match v2")
	}

	// Strictly 1 DB owner per physical ObjectKey after restore!
	curFile, afterRestoreVers, err := svc.ListFileVersions(origID, 1)
	if err != nil || len(afterRestoreVers) != 2 {
		t.Fatalf("expected 2 versions after restore ([v4-snapshot, v3]), got %d err=%v", len(afterRestoreVers), err)
	}
	seenKeys := map[string]bool{curFile.ObjectKey: true}
	for _, v := range afterRestoreVers {
		if seenKeys[v.ObjectKey] {
			t.Fatalf("duplicate ObjectKey ownership detected after restore: %s", v.ObjectKey)
		}
		seenKeys[v.ObjectKey] = true
	}
	if afterRestoreVers[0].VersionNumber != 4 || afterRestoreVers[0].ObjectKey != v4ObjKey {
		t.Fatalf("expected newest version to be snapshot of v4 (num=4, key=%s), got num=%d key=%s", v4ObjKey, afterRestoreVers[0].VersionNumber, afterRestoreVers[0].ObjectKey)
	}
	if got := mustStreamVersionBytes(t, svc, &afterRestoreVers[0]); !bytes.Equal(got, v4Data) {
		t.Fatalf("v4 snapshot after restore does not decrypt to v4Data")
	}

	// 7. DeleteFileVersion removes DB row and physical blob without disturbing active file.
	v3Version := afterRestoreVers[1]
	if err := svc.DeleteFileVersion(ctx, origID, v3Version.ID, 1); err != nil {
		t.Fatalf("DeleteFileVersion(v3): %v", err)
	}
	mustObjectExists(t, backend, v3ObjKey, false)
	mustObjectExists(t, backend, v2ObjKey, true)
	mustObjectExists(t, backend, v4ObjKey, true)

	_, remainingVers, err := svc.ListFileVersions(origID, 1)
	if err != nil || len(remainingVers) != 1 || remainingVers[0].ID != afterRestoreVers[0].ID {
		t.Fatalf("expected only v4 snapshot remaining, got %+v err=%v", remainingVers, err)
	}
}

func TestThumbnailVersionsHaveDistinctKeysAndSurvivePrune(t *testing.T) {
	ctx := context.Background()
	svc, backend, _, _, _, _ := newTestFileServiceWithVersioning(t, 1)

	img1 := makeSyntheticPNG(t, 600, 300, color.NRGBA{R: 255, G: 0, B: 0, A: 255})
	img2 := makeSyntheticPNG(t, 600, 300, color.NRGBA{R: 0, G: 255, B: 0, A: 255})
	img3 := makeSyntheticPNG(t, 600, 300, color.NRGBA{R: 0, G: 0, B: 255, A: 255})

	f1, err := svc.StoreFromReader(ctx, 1, "pic.png", "/", "", int64(len(img1)), "image/png", bytes.NewReader(img1))
	if err != nil {
		t.Fatalf("upload img1: %v", err)
	}
	thumb1 := f1.ThumbnailKey
	if thumb1 == "" {
		t.Fatalf("expected sync thumbnail generated for img1")
	}

	f2, err := svc.StoreFromReader(ctx, 1, "pic.png", "/", "", int64(len(img2)), "image/png", bytes.NewReader(img2))
	if err != nil {
		t.Fatalf("upload img2: %v", err)
	}
	thumb2 := f2.ThumbnailKey
	if thumb2 == "" || thumb2 == thumb1 {
		t.Fatalf("expected distinct thumbnail key for v2, got thumb1=%q thumb2=%q", thumb1, thumb2)
	}

	// Upload img3 -> prunes v1 (and thumb1), MUST NOT delete thumb2 or thumb3!
	f3, err := svc.StoreFromReader(ctx, 1, "pic.png", "/", "", int64(len(img3)), "image/png", bytes.NewReader(img3))
	if err != nil {
		t.Fatalf("upload img3: %v", err)
	}
	thumb3 := f3.ThumbnailKey
	mustObjectExists(t, backend, thumb1, false)
	mustObjectExists(t, backend, thumb2, true)
	mustObjectExists(t, backend, thumb3, true)

	// Active thumbnail still decrypts cleanly.
	if thumbBytes, err := svc.GetThumbnailBytes(ctx, f3.ID, 1); err != nil || len(thumbBytes) == 0 {
		t.Fatalf("GetThumbnailBytes after prune failed: len=%d err=%v", len(thumbBytes), err)
	}
}

func TestDropBoxUploadDoesNotOverwriteExistingFile(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _, _, _ := newTestFileServiceWithVersioning(t, 5)

	ownerData := []byte("owner-important-document")
	ownerFile, err := svc.StoreFromReader(ctx, 5, "contract.pdf", "/Inbox/", "", int64(len(ownerData)), "application/pdf", bytes.NewReader(ownerData))
	if err != nil {
		t.Fatalf("owner upload failed: %v", err)
	}

	dropData := []byte("anonymous-dropbox-upload")
	fh := makeMultipartHeader(t, "contract.pdf", dropData)
	droppedFile, err := svc.UploadDropBoxFileWithPath(ctx, 5, fh, "/Inbox/", "")
	if err != nil {
		t.Fatalf("UploadDropBoxFileWithPath failed: %v", err)
	}

	if droppedFile.ID == ownerFile.ID {
		t.Fatalf("anonymous Drop-Box upload overwrote existing owner file ID %s", ownerFile.ID)
	}
	if got := mustStreamFileBytes(t, svc, ownerFile, nil); !bytes.Equal(got, ownerData) {
		t.Fatalf("owner file content was altered")
	}
	if _, vers, err := svc.ListFileVersions(ownerFile.ID, 5); err != nil || len(vers) != 0 {
		t.Fatalf("expected 0 versions on owner file, got %d err=%v", len(vers), err)
	}
}

func TestReplaceOrUploadStreamVersioningAndDisabledMode(t *testing.T) {
	ctx := context.Background()
	svc, backend, _, fileRepo, _, quota := newTestFileServiceWithVersioning(t, 2)

	// Versioning ENABLED: WebDAV PUT keeps File.ID and snapshots previous version.
	d1 := []byte("webdav-v1")
	f1, err := svc.ReplaceOrUploadStream(ctx, 3, "/Sync/", "notes.md", int64(len(d1)), bytes.NewReader(d1))
	if err != nil {
		t.Fatalf("ReplaceOrUploadStream v1: %v", err)
	}
	k1 := f1.ObjectKey

	// Seed a legacy duplicate row to ensure ReplaceOrUploadStream cleans up extra duplicates.
	dupKey := "users/3/" + uuid.New().String() + ".enc"
	if err := backend.Put(ctx, dupKey, bytes.NewReader([]byte("stale-dup")), 9); err != nil {
		t.Fatalf("seed dup object: %v", err)
	}
	dupFile := &models.File{
		ID:           uuid.New(),
		UserID:       3,
		Filename:     "dup.md",
		OriginalName: "notes.md",
		ObjectKey:    dupKey,
		VirtualPath:  "/Sync/",
		MimeType:     "text/markdown",
		Size:         9,
		CreatedAt:    time.Now().Add(-2 * time.Hour),
		UpdatedAt:    time.Now().Add(-2 * time.Hour),
	}
	_ = fileRepo.Create(dupFile)

	d2 := []byte("webdav-v2-updated")
	f2, err := svc.ReplaceOrUploadStream(ctx, 3, "/Sync/", "notes.md", int64(len(d2)), bytes.NewReader(d2))
	if err != nil {
		t.Fatalf("ReplaceOrUploadStream v2: %v", err)
	}
	if f2.ID != f1.ID {
		t.Fatalf("expected ReplaceOrUploadStream to preserve File.ID %s, got %s", f1.ID, f2.ID)
	}
	mustObjectExists(t, backend, k1, true)     // snapshotted in versions
	mustObjectExists(t, backend, dupKey, false) // legacy duplicate cleaned up
	if _, err := fileRepo.FindByIDUnscoped(dupFile.ID); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("expected legacy duplicate DB record deleted, got err=%v", err)
	}

	_, vers, err := svc.ListFileVersions(f1.ID, 3)
	if err != nil || len(vers) != 1 || vers[0].ObjectKey != k1 {
		t.Fatalf("expected 1 snapshot with k1, got %+v err=%v", vers, err)
	}

	// Versioning DISABLED (maxVersions=0): keeps replace-and-delete behavior, including cleaning up old versions!
	quota.maxVersions = 0
	k2 := f2.ObjectKey
	d3 := []byte("webdav-v3-unversioned")
	f3, err := svc.ReplaceOrUploadStream(ctx, 3, "/Sync/", "notes.md", int64(len(d3)), bytes.NewReader(d3))
	if err != nil {
		t.Fatalf("ReplaceOrUploadStream unversioned: %v", err)
	}
	if f3.ID == f1.ID {
		t.Fatalf("expected new File.ID when versioning is disabled")
	}
	mustObjectExists(t, backend, k1, false)
	mustObjectExists(t, backend, k2, false)
	mustObjectExists(t, backend, f3.ObjectKey, true)
}

func TestPermanentDeletesCleanUpVersionPhysicalObjects(t *testing.T) {
	ctx := context.Background()
	svc, backend, _, _, _, _ := newTestFileServiceWithVersioning(t, 5)

	createFileWithVersion := func(userID uint, name string) (fileID uuid.UUID, activeKey, v1Key string) {
		f, err := svc.StoreFromReader(ctx, userID, name, "/", "", 4, "text/plain", bytes.NewReader([]byte("v1-a")))
		if err != nil {
			t.Fatalf("store v1 %s: %v", name, err)
		}
		v1Key = f.ObjectKey
		f2, err := svc.StoreFromReader(ctx, userID, name, "/", "", 4, "text/plain", bytes.NewReader([]byte("v2-b")))
		if err != nil {
			t.Fatalf("store v2 %s: %v", name, err)
		}
		return f2.ID, f2.ObjectKey, v1Key
	}

	// 1. DeleteFilePermanently
	id1, k1Active, k1Ver := createFileWithVersion(10, "a.txt")
	if err := svc.DeleteFilePermanently(ctx, id1, 10); err != nil {
		t.Fatalf("DeleteFilePermanently: %v", err)
	}
	mustObjectExists(t, backend, k1Active, false)
	mustObjectExists(t, backend, k1Ver, false)

	// 2. EmptyTrash
	id2, k2Active, k2Ver := createFileWithVersion(10, "b.txt")
	if err := svc.DeleteFile(id2, 10); err != nil {
		t.Fatalf("soft DeleteFile: %v", err)
	}
	// Soft-delete preserves physical objects.
	mustObjectExists(t, backend, k2Active, true)
	mustObjectExists(t, backend, k2Ver, true)
	if n, err := svc.EmptyTrash(ctx, 10); err != nil || n != 1 {
		t.Fatalf("EmptyTrash: n=%d err=%v", n, err)
	}
	mustObjectExists(t, backend, k2Active, false)
	mustObjectExists(t, backend, k2Ver, false)

	// 3. BatchAction("permanent_delete")
	id3, k3Active, k3Ver := createFileWithVersion(10, "c.txt")
	if n, err := svc.BatchAction(ctx, 10, "permanent_delete", []uuid.UUID{id3}, ""); err != nil || n != 1 {
		t.Fatalf("BatchAction(permanent_delete): n=%d err=%v", n, err)
	}
	mustObjectExists(t, backend, k3Active, false)
	mustObjectExists(t, backend, k3Ver, false)

	// 4. DeleteAllUserFilesPermanently
	_, k4Active, k4Ver := createFileWithVersion(11, "d.txt")
	if err := svc.DeleteAllUserFilesPermanently(ctx, 11); err != nil {
		t.Fatalf("DeleteAllUserFilesPermanently: %v", err)
	}
	mustObjectExists(t, backend, k4Active, false)
	mustObjectExists(t, backend, k4Ver, false)
}

func TestStorePQFromReaderAndStreamRawObjectEndToEnd(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _, _, _ := newTestFileServiceWithVersioning(t, 5)

	priv, pub, err := crypto.GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	defer priv.Zeroize()

	wrongPriv, _, err := crypto.GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair(wrong): %v", err)
	}
	defer wrongPriv.Zeroize()

	// Multi-chunk random payload (150 KiB) + 0-byte payload.
	multiChunk := make([]byte, 150*1024+137)
	if _, err := rand.Read(multiChunk); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	cases := []struct {
		name    string
		payload []byte
	}{
		{"secret-archive.bin", multiChunk},
		{"empty-secret.txt", []byte{}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			file, err := svc.StorePQFromReader(ctx, 7, tc.name, "/PQDrop/", "", int64(len(tc.payload)), "application/octet-stream", bytes.NewReader(tc.payload), pub)
			if err != nil {
				t.Fatalf("StorePQFromReader: %v", err)
			}
			if !file.IsE2EE {
				t.Fatalf("expected IsE2EE=true")
			}
			if file.PQKeyFingerprint != pub.Fingerprint() {
				t.Fatalf("expected fingerprint %q, got %q", pub.Fingerprint(), file.PQKeyFingerprint)
			}
			if file.HasThumbnail || file.ThumbnailKey != "" {
				t.Fatalf("expected no thumbnail for PQ file")
			}
			wantEncSize := crypto.EncryptedSizeWithExt(int64(len(tc.payload)), crypto.DefaultChunkSize, pqStreamExtHeaderLen)
			if file.EncryptedSize != wantEncSize {
				t.Fatalf("expected EncryptedSize=%d, got %d", wantEncSize, file.EncryptedSize)
			}

			// Server MUST refuse to decrypt E2EE file in StreamFile (full and range) and GetThumbnail.
			var discard bytes.Buffer
			if err := svc.StreamFile(ctx, file, nil, &discard); !errors.Is(err, crypto.ErrE2EEFile) {
				t.Fatalf("expected crypto.ErrE2EEFile on full StreamFile, got %v", err)
			}
			if len(tc.payload) > 0 {
				if err := svc.StreamFile(ctx, file, &utils.ByteRange{Start: 0, End: 10}, &discard); !errors.Is(err, crypto.ErrE2EEFile) {
					t.Fatalf("expected crypto.ErrE2EEFile on range StreamFile, got %v", err)
				}
			}
			if err := svc.GetThumbnail(ctx, file.ID, 7, &discard); !errors.Is(err, ErrThumbnailNotFound) {
				t.Fatalf("expected ErrThumbnailNotFound for E2EE file, got %v", err)
			}

			// StreamRawObject returns raw 0X40V2 PQ ciphertext for offline `0x40 decrypt`.
			var rawCipher bytes.Buffer
			if err := svc.StreamRawObject(ctx, file, &rawCipher); err != nil {
				t.Fatalf("StreamRawObject: %v", err)
			}
			if int64(rawCipher.Len()) != wantEncSize {
				t.Fatalf("raw ciphertext length %d != expected %d", rawCipher.Len(), wantEncSize)
			}

			// Decrypt offline with matching HybridPrivateKey.
			var decrypted bytes.Buffer
			if err := crypto.DecryptStreamPQ(priv, file.ObjectKey, bytes.NewReader(rawCipher.Bytes()), &decrypted); err != nil {
				t.Fatalf("DecryptStreamPQ: %v", err)
			}
			if !bytes.Equal(decrypted.Bytes(), tc.payload) {
				t.Fatalf("offline PQ decrypted plaintext mismatch (len=%d want=%d)", decrypted.Len(), len(tc.payload))
			}

			// Wrong HybridPrivateKey must fail authentication.
			var wrongOut bytes.Buffer
			if err := crypto.DecryptStreamPQ(wrongPriv, file.ObjectKey, bytes.NewReader(rawCipher.Bytes()), &wrongOut); !errors.Is(err, crypto.ErrAuthFailed) {
				t.Fatalf("expected ErrAuthFailed with wrong private key, got %v", err)
			}

			// Second PQ upload with the same filename must NOT overwrite the first file.
			file2, err := svc.StorePQFromReader(ctx, 7, tc.name, "/PQDrop/", "", int64(len(tc.payload)), "application/octet-stream", bytes.NewReader(tc.payload), pub)
			if err != nil {
				t.Fatalf("second StorePQFromReader: %v", err)
			}
			if file2.ID == file.ID {
				t.Fatalf("expected PQ uploads to never overwrite existing files")
			}
		})
	}
}

func TestSettingsServiceRetentionAndVersioningDefaults(t *testing.T) {
	// nil config falls back to 30 days and 10 versions
	svcNil := NewSettingsService(nil, nil, nil)
	if got := svcNil.GetTrashRetentionDays(); got != 30 {
		t.Fatalf("nil cfg GetTrashRetentionDays = %d, want 30", got)
	}
	if got := svcNil.GetMaxVersionsPerFile(); got != 10 {
		t.Fatalf("nil cfg GetMaxVersionsPerFile = %d, want 10", got)
	}

	// Configured defaults propagate through DTO and getters
	cfg := &config.Config{
		Storage: config.StorageConfig{
			Limit:              1024,
			MaxUploadSize:      512,
			TrashRetentionDays: 14,
			MaxVersionsPerFile: 25,
		},
	}
	svc := NewSettingsService(nil, nil, cfg)
	dto, err := svc.GetSettings()
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if dto.TrashRetentionDays != 14 || dto.MaxVersionsPerFile != 25 {
		t.Fatalf("unexpected DTO: %+v", dto)
	}

	// Validation bounds on UpdateSettings
	neg := -1
	tooMany := 101
	if _, err := svc.UpdateSettings(&models.UpdateSystemSettingsRequest{TrashRetentionDays: &neg}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for trash_retention_days=-1, got %v", err)
	}
	if _, err := svc.UpdateSettings(&models.UpdateSystemSettingsRequest{MaxVersionsPerFile: &neg}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for max_versions_per_file=-1, got %v", err)
	}
	if _, err := svc.UpdateSettings(&models.UpdateSystemSettingsRequest{MaxVersionsPerFile: &tooMany}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for max_versions_per_file=101, got %v", err)
	}

	// Verify ShareService Argon2id password helper rejects >1024B passwords and hashes with Argon2id
	hash, err := hashOptionalPassword("SharePass123!")
	if err != nil {
		t.Fatalf("hashOptionalPassword: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=65536,t=3,p=1$") {
		t.Fatalf("expected Argon2id share password hash, got %q", hash)
	}
	if ok, _, err := crypto.VerifyPassword(hash, "SharePass123!"); err != nil || !ok {
		t.Fatalf("VerifyPassword on share hash failed: ok=%v err=%v", ok, err)
	}
	if _, err := hashOptionalPassword(strings.Repeat("a", crypto.MaxPasswordBytes+1)); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for oversized share password, got %v", err)
	}
}

func TestConcurrentCoWOverwritesPreserveUniqueObjectKeys(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _, _, _ := newTestFileServiceWithVersioning(t, 20)

	initial := []byte("initial-v0")
	f0, err := svc.StoreFromReader(ctx, 1, "concurrent.txt", "/Sync/", "", int64(len(initial)), "text/plain", bytes.NewReader(initial))
	if err != nil {
		t.Fatalf("initial StoreFromReader: %v", err)
	}

	const writers = 8
	var wg sync.WaitGroup
	errs := make([]error, writers)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload := []byte(fmt.Sprintf("concurrent-payload-%d-%s", idx, strings.Repeat("x", idx+1)))
			_, errs[idx] = svc.StoreFromReader(ctx, 1, "concurrent.txt", "/Sync/", "", int64(len(payload)), "text/plain", bytes.NewReader(payload))
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("writer %d failed: %v", i, err)
		}
	}

	active, versions, err := svc.ListFileVersions(f0.ID, 1)
	if err != nil {
		t.Fatalf("ListFileVersions: %v", err)
	}
	if len(versions) != writers {
		t.Fatalf("expected %d versions, got %d", writers, len(versions))
	}

	seenKeys := map[string]bool{active.ObjectKey: true}
	seenNums := map[int]bool{}
	for _, v := range versions {
		if seenKeys[v.ObjectKey] {
			t.Fatalf("duplicate ObjectKey aliasing detected: %s", v.ObjectKey)
		}
		seenKeys[v.ObjectKey] = true
		if seenNums[v.VersionNumber] {
			t.Fatalf("duplicate VersionNumber detected: %d", v.VersionNumber)
		}
		seenNums[v.VersionNumber] = true
	}
}

func TestZipSkipsE2EEAndUsesStoreForCompressedExtensions(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _, _, _ := newTestFileServiceWithVersioning(t, 5)

	_, pub, err := crypto.GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}

	txtData := bytes.Repeat([]byte("compressible plain text "), 100)
	jpgData := []byte("fake-jpeg-bytes-already-compressed")
	pdfData := []byte("%PDF-1.7 already compressed")

	fTxt, err := svc.StoreFromReader(ctx, 2, "readme.txt", "/Mix/", "", int64(len(txtData)), "text/plain", bytes.NewReader(txtData))
	if err != nil {
		t.Fatalf("store txt: %v", err)
	}
	fJpg, err := svc.StoreFromReader(ctx, 2, "photo.JPG", "/Mix/", "", int64(len(jpgData)), "image/jpeg", bytes.NewReader(jpgData))
	if err != nil {
		t.Fatalf("store jpg: %v", err)
	}
	fPdf, err := svc.StoreFromReader(ctx, 2, "report.pdf", "/Mix/", "", int64(len(pdfData)), "application/pdf", bytes.NewReader(pdfData))
	if err != nil {
		t.Fatalf("store pdf: %v", err)
	}
	fE2EE, err := svc.StorePQFromReader(ctx, 2, "secret.bin", "/Mix/", "", 16, "application/octet-stream", bytes.NewReader(bytes.Repeat([]byte("S"), 16)), pub)
	if err != nil {
		t.Fatalf("store e2ee: %v", err)
	}

	verifyZip := func(t *testing.T, zipBytes []byte) {
		t.Helper()
		zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
		if err != nil {
			t.Fatalf("zip.NewReader: %v", err)
		}
		methods := make(map[string]uint16, len(zr.File))
		for _, zf := range zr.File {
			methods[zf.Name] = zf.Method
		}
		if _, found := methods["secret.bin"]; found {
			t.Fatalf("expected IsE2EE file secret.bin to be skipped from ZIP, got entries %v", methods)
		}
		if methods["readme.txt"] != zip.Deflate {
			t.Fatalf("expected readme.txt to use zip.Deflate, got %d", methods["readme.txt"])
		}
		if methods["photo.JPG"] != zip.Store {
			t.Fatalf("expected photo.JPG to use zip.Store, got %d", methods["photo.JPG"])
		}
		if methods["report.pdf"] != zip.Store {
			t.Fatalf("expected report.pdf to use zip.Store, got %d", methods["report.pdf"])
		}
	}

	var folderZip bytes.Buffer
	if err := svc.DownloadFolderAsZip(ctx, "/Mix/", 2, &folderZip); err != nil {
		t.Fatalf("DownloadFolderAsZip: %v", err)
	}
	verifyZip(t, folderZip.Bytes())

	var batchZip bytes.Buffer
	if err := svc.DownloadBatchAsZip(ctx, 2, []uuid.UUID{fTxt.ID, fJpg.ID, fPdf.ID, fE2EE.ID}, &batchZip); err != nil {
		t.Fatalf("DownloadBatchAsZip: %v", err)
	}
	verifyZip(t, batchZip.Bytes())
}

// TestDeleteFileVersion_ConcurrentRestoreRaceNeverDeletesActiveBlob verifies SEC-16:
// racing RestoreFileVersion against DeleteFileVersion for the same version NEVER deletes
// the physical ciphertext promoted to the active file.
func TestDeleteFileVersion_ConcurrentRestoreRaceNeverDeletesActiveBlob(t *testing.T) {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	if err := db.AutoMigrate(&models.User{}, &models.File{}, &models.FileVersion{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}
	user := &models.User{Username: "race_user", Email: "race@example.com", Password: "hash"}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	backend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	kek, err := crypto.GenerateRandomKEK()
	if err != nil {
		t.Fatalf("GenerateRandomKEK: %v", err)
	}
	fileRepo := repositories.NewFileRepository(db)
	verRepo := repositories.NewFileVersionRepository(db)
	svc, err := NewFileService(fileRepo, nil, nil, backend, kek, nil, nil)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}
	svc.SetVersionRepository(verRepo)
	svc.SetMaxVersionsProvider(func() int { return 10 })

	for iter := 0; iter < 15; iter++ {
		name := fmt.Sprintf("race-%d.txt", iter)
		v1Data := []byte(fmt.Sprintf("v1-payload-iter-%d", iter))
		v2Data := []byte(fmt.Sprintf("v2-payload-iter-%d", iter))

		f1, err := svc.StoreFromReader(ctx, user.ID, name, "/", "", int64(len(v1Data)), "text/plain", bytes.NewReader(v1Data))
		if err != nil {
			t.Fatalf("iter %d store v1: %v", iter, err)
		}
		f2, err := svc.StoreFromReader(ctx, user.ID, name, "/", "", int64(len(v2Data)), "text/plain", bytes.NewReader(v2Data))
		if err != nil {
			t.Fatalf("iter %d store v2: %v", iter, err)
		}
		_, versions, err := svc.ListFileVersions(f2.ID, user.ID)
		if err != nil || len(versions) != 1 {
			t.Fatalf("iter %d ListFileVersions: len=%d err=%v", iter, len(versions), err)
		}
		targetVerID := versions[0].ID

		start := make(chan struct{})
		var wg sync.WaitGroup
		var restoreErr, deleteErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, restoreErr = svc.RestoreFileVersion(ctx, f1.ID, targetVerID, user.ID)
		}()
		go func() {
			defer wg.Done()
			<-start
			deleteErr = svc.DeleteFileVersion(ctx, f1.ID, targetVerID, user.ID)
		}()
		close(start)
		wg.Wait()

		// Exactly one of Restore or Delete MUST win; the other MUST fail with ErrVersionNotFound.
		if restoreErr == nil && deleteErr == nil {
			t.Fatalf("iter %d: BOTH RestoreFileVersion and DeleteFileVersion succeeded!", iter)
		}
		if restoreErr != nil && deleteErr != nil {
			t.Fatalf("iter %d: BOTH failed: restore=%v delete=%v", iter, restoreErr, deleteErr)
		}

		// Active file MUST ALWAYS remain readable & decryptable!
		active, err := svc.GetFile(f1.ID, user.ID)
		if err != nil {
			t.Fatalf("iter %d GetFile: %v", iter, err)
		}
		var out bytes.Buffer
		if err := svc.StreamFile(ctx, active, nil, &out); err != nil {
			t.Fatalf("iter %d active file corrupted/deleted after race (restoreErr=%v, deleteErr=%v): %v", iter, restoreErr, deleteErr, err)
		}
		if restoreErr == nil && !bytes.Equal(out.Bytes(), v1Data) {
			t.Fatalf("iter %d restored content = %q, want %q", iter, out.String(), string(v1Data))
		}
		if deleteErr == nil && !bytes.Equal(out.Bytes(), v2Data) {
			t.Fatalf("iter %d active content = %q, want %q", iter, out.String(), string(v2Data))
		}
	}
}

// TestFileService_DeleteAllUserDataAndAccount_WithPasskeyAndForeignKeys verifies SEC-05:
// deleting a user who owns a Passkey, active files, historical versions, thumbnails, ZK shares,
// Drop-Boxes, sessions, and API tokens succeeds atomically with PRAGMA foreign_keys=ON and
// leaves zero orphaned DB rows or physical storage blobs.
func TestFileService_DeleteAllUserDataAndAccount_WithPasskeyAndForeignKeys(t *testing.T) {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	if err := db.Exec("PRAGMA foreign_keys = ON;").Error; err != nil {
		t.Fatalf("PRAGMA foreign_keys = ON: %v", err)
	}
	if err := db.AutoMigrate(
		&models.User{},
		&models.PasskeyCredential{},
		&models.APIToken{},
		&models.Session{},
		&models.File{},
		&models.FileVersion{},
		&models.StarredFile{},
		&models.StarredFolder{},
		&models.SharedFile{},
		&models.DropBox{},
	); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}

	user := &models.User{Username: "pk_user", Email: "pk@example.com", Password: "hash"}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	backend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	kek, err := crypto.GenerateRandomKEK()
	if err != nil {
		t.Fatalf("GenerateRandomKEK: %v", err)
	}

	fileRepo := repositories.NewFileRepository(db)
	verRepo := repositories.NewFileVersionRepository(db)
	shareRepo := repositories.NewSharedFileRepository(db)
	svc, err := NewFileService(fileRepo, nil, nil, backend, kek, nil, nil)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}
	svc.SetVersionRepository(verRepo)
	svc.SetMaxVersionsProvider(func() int { return 5 })

	// Create Passkey, Session, APIToken, DropBox, active+versioned file, and ZK share.
	if err := db.Create(&models.PasskeyCredential{
		ID:             uuid.New(),
		UserID:         user.ID,
		CredentialID:   "cred-id-sec05-svc",
		CredentialJSON: `{"id":"cred-id-sec05-svc"}`,
		Name:           "YubiKey",
	}).Error; err != nil {
		t.Fatalf("create passkey: %v", err)
	}
	if err := db.Create(&models.Session{
		ID:         uuid.New(),
		UserID:     user.ID,
		LastUsedAt: time.Now().UTC(),
		ExpiresAt:  time.Now().UTC().Add(time.Hour),
	}).Error; err != nil {
		t.Fatalf("create session: %v", err)
	}
	if err := db.Create(&models.APIToken{
		ID:          uuid.New(),
		UserID:      user.ID,
		Name:        "cli",
		TokenPrefix: "0x40_pat_123456",
		TokenHash:   "tok-hash-sec05",
		Scopes:      `["files:read"]`,
	}).Error; err != nil {
		t.Fatalf("create api token: %v", err)
	}
	if err := db.Create(&models.DropBox{
		Token:      "drop-sec05",
		UserID:     user.ID,
		Title:      "Inbox",
		FolderPath: "/",
		IsActive:   true,
	}).Error; err != nil {
		t.Fatalf("create dropbox: %v", err)
	}

	f1, err := svc.StoreFromReader(ctx, user.ID, "report.txt", "/", "", 6, "text/plain", bytes.NewReader([]byte("ver-01")))
	if err != nil {
		t.Fatalf("store v1: %v", err)
	}
	v1Key := f1.ObjectKey
	f2, err := svc.StoreFromReader(ctx, user.ID, "report.txt", "/", "", 6, "text/plain", bytes.NewReader([]byte("ver-02")))
	if err != nil {
		t.Fatalf("store v2: %v", err)
	}
	v2Key := f2.ObjectKey

	zkKey := fmt.Sprintf("users/%d/zk/%s.enc", user.ID, uuid.New().String())
	if err := backend.Put(ctx, zkKey, bytes.NewReader([]byte("zk-ciphertext")), 13); err != nil {
		t.Fatalf("put zk blob: %v", err)
	}
	if err := shareRepo.Create(&models.SharedFile{
		Token:       "zk-share-sec05",
		UserID:      user.ID,
		ShareType:   models.ShareTypeFile,
		IsZK:        true,
		ZKObjectKey: zkKey,
	}); err != nil {
		t.Fatalf("create zk share: %v", err)
	}

	// Execute atomic user + data + passkey deletion!
	if err := svc.DeleteAllUserDataAndAccount(ctx, user.ID); err != nil {
		t.Fatalf("DeleteAllUserDataAndAccount: %v", err)
	}

	// Zero rows left across ALL tables.
	for _, tbl := range []any{
		&models.User{},
		&models.PasskeyCredential{},
		&models.Session{},
		&models.APIToken{},
		&models.File{},
		&models.FileVersion{},
		&models.SharedFile{},
		&models.DropBox{},
	} {
		var count int64
		if err := db.Unscoped().Model(tbl).Count(&count).Error; err != nil {
			t.Fatalf("count %T: %v", tbl, err)
		}
		if count != 0 {
			t.Fatalf("SEC-05: expected 0 orphaned rows in %T, got %d", tbl, count)
		}
	}

	// Zero physical storage objects left.
	for _, key := range []string{v1Key, v2Key, zkKey} {
		mustObjectExists(t, backend, key, false)
	}
}

// TestUploadService_SessionCapsQuotaReservationAndCompletionLock verifies SEC-12, SEC-40, and SEC-68.
func TestUploadService_SessionCapsQuotaReservationAndCompletionLock(t *testing.T) {
	ctx := context.Background()
	fileSvc, _, _, _, _, quota := newTestFileServiceWithVersioning(t, 0)
	quota.userLimit = 1000 // 1000-byte quota

	tempDir := t.TempDir()
	uploadSvc, err := NewUploadService(nil, fileSvc, quota, tempDir)
	if err != nil {
		t.Fatalf("NewUploadService: %v", err)
	}

	// 1. SEC-12: Pending upload session bytes count against remaining quota.
	s1, err := uploadSvc.InitUpload(ctx, 1, InitUploadRequest{Filename: "a.bin", Size: 600, VirtualPath: "/"})
	if err != nil {
		t.Fatalf("InitUpload #1 (600B): %v", err)
	}
	if _, err := uploadSvc.InitUpload(ctx, 1, InitUploadRequest{Filename: "b.bin", Size: 500, VirtualPath: "/"}); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("SEC-12: expected ErrQuotaExceeded when pending(600)+new(500)>1000, got %v", err)
	}

	// SEC-68: Session temp dir created with 0700 permissions.
	if info, statErr := os.Stat(filepath.Join(tempDir, s1.UploadID)); statErr != nil {
		t.Fatalf("stat session dir: %v", statErr)
	} else if info.Mode().Perm() != 0700 {
		t.Fatalf("SEC-68: session dir mode = %o, want 0700", info.Mode().Perm())
	}

	// 2. SEC-40: UploadChunk and CancelUpload return ErrUploadInProgress (409) when completion lock is active.
	if !uploadSvc.memStore.acquireLock(s1.UploadID, time.Minute) {
		t.Fatalf("acquireLock failed")
	}
	if _, err := uploadSvc.UploadChunk(ctx, 1, s1.UploadID, 0, bytes.NewReader(make([]byte, 600))); !errors.Is(err, ErrUploadInProgress) {
		t.Fatalf("SEC-40: expected ErrUploadInProgress on UploadChunk while locked, got %v", err)
	}
	if err := uploadSvc.CancelUpload(ctx, 1, s1.UploadID); !errors.Is(err, ErrUploadInProgress) {
		t.Fatalf("SEC-40: expected ErrUploadInProgress on CancelUpload while locked, got %v", err)
	}
	uploadSvc.memStore.releaseLock(s1.UploadID)
	if err := uploadSvc.CancelUpload(ctx, 1, s1.UploadID); err != nil {
		t.Fatalf("CancelUpload after unlock: %v", err)
	}

	// 3. SEC-12: MaxConcurrentUploadSessionsPerUser (16) enforced per user.
	quota.userLimit = 0 // unlimited bytes so we specifically hit session count cap
	for i := 0; i < MaxConcurrentUploadSessionsPerUser; i++ {
		if _, err := uploadSvc.InitUpload(ctx, 2, InitUploadRequest{
			Filename:    fmt.Sprintf("f-%d.bin", i),
			Size:        10,
			VirtualPath: "/",
		}); err != nil {
			t.Fatalf("InitUpload %d: %v", i, err)
		}
	}
	if _, err := uploadSvc.InitUpload(ctx, 2, InitUploadRequest{
		Filename:    "overflow.bin",
		Size:        10,
		VirtualPath: "/",
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("SEC-12: expected ErrInvalidInput on 17th concurrent upload session, got %v", err)
	}
}

// TestBatchZip_DeduplicationAndLimits verifies SEC-35:
// selecting both a folder and a file inside it includes the file only ONCE, and >500 IDs is rejected.
func TestBatchZip_DeduplicationAndLimits(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _, _, _ := newTestFileServiceWithVersioning(t, 0)

	folder, err := svc.CreateFolder(1, "/", "Reports")
	if err != nil {
		t.Fatalf("CreateFolder: %v", err)
	}
	f1, err := svc.StoreFromReader(ctx, 1, "q1.txt", "/Reports/", "", 7, "text/plain", bytes.NewReader([]byte("q1 data")))
	if err != nil {
		t.Fatalf("store q1.txt: %v", err)
	}

	// Pass BOTH the folder ID AND f1's ID -> ZIP must contain q1.txt strictly ONCE.
	prepared, err := svc.PrepareBatchZip(1, []uuid.UUID{folder.ID, f1.ID})
	if err != nil {
		t.Fatalf("PrepareBatchZip: %v", err)
	}
	var zipBuf bytes.Buffer
	if err := prepared.WriteTo(ctx, &zipBuf); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBuf.Bytes()), int64(zipBuf.Len()))
	if err != nil {
		t.Fatalf("zip.NewReader: %v", err)
	}
	if len(zr.File) != 1 {
		t.Fatalf("SEC-35: expected deduplicated ZIP with 1 entry, got %d entries", len(zr.File))
	}

	// > 500 file_ids rejected.
	tooMany := make([]uuid.UUID, MaxBatchFileIDs+1)
	for i := range tooMany {
		tooMany[i] = uuid.New()
	}
	if _, err := svc.PrepareBatchZip(1, tooMany); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("SEC-35: expected ErrInvalidInput for 501 batch download IDs, got %v", err)
	}
	if _, err := svc.BatchAction(ctx, 1, "delete", tooMany, ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("SEC-35: expected ErrInvalidInput for 501 batch action IDs, got %v", err)
	}
}

func TestCoWVersioning_IsCompressedPreservedOnRestore(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _, _, _ := newTestFileServiceWithVersioning(t, 5)

	// Upload compressible text v1 -> stored with IsCompressed=true.
	v1Plain := bytes.Repeat([]byte("compressible-version-one-line-of-text\n"), 200)
	f1, err := svc.StoreFromReader(ctx, 1, "notes.txt", "/V/", "", int64(len(v1Plain)), "text/plain", bytes.NewReader(v1Plain))
	if err != nil {
		t.Fatalf("StoreFromReader v1: %v", err)
	}
	if !f1.IsCompressed {
		t.Fatalf("expected v1 IsCompressed=true")
	}

	// Overwrite with tiny payload (<1024B -> uncompressed) -> IsCompressed=false.
	v2Plain := []byte("tiny uncompressed v2")
	f2, err := svc.StoreFromReader(ctx, 1, "notes.txt", "/V/", "", int64(len(v2Plain)), "text/plain", bytes.NewReader(v2Plain))
	if err != nil {
		t.Fatalf("StoreFromReader v2: %v", err)
	}
	if f2.IsCompressed {
		t.Fatalf("expected v2 IsCompressed=false")
	}

	// Historical v1 snapshot MUST have persisted IsCompressed=true (P1-10).
	_, versions, err := svc.ListFileVersions(f2.ID, 1)
	if err != nil || len(versions) != 1 {
		t.Fatalf("ListFileVersions: len=%d err=%v", len(versions), err)
	}
	if !versions[0].IsCompressed {
		t.Fatalf("P1-10: expected v1 snapshot FileVersion.IsCompressed=true, got false")
	}

	// Restore v1 -> active file MUST regain IsCompressed=true and newly snapshotted v2 MUST have IsCompressed=false!
	restored, err := svc.RestoreFileVersion(ctx, f2.ID, versions[0].ID, 1)
	if err != nil {
		t.Fatalf("RestoreFileVersion: %v", err)
	}
	if !restored.IsCompressed {
		t.Fatalf("P1-10: expected restored active file IsCompressed=true, got false")
	}
	if got := mustStreamFileBytes(t, svc, restored, nil); !bytes.Equal(got, v1Plain) {
		t.Fatalf("restored v1 stream mismatch")
	}

	_, afterRestoreVers, err := svc.ListFileVersions(f2.ID, 1)
	if err != nil || len(afterRestoreVers) != 1 {
		t.Fatalf("ListFileVersions after restore: len=%d err=%v", len(afterRestoreVers), err)
	}
	if afterRestoreVers[0].IsCompressed {
		t.Fatalf("P1-10: expected snapshotted v2 IsCompressed=false, got true")
	}
}

func TestFileService_WaitBackgroundTasksDrainsAsyncThumbnails(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _, _, _ := newTestFileServiceWithVersioning(t, 0)

	started := make(chan struct{})
	release := make(chan struct{})
	var finished atomic.Bool

	// Track a synthetic background task via bgWG (same mechanism as triggerAsyncThumbnailGeneration).
	svc.bgWG.Add(1)
	go func() {
		defer svc.bgWG.Done()
		close(started)
		<-release
		finished.Store(true)
	}()
	<-started

	// WaitBackgroundTasks with short timeout must return context.DeadlineExceeded while task is active.
	shortCtx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if err := svc.WaitBackgroundTasks(shortCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded while task still running, got %v", err)
	}

	close(release)
	drainCtx, cancel2 := context.WithTimeout(ctx, 2*time.Second)
	defer cancel2()
	if err := svc.WaitBackgroundTasks(drainCtx); err != nil {
		t.Fatalf("WaitBackgroundTasks failed: %v", err)
	}
	if !finished.Load() {
		t.Fatalf("expected background task to finish before WaitBackgroundTasks returned")
	}
}
