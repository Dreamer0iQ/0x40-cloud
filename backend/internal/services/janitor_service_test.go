package services

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/alicebob/miniredis/v2"
	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

type memJanitorFileStore struct {
	mu       sync.Mutex
	files    map[uuid.UUID]models.File
	versions map[uuid.UUID][]models.FileVersion
}

func newMemJanitorFileStore() *memJanitorFileStore {
	return &memJanitorFileStore{
		files:    make(map[uuid.UUID]models.File),
		versions: make(map[uuid.UUID][]models.FileVersion),
	}
}

func (m *memJanitorFileStore) FindTrashedOlderThan(cutoff time.Time) ([]models.File, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []models.File
	for _, f := range m.files {
		if f.DeletedAt.Valid && f.DeletedAt.Time.Before(cutoff) {
			out = append(out, f)
		}
	}
	return out, nil
}

func (m *memJanitorFileStore) DeleteTrashedPermanently(_ context.Context, id uuid.UUID, cutoff time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	f, ok := m.files[id]
	if !ok || !f.DeletedAt.Valid {
		return false, nil
	}
	if !cutoff.IsZero() && !f.DeletedAt.Time.Before(cutoff) {
		return false, nil
	}
	delete(m.files, id)
	delete(m.versions, id)
	return true, nil
}

func (m *memJanitorFileStore) ListAllReferencedKeys() (map[string]struct{}, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	keys := make(map[string]struct{})
	for _, f := range m.files {
		if f.ObjectKey != "" {
			keys[f.ObjectKey] = struct{}{}
		}
		if f.ThumbnailKey != "" {
			keys[f.ThumbnailKey] = struct{}{}
		}
	}
	for _, vs := range m.versions {
		for _, v := range vs {
			if v.ObjectKey != "" {
				keys[v.ObjectKey] = struct{}{}
			}
			if v.ThumbnailKey != "" {
				keys[v.ThumbnailKey] = struct{}{}
			}
		}
	}
	return keys, nil
}

func (m *memJanitorFileStore) FindByFileID(fileID uuid.UUID) ([]models.FileVersion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	vs := m.versions[fileID]
	out := make([]models.FileVersion, len(vs))
	copy(out, vs)
	return out, nil
}

type mockExpiredCounterStore struct {
	mu     sync.Mutex
	count  int64
	called int
}

func (m *mockExpiredCounterStore) DeleteExpired() (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.called++
	return m.count, nil
}

// manifestInjectingBackend wraps a real storage.Backend and deliberately injects
// _0x40/manifest.enc during List calls to prove JanitorService enforces defense-in-depth.
type manifestInjectingBackend struct {
	storage.Backend
	manifestAge time.Time
}

func (b *manifestInjectingBackend) List(ctx context.Context, prefix string, fn func(storage.ObjectInfo) error) error {
	if err := fn(storage.ObjectInfo{
		Key:          ManifestObjectKey,
		Size:         4096,
		LastModified: b.manifestAge,
	}); err != nil {
		return err
	}
	return b.Backend.List(ctx, prefix, fn)
}

func putLocalObjectWithAge(t *testing.T, baseDir string, backend *storage.LocalBackend, key string, data []byte, modTime time.Time) {
	t.Helper()
	if err := backend.Put(context.Background(), key, bytes.NewReader(data), int64(len(data))); err != nil {
		t.Fatalf("Put(%s): %v", key, err)
	}
	fullPath := filepath.Join(baseDir, filepath.FromSlash(key))
	if err := os.Chtimes(fullPath, modTime, modTime); err != nil {
		t.Fatalf("Chtimes(%s): %v", key, err)
	}
}

func assertObjectExists(t *testing.T, backend storage.Backend, key string, wantExists bool) {
	t.Helper()
	_, err := backend.Stat(context.Background(), key)
	if wantExists && err != nil {
		t.Fatalf("expected object %q to exist, got err=%v", key, err)
	}
	if !wantExists && !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("expected object %q to be deleted (ErrNotFound), got err=%v", key, err)
	}
}

func TestJanitorService_TrashAutoPurge_DryRunAndExecute(t *testing.T) {
	ctx := context.Background()
	baseDir := t.TempDir()
	backend, err := storage.NewLocalBackend(baseDir)
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}

	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	store := newMemJanitorFileStore()

	// 1. Expired trashed file (deleted 40 days ago, retention 30 days) with thumbnail + 2 versions.
	expiredID := uuid.New()
	expiredObj := "users/1/expired.enc"
	expiredThumb := "thumbs/1/expired.enc"
	v1Obj := "users/1/expired-v1.enc"
	v1Thumb := "thumbs/1/expired-v1.enc"
	v2Obj := "users/1/expired-v2.enc"

	expiredData := bytes.Repeat([]byte("a"), 1200)
	expiredThumbData := bytes.Repeat([]byte("b"), 300)
	v1Data := bytes.Repeat([]byte("c"), 800)
	v1ThumbData := bytes.Repeat([]byte("d"), 200)
	v2Data := bytes.Repeat([]byte("e"), 500)

	oldTime := now.Add(-40 * 24 * time.Hour)
	putLocalObjectWithAge(t, baseDir, backend, expiredObj, expiredData, oldTime)
	putLocalObjectWithAge(t, baseDir, backend, expiredThumb, expiredThumbData, oldTime)
	putLocalObjectWithAge(t, baseDir, backend, v1Obj, v1Data, oldTime)
	putLocalObjectWithAge(t, baseDir, backend, v1Thumb, v1ThumbData, oldTime)
	putLocalObjectWithAge(t, baseDir, backend, v2Obj, v2Data, oldTime)

	store.files[expiredID] = models.File{
		ID:           expiredID,
		UserID:       1,
		ObjectKey:    expiredObj,
		ThumbnailKey: expiredThumb,
		DeletedAt:    gorm.DeletedAt{Time: oldTime, Valid: true},
	}
	store.versions[expiredID] = []models.FileVersion{
		{ID: uuid.New(), FileID: expiredID, UserID: 1, VersionNumber: 1, ObjectKey: v1Obj, ThumbnailKey: v1Thumb},
		{ID: uuid.New(), FileID: expiredID, UserID: 1, VersionNumber: 2, ObjectKey: v2Obj},
	}

	// 2. Recent trashed file (deleted 5 days ago — must be preserved).
	recentTrashedID := uuid.New()
	recentObj := "users/1/recent-trash.enc"
	putLocalObjectWithAge(t, baseDir, backend, recentObj, []byte("recent trash"), now.Add(-5*24*time.Hour))
	store.files[recentTrashedID] = models.File{
		ID:        recentTrashedID,
		UserID:    1,
		ObjectKey: recentObj,
		DeletedAt: gorm.DeletedAt{Time: now.Add(-5 * 24 * time.Hour), Valid: true},
	}

	// 3. Active non-deleted file (must be preserved).
	activeID := uuid.New()
	activeObj := "users/1/active.enc"
	putLocalObjectWithAge(t, baseDir, backend, activeObj, []byte("active file"), now.Add(-60*24*time.Hour))
	store.files[activeID] = models.File{
		ID:        activeID,
		UserID:    1,
		ObjectKey: activeObj,
	}

	retention := 30
	janitor := NewJanitorServiceWithStores(backend, store, store, nil, nil, func() int { return retention }, 24*time.Hour)
	janitor.nowFunc = func() time.Time { return now }

	// Disabled retention (0) must purge nothing even in live mode.
	retention = 0
	disabledReport, err := janitor.Run(ctx, false)
	if err != nil {
		t.Fatalf("Run(retention=0): %v", err)
	}
	if disabledReport.TrashedPurged != 0 || disabledReport.BytesReclaimed != 0 {
		t.Fatalf("expected no purge when retention=0, got %+v", disabledReport)
	}
	assertObjectExists(t, backend, expiredObj, true)

	// Re-enable 30-day retention and run dry-run first (SEC-68: reports eligible count without deleting).
	retention = 30
	dryReport, err := janitor.Run(ctx, true)
	if err != nil {
		t.Fatalf("Run(dryRun=true): %v", err)
	}
	if !dryReport.DryRun || dryReport.TrashedPurged != 1 || dryReport.BytesReclaimed != 0 {
		t.Fatalf("expected dry-run to report 1 eligible trashed file with 0 bytes reclaimed, got %+v", dryReport)
	}
	if _, exists := store.files[expiredID]; !exists {
		t.Fatalf("dry-run must NOT delete expired file from DB")
	}
	assertObjectExists(t, backend, expiredObj, true)
	assertObjectExists(t, backend, v1Obj, true)

	// Now execute live purge.
	liveReport, err := janitor.Run(ctx, false)
	if err != nil {
		t.Fatalf("Run(dryRun=false): %v", err)
	}
	expectedReclaimed := int64(len(expiredData) + len(expiredThumbData) + len(v1Data) + len(v1ThumbData) + len(v2Data))
	if liveReport.DryRun {
		t.Fatalf("expected DryRun=false")
	}
	if liveReport.TrashedPurged != 1 {
		t.Fatalf("expected TrashedPurged=1, got %d", liveReport.TrashedPurged)
	}
	if liveReport.BytesReclaimed != expectedReclaimed {
		t.Fatalf("expected BytesReclaimed=%d, got %d", expectedReclaimed, liveReport.BytesReclaimed)
	}

	// Expired file & all its versions and thumbnails must be removed from both DB and storage.
	if _, exists := store.files[expiredID]; exists {
		t.Fatalf("expected expired file removed from DB")
	}
	assertObjectExists(t, backend, expiredObj, false)
	assertObjectExists(t, backend, expiredThumb, false)
	assertObjectExists(t, backend, v1Obj, false)
	assertObjectExists(t, backend, v1Thumb, false)
	assertObjectExists(t, backend, v2Obj, false)

	// Recent trashed file & active file must still exist.
	if _, exists := store.files[recentTrashedID]; !exists {
		t.Fatalf("expected recent trashed file preserved in DB")
	}
	assertObjectExists(t, backend, recentObj, true)
	assertObjectExists(t, backend, activeObj, true)
}

func TestJanitorService_OrphanGC_GracePeriodAndManifestProtection(t *testing.T) {
	ctx := context.Background()
	baseDir := t.TempDir()
	backend, err := storage.NewLocalBackend(baseDir)
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}

	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	oldTime := now.Add(-48 * time.Hour)
	recentTime := now.Add(-2 * time.Hour)
	ancientTime := now.Add(-90 * 24 * time.Hour)

	store := newMemJanitorFileStore()

	// Referenced objects (old, must NEVER be deleted).
	activeID := uuid.New()
	refFileKey := "users/1/ref-active.enc"
	refThumbKey := "thumbs/1/ref-active.enc"
	refVersionKey := "users/1/ref-version.enc"
	putLocalObjectWithAge(t, baseDir, backend, refFileKey, []byte("referenced active"), oldTime)
	putLocalObjectWithAge(t, baseDir, backend, refThumbKey, []byte("referenced thumb"), oldTime)
	putLocalObjectWithAge(t, baseDir, backend, refVersionKey, []byte("referenced version"), oldTime)

	store.files[activeID] = models.File{
		ID:           activeID,
		UserID:       1,
		ObjectKey:    refFileKey,
		ThumbnailKey: refThumbKey,
	}
	store.versions[activeID] = []models.FileVersion{
		{ID: uuid.New(), FileID: activeID, UserID: 1, VersionNumber: 1, ObjectKey: refVersionKey},
	}

	// Unreferenced old orphans under users/ and thumbs/ (MUST be detected and deleted).
	orphanUserKey := "users/1/orphan-old.enc"
	orphanThumbKey := "thumbs/1/orphan-old.enc"
	orphanUserData := bytes.Repeat([]byte("x"), 2048)
	orphanThumbData := bytes.Repeat([]byte("y"), 512)
	putLocalObjectWithAge(t, baseDir, backend, orphanUserKey, orphanUserData, oldTime)
	putLocalObjectWithAge(t, baseDir, backend, orphanThumbKey, orphanThumbData, now.Add(-30*time.Hour))

	// Unreferenced recent object inside 24h grace period (MUST be preserved).
	recentOrphanKey := "users/1/inflight-recent.enc"
	putLocalObjectWithAge(t, baseDir, backend, recentOrphanKey, []byte("in-flight upload"), recentTime)

	// Reserved _0x40/manifest.enc and extra _0x40/ metadata (NOT in DB referenced map, ancient mtime — MUST NEVER be touched!).
	manifestData := []byte("0X40PQEN-sealed-manifest-bytes")
	extraMetaKey := "_0x40/extra-state.enc"
	putLocalObjectWithAge(t, baseDir, backend, ManifestObjectKey, manifestData, ancientTime)
	putLocalObjectWithAge(t, baseDir, backend, extraMetaKey, []byte("reserved metadata"), ancientTime)

	// Wrap backend with manifestInjectingBackend to prove even if List emits _0x40/manifest.enc, it is strictly skipped!
	wrappedBackend := &manifestInjectingBackend{
		Backend:     backend,
		manifestAge: ancientTime,
	}

	janitor := NewJanitorServiceWithStores(wrappedBackend, store, store, nil, nil, func() int { return 0 }, 24*time.Hour)
	janitor.nowFunc = func() time.Time { return now }

	// Dry-run: discovers the 2 old orphans without deleting anything.
	dryReport, err := janitor.Run(ctx, true)
	if err != nil {
		t.Fatalf("Run(dryRun=true): %v", err)
	}
	if !dryReport.DryRun || dryReport.OrphansFound != 2 || dryReport.OrphansDeleted != 0 || dryReport.BytesReclaimed != 0 {
		t.Fatalf("unexpected dry-run orphan report: %+v", dryReport)
	}
	assertObjectExists(t, backend, orphanUserKey, true)
	assertObjectExists(t, backend, orphanThumbKey, true)
	assertObjectExists(t, backend, ManifestObjectKey, true)

	// Live run: deletes ONLY the 2 old orphans and preserves everything else.
	liveReport, err := janitor.Run(ctx, false)
	if err != nil {
		t.Fatalf("Run(dryRun=false): %v", err)
	}
	wantReclaimed := int64(len(orphanUserData) + len(orphanThumbData))
	if liveReport.OrphansFound != 2 || liveReport.OrphansDeleted != 2 || liveReport.BytesReclaimed != wantReclaimed {
		t.Fatalf("unexpected live orphan report: %+v (want reclaimed=%d)", liveReport, wantReclaimed)
	}

	assertObjectExists(t, backend, orphanUserKey, false)
	assertObjectExists(t, backend, orphanThumbKey, false)
	assertObjectExists(t, backend, refFileKey, true)
	assertObjectExists(t, backend, refThumbKey, true)
	assertObjectExists(t, backend, refVersionKey, true)
	assertObjectExists(t, backend, recentOrphanKey, true)
	assertObjectExists(t, backend, ManifestObjectKey, true)
	assertObjectExists(t, backend, extraMetaKey, true)
}

func TestJanitorService_ExpiredSessionsTokensAndConcurrency(t *testing.T) {
	ctx := context.Background()
	backend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}

	store := newMemJanitorFileStore()
	sessions := &mockExpiredCounterStore{count: 4}
	tokens := &mockExpiredCounterStore{count: 2}

	janitor := NewJanitorServiceWithStores(backend, store, store, sessions, tokens, func() int { return 30 }, 0)

	// Default grace period should be 24h when 0 is supplied.
	if janitor.orphanGracePeriod != defaultOrphanGracePeriod {
		t.Fatalf("expected default grace period %v, got %v", defaultOrphanGracePeriod, janitor.orphanGracePeriod)
	}

	// Dry-run must not invoke DeleteExpired on sessions or tokens.
	dryReport, err := janitor.Run(ctx, true)
	if err != nil {
		t.Fatalf("Run(dryRun=true): %v", err)
	}
	if dryReport.ExpiredSessionsDeleted != 0 || dryReport.ExpiredTokensDeleted != 0 || sessions.called != 0 || tokens.called != 0 {
		t.Fatalf("dry-run unexpectedly deleted expired sessions/tokens: report=%+v sessions.called=%d tokens.called=%d",
			dryReport, sessions.called, tokens.called)
	}

	// Live run invokes DeleteExpired on both stores.
	liveReport, err := janitor.Run(ctx, false)
	if err != nil {
		t.Fatalf("Run(dryRun=false): %v", err)
	}
	if liveReport.ExpiredSessionsDeleted != 4 || liveReport.ExpiredTokensDeleted != 2 {
		t.Fatalf("unexpected expired cleanup counts: %+v", liveReport)
	}
	if sessions.called != 1 || tokens.called != 1 {
		t.Fatalf("expected each store called once, got sessions=%d tokens=%d", sessions.called, tokens.called)
	}

	// Verify concurrent Run calls serialize cleanly under -race.
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := janitor.Run(ctx, true); err != nil {
				t.Errorf("concurrent Run failed: %v", err)
			}
		}()
	}
	wg.Wait()
}

func TestJanitorService_SweepsStaleAbandonedUploads(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)

	uploadRoot := t.TempDir()
	staleDir := filepath.Join(uploadRoot, uuid.New().String())
	activeDir := filepath.Join(uploadRoot, uuid.New().String())
	recentDir := filepath.Join(uploadRoot, uuid.New().String())
	webdavDir := filepath.Join(uploadRoot, "webdav")

	for _, d := range []string{staleDir, activeDir, recentDir, webdavDir} {
		if err := os.MkdirAll(d, 0750); err != nil {
			t.Fatalf("MkdirAll(%s): %v", d, err)
		}
	}

	staleChunk := filepath.Join(staleDir, "chunk_0")
	stalePayload := bytes.Repeat([]byte("S"), 4096)
	if err := os.WriteFile(staleChunk, stalePayload, 0600); err != nil {
		t.Fatalf("WriteFile(staleChunk): %v", err)
	}
	oldTime := now.Add(-26 * time.Hour)
	_ = os.Chtimes(staleChunk, oldTime, oldTime)
	_ = os.Chtimes(staleDir, oldTime, oldTime)

	// activeDir itself is old, but received a chunk 1 hour ago -> MUST be preserved!
	activeChunk := filepath.Join(activeDir, "chunk_0")
	if err := os.WriteFile(activeChunk, []byte("active"), 0600); err != nil {
		t.Fatalf("WriteFile(activeChunk): %v", err)
	}
	freshTime := now.Add(-1 * time.Hour)
	_ = os.Chtimes(activeDir, oldTime, oldTime)
	_ = os.Chtimes(activeChunk, freshTime, freshTime)

	// recentDir is < 24h old -> MUST be preserved!
	recentChunk := filepath.Join(recentDir, "chunk_0")
	if err := os.WriteFile(recentChunk, []byte("recent"), 0600); err != nil {
		t.Fatalf("WriteFile(recentChunk): %v", err)
	}
	_ = os.Chtimes(recentChunk, freshTime, freshTime)
	_ = os.Chtimes(recentDir, freshTime, freshTime)

	// webdavDir is very old -> directory MUST NEVER be deleted, but stale dav-upload-* files inside MUST be swept!
	veryOld := now.Add(-72 * time.Hour)
	staleDavFile := filepath.Join(webdavDir, "dav-upload-stale123")
	staleDavPayload := bytes.Repeat([]byte("D"), 2048)
	if err := os.WriteFile(staleDavFile, staleDavPayload, 0600); err != nil {
		t.Fatalf("WriteFile(staleDavFile): %v", err)
	}
	_ = os.Chtimes(staleDavFile, oldTime, oldTime)

	freshDavFile := filepath.Join(webdavDir, "dav-upload-fresh456")
	if err := os.WriteFile(freshDavFile, []byte("fresh-dav"), 0600); err != nil {
		t.Fatalf("WriteFile(freshDavFile): %v", err)
	}
	_ = os.Chtimes(freshDavFile, freshTime, freshTime)
	_ = os.Chtimes(webdavDir, veryOld, veryOld)

	janitor := NewJanitorServiceWithStores(nil, nil, nil, nil, nil, nil, 24*time.Hour)
	janitor.nowFunc = func() time.Time { return now }
	janitor.SetTempUploadDir(uploadRoot)

	// Dry run must NOT remove any directory or WebDAV file.
	dryReport, err := janitor.Run(ctx, true)
	if err != nil {
		t.Fatalf("Run(dryRun=true): %v", err)
	}
	if dryReport.StaleUploadsDeleted != 0 {
		t.Fatalf("dry-run must not delete stale uploads, got %d", dryReport.StaleUploadsDeleted)
	}
	if _, err := os.Stat(staleDir); err != nil {
		t.Fatalf("expected staleDir to remain after dry-run: %v", err)
	}
	if _, err := os.Stat(staleDavFile); err != nil {
		t.Fatalf("expected staleDavFile to remain after dry-run: %v", err)
	}

	// Live run sweeps staleDir and staleDavFile while preserving activeDir, recentDir, webdavDir, and freshDavFile.
	liveReport, err := janitor.Run(ctx, false)
	if err != nil {
		t.Fatalf("Run(dryRun=false): %v", err)
	}
	if liveReport.StaleUploadsDeleted != 2 {
		t.Fatalf("expected StaleUploadsDeleted=2, got %d", liveReport.StaleUploadsDeleted)
	}
	wantBytes := int64(len(stalePayload) + len(staleDavPayload))
	if liveReport.BytesReclaimed != wantBytes {
		t.Fatalf("expected BytesReclaimed=%d, got %d", wantBytes, liveReport.BytesReclaimed)
	}
	if _, err := os.Stat(staleDir); !os.IsNotExist(err) {
		t.Fatalf("expected staleDir to be removed, stat err=%v", err)
	}
	if _, err := os.Stat(staleDavFile); !os.IsNotExist(err) {
		t.Fatalf("expected staleDavFile to be removed, stat err=%v", err)
	}
	for _, kept := range []string{activeDir, recentDir, webdavDir, freshDavFile} {
		if _, err := os.Stat(kept); err != nil {
			t.Fatalf("expected %s to be preserved, stat err=%v", kept, err)
		}
	}
}

func TestJanitorService_ExpiredZKSharesAndAuditHook(t *testing.T) {
	ctx := WithAuditActor(context.Background(), AuditActor{UserID: 1, Username: "admin", IP: "127.0.0.1"})
	baseDir := t.TempDir()
	backend, err := storage.NewLocalBackend(baseDir)
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	if err := db.AutoMigrate(&models.User{}, &models.File{}, &models.FileVersion{}, &models.SharedFile{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}
	user := &models.User{Username: "j_admin", Email: "j_admin@example.com", Password: "hash"}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	fileRepo := repositories.NewFileRepository(db)
	shareRepo := repositories.NewSharedFileRepository(db)

	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	past := now.Add(-2 * time.Hour)
	future := now.Add(48 * time.Hour)
	limit1 := 1
	limit5 := 5

	expiredKey := "users/1/zk/expired-zk.enc"
	exhaustedKey := "users/1/zk/exhausted-zk.enc"
	activeKey := "users/1/zk/active-zk.enc"
	expiredBlob := bytes.Repeat([]byte("E"), 1024)
	exhaustedBlob := bytes.Repeat([]byte("X"), 512)
	activeBlob := bytes.Repeat([]byte("A"), 256)

	// Put blobs with recent mtime (inside 24h orphan grace period) to prove Step 1b purges them directly!
	putLocalObjectWithAge(t, baseDir, backend, expiredKey, expiredBlob, now.Add(-1*time.Hour))
	putLocalObjectWithAge(t, baseDir, backend, exhaustedKey, exhaustedBlob, now.Add(-1*time.Hour))
	putLocalObjectWithAge(t, baseDir, backend, activeKey, activeBlob, now.Add(-48*time.Hour))

	for _, s := range []*models.SharedFile{
		{Token: "tok-expired", UserID: user.ID, ShareType: models.ShareTypeFile, IsZK: true, ZKObjectKey: expiredKey, ExpiresAt: &past},
		{Token: "tok-exhausted", UserID: user.ID, ShareType: models.ShareTypeFile, IsZK: true, ZKObjectKey: exhaustedKey, Limit: &limit1, Downloads: 1},
		{Token: "tok-active", UserID: user.ID, ShareType: models.ShareTypeFile, IsZK: true, ZKObjectKey: activeKey, Limit: &limit5, Downloads: 1, ExpiresAt: &future},
	} {
		if err := shareRepo.Create(s); err != nil {
			t.Fatalf("create share %s: %v", s.Token, err)
		}
	}

	janitor := NewJanitorServiceWithStores(backend, fileRepo, nil, nil, nil, func() int { return 0 }, 24*time.Hour)
	janitor.nowFunc = func() time.Time { return now }
	janitor.SetShareStore(shareRepo)
	audit := &mockAuditRecorder{}
	janitor.SetAuditRecorder(audit)

	// Dry-run reports 2 expired/exhausted shares without deleting blobs or rows.
	dryReport, err := janitor.Run(ctx, true)
	if err != nil {
		t.Fatalf("Run(dryRun=true): %v", err)
	}
	if dryReport.ExpiredSharesDeleted != 2 || dryReport.BytesReclaimed != 0 {
		t.Fatalf("unexpected dry-run report: %+v", dryReport)
	}
	assertObjectExists(t, backend, expiredKey, true)
	assertObjectExists(t, backend, exhaustedKey, true)
	assertObjectExists(t, backend, activeKey, true)

	// Live run deletes the 2 expired/exhausted share rows AND their ZK blobs, preserving active share & blob.
	liveReport, err := janitor.Run(ctx, false)
	if err != nil {
		t.Fatalf("Run(dryRun=false): %v", err)
	}
	if liveReport.ExpiredSharesDeleted != 2 {
		t.Fatalf("expected ExpiredSharesDeleted=2, got %d", liveReport.ExpiredSharesDeleted)
	}
	wantBytes := int64(len(expiredBlob) + len(exhaustedBlob))
	if liveReport.BytesReclaimed != wantBytes {
		t.Fatalf("expected BytesReclaimed=%d, got %d", wantBytes, liveReport.BytesReclaimed)
	}
	assertObjectExists(t, backend, expiredKey, false)
	assertObjectExists(t, backend, exhaustedKey, false)
	assertObjectExists(t, backend, activeKey, true)
	if _, err := shareRepo.GetByToken("tok-active"); err != nil {
		t.Fatalf("expected active ZK share preserved, got err=%v", err)
	}
	if !audit.hasAction("admin.janitor.run") {
		t.Fatalf("SEC-28: expected admin.janitor.run audit event")
	}
}

// restoringOnDeleteFileStore simulates a user restoring a trashed file concurrently
// between FindTrashedOlderThan and DeleteTrashedPermanently (P0-1).
type restoringOnDeleteFileStore struct {
	repo      *repositories.FileRepository
	restoreID uuid.UUID
	restored  bool
}

func (r *restoringOnDeleteFileStore) FindTrashedOlderThan(cutoff time.Time) ([]models.File, error) {
	return r.repo.FindTrashedOlderThan(cutoff)
}

func (r *restoringOnDeleteFileStore) ListAllReferencedKeys() (map[string]struct{}, error) {
	return r.repo.ListAllReferencedKeys()
}

func (r *restoringOnDeleteFileStore) DeleteTrashedPermanently(ctx context.Context, id uuid.UUID, cutoff time.Time) (bool, error) {
	if id == r.restoreID && !r.restored {
		r.restored = true
		if err := r.repo.Restore(id); err != nil {
			return false, err
		}
	}
	return r.repo.DeleteTrashedPermanently(ctx, id, cutoff)
}

func TestJanitorService_RestoredFileRaceNeverDeletesActiveBlobs(t *testing.T) {
	ctx := context.Background()
	baseDir := t.TempDir()
	backend, err := storage.NewLocalBackend(baseDir)
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	if err := db.AutoMigrate(&models.User{}, &models.File{}, &models.FileVersion{}, &models.StarredFile{}, &models.SharedFile{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}

	user := &models.User{Username: "race_user", Email: "race@example.com", Password: "hash"}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	oldTime := now.Add(-45 * 24 * time.Hour)

	fileID := uuid.New()
	objKey := "users/1/restored-race.enc"
	thumbKey := "thumbs/1/restored-race.jpg.enc"
	verKey := "users/1/restored-race-v1.enc"
	putLocalObjectWithAge(t, baseDir, backend, objKey, []byte("precious-active-data"), oldTime)
	putLocalObjectWithAge(t, baseDir, backend, thumbKey, []byte("precious-thumb"), oldTime)
	putLocalObjectWithAge(t, baseDir, backend, verKey, []byte("precious-v1"), oldTime)

	if err := db.Create(&models.File{
		ID:            fileID,
		UserID:        user.ID,
		Filename:      "restored.txt",
		OriginalName:  "restored.txt",
		ObjectKey:     objKey,
		ThumbnailKey:  thumbKey,
		VirtualPath:   "/",
		MimeType:      "text/plain",
		Size:          20,
		EncryptedSize: 20,
		DeletedAt:     gorm.DeletedAt{Time: oldTime, Valid: true},
	}).Error; err != nil {
		t.Fatalf("create trashed file: %v", err)
	}
	if err := db.Create(&models.FileVersion{
		ID:            uuid.New(),
		FileID:        fileID,
		UserID:        user.ID,
		VersionNumber: 1,
		ObjectKey:     verKey,
		Size:          11,
		EncryptedSize: 11,
	}).Error; err != nil {
		t.Fatalf("create version: %v", err)
	}

	fileRepo := repositories.NewFileRepository(db)
	verRepo := repositories.NewFileVersionRepository(db)
	racingStore := &restoringOnDeleteFileStore{
		repo:      fileRepo,
		restoreID: fileID,
	}

	janitor := NewJanitorServiceWithStores(backend, racingStore, verRepo, nil, nil, func() int { return 30 }, 24*time.Hour)
	janitor.nowFunc = func() time.Time { return now }

	report, err := janitor.Run(ctx, false)
	if err != nil {
		t.Fatalf("janitor.Run: %v", err)
	}
	if report.TrashedPurged != 0 {
		t.Fatalf("P0-1: expected TrashedPurged=0 when file was restored mid-run, got %d", report.TrashedPurged)
	}

	// Restored DB row and its historical version MUST still exist.
	got, err := fileRepo.FindByID(fileID)
	if err != nil || got.DeletedAt.Valid {
		t.Fatalf("P0-1: expected restored active file to remain in DB, got file=%+v err=%v", got, err)
	}
	vers, err := verRepo.FindByFileID(fileID)
	if err != nil || len(vers) != 1 {
		t.Fatalf("P0-1: expected version row preserved after rollback, got len=%d err=%v", len(vers), err)
	}

	// Physical blobs MUST NOT have been deleted by trash purge OR orphan GC!
	assertObjectExists(t, backend, objKey, true)
	assertObjectExists(t, backend, thumbKey, true)
	assertObjectExists(t, backend, verKey, true)
}

type statCountingBackend struct {
	storage.Backend
	mu        sync.Mutex
	statCalls int
}

func (b *statCountingBackend) Stat(ctx context.Context, key string) (int64, error) {
	b.mu.Lock()
	b.statCalls++
	b.mu.Unlock()
	return b.Backend.Stat(ctx, key)
}

func (b *statCountingBackend) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.statCalls
}

func TestJanitorService_SkipsStatWhenDBSizesKnown(t *testing.T) {
	ctx := context.Background()
	baseDir := t.TempDir()
	local, err := storage.NewLocalBackend(baseDir)
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	if err := db.AutoMigrate(&models.User{}, &models.File{}, &models.FileVersion{}, &models.SharedFile{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}

	user := &models.User{Username: "stat_user", Email: "stat@example.com", Password: "hash"}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	oldTime := now.Add(-40 * 24 * time.Hour)
	past := now.Add(-1 * time.Hour)

	fileID := uuid.New()
	fileKey := "users/1/sized-file.enc"
	verKey := "users/1/sized-ver.enc"
	zkKey := "users/1/zk/sized-zk.enc"

	fileBytes := bytes.Repeat([]byte("F"), 1500)
	verBytes := bytes.Repeat([]byte("V"), 900)
	zkBytes := bytes.Repeat([]byte("Z"), 600)

	putLocalObjectWithAge(t, baseDir, local, fileKey, fileBytes, oldTime)
	putLocalObjectWithAge(t, baseDir, local, verKey, verBytes, oldTime)
	putLocalObjectWithAge(t, baseDir, local, zkKey, zkBytes, now.Add(-10*time.Minute))

	if err := db.Create(&models.File{
		ID:            fileID,
		UserID:        user.ID,
		Filename:      "sized.bin",
		OriginalName:  "sized.bin",
		ObjectKey:     fileKey,
		VirtualPath:   "/",
		MimeType:      "application/octet-stream",
		Size:          1400,
		EncryptedSize: int64(len(fileBytes)),
		DeletedAt:     gorm.DeletedAt{Time: oldTime, Valid: true},
	}).Error; err != nil {
		t.Fatalf("create file: %v", err)
	}
	if err := db.Create(&models.FileVersion{
		ID:            uuid.New(),
		FileID:        fileID,
		UserID:        user.ID,
		VersionNumber: 1,
		ObjectKey:     verKey,
		Size:          800,
		EncryptedSize: int64(len(verBytes)),
	}).Error; err != nil {
		t.Fatalf("create version: %v", err)
	}
	if err := db.Create(&models.SharedFile{
		Token:       "tok-sized-zk",
		UserID:      user.ID,
		ShareType:   models.ShareTypeFile,
		IsZK:        true,
		ZKObjectKey: zkKey,
		ZKSize:      int64(len(zkBytes)),
		ExpiresAt:   &past,
	}).Error; err != nil {
		t.Fatalf("create zk share: %v", err)
	}

	spy := &statCountingBackend{Backend: local}
	fileRepo := repositories.NewFileRepository(db)
	verRepo := repositories.NewFileVersionRepository(db)
	shareRepo := repositories.NewSharedFileRepository(db)

	janitor := NewJanitorService(spy, fileRepo, verRepo, nil, nil, func() int { return 30 }, 24*time.Hour)
	janitor.nowFunc = func() time.Time { return now }
	janitor.SetShareStore(shareRepo)

	report, err := janitor.Run(ctx, false)
	if err != nil {
		t.Fatalf("janitor.Run: %v", err)
	}
	if got := spy.count(); got != 0 {
		t.Fatalf("P1-11: expected 0 storage Stat/HeadObject calls when DB sizes are populated, got %d", got)
	}
	wantBytes := int64(len(fileBytes) + len(verBytes) + len(zkBytes))
	if report.TrashedPurged != 1 || report.ExpiredSharesDeleted != 1 || report.BytesReclaimed != wantBytes {
		t.Fatalf("unexpected janitor report: %+v (want bytes=%d)", report, wantBytes)
	}
	assertObjectExists(t, local, fileKey, false)
	assertObjectExists(t, local, verKey, false)
	assertObjectExists(t, local, zkKey, false)
}

func TestJanitorService_MultipartSpillSweepAndStartupPurge(t *testing.T) {
	ctx := context.Background()
	tempDir := t.TempDir()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	staleSpill := filepath.Join(tempDir, "multipart-stale-12345")
	freshSpill := filepath.Join(tempDir, "multipart-fresh-67890")
	otherFile := filepath.Join(tempDir, "keep-me.tmp")
	outsideTarget := filepath.Join(t.TempDir(), "outside-secret.txt")
	symlinkSpill := filepath.Join(tempDir, "multipart-symlink-999")

	if err := os.WriteFile(staleSpill, bytes.Repeat([]byte("S"), 2048), 0600); err != nil {
		t.Fatalf("write staleSpill: %v", err)
	}
	if err := os.WriteFile(freshSpill, bytes.Repeat([]byte("F"), 1024), 0600); err != nil {
		t.Fatalf("write freshSpill: %v", err)
	}
	if err := os.WriteFile(otherFile, []byte("keep"), 0600); err != nil {
		t.Fatalf("write otherFile: %v", err)
	}
	if err := os.WriteFile(outsideTarget, []byte("outside"), 0600); err != nil {
		t.Fatalf("write outsideTarget: %v", err)
	}
	if err := os.Symlink(outsideTarget, symlinkSpill); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	oldMod := now.Add(-30 * time.Hour)
	freshMod := now.Add(-2 * time.Hour)
	_ = os.Chtimes(staleSpill, oldMod, oldMod)
	_ = os.Chtimes(freshSpill, freshMod, freshMod)
	_ = os.Chtimes(otherFile, oldMod, oldMod)

	janitor := NewJanitorServiceWithStores(nil, nil, nil, nil, nil, func() int { return 0 }, 24*time.Hour)
	janitor.nowFunc = func() time.Time { return now }
	janitor.SetTempUploadDir(tempDir)

	// 1. Scheduled live Run sweeps ONLY stale (>24h) regular multipart-* files.
	rep, err := janitor.Run(ctx, false)
	if err != nil {
		t.Fatalf("janitor.Run: %v", err)
	}
	if rep.StaleUploadsDeleted != 1 || rep.BytesReclaimed != 2048 {
		t.Fatalf("unexpected janitor report: %+v (want StaleUploadsDeleted=1 BytesReclaimed=2048)", rep)
	}
	if _, err := os.Stat(staleSpill); !os.IsNotExist(err) {
		t.Fatalf("expected stale multipart spill removed, stat err=%v", err)
	}
	if _, err := os.Stat(freshSpill); err != nil {
		t.Fatalf("expected fresh multipart spill preserved during scheduled run, stat err=%v", err)
	}
	if _, err := os.Stat(otherFile); err != nil {
		t.Fatalf("expected non-multipart file preserved, stat err=%v", err)
	}
	if _, err := os.Lstat(symlinkSpill); err != nil {
		t.Fatalf("expected symlink skipped, lstat err=%v", err)
	}
	if _, err := os.Stat(outsideTarget); err != nil {
		t.Fatalf("expected symlink target untouched, stat err=%v", err)
	}

	// 2. Startup SweepOrphanedMultipartSpills(0) purges remaining fresh multipart-* spills immediately
	//    while still preserving non-multipart files and symlinks.
	sweptCount, sweptBytes := janitor.SweepOrphanedMultipartSpills(0)
	if sweptCount != 1 || sweptBytes != 1024 {
		t.Fatalf("SweepOrphanedMultipartSpills(0) = (%d, %d), want (1, 1024)", sweptCount, sweptBytes)
	}
	if _, err := os.Stat(freshSpill); !os.IsNotExist(err) {
		t.Fatalf("expected fresh multipart spill purged on startup sweep, stat err=%v", err)
	}
	if _, err := os.Stat(otherFile); err != nil {
		t.Fatalf("expected non-multipart file preserved on startup sweep, stat err=%v", err)
	}
	if _, err := os.Lstat(symlinkSpill); err != nil {
		t.Fatalf("expected symlink skipped on startup sweep, lstat err=%v", err)
	}
}

func TestJanitorService_SweepsStaleSharedUploadChunks(t *testing.T) {
	ctx := context.Background()
	baseDir := t.TempDir()
	local, err := storage.NewLocalBackend(baseDir)
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	defer local.Close()

	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	now := time.Date(2026, 12, 14, 15, 0, 0, 0, time.UTC)
	staleTime := now.Add(-30 * time.Hour)
	recentTime := now.Add(-2 * time.Hour)
	ancientTime := now.Add(-90 * 24 * time.Hour)

	abandonedID := uuid.NewString()
	liveSessionID := uuid.NewString()
	liveLockID := uuid.NewString()
	recentID := uuid.NewString()

	abandoned0 := uploadChunkObjectKey(abandonedID, 0)
	abandoned1 := uploadChunkObjectKey(abandonedID, 1)
	liveSession0 := uploadChunkObjectKey(liveSessionID, 0)
	liveLock0 := uploadChunkObjectKey(liveLockID, 0)
	recent0 := uploadChunkObjectKey(recentID, 0)

	chunkA := bytes.Repeat([]byte("A"), 2048)
	chunkB := bytes.Repeat([]byte("B"), 1024)
	putLocalObjectWithAge(t, baseDir, local, abandoned0, chunkA, staleTime)
	putLocalObjectWithAge(t, baseDir, local, abandoned1, chunkB, staleTime)
	putLocalObjectWithAge(t, baseDir, local, liveSession0, []byte("live-session-chunk"), staleTime)
	putLocalObjectWithAge(t, baseDir, local, liveLock0, []byte("live-lock-chunk"), staleTime)
	putLocalObjectWithAge(t, baseDir, local, recent0, []byte("recent-chunk"), recentTime)
	putLocalObjectWithAge(t, baseDir, local, ManifestObjectKey, []byte("manifest-sealed"), ancientTime)

	// Mark liveSessionID as having a live Redis session and liveLockID as actively completing.
	if err := rdb.Set(ctx, uploadSessionKey(liveSessionID), `{"upload_id":"live"}`, time.Hour).Err(); err != nil {
		t.Fatalf("Set live upload session: %v", err)
	}
	if err := rdb.Set(ctx, uploadLockKey(liveLockID), "lock-token", time.Minute).Err(); err != nil {
		t.Fatalf("Set live upload lock: %v", err)
	}

	wrapped := &manifestInjectingBackend{Backend: local, manifestAge: ancientTime}
	janitor := NewJanitorServiceWithStores(wrapped, nil, nil, nil, nil, func() int { return 0 }, 24*time.Hour)
	janitor.nowFunc = func() time.Time { return now }
	janitor.SetRedisClient(rdb)

	// 1. Dry run must not delete any staged chunk objects.
	dryReport, err := janitor.Run(ctx, true)
	if err != nil {
		t.Fatalf("Run(dryRun=true): %v", err)
	}
	if dryReport.StaleUploadsDeleted != 0 || dryReport.BytesReclaimed != 0 {
		t.Fatalf("dry-run unexpectedly swept shared chunks: %+v", dryReport)
	}
	assertObjectExists(t, local, abandoned0, true)
	assertObjectExists(t, local, abandoned1, true)

	// 2. Live run with Redis sweeps ONLY abandoned >24h chunks whose Redis session/lock is gone.
	liveReport, err := janitor.Run(ctx, false)
	if err != nil {
		t.Fatalf("Run(dryRun=false): %v", err)
	}
	wantBytes := int64(len(chunkA) + len(chunkB))
	if liveReport.StaleUploadsDeleted != 2 || liveReport.BytesReclaimed != wantBytes {
		t.Fatalf("unexpected live report: %+v (want StaleUploadsDeleted=2 BytesReclaimed=%d)", liveReport, wantBytes)
	}
	assertObjectExists(t, local, abandoned0, false)
	assertObjectExists(t, local, abandoned1, false)
	assertObjectExists(t, local, liveSession0, true)
	assertObjectExists(t, local, liveLock0, true)
	assertObjectExists(t, local, recent0, true)
	assertObjectExists(t, local, ManifestObjectKey, true)

	// 3. Without Redis wired, pure age (>24h) sweep deletes remaining >24h chunks while preserving recent & manifest.
	janitorNoRedis := NewJanitorServiceWithStores(wrapped, nil, nil, nil, nil, func() int { return 0 }, 24*time.Hour)
	janitorNoRedis.nowFunc = func() time.Time { return now }
	ageReport, err := janitorNoRedis.Run(ctx, false)
	if err != nil {
		t.Fatalf("Run(no redis): %v", err)
	}
	if ageReport.StaleUploadsDeleted != 2 {
		t.Fatalf("expected 2 remaining >24h shared chunks swept without Redis, got %+v", ageReport)
	}
	assertObjectExists(t, local, liveSession0, false)
	assertObjectExists(t, local, liveLock0, false)
	assertObjectExists(t, local, recent0, true)
	assertObjectExists(t, local, ManifestObjectKey, true)
}

func TestJanitorService_SweepMultipartSpillsAndChunkPartFiles(t *testing.T) {
	ctx := context.Background()
	tempDir := t.TempDir()
	now := time.Date(2026, 12, 14, 16, 0, 0, 0, time.UTC)

	staleMultipart := filepath.Join(tempDir, "multipart-stale-111")
	freshMultipart := filepath.Join(tempDir, "multipart-fresh-222")
	staleChunkPart := filepath.Join(tempDir, "chunk_0-ab12cd.part")
	freshChunkPart := filepath.Join(tempDir, "chunk_7-ef34gh.part")
	nonMatchingTmp := filepath.Join(tempDir, "chunk_0-keep.tmp")
	nonMatchingPart := filepath.Join(tempDir, "other-keep.part")
	outsideTarget := filepath.Join(t.TempDir(), "outside-secret.part")
	symlinkChunk := filepath.Join(tempDir, "chunk_9-sym.part")

	files := map[string]int{
		staleMultipart:  1500,
		freshMultipart:  700,
		staleChunkPart:  2500,
		freshChunkPart:  900,
		nonMatchingTmp:  128,
		nonMatchingPart: 128,
		outsideTarget:   64,
	}
	for p, sz := range files {
		if err := os.WriteFile(p, bytes.Repeat([]byte("X"), sz), 0600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}
	if err := os.Symlink(outsideTarget, symlinkChunk); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	oldMod := now.Add(-30 * time.Hour)
	freshMod := now.Add(-2 * time.Hour)
	for _, p := range []string{staleMultipart, staleChunkPart, nonMatchingTmp, nonMatchingPart} {
		_ = os.Chtimes(p, oldMod, oldMod)
	}
	for _, p := range []string{freshMultipart, freshChunkPart} {
		_ = os.Chtimes(p, freshMod, freshMod)
	}

	janitor := NewJanitorServiceWithStores(nil, nil, nil, nil, nil, func() int { return 0 }, 24*time.Hour)
	janitor.nowFunc = func() time.Time { return now }
	janitor.SetTempUploadDir(tempDir)

	// 1. Live Run sweeps stale (>24h) multipart-* and chunk_*.part files while keeping fresh & unrelated files.
	rep, err := janitor.Run(ctx, false)
	if err != nil {
		t.Fatalf("janitor.Run: %v", err)
	}
	if rep.StaleUploadsDeleted != 2 || rep.BytesReclaimed != 4000 {
		t.Fatalf("unexpected janitor report: %+v (want StaleUploadsDeleted=2 BytesReclaimed=4000)", rep)
	}
	for _, removed := range []string{staleMultipart, staleChunkPart} {
		if _, err := os.Stat(removed); !os.IsNotExist(err) {
			t.Fatalf("expected stale temp file %s removed, stat err=%v", removed, err)
		}
	}
	for _, kept := range []string{freshMultipart, freshChunkPart, nonMatchingTmp, nonMatchingPart, outsideTarget} {
		if _, err := os.Stat(kept); err != nil {
			t.Fatalf("expected %s preserved during live run, stat err=%v", kept, err)
		}
	}
	if _, err := os.Lstat(symlinkChunk); err != nil {
		t.Fatalf("expected chunk symlink preserved, lstat err=%v", err)
	}

	// 2. Startup SweepOrphanedMultipartSpills(0) purges remaining fresh multipart-* and chunk_*.part files.
	sweptCount, sweptBytes := janitor.SweepOrphanedMultipartSpills(0)
	if sweptCount != 2 || sweptBytes != 1600 {
		t.Fatalf("SweepOrphanedMultipartSpills(0) = (%d, %d), want (2, 1600)", sweptCount, sweptBytes)
	}
	for _, removed := range []string{freshMultipart, freshChunkPart} {
		if _, err := os.Stat(removed); !os.IsNotExist(err) {
			t.Fatalf("expected fresh temp file %s purged on startup sweep, stat err=%v", removed, err)
		}
	}
	for _, kept := range []string{nonMatchingTmp, nonMatchingPart, outsideTarget} {
		if _, err := os.Stat(kept); err != nil {
			t.Fatalf("expected unrelated file %s preserved on startup sweep, stat err=%v", kept, err)
		}
	}
	if _, err := os.Lstat(symlinkChunk); err != nil {
		t.Fatalf("expected chunk symlink skipped on startup sweep, lstat err=%v", err)
	}
}

type janitorRenewTestHook struct {
	failRenew       atomic.Bool
	hangRenew       atomic.Bool
	observedTimeout atomic.Int64
}

func (h *janitorRenewTestHook) DialHook(next redis.DialHook) redis.DialHook {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return next(ctx, network, addr)
	}
}

func (h *janitorRenewTestHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		name := strings.ToLower(cmd.Name())
		if name == "evalsha" || name == "eval" {
			args := cmd.Args()
			if len(args) >= 2 {
				arg1, _ := args[1].(string)
				if arg1 == janitorLeaseRenewScript.Hash() || strings.Contains(arg1, "PEXPIRE") {
					if dl, ok := ctx.Deadline(); ok {
						h.observedTimeout.Store(int64(time.Until(dl)))
					}
					if h.hangRenew.Load() {
						<-ctx.Done()
						cmd.SetErr(ctx.Err())
						return ctx.Err()
					}
					if h.failRenew.Load() {
						err := errors.New("simulated redis renewal failure")
						cmd.SetErr(err)
						return err
					}
				}
			}
		}
		return next(ctx, cmd)
	}
}

func (h *janitorRenewTestHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		return next(ctx, cmds)
	}
}

type blockingListJanitorBackend struct {
	storage.Backend
	enteredCh chan struct{}
	cancelAt  atomic.Int64
	causeMu   sync.Mutex
	cause     error
}

func (b *blockingListJanitorBackend) List(ctx context.Context, prefix string, fn func(storage.ObjectInfo) error) error {
	select {
	case b.enteredCh <- struct{}{}:
	default:
	}
	<-ctx.Done()
	b.cancelAt.Store(time.Now().UnixNano())
	b.causeMu.Lock()
	b.cause = context.Cause(ctx)
	b.causeMu.Unlock()
	return ctx.Err()
}

func TestJanitorService_PreExpiryLeaseCancellationOnRenewalFailure(t *testing.T) {
	const leaseTTL = 360 * time.Millisecond

	cases := []struct {
		name      string
		hangRenew bool
	}{
		{name: "fast_renewal_error", hangRenew: false},
		{name: "hanging_renewal_rpc_clamped", hangRenew: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mr := miniredis.RunT(t)
			rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
			t.Cleanup(func() { _ = rdb.Close() })

			hook := &janitorRenewTestHook{}
			rdb.AddHook(hook)

			local, err := storage.NewLocalBackend(t.TempDir())
			if err != nil {
				t.Fatalf("NewLocalBackend: %v", err)
			}
			defer local.Close()

			blk := &blockingListJanitorBackend{
				Backend:   local,
				enteredCh: make(chan struct{}, 1),
			}
			store := newMemJanitorFileStore()
			janitor := NewJanitorServiceWithStores(blk, store, nil, nil, nil, func() int { return 0 }, 24*time.Hour)
			janitor.SetRedisClient(rdb)
			janitor.SetLeaseTTL(leaseTTL)

			if tc.hangRenew {
				hook.hangRenew.Store(true)
			} else {
				hook.failRenew.Store(true)
			}

			start := time.Now()
			errCh := make(chan error, 1)
			go func() {
				_, runErr := janitor.Run(context.Background(), false)
				errCh <- runErr
			}()

			select {
			case <-blk.enteredCh:
			case <-time.After(2 * time.Second):
				t.Fatalf("timed out waiting for JanitorService.Run to enter List")
			}

			select {
			case runErr := <-errCh:
				if !errors.Is(runErr, ErrJanitorLeaseLost) {
					t.Fatalf("JanitorService.Run = %v, want ErrJanitorLeaseLost", runErr)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("JanitorService.Run did not cancel before lease expiry")
			}

			cancelNano := blk.cancelAt.Load()
			if cancelNano == 0 {
				t.Fatalf("expected blocking List context to be canceled")
			}
			cancelElapsed := time.Unix(0, cancelNano).Sub(start)
			if cancelElapsed >= leaseTTL {
				t.Fatalf("expected strict pre-expiry cancellation (< %v), got %v", leaseTTL, cancelElapsed)
			}
			blk.causeMu.Lock()
			gotCause := blk.cause
			blk.causeMu.Unlock()
			if !errors.Is(gotCause, ErrJanitorLeaseLost) {
				t.Fatalf("context.Cause(runCtx) = %v, want ErrJanitorLeaseLost", gotCause)
			}
			if tc.hangRenew {
				obs := time.Duration(hook.observedTimeout.Load())
				if obs <= 0 || obs >= leaseTTL {
					t.Fatalf("expected renewal RPC timeout clamped below leaseTTL (%v), got %v", leaseTTL, obs)
				}
			}
		})
	}
}

func TestJanitorService_SweepsLocalBackendStaleTempFiles(t *testing.T) {
	ctx := context.Background()
	baseDir := t.TempDir()
	local, err := storage.NewLocalBackend(baseDir)
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	defer local.Close()

	// Seed active objects so users/ and thumbs/ directories exist.
	if err := local.Put(ctx, "users/1/live.enc", bytes.NewReader([]byte("live-file")), 9); err != nil {
		t.Fatalf("Put live user object: %v", err)
	}
	if err := local.Put(ctx, "thumbs/1/live.jpg", bytes.NewReader([]byte("live-thumb")), 10); err != nil {
		t.Fatalf("Put live thumb object: %v", err)
	}

	staleUserTmp := filepath.Join(baseDir, "users", "1", ".tmp-crashed-user")
	staleThumbTmp := filepath.Join(baseDir, "thumbs", "1", ".tmp-crashed-thumb")
	freshUserTmp := filepath.Join(baseDir, "users", "1", ".tmp-active-upload")
	if err := os.WriteFile(staleUserTmp, bytes.Repeat([]byte("U"), 1200), 0o600); err != nil {
		t.Fatalf("write staleUserTmp: %v", err)
	}
	if err := os.WriteFile(staleThumbTmp, bytes.Repeat([]byte("T"), 800), 0o600); err != nil {
		t.Fatalf("write staleThumbTmp: %v", err)
	}
	if err := os.WriteFile(freshUserTmp, bytes.Repeat([]byte("F"), 500), 0o600); err != nil {
		t.Fatalf("write freshUserTmp: %v", err)
	}
	oldMod := time.Now().Add(-30 * time.Hour)
	_ = os.Chtimes(staleUserTmp, oldMod, oldMod)
	_ = os.Chtimes(staleThumbTmp, oldMod, oldMod)

	janitor := NewJanitorServiceWithStores(local, nil, nil, nil, nil, func() int { return 0 }, 24*time.Hour)

	// Dry run must NOT remove stale .tmp-* files.
	dryRep, err := janitor.Run(ctx, true)
	if err != nil {
		t.Fatalf("Run(dryRun=true): %v", err)
	}
	if dryRep.StaleUploadsDeleted != 0 || dryRep.BytesReclaimed != 0 {
		t.Fatalf("dry-run unexpectedly swept local .tmp-* files: %+v", dryRep)
	}
	if _, err := os.Stat(staleUserTmp); err != nil {
		t.Fatalf("dry-run removed staleUserTmp: %v", err)
	}

	// Live run sweeps stale (>24h) .tmp-* files under users/ and thumbs/ and preserves fresh & live objects.
	liveRep, err := janitor.Run(ctx, false)
	if err != nil {
		t.Fatalf("Run(dryRun=false): %v", err)
	}
	if liveRep.StaleUploadsDeleted != 2 || liveRep.BytesReclaimed != 2000 {
		t.Fatalf("unexpected live report: %+v (want StaleUploadsDeleted=2 BytesReclaimed=2000)", liveRep)
	}
	if _, err := os.Stat(staleUserTmp); !os.IsNotExist(err) {
		t.Fatalf("expected staleUserTmp removed, stat err=%v", err)
	}
	if _, err := os.Stat(staleThumbTmp); !os.IsNotExist(err) {
		t.Fatalf("expected staleThumbTmp removed, stat err=%v", err)
	}
	if _, err := os.Stat(freshUserTmp); err != nil {
		t.Fatalf("expected freshUserTmp preserved, stat err=%v", err)
	}
	assertObjectExists(t, local, "users/1/live.enc", true)
	assertObjectExists(t, local, "thumbs/1/live.jpg", true)
}

type cancelTrackingChunkFinder struct {
	calls atomic.Int64
}

func (f *cancelTrackingChunkFinder) FindExistingReferencedKeys(ctx context.Context, candidateKeys []string) (map[string]struct{}, error) {
	f.calls.Add(1)
	return map[string]struct{}{}, nil
}

type cancelOnDeleteBackend struct {
	storage.Backend
	cancel    context.CancelFunc
	statCalls atomic.Int64
}

func (b *cancelOnDeleteBackend) Delete(ctx context.Context, key string) error {
	if b.cancel != nil {
		b.cancel()
	}
	return context.Canceled
}

func (b *cancelOnDeleteBackend) DeleteBatch(ctx context.Context, keys []string) (int, error) {
	if b.cancel != nil {
		b.cancel()
	}
	return 0, context.Canceled
}

func (b *cancelOnDeleteBackend) Stat(ctx context.Context, key string) (int64, error) {
	b.statCalls.Add(1)
	return b.Backend.Stat(ctx, key)
}

func TestJanitorService_FlushOrphanBatchFastExitsOnCanceledContext(t *testing.T) {
	local, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	defer local.Close()

	candidates := []storage.ObjectInfo{
		{Key: "users/1/orphan-a.enc", Size: 100},
		{Key: "users/1/orphan-b.enc", Size: 200},
	}

	// 1. Pre-canceled context exits immediately without querying DB or storage.
	canceledCtx, cancel1 := context.WithCancel(context.Background())
	cancel1()
	finder1 := &cancelTrackingChunkFinder{}
	backend1 := &cancelOnDeleteBackend{Backend: local}
	janitor1 := NewJanitorServiceWithStores(backend1, nil, nil, nil, nil, func() int { return 0 }, 24*time.Hour)
	rep1 := &JanitorReport{}
	if err := janitor1.flushOrphanBatch(canceledCtx, finder1, candidates, false, rep1); !errors.Is(err, context.Canceled) {
		t.Fatalf("flushOrphanBatch(pre-canceled) = %v, want context.Canceled", err)
	}
	if finder1.calls.Load() != 0 || backend1.statCalls.Load() != 0 {
		t.Fatalf("expected 0 DB/Stat calls on pre-canceled context, got finder=%d stat=%d", finder1.calls.Load(), backend1.statCalls.Load())
	}

	// 2. Context canceled during DeleteBatch fast-exits immediately with context.Canceled and ZERO fallback Stat calls.
	runCtx, cancel2 := context.WithCancel(context.Background())
	finder2 := &cancelTrackingChunkFinder{}
	backend2 := &cancelOnDeleteBackend{Backend: local, cancel: cancel2}
	janitor2 := NewJanitorServiceWithStores(backend2, nil, nil, nil, nil, func() int { return 0 }, 24*time.Hour)
	rep2 := &JanitorReport{}
	if err := janitor2.flushOrphanBatch(runCtx, finder2, candidates, false, rep2); !errors.Is(err, context.Canceled) {
		t.Fatalf("flushOrphanBatch(canceled in DeleteBatch) = %v, want context.Canceled", err)
	}
	if got := backend2.statCalls.Load(); got != 0 {
		t.Fatalf("expected 0 fallback Stat calls after context cancellation in DeleteBatch, got %d", got)
	}
}


