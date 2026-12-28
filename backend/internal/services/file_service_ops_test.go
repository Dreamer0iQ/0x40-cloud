package services

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

func TestCopyFiles_AADSafelyReEncryptsAndCollisionNaming(t *testing.T) {
	ctx := context.Background()
	svc, backend, kr, _, _, qp := newTestFileServiceWithVersioning(t, 5)

	// Upload a multi-chunk file (200 KiB > 3 x 64 KiB AES-GCM chunks) under KEK 0.
	payload := make([]byte, 200*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	orig, err := svc.StoreFromReader(ctx, 1, "report.txt", "/Docs/", "", int64(len(payload)), "text/plain", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("StoreFromReader(orig): %v", err)
	}

	// Rotate KEK to KEK 1 so CopyFiles also proves cross-epoch KEK re-encryption!
	kek1, err := crypto.GenerateRandomKEK()
	if err != nil {
		t.Fatalf("GenerateRandomKEK: %v", err)
	}
	if err := kr.Add(1, kek1, true); err != nil {
		t.Fatalf("kr.Add(1): %v", err)
	}

	// 1. Copy into same folder -> "report (copy).txt" with fresh ObjectKey & cryptographically valid AAD.
	copied1, err := svc.CopyFiles(ctx, 1, []string{orig.ID.String()}, "/Docs/")
	if err != nil {
		t.Fatalf("CopyFiles(same folder #1): %v", err)
	}
	if len(copied1) != 1 {
		t.Fatalf("expected 1 copied file, got %d", len(copied1))
	}
	c1 := copied1[0]
	if c1.OriginalName != "report (copy).txt" {
		t.Fatalf("expected collision-safe name 'report (copy).txt', got %q", c1.OriginalName)
	}
	if c1.VirtualPath != "/Docs/" {
		t.Fatalf("expected VirtualPath '/Docs/', got %q", c1.VirtualPath)
	}
	if c1.ID == orig.ID || c1.ObjectKey == orig.ObjectKey {
		t.Fatalf("copy must have distinct ID and ObjectKey (orig=%s/%s copy=%s/%s)", orig.ID, orig.ObjectKey, c1.ID, c1.ObjectKey)
	}
	if c1.SHA256 != orig.SHA256 || c1.Size != orig.Size {
		t.Fatalf("copy metadata mismatch: sha=%q/%q size=%d/%d", c1.SHA256, orig.SHA256, c1.Size, orig.Size)
	}

	// Decrypt the copied file via StreamFile -> must match original plaintext byte-for-byte.
	var decBuf bytes.Buffer
	if err := svc.StreamFile(ctx, &c1, nil, &decBuf); err != nil {
		t.Fatalf("StreamFile(copy): %v", err)
	}
	if !bytes.Equal(decBuf.Bytes(), payload) {
		t.Fatalf("decrypted copy payload mismatch")
	}

	// Prove AAD is bound strictly to c1.ObjectKey (attempting to decrypt c1's ciphertext using orig.ObjectKey MUST fail!).
	rc, _, err := backend.Get(ctx, c1.ObjectKey)
	if err != nil {
		t.Fatalf("backend.Get(c1): %v", err)
	}
	var wrongAADOut bytes.Buffer
	decErr := crypto.DecryptStreamWithKeyRing(kr, orig.ObjectKey, rc, &wrongAADOut)
	_ = rc.Close()
	if !errors.Is(decErr, crypto.ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed when decrypting copy ciphertext with source ObjectKey AAD, got %v", decErr)
	}

	// 2. Copy into same folder again -> "report (copy 2).txt".
	copied2, err := svc.CopyFiles(ctx, 1, []string{orig.ID.String()}, "/Docs/")
	if err != nil || len(copied2) != 1 {
		t.Fatalf("CopyFiles(same folder #2): files=%d err=%v", len(copied2), err)
	}
	if copied2[0].OriginalName != "report (copy 2).txt" {
		t.Fatalf("expected 'report (copy 2).txt', got %q", copied2[0].OriginalName)
	}

	// 3. Copy into empty target folder -> keeps original name "report.txt".
	copiedArchive, err := svc.CopyFiles(ctx, 1, []string{orig.ID.String()}, "/Archive")
	if err != nil || len(copiedArchive) != 1 {
		t.Fatalf("CopyFiles(/Archive): files=%d err=%v", len(copiedArchive), err)
	}
	if copiedArchive[0].OriginalName != "report.txt" || copiedArchive[0].VirtualPath != "/Archive/" {
		t.Fatalf("expected '/Archive/report.txt', got path=%q name=%q", copiedArchive[0].VirtualPath, copiedArchive[0].OriginalName)
	}

	// 4. Dotfile collision naming: ".env" -> ".env (copy)".
	dotfile, err := svc.StoreFromReader(ctx, 1, ".env", "/Docs/", "", 4, "text/plain", bytes.NewReader([]byte("A=1\n")))
	if err != nil {
		t.Fatalf("StoreFromReader(.env): %v", err)
	}
	copiedDot, err := svc.CopyFiles(ctx, 1, []string{dotfile.ID.String()}, "/Docs/")
	if err != nil || len(copiedDot) != 1 || copiedDot[0].OriginalName != ".env (copy)" {
		t.Fatalf("expected '.env (copy)', got %+v err=%v", copiedDot, err)
	}

	// 5. Quota enforcement: copying beyond user storage limit must fail with ErrQuotaExceeded.
	qp.userLimit = int64(len(payload))*4 + 100 // 4 copies exist (~800 KiB), 5th copy exceeds limit
	if _, err := svc.CopyFiles(ctx, 1, []string{orig.ID.String()}, "/Overflow/"); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded, got %v", err)
	}
	qp.userLimit = 0

	// 6. E2EE files cannot be copied server-side (objectKey is bound in offline PQ AAD).
	_, pub, err := crypto.GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	e2eeFile, err := svc.StorePQFromReader(ctx, 1, "secret.bin", "/Docs/", "", 12, "application/octet-stream", bytes.NewReader([]byte("top-secret!!")), pub)
	if err != nil {
		t.Fatalf("StorePQFromReader: %v", err)
	}
	if _, err := svc.CopyFiles(ctx, 1, []string{e2eeFile.ID.String()}, "/Archive/"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput when copying E2EE file, got %v", err)
	}
}

func TestUpdateTextContent_VersioningAndSizeCap(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _, _, _ := newTestFileServiceWithVersioning(t, 5)

	orig, err := svc.StoreFromReader(ctx, 1, "notes.md", "/Notes/", "", 10, "text/markdown", bytes.NewReader([]byte("# v1 hello")))
	if err != nil {
		t.Fatalf("StoreFromReader: %v", err)
	}
	origKey := orig.ObjectKey
	origSHA := orig.SHA256

	// Update text content -> snapshots v1 into file_versions and updates metadata in-place.
	newBody := []byte("# v2 updated markdown content with more text")
	updated, err := svc.UpdateTextContent(ctx, 1, orig.ID, newBody)
	if err != nil {
		t.Fatalf("UpdateTextContent: %v", err)
	}
	if updated.ID != orig.ID {
		t.Fatalf("expected UpdateTextContent to preserve File.ID")
	}
	if updated.ObjectKey == origKey {
		t.Fatalf("expected fresh immutable ObjectKey after text edit")
	}
	if updated.Size != int64(len(newBody)) || updated.SHA256 == origSHA || updated.EncryptedSize <= updated.Size {
		t.Fatalf("unexpected updated metadata: size=%d encSize=%d sha=%q", updated.Size, updated.EncryptedSize, updated.SHA256)
	}

	// Verify current file decrypts to newBody.
	var curBuf bytes.Buffer
	if err := svc.StreamFile(ctx, updated, nil, &curBuf); err != nil {
		t.Fatalf("StreamFile(updated): %v", err)
	}
	if !bytes.Equal(curBuf.Bytes(), newBody) {
		t.Fatalf("current content mismatch: got %q, want %q", curBuf.String(), string(newBody))
	}

	// Verify previous version v1 was snapshotted and decrypts to "# v1 hello".
	_, versions, err := svc.ListFileVersions(orig.ID, 1)
	if err != nil || len(versions) != 1 || versions[0].ObjectKey != origKey {
		t.Fatalf("expected 1 CoW version pointing at origKey=%q, got len=%d err=%v", origKey, len(versions), err)
	}
	var v1Buf bytes.Buffer
	if err := svc.StreamFileVersion(ctx, &versions[0], &v1Buf); err != nil {
		t.Fatalf("StreamFileVersion(v1): %v", err)
	}
	if v1Buf.String() != "# v1 hello" {
		t.Fatalf("v1 snapshot content mismatch: got %q", v1Buf.String())
	}

	// Reject payloads exceeding 10 MiB cap.
	oversized := make([]byte, MaxTextEditSize+1)
	if _, err := svc.UpdateTextContent(ctx, 1, orig.ID, oversized); !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("expected ErrFileTooLarge for >10 MiB text save, got %v", err)
	}

	// Reject editing offline E2EE files.
	_, pub, _ := crypto.GenerateHybridKeypair()
	e2ee, err := svc.StorePQFromReader(ctx, 1, "vault.txt", "/", "", 4, "text/plain", bytes.NewReader([]byte("pq!!")), pub)
	if err != nil {
		t.Fatalf("StorePQFromReader: %v", err)
	}
	if _, err := svc.UpdateTextContent(ctx, 1, e2ee.ID, []byte("edit")); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for E2EE text edit, got %v", err)
	}
}

func TestFindDuplicates_GroupsAndWastedBytes(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _, _, _ := newTestFileServiceWithVersioning(t, 0)

	dupA := bytes.Repeat([]byte("A"), 100)
	dupB := bytes.Repeat([]byte("B"), 500)
	unique := bytes.Repeat([]byte("U"), 250)

	// 3 copies of dupA (wasted = 200 bytes)
	if _, err := svc.StoreFromReader(ctx, 1, "a1.txt", "/", "", 100, "text/plain", bytes.NewReader(dupA)); err != nil {
		t.Fatalf("store a1: %v", err)
	}
	if _, err := svc.StoreFromReader(ctx, 1, "a2.txt", "/Dir1/", "", 100, "text/plain", bytes.NewReader(dupA)); err != nil {
		t.Fatalf("store a2: %v", err)
	}
	if _, err := svc.StoreFromReader(ctx, 1, "a3.txt", "/Dir2/", "", 100, "text/plain", bytes.NewReader(dupA)); err != nil {
		t.Fatalf("store a3: %v", err)
	}

	// 2 copies of dupB (wasted = 500 bytes) + 1 soft-deleted copy (must be excluded!)
	if _, err := svc.StoreFromReader(ctx, 1, "b1.bin", "/", "", 500, "application/octet-stream", bytes.NewReader(dupB)); err != nil {
		t.Fatalf("store b1: %v", err)
	}
	if _, err := svc.StoreFromReader(ctx, 1, "b2.bin", "/Backup/", "", 500, "application/octet-stream", bytes.NewReader(dupB)); err != nil {
		t.Fatalf("store b2: %v", err)
	}
	b3, err := svc.StoreFromReader(ctx, 1, "b3.bin", "/TrashMe/", "", 500, "application/octet-stream", bytes.NewReader(dupB))
	if err != nil {
		t.Fatalf("store b3: %v", err)
	}
	if err := svc.DeleteFile(b3.ID, 1); err != nil {
		t.Fatalf("DeleteFile(b3): %v", err)
	}

	// 1 unique file + 1 folder + 1 duplicate belonging to another user (user 2)
	if _, err := svc.StoreFromReader(ctx, 1, "unique.txt", "/", "", 250, "text/plain", bytes.NewReader(unique)); err != nil {
		t.Fatalf("store unique: %v", err)
	}
	if _, err := svc.CreateFolder(1, "/", "EmptyFolder"); err != nil {
		t.Fatalf("CreateFolder: %v", err)
	}
	if _, err := svc.StoreFromReader(ctx, 2, "other-user.txt", "/", "", 250, "text/plain", bytes.NewReader(unique)); err != nil {
		t.Fatalf("store user2: %v", err)
	}

	res, err := svc.FindDuplicates(1)
	if err != nil {
		t.Fatalf("FindDuplicates: %v", err)
	}
	if res.TotalGroups != 2 {
		t.Fatalf("expected TotalGroups=2, got %d (%+v)", res.TotalGroups, res)
	}
	if res.TotalWastedBytes != 700 {
		t.Fatalf("expected TotalWastedBytes=700, got %d", res.TotalWastedBytes)
	}
	// Groups sorted by WastedBytes DESC: dupB (500 wasted, count=2) first, dupA (200 wasted, count=3) second.
	if res.Groups[0].Count != 2 || res.Groups[0].WastedBytes != 500 || res.Groups[0].Size != 500 {
		t.Fatalf("unexpected group[0]: %+v", res.Groups[0])
	}
	if res.Groups[1].Count != 3 || res.Groups[1].WastedBytes != 200 || res.Groups[1].Size != 100 {
		t.Fatalf("unexpected group[1]: %+v", res.Groups[1])
	}
}

func TestRegularFileVsFolderMutualExclusion(t *testing.T) {
	ctx := context.Background()
	db := openAdminTestDB(t)
	userRepo := repositories.NewUserRepository(db)
	user := &models.User{
		Username: "alice_excl",
		Email:    "alice_excl@example.com",
		Password: "hashed-password",
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := userRepo.Create(user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	fileRepo := repositories.NewFileRepository(db)
	starRepo := repositories.NewStarredFileRepository(db)
	starFolderRepo := repositories.NewStarredFolderRepository(db)
	dropBoxRepo := repositories.NewDropBoxRepository(db)

	localBackend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	kek, err := crypto.GenerateRandomKEK()
	if err != nil {
		t.Fatalf("GenerateRandomKEK: %v", err)
	}
	quota := &mockVersionQuotaProvider{
		userLimit:     100 << 20,
		maxUploadSize: 50 << 20,
		maxVersions:   5,
	}
	svc, err := NewFileService(fileRepo, starRepo, starFolderRepo, localBackend, kek, quota, nil)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}
	dropSvc := NewDropBoxService(dropBoxRepo, svc, quota, "test-dropbox-secret")

	// 1. Regular file at ("/", "docs") blocks creating/placing folders or child files under "/docs/".
	if _, err := svc.StoreFromReader(ctx, 1, "docs", "/", "", 4, "text/plain", bytes.NewReader([]byte("file"))); err != nil {
		t.Fatalf("StoreFromReader(docs): %v", err)
	}
	other, err := svc.StoreFromReader(ctx, 1, "note.txt", "/inbox/", "", 4, "text/plain", bytes.NewReader([]byte("note")))
	if err != nil {
		t.Fatalf("StoreFromReader(other): %v", err)
	}

	if _, err := svc.CreateFolder(1, "/", "docs"); !errors.Is(err, ErrPathConflict) {
		t.Fatalf("CreateFolder(/, docs) = %v, want ErrPathConflict", err)
	}
	if _, err := svc.StoreFromReader(ctx, 1, "child.txt", "/docs/", "", 5, "text/plain", bytes.NewReader([]byte("child"))); !errors.Is(err, ErrPathConflict) {
		t.Fatalf("StoreFromReader(/docs/, child.txt) = %v, want ErrPathConflict", err)
	}
	if _, err := svc.MoveFile(other.ID, 1, "/docs/"); !errors.Is(err, ErrPathConflict) {
		t.Fatalf("MoveFile(/docs/) = %v, want ErrPathConflict", err)
	}
	if err := svc.AtomicMoveRenameFile(1, other.ID, "/docs/", "moved.txt", (*uuid.UUID)(nil)); !errors.Is(err, ErrPathConflict) {
		t.Fatalf("AtomicMoveRenameFile(/docs/) = %v, want ErrPathConflict", err)
	}
	if _, err := svc.CopyFiles(ctx, 1, []string{other.ID.String()}, "/docs/"); !errors.Is(err, ErrPathConflict) {
		t.Fatalf("CopyFiles(/docs/) = %v, want ErrPathConflict", err)
	}
	if _, err := dropSvc.CreateDropBox(1, models.CreateDropBoxRequest{
		Title:      "Conflict DropBox",
		FolderPath: "/docs/",
	}); !errors.Is(err, ErrPathConflict) {
		t.Fatalf("CreateDropBox(/docs/) = %v, want ErrPathConflict", err)
	}

	// 2. Implicit folder via ("/project/", "readme.md") blocks regular file creation at ("/", "project").
	if _, err := svc.StoreFromReader(ctx, 1, "readme.md", "/project/", "", 6, "text/markdown", bytes.NewReader([]byte("# Proj"))); err != nil {
		t.Fatalf("StoreFromReader(/project/readme.md): %v", err)
	}
	if _, err := svc.StoreFromReader(ctx, 1, "project", "/", "", 4, "text/plain", bytes.NewReader([]byte("conf"))); !errors.Is(err, ErrPathConflict) {
		t.Fatalf("StoreFromReader(/, project) = %v, want ErrPathConflict", err)
	}
	rootOther, err := svc.StoreFromReader(ctx, 1, "root-other.txt", "/", "", 4, "text/plain", bytes.NewReader([]byte("abcd")))
	if err != nil {
		t.Fatalf("StoreFromReader(rootOther): %v", err)
	}
	if _, err := svc.RenameFile(rootOther.ID, 1, "project"); !errors.Is(err, ErrPathConflict) {
		t.Fatalf("RenameFile(rootOther -> project) = %v, want ErrPathConflict", err)
	}
	projSub, err := svc.StoreFromReader(ctx, 1, "project", "/sub/", "", 4, "text/plain", bytes.NewReader([]byte("subf")))
	if err != nil {
		t.Fatalf("StoreFromReader(/sub/project): %v", err)
	}
	if _, err := svc.MoveFile(projSub.ID, 1, "/"); !errors.Is(err, ErrPathConflict) {
		t.Fatalf("MoveFile(/sub/project -> /) = %v, want ErrPathConflict", err)
	}
	if err := svc.AtomicMoveRenameFile(1, other.ID, "/", "project", (*uuid.UUID)(nil)); !errors.Is(err, ErrPathConflict) {
		t.Fatalf("AtomicMoveRenameFile(/, project) = %v, want ErrPathConflict", err)
	}
	copiedProj, copyErr := svc.CopyFiles(ctx, 1, []string{projSub.ID.String()}, "/")
	if copyErr != nil || len(copiedProj) != 1 || copiedProj[0].OriginalName != "project (copy)" {
		t.Fatalf("CopyFiles(/sub/project -> /) = (%+v, %v), want disambiguated 'project (copy)' without shadowing folder", copiedProj, copyErr)
	}

	// 3. Verify replaceActiveFilesAndCreate never bypasses AcquireUserNamespaceLockTx + validateRegularFilePath
	//    even when len(existingFiles) == 0 (WebDAV PUT new-file path).
	if _, err := svc.CreateFolder(1, "/", "fastpath_dir"); err != nil {
		t.Fatalf("CreateFolder(fastpath_dir): %v", err)
	}
	badOverFolder := &models.File{
		ID:             uuid.New(),
		UserID:         1,
		Filename:       "fastpath.txt",
		OriginalName:   "fastpath_dir",
		ObjectKey:      "users/1/fastpath.enc",
		StorageBackend: localBackend.Name(),
		VirtualPath:    "/",
		MimeType:       "text/plain",
		Size:           4,
	}
	if err := svc.replaceActiveFilesAndCreate(ctx, fileRepo, 1, nil, badOverFolder); !errors.Is(err, ErrPathConflict) {
		t.Fatalf("replaceActiveFilesAndCreate(len=0 over folder) = %v, want ErrPathConflict", err)
	}

	if _, err := svc.StoreFromReader(ctx, 1, "fast_anc", "/", "", 4, "text/plain", bytes.NewReader([]byte("base"))); err != nil {
		t.Fatalf("StoreFromReader(fast_anc): %v", err)
	}
	badUnderAnc := &models.File{
		ID:             uuid.New(),
		UserID:         1,
		Filename:       "child.txt",
		OriginalName:   "child.txt",
		ObjectKey:      "users/1/child.enc",
		StorageBackend: localBackend.Name(),
		VirtualPath:    "/fast_anc/",
		MimeType:       "text/plain",
		Size:           4,
	}
	if err := svc.replaceActiveFilesAndCreate(ctx, fileRepo, 1, nil, badUnderAnc); !errors.Is(err, ErrPathConflict) {
		t.Fatalf("replaceActiveFilesAndCreate(len=0 under file ancestor) = %v, want ErrPathConflict", err)
	}
}

func TestTrashFolderRecursiveRestoreConflictRollbackAndPermanentDelete(t *testing.T) {
	ctx := context.Background()
	db := openAdminTestDB(t)
	userRepo := repositories.NewUserRepository(db)
	user := &models.User{
		Username: "trash_tester",
		Email:    "trash_tester@example.com",
		Password: "hashed-password",
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := userRepo.Create(user); err != nil {
		t.Fatalf("create user: %v", err)
	}

	fileRepo := repositories.NewFileRepository(db)
	starRepo := repositories.NewStarredFileRepository(db)
	starFolderRepo := repositories.NewStarredFolderRepository(db)
	localBackend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	kek, err := crypto.GenerateRandomKEK()
	if err != nil {
		t.Fatalf("GenerateRandomKEK: %v", err)
	}
	quota := &mockVersionQuotaProvider{userLimit: 100 << 20, maxUploadSize: 50 << 20, maxVersions: 5}
	svc, err := NewFileService(fileRepo, starRepo, starFolderRepo, localBackend, kek, quota, nil)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}

	// 1. Seed /Docs, /Docs/Sub, /Docs/b.txt, /Docs/Sub/a.txt and soft-delete /Docs.
	docsFolder, err := svc.CreateFolder(user.ID, "/", "Docs")
	if err != nil {
		t.Fatalf("CreateFolder(Docs): %v", err)
	}
	subFolder, err := svc.CreateFolder(user.ID, "/Docs/", "Sub")
	if err != nil {
		t.Fatalf("CreateFolder(Sub): %v", err)
	}
	fileB, err := svc.StoreFromReader(ctx, user.ID, "b.txt", "/Docs/", "", 5, "text/plain", bytes.NewReader([]byte("bbbb!")))
	if err != nil {
		t.Fatalf("StoreFromReader(b.txt): %v", err)
	}
	fileA, err := svc.StoreFromReader(ctx, user.ID, "a.txt", "/Docs/Sub/", "", 5, "text/plain", bytes.NewReader([]byte("aaaa!")))
	if err != nil {
		t.Fatalf("StoreFromReader(a.txt): %v", err)
	}
	if err := svc.DeleteFolder("/Docs", user.ID); err != nil {
		t.Fatalf("DeleteFolder(/Docs): %v", err)
	}

	// 2. RestoreFile on the folder marker recursively restores folder, subfolder, and all descendant files.
	if err := svc.RestoreFile(docsFolder.ID, user.ID); err != nil {
		t.Fatalf("RestoreFile(Docs): %v", err)
	}
	for _, id := range []uuid.UUID{docsFolder.ID, subFolder.ID, fileB.ID, fileA.ID} {
		f, findErr := fileRepo.FindByID(id)
		if findErr != nil || f == nil {
			t.Fatalf("expected restored item %s to be active, err=%v", id, findErr)
		}
	}

	// 3. Soft-delete /Docs again and place a conflicting active regular file at ("/", "Docs").
	//    Restore MUST return ErrPathConflict and atomically roll back (nothing restored).
	if err := svc.DeleteFolder("/Docs", user.ID); err != nil {
		t.Fatalf("DeleteFolder(/Docs #2): %v", err)
	}
	conflictFile, err := svc.StoreFromReader(ctx, user.ID, "Docs", "/", "", 4, "text/plain", bytes.NewReader([]byte("conf")))
	if err != nil {
		t.Fatalf("StoreFromReader(conflict): %v", err)
	}
	if err := svc.RestoreFile(docsFolder.ID, user.ID); !errors.Is(err, ErrPathConflict) {
		t.Fatalf("RestoreFile(Docs with conflict) = %v, want ErrPathConflict", err)
	}
	deletedNow, err := svc.GetDeletedFiles(user.ID)
	if err != nil || len(deletedNow) != 4 {
		t.Fatalf("expected all 4 trashed items to remain deleted after rollback, got len=%d err=%v", len(deletedNow), err)
	}

	// Remove conflict, test BatchAction("restore", [docsFolder.ID]) then BatchAction("permanent_delete", ...).
	if err := svc.DeleteFilePermanently(ctx, conflictFile.ID, user.ID); err != nil {
		t.Fatalf("DeleteFilePermanently(conflictFile): %v", err)
	}
	affectedRestore, err := svc.BatchAction(ctx, user.ID, "restore", []uuid.UUID{docsFolder.ID}, "")
	if err != nil || affectedRestore != 4 {
		t.Fatalf("BatchAction(restore folder) = (%d, %v), want (4, nil)", affectedRestore, err)
	}

	// Soft-delete /Docs and test DeleteFilePermanently(docsFolder.ID): removes DB rows AND physical objects.
	if err := svc.DeleteFolder("/Docs", user.ID); err != nil {
		t.Fatalf("DeleteFolder(/Docs #3): %v", err)
	}
	if err := svc.DeleteFilePermanently(ctx, docsFolder.ID, user.ID); err != nil {
		t.Fatalf("DeleteFilePermanently(Docs folder): %v", err)
	}
	for _, id := range []uuid.UUID{docsFolder.ID, subFolder.ID, fileB.ID, fileA.ID} {
		if _, err := fileRepo.FindByIDUnscoped(id); !errors.Is(err, gorm.ErrRecordNotFound) {
			t.Fatalf("expected permanently deleted item %s gone from DB, got err=%v", id, err)
		}
	}
	if _, err := localBackend.Stat(ctx, fileB.ObjectKey); err == nil {
		t.Fatalf("expected physical object %s deleted after recursive permanent delete", fileB.ObjectKey)
	}
	if _, err := localBackend.Stat(ctx, fileA.ObjectKey); err == nil {
		t.Fatalf("expected physical object %s deleted after recursive permanent delete", fileA.ObjectKey)
	}

	// 4. Test BatchAction("permanent_delete", [folderID]) cleans children + physical objects too.
	f2, err := svc.CreateFolder(user.ID, "/", "BatchDel")
	if err != nil {
		t.Fatalf("CreateFolder(BatchDel): %v", err)
	}
	child2, err := svc.StoreFromReader(ctx, user.ID, "x.txt", "/BatchDel/", "", 3, "text/plain", bytes.NewReader([]byte("xyz")))
	if err != nil {
		t.Fatalf("StoreFromReader(x.txt): %v", err)
	}
	if err := svc.DeleteFolder("/BatchDel", user.ID); err != nil {
		t.Fatalf("DeleteFolder(BatchDel): %v", err)
	}
	affDel, err := svc.BatchAction(ctx, user.ID, "permanent_delete", []uuid.UUID{f2.ID}, "")
	if err != nil || affDel != 2 {
		t.Fatalf("BatchAction(permanent_delete folder) = (%d, %v), want (2, nil)", affDel, err)
	}
	if _, err := localBackend.Stat(ctx, child2.ObjectKey); err == nil {
		t.Fatalf("expected physical object %s deleted after batch permanent_delete", child2.ObjectKey)
	}
}
