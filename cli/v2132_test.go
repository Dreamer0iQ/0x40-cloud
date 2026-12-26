package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestV2132_RescueDisambiguatesLegacyMaliciousUsernamesAndVerifyOnly(t *testing.T) {
	fixedNow := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	pub, priv, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatal(err)
	}
	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}

	srcDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(srcDir, "_0x40"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeObj := func(objectKey string, plain []byte) string {
		t.Helper()
		full := filepath.Join(srcDir, filepath.FromSlash(objectKey))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		_, sum, encErr := EncryptV2StreamForTest(kek, 1, objectKey, int64(len(plain)), bytes.NewReader(plain), &buf)
		if encErr != nil {
			t.Fatalf("EncryptV2StreamForTest(%s): %v", objectKey, encErr)
		}
		if err := os.WriteFile(full, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		return sum
	}

	adminPlain := []byte("real-admin-secret")
	adminV1Plain := []byte("real-admin-v1")
	caseSquatPlain := []byte("case-squatter-secret")
	verUserPlain := []byte("_versions-user-squat")
	slashPlain := []byte("slash-user")
	colonPlain := []byte("colon-user")
	conZeroPlain := []byte{}

	adminSHA := writeObj("u/1/secret.enc", adminPlain)
	adminV1SHA := writeObj("u/1/secret-v1.enc", adminV1Plain)
	caseSquatSHA := writeObj("u/2/secret.enc", caseSquatPlain)
	verUserSHA := writeObj("u/3/ver-squat.enc", verUserPlain)
	slashSHA := writeObj("u/4/slash.enc", slashPlain)
	colonSHA := writeObj("u/5/colon.enc", colonPlain)
	conSHA := writeObj("u/6/con0.enc", conZeroPlain)

	// Intentionally put squatter "Admin" with a LOWER UUIDv4 than "admin",
	// plus "_versions", "a/b", "a:b", and "CON" (0B file).
	manifest := &RescueManifest{
		Format:          RescueManifestFormat,
		GeneratedAt:     fixedNow,
		InstanceVersion: "2.13.1",
		StorageBackend:  "local",
		KEKs:            []RescueManifestKEK{{KEKID: 1, KeyB64: base64.StdEncoding.EncodeToString(kek)}},
		Users: []RescueManifestUser{
			{ID: 1, Username: "admin", Email: "admin@example.com"},
			{ID: 2, Username: "Admin", Email: "squat@example.com"},
			{ID: 3, Username: "_versions", Email: "ver@example.com"},
			{ID: 4, Username: "a/b", Email: "slash@example.com"},
			{ID: 5, Username: "a:b", Email: "colon@example.com"},
			{ID: 6, Username: "CON", Email: "con@example.com"},
		},
		Files: []RescueManifestFile{
			{ID: "00000000-0000-4000-8000-000000000001", UserID: 2, Username: "Admin", VirtualPath: "/Docs/", OriginalName: "secret.txt", ObjectKey: "u/2/secret.enc", SHA256: caseSquatSHA, Size: int64(len(caseSquatPlain)), UpdatedAt: fixedNow},
			{ID: "11111111-1111-4111-8111-111111111111", UserID: 1, Username: "admin", VirtualPath: "/Docs/", OriginalName: "secret.txt", ObjectKey: "u/1/secret.enc", SHA256: adminSHA, Size: int64(len(adminPlain)), UpdatedAt: fixedNow},
			{ID: "22222222-2222-4222-8222-222222222222", UserID: 3, Username: "_versions", VirtualPath: "/admin/Docs/", OriginalName: "secret.txt.v1", ObjectKey: "u/3/ver-squat.enc", SHA256: verUserSHA, Size: int64(len(verUserPlain)), UpdatedAt: fixedNow},
			{ID: "33333333-3333-4333-8333-333333333333", UserID: 4, Username: "a/b", VirtualPath: "/", OriginalName: "ok.txt", ObjectKey: "u/4/slash.enc", SHA256: slashSHA, Size: int64(len(slashPlain)), UpdatedAt: fixedNow},
			{ID: "44444444-4444-4444-8444-444444444444", UserID: 5, Username: "a:b", VirtualPath: "/", OriginalName: "ok.txt", ObjectKey: "u/5/colon.enc", SHA256: colonSHA, Size: int64(len(colonPlain)), UpdatedAt: fixedNow},
			{ID: "55555555-5555-4555-8555-555555555555", UserID: 6, Username: "CON", VirtualPath: "/", OriginalName: "zero.txt", ObjectKey: "u/6/con0.enc", SHA256: conSHA, Size: 0, UpdatedAt: fixedNow},
		},
		Versions: []RescueManifestVersion{
			{ID: "v1", FileID: "11111111-1111-4111-8111-111111111111", UserID: 1, Username: "admin", VersionNumber: 1, VirtualPath: "/Docs/", OriginalName: "secret.txt", ObjectKey: "u/1/secret-v1.enc", SHA256: adminV1SHA, Size: int64(len(adminV1Plain)), CreatedAt: fixedNow},
		},
	}

	sealed, err := SealRescueManifest(pub, manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "_0x40", "manifest.enc"), sealed, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. --verify-only MUST succeed cleanly without DoS.
	verifyApp, _, verifyErr := newTestApp("", "", nil, fixedNow)
	if err := verifyApp.Run([]string{"rescue", "--source", srcDir, "--key", priv.Encode(), "--verify-only", "--versions"}); err != nil {
		t.Fatalf("rescue --verify-only failed: %v\nstderr:\n%s", err, verifyErr.String())
	}

	// 2. Full restore must keep all users and versions separated without overwrite.
	outDir := t.TempDir()
	restoreApp, _, restoreErr := newTestApp("", "", nil, fixedNow)
	if err := restoreApp.Run([]string{"rescue", "--source", srcDir, "--key", priv.Encode(), "--out", outDir, "--versions"}); err != nil {
		t.Fatalf("rescue restore failed: %v\nstderr:\n%s", err, restoreErr.String())
	}

	checkFile := func(rel string, want []byte) {
		t.Helper()
		got, err := os.ReadFile(filepath.Join(outDir, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("content mismatch at %s: got %q want %q", rel, got, want)
		}
	}

	checkFile("admin/Docs/secret.txt", adminPlain)
	checkFile("Admin__uid2/Docs/secret.txt", caseSquatPlain)
	checkFile("user-3/admin/Docs/secret.txt.v1", verUserPlain)
	checkFile("user-4/ok.txt", slashPlain)
	checkFile("user-5/ok.txt", colonPlain)
	checkFile("user-6/zero.txt", conZeroPlain)
	checkFile("_versions/admin/Docs/secret.txt.v1", adminV1Plain)

	// 3. --user filter matches raw legacy username even when mapped to disambiguated dir.
	filteredOut := t.TempDir()
	filterApp, _, filterErr := newTestApp("", "", nil, fixedNow)
	if err := filterApp.Run([]string{"rescue", "--source", srcDir, "--key", priv.Encode(), "--out", filteredOut, "--user", "a/b"}); err != nil {
		t.Fatalf("rescue --user a/b failed: %v\nstderr:\n%s", err, filterErr.String())
	}
	gotFiltered, err := os.ReadFile(filepath.Join(filteredOut, "user-4", "ok.txt"))
	if err != nil || !bytes.Equal(gotFiltered, slashPlain) {
		t.Fatalf("expected filtered user-4/ok.txt, got %q err=%v", gotFiltered, err)
	}
	if _, err := os.Stat(filepath.Join(filteredOut, "admin")); !os.IsNotExist(err) {
		t.Fatalf("unexpected non-filtered user directory restored")
	}
}

func TestV2132_RescueDetectsRegularFileVsDirectoryConflictCleanly(t *testing.T) {
	fixedNow := time.Date(2026, 12, 26, 10, 5, 0, 0, time.UTC)
	pub, priv, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatal(err)
	}
	kek := make([]byte, 32)
	_, _ = rand.Read(kek)
	srcDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(srcDir, "_0x40"), 0o700)
	_ = os.MkdirAll(filepath.Join(srcDir, "u"), 0o700)
	var b1, b2 bytes.Buffer
	_, s1, _ := EncryptV2StreamForTest(kek, 1, "u/f1.enc", 4, bytes.NewReader([]byte("file")), &b1)
	_, s2, _ := EncryptV2StreamForTest(kek, 1, "u/f2.enc", 5, bytes.NewReader([]byte("child")), &b2)
	_ = os.WriteFile(filepath.Join(srcDir, "u", "f1.enc"), b1.Bytes(), 0o600)
	_ = os.WriteFile(filepath.Join(srcDir, "u", "f2.enc"), b2.Bytes(), 0o600)

	sealed, _ := SealRescueManifest(pub, &RescueManifest{
		Format: RescueManifestFormat,
		KEKs:   []RescueManifestKEK{{KEKID: 1, KeyB64: base64.StdEncoding.EncodeToString(kek)}},
		Users:  []RescueManifestUser{{ID: 1, Username: "alice"}},
		Files: []RescueManifestFile{
			{ID: "1", UserID: 1, Username: "alice", VirtualPath: "/", OriginalName: "docs", ObjectKey: "u/f1.enc", SHA256: s1, Size: 4},
			{ID: "2", UserID: 1, Username: "alice", VirtualPath: "/docs/", OriginalName: "note.txt", ObjectKey: "u/f2.enc", SHA256: s2, Size: 5},
		},
	})
	_ = os.WriteFile(filepath.Join(srcDir, "_0x40", "manifest.enc"), sealed, 0o600)

	outDir := t.TempDir()
	app, _, stderr := newTestApp("", "", nil, fixedNow)
	if err := app.Run([]string{"rescue", "--source", srcDir, "--key", priv.Encode(), "--out", outDir}); err == nil {
		t.Fatal("expected rescue to fail on file-vs-directory prefix conflict")
	}
	if !strings.Contains(stderr.String(), "collision") {
		t.Fatalf("expected collision error in stderr, got %q", stderr.String())
	}
}

func TestV2132_BisyncDetectsFileVsDirConflictCleanly(t *testing.T) {
	fixedNow := time.Date(2026, 12, 26, 10, 10, 0, 0, time.UTC)
	tmp := t.TempDir()

	// 1. ensureHostDirNoFileConflict detects regular file ancestor, allows symlink->dir, rejects symlink->file.
	regFile := filepath.Join(tmp, "docs")
	if err := os.WriteFile(regFile, []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ensureHostDirNoFileConflict(filepath.Join(regFile, "nested")); err == nil || !strings.Contains(err.Error(), "path conflict") {
		t.Fatalf("expected path conflict for regular file ancestor, got %v", err)
	}

	realDir := filepath.Join(tmp, "realdir")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dirLink := filepath.Join(tmp, "dirlink")
	if err := os.Symlink(realDir, dirLink); err != nil {
		t.Fatal(err)
	}
	if err := ensureHostDirNoFileConflict(filepath.Join(dirLink, "sub")); err != nil {
		t.Fatalf("expected symlink-to-dir ancestor to succeed, got %v", err)
	}
	fileLink := filepath.Join(tmp, "filelink")
	if err := os.Symlink(regFile, fileLink); err != nil {
		t.Fatal(err)
	}
	if err := ensureHostDirNoFileConflict(filepath.Join(fileLink, "sub")); err == nil || !strings.Contains(err.Error(), "path conflict") {
		t.Fatalf("expected path conflict for symlink-to-file ancestor, got %v", err)
	}

	// 2. ensureRootDirNoFileConflict rejects regular file ancestor inside os.Root.
	root, err := os.OpenRoot(tmp)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := ensureRootDirNoFileConflict(root, "docs/nested"); err == nil || !strings.Contains(err.Error(), "path conflict") {
		t.Fatalf("expected path conflict from ensureRootDirNoFileConflict, got %v", err)
	}

	// 3. downloadFileAtomicChecked fails cleanly when destination is an existing directory.
	const token = "0x40_pat_bisync_conflict"
	mock := newMockServer(token)
	remoteFile := mock.seedFile("22220000-3333-4444-5555-666677778888", "/", "existingdir", []byte("payload"), fixedNow)
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	client, err := NewClient(srv.URL, token, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	dstDir := filepath.Join(tmp, "existingdir")
	if err := os.MkdirAll(dstDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, dlErr := downloadFileAtomicChecked(client, remoteFile.ID, dstDir, nil); dlErr == nil || !strings.Contains(dlErr.Error(), "path conflict") {
		t.Fatalf("expected path conflict downloading over existing directory, got %v", dlErr)
	}
}
