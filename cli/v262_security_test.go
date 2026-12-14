package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// --- SEC-09: minChunkSize & Zstd decompression bomb tests ---

func TestSEC09_MinChunkSizeAndZstdBombRejection(t *testing.T) {
	// 1. Header parser must reject chunkSize < 4096 (4 KiB) and accept >= 4096.
	makeHeader := func(chunkSize uint32) []byte {
		var hdr [HeaderSize]byte
		copy(hdr[0:8], v2StreamMagic[:])
		binary.BigEndian.PutUint16(hdr[8:10], StreamVersion)
		binary.BigEndian.PutUint32(hdr[10:14], chunkSize)
		return hdr[:]
	}

	for _, badCS := range []uint32{0, 1, 16, 512, 4095, streamMaxChunkSize + 1} {
		if _, err := parseV2HeaderFields(makeHeader(badCS)); !errors.Is(err, ErrStreamInvalidHeader) {
			t.Errorf("parseV2HeaderFields(chunkSize=%d) err = %v, want ErrStreamInvalidHeader", badCS, err)
		}
	}
	for _, goodCS := range []uint32{streamMinChunkSize, StreamDefaultChunkSize, streamMaxChunkSize} {
		h, err := parseV2HeaderFields(makeHeader(goodCS))
		if err != nil || h.ChunkSize != goodCS {
			t.Errorf("parseV2HeaderFields(chunkSize=%d) = (%+v, %v), want valid header", goodCS, h, err)
		}
	}

	// 2. Verify maxStreamDecompressedBytes floor (128 MiB), 100x ratio, and 4 GiB ceiling.
	if got := maxStreamDecompressedBytes(100); got != 128<<20 {
		t.Errorf("maxStreamDecompressedBytes(100) = %d, want %d", got, int64(128<<20))
	}
	if got := maxStreamDecompressedBytes(2 << 20); got != 200<<20 {
		t.Errorf("maxStreamDecompressedBytes(2 MiB) = %d, want %d", got, int64(200<<20))
	}
	if got := maxStreamDecompressedBytes(100 << 20); got != 4<<30 {
		t.Errorf("maxStreamDecompressedBytes(100 MiB) = %d, want 4 GiB cap %d", got, int64(4<<30))
	}

	// 3. Zstd decompression bomb rejection via lowered floor in test.
	origFloor := streamZstdDecompressFloor
	streamZstdDecompressFloor = 16 * 1024 // 16 KiB test cap
	defer func() { streamZstdDecompressFloor = origFloor }()

	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}
	keks := map[uint32][]byte{1: kek}

	// Compress 256 KiB of zeros -> ~25 bytes compressed, 100x ratio = 2.5 KiB < 16 KiB floor -> cap = 16 KiB.
	bombPlain := make([]byte, 256*1024)
	var bombCipher bytes.Buffer
	if _, _, err := EncryptV2StreamCompressedForTest(kek, 1, "users/1/bomb.bin", bytes.NewReader(bombPlain), &bombCipher); err != nil {
		t.Fatalf("EncryptV2StreamCompressedForTest: %v", err)
	}

	var bombOut bytes.Buffer
	_, err := DecryptV2Stream(keks, nil, "users/1/bomb.bin", bytes.NewReader(bombCipher.Bytes()), &bombOut)
	if !errors.Is(err, ErrStreamSizeMismatch) {
		t.Fatalf("expected Zstd bomb rejection with ErrStreamSizeMismatch, got: %v", err)
	}
	if bombOut.Len() > int(streamZstdDecompressFloor)+1 {
		t.Fatalf("decoder wrote %d bytes before aborting, expected <= %d", bombOut.Len(), streamZstdDecompressFloor+1)
	}

	// Exact boundary (16 KiB uncompressed) must succeed, while 16 KiB + 1 byte must fail!
	exactPlain := make([]byte, 16*1024)
	var exactCipher bytes.Buffer
	if _, _, err := EncryptV2StreamCompressedForTest(kek, 1, "users/1/exact.bin", bytes.NewReader(exactPlain), &exactCipher); err != nil {
		t.Fatal(err)
	}
	var exactOut bytes.Buffer
	if _, err := DecryptV2Stream(keks, nil, "users/1/exact.bin", bytes.NewReader(exactCipher.Bytes()), &exactOut); err != nil {
		t.Fatalf("exact cap boundary stream failed unexpectedly: %v", err)
	}
	if !bytes.Equal(exactOut.Bytes(), exactPlain) {
		t.Fatal("exact boundary plaintext mismatch")
	}

	overPlain := make([]byte, 16*1024+1)
	var overCipher bytes.Buffer
	if _, _, err := EncryptV2StreamCompressedForTest(kek, 1, "users/1/over.bin", bytes.NewReader(overPlain), &overCipher); err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptV2Stream(keks, nil, "users/1/over.bin", bytes.NewReader(overCipher.Bytes()), &bytes.Buffer{}); !errors.Is(err, ErrStreamSizeMismatch) {
		t.Fatalf("expected ErrStreamSizeMismatch at cap+1, got: %v", err)
	}
}

// --- SEC-02 + SEC-51: cmdGet atomicity, symlink safety, safeName "..", and POSIX shell quoting ---

func TestSEC02_SEC51_CmdGetAtomicitySymlinkSafeNameAndShellQuote(t *testing.T) {
	// 1. posixShellQuote unit checks.
	cases := []struct {
		in   string
		want string
	}{
		{"simple.pdf", "'simple.pdf'"},
		{"it's $(id) `uname` \"quoted\"; rm -rf /", `'it'\''s $(id) ` + "`uname`" + ` "quoted"; rm -rf /'`},
		{"line1\nline2\r\x00\x1b[31mred\x1b[0m", "'line1line2red'"},
	}
	for _, tc := range cases {
		if got := posixShellQuote(tc.in); got != tc.want {
			t.Errorf("posixShellQuote(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	const token = "0x40_pat_get_sec51"
	mock := newMockServer(token)
	ts := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	pub, priv, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_, wrongPriv, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatal(err)
	}
	defer priv.Zeroize()
	defer wrongPriv.Zeroize()

	plain := []byte("confidential dropbox payload")
	objectKey := "users/1/$(touch /tmp/pwned)'x.enc"
	var cipherBuf bytes.Buffer
	if _, _, err := EncryptV2StreamPQForTest(pub, objectKey, int64(len(plain)), bytes.NewReader(plain), &cipherBuf); err != nil {
		t.Fatal(err)
	}

	e2eeItem := mock.seedE2EEFile("11111111-aaaa-bbbb-cccc-111111111111", "/drop/", "evil'$(id).pdf", objectKey, pub.Fingerprint(), cipherBuf.Bytes(), int64(len(plain)), ts)
	dotDotItem := mock.seedFile("22222222-aaaa-bbbb-cccc-222222222222", "/", "..", []byte("dotdot-body"), ts)

	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	// 2. Failing on-the-fly decrypt (wrong PQ key) MUST NOT truncate or delete an existing local file!
	workDir := t.TempDir()
	existingPath := filepath.Join(workDir, "precious.txt")
	if err := os.WriteFile(existingPath, []byte("original-precious-data"), 0o600); err != nil {
		t.Fatal(err)
	}

	app, stdout, _ := newTestApp(srv.URL, token, nil, ts)
	if err := app.Run([]string{"get", "--pq-key", wrongPriv.Encode(), e2eeItem.ID, existingPath}); err == nil {
		t.Fatal("expected cmdGet with wrong --pq-key to fail")
	}
	gotExisting, err := os.ReadFile(existingPath)
	if err != nil || string(gotExisting) != "original-precious-data" {
		t.Fatalf("existing target file must be preserved on failed cmdGet: err=%v got=%q", err, gotExisting)
	}

	// 3. cmdGet must NOT follow a pre-existing symlink at outPath!
	if runtime.GOOS != "windows" {
		outsideTarget := filepath.Join(t.TempDir(), "victim.txt")
		if err := os.WriteFile(outsideTarget, []byte("do-not-overwrite"), 0o600); err != nil {
			t.Fatal(err)
		}
		linkOut := filepath.Join(workDir, "link-dest.bin")
		if err := os.Symlink(outsideTarget, linkOut); err != nil {
			t.Fatal(err)
		}
		if err := app.Run([]string{"get", "--pq-key", priv.Encode(), e2eeItem.ID, linkOut}); err != nil {
			t.Fatalf("cmdGet onto symlink path failed: %v", err)
		}
		victimBytes, _ := os.ReadFile(outsideTarget)
		if string(victimBytes) != "do-not-overwrite" {
			t.Fatalf("cmdGet followed symlink and overwrote victim file: %q", victimBytes)
		}
		linkInfo, err := os.Lstat(linkOut)
		if err != nil {
			t.Fatal(err)
		}
		if linkInfo.Mode()&os.ModeSymlink != 0 {
			t.Fatal("expected atomic rename to replace symlink entry itself")
		}
		if perm := linkInfo.Mode().Perm(); perm != 0o600 {
			t.Errorf("cmdGet output file perm = %04o, want 0600", perm)
		}
	}

	// 4. Server returning filename ".." must fall back safely to item.ID inside target directory.
	dotDotDir := t.TempDir()
	if err := app.Run([]string{"get", dotDotItem.ID, dotDotDir}); err != nil {
		t.Fatalf("cmdGet for '..' filename failed: %v", err)
	}
	fallbackPath := filepath.Join(dotDotDir, dotDotItem.ID)
	if got, err := os.ReadFile(fallbackPath); err != nil || string(got) != "dotdot-body" {
		t.Fatalf("expected fallback file %s with body, got (%q, %v)", fallbackPath, got, err)
	}

	// 5. Printed `0x40 decrypt` hint must strictly POSIX-quote object_key, outPath, and plainOut.
	hintDir := t.TempDir()
	stdout.Reset()
	if err := app.Run([]string{"get", e2eeItem.ID, hintDir}); err != nil {
		t.Fatalf("cmdGet raw E2EE failed: %v", err)
	}
	hint := stdout.String()
	wantObjArg := "--object-key " + posixShellQuote(objectKey)
	if !strings.Contains(hint, wantObjArg) {
		t.Errorf("decrypt hint missing POSIX-quoted object key %q:\n%s", wantObjArg, hint)
	}
}

// --- SEC-17: Symlink localDir + ServerURL / empty RemoteDir bisync safety guards ---

func TestSEC17_SymlinkLocalDirAndServerURLMismatch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink test requires Unix")
	}

	const token = "0x40_pat_sec17"
	mock1 := newMockServer(token)
	fixedNow := time.Date(2026, 12, 14, 12, 30, 0, 0, time.UTC)
	srv1 := httptest.NewServer(mock1.handler())
	defer srv1.Close()

	realDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(realDir, "keep.txt"), []byte("keep-content"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkParent := t.TempDir()
	linkDir := filepath.Join(linkParent, "docs-link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}

	app1, stdout, _ := newTestApp(srv1.URL, token, nil, fixedNow)

	// 1. sync --delete with symlink localDir must walk realDir and NOT delete remote files.
	if err := app1.Run([]string{"sync", linkDir, "/docs", "--delete", "--json"}); err != nil {
		t.Fatalf("sync #1 via symlink failed: %v", err)
	}
	var syncSum1 syncSummary
	if err := json.Unmarshal(stdout.Bytes(), &syncSum1); err != nil {
		t.Fatal(err)
	}
	if syncSum1.Uploaded != 1 || syncSum1.Deleted != 0 {
		t.Fatalf("sync #1 unexpected summary: %+v", syncSum1)
	}

	stdout.Reset()
	if err := app1.Run([]string{"sync", linkDir, "/docs", "--delete", "--json"}); err != nil {
		t.Fatalf("sync #2 via symlink failed: %v", err)
	}
	var syncSum2 syncSummary
	if err := json.Unmarshal(stdout.Bytes(), &syncSum2); err != nil {
		t.Fatal(err)
	}
	if syncSum2.Skipped != 1 || syncSum2.Deleted != 0 {
		t.Fatalf("sync #2 via symlink must skip keep.txt and delete 0 files, got %+v", syncSum2)
	}

	// 2. bisync via symlink localDir persists ServerURL and syncs without deleting remote files.
	stdout.Reset()
	if err := app1.Run([]string{"bisync", linkDir, "/docs", "--json"}); err != nil {
		t.Fatalf("bisync via symlink failed: %v", err)
	}
	st, err := loadBisyncState(filepath.Join(realDir, BisyncStateFilename))
	if err != nil {
		t.Fatal(err)
	}
	if st.ServerURL != srv1.URL {
		t.Fatalf("BisyncState.ServerURL = %q, want %q", st.ServerURL, srv1.URL)
	}

	// 3. Switching to a DIFFERENT server with the SAME RemoteDir (/docs) MUST abort safely!
	mock2 := newMockServer(token)
	srv2 := httptest.NewServer(mock2.handler())
	defer srv2.Close()

	app2, _, _ := newTestApp(srv2.URL, token, nil, fixedNow)
	if err := app2.Run([]string{"bisync", linkDir, "/docs"}); err == nil {
		t.Fatal("expected bisync to abort on ServerURL mismatch without --reset-state")
	} else if !strings.Contains(err.Error(), "safety abort") || !strings.Contains(err.Error(), "--reset-state") {
		t.Fatalf("unexpected ServerURL mismatch error: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(realDir, "keep.txt")); err != nil || string(data) != "keep-content" {
		t.Fatalf("keep.txt must survive ServerURL mismatch abort: (%q, %v)", data, err)
	}

	// 4. Legacy/corrupt non-empty BisyncState missing RemoteDir or ServerURL must abort safely!
	unboundState := BisyncState{
		Version:   bisyncStateVersion,
		ServerURL: "",
		RemoteDir: "",
		Files: map[string]BisyncStateEntry{
			"keep.txt": {SHA256: sha256Hex([]byte("keep-content")), Size: 12},
		},
	}
	rawUnbound, _ := json.Marshal(unboundState)
	if err := os.WriteFile(filepath.Join(realDir, BisyncStateFilename), rawUnbound, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := app1.Run([]string{"bisync", linkDir, "/docs"}); err == nil {
		t.Fatal("expected bisync to abort when non-empty state lacks ServerURL/RemoteDir")
	} else if !strings.Contains(err.Error(), "safety abort") {
		t.Fatalf("unexpected unbound state error: %v", err)
	}

	// Passing --reset-state recovers cleanly without deleting keep.txt.
	if err := app2.Run([]string{"bisync", linkDir, "/docs", "--reset-state"}); err != nil {
		t.Fatalf("bisync --reset-state failed: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(realDir, "keep.txt")); err != nil || string(data) != "keep-content" {
		t.Fatalf("keep.txt lost after --reset-state: (%q, %v)", data, err)
	}
}

// --- SEC-18: Symlink exfiltration blocked in sync & os.OpenRoot escape blocked in bisync/rescue ---

func TestSEC18_SymlinkExfiltrationAndRootEscapeBlocked(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink test requires Unix")
	}

	const token = "0x40_pat_sec18"
	fixedNow := time.Date(2026, 12, 14, 13, 0, 0, 0, time.UTC)

	// 1. sync must skip symlinks to files outside localDir (no exfiltration).
	outsideDir := t.TempDir()
	outsideSecret := filepath.Join(outsideDir, "ssh_id_rsa")
	if err := os.WriteFile(outsideSecret, []byte("PRIVATE-SSH-KEY"), 0o600); err != nil {
		t.Fatal(err)
	}

	syncDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(syncDir, "normal.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideSecret, filepath.Join(syncDir, "stolen.key")); err != nil {
		t.Fatal(err)
	}

	mock := newMockServer(token)
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	app, stdout, _ := newTestApp(srv.URL, token, nil, fixedNow)
	if err := app.Run([]string{"sync", syncDir, "/backup", "--json"}); err != nil {
		t.Fatalf("sync failed: %v", err)
	}
	var sum syncSummary
	if err := json.Unmarshal(stdout.Bytes(), &sum); err != nil {
		t.Fatal(err)
	}
	if sum.Uploaded != 1 {
		t.Fatalf("expected only normal.txt uploaded (symlink skipped), got %+v", sum)
	}
	mock.mu.Lock()
	for _, f := range mock.files {
		if f.OriginalName == "stolen.key" {
			mock.mu.Unlock()
			t.Fatal("symlink file stolen.key was exfiltrated by sync!")
		}
	}
	mock.mu.Unlock()

	// 2. bisync download into a pre-existing directory symlink MUST FAIL via os.OpenRoot!
	escapeTargetDir := t.TempDir()
	bisyncDir := t.TempDir()
	if err := os.Symlink(escapeTargetDir, filepath.Join(bisyncDir, "escape")); err != nil {
		t.Fatal(err)
	}
	mock.seedFile("33333333-aaaa-bbbb-cccc-333333333333", "/bisync/escape/", "pwn.txt", []byte("evil-write"), fixedNow)

	if err := app.Run([]string{"bisync", bisyncDir, "/bisync"}); err == nil {
		t.Fatal("expected bisync to fail when writing through directory symlink outside root")
	}
	if _, err := os.Stat(filepath.Join(escapeTargetDir, "pwn.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("bisync escaped sync root via directory symlink and wrote pwn.txt outside!")
	}

	// 3. rescue must block directory symlink escape in BOTH --source and --out via os.OpenRoot!
	pub, priv, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatal(err)
	}
	defer priv.Zeroize()

	kek := make([]byte, 32)
	_, _ = rand.Read(kek)
	var encObj bytes.Buffer
	_, plainSHA, err := EncryptV2StreamForTest(kek, 1, "sub/obj.enc", 5, bytes.NewReader([]byte("hello")), &encObj)
	if err != nil {
		t.Fatal(err)
	}

	// 3a. Symlink in --source pointing outside sourceDir
	outsideSource := t.TempDir()
	if err := os.WriteFile(filepath.Join(outsideSource, "obj.enc"), encObj.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	srcDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(srcDir, "_0x40"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideSource, filepath.Join(srcDir, "sub")); err != nil {
		t.Fatal(err)
	}
	manifest := &RescueManifest{
		Format: RescueManifestFormat,
		KEKs:   []RescueManifestKEK{{KEKID: 1, KeyB64: base64.StdEncoding.EncodeToString(kek)}},
		Users:  []RescueManifestUser{{ID: 1, Username: "alice"}},
		Files: []RescueManifestFile{{
			ID:           "f1",
			UserID:       1,
			Username:     "alice",
			VirtualPath:  "/docs/",
			OriginalName: "hello.txt",
			ObjectKey:    "sub/obj.enc",
			SHA256:       plainSHA,
			Size:         5,
		}},
	}
	sealedManifest, err := SealRescueManifest(pub, manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "_0x40", "manifest.enc"), sealedManifest, 0o600); err != nil {
		t.Fatal(err)
	}

	rescueOut := t.TempDir()
	rescueApp, _, _ := newTestApp("", "", nil, fixedNow)
	if err := rescueApp.Run([]string{"rescue", "--source", srcDir, "--key", priv.Encode(), "--out", rescueOut}); err == nil {
		t.Fatal("expected rescue to reject reading source object via symlink escaping --source")
	}

	// 3b. Real source object, but symlink in --out pointing outside outDir
	realSrcDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(realSrcDir, "_0x40"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(realSrcDir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realSrcDir, "_0x40", "manifest.enc"), sealedManifest, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realSrcDir, "sub", "obj.enc"), encObj.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	outsideOut := t.TempDir()
	symlinkedOutDir := t.TempDir()
	if err := os.Symlink(outsideOut, filepath.Join(symlinkedOutDir, "alice")); err != nil {
		t.Fatal(err)
	}
	if err := rescueApp.Run([]string{"rescue", "--source", realSrcDir, "--key", priv.Encode(), "--out", symlinkedOutDir}); err == nil {
		t.Fatal("expected rescue to reject writing restored file through symlink escaping --out")
	}
	if _, err := os.Stat(filepath.Join(outsideOut, "docs", "hello.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("rescue escaped output directory via pre-existing directory symlink!")
	}
}

// --- SEC-19: .0x40ignore is never uploaded or overwritten from remote ---

func TestSEC19_Dot0x40IgnoreNeverUploadedOrOverwritten(t *testing.T) {
	const token = "0x40_pat_sec19"
	fixedNow := time.Date(2026, 12, 14, 13, 30, 0, 0, time.UTC)

	mock := newMockServer(token)
	// Compromised server plants an empty .0x40ignore trying to wipe local ignore rules!
	mock.seedFile("44444444-aaaa-bbbb-cccc-444444444444", "/work/", ".0x40ignore", []byte(""), fixedNow)
	mock.seedFile("55555555-aaaa-bbbb-cccc-555555555555", "/work/", "readme.txt", []byte("hello"), fixedNow)
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	localDir := t.TempDir()
	origIgnore := ".env\n*.pem\nrecovery-kit.txt\n"
	if err := os.WriteFile(filepath.Join(localDir, IgnoreFilename), []byte(origIgnore), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localDir, ".env"), []byte("SUPER_SECRET=1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localDir, "recovery-kit.txt"), []byte("0x40_pqsec_secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localDir, "notes.txt"), []byte("public-notes"), 0o600); err != nil {
		t.Fatal(err)
	}

	app, _, _ := newTestApp(srv.URL, token, nil, fixedNow)

	// Run TWO full bisync cycles (attack requires cycle 1 to overwrite .0x40ignore and cycle 2 to exfiltrate).
	for cycle := 1; cycle <= 2; cycle++ {
		if err := app.Run([]string{"bisync", localDir, "/work"}); err != nil {
			t.Fatalf("bisync cycle %d failed: %v", cycle, err)
		}
	}

	gotIgnore, err := os.ReadFile(filepath.Join(localDir, IgnoreFilename))
	if err != nil || string(gotIgnore) != origIgnore {
		t.Fatalf("local .0x40ignore was modified by remote! got=%q want=%q err=%v", gotIgnore, origIgnore, err)
	}

	mock.mu.Lock()
	for _, f := range mock.files {
		if f.OriginalName == ".env" || f.OriginalName == "recovery-kit.txt" {
			mock.mu.Unlock()
			t.Fatalf("excluded local secret %q was uploaded to server!", f.OriginalName)
		}
	}
	mock.mu.Unlock()

	// Also verify LoadIgnoreFile rejects oversized (> 1 MiB) .0x40ignore files.
	bigDir := t.TempDir()
	bigIgnore := bytes.Repeat([]byte("a"), int(maxIgnoreFileBytes)+16)
	if err := os.WriteFile(filepath.Join(bigDir, IgnoreFilename), bigIgnore, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIgnoreFile(bigDir); err == nil {
		t.Fatal("expected LoadIgnoreFile to reject file > 1 MiB")
	}
}

// --- SEC-22: Strict CheckRedirect & NormalizeServerURL validation ---

func TestSEC22_CheckRedirectAndURLValidation(t *testing.T) {
	// 1. Cross-origin redirect must be blocked and MUST NOT forward Authorization header.
	var targetReceivedAuth string
	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetReceivedAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer evilSrv.Close()

	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evilSrv.URL+"/steal", http.StatusFound)
	}))
	defer redirSrv.Close()

	client, err := NewClient(redirSrv.URL, "0x40_pat_secret_token", redirSrv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetMe(); err == nil {
		t.Fatal("expected cross-origin redirect to be rejected")
	} else if !errors.Is(err, errRedirectBlocked) {
		t.Fatalf("expected errRedirectBlocked, got: %v", err)
	}
	if targetReceivedAuth != "" {
		t.Fatalf("Bearer token leaked to redirect target: %q", targetReceivedAuth)
	}

	// 2. Direct unit test of strictAPIRedirectCheck for HTTPS->HTTP downgrade & subdomain redirect.
	origReq, _ := http.NewRequest(http.MethodGet, "https://cloud.example.com/api/auth/me", nil)
	downgradeReq, _ := http.NewRequest(http.MethodGet, "http://cloud.example.com/api/auth/me", nil)
	if err := strictAPIRedirectCheck(downgradeReq, []*http.Request{origReq}); !errors.Is(err, errRedirectBlocked) {
		t.Fatalf("expected HTTPS->HTTP downgrade to be blocked, got %v", err)
	}
	subReq, _ := http.NewRequest(http.MethodGet, "https://evil.cloud.example.com/api/auth/me", nil)
	if err := strictAPIRedirectCheck(subReq, []*http.Request{origReq}); !errors.Is(err, errRedirectBlocked) {
		t.Fatalf("expected subdomain redirect to be blocked, got %v", err)
	}
	portReq, _ := http.NewRequest(http.MethodGet, "https://cloud.example.com:8443/api/auth/me", nil)
	if err := strictAPIRedirectCheck(portReq, []*http.Request{origReq}); !errors.Is(err, errRedirectBlocked) {
		t.Fatalf("expected cross-port redirect to be blocked, got %v", err)
	}

	// 3. NormalizeServerURL rejects userinfo, query, and fragment; warns on non-loopback HTTP only.
	for _, bad := range []string{
		"https://user:pass@cloud.example.com",
		"https://cloud.example.com?foo=bar",
		"https://cloud.example.com?",
		"https://cloud.example.com#section",
		"https://cloud.example.com#",
	} {
		if _, err := normalizeServerURL(bad, nil); err == nil {
			t.Errorf("normalizeServerURL(%q) unexpectedly succeeded", bad)
		}
	}

	var warnBuf bytes.Buffer
	if _, err := normalizeServerURL("http://cloud.example.com", &warnBuf); err != nil {
		t.Fatalf("normalizeServerURL remote http failed: %v", err)
	}
	if !strings.Contains(warnBuf.String(), "plaintext HTTP") {
		t.Errorf("expected plaintext HTTP warning for remote host, got: %q", warnBuf.String())
	}

	for _, safeURL := range []string{
		"http://127.0.0.1:8080",
		"http://localhost:8080",
		"http://[::1]:8080",
		"https://cloud.example.com",
	} {
		warnBuf.Reset()
		if _, err := normalizeServerURL(safeURL, &warnBuf); err != nil {
			t.Fatalf("normalizeServerURL(%q) failed: %v", safeURL, err)
		}
		if warnBuf.Len() != 0 {
			t.Errorf("unexpected warning for %q: %q", safeURL, warnBuf.String())
		}
	}
}

// --- SEC-49: 0600/0700 permissions on decrypt/rescue & mode preservation in bisync ---

func TestSEC49_PermissionsDecryptRescueAndBisync(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits test requires Unix")
	}

	fixedNow := time.Date(2026, 12, 14, 14, 0, 0, 0, time.UTC)
	pub, priv, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatal(err)
	}
	defer priv.Zeroize()

	// 1. cmdDecrypt keeps 0700 parent dir and 0600 output file.
	inDir := t.TempDir()
	inPath := filepath.Join(inDir, "secret.0x40enc")
	var cipherBuf bytes.Buffer
	_, _, err = EncryptV2StreamPQForTest(pub, "users/1/secret.enc", 6, bytes.NewReader([]byte("secret")), &cipherBuf)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inPath, cipherBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	decParent := filepath.Join(t.TempDir(), "nested-dec")
	decOut := filepath.Join(decParent, "plain.txt")
	app, _, _ := newTestApp("", "", nil, fixedNow)
	if err := app.Run([]string{"decrypt", "--key", priv.Encode(), "--object-key", "users/1/secret.enc", inPath, decOut}); err != nil {
		t.Fatalf("cmdDecrypt failed: %v", err)
	}
	if st, err := os.Stat(decParent); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("decrypt dir perm = %v (err=%v), want 0700", st.Mode().Perm(), err)
	}
	if st, err := os.Stat(decOut); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("decrypt file perm = %v (err=%v), want 0600", st.Mode().Perm(), err)
	}

	// 2. cmdRescue keeps 0700 output directories and 0600 restored files.
	srcDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(srcDir, "_0x40"), 0o700)
	_ = os.MkdirAll(filepath.Join(srcDir, "u1"), 0o700)
	kek := make([]byte, 32)
	_, _ = rand.Read(kek)
	var encBuf bytes.Buffer
	_, sha, _ := EncryptV2StreamForTest(kek, 1, "u1/doc.enc", 4, bytes.NewReader([]byte("data")), &encBuf)
	_ = os.WriteFile(filepath.Join(srcDir, "u1", "doc.enc"), encBuf.Bytes(), 0o600)
	sealedManifest, _ := SealRescueManifest(pub, &RescueManifest{
		Format: RescueManifestFormat,
		KEKs:   []RescueManifestKEK{{KEKID: 1, KeyB64: base64.StdEncoding.EncodeToString(kek)}},
		Users:  []RescueManifestUser{{ID: 1, Username: "alice"}},
		Files:  []RescueManifestFile{{ID: "1", UserID: 1, Username: "alice", VirtualPath: "/priv/", OriginalName: "doc.txt", ObjectKey: "u1/doc.enc", SHA256: sha, Size: 4}},
	})
	_ = os.WriteFile(filepath.Join(srcDir, "_0x40", "manifest.enc"), sealedManifest, 0o600)

	rescueOut := filepath.Join(t.TempDir(), "restored")
	if err := app.Run([]string{"rescue", "--source", srcDir, "--key", priv.Encode(), "--out", rescueOut}); err != nil {
		t.Fatalf("cmdRescue failed: %v", err)
	}
	if st, err := os.Stat(rescueOut); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("rescue root dir perm = %v (err=%v), want 0700", st.Mode().Perm(), err)
	}
	restoredFile := filepath.Join(rescueOut, "alice", "priv", "doc.txt")
	if st, err := os.Stat(filepath.Dir(restoredFile)); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("rescue subdir perm = %v (err=%v), want 0700", st.Mode().Perm(), err)
	}
	if st, err := os.Stat(restoredFile); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("rescue restored file perm = %v (err=%v), want 0600", st.Mode().Perm(), err)
	}

	// 3. bisync preserves existing file mode (0600) when updating an existing file.
	const token = "0x40_pat_sec49"
	mock := newMockServer(token)
	f := mock.seedFile("66666666-aaaa-bbbb-cccc-666666666666", "/sync/", "priv.txt", []byte("v1"), fixedNow)
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	biDir := t.TempDir()
	privPath := filepath.Join(biDir, "priv.txt")
	if err := os.WriteFile(privPath, []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	bApp, _, _ := newTestApp(srv.URL, token, nil, fixedNow)
	if err := bApp.Run([]string{"bisync", biDir, "/sync"}); err != nil {
		t.Fatalf("bisync pass 1 failed: %v", err)
	}
	// Update remote copy and re-run bisync: local 0600 permissions must be preserved!
	mock.mu.Lock()
	mock.contents[f.ID] = []byte("v2-updated")
	mock.files[f.ID].SHA256 = sha256Hex([]byte("v2-updated"))
	mock.files[f.ID].Size = 10
	mock.mu.Unlock()
	if err := bApp.Run([]string{"bisync", biDir, "/sync"}); err != nil {
		t.Fatalf("bisync pass 2 failed: %v", err)
	}
	if st, err := os.Stat(privPath); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("bisync failed to preserve existing 0600 file perm: got %04o (err=%v)", st.Mode().Perm(), err)
	}
}

// --- SEC-50 + SEC-52: Memory caps, key permission warning, --password-stdin, signal cleanup ---

func TestSEC50_SEC52_CapsKeyWarnPasswordStdinAndSignalCleanup(t *testing.T) {
	// 1. validateUploadStatus bounds checks.
	if err := validateUploadStatus(&UploadStatusResponse{UploadID: "u1", ChunkSize: 512, TotalChunks: 2}, 1024); err == nil {
		t.Error("expected ChunkSize < 1024 to be rejected")
	}
	if err := validateUploadStatus(&UploadStatusResponse{UploadID: "u1", ChunkSize: (64 << 20) + 1, TotalChunks: 1}, 1024); err == nil {
		t.Error("expected ChunkSize > 64 MiB to be rejected")
	}
	if err := validateUploadStatus(&UploadStatusResponse{UploadID: "u1", ChunkSize: 1024, TotalChunks: 999999}, 2048); err == nil {
		t.Error("expected mismatched TotalChunks to be rejected")
	}
	if err := validateUploadStatus(&UploadStatusResponse{UploadID: "..", ChunkSize: 1024, TotalChunks: 2}, 2048); err == nil {
		t.Error("expected '..' UploadID to be rejected")
	}
	if err := validateUploadStatus(&UploadStatusResponse{UploadID: "up-1", ChunkSize: 1024, TotalChunks: 2}, 2048); err != nil {
		t.Errorf("expected valid UploadStatusResponse to pass, got: %v", err)
	}

	// 2. decodeBoundedJSON rejects payloads over limit.
	var dst map[string]any
	if err := decodeBoundedJSON(strings.NewReader(`{"a":"`+strings.Repeat("x", 200)+`"}`), 64, &dst); err == nil {
		t.Error("expected decodeBoundedJSON to reject oversized body")
	}

	// 3. LoadPrivateKeyArgWithWarn warns on 0644 permissions and rejects > 1 MiB key files.
	_, priv, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatal(err)
	}
	defer priv.Zeroize()

	if runtime.GOOS != "windows" {
		looseKeyPath := filepath.Join(t.TempDir(), "loose-key.txt")
		if err := os.WriteFile(looseKeyPath, []byte(priv.Encode()+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		var warnBuf bytes.Buffer
		loaded, err := LoadPrivateKeyArgWithWarn(looseKeyPath, &warnBuf)
		if err != nil {
			t.Fatalf("LoadPrivateKeyArgWithWarn failed: %v", err)
		}
		loaded.Zeroize()
		if !strings.Contains(warnBuf.String(), "overly permissive") {
			t.Errorf("expected permission warning for 0644 key file, got: %q", warnBuf.String())
		}
	}

	hugeKeyPath := filepath.Join(t.TempDir(), "huge-key.txt")
	if err := os.WriteFile(hugeKeyPath, bytes.Repeat([]byte("A"), int(maxPrivateKeyFileBytes)+16), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivateKeyArgWithWarn(hugeKeyPath, nil); err == nil {
		t.Fatal("expected LoadPrivateKeyArgWithWarn to reject file > 1 MiB")
	}

	// 4. --password-stdin on share and put (and mutual exclusion / stdin conflict checks).
	const token = "0x40_pat_sec52"
	mock := newMockServer(token)
	fixedNow := time.Date(2026, 12, 14, 14, 30, 0, 0, time.UTC)
	mock.seedFile("77777777-aaaa-bbbb-cccc-777777777777", "/", "doc.txt", []byte("hi"), fixedNow)
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	app, stdout, _ := newTestApp(srv.URL, token, nil, fixedNow)
	app.Stdin = strings.NewReader("my-secret-pw\n")
	if err := app.Run([]string{"share", "/doc.txt", "--password-stdin", "--json"}); err != nil {
		t.Fatalf("share --password-stdin failed: %v", err)
	}
	var shareOut struct {
		Share SharedFile `json:"share"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &shareOut); err != nil {
		t.Fatal(err)
	}
	if !shareOut.Share.HasPassword {
		t.Fatal("expected share created via --password-stdin to have password set")
	}

	// Mutual exclusion with --password
	if err := app.Run([]string{"share", "/doc.txt", "--password", "a", "--password-stdin"}); err == nil {
		t.Fatal("expected --password + --password-stdin to fail")
	}
	// Cannot combine `put -` with `--password-stdin`
	if err := app.Run([]string{"put", "-", "/s.bin", "--share", "--password-stdin"}); err == nil {
		t.Fatal("expected `put - --share --password-stdin` to fail")
	}

	// 5. `put -` with canceled context cleans up temp spool file immediately.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cancelApp, _, _ := newTestApp(srv.URL, token, nil, fixedNow)
	cancelApp.WatchCtx = ctx
	cancelApp.ChunkThreshold = 1024
	cancelApp.Stdin = bytes.NewReader(bytes.Repeat([]byte("Z"), 4096))
	if err := cancelApp.Run([]string{"put", "-", "/canceled.bin"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from canceled put -, got: %v", err)
	}
}

// --- SEC-53: Single-run bisync signal cancellation releases lock cleanly ---

func TestSEC53_BisyncSingleRunSignalCancelReleasesLock(t *testing.T) {
	const token = "0x40_pat_sec53"
	mock := newMockServer(token)
	fixedNow := time.Date(2026, 12, 14, 15, 0, 0, 0, time.UTC)
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	app, _, _ := newTestApp(srv.URL, token, nil, fixedNow)
	app.WatchCtx = ctx
	if err := app.Run([]string{"bisync", dir, "/work"}); err == nil {
		t.Fatal("expected single-run bisync with canceled context to return error")
	}

	// Lock MUST have been released cleanly on single-run cancellation.
	release, err := acquireBisyncLock(dir, fixedNow)
	if err != nil {
		t.Fatalf("expected bisync lock to be released after single-run cancel, got: %v", err)
	}
	release()
}

// --- SEC-72: Windows path names, rescue seenDest collisions, PathEscape "..", S3 validation, Zeroize, sync E2EE, ANSI ---

func TestSEC72_PathValidationRescueCollisionsIDsS3ZeroizeSyncE2EEAndANSI(t *testing.T) {
	// 1. Windows forbidden chars and reserved device names rejected in validateSafePathSegment & safeJoinLocalRel.
	dir := t.TempDir()
	for _, badSeg := range []string{
		"..", ".", "", "a:b", "file<1>", "file>1", `a"b`, "a|b", "a?b", "a*b",
		"CON", "con.txt", "PRN", "AUX", "NUL", "nul.tar.gz", "COM1", "com9.log", "LPT1", "lpt9",
	} {
		if err := validateSafePathSegment(badSeg); err == nil {
			t.Errorf("validateSafePathSegment(%q) unexpectedly succeeded", badSeg)
		}
		if _, err := safeJoinLocalRel(dir, "ok/"+badSeg); err == nil {
			t.Errorf("safeJoinLocalRel(ok/%q) unexpectedly succeeded", badSeg)
		}
	}

	// 2. Rescue detects duplicate destination collisions via seenDest (including user "_versions").
	fixedNow := time.Date(2026, 12, 14, 15, 30, 0, 0, time.UTC)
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
	_, s1, _ := EncryptV2StreamForTest(kek, 1, "u/1.enc", 5, bytes.NewReader([]byte("first")), &b1)
	_, s2, _ := EncryptV2StreamForTest(kek, 1, "u/2.enc", 6, bytes.NewReader([]byte("second")), &b2)
	_ = os.WriteFile(filepath.Join(srcDir, "u", "1.enc"), b1.Bytes(), 0o600)
	_ = os.WriteFile(filepath.Join(srcDir, "u", "2.enc"), b2.Bytes(), 0o600)

	sealedManifest, _ := SealRescueManifest(pub, &RescueManifest{
		Format: RescueManifestFormat,
		KEKs:   []RescueManifestKEK{{KEKID: 1, KeyB64: base64.StdEncoding.EncodeToString(kek)}},
		Users:  []RescueManifestUser{{ID: 1, Username: "alice"}},
		Files: []RescueManifestFile{
			{ID: "1", UserID: 1, Username: "alice", VirtualPath: "/", OriginalName: "Dup.txt", ObjectKey: "u/1.enc", SHA256: s1, Size: 5},
			{ID: "2", UserID: 1, Username: "alice", VirtualPath: "/", OriginalName: "dup.txt", ObjectKey: "u/2.enc", SHA256: s2, Size: 6},
		},
	})
	_ = os.WriteFile(filepath.Join(srcDir, "_0x40", "manifest.enc"), sealedManifest, 0o600)

	outDir := t.TempDir()
	rescueApp, _, rescueErr := newTestApp("", "", nil, fixedNow)
	if err := rescueApp.Run([]string{"rescue", "--source", srcDir, "--key", priv.Encode(), "--out", outDir}); err == nil {
		t.Fatal("expected rescue to fail on duplicate destination path collision")
	}
	if !strings.Contains(rescueErr.String(), "collision") {
		t.Errorf("expected collision error in stderr, got: %q", rescueErr.String())
	}
	gotFirst, _ := os.ReadFile(filepath.Join(outDir, "alice", "Dup.txt"))
	if string(gotFirst) != "first" {
		t.Fatalf("first restored file was silently overwritten: got %q", gotFirst)
	}

	// 3. Reject ".." in fileID / uploadID / versionID BEFORE url.PathEscape.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("server should never be contacted for invalid ID path %s", r.URL.Path)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	c, err := NewClient(srv.URL, "0x40_pat_idcheck", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetUploadStatus(".."); err == nil {
		t.Error("GetUploadStatus(\"..\") should fail")
	}
	if _, err := c.OpenDownloadStream(".."); err == nil {
		t.Error("OpenDownloadStream(\"..\") should fail")
	}
	if err := c.DeleteFile(".."); err == nil {
		t.Error("DeleteFile(\"..\") should fail")
	}
	if _, err := c.CreateShare("..", CreateShareRequest{}); err == nil {
		t.Error("CreateShare(\"..\") should fail")
	}
	if _, err := c.ListFileVersions(".."); err == nil {
		t.Error("ListFileVersions(\"..\") should fail")
	}
	if _, err := c.RestoreFileVersion("1234", ".."); err == nil {
		t.Error("RestoreFileVersion(\"1234\", \"..\") should fail")
	}

	// 4. S3 bucket / region / endpoint validation.
	for _, badCfg := range []S3Config{
		{Bucket: "evil.com/path", Region: "us-east-1", AccessKey: "a", SecretKey: "b"},
		{Bucket: "bad..bucket", Region: "us-east-1", AccessKey: "a", SecretKey: "b"},
		{Bucket: "UPPERCASE", Region: "us-east-1", AccessKey: "a", SecretKey: "b"},
		{Bucket: "valid-bucket", Region: "us-east-1.evil.com", AccessKey: "a", SecretKey: "b"},
		{Bucket: "valid-bucket", Region: "us-east-1", Endpoint: "https://user:pw@s3.example.com", AccessKey: "a", SecretKey: "b"},
		{Bucket: "valid-bucket", Region: "us-east-1", Endpoint: "https://s3.example.com?x=1", AccessKey: "a", SecretKey: "b"},
	} {
		if _, err := NewS3Client(badCfg, nil); err == nil {
			t.Errorf("NewS3Client(%+v) unexpectedly succeeded", badCfg)
		}
	}

	// 5. HybridPrivateKey.Zeroize() clears key material.
	kemCT, _, err := EncapsulateHybrid(pub, pqStreamKEMLabel)
	if err != nil {
		t.Fatal(err)
	}
	priv.Zeroize()
	if _, err := DecapsulateHybrid(priv, pqStreamKEMLabel, kemCT); !errors.Is(err, ErrInvalidPQPrivateKey) {
		t.Fatalf("expected ErrInvalidPQPrivateKey after Zeroize(), got: %v", err)
	}

	// 6. One-way `sync --delete` skips remote IsE2EE files instead of deleting them!
	const syncToken = "0x40_pat_sync_e2ee"
	mock := newMockServer(syncToken)
	e2ee := mock.seedE2EEFile("88888888-aaaa-bbbb-cccc-888888888888", "/vault/", "offline.0x40enc", "u/offline.enc", "fp-1", []byte("ct"), 2, fixedNow)
	plainRemote := mock.seedFile("99999999-aaaa-bbbb-cccc-999999999999", "/vault/", "obsolete.txt", []byte("old"), fixedNow)
	syncSrv := httptest.NewServer(mock.handler())
	defer syncSrv.Close()

	emptyLocal := t.TempDir()
	syncApp, syncOut, syncErr := newTestApp(syncSrv.URL, syncToken, nil, fixedNow)
	if err := syncApp.Run([]string{"sync", emptyLocal, "/vault", "--delete", "--json"}); err != nil {
		t.Fatalf("sync --delete failed: %v", err)
	}
	var sSum syncSummary
	if err := json.Unmarshal(syncOut.Bytes(), &sSum); err != nil {
		t.Fatal(err)
	}
	if sSum.Deleted != 1 || sSum.Skipped != 1 {
		t.Fatalf("expected 1 deleted (plain) and 1 skipped (E2EE), got %+v", sSum)
	}
	if !strings.Contains(syncErr.String(), "skipping deletion of E2EE file") {
		t.Errorf("expected E2EE protection warning on stderr, got: %q", syncErr.String())
	}
	mock.mu.Lock()
	_, e2eeStillPresent := mock.files[e2ee.ID]
	_, plainStillPresent := mock.files[plainRemote.ID]
	mock.mu.Unlock()
	if !e2eeStillPresent || plainStillPresent {
		t.Fatalf("expected E2EE file preserved (%v) and plain file deleted (%v)", e2eeStillPresent, !plainStillPresent)
	}

	// 7. sanitizeTerminalString strips CSI, OSC, C1 CSI, and control characters.
	dirty := "\x1b[31mRED\x1b[0m \x1b]0;pwned-title\x07 \u009b2Jhello\r\nworld"
	if got := sanitizeTerminalString(dirty); got != "RED  helloworld" {
		t.Errorf("sanitizeTerminalString = %q, want %q", got, "RED  helloworld")
	}
}
