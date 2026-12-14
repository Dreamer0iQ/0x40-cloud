package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// --- P1-3: 0x40 rescue --verify-only fails closed on missing (skipped) or failed objects ---

func TestP1_3_RescueVerifyOnlyFailsClosedOnMissingObjects(t *testing.T) {
	pub, priv, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	defer priv.Zeroize()

	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}

	sourceDir := t.TempDir()
	okPlain := []byte("verified-object-payload")
	okObjKey := "users/1/ok-file.enc"

	var cipherBuf bytes.Buffer
	if _, _, err := EncryptV2StreamForTest(kek, 1, okObjKey, int64(len(okPlain)), bytes.NewReader(okPlain), &cipherBuf); err != nil {
		t.Fatalf("EncryptV2StreamForTest: %v", err)
	}
	okDiskPath := filepath.Join(sourceDir, filepath.FromSlash(okObjKey))
	if err := os.MkdirAll(filepath.Dir(okDiskPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(okDiskPath, cipherBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	manifest := &RescueManifest{
		Format:          RescueManifestFormat,
		GeneratedAt:     time.Date(2026, 12, 14, 14, 0, 0, 0, time.UTC),
		InstanceVersion: "2.8.0",
		StorageBackend:  "local",
		KEKs: []RescueManifestKEK{
			{KEKID: 1, KeyB64: base64.StdEncoding.EncodeToString(kek)},
		},
		Users: []RescueManifestUser{
			{ID: 1, Username: "alice", Email: "alice@example.com"},
		},
		Files: []RescueManifestFile{
			{
				ID:           "11111111-1111-1111-1111-111111111111",
				UserID:       1,
				Username:     "alice",
				VirtualPath:  "/",
				OriginalName: "ok.txt",
				ObjectKey:    okObjKey,
				SHA256:       sha256Hex(okPlain),
				Size:         int64(len(okPlain)),
			},
			{
				ID:           "22222222-2222-2222-2222-222222222222",
				UserID:       1,
				Username:     "alice",
				VirtualPath:  "/",
				OriginalName: "missing.txt",
				ObjectKey:    "users/1/does-not-exist.enc",
				SHA256:       sha256Hex([]byte("gone")),
				Size:         4,
			},
		},
	}

	sealed, err := SealRescueManifest(pub, manifest)
	if err != nil {
		t.Fatalf("SealRescueManifest: %v", err)
	}
	manifestPath := filepath.Join(sourceDir, "_0x40", "manifest.enc")
	if err := os.MkdirAll(filepath.Dir(manifestPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, sealed, 0o600); err != nil {
		t.Fatal(err)
	}

	// Text mode: MUST return non-zero error on skipped/missing object in --verify-only.
	var stdout, stderr bytes.Buffer
	app := &App{Stdout: &stdout, Stderr: &stderr, Getenv: func(string) string { return "" }}
	err = app.Run([]string{"rescue", "--source", sourceDir, "--key", priv.Encode(), "--verify-only"})
	if err == nil {
		t.Fatalf("expected --verify-only to fail when object is missing; stdout=%s", stdout.String())
	}
	if !strings.Contains(stdout.String(), "Skipped:               1") || !strings.Contains(stdout.String(), "Verified:              1") {
		t.Errorf("expected summary in stdout, got:\n%s", stdout.String())
	}

	// JSON mode: MUST ALSO return non-zero error while emitting valid JSON summary with skipped=1.
	stdout.Reset()
	stderr.Reset()
	err = app.Run([]string{"--json", "rescue", "--source", sourceDir, "--key", priv.Encode(), "--verify-only"})
	if err == nil {
		t.Fatalf("expected --json --verify-only to fail when object is missing; stdout=%s", stdout.String())
	}
	var summary rescueSummary
	if jErr := json.Unmarshal(stdout.Bytes(), &summary); jErr != nil {
		t.Fatalf("invalid JSON summary: %v\nraw=%s", jErr, stdout.String())
	}
	if summary.Skipped != 1 || summary.Verified != 1 || !summary.VerifyOnly {
		t.Fatalf("unexpected JSON summary: %+v", summary)
	}
}

// --- P1-4: 0x40 keygen --out refuses overwrite unless --force is passed ---

func TestP1_4_KeygenRefusesOverwriteWithoutForce(t *testing.T) {
	dir := t.TempDir()
	kitPath := filepath.Join(dir, "recovery-kit.txt")

	var stdout, stderr bytes.Buffer
	app := &App{
		Stdout: &stdout,
		Stderr: &stderr,
		Getenv: func(string) string { return "" },
		Now:    func() time.Time { return time.Date(2026, 12, 14, 14, 0, 0, 0, time.UTC) },
	}

	// 1. First keygen --out succeeds and creates 0600 file.
	if err := app.Run([]string{"keygen", "--out", kitPath}); err != nil {
		t.Fatalf("initial keygen --out failed: %v", err)
	}
	origBytes, err := os.ReadFile(kitPath)
	if err != nil {
		t.Fatalf("read initial kit: %v", err)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(kitPath)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Errorf("kit perm = %04o, want 0600", st.Mode().Perm())
		}
	}

	// 2. Second keygen --out WITHOUT --force MUST fail and leave existing Recovery Kit untouched.
	stdout.Reset()
	stderr.Reset()
	err = app.Run([]string{"keygen", "--out", kitPath})
	if err == nil {
		t.Fatal("expected keygen --out to refuse overwriting existing file without --force")
	}
	if !strings.Contains(err.Error(), "--force") {
		t.Errorf("expected error mentioning --force, got: %v", err)
	}
	afterRefusal, err := os.ReadFile(kitPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(afterRefusal, origBytes) {
		t.Fatal("refused keygen --out modified existing Recovery Kit!")
	}

	// 3. keygen --out WITH --force succeeds and atomically replaces the file with a new keypair.
	stdout.Reset()
	stderr.Reset()
	if err := app.Run([]string{"keygen", "--out", kitPath, "--force"}); err != nil {
		t.Fatalf("keygen --out --force failed: %v", err)
	}
	newBytes, err := os.ReadFile(kitPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(newBytes, origBytes) {
		t.Fatal("expected keygen --out --force to generate a fresh Recovery Kit")
	}

	// 4. Symlink target MUST be refused even with --force.
	if runtime.GOOS != "windows" {
		victim := filepath.Join(dir, "victim.txt")
		_ = os.WriteFile(victim, []byte("precious"), 0o600)
		linkPath := filepath.Join(dir, "link-kit.txt")
		if err := os.Symlink(victim, linkPath); err == nil {
			if err := app.Run([]string{"keygen", "--out", linkPath, "--force"}); err == nil {
				t.Fatal("expected keygen --out --force to refuse symlink target")
			}
			got, _ := os.ReadFile(victim)
			if string(got) != "precious" {
				t.Fatalf("symlink victim was modified: %q", string(got))
			}
		}
	}
}

// --- P1-5: Context propagation into hashing, walking, cmdPut --share, and cmdDecrypt cleanup ---

func TestP1_5_ContextCancellationHashingWalkShareAndDecrypt(t *testing.T) {
	// 1. computeFileSHA256WithCache honors canceled context.
	dir := t.TempDir()
	bigPath := filepath.Join(dir, "blob.bin")
	if err := os.WriteFile(bigPath, bytes.Repeat([]byte("A"), 256*1024), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(bigPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}

	canceledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()

	if _, err := computeFileSHA256WithCache(canceledCtx, f, bigPath, st.Size(), st.ModTime().UnixNano(), ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("computeFileSHA256WithCache(canceled) err = %v, want context.Canceled", err)
	}

	// 2. hashFileSHA256InRoot and walkLocalSyncFilesInRoot honor canceled context.
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	if _, err := hashFileSHA256InRoot(canceledCtx, root, "blob.bin"); !errors.Is(err, context.Canceled) {
		t.Fatalf("hashFileSHA256InRoot(canceled) err = %v, want context.Canceled", err)
	}
	if _, _, err := walkLocalSyncFilesInRoot(canceledCtx, dir, root, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("walkLocalSyncFilesInRoot(canceled) err = %v, want context.Canceled", err)
	}

	// 3. cmdPut --share propagates ctx into CreateShareContext.
	const token = "0x40_pat_put_share_ctx"
	mock := newMockServer(token)
	shareCtx, cancelShare := context.WithCancel(context.Background())
	defer cancelShare()

	var shareHit atomic.Int32
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/share") {
			shareHit.Add(1)
			cancelShare()
			select {
			case <-r.Context().Done():
			case <-done:
			}
			return
		}
		mock.handler().ServeHTTP(w, r)
	}))
	defer func() {
		close(done)
		srv.Close()
	}()

	app, _, _ := newTestApp(srv.URL, token, nil, time.Now())
	app.WatchCtx = shareCtx
	uploadFile := filepath.Join(t.TempDir(), "small.txt")
	if err := os.WriteFile(uploadFile, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	err = app.Run([]string{"put", uploadFile, "/small.txt", "--share"})
	if err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cmdPut --share canceled err = %v, want context.Canceled", err)
	}
	if shareHit.Load() != 1 {
		t.Fatalf("expected share endpoint to be reached once, got %d", shareHit.Load())
	}

	// 4. cmdDecrypt registers signal/cancel context and removes partial .0x40-dec-*.tmp on cancel.
	pub, priv, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatal(err)
	}
	defer priv.Zeroize()

	objectKey := "users/1/interrupt-test.enc"
	plain := bytes.Repeat([]byte("secret-plaintext-chunk-"), 8192) // ~188 KiB (> multiple 64 KiB V2 chunks)
	var cipherBuf bytes.Buffer
	if _, _, err := EncryptV2StreamPQForTest(pub, objectKey, int64(len(plain)), bytes.NewReader(plain), &cipherBuf); err != nil {
		t.Fatal(err)
	}

	decCtx, cancelDec := context.WithCancel(context.Background())
	defer cancelDec()

	// Cancel context after reading header + first encrypted chunk so temp file is created and partially written.
	cancelReader := &cancelAfterBytesReader{
		r:      bytes.NewReader(cipherBuf.Bytes()),
		limit:  80 * 1024,
		cancel: cancelDec,
	}

	outDir := t.TempDir()
	outPath := filepath.Join(outDir, "decrypted.bin")
	var decStdout, decStderr bytes.Buffer
	decApp := &App{
		Stdin:    cancelReader,
		Stdout:   &decStdout,
		Stderr:   &decStderr,
		Getenv:   func(string) string { return "" },
		WatchCtx: decCtx,
	}
	err = decApp.Run([]string{"decrypt", "--key", priv.Encode(), "--object-key", objectKey, "-", outPath})
	if err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cmdDecrypt mid-stream cancel err = %v, want context.Canceled", err)
	}
	if _, statErr := os.Stat(outPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected no final output file after canceled decrypt, stat err = %v", statErr)
	}
	entries, err := os.ReadDir(outDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		t.Errorf("leftover temp plaintext file after canceled cmdDecrypt: %s", e.Name())
	}
}

type cancelAfterBytesReader struct {
	r        io.Reader
	limit    int64
	read     int64
	canceled bool
	cancel   context.CancelFunc
}

func (c *cancelAfterBytesReader) Read(p []byte) (int, error) {
	if len(p) > 4096 {
		p = p[:4096]
	}
	n, err := c.r.Read(p)
	c.read += int64(n)
	if !c.canceled && c.read >= c.limit {
		c.canceled = true
		c.cancel()
	}
	return n, err
}

// --- P2: ValidateHybridPublicKey rejects low-order X25519 points ---

func TestP2_ValidateHybridPublicKeyRejectsLowOrderX25519(t *testing.T) {
	pub, priv, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatal(err)
	}
	defer priv.Zeroize()

	if err := ValidateHybridPublicKey(pub); err != nil {
		t.Fatalf("valid hybrid public key failed validation: %v", err)
	}
	if _, err := ParseHybridPublicKey(pub.Encode()); err != nil {
		t.Fatalf("valid encoded hybrid public key failed parse: %v", err)
	}

	// Known Curve25519 low-order points (RFC 7748 Section 6.1).
	lowOrderPoints := [][32]byte{
		{}, // all-zero point
		{1},
		{0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00},
	}

	validRaw := pub.Bytes()
	for i, badX := range lowOrderPoints {
		crafted := append([]byte(nil), validRaw...)
		copy(crafted[10:42], badX[:])
		encoded := PQPublicKeyPrefix + base64.RawURLEncoding.EncodeToString(crafted)
		if _, err := ParseHybridPublicKey(encoded); !errors.Is(err, ErrInvalidPQPublicKey) {
			t.Errorf("case %d: ParseHybridPublicKey accepted low-order X25519 point (err=%v, want ErrInvalidPQPublicKey)", i, err)
		}
	}
}

// --- P2: 0x40 get <uuid> verifies SHA-256 via fetched metadata ---

func TestP2_GetByUUIDVerifiesSHA256(t *testing.T) {
	const token = "0x40_pat_uuid_sha"
	mock := newMockServer(token)
	ts := time.Date(2026, 12, 14, 14, 15, 0, 0, time.UTC)
	goodBody := []byte("integrity-protected payload fetched by UUID")
	item := mock.seedFile("99999999-1111-2222-3333-444444444444", "/vault/", "doc.txt", goodBody, ts)

	var corruptDownload atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if corruptDownload.Load() && r.Method == http.MethodGet && r.URL.Path == "/api/files/"+item.ID+"/download" {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", `attachment; filename="doc.txt"`)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("CORRUPTED-WIRE-BYTES"))
			return
		}
		mock.handler().ServeHTTP(w, r)
	}))
	defer srv.Close()

	app, stdout, _ := newTestApp(srv.URL, token, nil, ts)

	// 1. Valid UUID download succeeds and preserves OriginalName when dest is a directory.
	outDir := t.TempDir()
	if err := app.Run([]string{"get", item.ID, outDir}); err != nil {
		t.Fatalf("get <uuid> valid failed: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(outDir, "doc.txt"))
	if err != nil || !bytes.Equal(got, goodBody) {
		t.Fatalf("get <uuid> content = (%q, %v), want %q", got, err, goodBody)
	}

	// 2. Corrupted download by UUID to file MUST fail SHA-256 verification and leave no output/temp file!
	corruptDownload.Store(true)
	corruptDir := t.TempDir()
	corruptOut := filepath.Join(corruptDir, "doc.txt")
	err = app.Run([]string{"get", item.ID, corruptOut})
	if err == nil || !strings.Contains(err.Error(), "SHA-256 verification failed") {
		t.Fatalf("expected SHA-256 verification failure on corrupted get <uuid> file, got: %v", err)
	}
	entries, _ := os.ReadDir(corruptDir)
	if len(entries) != 0 {
		t.Errorf("expected zero files in dir after failed UUID SHA-256 check, found %d", len(entries))
	}

	// 3. Corrupted download by UUID to stdout ("-") MUST ALSO fail SHA-256 verification!
	stdout.Reset()
	err = app.Run([]string{"get", item.ID, "-"})
	if err == nil || !strings.Contains(err.Error(), "SHA-256 verification failed") {
		t.Fatalf("expected SHA-256 verification failure on corrupted get <uuid> -, got: %v", err)
	}
}

// --- P2: bisync uploadLocal (size, mtime) TOCTOU guard and res.File.SHA256 persistence ---

func TestP2_BisyncUploadLocalTOCTOUAndServerSHA256(t *testing.T) {
	const token = "0x40_pat_bisync_toctou_upload"
	mock := newMockServer(token)
	ts := time.Date(2026, 12, 14, 14, 30, 0, 0, time.UTC)

	localDir := t.TempDir()
	aPath := filepath.Join(localDir, "a-trigger.txt")
	bPath := filepath.Join(localDir, "b-mutated.txt")
	if err := os.WriteFile(aPath, []byte("trigger-upload"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bPath, []byte("initial-b-content"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Server overrides SHA256 on uploaded file for a-trigger.txt AND mutates b-mutated.txt
	// concurrently while a-trigger.txt is uploading (after walkLocalSyncFilesInRoot has completed).
	const serverCanonicalSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	var uploadCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/files/upload" {
			n := uploadCount.Add(1)
			if n == 1 {
				// Concurrently mutate b-mutated.txt before uploadLocal opens it!
				_ = os.WriteFile(bPath, []byte("CONCURRENTLY-EDITED-LONGER-CONTENT"), 0o644)
				newTime := time.Now().Add(5 * time.Second)
				_ = os.Chtimes(bPath, newTime, newTime)

				// Parse multipart and return custom server SHA256.
				if err := r.ParseMultipartForm(32 << 20); err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
					return
				}
				f, hdr, err := r.FormFile("file")
				if err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing file"})
					return
				}
				data, _ := io.ReadAll(f)
				_ = f.Close()
				item := &FileItem{
					ID:           "11111111-aaaa-bbbb-cccc-000000000001",
					OriginalName: hdr.Filename,
					VirtualPath:  normalizeDirPath(r.FormValue("virtual_path")),
					SHA256:       serverCanonicalSHA,
					Size:         int64(len(data)),
					CreatedAt:    ts,
					UpdatedAt:    ts,
				}
				writeJSON(w, http.StatusCreated, item)
				return
			}
		}
		mock.handler().ServeHTTP(w, r)
	}))
	defer srv.Close()

	app, _, stderr := newTestApp(srv.URL, token, nil, ts)
	if err := app.Run([]string{"bisync", localDir, "/sync"}); err != nil {
		t.Fatalf("bisync failed: %v", err)
	}

	// b-mutated.txt MUST have been skipped due to pre-upload (size, mtime) TOCTOU guard!
	if uploadCount.Load() != 1 {
		t.Fatalf("expected only 1 upload (a-trigger.txt) and TOCTOU skip on b-mutated.txt, got %d uploads", uploadCount.Load())
	}
	if !strings.Contains(stderr.String(), "modified concurrently during bisync") {
		t.Errorf("expected concurrent modification warning in stderr, got:\n%s", stderr.String())
	}

	// Saved bisync state MUST store res.File.SHA256 for a-trigger.txt and MUST NOT contain b-mutated.txt.
	st, err := loadBisyncState(filepath.Join(localDir, BisyncStateFilename))
	if err != nil {
		t.Fatalf("loadBisyncState: %v", err)
	}
	entryA, ok := st.Files["a-trigger.txt"]
	if !ok {
		t.Fatalf("missing a-trigger.txt in bisync state: %+v", st.Files)
	}
	if entryA.SHA256 != serverCanonicalSHA {
		t.Fatalf("bisync state SHA256 for a-trigger.txt = %q, want server res.File.SHA256 %q", entryA.SHA256, serverCanonicalSHA)
	}
	if _, leakedB := st.Files["b-mutated.txt"]; leakedB {
		t.Fatalf("skipped concurrently modified b-mutated.txt should not be recorded in bisync state")
	}
}
