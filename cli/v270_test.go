package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

// --- P1-9: Full Signal / Context Cancellation (including 429 Retry-After backoff) ---

func TestClientRetryAfterCancelsImmediatelyOnContext(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Retry-After", "60")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":"rate limited"}`))
	}))
	defer srv.Close()

	client, err := NewClient(srv.URL, "0x40_pat_cancel_test", nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(60 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	_, err = client.GetAllFilesContext(ctx)
	elapsed := time.Since(start)

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("GetAllFilesContext err = %v, want context.Canceled", err)
	}
	if elapsed >= 2*time.Second {
		t.Fatalf("cancellation during 60s Retry-After took %v (expected < 2s)", elapsed)
	}
	if hits.Load() != 1 {
		t.Errorf("expected 1 attempt before backoff cancel, got %d", hits.Load())
	}
}

func TestS3ClientRetryAfterCancelsImmediatelyOnContext(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`<Error><Code>SlowDown</Code></Error>`))
	}))
	defer srv.Close()

	s3c, err := NewS3Client(S3Config{
		Bucket:       "test-bucket",
		Endpoint:     srv.URL,
		Region:       "us-east-1",
		AccessKey:    "AKIA_TEST",
		SecretKey:    "SECRET_TEST",
		UsePathStyle: true,
	}, srv.Client())
	if err != nil {
		t.Fatalf("NewS3Client: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(60 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	_, _, err = s3c.GetObject(ctx, "_0x40/manifest.enc")
	elapsed := time.Since(start)

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("S3Client.GetObject err = %v, want context.Canceled", err)
	}
	if elapsed >= 2*time.Second {
		t.Fatalf("S3 cancellation during 60s Retry-After took %v (expected < 2s)", elapsed)
	}
	if hits.Load() != 1 {
		t.Errorf("expected 1 S3 attempt before backoff cancel, got %d", hits.Load())
	}
}

func TestDirectUploadDownloadAndBisyncCancelOnContext(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "60")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":"rate limited"}`))
	}))
	defer srv.Close()

	client, err := NewClient(srv.URL, "0x40_pat_cancel_ops", nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	// 1. Direct upload cancel during Retry-After backoff
	ctx1, cancel1 := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel1()
	}()
	start := time.Now()
	_, err = client.UploadFileDirectContext(ctx1, "a.txt", "/", bytes.NewReader([]byte("hello")), 5, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("UploadFileDirectContext err = %v, want context.Canceled", err)
	}
	if time.Since(start) >= 2*time.Second {
		t.Fatalf("UploadFileDirectContext cancel took too long: %v", time.Since(start))
	}

	// 2. Download cancel during Retry-After backoff
	ctx2, cancel2 := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel2()
	}()
	start = time.Now()
	err = client.DownloadFileContext(ctx2, "11111111-1111-1111-1111-111111111111", io.Discard)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("DownloadFileContext err = %v, want context.Canceled", err)
	}
	if time.Since(start) >= 2*time.Second {
		t.Fatalf("DownloadFileContext cancel took too long: %v", time.Since(start))
	}

	// 3. Bisync cancel during remote listing 429 Retry-After
	ctx3, cancel3 := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel3()
	}()
	app, _, _ := newTestApp(srv.URL, "0x40_pat_cancel_ops", nil, time.Now())
	app.WatchCtx = ctx3
	localDir := t.TempDir()
	start = time.Now()
	err = app.Run([]string{"bisync", localDir, "/sync"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("bisync err = %v, want context.Canceled", err)
	}
	if time.Since(start) >= 2*time.Second {
		t.Fatalf("bisync cancel took too long: %v", time.Since(start))
	}
}

// --- P1-10: Confine .0x40-statcache.json inside os.Root ---

func TestStatCacheRootConfinementSymlinkAndSizeGuard(t *testing.T) {
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.json")
	if err := os.WriteFile(outsideFile, []byte(`{"leaked":{"size":1,"mod_time_unix_nano":1,"sha256":"abc"}}`), 0o600); err != nil {
		t.Fatalf("write outsideFile: %v", err)
	}

	syncDir := t.TempDir()
	symlinkPath := filepath.Join(syncDir, StatCacheFilename)
	if err := os.Symlink(outsideFile, symlinkPath); err != nil {
		t.Skipf("symlink creation not permitted in this environment: %v", err)
	}

	root, err := os.OpenRoot(syncDir)
	if err != nil {
		t.Fatalf("os.OpenRoot: %v", err)
	}
	defer root.Close()

	if _, err := LoadStatCacheFromRoot(root, StatCacheFilename); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("LoadStatCacheFromRoot on symlink = %v, want symlink rejection error", err)
	}

	// Remove symlink, write oversized (> 16 MiB) statcache and confirm bounded read error.
	if err := os.Remove(symlinkPath); err != nil {
		t.Fatalf("remove symlink: %v", err)
	}
	oversized, err := os.Create(symlinkPath)
	if err != nil {
		t.Fatalf("create oversized statcache: %v", err)
	}
	if err := oversized.Truncate(maxStatCacheBytes + 4096); err != nil {
		_ = oversized.Close()
		t.Fatalf("truncate oversized statcache: %v", err)
	}
	_ = oversized.Close()

	if _, err := LoadStatCacheFromRoot(root, StatCacheFilename); err == nil || !strings.Contains(err.Error(), "safety limit") {
		t.Fatalf("LoadStatCacheFromRoot on >16 MiB file = %v, want safety limit error", err)
	}

	// Remove oversized file, save valid statcache inside root and verify 0600 permissions + reload.
	if err := os.Remove(symlinkPath); err != nil {
		t.Fatalf("remove oversized statcache: %v", err)
	}
	sc, err := LoadStatCacheFromRoot(root, StatCacheFilename)
	if err != nil {
		t.Fatalf("LoadStatCacheFromRoot empty: %v", err)
	}
	sc.Put("docs/a.txt", 42, 123456, "deadbeef")
	if err := sc.Save(); err != nil {
		t.Fatalf("StatCache.Save inside os.Root: %v", err)
	}

	if runtime.GOOS != "windows" {
		st, err := os.Lstat(symlinkPath)
		if err != nil {
			t.Fatalf("Lstat saved statcache: %v", err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Errorf("saved statcache mode = %04o, want 0600", st.Mode().Perm())
		}
	}

	reloaded, err := LoadStatCacheFromRoot(root, StatCacheFilename)
	if err != nil {
		t.Fatalf("reload StatCacheFromRoot: %v", err)
	}
	if got, ok := reloaded.Lookup("docs/a.txt", 42, 123456); !ok || got != "deadbeef" {
		t.Fatalf("reloaded lookup = (%q, %v), want (deadbeef, true)", got, ok)
	}
}

// --- P1-11: Linux X11 xclip Forked Daemon Clipboard Hang Fix ---

func TestCopyToClipboardForkedXclipDoesNotHang(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("xclip daemon fork test is Linux-specific")
	}

	binDir := t.TempDir()
	capturedFile := filepath.Join(binDir, "clipboard.txt")
	xclipPath := filepath.Join(binDir, "xclip")

	// Simulate real xclip behavior: read stdin, fork a background process that stays alive
	// holding inherited stdout/stderr descriptors, and exit immediately.
	// If copyToClipboard used CombinedOutput() with pipes, Wait() would block for the full 5s timeout!
	script := fmt.Sprintf(`#!/bin/sh
cat > %q
sleep 15 &
exit 0
`, capturedFile)
	if err := os.WriteFile(xclipPath, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake xclip: %v", err)
	}

	origPath := os.Getenv("PATH")
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+origPath)

	want := "https://cloud.example.com/share/v270token"
	start := time.Now()
	tool, err := copyToClipboard(want, func(k string) string {
		if k == "WAYLAND_DISPLAY" {
			return ""
		}
		return os.Getenv(k)
	})
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("copyToClipboard failed: %v", err)
	}
	if tool != "xclip" {
		t.Errorf("clipboard tool = %q, want xclip", tool)
	}
	if elapsed >= 2*time.Second {
		t.Fatalf("copyToClipboard hung on forked xclip child (%v)", elapsed)
	}

	gotBytes, err := os.ReadFile(capturedFile)
	if err != nil {
		t.Fatalf("read captured clipboard file: %v", err)
	}
	if string(gotBytes) != want {
		t.Errorf("captured clipboard = %q, want %q", string(gotBytes), want)
	}
}

// --- P2: --token-stdin & OX40_TOKEN in cmdLogin ---

func TestLoginTokenStdinAndEnv(t *testing.T) {
	const token = "0x40_pat_stdin_secret"
	mock := newMockServer(token)
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	// 1. --token-stdin
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	var stdout, stderr bytes.Buffer
	app := &App{
		Stdin:      strings.NewReader(token + "\n"),
		Stdout:     &stdout,
		Stderr:     &stderr,
		ConfigPath: cfgPath,
		Getenv:     func(string) string { return "" },
	}
	if err := app.Run([]string{"login", "--url", srv.URL, "--token-stdin"}); err != nil {
		t.Fatalf("login --token-stdin failed: %v", err)
	}
	emptyEnv := func(string) string { return "" }
	cfg, err := LoadConfig(cfgPath, emptyEnv)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Token != token || cfg.URL != srv.URL {
		t.Fatalf("saved config = %+v, want url=%s token=%s", cfg, srv.URL, token)
	}

	// 2. Mutual exclusion: --token and --token-stdin
	app.Stdin = strings.NewReader(token + "\n")
	if err := app.Run([]string{"login", "--url", srv.URL, "--token", token, "--token-stdin"}); err == nil || !strings.Contains(err.Error(), "cannot be used together") {
		t.Fatalf("expected mutual exclusion error for --token + --token-stdin, got: %v", err)
	}

	// 3. OX40_URL + OX40_TOKEN fallback
	cfgPath2 := filepath.Join(t.TempDir(), "config2.json")
	stdout.Reset()
	stderr.Reset()
	app2 := &App{
		Stdin:      strings.NewReader(""),
		Stdout:     &stdout,
		Stderr:     &stderr,
		ConfigPath: cfgPath2,
		Getenv: func(k string) string {
			switch k {
			case EnvURL:
				return srv.URL
			case EnvToken:
				return token
			default:
				return ""
			}
		},
	}
	if err := app2.Run([]string{"login"}); err != nil {
		t.Fatalf("login via OX40_URL/OX40_TOKEN failed: %v", err)
	}
	cfg2, err := LoadConfig(cfgPath2, emptyEnv)
	if err != nil {
		t.Fatalf("LoadConfig2: %v", err)
	}
	if cfg2.Token != token || cfg2.URL != srv.URL {
		t.Fatalf("saved config2 = %+v", cfg2)
	}
}

// --- P2: --key-stdin & OX40_PQ_KEY across get, decrypt, rescue ---

func TestPQKeyStdinAndEnvAcrossGetDecryptRescue(t *testing.T) {
	pub, priv, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	defer priv.Zeroize()
	privStr := priv.Encode()

	plaintext := []byte("v2.7.0 zero-knowledge payload delivered via stdin/env PQ key")
	objectKey := "users/1/e2ee-v270.0x40enc"
	var cipherBuf bytes.Buffer
	_, plainSHA, err := EncryptV2StreamPQCompressedForTest(pub, objectKey, bytes.NewReader(plaintext), &cipherBuf)
	if err != nil {
		t.Fatalf("EncryptV2StreamPQ: %v", err)
	}
	cipherBytes := cipherBuf.Bytes()

	// 1. decrypt --key-stdin
	encPath := filepath.Join(t.TempDir(), "secret.0x40enc")
	decPath := filepath.Join(t.TempDir(), "plain.txt")
	if err := os.WriteFile(encPath, cipherBytes, 0o600); err != nil {
		t.Fatalf("write encPath: %v", err)
	}
	var stdout, stderr bytes.Buffer
	app := &App{
		Stdin:  strings.NewReader(privStr + "\n"),
		Stdout: &stdout,
		Stderr: &stderr,
		Getenv: func(string) string { return "" },
	}
	if err := app.Run([]string{"decrypt", "--key-stdin", "--object-key", objectKey, encPath, decPath}); err != nil {
		t.Fatalf("decrypt --key-stdin failed: %v", err)
	}
	gotPlain, err := os.ReadFile(decPath)
	if err != nil {
		t.Fatalf("read decPath: %v", err)
	}
	if !bytes.Equal(gotPlain, plaintext) {
		t.Fatalf("decrypted content mismatch: got %q, want %q", gotPlain, plaintext)
	}

	// decrypt --key-stdin with '-' input must fail clearly
	app.Stdin = strings.NewReader(privStr + "\n")
	if err := app.Run([]string{"decrypt", "--key-stdin", "--object-key", objectKey, "-", decPath}); err == nil || !strings.Contains(err.Error(), "stdin") {
		t.Fatalf("expected error when combining --key-stdin with '-' input, got: %v", err)
	}

	// 2. decrypt via OX40_PQ_KEY env var
	decPath2 := filepath.Join(t.TempDir(), "plain-env.txt")
	appEnv := &App{
		Stdin:  strings.NewReader(""),
		Stdout: &stdout,
		Stderr: &stderr,
		Getenv: func(k string) string {
			if k == EnvPQKey {
				return privStr
			}
			return ""
		},
	}
	if err := appEnv.Run([]string{"decrypt", "--object-key", objectKey, encPath, decPath2}); err != nil {
		t.Fatalf("decrypt via OX40_PQ_KEY failed: %v", err)
	}
	if got2, _ := os.ReadFile(decPath2); !bytes.Equal(got2, plaintext) {
		t.Fatalf("decrypt via OX40_PQ_KEY content mismatch")
	}

	// 3. get --key-stdin & get via OX40_PQ_KEY
	const token = "0x40_pat_e2ee_keystdin"
	mock := newMockServer(token)
	ts := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	mock.seedE2EEFile("eeeeeeee-1111-2222-3333-444444444444", "/vault/", "secret.txt", objectKey, pub.Fingerprint(), cipherBytes, int64(len(plaintext)), ts)
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	appGet, _, _ := newTestApp(srv.URL, token, nil, ts)
	appGet.Stdin = strings.NewReader(privStr + "\n")
	outGet := filepath.Join(t.TempDir(), "get-stdin.txt")
	if err := appGet.Run([]string{"get", "--key-stdin", "/vault/secret.txt", outGet}); err != nil {
		t.Fatalf("get --key-stdin failed: %v", err)
	}
	if got, _ := os.ReadFile(outGet); !bytes.Equal(got, plaintext) {
		t.Fatalf("get --key-stdin content mismatch: got %q", got)
	}

	appGetEnv, _, _ := newTestApp(srv.URL, token, nil, ts)
	origGetenv := appGetEnv.Getenv
	appGetEnv.Getenv = func(k string) string {
		if k == EnvPQKey {
			return privStr
		}
		if origGetenv != nil {
			return origGetenv(k)
		}
		return ""
	}
	outGetEnv := filepath.Join(t.TempDir(), "get-env.txt")
	if err := appGetEnv.Run([]string{"get", "/vault/secret.txt", outGetEnv}); err != nil {
		t.Fatalf("get via OX40_PQ_KEY failed: %v", err)
	}
	if got, _ := os.ReadFile(outGetEnv); !bytes.Equal(got, plaintext) {
		t.Fatalf("get via OX40_PQ_KEY content mismatch")
	}

	// 4. rescue --key-stdin & rescue via OX40_PQ_KEY
	srcDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(srcDir, "_0x40"), 0o700); err != nil {
		t.Fatalf("mkdir _0x40: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(srcDir, "users", "1"), 0o700); err != nil {
		t.Fatalf("mkdir users/1: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, filepath.FromSlash(objectKey)), cipherBytes, 0o600); err != nil {
		t.Fatalf("write object: %v", err)
	}
	kek := bytes.Repeat([]byte{0x42}, streamKeySize)
	manifest := &RescueManifest{
		Format:          RescueManifestFormat,
		GeneratedAt:     ts,
		InstanceVersion: "2.7.0",
		StorageBackend:  "local",
		KEKs:            []RescueManifestKEK{{KEKID: 1, KeyB64: base64.StdEncoding.EncodeToString(kek)}},
		Users:           []RescueManifestUser{{ID: 1, Username: "alice"}},
		Files: []RescueManifestFile{{
			ID:           "f1",
			UserID:       1,
			Username:     "alice",
			VirtualPath:  "/vault/",
			OriginalName: "secret.txt",
			ObjectKey:    objectKey,
			SHA256:       plainSHA,
			Size:         int64(len(plaintext)),
			IsE2EE:       true,
		}},
	}
	sealed, err := SealRescueManifest(pub, manifest)
	if err != nil {
		t.Fatalf("SealRescueManifest: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "_0x40", "manifest.enc"), sealed, 0o600); err != nil {
		t.Fatalf("write manifest.enc: %v", err)
	}

	appRescue := &App{
		Stdin:  strings.NewReader(privStr + "\n"),
		Stdout: &bytes.Buffer{},
		Stderr: &bytes.Buffer{},
		Getenv: func(string) string { return "" },
	}
	if err := appRescue.Run([]string{"rescue", "--source", srcDir, "--key-stdin", "--verify-only"}); err != nil {
		t.Fatalf("rescue --key-stdin --verify-only failed: %v", err)
	}

	appRescueEnv := &App{
		Stdin:  strings.NewReader(""),
		Stdout: &bytes.Buffer{},
		Stderr: &bytes.Buffer{},
		Getenv: func(k string) string {
			if k == EnvPQKey {
				return privStr
			}
			return ""
		},
	}
	if err := appRescueEnv.Run([]string{"rescue", "--source", srcDir, "--verify-only"}); err != nil {
		t.Fatalf("rescue via OX40_PQ_KEY --verify-only failed: %v", err)
	}
}

// --- P2: LoadConfigWithWarn 0o077 permission warning + 1 MiB cap ---

func TestLoadConfigPermissionsWarningAndSizeLimit(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"url":"https://cloud.example.com","token":"0x40_pat_perm"}`), 0o644); err != nil {
		t.Fatalf("write config.json: %v", err)
	}

	emptyEnv := func(string) string { return "" }
	var warnBuf bytes.Buffer
	cfg, err := LoadConfigWithWarn(cfgPath, emptyEnv, &warnBuf)
	if err != nil {
		t.Fatalf("LoadConfigWithWarn: %v", err)
	}
	if cfg.Token != "0x40_pat_perm" {
		t.Fatalf("cfg.Token = %q", cfg.Token)
	}
	if runtime.GOOS != "windows" {
		if !strings.Contains(warnBuf.String(), "permissions") {
			t.Errorf("expected loose permission warning on 0644 config.json, got stderr=%q", warnBuf.String())
		}
	}

	// Oversized > 1 MiB config file must be rejected cleanly.
	bigCfg := filepath.Join(dir, "big-config.json")
	f, err := os.Create(bigCfg)
	if err != nil {
		t.Fatalf("create big config: %v", err)
	}
	if err := f.Truncate(maxConfigFileBytes + 1024); err != nil {
		_ = f.Close()
		t.Fatalf("truncate big config: %v", err)
	}
	_ = f.Close()

	if _, err := LoadConfigWithWarn(bigCfg, emptyEnv, io.Discard); err == nil || !strings.Contains(err.Error(), "safety limit") {
		t.Fatalf("LoadConfigWithWarn on >1 MiB config = %v, want safety limit error", err)
	}
}

// --- P2: cmdGet MkdirAll parent dirs + SHA-256 verification on non-E2EE downloads ---

func TestGetCreatesNestedParentDirsAndVerifiesSHA256(t *testing.T) {
	const token = "0x40_pat_get_sha"
	mock := newMockServer(token)
	ts := time.Date(2026, 12, 14, 12, 30, 0, 0, time.UTC)
	goodBody := []byte("verified download content")
	mock.seedFile("11111111-2222-3333-4444-555555555555", "/docs/", "report.txt", goodBody, ts)

	var corrupt atomic.Bool
	baseHandler := mock.handler()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if corrupt.Load() && strings.HasSuffix(r.URL.Path, "/download") {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", `attachment; filename="report.txt"`)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("TAMPERED BYTES!"))
			return
		}
		baseHandler.ServeHTTP(w, r)
	}))
	defer srv.Close()

	app, _, _ := newTestApp(srv.URL, token, nil, ts)

	// 1. Nested non-existent parent directories are created automatically.
	nestedDest := filepath.Join(t.TempDir(), "a", "b", "c", "report.txt")
	if err := app.Run([]string{"get", "/docs/report.txt", nestedDest}); err != nil {
		t.Fatalf("get into nested missing dir failed: %v", err)
	}
	got, err := os.ReadFile(nestedDest)
	if err != nil || !bytes.Equal(got, goodBody) {
		t.Fatalf("nested download content = %q (err=%v), want %q", got, err, goodBody)
	}

	// 2. Corrupted body triggers SHA-256 verification error and leaves destination untouched.
	corrupt.Store(true)
	corruptDest := filepath.Join(t.TempDir(), "should-not-exist.txt")
	err = app.Run([]string{"get", "/docs/report.txt", corruptDest})
	if err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("expected SHA-256 integrity error on corrupted download, got: %v", err)
	}
	if _, statErr := os.Stat(corruptDest); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("corrupted download must not leave destination file behind, stat err = %v", statErr)
	}

	// 3. Corrupted body on stdout ('-') also reports SHA-256 integrity mismatch.
	err = app.Run([]string{"get", "/docs/report.txt", "-"})
	if err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("expected SHA-256 integrity error on corrupted stdout download, got: %v", err)
	}
}

// --- P2: bisync downloadRemote verifies SHA-256 before rename ---

func TestBisyncRejectsCorruptedDownloadSHA256(t *testing.T) {
	const token = "0x40_pat_bisync_sha"
	mock := newMockServer(token)
	ts := time.Date(2026, 12, 14, 13, 0, 0, 0, time.UTC)
	mock.seedFile("22222222-2222-3333-4444-555555555555", "/sync/", "notes.txt", []byte("legitimate remote text"), ts)

	baseHandler := mock.handler()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/download") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("corrupted-in-transit"))
			return
		}
		baseHandler.ServeHTTP(w, r)
	}))
	defer srv.Close()

	localDir := t.TempDir()
	app, _, _ := newTestApp(srv.URL, token, nil, ts)
	err := app.Run([]string{"bisync", localDir, "/sync"})
	if err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("expected bisync SHA-256 mismatch error, got: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(localDir, "notes.txt")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("corrupted bisync download should not create notes.txt, statErr=%v", statErr)
	}
}

// --- P2: completeUploadHTTPClient 10m ResponseHeaderTimeout & bounded cancelUploadBestEffort ---

func TestCompleteUploadHTTPClientAndBoundedCancelUpload(t *testing.T) {
	client, err := NewClient("https://cloud.example.com", "0x40_pat_timeouts", nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	origTr, ok := client.HTTPClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport")
	}
	origTimeout := origTr.ResponseHeaderTimeout
	if origTimeout != 2*time.Minute {
		t.Fatalf("default ResponseHeaderTimeout = %v, want 2m", origTimeout)
	}

	completeClient, cleanup := client.completeUploadHTTPClient()
	defer cleanup()

	compTr, ok := completeClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("completeUploadHTTPClient transport is not *http.Transport")
	}
	if compTr.ResponseHeaderTimeout != 10*time.Minute {
		t.Errorf("completeClient ResponseHeaderTimeout = %v, want 10m", compTr.ResponseHeaderTimeout)
	}
	if origTr.ResponseHeaderTimeout != origTimeout {
		t.Errorf("original transport ResponseHeaderTimeout was mutated to %v", origTr.ResponseHeaderTimeout)
	}

	// Verify cancelUploadBestEffort attaches a bounded context deadline (<= cancelUploadTimeout).
	var (
		gotMethod   string
		gotPath     string
		hadDeadline bool
		remaining   time.Duration
	)
	client.HTTPClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			gotMethod = req.Method
			gotPath = req.URL.Path
			var dl time.Time
			dl, hadDeadline = req.Context().Deadline()
			if hadDeadline {
				remaining = time.Until(dl)
			}
			return &http.Response{
				StatusCode: http.StatusNoContent,
				Body:       io.NopCloser(strings.NewReader("")),
				Header:     make(http.Header),
			}, nil
		}),
	}
	client.cancelUploadBestEffort("up-12345")
	if gotMethod != http.MethodDelete || gotPath != "/api/files/uploads/up-12345" {
		t.Fatalf("cancelUploadBestEffort sent %s %s", gotMethod, gotPath)
	}
	if !hadDeadline {
		t.Fatal("cancelUploadBestEffort must attach a context deadline")
	}
	if remaining <= 0 || remaining > cancelUploadTimeout+time.Second {
		t.Errorf("cancelUploadBestEffort deadline remaining = %v, want within (0, %v]", remaining, cancelUploadTimeout)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

// --- P2: <= 255-byte clamping for .conflict-<ts> and rescue .vN filenames ---

func TestClampFilenameWithSuffixConflictAndRescueVersions(t *testing.T) {
	now := time.Date(2026, 12, 14, 15, 30, 0, 0, time.UTC)
	localDir := t.TempDir()
	root, err := os.OpenRoot(localDir)
	if err != nil {
		t.Fatalf("os.OpenRoot: %v", err)
	}
	defer root.Close()

	// 1. Long ASCII filename (250 bytes) + .conflict-<ts>
	longASCII := strings.Repeat("a", 246) + ".txt"
	candASCII, err := makeConflictRelPathInRoot(root, "sub/"+longASCII, now)
	if err != nil {
		t.Fatalf("makeConflictRelPathInRoot ASCII: %v", err)
	}
	baseASCII := filepath.Base(filepath.FromSlash(candASCII))
	if len(baseASCII) > maxFilenameBytes {
		t.Fatalf("clamped ASCII conflict basename len = %d > %d: %q", len(baseASCII), maxFilenameBytes, baseASCII)
	}
	if !strings.Contains(baseASCII, ".conflict-20261214-153000") || !strings.HasSuffix(baseASCII, ".txt") {
		t.Errorf("clamped ASCII conflict basename lost suffix/ext: %q", baseASCII)
	}

	// 2. Long multi-byte UTF-8 filename (84 Japanese chars = 252 bytes) + .conflict-<ts>
	longUTF8 := strings.Repeat("日", 82) + ".pdf"
	candUTF8, err := makeConflictRelPathInRoot(root, longUTF8, now)
	if err != nil {
		t.Fatalf("makeConflictRelPathInRoot UTF-8: %v", err)
	}
	if len(candUTF8) > maxFilenameBytes {
		t.Fatalf("clamped UTF-8 conflict len = %d > %d", len(candUTF8), maxFilenameBytes)
	}
	if !utf8.ValidString(candUTF8) {
		t.Fatalf("clamped UTF-8 conflict filename is invalid UTF-8: %q", candUTF8)
	}
	if !strings.Contains(candUTF8, ".conflict-20261214-153000") || !strings.HasSuffix(candUTF8, ".pdf") {
		t.Errorf("clamped UTF-8 conflict lost suffix/ext: %q", candUTF8)
	}

	// 3. Rescue .vN versioned filename clamping end-to-end
	pub, priv, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	defer priv.Zeroize()
	privStr := priv.Encode()

	srcDir := t.TempDir()
	outDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(srcDir, "_0x40"), 0o700)
	_ = os.MkdirAll(filepath.Join(srcDir, "users", "1"), 0o700)

	verPlain := []byte("historical version with very long filename")
	verObjKey := "users/1/longver.0x40enc"
	var encBuf bytes.Buffer
	_, verSHA, err := EncryptV2StreamPQCompressedForTest(pub, verObjKey, bytes.NewReader(verPlain), &encBuf)
	if err != nil {
		t.Fatalf("EncryptV2StreamPQ: %v", err)
	}
	_ = os.WriteFile(filepath.Join(srcDir, filepath.FromSlash(verObjKey)), encBuf.Bytes(), 0o600)

	longOrigName := strings.Repeat("x", 254)
	manifest := &RescueManifest{
		Format:          RescueManifestFormat,
		GeneratedAt:     now,
		InstanceVersion: "2.7.0",
		StorageBackend:  "local",
		Users:           []RescueManifestUser{{ID: 1, Username: "alice"}},
		Versions: []RescueManifestVersion{{
			ID:            "v123",
			FileID:        "f1",
			UserID:        1,
			Username:      "alice",
			VersionNumber: 123,
			VirtualPath:   "/docs/",
			OriginalName:  longOrigName,
			ObjectKey:     verObjKey,
			SHA256:        verSHA,
			Size:          int64(len(verPlain)),
			CreatedAt:     now,
		}},
	}
	sealed, err := SealRescueManifest(pub, manifest)
	if err != nil {
		t.Fatalf("SealRescueManifest: %v", err)
	}
	_ = os.WriteFile(filepath.Join(srcDir, "_0x40", "manifest.enc"), sealed, 0o600)

	app := &App{
		Stdin:  strings.NewReader(""),
		Stdout: &bytes.Buffer{},
		Stderr: &bytes.Buffer{},
		Getenv: func(string) string { return "" },
	}
	if err := app.Run([]string{"rescue", "--source", srcDir, "--key", privStr, "--out", outDir, "--versions"}); err != nil {
		t.Fatalf("rescue --versions with 254-byte filename failed: %v", err)
	}

	entries, err := os.ReadDir(filepath.Join(outDir, "_versions", "alice", "docs"))
	if err != nil {
		t.Fatalf("ReadDir restored versions: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 restored version file, got %d", len(entries))
	}
	restoredName := entries[0].Name()
	if len(restoredName) > maxFilenameBytes {
		t.Fatalf("restored version name len = %d > %d", len(restoredName), maxFilenameBytes)
	}
	if !strings.HasSuffix(restoredName, ".v123") {
		t.Errorf("restored version name %q missing .v123 suffix", restoredName)
	}
}

// --- P2: Lockfile-guarded concurrent uploads.json persistence ---

func TestConcurrentUploadSessionPersistenceLockfile(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "uploads.json")
	now := time.Date(2026, 12, 14, 16, 0, 0, 0, time.UTC)
	const workers = 16

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			key := fmt.Sprintf("session-%02d", idx)
			saveUploadSession(storePath, key, persistedUploadSession{
				UploadID:   fmt.Sprintf("upload-%02d", idx),
				ServerURL:  "https://cloud.example.com",
				LocalPath:  fmt.Sprintf("/tmp/file-%02d.bin", idx),
				RemotePath: fmt.Sprintf("/file-%02d.bin", idx),
				Size:       10 * 1024 * 1024,
				ChunkSize:  DefaultChunkSize,
				CreatedAt:  now,
			}, now)
		}(i)
	}
	wg.Wait()

	sessions := loadUploadSessions(storePath, now)
	if len(sessions) != workers {
		t.Fatalf("expected %d persisted upload sessions after concurrent writes, got %d", workers, len(sessions))
	}

	// Verify lockfile was created and uploads.json is valid JSON.
	if _, err := os.Stat(storePath + ".lock"); err != nil {
		t.Errorf("expected uploads lockfile %s.lock to exist: %v", storePath, err)
	}
	raw, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatalf("read uploads.json: %v", err)
	}
	var decoded map[string]persistedUploadSession
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("uploads.json invalid JSON: %v", err)
	}

	// Concurrently delete even keys while odd keys remain intact.
	for i := 0; i < workers; i += 2 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			deleteUploadSession(storePath, fmt.Sprintf("session-%02d", idx), now)
		}(i)
	}
	wg.Wait()

	remaining := loadUploadSessions(storePath, now)
	if len(remaining) != workers/2 {
		t.Fatalf("expected %d remaining sessions after concurrent deletes, got %d", workers/2, len(remaining))
	}
	for i := 1; i < workers; i += 2 {
		key := fmt.Sprintf("session-%02d", i)
		if _, ok := remaining[key]; !ok {
			t.Errorf("missing expected session %s after concurrent deletes", key)
		}
	}

	// Ensure SHA256 helper import is exercised cleanly (avoid unused import issues if edited).
	_ = sha256.Size
	_ = hex.EncodedLen(0)
}
