package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// --- 1. 0X40V2 FlagCompressed (Zstd) Tests ---

func TestFlagCompressedZstdRoundTrip(t *testing.T) {
	kek0 := make([]byte, 32)
	kek1 := make([]byte, 32)
	_, _ = rand.Read(kek0)
	_, _ = rand.Read(kek1)
	keks := map[uint32][]byte{0: kek0, 1: kek1}

	pub, priv, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}

	// Highly compressible multi-chunk plaintext (> 200 KiB).
	largePlain := bytes.Repeat([]byte("0x40 Cloud Wave C adaptive Zstd compression test line 0123456789\n"), 4000)
	// Also test incompressible random payload that compresses into > 64 KiB (>1 AES-GCM chunk of compressed bytes).
	randomChunk := make([]byte, 90*1024)
	_, _ = rand.Read(randomChunk)
	mixedPlain := append(append([]byte(nil), randomChunk...), bytes.Repeat([]byte("TRAILING-COMPRESSIBLE-BLOCK!"), 2000)...)

	t.Run("KEK compressed stream", func(t *testing.T) {
		var cipherBuf bytes.Buffer
		encSize, wantSHA, err := EncryptV2StreamCompressedForTest(kek1, 1, "users/1/report.json", bytes.NewReader(largePlain), &cipherBuf)
		if err != nil {
			t.Fatalf("EncryptV2StreamCompressedForTest: %v", err)
		}
		if encSize >= int64(len(largePlain)) {
			t.Fatalf("expected compressed ciphertext (%d) to be smaller than plaintext (%d)", encSize, len(largePlain))
		}

		var out bytes.Buffer
		gotSHA, err := DecryptV2Stream(keks, nil, "users/1/report.json", bytes.NewReader(cipherBuf.Bytes()), &out)
		if err != nil {
			t.Fatalf("DecryptV2Stream: %v", err)
		}
		if gotSHA != wantSHA {
			t.Fatalf("sha256 = %s, want %s", gotSHA, wantSHA)
		}
		if !bytes.Equal(out.Bytes(), largePlain) {
			t.Fatalf("decrypted bytes mismatch (got %d, want %d)", out.Len(), len(largePlain))
		}
	})

	t.Run("Multi-chunk compressed stream", func(t *testing.T) {
		var cipherBuf bytes.Buffer
		_, wantSHA, err := EncryptV2StreamCompressedForTest(kek0, 0, "users/1/mixed.bin", bytes.NewReader(mixedPlain), &cipherBuf)
		if err != nil {
			t.Fatalf("EncryptV2StreamCompressedForTest: %v", err)
		}

		var out bytes.Buffer
		gotSHA, err := DecryptV2Stream(keks, nil, "users/1/mixed.bin", bytes.NewReader(cipherBuf.Bytes()), &out)
		if err != nil {
			t.Fatalf("DecryptV2Stream: %v", err)
		}
		if gotSHA != wantSHA || !bytes.Equal(out.Bytes(), mixedPlain) {
			t.Fatalf("multi-chunk compressed decrypt mismatch")
		}
	})

	t.Run("PQ E2EE compressed stream via decrypt and get --pq-key", func(t *testing.T) {
		objectKey := "users/1/dropbox/compressed-secret.log"
		var cipherBuf bytes.Buffer
		_, wantSHA, err := EncryptV2StreamPQCompressedForTest(pub, objectKey, bytes.NewReader(largePlain), &cipherBuf)
		if err != nil {
			t.Fatalf("EncryptV2StreamPQCompressedForTest: %v", err)
		}

		// Direct DecryptV2Stream
		var out bytes.Buffer
		gotSHA, err := DecryptV2Stream(nil, priv, objectKey, bytes.NewReader(cipherBuf.Bytes()), &out)
		if err != nil {
			t.Fatalf("DecryptV2Stream PQ compressed: %v", err)
		}
		if gotSHA != wantSHA || !bytes.Equal(out.Bytes(), largePlain) {
			t.Fatalf("PQ compressed decrypt mismatch")
		}

		// End-to-end `0x40 decrypt`
		tmp := t.TempDir()
		encPath := filepath.Join(tmp, "secret.0x40enc")
		decPath := filepath.Join(tmp, "secret.log")
		if err := os.WriteFile(encPath, cipherBuf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		app, stdout, _ := newTestApp("", "", nil, time.Now())
		if err := app.Run([]string{"decrypt", "--key", priv.Encode(), "--object-key", objectKey, encPath, decPath}); err != nil {
			t.Fatalf("0x40 decrypt compressed failed: %v", err)
		}
		if !strings.Contains(stdout.String(), wantSHA) {
			t.Errorf("decrypt output missing sha256 %s: %s", wantSHA, stdout.String())
		}
		gotBytes, err := os.ReadFile(decPath)
		if err != nil || !bytes.Equal(gotBytes, largePlain) {
			t.Fatalf("0x40 decrypt output mismatch (err=%v)", err)
		}

		// End-to-end `0x40 get --pq-key`
		const token = "0x40_pat_zstd_get"
		mock := newMockServer(token)
		mock.seedE2EEFile("aaaa0000-1111-2222-3333-444455556666", "/dropbox/", "compressed-secret.log", objectKey, pub.Fingerprint(), cipherBuf.Bytes(), int64(len(largePlain)), time.Now().UTC())
		srv := httptest.NewServer(mock.handler())
		defer srv.Close()

		getOut := filepath.Join(tmp, "fetched.log")
		getApp, getStdout, _ := newTestApp(srv.URL, token, nil, time.Now())
		if err := getApp.Run([]string{"get", "--pq-key", priv.Encode(), "/dropbox/compressed-secret.log", getOut}); err != nil {
			t.Fatalf("0x40 get --pq-key compressed failed: %v", err)
		}
		if !strings.Contains(getStdout.String(), wantSHA) {
			t.Errorf("get output missing sha256 %s: %s", wantSHA, getStdout.String())
		}
		fetched, err := os.ReadFile(getOut)
		if err != nil || !bytes.Equal(fetched, largePlain) {
			t.Fatalf("get --pq-key decrypted output mismatch (err=%v)", err)
		}
	})

	t.Run("Tamper and trailing bytes rejected on compressed stream", func(t *testing.T) {
		var cipherBuf bytes.Buffer
		_, _, err := EncryptV2StreamCompressedForTest(kek0, 0, "users/1/tamper.txt", bytes.NewReader(largePlain), &cipherBuf)
		if err != nil {
			t.Fatal(err)
		}

		// Flip 1 bit in ciphertext body.
		tampered := append([]byte(nil), cipherBuf.Bytes()...)
		tampered[len(tampered)-5] ^= 0x01
		if _, err := DecryptV2Stream(keks, nil, "users/1/tamper.txt", bytes.NewReader(tampered), io.Discard); !errors.Is(err, ErrStreamAuthFailed) {
			t.Fatalf("expected ErrStreamAuthFailed on tampered compressed stream, got %v", err)
		}

		// Append trailing garbage byte after final chunk.
		withTrailing := append(append([]byte(nil), cipherBuf.Bytes()...), 0x42)
		if _, err := DecryptV2Stream(keks, nil, "users/1/tamper.txt", bytes.NewReader(withTrailing), io.Discard); !errors.Is(err, ErrStreamTrailingData) {
			t.Fatalf("expected ErrStreamTrailingData on trailing byte, got %v", err)
		}
	})
}

// --- 2. .0x40ignore & Local Stat-Cache Tests ---

func TestIgnoreMatcher(t *testing.T) {
	rules := `
# Comment line

node_modules/
*.tmp
**/*.log
!important.log
/root-only.txt
docs/**/draft-*.md
`
	m, err := ParseIgnore(strings.NewReader(rules))
	if err != nil {
		t.Fatalf("ParseIgnore: %v", err)
	}

	cases := []struct {
		path  string
		isDir bool
		want  bool
	}{
		// Built-in always-ignored files
		{".0x40-bisync-state.json", false, true},
		{".0x40-statcache.json", false, true},
		{".DS_Store", false, true},
		{"nested/.DS_Store", false, true},
		// Directory pattern
		{"node_modules", true, true},
		{"node_modules/pkg/index.js", false, true},
		{"web/node_modules/a.js", false, true},
		{"node_modules", false, false}, // dirOnly does not match regular file
		// Glob patterns
		{"cache.tmp", false, true},
		{"a/b/cache.tmp", false, true},
		{"keep.txt", false, false},
		// Recursive **/*.log + negation !important.log
		{"app.log", false, true},
		{"logs/2026/app.log", false, true},
		{"important.log", false, false},
		{"logs/2026/important.log", false, false},
		// Anchored /root-only.txt
		{"root-only.txt", false, true},
		{"sub/root-only.txt", false, false},
		// Middle ** glob
		{"docs/draft-1.md", false, true},
		{"docs/2026/q4/draft-final.md", false, true},
		{"docs/2026/final.md", false, false},
	}

	for _, tc := range cases {
		if got := m.Match(tc.path, tc.isDir); got != tc.want {
			t.Errorf("Match(%q, isDir=%v) = %v, want %v", tc.path, tc.isDir, got, tc.want)
		}
	}

	// Built-in ignores cannot be negated even by `!*` or `!.DS_Store`.
	negAll, _ := ParseIgnore(strings.NewReader("!*\n!.DS_Store\n!.0x40-bisync-state.json\n!.0x40-statcache.json\n"))
	for _, builtin := range []string{".0x40-bisync-state.json", ".0x40-statcache.json", ".DS_Store"} {
		if !negAll.Match(builtin, false) {
			t.Errorf("built-in ignore %q should never be negated", builtin)
		}
	}
}

func TestStatCacheHitsMissesAndSyncIntegration(t *testing.T) {
	dir := t.TempDir()
	fileA := filepath.Join(dir, "big.dat")
	if err := os.WriteFile(fileA, []byte("initial-payload-0x40"), 0o644); err != nil {
		t.Fatal(err)
	}

	cachePath := filepath.Join(dir, StatCacheFilename)
	sc1, err := LoadStatCache(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(fileA)
	sum1, err := sc1.HashFile("big.dat", fileA, st)
	if err != nil {
		t.Fatal(err)
	}
	if sc1.Misses != 1 || sc1.Hits != 0 {
		t.Fatalf("first hash: hits=%d misses=%d, want 0/1", sc1.Hits, sc1.Misses)
	}
	if err := sc1.Save(); err != nil {
		t.Fatal(err)
	}

	// Reload cache and verify hit without re-hashing.
	sc2, err := LoadStatCache(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	sum2, err := sc2.HashFile("big.dat", fileA, st)
	if err != nil {
		t.Fatal(err)
	}
	if sum2 != sum1 || sc2.Hits != 1 || sc2.Misses != 0 {
		t.Fatalf("second hash: sum=%s hits=%d misses=%d", sum2, sc2.Hits, sc2.Misses)
	}

	// Modify file content & mtime -> cache miss!
	if err := os.WriteFile(fileA, []byte("updated-payload-0x40-v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	stNew, _ := os.Stat(fileA)
	sum3, err := sc2.HashFile("big.dat", fileA, stNew)
	if err != nil {
		t.Fatal(err)
	}
	if sum3 == sum1 || sc2.Misses != 1 {
		t.Fatalf("modified file should miss cache: sum3=%s misses=%d", sum3, sc2.Misses)
	}

	// Integration with `0x40 sync` + `.0x40ignore`.
	const token = "0x40_pat_sync_ignore"
	mock := newMockServer(token)
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	syncDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(syncDir, ".0x40ignore"), []byte("*.tmp\nnode_modules/\n**/*.log\n!important.log\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(syncDir, "node_modules", "pkg"), 0o755)
	_ = os.WriteFile(filepath.Join(syncDir, "node_modules", "pkg", "a.js"), []byte("ignored"), 0o644)
	_ = os.WriteFile(filepath.Join(syncDir, "scratch.tmp"), []byte("ignored"), 0o644)
	_ = os.WriteFile(filepath.Join(syncDir, "debug.log"), []byte("ignored"), 0o644)
	_ = os.WriteFile(filepath.Join(syncDir, "important.log"), []byte("keep-log"), 0o644)
	_ = os.WriteFile(filepath.Join(syncDir, "hello.txt"), []byte("hello"), 0o644)
	_ = os.WriteFile(filepath.Join(syncDir, ".DS_Store"), []byte("junk"), 0o644)

	app, stdout, _ := newTestApp(srv.URL, token, nil, time.Now())
	if err := app.Run([]string{"sync", syncDir, "/proj", "--json"}); err != nil {
		t.Fatalf("sync #1 failed: %v", err)
	}
	var res1 syncSummary
	if err := json.Unmarshal(stdout.Bytes(), &res1); err != nil {
		t.Fatalf("unmarshal sync #1 json: %v\n%s", err, stdout.String())
	}
	// .0x40ignore + important.log + hello.txt = 3 files uploaded (ignored files skipped).
	if res1.Uploaded != 3 || res1.StatCacheMisses != 3 || res1.StatCacheHits != 0 {
		t.Fatalf("sync #1 unexpected summary: %+v", res1)
	}

	// Second run: all 3 files hit stat-cache and are skipped!
	stdout.Reset()
	if err := app.Run([]string{"--json", "sync", syncDir, "/proj"}); err != nil {
		t.Fatalf("sync #2 failed: %v", err)
	}
	var res2 syncSummary
	if err := json.Unmarshal(stdout.Bytes(), &res2); err != nil {
		t.Fatalf("unmarshal sync #2 json: %v", err)
	}
	if res2.Uploaded != 0 || res2.Skipped != 3 || res2.StatCacheHits != 3 || res2.StatCacheMisses != 0 {
		t.Fatalf("sync #2 expected 3 stat-cache hits and 0 misses, got %+v", res2)
	}
}

// --- 3. Two-Way Sync (bisync) + Watch + Conflict Resolution Tests ---

func TestBisyncAllDirectionsConflictsAndWatch(t *testing.T) {
	const token = "0x40_pat_bisync"
	mock := newMockServer(token)
	fixedNow := time.Date(2026, 12, 13, 15, 30, 0, 0, time.UTC)

	// Seed one initial remote-only file.
	remoteOnly := mock.seedFile("", "/work/", "from-cloud.txt", []byte("cloud-v1"), fixedNow)
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	localDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(localDir, "from-local.txt"), []byte("local-v1"), 0o644)
	_ = os.WriteFile(filepath.Join(localDir, "ignored.tmp"), []byte("do-not-sync"), 0o644)
	_ = os.WriteFile(filepath.Join(localDir, ".0x40ignore"), []byte("*.tmp\n"), 0o644)

	app, stdout, _ := newTestApp(srv.URL, token, nil, fixedNow)

	// 1. Dry-run must not write state or touch files.
	if err := app.Run([]string{"bisync", localDir, "/work", "--dry-run", "--json"}); err != nil {
		t.Fatalf("bisync --dry-run failed: %v", err)
	}
	var drySum bisyncSummary
	if err := json.Unmarshal(stdout.Bytes(), &drySum); err != nil {
		t.Fatalf("unmarshal dry-run: %v", err)
	}
	if drySum.Uploaded != 2 || drySum.Downloaded != 1 {
		t.Fatalf("dry-run unexpected counts: %+v", drySum)
	}
	if _, err := os.Stat(filepath.Join(localDir, BisyncStateFilename)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dry-run should not write %s", BisyncStateFilename)
	}

	// 2. Initial real bisync: uploads from-local.txt + .0x40ignore, downloads from-cloud.txt.
	stdout.Reset()
	if err := app.Run([]string{"bisync", localDir, "/work"}); err != nil {
		t.Fatalf("bisync #1 failed: %v", err)
	}
	gotCloud, err := os.ReadFile(filepath.Join(localDir, "from-cloud.txt"))
	if err != nil || string(gotCloud) != "cloud-v1" {
		t.Fatalf("expected from-cloud.txt downloaded, got %q err=%v", gotCloud, err)
	}

	// 3. Test deletions in both directions:
	//    - Delete from-local.txt locally -> should delete remotely.
	//    - Delete from-cloud.txt remotely -> should delete locally.
	if err := os.Remove(filepath.Join(localDir, "from-local.txt")); err != nil {
		t.Fatal(err)
	}
	mock.mu.Lock()
	delete(mock.files, remoteOnly.ID)
	delete(mock.contents, remoteOnly.ID)
	mock.mu.Unlock()

	stdout.Reset()
	if err := app.Run([]string{"bisync", localDir, "/work", "--json"}); err != nil {
		t.Fatalf("bisync #2 (deletions) failed: %v", err)
	}
	var delSum bisyncSummary
	if err := json.Unmarshal(stdout.Bytes(), &delSum); err != nil {
		t.Fatal(err)
	}
	if delSum.DeletedLocal != 1 || delSum.DeletedRemote != 1 {
		t.Fatalf("expected 1 local delete and 1 remote delete, got %+v", delSum)
	}
	if _, err := os.Stat(filepath.Join(localDir, "from-cloud.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("from-cloud.txt should have been deleted locally")
	}

	// 4. Test conflict resolution: keep-both (default), local, and remote.
	// Seed a shared file in sync first.
	_ = os.WriteFile(filepath.Join(localDir, "notes.txt"), []byte("base-version"), 0o644)
	stdout.Reset()
	if err := app.Run([]string{"bisync", localDir, "/work"}); err != nil {
		t.Fatalf("bisync seed notes.txt failed: %v", err)
	}

	// Modify BOTH local and remote differently!
	_ = os.WriteFile(filepath.Join(localDir, "notes.txt"), []byte("local-edit-A"), 0o644)
	mock.mu.Lock()
	for id, f := range mock.files {
		if f.OriginalName == "notes.txt" {
			data := []byte("remote-edit-B")
			mock.contents[id] = data
			f.SHA256 = sha256Hex(data)
			f.Size = int64(len(data))
		}
	}
	mock.mu.Unlock()

	// 4a. Default --conflict keep-both: remote saved to notes.conflict-<timestamp>.txt, local uploaded!
	stdout.Reset()
	if err := app.Run([]string{"bisync", localDir, "/work", "--conflict", "keep-both", "--json"}); err != nil {
		t.Fatalf("bisync keep-both failed: %v", err)
	}
	var confSum bisyncSummary
	if err := json.Unmarshal(stdout.Bytes(), &confSum); err != nil {
		t.Fatal(err)
	}
	if confSum.Conflicts != 1 {
		t.Fatalf("expected 1 conflict, got %+v", confSum)
	}
	conflictCopyPath := filepath.Join(localDir, "notes.conflict-20261213-153000.txt")
	gotConflict, err := os.ReadFile(conflictCopyPath)
	if err != nil || string(gotConflict) != "remote-edit-B" {
		t.Fatalf("conflict copy = %q (err=%v), want remote-edit-B", gotConflict, err)
	}
	// Verify local file still has local-edit-A AND remote now has local-edit-A.
	mock.mu.Lock()
	var remoteNotes []byte
	for id, f := range mock.files {
		if f.OriginalName == "notes.txt" {
			remoteNotes = mock.contents[id]
		}
	}
	mock.mu.Unlock()
	if string(remoteNotes) != "local-edit-A" {
		t.Fatalf("remote notes.txt after keep-both = %q, want local-edit-A", remoteNotes)
	}

	// 4b. --conflict remote: remote overwrites local.
	_ = os.WriteFile(filepath.Join(localDir, "notes.txt"), []byte("local-lose"), 0o644)
	mock.mu.Lock()
	for id, f := range mock.files {
		if f.OriginalName == "notes.txt" {
			data := []byte("remote-wins")
			mock.contents[id] = data
			f.SHA256 = sha256Hex(data)
			f.Size = int64(len(data))
		}
	}
	mock.mu.Unlock()
	stdout.Reset()
	if err := app.Run([]string{"bisync", localDir, "/work", "--conflict", "remote"}); err != nil {
		t.Fatalf("bisync --conflict remote failed: %v", err)
	}
	gotNotes, _ := os.ReadFile(filepath.Join(localDir, "notes.txt"))
	if string(gotNotes) != "remote-wins" {
		t.Fatalf("notes.txt after --conflict remote = %q, want remote-wins", gotNotes)
	}

	// 4c. --conflict local: local overwrites remote.
	_ = os.WriteFile(filepath.Join(localDir, "notes.txt"), []byte("local-wins"), 0o644)
	mock.mu.Lock()
	for id, f := range mock.files {
		if f.OriginalName == "notes.txt" {
			data := []byte("remote-lose")
			mock.contents[id] = data
			f.SHA256 = sha256Hex(data)
			f.Size = int64(len(data))
		}
	}
	mock.mu.Unlock()
	stdout.Reset()
	if err := app.Run([]string{"bisync", localDir, "/work", "--conflict", "local"}); err != nil {
		t.Fatalf("bisync --conflict local failed: %v", err)
	}
	mock.mu.Lock()
	remoteNotes = nil
	for id, f := range mock.files {
		if f.OriginalName == "notes.txt" {
			remoteNotes = mock.contents[id]
		}
	}
	mock.mu.Unlock()
	if string(remoteNotes) != "local-wins" {
		t.Fatalf("remote notes.txt after --conflict local = %q, want local-wins", remoteNotes)
	}

	// 5. Watch mode: polls on interval and shuts down cleanly when WatchCtx cancels.
	watchCtx, cancel := context.WithCancel(context.Background())
	watchApp, watchOut, _ := newTestApp(srv.URL, token, nil, fixedNow)
	watchApp.WatchCtx = watchCtx

	go func() {
		time.Sleep(35 * time.Millisecond)
		_ = os.WriteFile(filepath.Join(localDir, "watched.txt"), []byte("live-update"), 0o644)
		time.Sleep(60 * time.Millisecond)
		cancel()
	}()

	if err := watchApp.Run([]string{"bisync", localDir, "/work", "--watch", "--interval", "20ms", "--json"}); err != nil {
		t.Fatalf("bisync --watch failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(watchOut.String()), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected >= 2 watch NDJSON cycles, got %d:\n%s", len(lines), watchOut.String())
	}
	foundWatched := false
	mock.mu.Lock()
	for id, f := range mock.files {
		if f.OriginalName == "watched.txt" && string(mock.contents[id]) == "live-update" {
			foundWatched = true
		}
	}
	mock.mu.Unlock()
	if !foundWatched {
		t.Fatalf("expected watch mode to upload watched.txt")
	}
}

// --- 4. Retry-After (429), Streaming Stdin, Pre-Upload SHA-256 Dedup & Persistent Resume ---

func TestRetryAfterParsingAnd429Retries(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	if d, ok := parseRetryAfter("7", now); !ok || d != 7*time.Second {
		t.Fatalf("parseRetryAfter('7') = (%v, %v), want (7s, true)", d, ok)
	}
	httpDate := now.Add(12 * time.Second).Format(http.TimeFormat)
	if d, ok := parseRetryAfter(httpDate, now); !ok || d != 12*time.Second {
		t.Fatalf("parseRetryAfter(HTTP-date) = (%v, %v), want (12s, true)", d, ok)
	}
	pastDate := now.Add(-5 * time.Second).Format(http.TimeFormat)
	if d, ok := parseRetryAfter(pastDate, now); !ok || d != 0 {
		t.Fatalf("parseRetryAfter(past) = (%v, %v), want (0, true)", d, ok)
	}
	if _, ok := parseRetryAfter("invalid", now); ok {
		t.Fatal("expected parseRetryAfter('invalid') to return false")
	}

	// Test real HTTP 429 with both integer seconds and HTTP-date Retry-After headers.
	var attempts int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		attempts++
		cur := attempts
		mu.Unlock()
		switch cur {
		case 1:
			w.Header().Set("Retry-After", "3")
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limited"})
		case 2:
			w.Header().Set("Retry-After", now.Add(5*time.Second).Format(http.TimeFormat))
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "still limited"})
		default:
			writeJSON(w, http.StatusOK, User{ID: 1, Username: "alice", Email: "alice@example.com", Role: "admin"})
		}
	}))
	defer srv.Close()

	var sleeps []time.Duration
	client, err := NewClient(srv.URL, "0x40_pat_retry", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	client.Now = func() time.Time { return now }
	client.Sleep = func(d time.Duration) { sleeps = append(sleeps, d) }

	user, err := client.GetMe()
	if err != nil {
		t.Fatalf("GetMe after 429 retries failed: %v", err)
	}
	if user.Username != "alice" {
		t.Fatalf("unexpected user: %+v", user)
	}
	if len(sleeps) != 2 {
		t.Fatalf("expected 2 retry sleeps, got %v", sleeps)
	}
	if sleeps[0] < 3*time.Second || sleeps[0] > 3*time.Second+250*time.Millisecond {
		t.Errorf("first sleep = %v, want [3s, 3.25s]", sleeps[0])
	}
	if sleeps[1] < 5*time.Second || sleeps[1] > 5*time.Second+250*time.Millisecond {
		t.Errorf("second sleep = %v, want [5s, 5.25s]", sleeps[1])
	}
}

func TestStreamingStdinZeroTmpPreUploadDedupAndPersistentResume(t *testing.T) {
	const token = "0x40_pat_wavec_upload"
	fixedNow := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)

	type uploadSess struct {
		id          string
		filename    string
		virtualPath string
		size        int64
		chunkSize   int64
		totalChunks int
		chunks      map[int][]byte
	}

	var (
		mu              sync.Mutex
		sessions        = make(map[string]*uploadSess)
		filesBySHA      = make(map[string]*FileItem)
		storedContents  = make(map[string][]byte)
		directCalls     int
		initCalls       int
		statusCalls     int
		chunkPutIndices []int
		failChunk2      bool
		nextID          int
	)
	newUUID := func() string {
		nextID++
		return fmt.Sprintf("22222222-3333-4444-5555-%012d", nextID)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		p := r.URL.Path
		switch {
		case r.Method == http.MethodPost && p == "/api/files/upload":
			_ = r.ParseMultipartForm(16 << 20)
			f, hdr, _ := r.FormFile("file")
			data, _ := io.ReadAll(f)
			_ = f.Close()
			mu.Lock()
			directCalls++
			id := newUUID()
			item := &FileItem{
				ID:           id,
				OriginalName: hdr.Filename,
				VirtualPath:  normalizeDirPath(r.FormValue("virtual_path")),
				SHA256:       sha256Hex(data),
				Size:         int64(len(data)),
			}
			filesBySHA[item.SHA256] = item
			storedContents[id] = data
			mu.Unlock()
			writeJSON(w, http.StatusCreated, item)

		case r.Method == http.MethodPost && p == "/api/files/uploads/init":
			var req InitUploadRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			initCalls++
			if req.SHA256 != "" {
				if existing, ok := filesBySHA[req.SHA256]; ok {
					clone := *existing
					clone.ID = newUUID()
					clone.OriginalName = req.Filename
					clone.VirtualPath = normalizeDirPath(req.VirtualPath)
					mu.Unlock()
					writeJSON(w, http.StatusOK, UploadStatusResponse{
						UploadedChunks: []int{},
						Deduplicated:   true,
						File:           &clone,
					})
					return
				}
			}
			cs := req.ChunkSize
			if cs <= 0 {
				cs = DefaultChunkSize
			}
			total := int((req.Size + cs - 1) / cs)
			if total <= 0 {
				total = 1
			}
			uid := newUUID()
			sessions[uid] = &uploadSess{
				id:          uid,
				filename:    req.Filename,
				virtualPath: normalizeDirPath(req.VirtualPath),
				size:        req.Size,
				chunkSize:   cs,
				totalChunks: total,
				chunks:      make(map[int][]byte),
			}
			mu.Unlock()
			writeJSON(w, http.StatusCreated, UploadStatusResponse{
				UploadID:       uid,
				ChunkSize:      cs,
				TotalChunks:    total,
				UploadedChunks: []int{},
			})

		case r.Method == http.MethodGet && strings.HasPrefix(p, "/api/files/uploads/") && strings.HasSuffix(p, "/status"):
			uid := strings.TrimSuffix(strings.TrimPrefix(p, "/api/files/uploads/"), "/status")
			mu.Lock()
			statusCalls++
			sess, ok := sessions[uid]
			if !ok {
				mu.Unlock()
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "upload session not found"})
				return
			}
			uploaded := make([]int, 0, len(sess.chunks))
			for idx := range sess.chunks {
				uploaded = append(uploaded, idx)
			}
			sort.Ints(uploaded)
			resp := UploadStatusResponse{
				UploadID:       sess.id,
				ChunkSize:      sess.chunkSize,
				TotalChunks:    sess.totalChunks,
				UploadedChunks: uploaded,
			}
			mu.Unlock()
			writeJSON(w, http.StatusOK, resp)

		case r.Method == http.MethodPut && strings.HasPrefix(p, "/api/files/uploads/") && strings.Contains(p, "/chunks/"):
			rest := strings.TrimPrefix(p, "/api/files/uploads/")
			parts := strings.Split(rest, "/chunks/")
			uid := parts[0]
			idx, _ := strconv.Atoi(parts[1])
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			chunkPutIndices = append(chunkPutIndices, idx)
			if failChunk2 && idx == 2 {
				mu.Unlock()
				w.Header().Set("Retry-After", "0")
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "network drop"})
				return
			}
			sess, ok := sessions[uid]
			if !ok {
				mu.Unlock()
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
				return
			}
			sess.chunks[idx] = body
			count := len(sess.chunks)
			total := sess.totalChunks
			mu.Unlock()
			writeJSON(w, http.StatusOK, ChunkUploadResponse{ChunkIndex: idx, UploadedCount: count, TotalChunks: total})

		case r.Method == http.MethodPost && strings.HasPrefix(p, "/api/files/uploads/") && strings.HasSuffix(p, "/complete"):
			uid := strings.TrimSuffix(strings.TrimPrefix(p, "/api/files/uploads/"), "/complete")
			mu.Lock()
			sess, ok := sessions[uid]
			if !ok {
				mu.Unlock()
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
				return
			}
			var assembled bytes.Buffer
			for i := 0; i < sess.totalChunks; i++ {
				assembled.Write(sess.chunks[i])
			}
			data := assembled.Bytes()
			id := newUUID()
			item := &FileItem{
				ID:           id,
				OriginalName: sess.filename,
				VirtualPath:  sess.virtualPath,
				SHA256:       sha256Hex(data),
				Size:         int64(len(data)),
			}
			filesBySHA[item.SHA256] = item
			storedContents[id] = data
			delete(sessions, uid)
			mu.Unlock()
			writeJSON(w, http.StatusCreated, item)

		case r.Method == http.MethodDelete && strings.HasPrefix(p, "/api/files/uploads/"):
			uid := strings.TrimPrefix(p, "/api/files/uploads/")
			mu.Lock()
			delete(sessions, uid)
			mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]string{"message": "cancelled"})

		default:
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found: " + p})
		}
	}))
	defer srv.Close()

	cfgDir := t.TempDir()
	uploadsJSON := filepath.Join(cfgDir, "uploads.json")
	statCacheJSON := filepath.Join(cfgDir, "statcache.json")

	// 1. Small stdin (<= threshold) -> single direct upload, zero /tmp files.
	smallStdin := []byte("small piped payload")
	app1, _, _ := newTestApp(srv.URL, token, bytes.NewReader(smallStdin), fixedNow)
	app1.ChunkThreshold = 1024
	app1.ChunkSize = 1024
	app1.UploadsStatePath = uploadsJSON
	app1.StatCachePath = statCacheJSON
	if err := app1.Run([]string{"put", "-", "/streams/small.txt"}); err != nil {
		t.Fatalf("small stdin put failed: %v", err)
	}
	mu.Lock()
	if directCalls != 1 || initCalls != 0 {
		t.Fatalf("small stdin expected 1 direct call & 0 init calls, got %d/%d", directCalls, initCalls)
	}
	mu.Unlock()

	// 2. Large stdin (> threshold) -> chunked memory-buffered upload with zero /tmp files!
	largeStdin := bytes.Repeat([]byte("STDIN-STREAM-BLOCK-0123456789ABCDEF!"), 100) // 3600 bytes (> 1024)
	app2, out2, _ := newTestApp(srv.URL, token, bytes.NewReader(largeStdin), fixedNow)
	app2.ChunkThreshold = 1024
	app2.ChunkSize = 1024
	app2.UploadsStatePath = uploadsJSON
	app2.StatCachePath = statCacheJSON
	if err := app2.Run([]string{"put", "-", "/streams/large.bin", "--json"}); err != nil {
		t.Fatalf("large stdin put failed: %v", err)
	}
	var putJSON2 struct {
		File *FileItem `json:"file"`
		Size int64     `json:"size"`
	}
	if err := json.Unmarshal(out2.Bytes(), &putJSON2); err != nil {
		t.Fatalf("unmarshal large stdin json: %v", err)
	}
	mu.Lock()
	gotLarge := storedContents[putJSON2.File.ID]
	mu.Unlock()
	if !bytes.Equal(gotLarge, largeStdin) {
		t.Fatalf("large stdin reassembled mismatch: got %d bytes, want %d", len(gotLarge), len(largeStdin))
	}

	// 3. Pre-upload SHA-256 deduplication for regular file (> threshold): skips ALL chunk PUTs!
	dupFile := filepath.Join(t.TempDir(), "duplicate.bin")
	if err := os.WriteFile(dupFile, largeStdin, 0o600); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	putsBeforeDedup := len(chunkPutIndices)
	mu.Unlock()

	app3, out3, _ := newTestApp(srv.URL, token, nil, fixedNow)
	app3.ChunkThreshold = 1024
	app3.ChunkSize = 1024
	app3.UploadsStatePath = uploadsJSON
	app3.StatCachePath = statCacheJSON
	if err := app3.Run([]string{"put", dupFile, "/dedup/duplicate.bin"}); err != nil {
		t.Fatalf("dedup put failed: %v", err)
	}
	if !strings.Contains(out3.String(), "deduplicated") {
		t.Errorf("expected deduplicated message in output, got: %q", out3.String())
	}
	mu.Lock()
	putsAfterDedup := len(chunkPutIndices)
	mu.Unlock()
	if putsAfterDedup != putsBeforeDedup {
		t.Fatalf("deduplicated upload should send 0 chunk PUTs, sent %d", putsAfterDedup-putsBeforeDedup)
	}

	// 4. Persistent resume across network drop!
	resumeData := bytes.Repeat([]byte("RESUME-TEST-DATA-0x40-WAVEC-1234"), 128) // 4096 bytes = 4 chunks of 1024
	resumeFile := filepath.Join(t.TempDir(), "resumable.iso")
	if err := os.WriteFile(resumeFile, resumeData, 0o600); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	failChunk2 = true
	chunkPutIndices = nil
	statusCalls = 0
	mu.Unlock()

	app4, _, _ := newTestApp(srv.URL, token, nil, fixedNow)
	app4.ChunkThreshold = 1024
	app4.ChunkSize = 1024
	app4.RetryBaseDelay = 1 * time.Millisecond
	app4.Sleep = func(time.Duration) {}
	app4.UploadsStatePath = uploadsJSON
	app4.StatCachePath = statCacheJSON

	if err := app4.Run([]string{"put", resumeFile, "/isos/resumable.iso"}); err == nil {
		t.Fatal("expected initial upload to fail on chunk 2 network drop")
	}

	// Verify session persisted in uploads.json!
	savedSessions := loadUploadSessions(uploadsJSON, fixedNow)
	if len(savedSessions) != 1 {
		t.Fatalf("expected 1 persisted upload session in uploads.json, got %d", len(savedSessions))
	}

	// Network recovers -> re-running `0x40 put` queries /status and uploads ONLY chunks 2 & 3!
	mu.Lock()
	failChunk2 = false
	chunkPutIndices = nil
	mu.Unlock()

	app5, out5, _ := newTestApp(srv.URL, token, nil, fixedNow)
	app5.ChunkThreshold = 1024
	app5.ChunkSize = 1024
	app5.RetryBaseDelay = 1 * time.Millisecond
	app5.Sleep = func(time.Duration) {}
	app5.UploadsStatePath = uploadsJSON
	app5.StatCachePath = statCacheJSON

	if err := app5.Run([]string{"put", resumeFile, "/isos/resumable.iso"}); err != nil {
		t.Fatalf("resumed put failed: %v", err)
	}
	if !strings.Contains(out5.String(), "resumed 2 chunk(s)") {
		t.Errorf("expected resumed message, got: %q", out5.String())
	}

	mu.Lock()
	gotStatusCalls := statusCalls
	gotResumedPuts := append([]int(nil), chunkPutIndices...)
	mu.Unlock()
	if gotStatusCalls != 1 {
		t.Errorf("expected 1 GET /status call on resume, got %d", gotStatusCalls)
	}
	if len(gotResumedPuts) != 2 || gotResumedPuts[0] != 2 || gotResumedPuts[1] != 3 {
		t.Fatalf("expected resumed upload to send ONLY chunks [2 3], got %v", gotResumedPuts)
	}

	// Verify session cleaned up from uploads.json after completion.
	if remaining := loadUploadSessions(uploadsJSON, fixedNow); len(remaining) != 0 {
		t.Fatalf("expected uploads.json to be empty after completion, got %d entries", len(remaining))
	}
}

// --- 5. Pure-Go SigV4 S3 Client & Offline `0x40 rescue --s3` Tests ---

func verifySigV4Header(r *http.Request, accessKey, secretKey, region string) error {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 ") {
		return fmt.Errorf("missing AWS4-HMAC-SHA256 prefix: %q", auth)
	}
	amzDate := r.Header.Get("x-amz-date")
	payloadHash := r.Header.Get("x-amz-content-sha256")
	if amzDate == "" || payloadHash == "" {
		return errors.New("missing x-amz-date or x-amz-content-sha256")
	}

	// Parse Credential, SignedHeaders, Signature.
	fields := make(map[string]string)
	for _, part := range strings.Split(strings.TrimPrefix(auth, "AWS4-HMAC-SHA256 "), ",") {
		part = strings.TrimSpace(part)
		k, v, ok := strings.Cut(part, "=")
		if ok {
			fields[k] = v
		}
	}
	dateStamp := amzDate[:8]
	wantCred := fmt.Sprintf("%s/%s/%s/s3/aws4_request", accessKey, dateStamp, region)
	if fields["Credential"] != wantCred {
		return fmt.Errorf("Credential = %q, want %q", fields["Credential"], wantCred)
	}

	signedNames := strings.Split(fields["SignedHeaders"], ";")
	var canonicalHeaders strings.Builder
	for _, name := range signedNames {
		var val string
		if name == "host" {
			val = strings.ToLower(strings.TrimSpace(r.Host))
		} else {
			val = strings.TrimSpace(r.Header.Get(name))
		}
		canonicalHeaders.WriteString(name)
		canonicalHeaders.WriteByte(':')
		canonicalHeaders.WriteString(val)
		canonicalHeaders.WriteByte('\n')
	}

	canonicalURI := r.URL.EscapedPath()
	canonicalQuery := buildCanonicalQueryString(r.URL.Query())
	canonicalReq := strings.Join([]string{
		r.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders.String(),
		fields["SignedHeaders"],
		payloadHash,
	}, "\n")
	crHash := sha256.Sum256([]byte(canonicalReq))
	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, region)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		hex.EncodeToString(crHash[:]),
	}, "\n")
	signingKey := deriveAWSV4SigningKey(secretKey, dateStamp, region, "s3")
	wantSig := hex.EncodeToString(hmacSHA256Bytes(signingKey, []byte(stringToSign)))
	if fields["Signature"] != wantSig {
		return fmt.Errorf("SigV4 signature mismatch:\n got: %s\nwant: %s\ncanonicalReq:\n%s", fields["Signature"], wantSig, canonicalReq)
	}
	return nil
}

func TestS3ClientSigV4PaginationAndRescueS3(t *testing.T) {
	const (
		bucket    = "0x40-disaster-bucket"
		region    = "eu-central-1"
		accessKey = "AKIA0X40TESTKEY"
		secretKey = "super-secret-s3-key-0x40-wave-c"
		prefix    = "cloud-objects"
	)

	pub, priv, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatal(err)
	}
	kitPath := filepath.Join(t.TempDir(), "recovery-kit.txt")
	if err := os.WriteFile(kitPath, []byte(priv.Encode()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	kek0 := make([]byte, 32)
	_, _ = rand.Read(kek0)
	fixedNow := time.Date(2026, 12, 13, 19, 0, 0, 0, time.UTC)

	objects := make(map[string][]byte) // full S3 key -> ciphertext bytes
	putObj := func(objKey string, data []byte) {
		objects[prefix+"/"+objKey] = data
	}

	// 1. Standard KEK file
	docPlain := []byte("important contract pdf content")
	var docEnc bytes.Buffer
	_, docSHA, err := EncryptV2StreamForTest(kek0, 0, "users/1/contract.enc", int64(len(docPlain)), bytes.NewReader(docPlain), &docEnc)
	if err != nil {
		t.Fatal(err)
	}
	putObj("users/1/contract.enc", docEnc.Bytes())

	// 2. Zstd-compressed FlagCompressed KEK file
	logPlain := bytes.Repeat([]byte("2026-12-13 INFO server healthy and encrypted\n"), 500)
	var logEnc bytes.Buffer
	_, logSHA, err := EncryptV2StreamCompressedForTest(kek0, 0, "users/1/server.log.enc", bytes.NewReader(logPlain), &logEnc)
	if err != nil {
		t.Fatal(err)
	}
	putObj("users/1/server.log.enc", logEnc.Bytes())

	// 3. PQ E2EE + Zstd-compressed file
	pqPlain := bytes.Repeat([]byte("TOP-SECRET-PQ-DROPBOX-ARCHIVE!"), 400)
	var pqEnc bytes.Buffer
	_, pqSHA, err := EncryptV2StreamPQCompressedForTest(pub, "users/1/dropbox/vault.enc", bytes.NewReader(pqPlain), &pqEnc)
	if err != nil {
		t.Fatal(err)
	}
	putObj("users/1/dropbox/vault.enc", pqEnc.Bytes())

	// 4. Historical file version
	v1Plain := []byte("contract version 1 archive")
	var v1Enc bytes.Buffer
	_, v1SHA, err := EncryptV2StreamForTest(kek0, 0, "users/1/versions/contract-v1.enc", int64(len(v1Plain)), bytes.NewReader(v1Plain), &v1Enc)
	if err != nil {
		t.Fatal(err)
	}
	putObj("users/1/versions/contract-v1.enc", v1Enc.Bytes())

	// 5. Encrypted manifest
	manifest := &RescueManifest{
		Format:          RescueManifestFormat,
		GeneratedAt:     fixedNow,
		InstanceVersion: "2.6.0",
		StorageBackend:  "s3",
		KEKs: []RescueManifestKEK{
			{KEKID: 0, KeyB64: base64.StdEncoding.EncodeToString(kek0)},
		},
		Users: []RescueManifestUser{
			{ID: 1, Username: "alice", Email: "alice@example.com"},
		},
		Files: []RescueManifestFile{
			{ID: "f1", UserID: 1, Username: "alice", VirtualPath: "/Docs/", OriginalName: "contract.pdf", ObjectKey: "users/1/contract.enc", SHA256: docSHA, Size: int64(len(docPlain)), UpdatedAt: fixedNow},
			{ID: "f2", UserID: 1, Username: "alice", VirtualPath: "/Logs/", OriginalName: "server.log", ObjectKey: "users/1/server.log.enc", SHA256: logSHA, Size: int64(len(logPlain)), UpdatedAt: fixedNow},
			{ID: "f3", UserID: 1, Username: "alice", VirtualPath: "/DropBox/", OriginalName: "vault.txt", ObjectKey: "users/1/dropbox/vault.enc", SHA256: pqSHA, Size: int64(len(pqPlain)), IsE2EE: true, UpdatedAt: fixedNow},
			{ID: "f4", UserID: 1, Username: "alice", VirtualPath: "/Docs/", OriginalName: "missing.bin", ObjectKey: "users/1/missing.enc", SHA256: "0000", Size: 10, UpdatedAt: fixedNow},
		},
		Versions: []RescueManifestVersion{
			{ID: "v1", FileID: "f1", UserID: 1, Username: "alice", VersionNumber: 1, VirtualPath: "/Docs/", OriginalName: "contract.pdf", ObjectKey: "users/1/versions/contract-v1.enc", SHA256: v1SHA, Size: int64(len(v1Plain)), CreatedAt: fixedNow},
		},
	}
	manifestBlob, err := SealRescueManifest(pub, manifest)
	if err != nil {
		t.Fatal(err)
	}
	putObj(RescueManifestObjectKey, manifestBlob)

	// Local httptest S3 server enforcing real AWS SigV4 verification & 2-item pagination!
	var listPagesServed int
	var s3Mu sync.Mutex
	s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := verifySigV4Header(r, accessKey, secretKey, region); err != nil {
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprintf(w, `<Error><Code>SignatureDoesNotMatch</Code><Message>%s</Message></Error>`, err.Error())
			return
		}

		bucketPrefix := "/" + bucket
		if !strings.HasPrefix(r.URL.Path, bucketPrefix) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`<Error><Code>NoSuchBucket</Code><Message>bucket not found</Message></Error>`))
			return
		}
		key := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, bucketPrefix), "/")

		// ListObjectsV2
		if r.URL.Query().Get("list-type") == "2" {
			qPrefix := r.URL.Query().Get("prefix")
			token := r.URL.Query().Get("continuation-token")

			var keys []string
			for k := range objects {
				if strings.HasPrefix(k, qPrefix) {
					keys = append(keys, k)
				}
			}
			sort.Strings(keys)

			start := 0
			if token != "" {
				start, _ = strconv.Atoi(token)
			}
			const pageSize = 2
			end := start + pageSize
			truncated := false
			nextTok := ""
			if end < len(keys) {
				truncated = true
				nextTok = strconv.Itoa(end)
			} else {
				end = len(keys)
			}

			s3Mu.Lock()
			listPagesServed++
			s3Mu.Unlock()

			res := s3ListObjectsV2XML{
				Name:                  bucket,
				Prefix:                qPrefix,
				KeyCount:              end - start,
				MaxKeys:               pageSize,
				IsTruncated:           truncated,
				NextContinuationToken: nextTok,
			}
			for _, k := range keys[start:end] {
				res.Contents = append(res.Contents, S3ObjectInfo{
					Key:  k,
					Size: int64(len(objects[k])),
				})
			}
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusOK)
			_ = xml.NewEncoder(w).Encode(res)
			return
		}

		// GetObject
		data, ok := objects[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`<Error><Code>NoSuchKey</Code><Message>key not found</Message></Error>`))
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	}))
	defer s3Srv.Close()

	// Verify virtual-hosted host construction directly.
	vhClient, err := NewS3Client(S3Config{
		Bucket:    "my-bucket",
		Endpoint:  "https://storage.yandexcloud.net",
		Region:    "ru-central1",
		AccessKey: "ak",
		SecretKey: "sk",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if vhClient.host != "my-bucket.storage.yandexcloud.net" {
		t.Errorf("virtual-hosted host = %q, want my-bucket.storage.yandexcloud.net", vhClient.host)
	}

	// End-to-end `0x40 rescue --s3` using S3_* env var fallbacks + --versions + --out!
	outDir := t.TempDir()
	env := map[string]string{
		"S3_BUCKET":         bucket,
		"S3_ENDPOINT":       s3Srv.URL,
		"S3_REGION":         region,
		"S3_ACCESS_KEY":     accessKey,
		"S3_SECRET_KEY":     secretKey,
		"S3_PREFIX":         prefix,
		"S3_USE_PATH_STYLE": "true",
	}
	var stdout, stderr bytes.Buffer
	rescueApp := &App{
		Stdin:  strings.NewReader(""),
		Stdout: &stdout,
		Stderr: &stderr,
		Getenv: func(k string) string { return env[k] },
		Now:    func() time.Time { return fixedNow },
	}

	if err := rescueApp.Run([]string{"rescue", "--s3", "--key", kitPath, "--out", outDir, "--versions", "--json"}); err != nil {
		t.Fatalf("rescue --s3 failed: %v\nstderr:\n%s", err, stderr.String())
	}

	var sum rescueSummary
	if err := json.Unmarshal(stdout.Bytes(), &sum); err != nil {
		t.Fatalf("unmarshal rescue --s3 --json: %v\n%s", err, stdout.String())
	}
	if sum.Source != "s3" || sum.S3Bucket != bucket || sum.Restored != 4 || sum.Verified != 4 || sum.Skipped != 1 || sum.Failed != 0 {
		t.Fatalf("unexpected rescue --s3 summary: %+v", sum)
	}

	s3Mu.Lock()
	pages := listPagesServed
	s3Mu.Unlock()
	if pages < 3 {
		t.Errorf("expected paginated ListObjectsV2 (>= 3 pages for 5 objects at pageSize=2), got %d", pages)
	}

	checkFile := func(rel string, want []byte) {
		t.Helper()
		got, err := os.ReadFile(filepath.Join(outDir, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read restored %s: %v", rel, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("restored %s content mismatch", rel)
		}
	}
	checkFile("alice/Docs/contract.pdf", docPlain)
	checkFile("alice/Logs/server.log", logPlain)
	checkFile("alice/DropBox/vault.txt", pqPlain)
	checkFile("_versions/alice/Docs/contract.pdf.v1", v1Plain)
}

// --- 6. Developer Ergonomics: --copy, completion, Global --json, Version 2.6.0 ---

func TestShareCopyCompletionAndGlobalJSON(t *testing.T) {
	if Version != "2.6.0" {
		t.Fatalf("Version = %q, want 2.6.0", Version)
	}

	const token = "0x40_pat_ergonomics"
	mock := newMockServer(token)
	ts := time.Date(2026, 12, 13, 19, 30, 0, 0, time.UTC)
	file := mock.seedFile("cccccccc-1111-2222-3333-444444444444", "/docs/", "guide.md", []byte("# Guide v2.6.0"), ts)
	ver := mock.seedVersion(file.ID, "dddddddd-1111-2222-3333-444444444444", 1, []byte("# Guide v1"), ts.Add(-time.Hour))

	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	// 1. share --copy (success) + graceful fallback when no clipboard utility is installed
	var copiedText string
	app, stdout, stderr := newTestApp(srv.URL, token, nil, ts)
	app.ClipboardFunc = func(s string) (string, error) {
		copiedText = s
		return "pbcopy", nil
	}
	if err := app.Run([]string{"share", "/docs/guide.md", "--copy"}); err != nil {
		t.Fatalf("share --copy failed: %v", err)
	}
	wantURL := srv.URL + "/share/" + mock.shareToken
	if strings.TrimSpace(stdout.String()) != wantURL {
		t.Errorf("share --copy stdout = %q, want %q", stdout.String(), wantURL)
	}
	if copiedText != wantURL {
		t.Errorf("clipboard got %q, want %q", copiedText, wantURL)
	}
	if !strings.Contains(stderr.String(), "Copied share URL to clipboard") {
		t.Errorf("expected clipboard note in stderr: %q", stderr.String())
	}

	// Graceful degradation when no clipboard tool is installed
	stdout.Reset()
	stderr.Reset()
	app.ClipboardFunc = func(string) (string, error) { return "", errNoClipboardTool }
	if err := app.Run([]string{"put", "-", "/docs/piped.txt", "--share", "--copy"}); err != nil {
		t.Fatalf("put --share --copy should degrade gracefully, got error: %v", err)
	}
	if strings.TrimSpace(stdout.String()) != wantURL {
		t.Errorf("put --share --copy stdout = %q, want %q", stdout.String(), wantURL)
	}
	if !strings.Contains(stderr.String(), "no clipboard utility found") {
		t.Errorf("expected helpful clipboard fallback note in stderr, got %q", stderr.String())
	}

	// 2. Completion scripts for bash, zsh, fish
	for _, sh := range []struct {
		name     string
		contains []string
	}{
		{"bash", []string{"_0x40_completions", "complete -F", "bisync", "completion", "--s3-path-style", "--copy", "--json", "keep-both"}},
		{"zsh", []string{"#compdef 0x40", "compdef _0x40 0x40", "bisync", "completion", "--s3-bucket", "--copy", "--json"}},
		{"fish", []string{"complete -c 0x40", "__fish_use_subcommand", "bisync", "completion", "s3-path-style", "copy", "json"}},
	} {
		stdout.Reset()
		if err := app.Run([]string{"completion", sh.name}); err != nil {
			t.Fatalf("completion %s failed: %v", sh.name, err)
		}
		out := stdout.String()
		for _, sub := range sh.contains {
			if !strings.Contains(out, sub) {
				t.Errorf("completion %s output missing %q", sh.name, sub)
			}
		}
	}
	if err := app.Run([]string{"completion", "powershell"}); err == nil {
		t.Fatal("expected unsupported shell to return error")
	}

	// 3. Global --json flag BEFORE and AFTER subcommand across all required commands!
	assertValidJSON := func(label string, raw []byte) map[string]any {
		t.Helper()
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("%s did not emit valid JSON: %v\nraw:\n%s", label, err, string(raw))
		}
		return m
	}

	// whoami (--json before subcommand)
	stdout.Reset()
	if err := app.Run([]string{"--json", "whoami"}); err != nil {
		t.Fatalf("--json whoami: %v", err)
	}
	m := assertValidJSON("whoami", stdout.Bytes())
	if m["server"] != srv.URL {
		t.Errorf("whoami json server = %v", m["server"])
	}

	// ls (--json after subcommand)
	stdout.Reset()
	if err := app.Run([]string{"ls", "/docs", "--json"}); err != nil {
		t.Fatalf("ls --json: %v", err)
	}
	m = assertValidJSON("ls", stdout.Bytes())
	if items, ok := m["items"].([]any); !ok || len(items) == 0 {
		t.Errorf("ls json items = %v", m["items"])
	}

	// put (--json before subcommand)
	localUpload := filepath.Join(t.TempDir(), "hello.txt")
	_ = os.WriteFile(localUpload, []byte("json put body"), 0o644)
	stdout.Reset()
	if err := app.Run([]string{"--json", "put", localUpload, "/docs/hello.txt"}); err != nil {
		t.Fatalf("--json put: %v", err)
	}
	m = assertValidJSON("put", stdout.Bytes())
	if m["path"] != "/docs/hello.txt" {
		t.Errorf("put json path = %v", m["path"])
	}

	// get (--json after subcommand)
	dlPath := filepath.Join(t.TempDir(), "out.md")
	stdout.Reset()
	if err := app.Run([]string{"get", "/docs/guide.md", dlPath, "--json"}); err != nil {
		t.Fatalf("get --json: %v", err)
	}
	m = assertValidJSON("get", stdout.Bytes())
	if m["file_id"] != file.ID {
		t.Errorf("get json file_id = %v", m["file_id"])
	}

	// share (--json before subcommand)
	stdout.Reset()
	if err := app.Run([]string{"--json", "share", "/docs/guide.md"}); err != nil {
		t.Fatalf("--json share: %v", err)
	}
	m = assertValidJSON("share", stdout.Bytes())
	if m["url"] != wantURL {
		t.Errorf("share json url = %v", m["url"])
	}

	// versions (--json after subcommand)
	stdout.Reset()
	if err := app.Run([]string{"versions", "/docs/guide.md", "--json"}); err != nil {
		t.Fatalf("versions --json: %v", err)
	}
	m = assertValidJSON("versions", stdout.Bytes())
	if vers, ok := m["versions"].([]any); !ok || len(vers) != 1 {
		t.Errorf("versions json = %v", m["versions"])
	}

	// restore (--json before subcommand)
	stdout.Reset()
	if err := app.Run([]string{"--json", "restore", "/docs/guide.md", ver.ID}); err != nil {
		t.Fatalf("--json restore: %v", err)
	}
	m = assertValidJSON("restore", stdout.Bytes())
	if m["restored"] != true || m["version_id"] != ver.ID {
		t.Errorf("restore json = %v", m)
	}

	// rm (--json after subcommand)
	stdout.Reset()
	if err := app.Run([]string{"rm", "/docs/hello.txt", "--json"}); err != nil {
		t.Fatalf("rm --json: %v", err)
	}
	m = assertValidJSON("rm", stdout.Bytes())
	if m["deleted"] != true {
		t.Errorf("rm json = %v", m)
	}

	// version (--json)
	stdout.Reset()
	if err := app.Run([]string{"--json", "version"}); err != nil {
		t.Fatalf("--json version: %v", err)
	}
	m = assertValidJSON("version", stdout.Bytes())
	if m["version"] != "2.6.0" {
		t.Errorf("version json = %v", m)
	}

	// Help text includes all new v2.6.0 features
	stdout.Reset()
	if err := app.Run([]string{"--help"}); err != nil {
		t.Fatalf("--help: %v", err)
	}
	for _, kw := range []string{"2.6.0", "--json", "bisync", "completion", "--copy", "--s3", "S3_BUCKET"} {
		if !strings.Contains(stdout.String(), kw) {
			t.Errorf("help output missing %q", kw)
		}
	}
}
