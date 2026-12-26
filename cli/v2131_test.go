package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestV2131_SyncDeleteSendsIfMatchAndSkipsOn412(t *testing.T) {
	const token = "0x40_pat_sync_412"
	baseNow := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

	mock := newMockServer(token)
	fConcurrent := mock.seedFile("11111111-1111-4111-8111-111111111111", "/syncdir/", "concurrent.txt", []byte("original-remote-v1"), baseNow)
	fStale := mock.seedFile("22222222-2222-4222-8222-222222222222", "/syncdir/", "stale.txt", []byte("stale-remote-v1"), baseNow)
	origConcurrentSHA := fConcurrent.SHA256
	origStaleSHA := fStale.SHA256

	var mu sync.Mutex
	seenIfMatch := map[string]string{}
	seenExpSHA := map[string]string{}

	handler := newPreconditionEnforcingMock(mock, func(r *http.Request) {
		if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/files/") {
			id := strings.TrimPrefix(r.URL.Path, "/api/files/")
			mu.Lock()
			seenIfMatch[id] = r.Header.Get("If-Match")
			seenExpSHA[id] = r.Header.Get("X-Expected-SHA256")
			mu.Unlock()
			// Simulate concurrent remote edit to concurrent.txt right before DELETE hits server.
			if id == fConcurrent.ID {
				mock.mu.Lock()
				if cur, ok := mock.files[id]; ok {
					newBody := []byte("concurrent-remote-v2-edited-elsewhere")
					cur.SHA256 = v213SHA256Hex(newBody)
					cur.Size = int64(len(newBody))
					mock.contents[id] = newBody
				}
				mock.mu.Unlock()
			}
		}
	})

	srv := httptest.NewServer(handler)
	defer srv.Close()

	localDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	if err := SaveConfig(cfgPath, Config{URL: srv.URL, Token: token}); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	var stdout, stderr bytes.Buffer
	app := &App{
		Stdin:      strings.NewReader(""),
		Stdout:     &stdout,
		Stderr:     &stderr,
		Getenv:     func(string) string { return "" },
		ConfigPath: cfgPath,
		HTTPClient: srv.Client(),
	}

	if err := app.Run([]string{"--json", "sync", localDir, "/syncdir", "--delete"}); err != nil {
		t.Fatalf("sync --delete returned unexpected error: %v (stderr=%s)", err, stderr.String())
	}

	// Verify If-Match & X-Expected-SHA256 headers were sent for both remote files.
	mu.Lock()
	gotConcurrentIfMatch := seenIfMatch[fConcurrent.ID]
	gotConcurrentExp := seenExpSHA[fConcurrent.ID]
	gotStaleIfMatch := seenIfMatch[fStale.ID]
	gotStaleExp := seenExpSHA[fStale.ID]
	mu.Unlock()

	if gotConcurrentIfMatch != `"`+origConcurrentSHA+`"` || gotConcurrentExp != origConcurrentSHA {
		t.Fatalf("concurrent.txt DELETE headers = If-Match:%q X-Expected-SHA256:%q, want %q / %q",
			gotConcurrentIfMatch, gotConcurrentExp, `"`+origConcurrentSHA+`"`, origConcurrentSHA)
	}
	if gotStaleIfMatch != `"`+origStaleSHA+`"` || gotStaleExp != origStaleSHA {
		t.Fatalf("stale.txt DELETE headers = If-Match:%q X-Expected-SHA256:%q, want %q / %q",
			gotStaleIfMatch, gotStaleExp, `"`+origStaleSHA+`"`, origStaleSHA)
	}

	// Concurrently modified remote file must be preserved; stale file must be deleted.
	mock.mu.Lock()
	_, concurrentStillExists := mock.files[fConcurrent.ID]
	_, staleStillExists := mock.files[fStale.ID]
	mock.mu.Unlock()

	if !concurrentStillExists {
		t.Fatal("concurrently modified remote file was deleted despite HTTP 412")
	}
	if staleStillExists {
		t.Fatal("unmodified stale remote file should have been deleted")
	}

	// Stderr must warn cleanly about the HTTP 412 skip.
	if !strings.Contains(stderr.String(), "HTTP 412") || !strings.Contains(stderr.String(), "concurrent.txt") {
		t.Errorf("expected HTTP 412 warning for concurrent.txt on stderr, got: %q", stderr.String())
	}

	// JSON summary must reflect 1 deleted, 1 skipped (skip_conflict).
	var summary syncSummary
	if err := json.Unmarshal(stdout.Bytes(), &summary); err != nil {
		t.Fatalf("invalid JSON summary: %v (raw=%s)", err, stdout.String())
	}
	if summary.Deleted != 1 || summary.Skipped != 1 {
		t.Errorf("summary deleted=%d skipped=%d, want deleted=1 skipped=1", summary.Deleted, summary.Skipped)
	}
	foundSkipConflict := false
	for _, act := range summary.Actions {
		if act.Action == "skip_conflict" && act.Path == "concurrent.txt" && act.FileID == fConcurrent.ID {
			foundSkipConflict = true
		}
	}
	if !foundSkipConflict {
		t.Errorf("expected skip_conflict action for concurrent.txt, got actions=%+v", summary.Actions)
	}
}

func TestV2131_SyncSupersededCopyDeleteSendsIfMatchAndWarnsOn412(t *testing.T) {
	const token = "0x40_pat_sync_superseded_412"
	baseNow := time.Date(2026, 12, 25, 12, 30, 0, 0, time.UTC)

	mock := newMockServer(token)
	oldRemote := mock.seedFile("33333333-3333-4333-8333-333333333333", "/docs/", "report.txt", []byte("remote-v1"), baseNow)
	oldSHA := oldRemote.SHA256

	var mu sync.Mutex
	var gotIfMatch, gotExpSHA string

	handler := newPreconditionEnforcingMock(mock, func(r *http.Request) {
		if r.Method == http.MethodDelete && r.URL.Path == "/api/files/"+oldRemote.ID {
			mu.Lock()
			gotIfMatch = r.Header.Get("If-Match")
			gotExpSHA = r.Header.Get("X-Expected-SHA256")
			mu.Unlock()
			// Mutate oldRemote SHA256 before DELETE executes to trigger HTTP 412.
			mock.mu.Lock()
			if cur, ok := mock.files[oldRemote.ID]; ok {
				cur.SHA256 = v213SHA256Hex([]byte("concurrent-remote-v2"))
			}
			mock.mu.Unlock()
		}
	})

	srv := httptest.NewServer(handler)
	defer srv.Close()

	localDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(localDir, "report.txt"), []byte("local-v2-updated"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	if err := SaveConfig(cfgPath, Config{URL: srv.URL, Token: token}); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	var stdout, stderr bytes.Buffer
	app := &App{
		Stdin:      strings.NewReader(""),
		Stdout:     &stdout,
		Stderr:     &stderr,
		Getenv:     func(string) string { return "" },
		ConfigPath: cfgPath,
		HTTPClient: srv.Client(),
	}

	if err := app.Run([]string{"sync", localDir, "/docs"}); err != nil {
		t.Fatalf("sync returned unexpected error: %v (stderr=%s)", err, stderr.String())
	}

	mu.Lock()
	if gotIfMatch != `"`+oldSHA+`"` || gotExpSHA != oldSHA {
		t.Fatalf("superseded DELETE headers = If-Match:%q X-Expected-SHA256:%q, want %q / %q",
			gotIfMatch, gotExpSHA, `"`+oldSHA+`"`, oldSHA)
	}
	mu.Unlock()

	mock.mu.Lock()
	_, oldStillPresent := mock.files[oldRemote.ID]
	mock.mu.Unlock()
	if !oldStillPresent {
		t.Fatal("concurrently modified superseded remote copy should be preserved on HTTP 412")
	}
	if !strings.Contains(stderr.String(), "HTTP 412") || !strings.Contains(stderr.String(), "report.txt") {
		t.Errorf("expected HTTP 412 warning on stderr, got: %q", stderr.String())
	}
}

func TestV2131_CmdRmSanitizesTerminalOutput(t *testing.T) {
	const token = "0x40_pat_rm_ansi"
	baseNow := time.Date(2026, 12, 25, 13, 0, 0, 0, time.UTC)

	t.Run("file rm strips C1 ANSI CSI/OSC sequences from terminal output but preserves raw JSON", func(t *testing.T) {
		mock := newMockServer(token)
		// 8-bit C1 CSI (\u009b...m) and OSC (\u009d...\u009c) pass sanitizeVirtualPath (r >= 0x20)
		// so cmdRm MUST wrap terminal output in sanitizeTerminalString.
		ansiName := "\u009b31mred-file\u009b0m.txt"
		cleanUUID := "aaaaaaaa-1111-4111-8111-111111111111"
		mock.seedFile(cleanUUID, "/docs/", ansiName, []byte("hello"), baseNow)

		srv := httptest.NewServer(mock.handler())
		defer srv.Close()

		cfgPath := filepath.Join(t.TempDir(), "config.json")
		if err := SaveConfig(cfgPath, Config{URL: srv.URL, Token: token}); err != nil {
			t.Fatal(err)
		}

		// Terminal output strips C1 ANSI sequences.
		var stdout, stderr bytes.Buffer
		app := &App{
			Stdin:      strings.NewReader(""),
			Stdout:     &stdout,
			Stderr:     &stderr,
			Getenv:     func(string) string { return "" },
			ConfigPath: cfgPath,
			HTTPClient: srv.Client(),
		}
		target := "/docs/" + ansiName
		if err := app.Run([]string{"rm", target}); err != nil {
			t.Fatalf("rm failed: %v", err)
		}
		out := stdout.String()
		if strings.ContainsAny(out, "\x1b\u009b\u009d\u009c") {
			t.Fatalf("terminal rm output leaked escape sequence: %q", out)
		}
		if !strings.Contains(out, "Deleted /docs/red-file.txt (id="+cleanUUID+")") {
			t.Errorf("unexpected sanitized rm output: %q", out)
		}

		// Re-seed and verify --json preserves raw target value.
		mock.seedFile(cleanUUID, "/docs/", ansiName, []byte("hello"), baseNow)
		stdout.Reset()
		if err := app.Run([]string{"--json", "rm", target}); err != nil {
			t.Fatalf("rm --json failed: %v", err)
		}
		var res map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("invalid json: %v (%s)", err, stdout.String())
		}
		if res["target"] != target {
			t.Errorf("json target = %q, want raw %q", res["target"], target)
		}
	})

	t.Run("directory error and --folder delete strip C1 ANSI sequences from terminal output", func(t *testing.T) {
		mock := newMockServer(token)
		ansiFolder := "\u009d0;pwned-title\u009c\u009b2Jsecret-dir\u009b0m"
		mock.seedFolder("bbbbbbbb-2222-4222-8222-222222222222", "/", ansiFolder, baseNow)

		srv := httptest.NewServer(mock.handler())
		defer srv.Close()

		cfgPath := filepath.Join(t.TempDir(), "config.json")
		if err := SaveConfig(cfgPath, Config{URL: srv.URL, Token: token}); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer
		app := &App{
			Stdin:      strings.NewReader(""),
			Stdout:     &stdout,
			Stderr:     &stderr,
			Getenv:     func(string) string { return "" },
			ConfigPath: cfgPath,
			HTTPClient: srv.Client(),
		}

		// Without --folder: error message must strip C1 ANSI sequences.
		err := app.Run([]string{"rm", "/" + ansiFolder})
		if err == nil {
			t.Fatal("expected error deleting directory without --folder")
		}
		if strings.ContainsAny(err.Error(), "\x1b\u009b\u009d\u009c") {
			t.Fatalf("directory error leaked escape sequence: %q", err.Error())
		}
		if !strings.Contains(err.Error(), "/secret-dir is a directory; pass --folder to delete it") {
			t.Errorf("unexpected directory error: %q", err.Error())
		}

		// With --folder: stdout must strip C1 ANSI sequences.
		stdout.Reset()
		if err := app.Run([]string{"rm", "--folder", "/" + ansiFolder}); err != nil {
			t.Fatalf("rm --folder failed: %v", err)
		}
		if strings.ContainsAny(stdout.String(), "\x1b\u009b\u009d\u009c") {
			t.Fatalf("rm --folder output leaked escape sequence: %q", stdout.String())
		}
		if !strings.Contains(stdout.String(), "Deleted folder /secret-dir") {
			t.Errorf("unexpected rm --folder output: %q", stdout.String())
		}
	})
}
