package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// mockServer simulates the 0x40 Cloud backend API in memory for unit tests.
type mockServer struct {
	mu             sync.Mutex
	expectedToken  string
	user           User
	stats          StorageStats
	files          map[string]*FileItem // id -> file
	contents       map[string][]byte    // id -> plaintext bytes
	folders        map[string]bool      // normalized dir path (e.g. "/a/b/") -> exists
	createdFolders []string
	uploadedIDs    []string
	deletedIDs     []string
	deletedFolders []string

	// chunked upload state
	sessions           map[string]*mockUploadSession
	failChunkOnceKey   string // "index" to fail with 503 on first attempt
	failedChunkAlready bool

	// share state
	lastShareFileID string
	lastShareReq    *CreateShareRequest
	shareToken      string

	// request counters
	listByPathCalls int
	nextSeq         int
}

type mockUploadSession struct {
	id          string
	filename    string
	virtualPath string
	size        int64
	chunkSize   int64
	totalChunks int
	chunks      map[int][]byte
}

func newMockServer(token string) *mockServer {
	return &mockServer{
		expectedToken: token,
		user: User{
			ID:       1,
			Username: "alice",
			Email:    "alice@example.com",
			Role:     "admin",
			IsActive: true,
		},
		stats: StorageStats{
			TotalUsed:      2 * 1024 * 1024 * 1024, // 2 GiB
			Limit:          10 * 1024 * 1024 * 1024,
			StorageBackend: "s3",
		},
		files:      make(map[string]*FileItem),
		contents:   make(map[string][]byte),
		folders:    map[string]bool{"/": true},
		sessions:   make(map[string]*mockUploadSession),
		shareToken: "tok_abc123xyz",
	}
}

func (m *mockServer) nextUUID() string {
	m.nextSeq++
	return fmt.Sprintf("11111111-2222-3333-4444-%012d", m.nextSeq)
}

func (m *mockServer) seedFile(id, virtualPath, name string, data []byte, ts time.Time) *FileItem {
	m.mu.Lock()
	defer m.mu.Unlock()
	if id == "" {
		id = m.nextUUID()
	}
	item := &FileItem{
		ID:             id,
		CreatedAt:      ts,
		UpdatedAt:      ts,
		UserID:         1,
		Filename:       id + filepath.Ext(name),
		OriginalName:   name,
		StorageBackend: m.stats.StorageBackend,
		VirtualPath:    normalizeDirPath(virtualPath),
		SHA256:         sha256Hex(data),
		MimeType:       "application/octet-stream",
		Size:           int64(len(data)),
	}
	m.files[id] = item
	m.contents[id] = append([]byte(nil), data...)
	return item
}

func (m *mockServer) seedFolder(id, parentPath, name string, ts time.Time) *FileItem {
	m.mu.Lock()
	defer m.mu.Unlock()
	parentPath = normalizeDirPath(parentPath)
	item := &FileItem{
		ID:           id,
		CreatedAt:    ts,
		UpdatedAt:    ts,
		UserID:       1,
		OriginalName: name,
		VirtualPath:  parentPath,
		FolderName:   name,
		MimeType:     "inode/directory",
	}
	key := id
	if key == "" || key == ZeroUUID {
		key = "implicit:" + parentPath + name
	}
	m.files[key] = item
	m.folders[normalizeDirPath(parentPath+name+"/")] = true
	return item
}

func (m *mockServer) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth != "Bearer "+m.expectedToken {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid token"})
			return
		}

		p := r.URL.Path
		switch {
		case r.Method == http.MethodGet && p == "/api/auth/me":
			m.mu.Lock()
			u := m.user
			m.mu.Unlock()
			writeJSON(w, http.StatusOK, u)

		case r.Method == http.MethodGet && p == "/api/files/storage":
			m.mu.Lock()
			s := m.stats
			m.mu.Unlock()
			writeJSON(w, http.StatusOK, s)

		case r.Method == http.MethodGet && p == "/api/files/by-path":
			qPath := normalizeDirPath(r.URL.Query().Get("path"))
			m.mu.Lock()
			m.listByPathCalls++
			var out []FileItem
			for _, f := range m.files {
				if normalizeDirPath(f.VirtualPath) == qPath {
					out = append(out, *f)
				}
			}
			m.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"files": out})

		case r.Method == http.MethodGet && p == "/api/files":
			m.mu.Lock()
			var out []FileItem
			for _, f := range m.files {
				out = append(out, *f)
			}
			m.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"files": out})

		case r.Method == http.MethodPost && p == "/api/files/folder":
			var req struct {
				Path string `json:"path"`
				Name string `json:"name"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json"})
				return
			}
			fullDir := normalizeDirPath(normalizeDirPath(req.Path) + req.Name + "/")
			m.mu.Lock()
			if m.folders[fullDir] {
				m.mu.Unlock()
				writeJSON(w, http.StatusConflict, map[string]string{"error": "folder already exists"})
				return
			}
			m.folders[fullDir] = true
			m.createdFolders = append(m.createdFolders, fullDir)
			id := m.nextUUID()
			folder := &FileItem{
				ID:           id,
				CreatedAt:    time.Now().UTC(),
				UpdatedAt:    time.Now().UTC(),
				OriginalName: req.Name,
				VirtualPath:  normalizeDirPath(req.Path),
				FolderName:   req.Name,
				MimeType:     "inode/directory",
			}
			m.files[id] = folder
			m.mu.Unlock()
			writeJSON(w, http.StatusCreated, map[string]any{"folder": folder})

		case r.Method == http.MethodDelete && p == "/api/files/folder":
			qPath := r.URL.Query().Get("path")
			m.mu.Lock()
			m.deletedFolders = append(m.deletedFolders, qPath)
			delete(m.folders, normalizeDirPath(qPath))
			m.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]string{"message": "folder deleted successfully"})

		case r.Method == http.MethodPost && p == "/api/files/upload":
			if err := r.ParseMultipartForm(32 << 20); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			f, hdr, err := r.FormFile("file")
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no file provided"})
				return
			}
			data, _ := io.ReadAll(f)
			_ = f.Close()
			vpath := normalizeDirPath(r.FormValue("virtual_path"))

			m.mu.Lock()
			id := m.nextUUID()
			now := time.Now().UTC()
			item := &FileItem{
				ID:             id,
				CreatedAt:      now,
				UpdatedAt:      now,
				UserID:         1,
				Filename:       id + filepath.Ext(hdr.Filename),
				OriginalName:   hdr.Filename,
				StorageBackend: m.stats.StorageBackend,
				VirtualPath:    vpath,
				SHA256:         sha256Hex(data),
				MimeType:       "application/octet-stream",
				Size:           int64(len(data)),
			}
			m.files[id] = item
			m.contents[id] = data
			m.uploadedIDs = append(m.uploadedIDs, id)
			m.mu.Unlock()
			writeJSON(w, http.StatusCreated, item)

		case r.Method == http.MethodPost && p == "/api/files/uploads/init":
			var req InitUploadRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
				return
			}
			chunkSize := req.ChunkSize
			if chunkSize <= 0 {
				chunkSize = DefaultChunkSize
			}
			totalChunks := 1
			if req.Size > 0 {
				totalChunks = int((req.Size + chunkSize - 1) / chunkSize)
			}
			m.mu.Lock()
			uid := m.nextUUID()
			m.sessions[uid] = &mockUploadSession{
				id:          uid,
				filename:    req.Filename,
				virtualPath: normalizeDirPath(req.VirtualPath),
				size:        req.Size,
				chunkSize:   chunkSize,
				totalChunks: totalChunks,
				chunks:      make(map[int][]byte),
			}
			m.mu.Unlock()
			writeJSON(w, http.StatusCreated, UploadStatusResponse{
				UploadID:       uid,
				ChunkSize:      chunkSize,
				TotalChunks:    totalChunks,
				UploadedChunks: []int{},
			})

		case r.Method == http.MethodPut && strings.HasPrefix(p, "/api/files/uploads/") && strings.Contains(p, "/chunks/"):
			rest := strings.TrimPrefix(p, "/api/files/uploads/")
			parts := strings.Split(rest, "/chunks/")
			if len(parts) != 2 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad chunk path"})
				return
			}
			uid := parts[0]
			idx, err := strconv.Atoi(parts[1])
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad chunk index"})
				return
			}
			body, _ := io.ReadAll(r.Body)

			m.mu.Lock()
			if m.failChunkOnceKey == strconv.Itoa(idx) && !m.failedChunkAlready {
				m.failedChunkAlready = true
				m.mu.Unlock()
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "transient error"})
				return
			}
			sess, ok := m.sessions[uid]
			if !ok {
				m.mu.Unlock()
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "upload not found"})
				return
			}
			sess.chunks[idx] = body
			count := len(sess.chunks)
			total := sess.totalChunks
			m.mu.Unlock()
			writeJSON(w, http.StatusOK, ChunkUploadResponse{
				ChunkIndex:    idx,
				UploadedCount: count,
				TotalChunks:   total,
			})

		case r.Method == http.MethodPost && strings.HasPrefix(p, "/api/files/uploads/") && strings.HasSuffix(p, "/complete"):
			uid := strings.TrimSuffix(strings.TrimPrefix(p, "/api/files/uploads/"), "/complete")
			m.mu.Lock()
			sess, ok := m.sessions[uid]
			if !ok {
				m.mu.Unlock()
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "upload not found"})
				return
			}
			var assembled bytes.Buffer
			for i := 0; i < sess.totalChunks; i++ {
				chunk, exists := sess.chunks[i]
				if !exists {
					m.mu.Unlock()
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing chunk"})
					return
				}
				assembled.Write(chunk)
			}
			data := assembled.Bytes()
			id := m.nextUUID()
			now := time.Now().UTC()
			item := &FileItem{
				ID:             id,
				CreatedAt:      now,
				UpdatedAt:      now,
				UserID:         1,
				Filename:       id + filepath.Ext(sess.filename),
				OriginalName:   sess.filename,
				StorageBackend: m.stats.StorageBackend,
				VirtualPath:    sess.virtualPath,
				SHA256:         sha256Hex(data),
				MimeType:       "application/octet-stream",
				Size:           int64(len(data)),
			}
			m.files[id] = item
			m.contents[id] = data
			m.uploadedIDs = append(m.uploadedIDs, id)
			delete(m.sessions, uid)
			m.mu.Unlock()
			writeJSON(w, http.StatusCreated, item)

		case r.Method == http.MethodGet && strings.HasPrefix(p, "/api/files/") && strings.HasSuffix(p, "/download"):
			id := strings.TrimSuffix(strings.TrimPrefix(p, "/api/files/"), "/download")
			m.mu.Lock()
			f, ok := m.files[id]
			data := m.contents[id]
			m.mu.Unlock()
			if !ok {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "file not found"})
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", f.OriginalName))
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)

		case r.Method == http.MethodPost && strings.HasPrefix(p, "/api/files/") && strings.HasSuffix(p, "/share"):
			id := strings.TrimSuffix(strings.TrimPrefix(p, "/api/files/"), "/share")
			var req CreateShareRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			m.mu.Lock()
			if _, ok := m.files[id]; !ok {
				m.mu.Unlock()
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "file not found"})
				return
			}
			reqCopy := req
			m.lastShareFileID = id
			m.lastShareReq = &reqCopy
			tok := m.shareToken
			m.mu.Unlock()

			fileIDCopy := id
			writeJSON(w, http.StatusCreated, SharedFile{
				ID:            1,
				Token:         tok,
				ShareType:     "file",
				FileID:        &fileIDCopy,
				HasPassword:   req.Password != "",
				BurnAfterRead: req.BurnAfterRead,
				Limit:         req.Limit,
				ExpiresAt:     req.ExpiresAt,
			})

		case r.Method == http.MethodDelete && strings.HasPrefix(p, "/api/files/"):
			id := strings.TrimPrefix(p, "/api/files/")
			m.mu.Lock()
			if _, ok := m.files[id]; !ok {
				m.mu.Unlock()
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "file not found"})
				return
			}
			delete(m.files, id)
			delete(m.contents, id)
			m.deletedIDs = append(m.deletedIDs, id)
			m.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]string{"message": "file deleted successfully"})

		default:
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "route not found: " + r.Method + " " + p})
		}
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func newTestApp(serverURL, token string, stdin io.Reader, now time.Time) (*App, *bytes.Buffer, *bytes.Buffer) {
	var stdout, stderr bytes.Buffer
	if stdin == nil {
		stdin = strings.NewReader("")
	}
	env := map[string]string{
		EnvURL:   serverURL,
		EnvToken: token,
	}
	app := &App{
		Stdin:  stdin,
		Stdout: &stdout,
		Stderr: &stderr,
		Getenv: func(k string) string { return env[k] },
		Now:    func() time.Time { return now },
	}
	return app, &stdout, &stderr
}

// --- Unit Tests ---

func TestParseDuration(t *testing.T) {
	validCases := []struct {
		in   string
		want time.Duration
	}{
		{"1h", time.Hour},
		{"30m", 30 * time.Minute},
		{"24h", 24 * time.Hour},
		{"7d", 7 * 24 * time.Hour},
		{"1d12h", 36 * time.Hour},
		{"1.5d", 36 * time.Hour},
		{"2w", 14 * 24 * time.Hour},
		{"1w2d3h4m", (9*24+3)*time.Hour + 4*time.Minute},
	}

	for _, tc := range validCases {
		got, err := parseDuration(tc.in)
		if err != nil {
			t.Errorf("parseDuration(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("parseDuration(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}

	invalidCases := []string{"", "0s", "-1h", "-7d", "d", "abc", "7x", "100000d"}
	for _, in := range invalidCases {
		if got, err := parseDuration(in); err == nil {
			t.Errorf("parseDuration(%q) = %v, want error", in, got)
		}
	}
}

func TestSplitPutDestination(t *testing.T) {
	fixedNow := time.Date(2026, 12, 13, 10, 15, 30, 0, time.UTC)

	tests := []struct {
		name         string
		localSource  string
		remoteArg    string
		nameOverride string
		wantDir      string
		wantFile     string
		wantErr      bool
	}{
		{
			name:        "stdin with remote file path",
			localSource: "-",
			remoteArg:   "/backups/db.sql",
			wantDir:     "/backups/",
			wantFile:    "db.sql",
		},
		{
			name:        "stdin with remote dir trailing slash uses timestamp name",
			localSource: "-",
			remoteArg:   "/backups/",
			wantDir:     "/backups/",
			wantFile:    "stdin-20261213-101530.bin",
		},
		{
			name:         "stdin with remote dir and --name override",
			localSource:  "-",
			remoteArg:    "/backups/",
			nameOverride: "nightly.sql.gz",
			wantDir:      "/backups/",
			wantFile:     "nightly.sql.gz",
		},
		{
			name:         "stdin with remote dir without trailing slash and --name override",
			localSource:  "-",
			remoteArg:    "/backups",
			nameOverride: "dump.sql",
			wantDir:      "/backups/",
			wantFile:     "dump.sql",
		},
		{
			name:        "stdin with no remote path defaults to root and timestamp name",
			localSource: "-",
			remoteArg:   "",
			wantDir:     "/",
			wantFile:    "stdin-20261213-101530.bin",
		},
		{
			name:        "local file with omitted remote path",
			localSource: "/tmp/report.pdf",
			remoteArg:   "",
			wantDir:     "/",
			wantFile:    "report.pdf",
		},
		{
			name:        "local file with remote dir trailing slash",
			localSource: "/tmp/report.pdf",
			remoteArg:   "/docs/2026/",
			wantDir:     "/docs/2026/",
			wantFile:    "report.pdf",
		},
		{
			name:        "local file renamed at remote path",
			localSource: "/tmp/report.pdf",
			remoteArg:   "/docs/q4-report.pdf",
			wantDir:     "/docs/",
			wantFile:    "q4-report.pdf",
		},
		{
			name:        "relative remote filename goes to root",
			localSource: "/tmp/a.txt",
			remoteArg:   "b.txt",
			wantDir:     "/",
			wantFile:    "b.txt",
		},
		{
			name:        "path traversal rejected",
			localSource: "-",
			remoteArg:   "/backups/../etc/passwd",
			wantErr:     true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotDir, gotFile, err := splitPutDestination(tc.localSource, tc.remoteArg, tc.nameOverride, fixedNow)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got dir=%q file=%q", gotDir, gotFile)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if gotDir != tc.wantDir || gotFile != tc.wantFile {
				t.Errorf("got (%q, %q), want (%q, %q)", gotDir, gotFile, tc.wantDir, tc.wantFile)
			}
		})
	}
}

func TestConfigAtomicSavePermissionsAndEnvOverrides(t *testing.T) {
	tmpDir := t.TempDir()
	xdgDir := filepath.Join(tmpDir, "xdg")

	cfgPath, err := DefaultConfigPath(func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return xdgDir
		}
		return ""
	})
	if err != nil {
		t.Fatalf("DefaultConfigPath: %v", err)
	}
	wantPath := filepath.Join(xdgDir, "0x40", "config.json")
	if cfgPath != wantPath {
		t.Fatalf("DefaultConfigPath = %q, want %q", cfgPath, wantPath)
	}

	if err := SaveConfig(cfgPath, Config{URL: "https://cloud.example.com/", Token: "0x40_pat_saved"}); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(filepath.Dir(cfgPath))
		if err != nil {
			t.Fatalf("stat dir: %v", err)
		}
		if perm := dirInfo.Mode().Perm(); perm != 0o700 {
			t.Errorf("config dir perm = %o, want 0700", perm)
		}

		fileInfo, err := os.Stat(cfgPath)
		if err != nil {
			t.Fatalf("stat file: %v", err)
		}
		if perm := fileInfo.Mode().Perm(); perm != 0o600 {
			t.Errorf("config file perm = %o, want 0600", perm)
		}
	}

	// Load without env overrides
	loaded, err := LoadConfig(cfgPath, func(string) string { return "" })
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if loaded.URL != "https://cloud.example.com" || loaded.Token != "0x40_pat_saved" {
		t.Fatalf("unexpected loaded config: %+v", loaded)
	}

	// Env overrides take precedence over config file
	overridden, err := LoadConfig(cfgPath, func(k string) string {
		switch k {
		case EnvURL:
			return "https://ci.example.com/"
		case EnvToken:
			return "0x40_pat_ci_env"
		}
		return ""
	})
	if err != nil {
		t.Fatalf("LoadConfig with env: %v", err)
	}
	if overridden.URL != "https://ci.example.com" || overridden.Token != "0x40_pat_ci_env" {
		t.Fatalf("env override failed: %+v", overridden)
	}
}

func TestLoginAndWhoami(t *testing.T) {
	const token = "0x40_pat_0123456789abcdef"
	mock := newMockServer(token)
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	cfgPath := filepath.Join(t.TempDir(), "0x40", "config.json")

	// Invalid token must fail and NOT write config.
	badApp := &App{
		Stdin:      strings.NewReader(""),
		Stdout:     &bytes.Buffer{},
		Stderr:     &bytes.Buffer{},
		Getenv:     func(string) string { return "" },
		ConfigPath: cfgPath,
	}
	if err := badApp.Run([]string{"login", "--url", srv.URL, "--token", "0x40_pat_wrong"}); err == nil {
		t.Fatal("expected login with wrong token to fail")
	}
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatalf("config file should not be saved after failed login")
	}

	// Valid interactive login via stdin prompts.
	var loginOut, loginErr bytes.Buffer
	loginApp := &App{
		Stdin:      strings.NewReader(srv.URL + "\n" + token + "\n"),
		Stdout:     &loginOut,
		Stderr:     &loginErr,
		Getenv:     func(string) string { return "" },
		ConfigPath: cfgPath,
	}
	if err := loginApp.Run([]string{"login"}); err != nil {
		t.Fatalf("interactive login failed: %v", err)
	}
	if !strings.Contains(loginOut.String(), "alice") || !strings.Contains(loginOut.String(), "alice@example.com") {
		t.Errorf("login output missing user info: %q", loginOut.String())
	}

	// Run whoami using the saved config file (no env vars).
	var whoOut, whoErr bytes.Buffer
	whoApp := &App{
		Stdin:      strings.NewReader(""),
		Stdout:     &whoOut,
		Stderr:     &whoErr,
		Getenv:     func(string) string { return "" },
		ConfigPath: cfgPath,
	}
	if err := whoApp.Run([]string{"whoami"}); err != nil {
		t.Fatalf("whoami failed: %v", err)
	}
	out := whoOut.String()
	for _, want := range []string{srv.URL, "alice", "alice@example.com", "admin", "2.0 GiB / 10.0 GiB", "s3"} {
		if !strings.Contains(out, want) {
			t.Errorf("whoami output missing %q:\n%s", want, out)
		}
	}
}

func TestLsAndMkdir(t *testing.T) {
	const token = "0x40_pat_ls_test"
	mock := newMockServer(token)
	ts := time.Date(2026, 12, 13, 12, 30, 0, 0, time.UTC)
	mock.seedFolder(ZeroUUID, "/", "backups", time.Time{})
	f := mock.seedFile("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "/", "notes.txt", []byte("hello world"), ts)
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	app, stdout, _ := newTestApp(srv.URL, token, nil, ts)
	if err := app.Run([]string{"ls", "/"}); err != nil {
		t.Fatalf("ls failed: %v", err)
	}
	lsOut := stdout.String()
	for _, want := range []string{"TYPE", "DIR", "backups/", "FILE", "11 B", "2026-12-13 12:30", "notes.txt", f.ID} {
		if !strings.Contains(lsOut, want) {
			t.Errorf("ls output missing %q:\n%s", want, lsOut)
		}
	}

	// Test nested mkdir /a/b/c where /a already exists (409 ignored).
	mock.mu.Lock()
	mock.folders["/a/"] = true
	mock.mu.Unlock()

	stdout.Reset()
	if err := app.Run([]string{"mkdir", "/a/b/c"}); err != nil {
		t.Fatalf("mkdir /a/b/c failed: %v", err)
	}
	mock.mu.Lock()
	created := append([]string(nil), mock.createdFolders...)
	mock.mu.Unlock()
	if len(created) != 2 || created[0] != "/a/b/" || created[1] != "/a/b/c/" {
		t.Errorf("createdFolders = %v, want [/a/b/ /a/b/c/]", created)
	}
}

func TestPutFileAndStdinPipeWithShareAndChunked(t *testing.T) {
	const token = "0x40_pat_put_test"
	mock := newMockServer(token)
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	fixedNow := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)

	// 1. Direct upload of a local file.
	localFile := filepath.Join(t.TempDir(), "hello.txt")
	if err := os.WriteFile(localFile, []byte("hello from local file"), 0o600); err != nil {
		t.Fatalf("write local file: %v", err)
	}
	app, stdout, _ := newTestApp(srv.URL, token, nil, fixedNow)
	if err := app.Run([]string{"put", localFile, "/docs/"}); err != nil {
		t.Fatalf("put local file failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "Uploaded /docs/hello.txt") {
		t.Errorf("unexpected put output: %q", stdout.String())
	}

	// 2. Unix stdin pipe + --share --ttl 1h --burn --password pw --limit 1.
	stdinPayload := []byte("-- PostgreSQL database dump\nSELECT 1;\n")
	pipeApp, pipeOut, _ := newTestApp(srv.URL, token, bytes.NewReader(stdinPayload), fixedNow)
	err := pipeApp.Run([]string{"put", "-", "/backups/db.sql", "--share", "--ttl", "1h", "--burn", "--password", "pw123", "--limit", "1"})
	if err != nil {
		t.Fatalf("put stdin --share failed: %v", err)
	}

	wantShareURL := srv.URL + "/share/" + mock.shareToken
	if got := strings.TrimSpace(pipeOut.String()); got != wantShareURL {
		t.Errorf("put --share stdout = %q, want %q", got, wantShareURL)
	}

	mock.mu.Lock()
	shareID := mock.lastShareFileID
	shareReq := mock.lastShareReq
	uploadedFile := mock.files[shareID]
	uploadedData := mock.contents[shareID]
	mock.mu.Unlock()

	if uploadedFile == nil {
		t.Fatalf("expected uploaded file for share id %q", shareID)
	}
	if uploadedFile.VirtualPath != "/backups/" || uploadedFile.OriginalName != "db.sql" {
		t.Errorf("uploaded file path/name = (%q, %q), want (/backups/, db.sql)", uploadedFile.VirtualPath, uploadedFile.OriginalName)
	}
	if !bytes.Equal(uploadedData, stdinPayload) {
		t.Errorf("uploaded stdin data mismatch: got %q, want %q", uploadedData, stdinPayload)
	}
	if shareReq == nil || !shareReq.BurnAfterRead || shareReq.Password != "pw123" || shareReq.Limit == nil || *shareReq.Limit != 1 {
		t.Fatalf("unexpected share request: %+v", shareReq)
	}
	wantExp := fixedNow.Add(time.Hour)
	if shareReq.ExpiresAt == nil || !shareReq.ExpiresAt.Equal(wantExp) {
		t.Errorf("share ExpiresAt = %v, want %v", shareReq.ExpiresAt, wantExp)
	}

	// 3. Chunked resumable upload (> threshold) with simulated transient 503 chunk retry.
	largeData := bytes.Repeat([]byte("0x40-chunk-data!"), 100) // 1600 bytes
	largeFile := filepath.Join(t.TempDir(), "archive.bin")
	if err := os.WriteFile(largeFile, largeData, 0o600); err != nil {
		t.Fatalf("write large file: %v", err)
	}

	mock.mu.Lock()
	mock.failChunkOnceKey = "1"
	mock.failedChunkAlready = false
	mock.mu.Unlock()

	chunkApp, chunkOut, _ := newTestApp(srv.URL, token, nil, fixedNow)
	chunkApp.ChunkThreshold = 1024
	chunkApp.ChunkSize = 512
	chunkApp.RetryBaseDelay = 1 * time.Millisecond

	if err := chunkApp.Run([]string{"put", largeFile, "/archives/archive.bin"}); err != nil {
		t.Fatalf("chunked put failed: %v", err)
	}
	if !strings.Contains(chunkOut.String(), "Uploaded /archives/archive.bin") {
		t.Errorf("unexpected chunked put output: %q", chunkOut.String())
	}

	mock.mu.Lock()
	retried := mock.failedChunkAlready
	lastID := mock.uploadedIDs[len(mock.uploadedIDs)-1]
	storedLarge := mock.contents[lastID]
	mock.mu.Unlock()

	if !retried {
		t.Error("expected chunk 1 to trigger retry path")
	}
	if !bytes.Equal(storedLarge, largeData) {
		t.Errorf("reassembled chunked payload length = %d, want %d (content mismatch)", len(storedLarge), len(largeData))
	}
}

func TestGetRmAndShare(t *testing.T) {
	const token = "0x40_pat_get_test"
	mock := newMockServer(token)
	ts := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	payload := []byte("secret decrypted payload 0x40")
	file := mock.seedFile("12345678-1234-1234-1234-123456789abc", "/backups/", "db.sql", payload, ts)
	mock.seedFolder("99999999-1234-1234-1234-123456789abc", "/", "backups", ts)

	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	// 1. get by remote path -> local file
	outPath := filepath.Join(t.TempDir(), "downloaded.sql")
	app, stdout, _ := newTestApp(srv.URL, token, nil, ts)
	if err := app.Run([]string{"get", "/backups/db.sql", outPath}); err != nil {
		t.Fatalf("get by path failed: %v", err)
	}
	gotBytes, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read downloaded file: %v", err)
	}
	if !bytes.Equal(gotBytes, payload) {
		t.Errorf("downloaded bytes = %q, want %q", gotBytes, payload)
	}

	// 2. get by UUID -> stdout ("-"), skipping ListByPath
	mock.mu.Lock()
	prevListCalls := mock.listByPathCalls
	mock.mu.Unlock()

	stdout.Reset()
	if err := app.Run([]string{"get", file.ID, "-"}); err != nil {
		t.Fatalf("get by UUID to stdout failed: %v", err)
	}
	if !bytes.Equal(stdout.Bytes(), payload) {
		t.Errorf("stdout bytes = %q, want %q", stdout.Bytes(), payload)
	}
	mock.mu.Lock()
	afterListCalls := mock.listByPathCalls
	mock.mu.Unlock()
	if afterListCalls != prevListCalls {
		t.Errorf("expected UUID lookup to skip ListByPath, got %d extra calls", afterListCalls-prevListCalls)
	}

	// 3. share by remote path with --ttl 7d --limit 3
	stdout.Reset()
	if err := app.Run([]string{"share", "/backups/db.sql", "--ttl", "7d", "--limit", "3"}); err != nil {
		t.Fatalf("share command failed: %v", err)
	}
	if got := strings.TrimSpace(stdout.String()); got != srv.URL+"/share/"+mock.shareToken {
		t.Errorf("share stdout = %q, want %q", got, srv.URL+"/share/"+mock.shareToken)
	}
	mock.mu.Lock()
	if mock.lastShareReq == nil || mock.lastShareReq.ExpiresAt == nil || !mock.lastShareReq.ExpiresAt.Equal(ts.Add(7*24*time.Hour)) {
		t.Errorf("unexpected 7d share expiration: %+v", mock.lastShareReq)
	}
	mock.mu.Unlock()

	// 4. rm directory without --folder must fail; with --folder must succeed
	if err := app.Run([]string{"rm", "/backups"}); err == nil {
		t.Fatal("expected rm /backups without --folder to fail")
	}
	stdout.Reset()
	if err := app.Run([]string{"rm", "/backups/db.sql"}); err != nil {
		t.Fatalf("rm file failed: %v", err)
	}
	if err := app.Run([]string{"rm", "/backups", "--folder"}); err != nil {
		t.Fatalf("rm --folder failed: %v", err)
	}
	mock.mu.Lock()
	if len(mock.deletedFolders) != 1 || mock.deletedFolders[0] != "/backups" {
		t.Errorf("deletedFolders = %v, want [/backups]", mock.deletedFolders)
	}
	mock.mu.Unlock()
}

func TestSyncSkipsUnchangedUploadsNewAndDeletesOptional(t *testing.T) {
	const token = "0x40_pat_sync_test"
	mock := newMockServer(token)
	ts := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)

	localDir := t.TempDir()
	unchangedBytes := []byte("same content everywhere")
	changedNewBytes := []byte("brand new content v2")
	newNestedBytes := []byte("nested file content")

	if err := os.WriteFile(filepath.Join(localDir, "unchanged.txt"), unchangedBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localDir, "changed.txt"), changedNewBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(localDir, "sub", "deep"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localDir, "sub", "deep", "new.txt"), newNestedBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// Seed remote state:
	// - /syncdir/unchanged.txt (matching SHA-256 -> MUST BE SKIPPED)
	// - /syncdir/changed.txt (different SHA-256 -> MUST BE RE-UPLOADED)
	// - /syncdir/extra.txt (not present locally -> deleted ONLY when --delete is passed)
	// - /other/unrelated.txt (different prefix -> NEVER touched)
	unchangedRemote := mock.seedFile("00000001-0000-0000-0000-000000000001", "/syncdir/", "unchanged.txt", unchangedBytes, ts)
	changedOldRemote := mock.seedFile("00000001-0000-0000-0000-000000000002", "/syncdir/", "changed.txt", []byte("old content v1"), ts)
	extraRemote := mock.seedFile("00000001-0000-0000-0000-000000000003", "/syncdir/", "extra.txt", []byte("stale"), ts)
	unrelatedRemote := mock.seedFile("00000001-0000-0000-0000-000000000004", "/other/", "unrelated.txt", []byte("keep me"), ts)

	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	// 1. Dry-run with --delete must NOT mutate remote state.
	app, stdout, _ := newTestApp(srv.URL, token, nil, ts)
	if err := app.Run([]string{"sync", localDir, "/syncdir", "--dry-run", "--delete"}); err != nil {
		t.Fatalf("sync --dry-run failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "2 uploaded, 1 skipped, 1 deleted") {
		t.Errorf("unexpected dry-run summary:\n%s", stdout.String())
	}
	mock.mu.Lock()
	if len(mock.uploadedIDs) != 0 || len(mock.deletedIDs) != 0 || len(mock.createdFolders) != 0 {
		t.Fatalf("dry-run mutated server: uploaded=%v deleted=%v folders=%v", mock.uploadedIDs, mock.deletedIDs, mock.createdFolders)
	}
	mock.mu.Unlock()

	// 2. Real sync without --delete: skips unchanged.txt, uploads changed.txt + sub/deep/new.txt, leaves extra.txt intact.
	stdout.Reset()
	if err := app.Run([]string{"sync", localDir, "/syncdir"}); err != nil {
		t.Fatalf("sync failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "2 uploaded, 1 skipped, 0 deleted") {
		t.Errorf("unexpected sync summary:\n%s", stdout.String())
	}

	mock.mu.Lock()
	if len(mock.uploadedIDs) != 2 {
		t.Errorf("uploaded count = %d, want 2", len(mock.uploadedIDs))
	}
	if _, ok := mock.files[unchangedRemote.ID]; !ok {
		t.Error("unchanged.txt should remain untouched")
	}
	if _, ok := mock.files[changedOldRemote.ID]; ok {
		t.Error("superseded version of changed.txt should have been cleaned up")
	}
	if _, ok := mock.files[extraRemote.ID]; !ok {
		t.Error("extra.txt should NOT be deleted without --delete")
	}
	if _, ok := mock.files[unrelatedRemote.ID]; !ok {
		t.Error("unrelated.txt outside prefix should never be touched")
	}
	if !mock.folders["/syncdir/sub/deep/"] {
		t.Errorf("expected remote nested subfolder /syncdir/sub/deep/ to be created; folders=%v", mock.folders)
	}
	mock.mu.Unlock()

	// 3. Second sync WITH --delete: all 3 local files skipped, extra.txt deleted, unrelated.txt untouched.
	stdout.Reset()
	if err := app.Run([]string{"sync", localDir, "/syncdir", "--delete"}); err != nil {
		t.Fatalf("sync --delete failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "0 uploaded, 3 skipped, 1 deleted") {
		t.Errorf("unexpected second sync summary:\n%s", stdout.String())
	}

	mock.mu.Lock()
	if _, ok := mock.files[extraRemote.ID]; ok {
		t.Error("extra.txt should have been deleted with --delete")
	}
	if _, ok := mock.files[unrelatedRemote.ID]; !ok {
		t.Error("unrelated.txt outside /syncdir/ must still exist")
	}
	mock.mu.Unlock()
}

func TestVersionAndHelp(t *testing.T) {
	app, stdout, _ := newTestApp("", "", nil, time.Now())
	if err := app.Run([]string{"version"}); err != nil {
		t.Fatalf("version failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "0x40 "+Version) {
		t.Errorf("unexpected version output: %q", stdout.String())
	}

	stdout.Reset()
	if err := app.Run([]string{"help"}); err != nil {
		t.Fatalf("help failed: %v", err)
	}
	for _, cmd := range []string{"login", "whoami", "ls", "mkdir", "put", "get", "rm", "share", "sync", "OX40_URL", "OX40_TOKEN"} {
		if !strings.Contains(stdout.String(), cmd) {
			t.Errorf("help output missing %q", cmd)
		}
	}
}
