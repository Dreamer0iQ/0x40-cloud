package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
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
	contents       map[string][]byte    // id -> plaintext (or ciphertext for E2EE) bytes
	e2eeObjectKeys map[string]string    // id -> storage object key for X-0x40-Object-Key
	folders        map[string]bool      // normalized dir path (e.g. "/a/b/") -> exists
	createdFolders []string
	uploadedIDs    []string
	deletedIDs     []string
	deletedFolders []string

	// CoW file versioning state
	versions              map[string][]FileVersion // fileID -> versions
	versionContents       map[string][]byte        // versionID -> plaintext bytes
	lastRestoredFileID    string
	lastRestoredVersionID string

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
		files:           make(map[string]*FileItem),
		contents:        make(map[string][]byte),
		e2eeObjectKeys:  make(map[string]string),
		folders:         map[string]bool{"/": true},
		versions:        make(map[string][]FileVersion),
		versionContents: make(map[string][]byte),
		sessions:        make(map[string]*mockUploadSession),
		shareToken:      "tok_abc123xyz",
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

func (m *mockServer) seedE2EEFile(id, virtualPath, name, objectKey, pqFP string, ciphertext []byte, plaintextSize int64, ts time.Time) *FileItem {
	m.mu.Lock()
	defer m.mu.Unlock()
	if id == "" {
		id = m.nextUUID()
	}
	item := &FileItem{
		ID:               id,
		CreatedAt:        ts,
		UpdatedAt:        ts,
		UserID:           1,
		Filename:         id + filepath.Ext(name),
		OriginalName:     name,
		StorageBackend:   m.stats.StorageBackend,
		VirtualPath:      normalizeDirPath(virtualPath),
		MimeType:         "application/octet-stream",
		Size:             plaintextSize,
		EncryptedSize:    int64(len(ciphertext)),
		IsE2EE:           true,
		PQKeyFingerprint: pqFP,
	}
	m.files[id] = item
	m.contents[id] = append([]byte(nil), ciphertext...)
	m.e2eeObjectKeys[id] = objectKey
	return item
}

func (m *mockServer) seedVersion(fileID, versionID string, versionNumber int, data []byte, ts time.Time) FileVersion {
	m.mu.Lock()
	defer m.mu.Unlock()
	if versionID == "" {
		versionID = m.nextUUID()
	}
	v := FileVersion{
		ID:             versionID,
		FileID:         fileID,
		UserID:         1,
		VersionNumber:  versionNumber,
		StorageBackend: m.stats.StorageBackend,
		SHA256:         sha256Hex(data),
		MimeType:       "application/octet-stream",
		Size:           int64(len(data)),
		EncryptedSize:  int64(len(data)) + HeaderSize + GCMTagSize,
		CreatedAt:      ts,
	}
	m.versions[fileID] = append(m.versions[fileID], v)
	m.versionContents[versionID] = append([]byte(nil), data...)
	return v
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
			objKey := m.e2eeObjectKeys[id]
			m.mu.Unlock()
			if !ok {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "file not found"})
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			dlName := f.OriginalName
			if f.IsE2EE {
				dlName = f.OriginalName + ".0x40enc"
				w.Header().Set("X-0x40-E2EE", "true")
				w.Header().Set("X-0x40-Object-Key", objKey)
				if f.PQKeyFingerprint != "" {
					w.Header().Set("X-0x40-PQ-Fingerprint", f.PQKeyFingerprint)
				}
			}
			w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", dlName))
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)

		case r.Method == http.MethodGet && strings.HasPrefix(p, "/api/files/") && strings.HasSuffix(p, "/versions"):
			id := strings.TrimSuffix(strings.TrimPrefix(p, "/api/files/"), "/versions")
			m.mu.Lock()
			f, ok := m.files[id]
			vers := append([]FileVersion(nil), m.versions[id]...)
			m.mu.Unlock()
			if !ok {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "file not found"})
				return
			}
			fCopy := *f
			writeJSON(w, http.StatusOK, FileVersionsResponse{
				FileID:   id,
				Current:  &fCopy,
				Versions: vers,
			})

		case r.Method == http.MethodPost && strings.HasPrefix(p, "/api/files/") && strings.Contains(p, "/versions/") && strings.HasSuffix(p, "/restore"):
			rest := strings.TrimSuffix(strings.TrimPrefix(p, "/api/files/"), "/restore")
			parts := strings.Split(rest, "/versions/")
			if len(parts) != 2 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad restore path"})
				return
			}
			fileID, versionID := parts[0], parts[1]
			m.mu.Lock()
			f, ok := m.files[fileID]
			if !ok {
				m.mu.Unlock()
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "file not found"})
				return
			}
			var foundVer *FileVersion
			for i := range m.versions[fileID] {
				if m.versions[fileID][i].ID == versionID {
					vCopy := m.versions[fileID][i]
					foundVer = &vCopy
					break
				}
			}
			if foundVer == nil {
				m.mu.Unlock()
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "version not found"})
				return
			}
			restoredBytes := append([]byte(nil), m.versionContents[versionID]...)
			f.Size = foundVer.Size
			f.SHA256 = foundVer.SHA256
			f.UpdatedAt = time.Now().UTC()
			m.contents[fileID] = restoredBytes
			m.lastRestoredFileID = fileID
			m.lastRestoredVersionID = versionID
			updatedCopy := *f
			m.mu.Unlock()
			writeJSON(w, http.StatusOK, updatedCopy)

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
	largeData := bytes.Repeat([]byte("0x40-chunk-data!"), 200) // 3200 bytes
	largeFile := filepath.Join(t.TempDir(), "archive.bin")
	if err := os.WriteFile(largeFile, largeData, 0o600); err != nil {
		t.Fatalf("write large file: %v", err)
	}

	mock.mu.Lock()
	mock.failChunkOnceKey = "1"
	mock.failedChunkAlready = false
	mock.mu.Unlock()

	chunkApp, chunkOut, _ := newTestApp(srv.URL, token, nil, fixedNow)
	chunkApp.ChunkThreshold = 2048
	chunkApp.ChunkSize = 1024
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
	for _, cmd := range []string{
		"login", "whoami", "ls", "mkdir", "put", "get", "rm", "share", "sync",
		"versions", "restore", "keygen", "decrypt", "rescue", "--pq-key",
		"OX40_URL", "OX40_TOKEN",
	} {
		if !strings.Contains(stdout.String(), cmd) {
			t.Errorf("help output missing %q", cmd)
		}
	}
}

func TestKeygenAndHybridKEMRoundTrip(t *testing.T) {
	fixedNow := time.Date(2026, 12, 13, 10, 30, 0, 0, time.UTC)

	// 1. Offline `0x40 keygen` (prints keys to stdout without needing server credentials).
	app, stdout, _ := newTestApp("", "", nil, fixedNow)
	if err := app.Run([]string{"keygen"}); err != nil {
		t.Fatalf("keygen stdout failed: %v", err)
	}
	out := stdout.String()
	var printedPub, printedPriv, printedFP string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "Public Key:"):
			printedPub = strings.TrimSpace(strings.TrimPrefix(line, "Public Key:"))
		case strings.HasPrefix(line, "Private Key:"):
			printedPriv = strings.TrimSpace(strings.TrimPrefix(line, "Private Key:"))
		case strings.HasPrefix(line, "Fingerprint:"):
			printedFP = strings.TrimSpace(strings.TrimPrefix(line, "Fingerprint:"))
		}
	}
	if !strings.HasPrefix(printedPub, PQPublicKeyPrefix) || !strings.HasPrefix(printedPriv, PQPrivateKeyPrefix) {
		t.Fatalf("keygen output missing keys:\n%s", out)
	}
	if len(printedFP) != 16 {
		t.Fatalf("expected 16-char hex fingerprint, got %q", printedFP)
	}

	parsedPub, err := ParseHybridPublicKey(printedPub)
	if err != nil {
		t.Fatalf("ParseHybridPublicKey: %v", err)
	}
	parsedPriv, err := ParseHybridPrivateKey(printedPriv)
	if err != nil {
		t.Fatalf("ParseHybridPrivateKey: %v", err)
	}
	if parsedPub.Fingerprint() != printedFP || parsedPriv.Fingerprint() != printedFP {
		t.Fatalf("fingerprint mismatch: pub=%s priv=%s printed=%s", parsedPub.Fingerprint(), parsedPriv.Fingerprint(), printedFP)
	}
	if len(parsedPub.Bytes()) != pqPublicKeyRawSize || len(parsedPriv.Bytes()) != pqPrivateKeyRawSize {
		t.Fatalf("unexpected raw key sizes: pub=%d priv=%d", len(parsedPub.Bytes()), len(parsedPriv.Bytes()))
	}

	// 2. Offline `0x40 keygen --out <kit>` writes 0600 multi-line Recovery Kit and does NOT print private key to stdout.
	kitPath := filepath.Join(t.TempDir(), "nested", "recovery-kit.txt")
	stdout.Reset()
	if err := app.Run([]string{"keygen", "--out", kitPath}); err != nil {
		t.Fatalf("keygen --out failed: %v", err)
	}
	if strings.Contains(stdout.String(), PQPrivateKeyPrefix) {
		t.Errorf("keygen --out must not print private key to stdout:\n%s", stdout.String())
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(kitPath)
		if err != nil {
			t.Fatalf("stat recovery kit: %v", err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Errorf("recovery kit perm = %o, want 0600", perm)
		}
	}

	// Load private key from Recovery Kit directly, via @path, and via direct token.
	kitPriv, err := LoadPrivateKeyArg(kitPath)
	if err != nil {
		t.Fatalf("LoadPrivateKeyArg(kitPath): %v", err)
	}
	atPriv, err := LoadPrivateKeyArg("@" + kitPath)
	if err != nil {
		t.Fatalf("LoadPrivateKeyArg(@kitPath): %v", err)
	}
	directPriv, err := LoadPrivateKeyArg(kitPriv.Encode())
	if err != nil {
		t.Fatalf("LoadPrivateKeyArg(direct): %v", err)
	}
	if kitPriv.Fingerprint() != atPriv.Fingerprint() || kitPriv.Fingerprint() != directPriv.Fingerprint() {
		t.Fatalf("loaded private key fingerprints differ")
	}

	// Recovery kit containing a placeholder comment "0x40_pqsec_..." before the real key must still parse cleanly.
	noisyKit := filepath.Join(t.TempDir(), "noisy-kit.txt")
	noisyContent := fmt.Sprintf("# Example format: 0x40_pqsec_...\n# Another comment\nKey: %s\n", kitPriv.Encode())
	if err := os.WriteFile(noisyKit, []byte(noisyContent), 0o600); err != nil {
		t.Fatal(err)
	}
	loadedNoisy, err := LoadPrivateKeyArg(noisyKit)
	if err != nil {
		t.Fatalf("LoadPrivateKeyArg(noisyKit): %v", err)
	}
	if loadedNoisy.Fingerprint() != kitPriv.Fingerprint() {
		t.Fatalf("noisy kit fingerprint mismatch")
	}

	// 3. Hybrid X25519 + ML-KEM-768 KEM encapsulation / decapsulation round-trip.
	kemCT, ssEnc, err := EncapsulateHybrid(kitPriv.PublicKey(), "0x40-test-ctx")
	if err != nil {
		t.Fatalf("EncapsulateHybrid: %v", err)
	}
	if len(kemCT) != pqKEMCiphertextSize || len(ssEnc) != pqSharedKeySize {
		t.Fatalf("unexpected KEM sizes: ct=%d ss=%d", len(kemCT), len(ssEnc))
	}
	ssDec, err := DecapsulateHybrid(kitPriv, "0x40-test-ctx", kemCT)
	if err != nil {
		t.Fatalf("DecapsulateHybrid: %v", err)
	}
	if !bytes.Equal(ssEnc, ssDec) {
		t.Fatal("hybrid KEM shared secret mismatch")
	}
	// Wrong context label must produce a completely different shared secret.
	ssWrongCtx, err := DecapsulateHybrid(kitPriv, "0x40-wrong-ctx", kemCT)
	if err != nil {
		t.Fatalf("DecapsulateHybrid wrong ctx: %v", err)
	}
	if bytes.Equal(ssEnc, ssWrongCtx) {
		t.Fatal("wrong context label must not derive same shared key")
	}
	// Wrong private key must derive a different shared secret.
	ssWrongKey, err := DecapsulateHybrid(parsedPriv, "0x40-test-ctx", kemCT)
	if err != nil {
		t.Fatalf("DecapsulateHybrid wrong key: %v", err)
	}
	if bytes.Equal(ssEnc, ssWrongKey) {
		t.Fatal("wrong private key must not derive same shared key")
	}

	// 4. Hybrid PQ Envelope SealHybrid / OpenHybrid round-trip & tamper detection.
	for _, plaintext := range [][]byte{{}, []byte("top-secret post-quantum payload 0x40")} {
		env, err := SealHybrid(kitPriv.PublicKey(), "0x40-manifest-v1", []byte("_0x40/manifest.enc"), plaintext)
		if err != nil {
			t.Fatalf("SealHybrid: %v", err)
		}
		if !bytes.Equal(env[0:8], []byte("0X40PQEN")) {
			t.Fatalf("unexpected envelope magic: %q", env[0:8])
		}
		got, err := OpenHybrid(kitPriv, "0x40-manifest-v1", []byte("_0x40/manifest.enc"), env)
		if err != nil {
			t.Fatalf("OpenHybrid: %v", err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Fatalf("OpenHybrid plaintext mismatch: got %q, want %q", got, plaintext)
		}

		// Tamper checks: wrong AAD, wrong context, wrong key, bitflip in ciphertext, bitflip in header.
		if _, err := OpenHybrid(kitPriv, "0x40-manifest-v1", []byte("wrong-aad"), env); err == nil {
			t.Error("expected OpenHybrid to fail with wrong callerAAD")
		}
		if _, err := OpenHybrid(kitPriv, "wrong-ctx", []byte("_0x40/manifest.enc"), env); err == nil {
			t.Error("expected OpenHybrid to fail with wrong contextLabel")
		}
		if _, err := OpenHybrid(parsedPriv, "0x40-manifest-v1", []byte("_0x40/manifest.enc"), env); err == nil {
			t.Error("expected OpenHybrid to fail with wrong private key")
		}
		tampered := append([]byte(nil), env...)
		tampered[len(tampered)-1] ^= 0x01
		if _, err := OpenHybrid(kitPriv, "0x40-manifest-v1", []byte("_0x40/manifest.enc"), tampered); err == nil {
			t.Error("expected OpenHybrid to reject tampered ciphertext/tag")
		}
		tamperedHdr := append([]byte(nil), env...)
		tamperedHdr[pqEnvelopeHdrSize-1] ^= 0x80
		if _, err := OpenHybrid(kitPriv, "0x40-manifest-v1", []byte("_0x40/manifest.enc"), tamperedHdr); err == nil {
			t.Error("expected OpenHybrid to reject tampered nonce/header")
		}
	}
}

func TestRescueEndToEnd(t *testing.T) {
	fixedNow := time.Date(2026, 12, 13, 10, 30, 0, 0, time.UTC)

	// Generate PQ recovery keypair and save Recovery Kit via offline `0x40 keygen --out`.
	kitPath := filepath.Join(t.TempDir(), "0x40-recovery-kit.txt")
	app, stdout, stderr := newTestApp("", "", nil, fixedNow)
	if err := app.Run([]string{"keygen", "--out", kitPath}); err != nil {
		t.Fatalf("keygen --out: %v", err)
	}
	priv, err := LoadPrivateKeyArg(kitPath)
	if err != nil {
		t.Fatalf("LoadPrivateKeyArg: %v", err)
	}
	pub := priv.PublicKey()

	// Create two 32-byte server KEKs (KEKID=0 and KEKID=1 after KEK rotation).
	kek0 := make([]byte, 32)
	kek1 := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, kek0); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(rand.Reader, kek1); err != nil {
		t.Fatal(err)
	}

	sourceDir := t.TempDir()
	writeEncryptedKEK := func(objectKey string, kek []byte, kekID uint32, plain []byte) string {
		t.Helper()
		fullPath := filepath.Join(sourceDir, filepath.FromSlash(objectKey))
		if err := os.MkdirAll(filepath.Dir(fullPath), 0o755); err != nil {
			t.Fatal(err)
		}
		var enc bytes.Buffer
		_, sum, err := EncryptV2StreamForTest(kek, kekID, objectKey, int64(len(plain)), bytes.NewReader(plain), &enc)
		if err != nil {
			t.Fatalf("EncryptV2StreamForTest(%s): %v", objectKey, err)
		}
		if err := os.WriteFile(fullPath, enc.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		return sum
	}
	writeEncryptedPQ := func(objectKey string, plain []byte) string {
		t.Helper()
		fullPath := filepath.Join(sourceDir, filepath.FromSlash(objectKey))
		if err := os.MkdirAll(filepath.Dir(fullPath), 0o755); err != nil {
			t.Fatal(err)
		}
		var enc bytes.Buffer
		_, sum, err := EncryptV2StreamPQForTest(pub, objectKey, int64(len(plain)), bytes.NewReader(plain), &enc)
		if err != nil {
			t.Fatalf("EncryptV2StreamPQForTest(%s): %v", objectKey, err)
		}
		if err := os.WriteFile(fullPath, enc.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		return sum
	}

	// Multi-chunk file (> 64 KiB) encrypted with KEKID=0.
	reportPlain := bytes.Repeat([]byte("0x40-multi-chunk-report-data-"), 5000) // ~145 KiB (3 chunks)
	reportV1Plain := []byte("older version 1 of report.pdf")
	todoPlain := []byte("1. rotate KEK\n2. verify offline PQ rescue\n")
	dropboxPlain := bytes.Repeat([]byte("PQ-DROPBOX-SECRET-PAYLOAD!"), 3000) // ~78 KiB (2 chunks)
	bobPicPlain := []byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 'J', 'F', 'I', 'F'}

	reportObj := "users/1/report-current.enc"
	reportV1Obj := "users/1/report-v1.enc"
	todoObj := "users/1/todo.enc"
	dropboxObj := "users/1/dropbox-secret.enc"
	bobPicObj := "users/2/pic.enc"

	reportSHA := writeEncryptedKEK(reportObj, kek0, 0, reportPlain)
	reportV1SHA := writeEncryptedKEK(reportV1Obj, kek0, 0, reportV1Plain)
	todoSHA := writeEncryptedKEK(todoObj, kek1, 1, todoPlain)
	dropboxSHA := writeEncryptedPQ(dropboxObj, dropboxPlain)
	bobPicSHA := writeEncryptedKEK(bobPicObj, kek1, 1, bobPicPlain)

	todoMtime := time.Date(2026, 11, 20, 14, 15, 16, 0, time.UTC)
	v1Time := time.Date(2026, 10, 1, 8, 0, 0, 0, time.UTC)

	manifest := &RescueManifest{
		Format:          RescueManifestFormat,
		GeneratedAt:     fixedNow,
		InstanceVersion: "2.3.0",
		StorageBackend:  "s3",
		KEKs: []RescueManifestKEK{
			{KEKID: 0, KeyB64: base64.StdEncoding.EncodeToString(kek0)},
			{KEKID: 1, KeyB64: base64.StdEncoding.EncodeToString(kek1)},
		},
		Users: []RescueManifestUser{
			{ID: 1, Username: "alice", Email: "alice@example.com"},
			{ID: 2, Username: "bob", Email: "bob@example.com"},
		},
		Files: []RescueManifestFile{
			{
				ID:           "f-report",
				UserID:       1,
				Username:     "alice",
				VirtualPath:  "/Docs/",
				OriginalName: "report.pdf",
				ObjectKey:    reportObj,
				SHA256:       reportSHA,
				Size:         int64(len(reportPlain)),
				MimeType:     "application/pdf",
				CreatedAt:    v1Time,
				UpdatedAt:    fixedNow,
			},
			{
				ID:           "f-todo",
				UserID:       1,
				Username:     "alice",
				VirtualPath:  "/Notes/",
				OriginalName: "todo.txt",
				ObjectKey:    todoObj,
				SHA256:       todoSHA,
				Size:         int64(len(todoPlain)),
				MimeType:     "text/plain",
				CreatedAt:    todoMtime,
				UpdatedAt:    todoMtime,
			},
			{
				ID:               "f-dropbox",
				UserID:           1,
				Username:         "alice",
				VirtualPath:      "/DropBox/",
				OriginalName:     "secret-contract.pdf",
				ObjectKey:        dropboxObj,
				SHA256:           dropboxSHA,
				Size:             int64(len(dropboxPlain)),
				MimeType:         "application/pdf",
				IsE2EE:           true,
				PQKeyFingerprint: pub.Fingerprint(),
				CreatedAt:        fixedNow,
				UpdatedAt:        fixedNow,
			},
			{
				ID:           "f-bob",
				UserID:       2,
				Username:     "bob",
				VirtualPath:  "/Photos/",
				OriginalName: "pic.jpg",
				ObjectKey:    bobPicObj,
				SHA256:       bobPicSHA,
				Size:         int64(len(bobPicPlain)),
				MimeType:     "image/jpeg",
				CreatedAt:    fixedNow,
				UpdatedAt:    fixedNow,
			},
			{
				ID:           "f-missing",
				UserID:       1,
				Username:     "alice",
				VirtualPath:  "/Docs/",
				OriginalName: "vanished.txt",
				ObjectKey:    "users/1/does-not-exist.enc",
				SHA256:       sha256Hex([]byte("missing")),
				Size:         7,
				MimeType:     "text/plain",
				CreatedAt:    fixedNow,
				UpdatedAt:    fixedNow,
			},
		},
		Versions: []RescueManifestVersion{
			{
				ID:            "v-report-1",
				FileID:        "f-report",
				UserID:        1,
				Username:      "alice",
				VersionNumber: 1,
				VirtualPath:   "/Docs/",
				OriginalName:  "report.pdf",
				ObjectKey:     reportV1Obj,
				SHA256:        reportV1SHA,
				Size:          int64(len(reportV1Plain)),
				CreatedAt:     v1Time,
			},
		},
	}

	writeManifest := func(m *RescueManifest) {
		t.Helper()
		sealed, err := SealRescueManifest(pub, m)
		if err != nil {
			t.Fatalf("SealRescueManifest: %v", err)
		}
		manifestPath := filepath.Join(sourceDir, "_0x40", "manifest.enc")
		if err := os.MkdirAll(filepath.Dir(manifestPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(manifestPath, sealed, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeManifest(manifest)

	// 1. Offline `--verify-only --versions` (no server URL/token, no --out):
	// P1-3: 1 manifest object is missing, so --verify-only MUST fail closed with a non-zero error
	// while still printing the verification summary and missing-object warning.
	stdout.Reset()
	stderr.Reset()
	if err := app.Run([]string{"rescue", "--source", sourceDir, "--key", kitPath, "--verify-only", "--versions"}); err == nil {
		t.Fatalf("expected rescue --verify-only to fail closed on missing object, got nil\nstdout:\n%s\nstderr:\n%s", stdout.String(), stderr.String())
	} else if !strings.Contains(err.Error(), "missing") && !strings.Contains(err.Error(), "skipped") {
		t.Errorf("unexpected --verify-only error message: %v", err)
	}
	verifyOut := stdout.String()
	for _, want := range []string{"2026-12-13T10:30:00Z", "verify-only", "Restored:              0", "Verified:              5", "Skipped:               1", "Failed:                0"} {
		if !strings.Contains(verifyOut, want) {
			t.Errorf("verify-only output missing %q:\n%s", want, verifyOut)
		}
	}
	if !strings.Contains(stderr.String(), "skipping missing object") {
		t.Errorf("expected warning for missing object in stderr, got:\n%s", stderr.String())
	}

	// Verify --verify-only succeeds cleanly when filtered to a user with zero missing objects (bob).
	stdout.Reset()
	stderr.Reset()
	if err := app.Run([]string{"rescue", "--source", sourceDir, "--key", kitPath, "--verify-only", "--user", "bob"}); err != nil {
		t.Fatalf("rescue --verify-only --user bob failed unexpectedly: %v\nstderr:\n%s", err, stderr.String())
	}

	// 2. Full offline restore `--out <dir> --versions`.
	outDir := filepath.Join(t.TempDir(), "restored")
	stdout.Reset()
	stderr.Reset()
	if err := app.Run([]string{"rescue", "--source", sourceDir, "--key", kitPath, "--out", outDir, "--versions"}); err != nil {
		t.Fatalf("rescue --out --versions failed: %v\nstderr:\n%s", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Restored:              5") || !strings.Contains(stdout.String(), "Verified:              5") {
		t.Errorf("unexpected rescue summary:\n%s", stdout.String())
	}

	expectFile := func(relPath string, want []byte) {
		t.Helper()
		got, err := os.ReadFile(filepath.Join(outDir, filepath.FromSlash(relPath)))
		if err != nil {
			t.Fatalf("read restored %s: %v", relPath, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("restored %s content mismatch (got %d bytes, want %d bytes)", relPath, len(got), len(want))
		}
	}
	expectFile("alice/Docs/report.pdf", reportPlain)
	expectFile("alice/Notes/todo.txt", todoPlain)
	expectFile("alice/DropBox/secret-contract.pdf", dropboxPlain)
	expectFile("bob/Photos/pic.jpg", bobPicPlain)
	expectFile("_versions/alice/Docs/report.pdf.v1", reportV1Plain)

	// Verify restored file mtime matches f.UpdatedAt.
	todoInfo, err := os.Stat(filepath.Join(outDir, "alice", "Notes", "todo.txt"))
	if err != nil {
		t.Fatalf("stat todo.txt: %v", err)
	}
	if !todoInfo.ModTime().UTC().Equal(todoMtime) {
		t.Errorf("todo.txt mtime = %v, want %v", todoInfo.ModTime().UTC(), todoMtime)
	}

	// 3. Filter by `--user alice` (without `--versions`).
	aliceOut := filepath.Join(t.TempDir(), "alice-only")
	stdout.Reset()
	stderr.Reset()
	if err := app.Run([]string{"rescue", "--source", sourceDir, "--key", kitPath, "--out", aliceOut, "--user", "alice"}); err != nil {
		t.Fatalf("rescue --user alice failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(aliceOut, "alice", "Notes", "todo.txt")); err != nil {
		t.Fatalf("expected alice file to be restored: %v", err)
	}
	if _, err := os.Stat(filepath.Join(aliceOut, "bob")); !os.IsNotExist(err) {
		t.Fatalf("bob directory should not exist when --user alice is specified")
	}
	if _, err := os.Stat(filepath.Join(aliceOut, "_versions")); !os.IsNotExist(err) {
		t.Fatalf("_versions should not exist when --versions is omitted")
	}

	// 4. Tamper detection: flip 1 bit in an encrypted object file -> rescue MUST fail and leave no corrupted plaintext.
	todoEncPath := filepath.Join(sourceDir, filepath.FromSlash(todoObj))
	origTodoEnc, err := os.ReadFile(todoEncPath)
	if err != nil {
		t.Fatal(err)
	}
	tamperedEnc := append([]byte(nil), origTodoEnc...)
	tamperedEnc[len(tamperedEnc)-1] ^= 0x01
	if err := os.WriteFile(todoEncPath, tamperedEnc, 0o600); err != nil {
		t.Fatal(err)
	}

	tamperOut := filepath.Join(t.TempDir(), "tamper-out")
	stdout.Reset()
	stderr.Reset()
	if err := app.Run([]string{"rescue", "--source", sourceDir, "--key", kitPath, "--out", tamperOut}); err == nil {
		t.Fatal("expected rescue to return non-zero error when ciphertext is tampered")
	}
	if !strings.Contains(stdout.String(), "Failed:                1") {
		t.Errorf("expected Failed: 1 in summary:\n%s", stdout.String())
	}
	if _, err := os.Stat(filepath.Join(tamperOut, "alice", "Notes", "todo.txt")); !os.IsNotExist(err) {
		t.Fatal("tampered file must not be written to output directory")
	}
	// Restore un-tampered bytes for next sub-check.
	if err := os.WriteFile(todoEncPath, origTodoEnc, 0o600); err != nil {
		t.Fatal(err)
	}

	// 5. Path traversal protection: malicious virtual_path / original_name in manifest must be blocked.
	evilManifest := *manifest
	evilManifest.Files = []RescueManifestFile{
		{
			ID:           "f-evil",
			UserID:       1,
			Username:     "alice",
			VirtualPath:  "/../../escape/",
			OriginalName: "pwned.txt",
			ObjectKey:    todoObj,
			SHA256:       todoSHA,
			Size:         int64(len(todoPlain)),
		},
	}
	writeManifest(&evilManifest)

	traversalParent := t.TempDir()
	traversalOut := filepath.Join(traversalParent, "safe-out")
	stdout.Reset()
	stderr.Reset()
	if err := app.Run([]string{"rescue", "--source", sourceDir, "--key", kitPath, "--out", traversalOut}); err == nil {
		t.Fatal("expected rescue to reject path traversal in manifest")
	}
	if _, err := os.Stat(filepath.Join(traversalParent, "escape", "pwned.txt")); !os.IsNotExist(err) {
		t.Fatal("path traversal wrote file outside --out!")
	}
}

func TestDecryptCommandAndGetPQKey(t *testing.T) {
	const token = "0x40_pat_e2ee_test"
	ts := time.Date(2026, 12, 13, 11, 0, 0, 0, time.UTC)

	pub, priv, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	kitPath := filepath.Join(t.TempDir(), "dropbox-kit.txt")
	kitText := fmt.Sprintf("Fingerprint: %s\nPrivate Key: %s\n", pub.Fingerprint(), priv.Encode())
	if err := os.WriteFile(kitPath, []byte(kitText), 0o600); err != nil {
		t.Fatal(err)
	}

	const objectKey = "users/1/dropbox-e2ee-secret.enc"
	plaintext := bytes.Repeat([]byte("confidential-PQ-dropbox-data-0x40!"), 2500) // ~85 KiB (2 chunks)
	var encBuf bytes.Buffer
	_, wantSHA, err := EncryptV2StreamPQForTest(pub, objectKey, int64(len(plaintext)), bytes.NewReader(plaintext), &encBuf)
	if err != nil {
		t.Fatalf("EncryptV2StreamPQForTest: %v", err)
	}
	ciphertext := encBuf.Bytes()

	mock := newMockServer(token)
	e2eeFile := mock.seedE2EEFile("eeeeeeee-1111-2222-3333-444444444444", "/dropbox/", "secret.pdf", objectKey, pub.Fingerprint(), ciphertext, int64(len(plaintext)), ts)
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	// 1. `0x40 get --pq-key <kitPath> /dropbox/secret.pdf <out>` decrypts on-the-fly!
	onFlyOut := filepath.Join(t.TempDir(), "secret.pdf")
	app, stdout, _ := newTestApp(srv.URL, token, nil, ts)
	if err := app.Run([]string{"get", "--pq-key", kitPath, "/dropbox/secret.pdf", onFlyOut}); err != nil {
		t.Fatalf("get --pq-key failed: %v", err)
	}
	gotOnFly, err := os.ReadFile(onFlyOut)
	if err != nil {
		t.Fatalf("read on-the-fly decrypted file: %v", err)
	}
	if !bytes.Equal(gotOnFly, plaintext) {
		t.Fatalf("on-the-fly decrypted content mismatch (got %d bytes, want %d)", len(gotOnFly), len(plaintext))
	}
	if !strings.Contains(stdout.String(), "Downloaded & decrypted") || !strings.Contains(stdout.String(), wantSHA) {
		t.Errorf("unexpected get --pq-key stdout:\n%s", stdout.String())
	}

	// 2. `0x40 get --pq-key <direct-token> <uuid> -` decrypts directly to stdout!
	stdout.Reset()
	if err := app.Run([]string{"get", e2eeFile.ID, "-", "--pq-key", priv.Encode()}); err != nil {
		t.Fatalf("get --pq-key to stdout failed: %v", err)
	}
	if !bytes.Equal(stdout.Bytes(), plaintext) {
		t.Fatalf("stdout decrypted bytes mismatch (got %d bytes, want %d)", stdout.Len(), len(plaintext))
	}

	// 3. `0x40 get /dropbox/secret.pdf <dir>` WITHOUT `--pq-key` saves ciphertext and prints exact `0x40 decrypt` command!
	cipherDir := t.TempDir()
	stdout.Reset()
	if err := app.Run([]string{"get", "/dropbox/secret.pdf", cipherDir}); err != nil {
		t.Fatalf("get without --pq-key failed: %v", err)
	}
	savedCipherPath := filepath.Join(cipherDir, "secret.pdf.0x40enc")
	savedCipherBytes, err := os.ReadFile(savedCipherPath)
	if err != nil {
		t.Fatalf("expected raw ciphertext at %s: %v", savedCipherPath, err)
	}
	if !bytes.Equal(savedCipherBytes, ciphertext) {
		t.Fatal("saved ciphertext bytes mismatch")
	}
	hintOut := stdout.String()
	for _, want := range []string{"0x40 decrypt", "--object-key " + posixShellQuote(objectKey), posixShellQuote(savedCipherPath), pub.Fingerprint()} {
		if !strings.Contains(hintOut, want) {
			t.Errorf("get without --pq-key hint missing %q:\n%s", want, hintOut)
		}
	}

	// 4. Offline `0x40 decrypt --key <kitPath> --object-key <key> <in> <out>` (no server URL/token!).
	offlineApp, offOut, _ := newTestApp("", "", nil, ts)
	localDecOut := filepath.Join(t.TempDir(), "decrypted.pdf")
	if err := offlineApp.Run([]string{"decrypt", "--key", kitPath, "--object-key", objectKey, savedCipherPath, localDecOut}); err != nil {
		t.Fatalf("offline decrypt failed: %v", err)
	}
	gotLocal, err := os.ReadFile(localDecOut)
	if err != nil {
		t.Fatalf("read local decrypted file: %v", err)
	}
	if !bytes.Equal(gotLocal, plaintext) {
		t.Fatal("offline decrypted content mismatch")
	}
	if !strings.Contains(offOut.String(), wantSHA) {
		t.Errorf("decrypt output missing sha256 %s:\n%s", wantSHA, offOut.String())
	}

	// 5. Offline `0x40 decrypt` with wrong object key or wrong PQ key must fail cleanly without leaving output file.
	badOut := filepath.Join(t.TempDir(), "should-not-exist.pdf")
	if err := offlineApp.Run([]string{"decrypt", "--key", kitPath, "--object-key", "users/1/wrong.enc", savedCipherPath, badOut}); err == nil {
		t.Fatal("expected decrypt with wrong object key to fail")
	}
	if _, err := os.Stat(badOut); !os.IsNotExist(err) {
		t.Fatal("failed decrypt must not leave partial output file")
	}

	_, otherPriv, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if err := offlineApp.Run([]string{"decrypt", "--key", otherPriv.Encode(), "--object-key", objectKey, savedCipherPath, badOut}); err == nil {
		t.Fatal("expected decrypt with wrong PQ private key to fail")
	}
}

func TestVersionsAndRestoreCommands(t *testing.T) {
	const token = "0x40_pat_versions_test"
	mock := newMockServer(token)
	t1 := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 11, 14, 30, 0, 0, time.UTC)
	t3 := time.Date(2026, 12, 12, 18, 45, 0, 0, time.UTC)

	v1Data := []byte("contract version 1 original text")
	v2Data := []byte("contract version 2 revised text with extra clauses")
	v3Data := []byte("contract version 3 current final")

	file := mock.seedFile("aaaaaaaa-1111-2222-3333-444444444444", "/docs/", "contract.pdf", v3Data, t3)
	ver1 := mock.seedVersion(file.ID, "11111111-aaaa-bbbb-cccc-000000000001", 1, v1Data, t1)
	ver2 := mock.seedVersion(file.ID, "11111111-aaaa-bbbb-cccc-000000000002", 2, v2Data, t2)

	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	app, stdout, _ := newTestApp(srv.URL, token, nil, t3)

	// 1. `0x40 versions /docs/contract.pdf` prints sorted version table.
	if err := app.Run([]string{"versions", "/docs/contract.pdf"}); err != nil {
		t.Fatalf("versions command failed: %v", err)
	}
	verOut := stdout.String()
	for _, want := range []string{
		"ID", "VERSION", "SIZE", "SHA-256", "CREATED",
		ver1.ID, "v1", ver1.SHA256, "2026-12-10 09:00",
		ver2.ID, "v2", ver2.SHA256, "2026-12-11 14:30",
	} {
		if !strings.Contains(verOut, want) {
			t.Errorf("versions output missing %q:\n%s", want, verOut)
		}
	}
	if strings.Index(verOut, ver2.ID) > strings.Index(verOut, ver1.ID) {
		t.Errorf("expected newest version (v2) to appear before older version (v1):\n%s", verOut)
	}

	// 2. `0x40 restore /docs/contract.pdf <ver1.ID>` restores v1 and prints summary.
	stdout.Reset()
	if err := app.Run([]string{"restore", "/docs/contract.pdf", ver1.ID}); err != nil {
		t.Fatalf("restore command failed: %v", err)
	}
	restoreOut := stdout.String()
	for _, want := range []string{"Restored /docs/contract.pdf", ver1.ID, file.ID, ver1.SHA256} {
		if !strings.Contains(restoreOut, want) {
			t.Errorf("restore output missing %q:\n%s", want, restoreOut)
		}
	}

	mock.mu.Lock()
	if mock.lastRestoredFileID != file.ID || mock.lastRestoredVersionID != ver1.ID {
		t.Errorf("restore API call got (%q, %q), want (%q, %q)", mock.lastRestoredFileID, mock.lastRestoredVersionID, file.ID, ver1.ID)
	}
	mock.mu.Unlock()

	// 3. Subsequent `0x40 get` returns the restored v1 plaintext bytes.
	stdout.Reset()
	if err := app.Run([]string{"get", "/docs/contract.pdf", "-"}); err != nil {
		t.Fatalf("get after restore failed: %v", err)
	}
	if !bytes.Equal(stdout.Bytes(), v1Data) {
		t.Errorf("downloaded bytes after restore = %q, want %q", stdout.Bytes(), v1Data)
	}
}

