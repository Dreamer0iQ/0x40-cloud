package spa

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/middleware"
	"github.com/gin-gonic/gin"
)

func TestSPA_StaticAssetsWASMAndHistoryFallback(t *testing.T) {
	gin.SetMode(gin.TestMode)

	fsys := fstest.MapFS{
		"index.html":          {Data: []byte("<!doctype html><html><body>0x40 SPA</body></html>")},
		"0x40-crypto.wasm":    {Data: []byte("\x00asm\x01\x00\x00\x00")},
		"wasm_exec.js":        {Data: []byte("// wasm_exec")},
		"theme-init.js":       {Data: []byte("// theme-init")},
		"assets/app-12345.js": {Data: []byte("console.log('0x40');")},
		".gitkeep":            {Data: []byte("secret")},
	}

	r := gin.New()
	r.Use(middleware.SecurityHeadersMiddleware())
	r.GET("/api/ping", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"pong": true})
	})
	RegisterRoutesWithFS(r, fsys)

	// 1. /assets/* gets immutable 1-year cache + CSP with 'wasm-unsafe-eval'.
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/assets/app-12345.js", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /assets/app-12345.js: status=%d", w.Code)
	}
	if got := w.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Fatalf("Cache-Control = %q, want immutable 1y", got)
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "'wasm-unsafe-eval'") {
		t.Fatalf("expected CSP with 'wasm-unsafe-eval', got %q", w.Header().Get("Content-Security-Policy"))
	}

	// 2. .wasm gets Content-Type: application/wasm and must-revalidate cache policy.
	wWasm := httptest.NewRecorder()
	r.ServeHTTP(wWasm, httptest.NewRequest(http.MethodGet, "/0x40-crypto.wasm", nil))
	if wWasm.Code != http.StatusOK {
		t.Fatalf("GET /0x40-crypto.wasm: status=%d", wWasm.Code)
	}
	if ct := wWasm.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/wasm") {
		t.Fatalf("Content-Type = %q, want application/wasm", ct)
	}
	if cc := wWasm.Header().Get("Cache-Control"); cc != "public, max-age=0, must-revalidate" {
		t.Fatalf("WASM Cache-Control = %q, want public, max-age=0, must-revalidate", cc)
	}

	// 2b. Unhashed root JS helpers (wasm_exec.js, theme-init.js) must revalidate.
	for _, script := range []string{"/wasm_exec.js", "/theme-init.js"} {
		wJS := httptest.NewRecorder()
		r.ServeHTTP(wJS, httptest.NewRequest(http.MethodGet, script, nil))
		if wJS.Code != http.StatusOK {
			t.Fatalf("GET %s: status=%d", script, wJS.Code)
		}
		if ct := wJS.Header().Get("Content-Type"); ct != "application/javascript; charset=utf-8" {
			t.Fatalf("GET %s Content-Type = %q, want application/javascript; charset=utf-8", script, ct)
		}
		if cc := wJS.Header().Get("Cache-Control"); cc != "public, max-age=0, must-revalidate" {
			t.Fatalf("GET %s Cache-Control = %q, want public, max-age=0, must-revalidate", script, cc)
		}
	}

	// 3. SPA client-side route falls back to index.html with no-cache and strict SPA CSP.
	wRoute := httptest.NewRecorder()
	r.ServeHTTP(wRoute, httptest.NewRequest(http.MethodGet, "/files/folder/work", nil))
	if wRoute.Code != http.StatusOK {
		t.Fatalf("GET /files/folder/work: status=%d", wRoute.Code)
	}
	if !strings.Contains(wRoute.Body.String(), "0x40 SPA") {
		t.Fatalf("expected index.html body, got %q", wRoute.Body.String())
	}
	if got := wRoute.Header().Get("Cache-Control"); got != "no-cache" {
		t.Fatalf("index.html Cache-Control = %q, want no-cache", got)
	}
	csp := wRoute.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self' 'wasm-unsafe-eval';") || strings.Contains(csp, "script-src 'self' 'unsafe-inline'") {
		t.Fatalf("expected strict SPA script-src CSP without unsafe-inline, got %q", csp)
	}
	if !strings.Contains(csp, "object-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("expected object-src 'none' and frame-ancestors 'none' in CSP, got %q", csp)
	}
	if !strings.Contains(csp, "frame-src 'self';") || strings.Contains(csp, "frame-src 'self' blob:") {
		t.Fatalf("expected tightened frame-src 'self' without blob: in CSP, got %q", csp)
	}

	// 4. Unknown /api/*, /dav/*, /readyz, /metrics return 404 JSON (never index.html).
	for _, reserved := range []string{"/api/does-not-exist", "/dav/missing", "/readyz", "/metrics"} {
		wRes := httptest.NewRecorder()
		r.ServeHTTP(wRes, httptest.NewRequest(http.MethodGet, reserved, nil))
		if wRes.Code != http.StatusNotFound {
			t.Fatalf("GET %s: expected 404, got %d", reserved, wRes.Code)
		}
		var body map[string]any
		if err := json.Unmarshal(wRes.Body.Bytes(), &body); err != nil || body["error"] == nil {
			t.Fatalf("GET %s: expected JSON error body, got %q", reserved, wRes.Body.String())
		}
	}

	// 5. Missing asset under /assets/* returns 404 JSON instead of HTML.
	wMiss := httptest.NewRecorder()
	r.ServeHTTP(wMiss, httptest.NewRequest(http.MethodGet, "/assets/missing.js", nil))
	if wMiss.Code != http.StatusNotFound {
		t.Fatalf("GET /assets/missing.js: expected 404, got %d", wMiss.Code)
	}

	// 6. Hidden files like /.gitkeep are not served directly (fall back to SPA index).
	wHidden := httptest.NewRecorder()
	r.ServeHTTP(wHidden, httptest.NewRequest(http.MethodGet, "/.gitkeep", nil))
	if strings.Contains(wHidden.Body.String(), "secret") {
		t.Fatalf("hidden .gitkeep must never be served")
	}
}

func TestSPA_RegisterRoutesWithDir(t *testing.T) {
	gin.SetMode(gin.TestMode)

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html>dir-spa</html>"), 0644); err != nil {
		t.Fatalf("write index.html: %v", err)
	}

	if RegisterRoutes(nil, dir) {
		t.Fatalf("expected RegisterRoutes(nil, dir) to return false")
	}

	r := gin.New()
	if !RegisterRoutes(r, dir) {
		t.Fatalf("expected RegisterRoutes to return true when dir SPA is mounted")
	}

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/setup", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "dir-spa") {
		t.Fatalf("expected dir SPA response, got status=%d body=%q", w.Code, w.Body.String())
	}

	// Non-existent dir & no embedded index.html -> safe no-op returning false.
	rEmpty := gin.New()
	if RegisterRoutes(rEmpty, filepath.Join(t.TempDir(), "does-not-exist")) {
		t.Fatalf("expected RegisterRoutes to return false when no SPA is available")
	}
	wEmpty := httptest.NewRecorder()
	rEmpty.ServeHTTP(wEmpty, httptest.NewRequest(http.MethodGet, "/", nil))
	if wEmpty.Code != http.StatusNotFound {
		t.Fatalf("expected default 404 when no SPA available, got %d", wEmpty.Code)
	}
}
