package spa

import (
	"bytes"
	"io"
	"io/fs"
	"log"
	"mime"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// SPASecurityCSP permits self-hosted SPA assets and the in-browser 0x40-crypto.wasm
// (X25519 + ML-KEM-768) module via 'wasm-unsafe-eval' without allowing unsafe-eval or unsafe-inline scripts.
const SPASecurityCSP = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; font-src 'self' data:; connect-src 'self' blob:; worker-src 'self' blob:; object-src 'none'; frame-src 'self' blob:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"

// RegisterRoutes mounts the embedded (when built with -tags embedspa) or directory-backed
// frontend SPA on r and reports whether an SPA bundle was mounted. If neither an embedded
// bundle with index.html nor a valid spaDir is available, it is a safe no-op returning false.
func RegisterRoutes(r *gin.Engine, spaDir string) bool {
	if r == nil {
		return false
	}
	spaFS, source := resolveFS(spaDir)
	if spaFS == nil {
		return false
	}
	log.Printf("✓ Embedded SPA enabled (%s)", source)
	RegisterRoutesWithFS(r, spaFS)
	return true
}

// RegisterOGCrawlerFallback mounts lightweight GET/HEAD OpenGraph endpoints for
// /share/:token and /drop/:token when no embedded or directory SPA is mounted
// (multi-container deployments where Caddy routes social crawlers to backend:8080; SEC-46).
// Any supplied middlewares (such as rate limiters) are applied before OG resolution.
func RegisterOGCrawlerFallback(r *gin.Engine, middlewares ...gin.HandlerFunc) {
	if r == nil {
		return
	}

	handler := func(c *gin.Context) {
		clientIP := c.ClientIP()
		if clientIP == "" {
			clientIP = extractOGClientIP(c.Request)
		}
		title, desc, ok := resolveOpenGraph(c.Request.URL.Path, clientIP)
		if !ok {
			c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
			return
		}

		body := RenderOGHTML(title, desc, buildPublicRequestURL(c.Request))
		setSPAHeaders(c, "index.html", "no-cache")
		http.ServeContent(c.Writer, c.Request, "index.html", time.Time{}, bytes.NewReader(body))
	}

	chain := make([]gin.HandlerFunc, 0, len(middlewares)+1)
	for _, mw := range middlewares {
		if mw != nil {
			chain = append(chain, mw)
		}
	}
	chain = append(chain, handler)

	log.Println("✓ Multi-container OpenGraph crawler fallback enabled (/share/:token, /drop/:token)")
	r.GET("/share/:token", chain...)
	r.HEAD("/share/:token", chain...)
	r.GET("/drop/:token", chain...)
	r.HEAD("/drop/:token", chain...)
}

// RegisterRoutesWithFS mounts SPA static asset serving and HTML5 history fallback routes
// backed by spaFS.
func RegisterRoutesWithFS(r *gin.Engine, spaFS fs.FS) {
	if r == nil || spaFS == nil || !hasIndexHTML(spaFS) {
		return
	}

	serveAsset := func(c *gin.Context) {
		rel := strings.TrimPrefix(path.Clean("/"+c.Param("filepath")), "/")
		if rel == "" || strings.HasPrefix(rel, "..") || isHiddenPath(rel) {
			c.JSON(http.StatusNotFound, gin.H{"error": "asset not found"})
			return
		}
		assetPath := "assets/" + rel
		if !serveStaticFile(c, spaFS, assetPath, "public, max-age=31536000, immutable") {
			c.JSON(http.StatusNotFound, gin.H{"error": "asset not found"})
		}
	}

	r.GET("/assets/*filepath", serveAsset)
	r.HEAD("/assets/*filepath", serveAsset)

	r.NoRoute(func(c *gin.Context) {
		reqPath := c.Request.URL.Path

		// Never serve SPA HTML for unknown backend/API/DAV/observability routes.
		if isBackendReservedPath(reqPath) {
			c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
			return
		}

		if c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead {
			c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
			return
		}

		clean := strings.TrimPrefix(path.Clean("/"+reqPath), "/")
		if clean != "" && clean != "." && !strings.HasPrefix(clean, "..") && !isHiddenPath(clean) {
			cacheControl := "public, max-age=3600"
			switch {
			case strings.HasPrefix(clean, "assets/"):
				cacheControl = "public, max-age=31536000, immutable"
			case clean == "index.html":
				cacheControl = "no-cache"
			case clean == "0x40-crypto.wasm" || clean == "wasm_exec.js" || clean == "wasm-worker.js" || clean == "theme-init.js":
				cacheControl = "public, max-age=0, must-revalidate"
			}
			if serveStaticFile(c, spaFS, clean, cacheControl) {
				return
			}
		}

		// HTML5 history fallback to index.html for client-side SPA routes.
		if !serveIndexHTML(c, spaFS, reqPath) {
			c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		}
	})
}

func serveIndexHTML(c *gin.Context, fsys fs.FS, reqPath string) bool {
	clientIP := c.ClientIP()
	if clientIP == "" {
		clientIP = extractOGClientIP(c.Request)
	}
	if title, desc, ok := resolveOpenGraph(reqPath, clientIP); ok {
		raw, err := fs.ReadFile(fsys, "index.html")
		if err != nil {
			return false
		}
		injected := InjectOpenGraphMeta(raw, title, desc, buildPublicRequestURL(c.Request))
		setSPAHeaders(c, "index.html", "no-cache")
		http.ServeContent(c.Writer, c.Request, "index.html", time.Time{}, bytes.NewReader(injected))
		return true
	}
	return serveStaticFile(c, fsys, "index.html", "no-cache")
}

func resolveFS(spaDir string) (fs.FS, string) {
	if trimmed := strings.TrimSpace(spaDir); trimmed != "" {
		dirFS := os.DirFS(trimmed)
		if hasIndexHTML(dirFS) {
			return dirFS, "dir:" + trimmed
		}
	}
	if embedded := embeddedDistFS(); embedded != nil && hasIndexHTML(embedded) {
		return embedded, "embedded"
	}
	return nil, ""
}

func hasIndexHTML(fsys fs.FS) bool {
	if fsys == nil {
		return false
	}
	info, err := fs.Stat(fsys, "index.html")
	return err == nil && !info.IsDir()
}

func isBackendReservedPath(p string) bool {
	clean := path.Clean("/" + p)
	switch clean {
	case "/api", "/dav", "/health", "/readyz", "/metrics":
		return true
	}
	return strings.HasPrefix(clean, "/api/") || strings.HasPrefix(clean, "/dav/")
}

func isHiddenPath(rel string) bool {
	for _, seg := range strings.Split(rel, "/") {
		if strings.HasPrefix(seg, ".") {
			return true
		}
	}
	return false
}

func serveStaticFile(c *gin.Context, fsys fs.FS, filePath, cacheControl string) bool {
	f, err := fsys.Open(filePath)
	if err != nil {
		return false
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || info.IsDir() {
		return false
	}

	var reader io.ReadSeeker
	if rs, ok := f.(io.ReadSeeker); ok {
		reader = rs
	} else {
		data, readErr := io.ReadAll(f)
		if readErr != nil {
			return false
		}
		reader = bytes.NewReader(data)
	}

	setSPAHeaders(c, filePath, cacheControl)

	modTime := info.ModTime()
	if modTime.IsZero() {
		modTime = time.Unix(0, 0)
	}
	http.ServeContent(c.Writer, c.Request, path.Base(filePath), modTime, reader)
	return true
}

func setSPAHeaders(c *gin.Context, filePath, cacheControl string) {
	c.Header("Content-Security-Policy", SPASecurityCSP)
	if cacheControl != "" {
		c.Header("Cache-Control", cacheControl)
	}

	ext := strings.ToLower(path.Ext(filePath))
	switch ext {
	case ".wasm":
		c.Header("Content-Type", "application/wasm")
	case ".js", ".mjs":
		c.Header("Content-Type", "application/javascript; charset=utf-8")
	case ".css":
		c.Header("Content-Type", "text/css; charset=utf-8")
	case ".html":
		c.Header("Content-Type", "text/html; charset=utf-8")
	case ".svg":
		c.Header("Content-Type", "image/svg+xml")
	default:
		if mt := mime.TypeByExtension(ext); mt != "" {
			c.Header("Content-Type", mt)
		}
	}
}
