package webdav

import (
	"context"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	xwebdav "golang.org/x/net/webdav"
)

const (
	defaultDAVPrefix       = "/dav"
	davRealm               = `Basic realm="0x40 Cloud WebDAV"`
	davAuthRateLimitMax    = 20
	davAuthRateLimitWindow = time.Minute
)

// AuthFunc validates HTTP Basic Auth credentials for WebDAV access.
// It must return (userID, canWrite, nil) on success, or an error if the credentials
// are invalid or lack WebDAV read permission (dav:read / dav:write).
type AuthFunc func(ctx context.Context, username, password string) (userID uint, canWrite bool, err error)

// authRateLimiter tracks failed WebDAV authentication attempts per client IP.
type authRateLimiter interface {
	IsLimited(ctx context.Context, clientIP string) (limited bool, retryAfterSec int64)
	RecordFailure(ctx context.Context, clientIP string) (limited bool, retryAfterSec int64)
}

var davAuthRateLimitScript = redis.NewScript(`
local current = redis.call("INCR", KEYS[1])
if current == 1 then
	redis.call("PEXPIRE", KEYS[1], ARGV[1])
end
local ttl = redis.call("PTTL", KEYS[1])
if ttl < 0 then
	redis.call("PEXPIRE", KEYS[1], ARGV[1])
	ttl = tonumber(ARGV[1])
end
return {current, ttl}
`)

type redisAuthRateLimiter struct {
	client *redis.Client
	limit  int64
	window time.Duration
}

func newRedisAuthRateLimiter(client *redis.Client, limit int64, window time.Duration) authRateLimiter {
	if client == nil || limit <= 0 || window <= 0 {
		return nil
	}
	return &redisAuthRateLimiter{
		client: client,
		limit:  limit,
		window: window,
	}
}

func (l *redisAuthRateLimiter) key(clientIP string) string {
	return "dav_auth:" + clientIP
}

func (l *redisAuthRateLimiter) IsLimited(ctx context.Context, clientIP string) (bool, int64) {
	if l == nil || l.client == nil || clientIP == "" {
		return false, 0
	}
	key := l.key(clientIP)
	count, err := l.client.Get(ctx, key).Int64()
	if err != nil || count <= l.limit {
		return false, 0
	}
	ttl, err := l.client.PTTL(ctx, key).Result()
	retryAfter := int64(math.Ceil(ttl.Seconds()))
	if err != nil || retryAfter < 1 {
		retryAfter = 1
	}
	return true, retryAfter
}

func (l *redisAuthRateLimiter) RecordFailure(ctx context.Context, clientIP string) (bool, int64) {
	if l == nil || l.client == nil || clientIP == "" {
		return false, 0
	}
	windowMs := l.window.Milliseconds()
	if windowMs <= 0 {
		windowMs = 60000
	}
	vals, err := davAuthRateLimitScript.Run(ctx, l.client, []string{l.key(clientIP)}, windowMs).Int64Slice()
	if err != nil || len(vals) < 2 {
		// Fail open on transient Redis issues.
		return false, 0
	}
	count := vals[0]
	ttlMs := vals[1]
	if count > l.limit {
		retryAfter := int64(math.Ceil(float64(ttlMs) / 1000.0))
		if retryAfter < 1 {
			retryAfter = 1
		}
		return true, retryAfter
	}
	return false, 0
}

type memAuthRateEntry struct {
	count     int64
	expiresAt time.Time
}

type memoryAuthRateLimiter struct {
	mu      sync.Mutex
	entries map[string]memAuthRateEntry
	limit   int64
	window  time.Duration
	lastGC  time.Time
}

func newMemoryAuthRateLimiter(limit int64, window time.Duration) authRateLimiter {
	if limit <= 0 || window <= 0 {
		return nil
	}
	return &memoryAuthRateLimiter{
		entries: make(map[string]memAuthRateEntry),
		limit:   limit,
		window:  window,
		lastGC:  time.Now(),
	}
}

func (l *memoryAuthRateLimiter) IsLimited(_ context.Context, clientIP string) (bool, int64) {
	if l == nil || clientIP == "" {
		return false, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	entry, ok := l.entries[clientIP]
	if !ok {
		return false, 0
	}
	if !now.Before(entry.expiresAt) {
		delete(l.entries, clientIP)
		return false, 0
	}
	if entry.count <= l.limit {
		return false, 0
	}
	retryAfter := int64(math.Ceil(entry.expiresAt.Sub(now).Seconds()))
	if retryAfter < 1 {
		retryAfter = 1
	}
	return true, retryAfter
}

func (l *memoryAuthRateLimiter) RecordFailure(_ context.Context, clientIP string) (bool, int64) {
	if l == nil || clientIP == "" {
		return false, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	if len(l.entries) > 1024 && now.Sub(l.lastGC) >= l.window {
		for k, e := range l.entries {
			if !now.Before(e.expiresAt) {
				delete(l.entries, k)
			}
		}
		l.lastGC = now
	}

	entry, ok := l.entries[clientIP]
	if !ok || !now.Before(entry.expiresAt) {
		entry = memAuthRateEntry{
			count:     1,
			expiresAt: now.Add(l.window),
		}
	} else {
		entry.count++
	}
	l.entries[clientIP] = entry

	if entry.count > l.limit {
		retryAfter := int64(math.Ceil(entry.expiresAt.Sub(now).Seconds()))
		if retryAfter < 1 {
			retryAfter = 1
		}
		return true, retryAfter
	}
	return false, 0
}

// Handler serves an authenticated, per-user RFC 4918 WebDAV gateway at /dav.
type Handler struct {
	files         FileBackend
	authFn        AuthFunc
	quotaProvider services.QuotaProvider
	limiter       authRateLimiter
	tempDir       string
	prefix        string

	locksMu sync.Mutex
	locks   map[uint]xwebdav.LockSystem
}

// NewHandler creates a WebDAV gateway handler backed by FileService, Basic Auth callback,
// quota limits, Redis (or in-memory fallback) auth failure rate limiting, and a temp staging directory for uploads.
func NewHandler(
	fileService *services.FileService,
	authFn AuthFunc,
	quotaProvider services.QuotaProvider,
	redisClient *redis.Client,
	tempDir string,
) *Handler {
	limiter := newRedisAuthRateLimiter(redisClient, davAuthRateLimitMax, davAuthRateLimitWindow)
	if limiter == nil {
		limiter = newMemoryAuthRateLimiter(davAuthRateLimitMax, davAuthRateLimitWindow)
	}
	return newHandlerWithBackend(
		fileService,
		authFn,
		quotaProvider,
		limiter,
		tempDir,
	)
}

func newHandlerWithBackend(
	files FileBackend,
	authFn AuthFunc,
	quotaProvider services.QuotaProvider,
	limiter authRateLimiter,
	tempDir string,
) *Handler {
	if strings.TrimSpace(tempDir) == "" {
		tempDir = filepath.Join(os.TempDir(), "0x40-webdav")
	}
	_ = os.MkdirAll(tempDir, 0750)

	return &Handler{
		files:         files,
		authFn:        authFn,
		quotaProvider: quotaProvider,
		limiter:       limiter,
		tempDir:       tempDir,
		prefix:        defaultDAVPrefix,
		locks:         make(map[uint]xwebdav.LockSystem),
	}
}

// RegisterRoutes mounts the WebDAV handler on a Gin router/group for all standard
// HTTP and RFC 4918 WebDAV methods at both /dav and /dav/*path.
func (h *Handler) RegisterRoutes(r gin.IRoutes) {
	methods := []string{
		http.MethodGet,
		http.MethodHead,
		http.MethodPut,
		http.MethodPost,
		http.MethodDelete,
		http.MethodOptions,
		"PROPFIND",
		"PROPPATCH",
		"MKCOL",
		"COPY",
		"MOVE",
		"LOCK",
		"UNLOCK",
	}
	for _, method := range methods {
		r.Handle(method, h.prefix, h.ServeGin)
		r.Handle(method, h.prefix+"/*path", h.ServeGin)
	}
}

// ServeGin adapts Handler to Gin routes while preserving Gin's trusted-proxy ClientIP.
func (h *Handler) ServeGin(c *gin.Context) {
	h.serve(c.Writer, c.Request, c.ClientIP())
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.serve(w, r, remoteIP(r))
}

func (h *Handler) serve(w http.ResponseWriter, r *http.Request, clientIP string) {
	if h.limiter != nil {
		if limited, retryAfter := h.limiter.IsLimited(r.Context(), clientIP); limited {
			writeTooManyRequests(w, retryAfter)
			return
		}
	}

	username, password, ok := r.BasicAuth()
	if !ok || strings.TrimSpace(username) == "" || password == "" || h.authFn == nil {
		h.handleAuthFailure(w, r, clientIP)
		return
	}

	userID, canWrite, err := h.authFn(r.Context(), username, password)
	if err != nil || userID == 0 {
		h.handleAuthFailure(w, r, clientIP)
		return
	}

	if !canWrite {
		if r.Method == http.MethodOptions {
			w.Header().Set("Allow", "OPTIONS, GET, HEAD, PROPFIND")
			w.Header().Set("DAV", "1, 2")
			w.Header().Set("MS-Author-Via", "DAV")
			w.WriteHeader(http.StatusOK)
			return
		}
		if isWriteMethod(r.Method) {
			http.Error(w, "Forbidden: dav:write scope required", http.StatusForbidden)
			return
		}
	}

	if r.Method == http.MethodPut {
		if maxSize := h.maxUploadSize(); maxSize > 0 && r.ContentLength > maxSize {
			http.Error(w, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
			return
		}
	}

	// RFC 4918 Section 10.6: MOVE defaults Overwrite to "T" when the header is omitted.
	// golang.org/x/net/webdav checks `Overwrite == "T"` explicitly on MOVE, so normalize here.
	if r.Method == "MOVE" && r.Header.Get("Overwrite") == "" {
		r = r.Clone(r.Context())
		r.Header.Set("Overwrite", "T")
	}

	userFS := newUserFileSystem(h.files, h.quotaProvider, userID, h.tempDir)
	davHandler := &xwebdav.Handler{
		Prefix:     h.prefix,
		FileSystem: userFS,
		LockSystem: h.lockSystemForUser(userID),
	}
	outWriter := w
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		outWriter = &davMetadataResponseWriter{
			ResponseWriter: w,
			infoFn:         userFS.openedFileInfo,
		}
	}
	davHandler.ServeHTTP(outWriter, r)
}

// davMetadataResponseWriter injects rclone-compatible ownCloud/Nextcloud integrity
// headers (OC-Checksum and X-OC-Mtime) onto successful GET/HEAD responses right before
// response headers are flushed, without incurring any extra metadata queries.
type davMetadataResponseWriter struct {
	http.ResponseWriter
	infoFn      func() *davFileInfo
	wroteHeader bool
}

func (w *davMetadataResponseWriter) applyMetadataHeaders(statusCode int) {
	if statusCode != http.StatusOK && statusCode != http.StatusPartialContent && statusCode != http.StatusNotModified {
		return
	}
	if w.infoFn == nil {
		return
	}
	info := w.infoFn()
	if info == nil || info.isDir {
		return
	}
	if info.sha256 != "" && w.Header().Get("OC-Checksum") == "" {
		w.Header().Set("OC-Checksum", "SHA256:"+info.sha256)
	}
	if info.hasModTime && !info.modTime.IsZero() && w.Header().Get("X-OC-Mtime") == "" {
		w.Header().Set("X-OC-Mtime", strconv.FormatInt(info.modTime.Unix(), 10))
	}
}

func (w *davMetadataResponseWriter) WriteHeader(statusCode int) {
	if !w.wroteHeader {
		w.wroteHeader = true
		w.applyMetadataHeaders(statusCode)
	}
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *davMetadataResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (w *davMetadataResponseWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *davMetadataResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (h *Handler) handleAuthFailure(w http.ResponseWriter, r *http.Request, clientIP string) {
	if h.limiter != nil {
		if limited, retryAfter := h.limiter.RecordFailure(r.Context(), clientIP); limited {
			writeTooManyRequests(w, retryAfter)
			return
		}
	}
	w.Header().Set("WWW-Authenticate", davRealm)
	w.Header().Set("DAV", "1, 2")
	w.Header().Set("MS-Author-Via", "DAV")
	http.Error(w, "Unauthorized", http.StatusUnauthorized)
}

func (h *Handler) lockSystemForUser(userID uint) xwebdav.LockSystem {
	h.locksMu.Lock()
	defer h.locksMu.Unlock()
	ls, ok := h.locks[userID]
	if !ok {
		ls = xwebdav.NewMemLS()
		h.locks[userID] = ls
	}
	return ls
}

func (h *Handler) maxUploadSize() int64 {
	if h.quotaProvider != nil {
		if v := h.quotaProvider.GetMaxUploadSize(); v > 0 {
			return v
		}
	}
	if h.files != nil {
		return h.files.GetMaxUploadSize()
	}
	return 0
}

func isWriteMethod(method string) bool {
	switch method {
	case http.MethodPut, http.MethodPost, http.MethodDelete,
		"MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "PROPPATCH":
		return true
	default:
		return false
	}
}

func writeTooManyRequests(w http.ResponseWriter, retryAfter int64) {
	if retryAfter < 1 {
		retryAfter = 1
	}
	w.Header().Set("Retry-After", strconv.FormatInt(retryAfter, 10))
	http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
}

func remoteIP(r *http.Request) string {
	if r == nil || r.RemoteAddr == "" {
		return ""
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		return strings.TrimSpace(r.RemoteAddr)
	}
	return host
}
