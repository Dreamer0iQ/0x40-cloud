package webdav

import (
	"context"
	"errors"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/middleware"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	xwebdav "golang.org/x/net/webdav"
)

const (
	defaultDAVPrefix         = "/dav"
	davRealm                 = `Basic realm="0x40 Cloud WebDAV"`
	davAuthRateLimitMax      = 20
	davAuthRateLimitWindow   = time.Minute
	davUserRateLimitMax      = 600 // Per-user authenticated rate limit (SEC-11)
	davUserRateLimitWindow   = time.Minute
	davMaxRateLimiterEntries = 50_000 // Bounded in-memory limiter cap (SEC-37)
	davMaxNonPutBodyBytes    = 256 << 10 // 256 KiB XML/control body cap (SEC-11)
	davMaxLocksPerUser       = 256
	davMaxLockOwnerBytes     = 4 << 10 // 4 KiB OwnerXML cap
	davMaxLockDuration       = time.Hour
	davMaxLockMapUsers       = 10_000
)

var errLockOwnerTooLarge = errors.New("webdav: lock owner XML exceeds maximum allowed size")

// AuthFunc validates HTTP Basic Auth credentials for WebDAV access.
// It must return (userID, canWrite, nil) on success, or an error if the credentials
// are invalid or lack WebDAV read permission (dav:read / dav:write).
type AuthFunc func(ctx context.Context, username, password string) (userID uint, canWrite bool, err error)

// authRateLimiter tracks failed WebDAV authentication attempts per client IP.
type authRateLimiter interface {
	IsLimited(ctx context.Context, clientIP string) (limited bool, retryAfterSec int64)
	RecordFailure(ctx context.Context, clientIP string) (limited bool, retryAfterSec int64)
}

// userRequestLimiter enforces per-user authenticated request rate limits on /dav/*.
type userRequestLimiter interface {
	Allow(ctx context.Context, userID uint) (allowed bool, retryAfterSec int64)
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
	client   *redis.Client
	limit    int64
	window   time.Duration
	fallback *memoryAuthRateLimiter
}

func newRedisAuthRateLimiter(client *redis.Client, limit int64, window time.Duration) authRateLimiter {
	if client == nil || limit <= 0 || window <= 0 {
		return nil
	}
	return &redisAuthRateLimiter{
		client:   client,
		limit:    limit,
		window:   window,
		fallback: newMemoryAuthRateLimiterStruct(limit, window, davMaxRateLimiterEntries),
	}
}

func (l *redisAuthRateLimiter) key(clientIP string) string {
	return "dav_auth:" + middleware.NormalizeRateLimitKey(clientIP)
}

func (l *redisAuthRateLimiter) IsLimited(ctx context.Context, clientIP string) (bool, int64) {
	if l == nil || l.client == nil || strings.TrimSpace(clientIP) == "" {
		return false, 0
	}
	key := l.key(clientIP)
	count, err := l.client.Get(ctx, key).Int64()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			if l.fallback != nil {
				return l.fallback.IsLimited(ctx, clientIP)
			}
			return false, 0
		}
		// Fail closed onto bounded in-memory fallback on Redis outage (SEC-37).
		if l.fallback != nil {
			return l.fallback.IsLimited(ctx, clientIP)
		}
		return true, 1
	}
	if count <= l.limit {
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
	if l == nil || l.client == nil || strings.TrimSpace(clientIP) == "" {
		return false, 0
	}
	windowMs := l.window.Milliseconds()
	if windowMs <= 0 {
		windowMs = 60000
	}
	vals, err := davAuthRateLimitScript.Run(ctx, l.client, []string{l.key(clientIP)}, windowMs).Int64Slice()
	if err != nil || len(vals) < 2 {
		// Fail closed onto bounded in-memory fallback on Redis outage (SEC-37).
		if l.fallback != nil {
			return l.fallback.RecordFailure(ctx, clientIP)
		}
		return true, 1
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
	mu         sync.Mutex
	entries    map[string]memAuthRateEntry
	limit      int64
	window     time.Duration
	maxEntries int
	lastGC     time.Time
}

func newMemoryAuthRateLimiterStruct(limit int64, window time.Duration, maxEntries int) *memoryAuthRateLimiter {
	if limit <= 0 || window <= 0 {
		return nil
	}
	if maxEntries <= 0 {
		maxEntries = davMaxRateLimiterEntries
	}
	return &memoryAuthRateLimiter{
		entries:    make(map[string]memAuthRateEntry),
		limit:      limit,
		window:     window,
		maxEntries: maxEntries,
		lastGC:     time.Now(),
	}
}

func newMemoryAuthRateLimiter(limit int64, window time.Duration) authRateLimiter {
	rl := newMemoryAuthRateLimiterStruct(limit, window, davMaxRateLimiterEntries)
	if rl == nil {
		return nil
	}
	return rl
}

func (l *memoryAuthRateLimiter) evictExpiredLocked(now time.Time) {
	for k, e := range l.entries {
		if !now.Before(e.expiresAt) {
			delete(l.entries, k)
		}
	}
	l.lastGC = now
}

func (l *memoryAuthRateLimiter) IsLimited(_ context.Context, clientIP string) (bool, int64) {
	if l == nil || strings.TrimSpace(clientIP) == "" {
		return false, 0
	}
	key := middleware.NormalizeRateLimitKey(clientIP)
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	entry, ok := l.entries[key]
	if !ok {
		return false, 0
	}
	if !now.Before(entry.expiresAt) {
		delete(l.entries, key)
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
	if l == nil || strings.TrimSpace(clientIP) == "" {
		return false, 0
	}
	key := middleware.NormalizeRateLimitKey(clientIP)
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	if len(l.entries) > 1024 && now.Sub(l.lastGC) >= l.window {
		l.evictExpiredLocked(now)
	}

	entry, ok := l.entries[key]
	if !ok {
		if len(l.entries) >= l.maxEntries {
			l.evictExpiredLocked(now)
			if len(l.entries) >= l.maxEntries {
				// Fail closed under extreme cardinality pressure instead of growing RAM unboundedly (SEC-37).
				retryAfter := int64(math.Ceil(l.window.Seconds()))
				if retryAfter < 1 {
					retryAfter = 1
				}
				return true, retryAfter
			}
		}
		entry = memAuthRateEntry{
			count:     1,
			expiresAt: now.Add(l.window),
		}
	} else if !now.Before(entry.expiresAt) {
		entry = memAuthRateEntry{
			count:     1,
			expiresAt: now.Add(l.window),
		}
	} else {
		entry.count++
	}
	l.entries[key] = entry

	if entry.count > l.limit {
		retryAfter := int64(math.Ceil(entry.expiresAt.Sub(now).Seconds()))
		if retryAfter < 1 {
			retryAfter = 1
		}
		return true, retryAfter
	}
	return false, 0
}

type davUserRateLimiter struct {
	client   *redis.Client
	limit    int64
	window   time.Duration
	fallback *memoryAuthRateLimiter
}

func newDAVUserRateLimiter(client *redis.Client, limit int64, window time.Duration) userRequestLimiter {
	if limit <= 0 || window <= 0 {
		return nil
	}
	return &davUserRateLimiter{
		client:   client,
		limit:    limit,
		window:   window,
		fallback: newMemoryAuthRateLimiterStruct(limit, window, davMaxRateLimiterEntries),
	}
}

func (l *davUserRateLimiter) Allow(ctx context.Context, userID uint) (bool, int64) {
	if l == nil || userID == 0 {
		return true, 0
	}
	key := "dav_user:" + strconv.FormatUint(uint64(userID), 10)
	if l.client != nil {
		windowMs := l.window.Milliseconds()
		if windowMs <= 0 {
			windowMs = 60000
		}
		vals, err := davAuthRateLimitScript.Run(ctx, l.client, []string{key}, windowMs).Int64Slice()
		if err == nil && len(vals) >= 2 {
			if vals[0] > l.limit {
				retryAfter := int64(math.Ceil(float64(vals[1]) / 1000.0))
				if retryAfter < 1 {
					retryAfter = 1
				}
				return false, retryAfter
			}
			return true, 0
		}
		// Redis error: fall back to bounded in-memory limiter (fail-closed).
	}
	if l.fallback != nil {
		limited, retryAfter := l.fallback.RecordFailure(ctx, key)
		return !limited, retryAfter
	}
	return true, 0
}

// boundedLockSystem decorates xwebdav.NewMemLS() with strict memory & lifetime bounds (SEC-11):
// - caps active locks per user (default 256),
// - rejects OwnerXML > 4 KiB,
// - clamps Duration <= 0 (including Timeout: Infinite) and Duration > 1h to maxDuration,
// - prunes expired lock tracking entries on every operation.
type boundedLockSystem struct {
	inner       xwebdav.LockSystem
	mu          sync.Mutex
	active      map[string]time.Time
	maxLocks    int
	maxOwnerLen int
	maxDuration time.Duration
}

func newBoundedLockSystem(maxLocks, maxOwnerLen int, maxDuration time.Duration) *boundedLockSystem {
	if maxLocks <= 0 {
		maxLocks = davMaxLocksPerUser
	}
	if maxOwnerLen <= 0 {
		maxOwnerLen = davMaxLockOwnerBytes
	}
	if maxDuration <= 0 {
		maxDuration = davMaxLockDuration
	}
	return &boundedLockSystem{
		inner:       xwebdav.NewMemLS(),
		active:      make(map[string]time.Time),
		maxLocks:    maxLocks,
		maxOwnerLen: maxOwnerLen,
		maxDuration: maxDuration,
	}
}

func (b *boundedLockSystem) clampDuration(d time.Duration) time.Duration {
	if d <= 0 || d > b.maxDuration {
		return b.maxDuration
	}
	return d
}

func (b *boundedLockSystem) pruneLocked(now time.Time) {
	for tok, exp := range b.active {
		if !now.Before(exp) {
			delete(b.active, tok)
		}
	}
}

func (b *boundedLockSystem) activeCount(now time.Time) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pruneLocked(now)
	return len(b.active)
}

func (b *boundedLockSystem) Confirm(now time.Time, name0, name1 string, conditions ...xwebdav.Condition) (func(), error) {
	b.mu.Lock()
	b.pruneLocked(now)
	b.mu.Unlock()
	return b.inner.Confirm(now, name0, name1, conditions...)
}

func (b *boundedLockSystem) Create(now time.Time, details xwebdav.LockDetails) (string, error) {
	if len(details.OwnerXML) > b.maxOwnerLen {
		return "", errLockOwnerTooLarge
	}
	details.Duration = b.clampDuration(details.Duration)

	b.mu.Lock()
	defer b.mu.Unlock()
	b.pruneLocked(now)
	if len(b.active) >= b.maxLocks {
		return "", xwebdav.ErrLocked
	}
	tok, err := b.inner.Create(now, details)
	if err != nil {
		return "", err
	}
	b.active[tok] = now.Add(details.Duration)
	return tok, nil
}

func (b *boundedLockSystem) Refresh(now time.Time, token string, duration time.Duration) (xwebdav.LockDetails, error) {
	duration = b.clampDuration(duration)

	b.mu.Lock()
	defer b.mu.Unlock()
	b.pruneLocked(now)
	details, err := b.inner.Refresh(now, token, duration)
	if err != nil {
		if errors.Is(err, xwebdav.ErrNoSuchLock) {
			delete(b.active, token)
		}
		return details, err
	}
	b.active[token] = now.Add(details.Duration)
	return details, nil
}

func (b *boundedLockSystem) Unlock(now time.Time, token string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pruneLocked(now)
	err := b.inner.Unlock(now, token)
	if err == nil || errors.Is(err, xwebdav.ErrNoSuchLock) {
		delete(b.active, token)
	}
	return err
}

// Handler serves an authenticated, per-user RFC 4918 WebDAV gateway at /dav.
type Handler struct {
	files         FileBackend
	authFn        AuthFunc
	quotaProvider services.QuotaProvider
	redisClient   *redis.Client
	limiter       authRateLimiter
	userLimiter   userRequestLimiter
	tempDir       string
	prefix        string

	locksMu sync.Mutex
	locks   map[uint]*boundedLockSystem
}

// NewHandler creates a WebDAV gateway handler backed by FileService, Basic Auth callback,
// quota limits, Redis (or in-memory fallback) auth failure rate limiting, per-user request
// rate limiting, distributed Redis WebDAV lock system (when redisClient != nil), and a
// temp staging directory for uploads.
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
	h := newHandlerWithBackend(
		fileService,
		authFn,
		quotaProvider,
		limiter,
		tempDir,
	)
	h.redisClient = redisClient
	h.userLimiter = newDAVUserRateLimiter(redisClient, davUserRateLimitMax, davUserRateLimitWindow)
	return h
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
	_ = os.MkdirAll(tempDir, 0700)

	return &Handler{
		files:         files,
		authFn:        authFn,
		quotaProvider: quotaProvider,
		limiter:       limiter,
		userLimiter:   newDAVUserRateLimiter(nil, davUserRateLimitMax, davUserRateLimitWindow),
		tempDir:       tempDir,
		prefix:        defaultDAVPrefix,
		locks:         make(map[uint]*boundedLockSystem),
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

	// Enforce per-user authenticated WebDAV rate limit (SEC-11).
	if h.userLimiter != nil {
		if allowed, retryAfter := h.userLimiter.Allow(r.Context(), userID); !allowed {
			writeTooManyRequests(w, retryAfter)
			return
		}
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

	// Reject PROPFIND with Depth: infinity (RFC 4918 §9.1 propfind-finite-depth) and
	// clamp omitted Depth header to "1" so x/net/webdav never walks infinite trees (SEC-11).
	if r.Method == "PROPFIND" {
		depth := strings.TrimSpace(r.Header.Get("Depth"))
		if strings.EqualFold(depth, "infinity") {
			http.Error(w, "Forbidden: PROPFIND Depth: infinity is not allowed", http.StatusForbidden)
			return
		}
		if depth == "" {
			r = r.Clone(r.Context())
			r.Header.Set("Depth", "1")
		}
	}

	if r.Method == http.MethodPut {
		if maxSize := h.maxUploadSize(); maxSize > 0 && r.ContentLength > maxSize {
			http.Error(w, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
			return
		}
	} else {
		// Cap XML/control request bodies on all non-PUT WebDAV methods to 256 KiB (SEC-11).
		if r.ContentLength > davMaxNonPutBodyBytes {
			http.Error(w, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
			return
		}
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, davMaxNonPutBodyBytes)
		}
	}

	// RFC 4918 Section 10.6: MOVE defaults Overwrite to "T" when the header is omitted.
	// golang.org/x/net/webdav checks `Overwrite == "T"` explicitly on MOVE, so normalize here.
	if r.Method == "MOVE" && r.Header.Get("Overwrite") == "" {
		r = r.Clone(r.Context())
		r.Header.Set("Overwrite", "T")
	}

	userFS := newUserFileSystem(h.files, h.quotaProvider, userID, h.tempDir)

	// Match HTTP API behavior: bypass Range requests on Zstd-compressed files so tiny
	// byte-range probes cannot trigger full-file Zstd decompression amplification (P2).
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.Header.Get("Range") != "" {
		davPath := strings.TrimPrefix(r.URL.Path, h.prefix)
		if davPath == "" {
			davPath = "/"
		}
		if file, isDir, lookupErr := userFS.prefetchPath(r.Context(), davPath); lookupErr == nil && !isDir && file != nil && file.IsCompressed {
			r = r.Clone(r.Context())
			r.Header.Del("Range")
			r.Header.Del("If-Range")
		}
	}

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
	} else if r.Method == http.MethodPut || r.Method == "COPY" {
		outWriter = &davPutErrorResponseWriter{
			ResponseWriter: w,
			errFn:          userFS.lastWriteError,
		}
	}
	davHandler.ServeHTTP(outWriter, r)
}

// davPutErrorResponseWriter translates golang.org/x/net/webdav's generic 405/500
// write/close errors into clean HTTP 413 Request Entity Too Large (for ErrFileTooLarge),
// 507 Insufficient Storage (for ErrQuotaExceeded), and 503 Service Unavailable
// (for ErrQuotaBusy) responses on PUT and COPY (P1-6, P2).
type davPutErrorResponseWriter struct {
	http.ResponseWriter
	errFn          func() error
	wroteHeader    bool
	overrideStatus int
	wroteOverride  bool
}

func (w *davPutErrorResponseWriter) WriteHeader(statusCode int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	if statusCode >= 400 && w.errFn != nil {
		if writeErr := w.errFn(); writeErr != nil {
			switch {
			case errors.Is(writeErr, services.ErrPathConflict),
				errors.Is(writeErr, services.ErrFolderExists):
				w.overrideStatus = http.StatusConflict
				statusCode = http.StatusConflict
			case errors.Is(writeErr, services.ErrFileTooLarge):
				w.overrideStatus = http.StatusRequestEntityTooLarge
				statusCode = http.StatusRequestEntityTooLarge
			case errors.Is(writeErr, services.ErrQuotaExceeded):
				w.overrideStatus = http.StatusInsufficientStorage
				statusCode = http.StatusInsufficientStorage
			case errors.Is(writeErr, services.ErrQuotaBusy):
				w.Header().Set("Retry-After", "1")
				w.overrideStatus = http.StatusServiceUnavailable
				statusCode = http.StatusServiceUnavailable
			}
		}
	}
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *davPutErrorResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.overrideStatus != 0 {
		if !w.wroteOverride {
			w.wroteOverride = true
			_, err := w.ResponseWriter.Write([]byte(http.StatusText(w.overrideStatus) + "\n"))
			if err != nil {
				return 0, err
			}
		}
		return len(p), nil
	}
	return w.ResponseWriter.Write(p)
}

func (w *davPutErrorResponseWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *davPutErrorResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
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
	if info.isCompressed {
		w.Header().Set("Accept-Ranges", "none")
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
	if h.redisClient != nil {
		return NewRedisLockSystemForUser(h.redisClient, userID)
	}
	h.locksMu.Lock()
	defer h.locksMu.Unlock()
	if ls, ok := h.locks[userID]; ok {
		return ls
	}
	if len(h.locks) >= davMaxLockMapUsers {
		now := time.Now()
		for uid, existing := range h.locks {
			if existing.activeCount(now) == 0 {
				delete(h.locks, uid)
			}
		}
	}
	ls := newBoundedLockSystem(davMaxLocksPerUser, davMaxLockOwnerBytes, davMaxLockDuration)
	h.locks[userID] = ls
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
