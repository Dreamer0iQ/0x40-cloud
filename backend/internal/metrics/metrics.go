package metrics

import (
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
)

var defaultLatencyBuckets = []float64{
	0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10,
}

// DBStats holds optional aggregate database statistics exported on /metrics.
type DBStats struct {
	UsersTotal       int64
	FilesTotal       int64
	StorageUsedBytes int64
}

// DBStatsFunc is an optional callback invoked when scraping /metrics to report
// user, file, and storage totals.
type DBStatsFunc func() (DBStats, error)

type requestKey struct {
	method string
	path   string
	status string
}

const defaultDBStatsCacheTTL = 30 * time.Second

func normalizeHTTPMethod(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS",
		"PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK":
		return strings.ToUpper(strings.TrimSpace(raw))
	default:
		return "OTHER"
	}
}

// Collector tracks zero-dependency Prometheus-compatible HTTP, runtime, and optional DB metrics.
type Collector struct {
	reqMu       sync.RWMutex
	reqCounters map[requestKey]*atomic.Uint64

	bucketBounds     []float64
	bucketCounts     []atomic.Uint64 // len == len(bucketBounds) + 1 (last is +Inf)
	durCount         atomic.Uint64
	durSumNanos      atomic.Uint64
	auditWriteErrors atomic.Uint64

	statsMu        sync.RWMutex
	dbStatsFn      DBStatsFunc
	statsCacheTTL  time.Duration
	nowFunc        func() time.Time
	cachedStats    DBStats
	cachedStatsAt  time.Time
	hasCachedStats bool
}

var defaultCollector = NewCollector(nil)

// Default returns the package-level Collector used by Middleware() and Handler().
func Default() *Collector {
	return defaultCollector
}

// NewCollector creates an isolated metrics Collector with an optional DB stats callback.
func NewCollector(dbStatsFn DBStatsFunc) *Collector {
	bounds := make([]float64, len(defaultLatencyBuckets))
	copy(bounds, defaultLatencyBuckets)
	return &Collector{
		reqCounters:   make(map[requestKey]*atomic.Uint64),
		bucketBounds:  bounds,
		bucketCounts:  make([]atomic.Uint64, len(bounds)+1),
		dbStatsFn:     dbStatsFn,
		statsCacheTTL: defaultDBStatsCacheTTL,
		nowFunc:       time.Now,
	}
}

// IncAuditWriteError increments the total count of failed audit log writes on the default collector.
func IncAuditWriteError() {
	defaultCollector.IncAuditWriteError()
}

// IncAuditWriteError increments the total count of failed audit log writes on col.
func (col *Collector) IncAuditWriteError() {
	col.auditWriteErrors.Add(1)
}

// SetDBStatsFunc registers or replaces the optional DB stats callback on the default collector.
func SetDBStatsFunc(fn DBStatsFunc) {
	defaultCollector.SetDBStatsFunc(fn)
}

// SetDBStatsFunc registers or replaces the optional DB stats callback and invalidates any cached snapshot.
func (col *Collector) SetDBStatsFunc(fn DBStatsFunc) {
	col.statsMu.Lock()
	col.dbStatsFn = fn
	col.hasCachedStats = false
	col.cachedStatsAt = time.Time{}
	col.statsMu.Unlock()
}

func (col *Collector) now() time.Time {
	if col.nowFunc != nil {
		return col.nowFunc()
	}
	return time.Now()
}

func (col *Collector) getDBStats() (DBStats, bool) {
	now := col.now()
	ttl := col.statsCacheTTL
	if ttl <= 0 {
		ttl = defaultDBStatsCacheTTL
	}

	col.statsMu.RLock()
	if col.dbStatsFn == nil {
		col.statsMu.RUnlock()
		return DBStats{}, false
	}
	if col.hasCachedStats && now.Sub(col.cachedStatsAt) < ttl {
		stats := col.cachedStats
		col.statsMu.RUnlock()
		return stats, true
	}
	col.statsMu.RUnlock()

	col.statsMu.Lock()
	defer col.statsMu.Unlock()
	if col.dbStatsFn == nil {
		return DBStats{}, false
	}
	now = col.now()
	if col.hasCachedStats && now.Sub(col.cachedStatsAt) < ttl {
		return col.cachedStats, true
	}
	stats, err := col.dbStatsFn()
	if err != nil {
		return DBStats{}, false
	}
	col.cachedStats = stats
	col.cachedStatsAt = now
	col.hasCachedStats = true
	return stats, true
}

// Middleware records HTTP request counts and latency buckets on the default collector.
func Middleware() gin.HandlerFunc {
	return defaultCollector.Middleware()
}

// Handler serves Prometheus exposition text on /metrics using the default collector.
func Handler(metricsToken string) gin.HandlerFunc {
	return defaultCollector.Handler(metricsToken)
}

// Middleware returns a Gin middleware that observes request count and duration.
func (col *Collector) Middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		c.Next()
		elapsed := time.Since(start)

		routePath := c.FullPath()
		if routePath == "" {
			routePath = "unmatched"
		}
		col.ObserveRequest(c.Request.Method, routePath, c.Writer.Status(), elapsed)
	}
}

// ObserveRequest records a single HTTP request observation in a thread-safe manner.
func (col *Collector) ObserveRequest(method, routePath string, status int, duration time.Duration) {
	key := requestKey{
		method: normalizeHTTPMethod(method),
		path:   routePath,
		status: strconv.Itoa(status),
	}

	col.reqMu.RLock()
	counter, ok := col.reqCounters[key]
	col.reqMu.RUnlock()
	if !ok {
		col.reqMu.Lock()
		counter, ok = col.reqCounters[key]
		if !ok {
			counter = &atomic.Uint64{}
			col.reqCounters[key] = counter
		}
		col.reqMu.Unlock()
	}
	counter.Add(1)

	secs := duration.Seconds()
	if secs < 0 {
		secs = 0
	}
	for i, bound := range col.bucketBounds {
		if secs <= bound {
			col.bucketCounts[i].Add(1)
		}
	}
	col.bucketCounts[len(col.bucketBounds)].Add(1) // +Inf cumulative bucket
	col.durCount.Add(1)
	if ns := duration.Nanoseconds(); ns > 0 {
		col.durSumNanos.Add(uint64(ns))
	}
}

// Handler returns a Gin handler exposing Prometheus text format metrics.
// If metricsToken is non-empty, callers must present `Authorization: Bearer <metricsToken>`.
// If metricsToken is empty, access is restricted to loopback and RFC1918 private network clients.
func (col *Collector) Handler(metricsToken string) gin.HandlerFunc {
	expectedToken := strings.TrimSpace(metricsToken)

	return func(c *gin.Context) {
		if expectedToken != "" {
			provided := extractBearerToken(c.GetHeader("Authorization"))
			if subtle.ConstantTimeCompare([]byte(provided), []byte(expectedToken)) != 1 {
				c.Header("WWW-Authenticate", `Bearer realm="0x40-metrics"`)
				c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
				return
			}
		} else if !isPrivateOrLoopbackRequest(c) {
			c.JSON(http.StatusForbidden, gin.H{"error": "metrics access restricted to loopback and private networks"})
			return
		}

		body := col.Render()
		c.Header("Cache-Control", "no-store")
		c.Data(http.StatusOK, "text/plain; version=0.0.4; charset=utf-8", []byte(body))
	}
}

// Render formats all collected metrics in Prometheus text exposition format (0.0.4).
func (col *Collector) Render() string {
	var b strings.Builder
	b.Grow(2048)

	b.WriteString("# HELP ox40_up Whether the 0x40 Cloud server is up.\n")
	b.WriteString("# TYPE ox40_up gauge\n")
	b.WriteString("ox40_up 1\n")

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	b.WriteString("# HELP go_goroutines Number of goroutines that currently exist.\n")
	b.WriteString("# TYPE go_goroutines gauge\n")
	fmt.Fprintf(&b, "go_goroutines %d\n", runtime.NumGoroutine())

	b.WriteString("# HELP go_memstats_alloc_bytes Number of bytes allocated and still in use.\n")
	b.WriteString("# TYPE go_memstats_alloc_bytes gauge\n")
	fmt.Fprintf(&b, "go_memstats_alloc_bytes %d\n", ms.Alloc)

	// HTTP request counters sorted deterministically by (method, path, status).
	type reqSnapshot struct {
		key   requestKey
		value uint64
	}
	col.reqMu.RLock()
	snaps := make([]reqSnapshot, 0, len(col.reqCounters))
	for k, ctr := range col.reqCounters {
		snaps = append(snaps, reqSnapshot{key: k, value: ctr.Load()})
	}
	col.reqMu.RUnlock()

	sort.Slice(snaps, func(i, j int) bool {
		if snaps[i].key.method != snaps[j].key.method {
			return snaps[i].key.method < snaps[j].key.method
		}
		if snaps[i].key.path != snaps[j].key.path {
			return snaps[i].key.path < snaps[j].key.path
		}
		return snaps[i].key.status < snaps[j].key.status
	})

	b.WriteString("# HELP ox40_http_requests_total Total number of HTTP requests handled.\n")
	b.WriteString("# TYPE ox40_http_requests_total counter\n")
	for _, s := range snaps {
		fmt.Fprintf(&b, "ox40_http_requests_total{method=%q,path=%q,status=%q} %d\n",
			s.key.method, s.key.path, s.key.status, s.value)
	}

	// HTTP request latency histogram.
	b.WriteString("# HELP ox40_http_request_duration_seconds HTTP request latency in seconds.\n")
	b.WriteString("# TYPE ox40_http_request_duration_seconds histogram\n")
	for i, bound := range col.bucketBounds {
		fmt.Fprintf(&b, "ox40_http_request_duration_seconds_bucket{le=\"%s\"} %d\n",
			strconv.FormatFloat(bound, 'f', -1, 64),
			col.bucketCounts[i].Load(),
		)
	}
	fmt.Fprintf(&b, "ox40_http_request_duration_seconds_bucket{le=\"+Inf\"} %d\n",
		col.bucketCounts[len(col.bucketBounds)].Load())
	fmt.Fprintf(&b, "ox40_http_request_duration_seconds_sum %.9f\n",
		float64(col.durSumNanos.Load())/1e9)
	fmt.Fprintf(&b, "ox40_http_request_duration_seconds_count %d\n",
		col.durCount.Load())

	b.WriteString("# HELP ox40_audit_write_errors_total Total number of failed audit log writes.\n")
	b.WriteString("# TYPE ox40_audit_write_errors_total counter\n")
	fmt.Fprintf(&b, "ox40_audit_write_errors_total %d\n", col.auditWriteErrors.Load())

	// Optional DB stats callback (cached for 30s to prevent scrape storms).
	if stats, ok := col.getDBStats(); ok {
		b.WriteString("# HELP ox40_users_total Total number of registered users.\n")
		b.WriteString("# TYPE ox40_users_total gauge\n")
		fmt.Fprintf(&b, "ox40_users_total %d\n", stats.UsersTotal)

		b.WriteString("# HELP ox40_files_total Total number of stored regular files.\n")
		b.WriteString("# TYPE ox40_files_total gauge\n")
		fmt.Fprintf(&b, "ox40_files_total %d\n", stats.FilesTotal)

		b.WriteString("# HELP ox40_storage_used_bytes Total logical storage bytes used across all users.\n")
		b.WriteString("# TYPE ox40_storage_used_bytes gauge\n")
		fmt.Fprintf(&b, "ox40_storage_used_bytes %d\n", stats.StorageUsedBytes)
	}

	return b.String()
}

func extractBearerToken(header string) string {
	header = strings.TrimSpace(header)
	if header == "" {
		return ""
	}
	parts := strings.SplitN(header, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return strings.TrimSpace(parts[1])
}

func isPrivateOrLoopbackRequest(c *gin.Context) bool {
	if c == nil || c.Request == nil {
		return false
	}

	// Strictly verify the direct TCP peer RemoteAddr first (fail closed if missing)
	// so spoofed X-Forwarded-For / X-Real-IP headers from public peers can never bypass this check.
	remote := strings.TrimSpace(c.Request.RemoteAddr)
	if remote == "" {
		return false
	}
	host := remote
	if h, _, err := net.SplitHostPort(remote); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if !isLoopbackOrRFC1918(host) {
		return false
	}

	// Also reject requests forwarded from a public client through a private/loopback proxy.
	if !isLoopbackOrRFC1918(c.ClientIP()) {
		return false
	}
	if xff := strings.TrimSpace(c.GetHeader("X-Forwarded-For")); xff != "" {
		for _, part := range strings.Split(xff, ",") {
			if !isLoopbackOrRFC1918(strings.Trim(strings.TrimSpace(part), "[]")) {
				return false
			}
		}
	}
	if xri := strings.TrimSpace(c.GetHeader("X-Real-IP")); xri != "" {
		if !isLoopbackOrRFC1918(strings.Trim(xri, "[]")) {
			return false
		}
	}
	return true
}

func isLoopbackOrRFC1918(ipStr string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.IsLoopback() || addr.IsPrivate()
}
