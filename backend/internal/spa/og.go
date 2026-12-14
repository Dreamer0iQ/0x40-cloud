package spa

import (
	"bytes"
	"html"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	ogRateLimitMaxEntries = 10_000
	ogRateLimitPerMin     = 60
	ogRateLimitWindow     = time.Minute
)

var (
	ogResolverMu       sync.RWMutex
	ogResolverFn       func(path string) (title, description string, ok bool)
	ogAllowedOrigins   []string
	ogAllowedOriginSet map[string]string

	ogLimiter = newOGRateLimiter(ogRateLimitPerMin, ogRateLimitWindow, ogRateLimitMaxEntries)
)

type ogRateEntry struct {
	count   int
	resetAt time.Time
}

type ogRateLimiter struct {
	mu         sync.Mutex
	entries    map[string]ogRateEntry
	limit      int
	window     time.Duration
	maxEntries int
}

func newOGRateLimiter(limit int, window time.Duration, maxEntries int) *ogRateLimiter {
	return &ogRateLimiter{
		entries:    make(map[string]ogRateEntry),
		limit:      limit,
		window:     window,
		maxEntries: maxEntries,
	}
}

func (l *ogRateLimiter) allow(ip string) bool {
	if l == nil || l.limit <= 0 {
		return true
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	if entry, ok := l.entries[ip]; ok {
		if now.Before(entry.resetAt) {
			if entry.count >= l.limit {
				return false
			}
			entry.count++
			l.entries[ip] = entry
			return true
		}
		delete(l.entries, ip)
	}

	if len(l.entries) >= l.maxEntries {
		for k, v := range l.entries {
			if !now.Before(v.resetAt) {
				delete(l.entries, k)
			}
		}
		if len(l.entries) >= l.maxEntries {
			// Fail-closed under map saturation: skip OG DB lookup without breaking SPA load.
			return false
		}
	}

	l.entries[ip] = ogRateEntry{count: 1, resetAt: now.Add(l.window)}
	return true
}

// SetOGResolver registers an optional resolver invoked when serving SPA index.html
// for public share (/share/:token) and drop-box (/drop/:token) routes.
// Resolvers must NEVER leak filenames or notes for password-protected shares.
func SetOGResolver(fn func(path string) (title, description string, ok bool)) {
	ogResolverMu.Lock()
	ogResolverFn = fn
	ogResolverMu.Unlock()
}

// SetAllowedOrigins configures the trusted public origins (e.g. from ALLOWED_ORIGINS)
// used to validate and build canonical og:url tags instead of blindly trusting r.Host
// or X-Forwarded-Proto (SEC-46).
func SetAllowedOrigins(origins []string) {
	parsedList := make([]string, 0, len(origins))
	parsedSet := make(map[string]string, len(origins))
	for _, raw := range origins {
		raw = strings.TrimSpace(raw)
		if raw == "" || raw == "*" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
		host := strings.TrimSpace(u.Host)
		if (scheme != "http" && scheme != "https") || host == "" || u.User != nil {
			continue
		}
		canonical := scheme + "://" + host
		key := scheme + "://" + strings.ToLower(host)
		if _, exists := parsedSet[key]; !exists {
			parsedSet[key] = canonical
			parsedList = append(parsedList, canonical)
		}
	}

	ogResolverMu.Lock()
	ogAllowedOrigins = parsedList
	ogAllowedOriginSet = parsedSet
	ogResolverMu.Unlock()
}

func resolveOpenGraph(reqPath, clientIP string) (title, description string, ok bool) {
	if !isOGEligiblePath(reqPath) {
		return "", "", false
	}
	ogResolverMu.RLock()
	fn := ogResolverFn
	ogResolverMu.RUnlock()
	if fn == nil {
		return "", "", false
	}
	if clientIP != "" && !ogLimiter.allow(clientIP) {
		return "", "", false
	}
	return fn(reqPath)
}

func isOGEligiblePath(reqPath string) bool {
	return strings.HasPrefix(reqPath, "/share/") || strings.HasPrefix(reqPath, "/drop/")
}

func buildPublicRequestURL(r *http.Request) string {
	if r == nil || r.URL == nil {
		return ""
	}
	reqPath := r.URL.Path
	if reqPath == "" || !strings.HasPrefix(reqPath, "/") {
		reqPath = "/" + strings.TrimPrefix(reqPath, "/")
	}

	ogResolverMu.RLock()
	allowed := ogAllowedOrigins
	allowedSet := ogAllowedOriginSet
	ogResolverMu.RUnlock()

	// Never blindly reflect unvalidated Host / X-Forwarded-Proto headers when no allowed origins exist.
	if len(allowed) == 0 {
		return ""
	}

	host := strings.TrimSpace(r.Host)
	if host != "" && !strings.ContainsAny(host, " \t\r\n/\\@") {
		lowerHost := strings.ToLower(host)
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		} else if proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); proto != "" {
			parts := strings.Split(proto, ",")
			candidate := strings.ToLower(strings.TrimSpace(parts[0]))
			if candidate == "http" || candidate == "https" {
				scheme = candidate
			}
		}

		if canonical, ok := allowedSet[scheme+"://"+lowerHost]; ok {
			return canonical + reqPath
		}
		if canonical, ok := allowedSet["https://"+lowerHost]; ok {
			return canonical + reqPath
		}
		if canonical, ok := allowedSet["http://"+lowerHost]; ok {
			return canonical + reqPath
		}
	}

	// Host did not match any configured allowed origin: fall back to primary configured origin.
	return allowed[0] + reqPath
}

func extractOGClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func writeOpenGraphMetaTags(b *strings.Builder, cleanTitle, cleanDesc, cleanURL string) {
	b.WriteString("\n    <meta property=\"og:type\" content=\"website\" />")
	b.WriteString("\n    <meta name=\"twitter:card\" content=\"summary\" />")
	if cleanTitle != "" {
		escTitle := html.EscapeString(cleanTitle)
		b.WriteString("\n    <meta property=\"og:title\" content=\"")
		b.WriteString(escTitle)
		b.WriteString("\" />")
		b.WriteString("\n    <meta name=\"twitter:title\" content=\"")
		b.WriteString(escTitle)
		b.WriteString("\" />")
	}
	if cleanDesc != "" {
		escDesc := html.EscapeString(cleanDesc)
		b.WriteString("\n    <meta property=\"og:description\" content=\"")
		b.WriteString(escDesc)
		b.WriteString("\" />")
		b.WriteString("\n    <meta name=\"twitter:description\" content=\"")
		b.WriteString(escDesc)
		b.WriteString("\" />")
	}
	if cleanURL != "" {
		escURL := html.EscapeString(cleanURL)
		b.WriteString("\n    <meta property=\"og:url\" content=\"")
		b.WriteString(escURL)
		b.WriteString("\" />")
	}
}

// InjectOpenGraphMeta safely injects HTML-escaped OpenGraph and Twitter Card meta tags
// immediately before the closing </head> tag of htmlBytes.
func InjectOpenGraphMeta(htmlBytes []byte, title, description, url string) []byte {
	cleanTitle := strings.TrimSpace(title)
	cleanDesc := strings.TrimSpace(description)
	cleanURL := strings.TrimSpace(url)
	if len(htmlBytes) == 0 || (cleanTitle == "" && cleanDesc == "") {
		return htmlBytes
	}

	headCloseIdx := bytes.Index(bytes.ToLower(htmlBytes), []byte("</head>"))
	if headCloseIdx < 0 {
		return htmlBytes
	}

	var b strings.Builder
	b.Grow(256)
	writeOpenGraphMetaTags(&b, cleanTitle, cleanDesc, cleanURL)
	b.WriteString("\n  ")

	injected := []byte(b.String())
	out := make([]byte, 0, len(htmlBytes)+len(injected))
	out = append(out, htmlBytes[:headCloseIdx]...)
	out = append(out, injected...)
	out = append(out, htmlBytes[headCloseIdx:]...)
	return out
}

// RenderOGHTML renders a minimal, valid, HTML-escaped HTML5 document containing
// OpenGraph and Twitter Card meta tags for social preview crawlers when the backend
// runs without an embedded or directory-backed SPA bundle (SEC-46).
func RenderOGHTML(title, description, pageURL string) []byte {
	cleanTitle := strings.TrimSpace(title)
	cleanDesc := strings.TrimSpace(description)
	cleanURL := strings.TrimSpace(pageURL)

	docTitle := cleanTitle
	if docTitle == "" {
		docTitle = "0x40 Cloud"
	}

	var b strings.Builder
	b.Grow(512)
	b.WriteString("<!doctype html>\n<html lang=\"en\">\n  <head>\n    <meta charset=\"utf-8\" />\n    <title>")
	b.WriteString(html.EscapeString(docTitle))
	b.WriteString("</title>")
	if cleanDesc != "" {
		b.WriteString("\n    <meta name=\"description\" content=\"")
		b.WriteString(html.EscapeString(cleanDesc))
		b.WriteString("\" />")
	}
	if cleanTitle != "" || cleanDesc != "" || cleanURL != "" {
		writeOpenGraphMetaTags(&b, cleanTitle, cleanDesc, cleanURL)
	}
	b.WriteString("\n  </head>\n  <body></body>\n</html>\n")
	return []byte(b.String())
}
