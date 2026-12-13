package spa

import (
	"bytes"
	"html"
	"net/http"
	"strings"
	"sync"
)

var (
	ogResolverMu sync.RWMutex
	ogResolverFn func(path string) (title, description string, ok bool)
)

// SetOGResolver registers an optional resolver invoked when serving SPA index.html
// for public share (/share/:token) and drop-box (/drop/:token) routes.
// Resolvers must NEVER leak filenames or notes for password-protected shares.
func SetOGResolver(fn func(path string) (title, description string, ok bool)) {
	ogResolverMu.Lock()
	ogResolverFn = fn
	ogResolverMu.Unlock()
}

func resolveOpenGraph(reqPath string) (title, description string, ok bool) {
	if !isOGEligiblePath(reqPath) {
		return "", "", false
	}
	ogResolverMu.RLock()
	fn := ogResolverFn
	ogResolverMu.RUnlock()
	if fn == nil {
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
	host := strings.TrimSpace(r.Host)
	if host == "" {
		return reqPath
	}
	scheme := "https"
	if proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); proto != "" {
		parts := strings.Split(proto, ",")
		candidate := strings.ToLower(strings.TrimSpace(parts[0]))
		if candidate == "http" || candidate == "https" {
			scheme = candidate
		}
	} else if r.TLS == nil {
		scheme = "http"
	}
	return scheme + "://" + host + reqPath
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
	b.WriteString("\n  ")

	injected := []byte(b.String())
	out := make([]byte, 0, len(htmlBytes)+len(injected))
	out = append(out, htmlBytes[:headCloseIdx]...)
	out = append(out, injected...)
	out = append(out, htmlBytes[headCloseIdx:]...)
	return out
}
