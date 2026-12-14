package middleware

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
)

// CSRFMiddleware enforces Fetch Metadata (Sec-Fetch-Site) and Origin verification
// on state-changing requests to prevent cross-site request forgery against cookie-based
// sessions while remaining transparent to safe HTTP methods and Bearer-authenticated API clients.
func CSRFMiddleware(allowedOrigins []string) gin.HandlerFunc {
	allowedSet := make(map[string]struct{}, len(allowedOrigins))
	for _, raw := range allowedOrigins {
		if norm, ok := normalizeOrigin(raw); ok {
			allowedSet[norm] = struct{}{}
		}
	}

	return func(c *gin.Context) {
		switch c.Request.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			c.Next()
			return
		}

		if hasPATBearerAuth(c) || isWebDAVPath(c) {
			c.Next()
			return
		}

		fetchSite := strings.ToLower(strings.TrimSpace(c.GetHeader("Sec-Fetch-Site")))
		if fetchSite == "cross-site" {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "cross-site request blocked"})
			return
		}

		rawOrigin := strings.TrimSpace(c.GetHeader("Origin"))
		if rawOrigin != "" {
			normOrigin, ok := normalizeOrigin(rawOrigin)
			if !ok {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "cross-site request blocked"})
				return
			}

			if _, allowed := allowedSet[normOrigin]; !allowed && !originMatchesRequestHost(c, normOrigin) {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "cross-site request blocked"})
				return
			}
		} else if fetchSite == "" && hasSessionAuthCookie(c) {
			// SEC-65: When a browser sends the auth_token session cookie on a state-changing
			// request without either Sec-Fetch-Site or Origin, require a matching same-origin
			// or allowlisted Referer to close legacy-browser CSRF gaps.
			refOrigin, ok := normalizeRefererOrigin(c.GetHeader("Referer"))
			if !ok {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "cross-site request blocked"})
				return
			}
			if _, allowed := allowedSet[refOrigin]; !allowed && !originMatchesRequestHost(c, refOrigin) {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "cross-site request blocked"})
				return
			}
		}

		c.Next()
	}
}

const csrfPATBearerPrefix = "0x40_pat_"

func hasSessionAuthCookie(c *gin.Context) bool {
	if c == nil || c.Request == nil {
		return false
	}
	val, err := c.Cookie("auth_token")
	return err == nil && strings.TrimSpace(val) != ""
}

func hasPATBearerAuth(c *gin.Context) bool {
	authHeader := strings.TrimSpace(c.GetHeader("Authorization"))
	if len(authHeader) < 7 || !strings.EqualFold(authHeader[:7], "Bearer ") {
		return false
	}
	token := strings.TrimSpace(authHeader[7:])
	return strings.HasPrefix(token, csrfPATBearerPrefix) && len(token) > len(csrfPATBearerPrefix)
}

func isWebDAVPath(c *gin.Context) bool {
	if c == nil || c.Request == nil || c.Request.URL == nil {
		return false
	}
	p := c.Request.URL.Path
	return p == "/dav" || strings.HasPrefix(p, "/dav/")
}

func normalizeRefererOrigin(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	return normalizeOrigin(scheme + "://" + u.Host)
}

func normalizeOrigin(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "*" || strings.EqualFold(raw, "null") {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", false
	}
	if u.Path != "" && u.Path != "/" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	host := strings.ToLower(u.Host)
	if scheme == "http" && strings.HasSuffix(host, ":80") {
		host = strings.TrimSuffix(host, ":80")
	} else if scheme == "https" && strings.HasSuffix(host, ":443") {
		host = strings.TrimSuffix(host, ":443")
	}
	return scheme + "://" + host, true
}

func originMatchesRequestHost(c *gin.Context, normalizedOrigin string) bool {
	if c == nil || c.Request == nil {
		return false
	}
	host := strings.TrimSpace(c.Request.Host)
	if host == "" {
		return false
	}

	scheme := "http"
	if c.Request.TLS != nil {
		scheme = "https"
	} else if proto := strings.TrimSpace(c.GetHeader("X-Forwarded-Proto")); proto != "" {
		if idx := strings.IndexByte(proto, ','); idx >= 0 {
			proto = strings.TrimSpace(proto[:idx])
		}
		if strings.EqualFold(proto, "https") {
			scheme = "https"
		} else if strings.EqualFold(proto, "http") {
			scheme = "http"
		}
	} else if c.Request.URL != nil && strings.EqualFold(c.Request.URL.Scheme, "https") {
		scheme = "https"
	}

	reqOrigin, ok := normalizeOrigin(scheme + "://" + host)
	return ok && reqOrigin == normalizedOrigin
}
