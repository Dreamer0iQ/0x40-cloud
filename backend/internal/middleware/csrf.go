package middleware

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/gin-gonic/gin"
)

// CSRFMiddleware enforces Fetch Metadata (Sec-Fetch-Site), exact Origin verification,
// and Referer fallback on state-changing requests to prevent cross-site and same-site
// request forgery against cookie-based sessions and login endpoints while remaining
// transparent to safe HTTP methods and PAT Bearer-authenticated API clients.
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
		if fetchSite != "" && fetchSite != "same-origin" && fetchSite != "same-site" && fetchSite != "none" {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "cross-site request blocked"})
			return
		}

		rawOrigin := strings.TrimSpace(c.GetHeader("Origin"))
		// P1-3: Block Sec-Fetch-Site: same-site (e.g. sibling subdomain) unless an explicit
		// Origin header is present and matches an exact allowlisted or same-host origin.
		if fetchSite == "same-site" && rawOrigin == "" {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "cross-site request blocked"})
			return
		}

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
		} else if fetchSite == "" && (hasBrowserCookies(c) || isLoginCSRFPath(c)) {
			// SEC-65 / P1-3: When BOTH Sec-Fetch-Site and Origin are absent on any browser
			// cookie-bearing request (auth_token, share_access_*, dropbox_access_*, oidc_state,
			// passkey ceremony cookies, etc.) OR login / forward-login endpoints, require a
			// matching same-origin or allowlisted Referer.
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

func hasBrowserCookies(c *gin.Context) bool {
	if c == nil || c.Request == nil {
		return false
	}
	if strings.TrimSpace(c.GetHeader("Cookie")) != "" {
		return true
	}
	return len(c.Request.Cookies()) > 0
}

func isLoginCSRFPath(c *gin.Context) bool {
	if c == nil || c.Request == nil || c.Request.URL == nil {
		return false
	}
	p := strings.TrimSuffix(c.Request.URL.Path, "/")
	return p == "/api/auth/login" || p == "/api/auth/login/2fa" || p == "/api/auth/forward-login"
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

	scheme := utils.RequestSchemeDefault(c.Request)
	reqOrigin, ok := normalizeOrigin(scheme + "://" + host)
	return ok && reqOrigin == normalizedOrigin
}
