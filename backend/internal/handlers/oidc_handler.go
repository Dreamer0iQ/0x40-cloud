package handlers

import (
	"errors"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/gin-gonic/gin"
)

const (
	oidcStateCookieName = "oidc_state"
	oidcStateCookiePath = "/api/auth/oidc"
)

type OIDCHandler struct {
	service              *services.OIDCService
	passkeysEnabled      bool
	isRegistrationClosed func() bool
	cookieSecureMode     string
	tokenDuration        time.Duration

	originsMu        sync.RWMutex
	allowedOrigins   []string
	allowedOriginSet map[string]string
}

func NewOIDCHandler(
	service *services.OIDCService,
	passkeysEnabled bool,
	isRegistrationClosed func() bool,
	cookieSecureMode string,
	tokenDuration time.Duration,
) *OIDCHandler {
	if tokenDuration <= 0 {
		tokenDuration = 24 * time.Hour
	}
	return &OIDCHandler{
		service:              service,
		passkeysEnabled:      passkeysEnabled,
		isRegistrationClosed: isRegistrationClosed,
		cookieSecureMode:     cookieSecureMode,
		tokenDuration:        tokenDuration,
	}
}

// SetAllowedOrigins configures the allowlisted public origins (from ALLOWED_ORIGINS)
// used to anchor fallback OIDC callback redirect URLs when OIDC_REDIRECT_URL is unset,
// preventing untrusted Host header injection into redirect_uri.
func (h *OIDCHandler) SetAllowedOrigins(origins []string) {
	if h == nil {
		return
	}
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

	h.originsMu.Lock()
	h.allowedOrigins = parsedList
	h.allowedOriginSet = parsedSet
	h.originsMu.Unlock()
}

func (h *OIDCHandler) resolveFallbackRedirect(c *gin.Context) string {
	h.originsMu.RLock()
	allowed := h.allowedOrigins
	allowedSet := h.allowedOriginSet
	h.originsMu.RUnlock()

	if len(allowed) == 0 {
		return ""
	}

	if c != nil && c.Request != nil {
		host := strings.TrimSpace(c.Request.Host)
		if host != "" && !strings.ContainsAny(host, " \t\r\n/\\@") {
			lowerHost := strings.ToLower(host)
			scheme := requestScheme(c)
			if canonical, ok := allowedSet[scheme+"://"+lowerHost]; ok {
				return canonical + "/api/auth/oidc/callback"
			}
			if canonical, ok := allowedSet["https://"+lowerHost]; ok {
				return canonical + "/api/auth/oidc/callback"
			}
			if canonical, ok := allowedSet["http://"+lowerHost]; ok {
				return canonical + "/api/auth/oidc/callback"
			}
		}
	}

	return allowed[0] + "/api/auth/oidc/callback"
}

func (h *OIDCHandler) setSessionAuthCookie(c *gin.Context, token string) {
	maxAge := int(h.tokenDuration.Seconds())
	if maxAge <= 0 {
		maxAge = 24 * 60 * 60
	}
	secure := utils.ShouldUseSecureCookie(c, h.cookieSecureMode)
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie("auth_token", token, maxAge, "/", "", secure, true)
}

func (h *OIDCHandler) setOIDCStateCookie(c *gin.Context, signedState string) {
	secure := utils.ShouldUseSecureCookie(c, h.cookieSecureMode)
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(oidcStateCookieName, signedState, 600, oidcStateCookiePath, "", secure, true)
}

func (h *OIDCHandler) clearOIDCStateCookie(c *gin.Context) {
	secure := utils.ShouldUseSecureCookie(c, h.cookieSecureMode)
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(oidcStateCookieName, "", -1, oidcStateCookiePath, "", secure, true)
}

func writeOIDCError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, services.ErrInvalidInput):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrOIDCDisabled),
		errors.Is(err, services.ErrForwardAuthDisabled),
		errors.Is(err, services.ErrForwardAuthUntrustedProxy),
		errors.Is(err, services.ErrForwardAuthUserNotFound),
		errors.Is(err, services.ErrOIDCRegistrationDisabled),
		errors.Is(err, services.ErrAccountDeactivated):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrOIDCInvalidState),
		errors.Is(err, services.ErrForwardAuthMissingUser):
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrOIDCInvalidIDToken):
		log.Printf("OIDC ID token verification failed: %v", err)
		c.JSON(http.StatusUnauthorized, gin.H{"error": services.ErrOIDCInvalidIDToken.Error()})
	case errors.Is(err, services.ErrOIDCIdentityConflict):
		c.JSON(http.StatusConflict, gin.H{"error": services.ErrOIDCIdentityConflict.Error()})
	case errors.Is(err, services.ErrOIDCExchangeFailed):
		log.Printf("OIDC authorization code exchange failed: %v", err)
		c.JSON(http.StatusBadGateway, gin.H{"error": services.ErrOIDCExchangeFailed.Error()})
	default:
		log.Printf("OIDC authentication provider error: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "authentication provider error"})
	}
}

// GetProviders reports enabled authentication methods for the login UI.
// GET /api/auth/providers
func (h *OIDCHandler) GetProviders(c *gin.Context) {
	regEnabled := true
	if h.isRegistrationClosed != nil {
		regEnabled = !h.isRegistrationClosed()
	}

	oidcEnabled := h.service != nil && h.service.IsOIDCEnabled()
	oidcDisplayName := ""
	if oidcEnabled {
		oidcDisplayName = h.service.OIDCDisplayName()
	}

	c.JSON(http.StatusOK, services.AuthProvidersInfo{
		OIDCEnabled:         oidcEnabled,
		OIDCDisplayName:     oidcDisplayName,
		PasskeysEnabled:     h.passkeysEnabled,
		ForwardAuthEnabled:  h.service != nil && h.service.IsForwardAuthEnabled(),
		RegistrationEnabled: regEnabled,
	})
}

// BeginOIDCLogin redirects the browser to the configured OIDC provider with PKCE S256,
// state, and nonce protection. Pass ?step_up=1 to request fresh IdP re-authentication
// (prompt=login & max_age=0) for privileged step-up actions.
// GET /api/auth/oidc/login
func (h *OIDCHandler) BeginOIDCLogin(c *gin.Context) {
	if h.service == nil || !h.service.IsOIDCEnabled() {
		c.JSON(http.StatusForbidden, gin.H{"error": services.ErrOIDCDisabled.Error()})
		return
	}

	fallbackRedirect := h.resolveFallbackRedirect(c)
	stepUpRaw := strings.TrimSpace(c.Query("step_up"))
	stepUp := stepUpRaw == "1" || strings.EqualFold(stepUpRaw, "true")

	authURL, state, err := h.service.BeginOIDCLoginWithOptions(
		c.Request.Context(),
		fallbackRedirect,
		services.OIDCLoginOptions{StepUp: stepUp},
	)
	if err != nil {
		writeOIDCError(c, err)
		return
	}

	h.setOIDCStateCookie(c, h.service.SignStateCookie(state))

	if strings.EqualFold(c.Query("mode"), "json") {
		c.JSON(http.StatusOK, gin.H{"authorization_url": authURL})
		return
	}
	c.Redirect(http.StatusFound, authURL)
}

// OIDCCallback validates the IdP callback state cookie, exchanges the authorization code,
// verifies the ID token signature & claims, sets the HttpOnly auth_token cookie, and redirects home.
// GET /api/auth/oidc/callback
func (h *OIDCHandler) OIDCCallback(c *gin.Context) {
	if h.service == nil || !h.service.IsOIDCEnabled() {
		c.JSON(http.StatusForbidden, gin.H{"error": services.ErrOIDCDisabled.Error()})
		return
	}

	if idpErr := strings.TrimSpace(c.Query("error")); idpErr != "" {
		h.clearOIDCStateCookie(c)
		c.JSON(http.StatusUnauthorized, gin.H{
			"error":             "OIDC provider denied login",
			"provider_error":    idpErr,
			"error_description": strings.TrimSpace(c.Query("error_description")),
		})
		return
	}

	state := strings.TrimSpace(c.Query("state"))
	code := strings.TrimSpace(c.Query("code"))
	cookieSig, err := c.Cookie(oidcStateCookieName)
	h.clearOIDCStateCookie(c)
	if err != nil || !h.service.VerifyStateCookie(state, cookieSig) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": services.ErrOIDCInvalidState.Error()})
		return
	}

	authResp, token, err := h.service.CompleteOIDCCallback(
		c.Request.Context(),
		state,
		code,
		c.Request.UserAgent(),
		c.ClientIP(),
	)
	if err != nil {
		writeOIDCError(c, err)
		return
	}

	h.setSessionAuthCookie(c, token)

	accept := strings.ToLower(c.GetHeader("Accept"))
	if strings.Contains(accept, "application/json") && !strings.Contains(accept, "text/html") {
		c.JSON(http.StatusOK, gin.H{"user": authResp.User})
		return
	}
	c.Redirect(http.StatusFound, "/")
}

// ForwardAuthLogin authenticates a user from a trusted reverse proxy identity header.
// Strictly inspects c.Request.RemoteAddr (never spoofable X-Forwarded-For) against TrustedCIDRs.
// POST /api/auth/forward-login
func (h *OIDCHandler) ForwardAuthLogin(c *gin.Context) {
	if h.service == nil || !h.service.IsForwardAuthEnabled() {
		c.JSON(http.StatusForbidden, gin.H{"error": services.ErrForwardAuthDisabled.Error()})
		return
	}

	authResp, token, err := h.service.LoginWithForwardAuth(
		c.Request.Context(),
		c.Request.RemoteAddr,
		c.Request.Header,
		c.Request.UserAgent(),
		c.ClientIP(),
	)
	if err != nil {
		writeOIDCError(c, err)
		return
	}

	h.setSessionAuthCookie(c, token)

	if c.Request.Method == http.MethodGet {
		if redirect := safeRelativeRedirect(c.Query("redirect")); redirect != "" {
			c.Redirect(http.StatusFound, redirect)
			return
		}
	}

	c.JSON(http.StatusOK, gin.H{"user": authResp.User})
}

func safeRelativeRedirect(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "//") || strings.ContainsAny(trimmed, "\r\n\\") {
		return ""
	}
	return trimmed
}
