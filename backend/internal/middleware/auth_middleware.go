package middleware

import (
	"context"
	"net/http"
	"strings"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/gin-gonic/gin"
)

const (
	AuthMethodSession = "session"
	AuthMethodPAT     = "pat"
)

type sessionTokenValidator interface {
	ValidateSessionToken(ctx context.Context, tokenString string) (*services.SessionClaims, error)
}

type apiTokenValidator interface {
	ValidateToken(ctx context.Context, rawToken string) (*services.TokenClaims, error)
}

func parseBearerHeader(authHeader string) (token string, present bool, validFormat bool) {
	trimmed := strings.TrimSpace(authHeader)
	if trimmed == "" {
		return "", false, false
	}
	parts := strings.SplitN(trimmed, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", true, false
	}
	tok := strings.TrimSpace(parts[1])
	if tok == "" {
		return "", true, false
	}
	return tok, true, true
}

func AuthMiddleware(authService *services.AuthService, tokenService *services.TokenService) gin.HandlerFunc {
	var sv sessionTokenValidator
	if authService != nil {
		sv = authService
	}
	var tv apiTokenValidator
	if tokenService != nil {
		tv = tokenService
	}
	return authMiddleware(sv, tv)
}

func authMiddleware(authValidator sessionTokenValidator, tokenValidator apiTokenValidator) gin.HandlerFunc {
	return func(c *gin.Context) {
		bearerToken, hasAuthHeader, validBearer := parseBearerHeader(c.GetHeader("Authorization"))

		var token string
		if hasAuthHeader {
			if !validBearer {
				c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid authorization header format"})
				c.Abort()
				return
			}

			// Prefer PAT authentication whenever an explicit Bearer 0x40_pat_ header is supplied.
			if strings.HasPrefix(bearerToken, models.PATRawPrefix) {
				if tokenValidator == nil {
					c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired token"})
					c.Abort()
					return
				}

				claims, err := tokenValidator.ValidateToken(c.Request.Context(), bearerToken)
				if err != nil {
					c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired token"})
					c.Abort()
					return
				}

				c.Set("auth_method", AuthMethodPAT)
				c.Set("user_id", claims.UserID)
				c.Set("user_role", claims.Role)
				c.Set("email", claims.Email)
				c.Set("username", claims.Username)
				c.Set("token_scopes", claims.Scopes)
				c.Set("token_id", claims.TokenID)
				c.Request = c.Request.WithContext(services.WithAuditActor(c.Request.Context(), services.AuditActor{
					UserID:   claims.UserID,
					Username: claims.Username,
					IP:       c.ClientIP(),
				}))

				c.Next()
				return
			}

			// Explicit Bearer token must validate as a session JWT; never silently fall back to cookies.
			token = bearerToken
		} else {
			cookieToken, err := c.Cookie("auth_token")
			if err != nil || strings.TrimSpace(cookieToken) == "" {
				c.JSON(http.StatusUnauthorized, gin.H{"error": "authorization required"})
				c.Abort()
				return
			}
			token = strings.TrimSpace(cookieToken)
		}

		if authValidator == nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired token"})
			c.Abort()
			return
		}

		claims, err := authValidator.ValidateSessionToken(c.Request.Context(), token)
		if err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired token"})
			c.Abort()
			return
		}

		c.Set("auth_method", AuthMethodSession)
		c.Set("user_id", claims.UserID)
		c.Set("user_role", claims.Role)
		c.Set("session_id", claims.SessionID)
		c.Set("email", claims.Email)
		c.Set("username", claims.Username)
		c.Request = c.Request.WithContext(services.WithAuditActor(c.Request.Context(), services.AuditActor{
			UserID:   claims.UserID,
			Username: claims.Username,
			IP:       c.ClientIP(),
		}))

		c.Next()
	}
}

// SessionOnlyMiddleware blocks Personal Access Tokens (and any non-session auth)
// from accessing sensitive account, token, session, 2FA, and admin endpoints.
func SessionOnlyMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		methodVal, exists := c.Get("auth_method")
		if !exists {
			c.JSON(http.StatusForbidden, gin.H{"error": "personal access tokens cannot access this endpoint"})
			c.Abort()
			return
		}

		method, ok := methodVal.(string)
		if !ok || method != AuthMethodSession {
			c.JSON(http.StatusForbidden, gin.H{"error": "personal access tokens cannot access this endpoint"})
			c.Abort()
			return
		}

		c.Next()
	}
}

// RequireScope permits interactive session requests immediately and enforces
// PAT scope requirements (including implied read scopes) for PAT requests.
func RequireScope(scope string) gin.HandlerFunc {
	return func(c *gin.Context) {
		methodVal, exists := c.Get("auth_method")
		if !exists {
			c.JSON(http.StatusForbidden, gin.H{"error": "insufficient token scope"})
			c.Abort()
			return
		}

		method, ok := methodVal.(string)
		if !ok {
			c.JSON(http.StatusForbidden, gin.H{"error": "insufficient token scope"})
			c.Abort()
			return
		}

		if method == AuthMethodSession {
			c.Next()
			return
		}

		if method != AuthMethodPAT {
			c.JSON(http.StatusForbidden, gin.H{"error": "insufficient token scope"})
			c.Abort()
			return
		}

		scopesVal, exists := c.Get("token_scopes")
		if !exists {
			c.JSON(http.StatusForbidden, gin.H{"error": "insufficient token scope", "required_scope": scope})
			c.Abort()
			return
		}
		scopes, ok := scopesVal.([]string)
		if !ok {
			c.JSON(http.StatusForbidden, gin.H{"error": "insufficient token scope", "required_scope": scope})
			c.Abort()
			return
		}

		claims := services.TokenClaims{Scopes: scopes}
		if !claims.HasScope(scope) {
			c.JSON(http.StatusForbidden, gin.H{"error": "insufficient token scope", "required_scope": scope})
			c.Abort()
			return
		}

		c.Next()
	}
}

func AdminMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if methodVal, hasMethod := c.Get("auth_method"); hasMethod {
			if method, ok := methodVal.(string); ok && method == AuthMethodPAT {
				c.JSON(http.StatusForbidden, gin.H{"error": "personal access tokens cannot access this endpoint"})
				c.Abort()
				return
			}
		}

		roleVal, exists := c.Get("user_role")
		if !exists {
			c.JSON(http.StatusForbidden, gin.H{"error": "admin access required"})
			c.Abort()
			return
		}

		role, ok := roleVal.(string)
		if !ok || role != models.RoleAdmin {
			c.JSON(http.StatusForbidden, gin.H{"error": "admin access required"})
			c.Abort()
			return
		}

		c.Next()
	}
}
