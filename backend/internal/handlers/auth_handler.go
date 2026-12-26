package handlers

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/gin-gonic/gin"
	"github.com/go-playground/validator/v10"
	"github.com/google/uuid"
)

// StepUpVerifierFunc validates fresh re-authentication for high-privilege session-only
// actions, accepting either current_password (+ totp_code when 2FA is enabled) for local
// password accounts or a fresh active SSO session (<= 10m) for passwordless OIDC/ForwardAuth accounts.
type StepUpVerifierFunc func(ctx context.Context, userID uint, sessionID uuid.UUID, currentPassword, totpCode string) error

type stepUpCredentialsRequest struct {
	CurrentPassword string `json:"current_password"`
	TOTPCode        string `json:"totp_code"`
}

func bindOptionalStepUpJSON(c *gin.Context, req *stepUpCredentialsRequest) error {
	if c == nil || c.Request == nil || c.Request.Body == nil {
		return nil
	}
	if err := c.ShouldBindJSON(req); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

type AuthHandler struct {
	authService *services.AuthService
}

func NewAuthHandler(authService *services.AuthService) *AuthHandler {
	return &AuthHandler{
		authService: authService,
	}
}

func writeStepUpError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, services.ErrTooMany2FAAttempts):
		c.JSON(http.StatusTooManyRequests, gin.H{"error": err.Error()})
	case errors.Is(err, services.Err2FARequired):
		c.JSON(http.StatusForbidden, gin.H{"error": "2FA code is required", "requires_2fa": true})
	case errors.Is(err, services.ErrStepUpReauthRequired):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error(), "requires_reauth": true})
	case errors.Is(err, services.ErrInvalid2FACode),
		errors.Is(err, services.ErrInvalidPassword):
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrAccountDeactivated):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrPasswordTooLong):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrUserNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, context.DeadlineExceeded):
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "request timed out, please retry"})
	case errors.Is(err, context.Canceled):
		c.JSON(http.StatusRequestTimeout, gin.H{"error": "request canceled"})
	default:
		log.Printf("step-up verification error (%s %s): %v", c.Request.Method, c.FullPath(), err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "step-up verification failed"})
	}
}

func getValidationError(err error) string {
	var validationErrors validator.ValidationErrors
	if errors.As(err, &validationErrors) {
		for _, fieldError := range validationErrors {
			switch fieldError.Tag() {
			case "required":
				return fieldError.Field() + " is required"
			case "email":
				return "Invalid email format"
			case "min":
				return fieldError.Field() + " is too short"
			case "max":
				return fieldError.Field() + " is too long"
			case "eqfield":
				return "Passwords do not match"
			}
		}
	}
	if strings.Contains(err.Error(), "email") {
		return "Invalid email format"
	}
	return "Invalid input data"
}

func (h *AuthHandler) Register(c *gin.Context) {
	var req models.RegisterRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": getValidationError(err)})
		return
	}

	response, err := h.authService.Register(c.Request.Context(), &req, c.Request.UserAgent(), c.ClientIP())
	if err != nil {
		switch {
		case errors.Is(err, services.ErrRegistrationDisabled):
			c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
		case errors.Is(err, services.ErrAccountAlreadyExists):
			c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		case errors.Is(err, services.ErrInvalidUsername),
			errors.Is(err, services.ErrPasswordTooLong):
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to register user"})
		}
		return
	}

	h.setAuthCookie(c, response.Token)
	c.JSON(http.StatusCreated, gin.H{
		"user": response.User,
	})
}

func (h *AuthHandler) Login(c *gin.Context) {
	var req models.LoginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": getValidationError(err)})
		return
	}

	response, err := h.authService.Login(c.Request.Context(), &req, c.Request.UserAgent(), c.ClientIP())
	if err != nil {
		switch {
		case errors.Is(err, services.ErrTooManyLoginAttempts):
			c.JSON(http.StatusTooManyRequests, gin.H{"error": err.Error()})
		case errors.Is(err, services.ErrInvalidCredentials):
			c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		case errors.Is(err, services.ErrAccountDeactivated):
			c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
		case errors.Is(err, context.DeadlineExceeded):
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "request timed out, please retry"})
		case errors.Is(err, context.Canceled):
			c.JSON(http.StatusRequestTimeout, gin.H{"error": "request canceled"})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to sign in"})
		}
		return
	}

	if response.Requires2FA {
		c.JSON(http.StatusOK, gin.H{
			"requires_2fa":    true,
			"challenge_token": response.ChallengeToken,
		})
		return
	}

	h.setAuthCookie(c, response.Token)
	c.JSON(http.StatusOK, gin.H{
		"user": response.User,
	})
}

func (h *AuthHandler) Login2FA(c *gin.Context) {
	var req models.Login2FARequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": getValidationError(err)})
		return
	}

	response, err := h.authService.CompleteLogin2FA(
		c.Request.Context(),
		req.ChallengeToken,
		req.Code,
		c.Request.UserAgent(),
		c.ClientIP(),
	)
	if err != nil {
		switch {
		case errors.Is(err, services.ErrTooMany2FAAttempts):
			c.JSON(http.StatusTooManyRequests, gin.H{"error": err.Error()})
		case errors.Is(err, services.ErrAccountDeactivated):
			c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
		case errors.Is(err, services.ErrInvalid2FAChallenge), errors.Is(err, services.ErrInvalid2FACode):
			c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to verify 2FA code"})
		}
		return
	}

	h.setAuthCookie(c, response.Token)
	c.JSON(http.StatusOK, gin.H{
		"user": response.User,
	})
}

func (h *AuthHandler) Logout(c *gin.Context) {
	// SEC-66: When an explicit Bearer PAT header is supplied, ignore any auth_token browser
	// cookie so a PAT client cannot revoke or clear an unrelated interactive browser session.
	if hasPATBearerHeader(c) {
		c.JSON(http.StatusOK, gin.H{"message": "logged out successfully"})
		return
	}

	if sessionID, ok := getContextSessionID(c); ok && sessionID != uuid.Nil {
		_ = h.authService.Logout(c.Request.Context(), sessionID)
	} else if token := extractBearerOrCookieToken(c); token != "" {
		_ = h.authService.RevokeToken(c.Request.Context(), token)
	}

	h.clearAuthCookie(c)
	c.JSON(http.StatusOK, gin.H{"message": "logged out successfully"})
}

func (h *AuthHandler) GetRegistrationStatus(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"disabled": h.authService.IsRegistrationDisabled(),
	})
}

func (h *AuthHandler) GetMe(c *gin.Context) {
	userID, ok := getContextUserID(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}

	user, err := h.authService.GetUserByID(userID)
	if err != nil {
		if errors.Is(err, services.ErrUserNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load user profile"})
		return
	}

	c.JSON(http.StatusOK, user.ToResponse())
}

func (h *AuthHandler) ChangePassword(c *gin.Context) {
	userID, ok := getContextUserID(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	sessionID, _ := getContextSessionID(c)

	var req struct {
		models.ChangePasswordRequest
		RevokeAPITokens *bool `json:"revoke_api_tokens"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": getValidationError(err)})
		return
	}

	opts := services.ChangePasswordOptions{
		RevokeAPITokens: req.RevokeAPITokens,
		TOTPCode:        req.TOTPCode,
	}
	if err := h.authService.ChangePasswordWithOptions(c.Request.Context(), userID, sessionID, &req.ChangePasswordRequest, opts); err != nil {
		switch {
		case errors.Is(err, services.ErrTooMany2FAAttempts):
			c.JSON(http.StatusTooManyRequests, gin.H{"error": err.Error()})
		case errors.Is(err, services.Err2FARequired):
			c.JSON(http.StatusForbidden, gin.H{"error": "2FA code is required to change password", "requires_2fa": true})
		case errors.Is(err, services.ErrStepUpReauthRequired):
			c.JSON(http.StatusForbidden, gin.H{"error": err.Error(), "requires_reauth": true})
		case errors.Is(err, services.ErrInvalid2FACode),
			errors.Is(err, services.ErrInvalidPassword):
			c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		case errors.Is(err, services.ErrAccountDeactivated):
			c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
		case errors.Is(err, services.ErrPasswordTooLong):
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		case errors.Is(err, services.ErrUserNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		case errors.Is(err, context.DeadlineExceeded):
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "request timed out, please retry"})
		case errors.Is(err, context.Canceled):
			c.JSON(http.StatusRequestTimeout, gin.H{"error": "request canceled"})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to change password"})
		}
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "password changed successfully"})
}

func (h *AuthHandler) ListSessions(c *gin.Context) {
	userID, ok := getContextUserID(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	sessionID, _ := getContextSessionID(c)

	sessions, err := h.authService.ListSessions(userID, sessionID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list sessions"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"sessions": sessions})
}

func (h *AuthHandler) RevokeSession(c *gin.Context) {
	userID, ok := getContextUserID(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	currentSessionID, _ := getContextSessionID(c)

	targetSessionID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid session id"})
		return
	}

	if err := h.authService.RevokeSession(c.Request.Context(), userID, targetSessionID); err != nil {
		if errors.Is(err, services.ErrSessionNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to revoke session"})
		return
	}

	if targetSessionID == currentSessionID {
		h.clearAuthCookie(c)
	}

	c.JSON(http.StatusOK, gin.H{"message": "session revoked"})
}

func (h *AuthHandler) RevokeOtherSessions(c *gin.Context) {
	userID, ok := getContextUserID(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	currentSessionID, ok := getContextSessionID(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}

	if err := h.authService.RevokeOtherSessions(c.Request.Context(), userID, currentSessionID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to revoke other sessions"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "other sessions revoked"})
}

func (h *AuthHandler) Setup2FA(c *gin.Context) {
	userID, ok := getContextUserID(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	sessionID, _ := getContextSessionID(c)

	var req stepUpCredentialsRequest
	if err := bindOptionalStepUpJSON(c, &req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}
	if err := h.authService.VerifyStepUpSessionContext(c.Request.Context(), userID, sessionID, req.CurrentPassword, req.TOTPCode); err != nil {
		writeStepUpError(c, err)
		return
	}

	secret, otpauthURL, err := h.authService.Setup2FA(userID)
	if err != nil {
		switch {
		case errors.Is(err, services.Err2FAAlreadyEnabled):
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		case errors.Is(err, services.ErrUserNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to initialize 2FA"})
		}
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"secret":      secret,
		"otpauth_url": otpauthURL,
	})
}

func (h *AuthHandler) Verify2FA(c *gin.Context) {
	userID, ok := getContextUserID(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}

	var req models.Verify2FARequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": getValidationError(err)})
		return
	}

	backupCodes, err := h.authService.VerifyAndEnable2FAWithContext(c.Request.Context(), userID, req.Code)
	if err != nil {
		switch {
		case errors.Is(err, services.ErrTooMany2FAAttempts):
			c.JSON(http.StatusTooManyRequests, gin.H{"error": err.Error()})
		case errors.Is(err, services.Err2FAAlreadyEnabled),
			errors.Is(err, services.Err2FANotSetup),
			errors.Is(err, services.ErrInvalid2FACode):
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		case errors.Is(err, services.ErrUserNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to enable 2FA"})
		}
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"enabled":      true,
		"backup_codes": backupCodes,
	})
}

func (h *AuthHandler) Disable2FA(c *gin.Context) {
	userID, ok := getContextUserID(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	sessionID, _ := getContextSessionID(c)

	var req models.Disable2FARequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": getValidationError(err)})
		return
	}

	effectivePassword := req.Password
	if effectivePassword == "" {
		effectivePassword = req.CurrentPassword
	}
	effectiveCode := strings.TrimSpace(req.Code)
	if effectiveCode == "" {
		effectiveCode = strings.TrimSpace(req.TOTPCode)
	}

	if err := h.authService.Disable2FAWithSessionContext(c.Request.Context(), userID, sessionID, effectivePassword, effectiveCode); err != nil {
		if errors.Is(err, services.Err2FANotEnabled) {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		writeStepUpError(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"enabled": false})
}

func (h *AuthHandler) setAuthCookie(c *gin.Context, token string) {
	maxAge := int(h.authService.TokenDuration().Seconds())
	if maxAge <= 0 {
		maxAge = 24 * 60 * 60
	}
	secure := utils.ShouldUseSecureCookie(c, h.authService.Config.Server.CookieSecure)
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(
		"auth_token",
		token,
		maxAge,
		"/",
		"",
		secure,
		true,
	)
}

func (h *AuthHandler) clearAuthCookie(c *gin.Context) {
	secure := utils.ShouldUseSecureCookie(c, h.authService.Config.Server.CookieSecure)
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(
		"auth_token",
		"",
		-1,
		"/",
		"",
		secure,
		true,
	)
}

func getContextUserID(c *gin.Context) (uint, bool) {
	val, exists := c.Get("user_id")
	if !exists {
		return 0, false
	}
	id, ok := val.(uint)
	return id, ok && id > 0
}

func getContextSessionID(c *gin.Context) (uuid.UUID, bool) {
	val, exists := c.Get("session_id")
	if !exists {
		return uuid.Nil, false
	}
	id, ok := val.(uuid.UUID)
	return id, ok && id != uuid.Nil
}

func hasPATBearerHeader(c *gin.Context) bool {
	authHeader := strings.TrimSpace(c.GetHeader("Authorization"))
	if authHeader == "" {
		return false
	}
	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return false
	}
	return strings.HasPrefix(strings.TrimSpace(parts[1]), models.PATRawPrefix)
}

func extractBearerOrCookieToken(c *gin.Context) string {
	if hasPATBearerHeader(c) {
		return ""
	}
	if cookieToken, err := c.Cookie("auth_token"); err == nil && strings.TrimSpace(cookieToken) != "" {
		return strings.TrimSpace(cookieToken)
	}
	authHeader := strings.TrimSpace(c.GetHeader("Authorization"))
	if authHeader == "" {
		return ""
	}
	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
		return strings.TrimSpace(parts[1])
	}
	return ""
}
