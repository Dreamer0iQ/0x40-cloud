package handlers

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const (
	passkeyRegCookieName      = "passkey_reg_ceremony"
	passkeyLoginCookieName    = "passkey_login_ceremony"
	passkeyStepUpCookieName   = "passkey_stepup_ceremony"
	passkeyCeremonyCookiePath = "/api/auth/passkeys"
	passkeyMaxBodyBytes       = 1 << 20 // 1 MiB safety cap on WebAuthn JSON payloads
)

type PasskeyHandler struct {
	service                  *services.PasskeyService
	cookieSecureMode         string
	tokenDuration            time.Duration
	stepUpVerifier           StepUpVerifierFunc
	enrollmentStepUpVerifier StepUpVerifierFunc
}

func NewPasskeyHandler(
	service *services.PasskeyService,
	cookieSecureMode string,
	tokenDuration time.Duration,
) *PasskeyHandler {
	if tokenDuration <= 0 {
		tokenDuration = 24 * time.Hour
	}
	return &PasskeyHandler{
		service:          service,
		cookieSecureMode: cookieSecureMode,
		tokenDuration:    tokenDuration,
	}
}

// SetStepUpVerifier attaches a session-aware step-up re-authentication callback
// (e.g. authService.VerifyStepUpSessionContext) enforced before starting passkey
// enrollment or revoking/deleting an existing passkey.
func (h *PasskeyHandler) SetStepUpVerifier(verifier StepUpVerifierFunc) {
	h.stepUpVerifier = verifier
}

// SetEnrollmentStepUpVerifier attaches an enrollment-scoped step-up verifier
// used strictly by BeginRegistration so passwordless accounts with a temporary
// admin-granted unlock window can enroll a first passkey while revocation and
// all non-enrollment endpoints continue enforcing strict VerifyStepUpSessionContext.
func (h *PasskeyHandler) SetEnrollmentStepUpVerifier(verifier StepUpVerifierFunc) {
	h.enrollmentStepUpVerifier = verifier
}

func writePasskeyError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, services.ErrPasskeyDisabled):
		c.JSON(http.StatusForbidden, gin.H{"error": services.ErrPasskeyDisabled.Error()})
	case errors.Is(err, services.ErrPasskeyNotFound),
		errors.Is(err, services.ErrUserNotFound),
		errors.Is(err, services.ErrPasskeyNoCredentials):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrPasskeyAlreadyRegistered):
		c.JSON(http.StatusConflict, gin.H{"error": services.ErrPasskeyAlreadyRegistered.Error()})
	case errors.Is(err, services.ErrAccountDeactivated):
		c.JSON(http.StatusForbidden, gin.H{"error": services.ErrAccountDeactivated.Error()})
	case errors.Is(err, services.ErrPasskeyCeremonyInvalid):
		c.JSON(http.StatusUnauthorized, gin.H{"error": services.ErrPasskeyCeremonyInvalid.Error()})
	case errors.Is(err, services.ErrPasskeyVerifyFailed):
		log.Printf("passkey verification failed: %v", err)
		c.JSON(http.StatusUnauthorized, gin.H{"error": services.ErrPasskeyVerifyFailed.Error()})
	case errors.Is(err, services.ErrPasskeyCloneDetected):
		c.JSON(http.StatusUnauthorized, gin.H{"error": services.ErrPasskeyCloneDetected.Error()})
	default:
		log.Printf("passkey operation error: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "passkey operation failed"})
	}
}

// writePasskeyLoginError returns a uniform 401 response for all passkey login failures
// so attackers cannot distinguish deactivated accounts, missing credentials, clone warnings,
// or internal go-webauthn parse/verification errors (SEC-31).
func writePasskeyLoginError(c *gin.Context, err error) {
	if errors.Is(err, services.ErrPasskeyDisabled) {
		c.JSON(http.StatusForbidden, gin.H{"error": services.ErrPasskeyDisabled.Error()})
		return
	}
	if err != nil {
		log.Printf("passkey login failed: %v", err)
	}
	c.JSON(http.StatusUnauthorized, gin.H{"error": "passkey authentication failed"})
}

func requestScheme(c *gin.Context) string {
	if c == nil || c.Request == nil {
		return "http"
	}
	return utils.RequestSchemeDefault(c.Request)
}

func (h *PasskeyHandler) setCeremonyCookie(c *gin.Context, name, value string) {
	secure := utils.ShouldUseSecureCookie(c, h.cookieSecureMode)
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(name, value, 300, passkeyCeremonyCookiePath, "", secure, true)
}

func (h *PasskeyHandler) clearCeremonyCookie(c *gin.Context, name string) {
	secure := utils.ShouldUseSecureCookie(c, h.cookieSecureMode)
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(name, "", -1, passkeyCeremonyCookiePath, "", secure, true)
}

func (h *PasskeyHandler) setSessionAuthCookie(c *gin.Context, token string) {
	maxAge := int(h.tokenDuration.Seconds())
	if maxAge <= 0 {
		maxAge = 24 * 60 * 60
	}
	secure := utils.ShouldUseSecureCookie(c, h.cookieSecureMode)
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie("auth_token", token, maxAge, "/", "", secure, true)
}

// BeginRegistration starts a WebAuthn passkey registration ceremony for the logged-in user
// after enforcing step-up re-authentication (current_password + totp_code when 2FA is enabled,
// or fresh SSO session for passwordless accounts).
// POST /api/auth/passkeys/register/begin
func (h *PasskeyHandler) BeginRegistration(c *gin.Context) {
	userID, ok := getContextUserID(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}

	verifier := h.enrollmentStepUpVerifier
	if verifier == nil {
		verifier = h.stepUpVerifier
	}
	if verifier != nil {
		var req stepUpCredentialsRequest
		if err := bindOptionalStepUpJSON(c, &req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
			return
		}
		sessionID, _ := getContextSessionID(c)
		if err := verifier(c.Request.Context(), userID, sessionID, req.CurrentPassword, req.TOTPCode); err != nil {
			writeStepUpError(c, err)
			return
		}
	}

	creation, ceremonyID, err := h.service.BeginRegistration(
		c.Request.Context(),
		userID,
		c.GetHeader("Origin"),
		c.Request.Host,
		requestScheme(c),
	)
	if err != nil {
		writePasskeyError(c, err)
		return
	}

	h.setCeremonyCookie(c, passkeyRegCookieName, ceremonyID)
	c.JSON(http.StatusOK, gin.H{
		"publicKey":   creation.Response,
		"ceremony_id": ceremonyID,
	})
}

// FinishRegistration completes a WebAuthn passkey registration ceremony and persists the credential.
// POST /api/auth/passkeys/register/finish
func (h *PasskeyHandler) FinishRegistration(c *gin.Context) {
	userID, ok := getContextUserID(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}

	rawBody, err := io.ReadAll(io.LimitReader(c.Request.Body, passkeyMaxBodyBytes))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "failed to read request body"})
		return
	}

	credentialBytes, ceremonyID, name, mismatch := unpackPasskeyFinishBody(c, rawBody, passkeyRegCookieName)
	h.clearCeremonyCookie(c, passkeyRegCookieName)
	if mismatch {
		writePasskeyError(c, services.ErrPasskeyCeremonyInvalid)
		return
	}

	info, err := h.service.FinishRegistration(
		c.Request.Context(),
		userID,
		ceremonyID,
		name,
		credentialBytes,
		c.ClientIP(),
	)
	if err != nil {
		writePasskeyError(c, err)
		return
	}

	c.JSON(http.StatusCreated, info)
}

// ListPasskeys lists all passkeys registered to the authenticated user.
// GET /api/auth/passkeys
func (h *PasskeyHandler) ListPasskeys(c *gin.Context) {
	userID, ok := getContextUserID(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}

	passkeys, err := h.service.ListPasskeys(userID)
	if err != nil {
		writePasskeyError(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"passkeys": passkeys})
}

// DeletePasskey removes a registered passkey owned by the authenticated user after enforcing
// step-up re-authentication via JSON request body ({ "current_password": "...", "totp_code": "..." }).
// Handles both DELETE /api/auth/passkeys/:id and POST /api/auth/passkeys/:id/revoke.
func (h *PasskeyHandler) DeletePasskey(c *gin.Context) {
	userID, ok := getContextUserID(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}

	passkeyID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid passkey id"})
		return
	}

	verifier := h.enrollmentStepUpVerifier
	if verifier == nil {
		verifier = h.stepUpVerifier
	}
	if verifier != nil {
		var req stepUpCredentialsRequest
		if err := bindOptionalStepUpJSON(c, &req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
			return
		}
		sessionID, _ := getContextSessionID(c)
		if err := verifier(c.Request.Context(), userID, sessionID, req.CurrentPassword, req.TOTPCode); err != nil {
			writeStepUpError(c, err)
			return
		}
	}

	if err := h.service.DeletePasskey(userID, passkeyID, c.ClientIP()); err != nil {
		writePasskeyError(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "passkey deleted"})
}

// BeginLogin starts a WebAuthn passkey login ceremony (supports optional {"email":"..."}
// or empty body for discoverable/usernameless resident-key passkeys).
// POST /api/auth/passkeys/login/begin
func (h *PasskeyHandler) BeginLogin(c *gin.Context) {
	var req struct {
		Email string `json:"email"`
	}
	if err := c.ShouldBindJSON(&req); err != nil && !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}

	assertion, ceremonyID, err := h.service.BeginLogin(
		c.Request.Context(),
		req.Email,
		c.GetHeader("Origin"),
		c.Request.Host,
		requestScheme(c),
	)
	if err != nil {
		writePasskeyError(c, err)
		return
	}

	h.setCeremonyCookie(c, passkeyLoginCookieName, ceremonyID)
	c.JSON(http.StatusOK, gin.H{
		"publicKey":   assertion.Response,
		"ceremony_id": ceremonyID,
	})
}

// FinishLogin verifies a WebAuthn passkey login assertion and issues a session cookie.
// POST /api/auth/passkeys/login/finish
func (h *PasskeyHandler) FinishLogin(c *gin.Context) {
	rawBody, err := io.ReadAll(io.LimitReader(c.Request.Body, passkeyMaxBodyBytes))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "failed to read request body"})
		return
	}

	assertionBytes, ceremonyID, _, mismatch := unpackPasskeyFinishBody(c, rawBody, passkeyLoginCookieName)
	h.clearCeremonyCookie(c, passkeyLoginCookieName)
	if mismatch {
		writePasskeyLoginError(c, services.ErrPasskeyCeremonyInvalid)
		return
	}

	authResp, token, err := h.service.FinishLogin(
		c.Request.Context(),
		ceremonyID,
		assertionBytes,
		c.Request.UserAgent(),
		c.ClientIP(),
	)
	if err != nil {
		writePasskeyLoginError(c, err)
		return
	}

	h.setSessionAuthCookie(c, token)
	c.JSON(http.StatusOK, gin.H{
		"user": authResp.User,
	})
}

// BeginStepUp starts a WebAuthn UV=1 passkey ceremony to re-verify the active session.
// POST /api/auth/passkeys/step-up/begin
func (h *PasskeyHandler) BeginStepUp(c *gin.Context) {
	userID, ok := getContextUserID(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	sessionID, ok := getContextSessionID(c)
	if !ok || sessionID == uuid.Nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "interactive session required"})
		return
	}

	assertion, ceremonyID, err := h.service.BeginStepUp(
		c.Request.Context(),
		userID,
		c.GetHeader("Origin"),
		c.Request.Host,
		requestScheme(c),
	)
	if err != nil {
		writePasskeyError(c, err)
		return
	}

	h.setCeremonyCookie(c, passkeyStepUpCookieName, ceremonyID)
	c.JSON(http.StatusOK, gin.H{
		"publicKey":   assertion.Response,
		"ceremony_id": ceremonyID,
	})
}

// FinishStepUp completes the WebAuthn UV=1 ceremony and marks the active session step-up verified.
// POST /api/auth/passkeys/step-up/finish
func (h *PasskeyHandler) FinishStepUp(c *gin.Context) {
	userID, ok := getContextUserID(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	sessionID, ok := getContextSessionID(c)
	if !ok || sessionID == uuid.Nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "interactive session required"})
		return
	}

	rawBody, err := io.ReadAll(io.LimitReader(c.Request.Body, passkeyMaxBodyBytes))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "failed to read request body"})
		return
	}

	assertionBytes, ceremonyID, _, mismatch := unpackPasskeyFinishBody(c, rawBody, passkeyStepUpCookieName)
	h.clearCeremonyCookie(c, passkeyStepUpCookieName)
	if mismatch {
		writePasskeyError(c, services.ErrPasskeyCeremonyInvalid)
		return
	}

	verifiedAt, err := h.service.FinishStepUp(
		c.Request.Context(),
		userID,
		sessionID,
		ceremonyID,
		assertionBytes,
		c.ClientIP(),
	)
	if err != nil {
		if errors.Is(err, services.ErrStepUpReauthRequired) {
			writeStepUpError(c, err)
			return
		}
		writePasskeyError(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message":     "step-up verification completed",
		"verified_at": verifiedAt,
	})
}

// unpackPasskeyFinishBody accepts either a wrapped envelope
// (`{"ceremony_id":"...","name":"...","credential":{...}}`) or a raw WebAuthn
// PublicKeyCredential JSON object.
// SEC-64: The HttpOnly ceremony cookie is REQUIRED; any explicitly supplied ceremony_id
// (body or X-WebAuthn-Ceremony-ID header) must match the cookie in constant time, and
// URL query-string ceremony_id parameters are never accepted.
func unpackPasskeyFinishBody(c *gin.Context, rawBody []byte, cookieName string) (credJSON []byte, ceremonyID string, name string, cookieMismatch bool) {
	cookieVal, err := c.Cookie(cookieName)
	cookieVal = strings.TrimSpace(cookieVal)
	if err != nil || cookieVal == "" {
		return nil, "", "", true
	}

	credJSON = rawBody

	var envelope struct {
		CeremonyID string          `json:"ceremony_id"`
		Name       string          `json:"name"`
		Credential json.RawMessage `json:"credential"`
	}
	if err := json.Unmarshal(rawBody, &envelope); err == nil {
		if len(envelope.Credential) > 0 && string(envelope.Credential) != "null" {
			credJSON = envelope.Credential
		}
		ceremonyID = strings.TrimSpace(envelope.CeremonyID)
		name = strings.TrimSpace(envelope.Name)
	}

	if ceremonyID == "" {
		ceremonyID = strings.TrimSpace(c.GetHeader("X-WebAuthn-Ceremony-ID"))
	}

	if ceremonyID != "" && subtle.ConstantTimeCompare([]byte(ceremonyID), []byte(cookieVal)) != 1 {
		return nil, "", "", true
	}
	ceremonyID = cookieVal

	if name == "" {
		name = strings.TrimSpace(c.GetHeader("X-Passkey-Name"))
	}
	if name == "" {
		name = strings.TrimSpace(c.Query("name"))
	}
	return credJSON, ceremonyID, name, false
}
