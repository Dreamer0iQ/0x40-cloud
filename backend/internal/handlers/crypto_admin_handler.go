package handlers

import (
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/gin-gonic/gin"
)

type CryptoAdminHandler struct {
	cryptoService  *services.CryptoService
	janitorService *services.JanitorService
	stepUpVerifier StepUpVerifierFunc
}

func NewCryptoAdminHandler(cryptoService *services.CryptoService, janitorService *services.JanitorService) *CryptoAdminHandler {
	return &CryptoAdminHandler{
		cryptoService:  cryptoService,
		janitorService: janitorService,
	}
}

// cryptoAuditContext attaches the authenticated admin's user ID, username, and client IP
// via services.WithAuditActor so cryptographic control-plane and janitor audit logs record
// the real admin actor_id instead of 0, while preserving any caller-supplied actor context
// when Gin user_id is unset (e.g., direct handler unit tests).
func cryptoAuditContext(c *gin.Context) context.Context {
	if adminID, ok := getContextUserID(c); ok && adminID > 0 {
		return auditContext(c, adminID)
	}
	return c.Request.Context()
}

// SetStepUpVerifier attaches a session-aware step-up re-authentication callback
// (e.g. authService.VerifyStepUpSessionContext) enforced before cryptographic
// control-plane mutations (RotateKEK, SetPQRecoveryPublicKey, SyncManifest) and
// live destructive storage janitor runs (dry_run: false).
func (h *CryptoAdminHandler) SetStepUpVerifier(verifier StepUpVerifierFunc) {
	h.stepUpVerifier = verifier
}

// GetCryptoStatus handles GET /api/admin/crypto/status.
func (h *CryptoAdminHandler) GetCryptoStatus(c *gin.Context) {
	if h.cryptoService == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "crypto service unavailable"})
		return
	}

	status, err := h.cryptoService.GetCryptoStatus(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load cryptographic status"})
		return
	}

	c.JSON(http.StatusOK, status)
}

// RotateKEK handles POST /api/admin/crypto/rotate-kek.
func (h *CryptoAdminHandler) RotateKEK(c *gin.Context) {
	if h.cryptoService == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "crypto service unavailable"})
		return
	}

	if h.stepUpVerifier != nil {
		adminID, ok := getContextUserID(c)
		if !ok {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}
		var req stepUpCredentialsRequest
		if err := bindOptionalStepUpJSON(c, &req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
			return
		}
		sessionID, _ := getContextSessionID(c)
		if err := h.stepUpVerifier(c.Request.Context(), adminID, sessionID, req.CurrentPassword, req.TOTPCode); err != nil {
			writeStepUpError(c, err)
			return
		}
	}

	res, err := h.cryptoService.RotateActiveKEK(cryptoAuditContext(c))
	if err != nil {
		if errors.Is(err, services.ErrKeyRingNotInitialized) {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to rotate encryption key"})
		return
	}

	c.JSON(http.StatusOK, res)
}

// GeneratePQRecoveryKey handles legacy POST /api/admin/crypto/pq-recovery/generate.
// SEC-28: Server-side private recovery key generation is disabled; operators must generate
// hybrid PQ keypairs offline and register only the public key via PUT /api/admin/crypto/pq-recovery/public-key.
func (h *CryptoAdminHandler) GeneratePQRecoveryKey(c *gin.Context) {
	c.JSON(http.StatusGone, gin.H{
		"error": "server-side post-quantum recovery key generation has been removed; generate a keypair offline and upload only the public key",
	})
}

// SetPQRecoveryPublicKey handles PUT /api/admin/crypto/pq-recovery/public-key.
func (h *CryptoAdminHandler) SetPQRecoveryPublicKey(c *gin.Context) {
	if h.cryptoService == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "crypto service unavailable"})
		return
	}

	var req struct {
		PublicKey       string `json:"public_key"`
		CurrentPassword string `json:"current_password"`
		TOTPCode        string `json:"totp_code"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}

	if h.stepUpVerifier != nil {
		adminID, ok := getContextUserID(c)
		if !ok {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}
		sessionID, _ := getContextSessionID(c)
		if err := h.stepUpVerifier(c.Request.Context(), adminID, sessionID, req.CurrentPassword, req.TOTPCode); err != nil {
			writeStepUpError(c, err)
			return
		}
	}

	status, err := h.cryptoService.SetPQRecoveryPublicKeyWithContext(cryptoAuditContext(c), req.PublicKey)
	if err != nil {
		if errors.Is(err, services.ErrInvalidInput) {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update post-quantum recovery public key"})
		return
	}

	c.JSON(http.StatusOK, status)
}

// SyncManifest handles POST /api/admin/crypto/manifest/sync.
func (h *CryptoAdminHandler) SyncManifest(c *gin.Context) {
	if h.cryptoService == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "crypto service unavailable"})
		return
	}

	if h.stepUpVerifier != nil {
		adminID, ok := getContextUserID(c)
		if !ok {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}
		var req stepUpCredentialsRequest
		if err := bindOptionalStepUpJSON(c, &req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
			return
		}
		sessionID, _ := getContextSessionID(c)
		if err := h.stepUpVerifier(c.Request.Context(), adminID, sessionID, req.CurrentPassword, req.TOTPCode); err != nil {
			writeStepUpError(c, err)
			return
		}
	}

	res, err := h.cryptoService.SyncManifest(cryptoAuditContext(c))
	if err != nil {
		switch {
		case errors.Is(err, services.ErrPQRecoveryNotConfigured),
			errors.Is(err, services.ErrInvalidInput):
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		case errors.Is(err, services.ErrManifestSyncInProgress):
			c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		case errors.Is(err, services.ErrKeyRingNotInitialized),
			errors.Is(err, services.ErrManifestSyncUnavailable):
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to sync encrypted manifest"})
		}
		return
	}

	c.JSON(http.StatusOK, res)
}

// RunJanitor handles POST /api/admin/maintenance/janitor.
func (h *CryptoAdminHandler) RunJanitor(c *gin.Context) {
	if h.janitorService == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "janitor service unavailable"})
		return
	}

	var req struct {
		DryRun          bool   `json:"dry_run"`
		CurrentPassword string `json:"current_password"`
		TOTPCode        string `json:"totp_code"`
	}
	if c.Request.Body != nil && c.Request.ContentLength != 0 {
		if err := c.ShouldBindJSON(&req); err != nil && !errors.Is(err, io.EOF) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
			return
		}
	}

	if !req.DryRun && h.stepUpVerifier != nil {
		adminID, ok := getContextUserID(c)
		if !ok {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}
		sessionID, _ := getContextSessionID(c)
		if err := h.stepUpVerifier(c.Request.Context(), adminID, sessionID, req.CurrentPassword, req.TOTPCode); err != nil {
			writeStepUpError(c, err)
			return
		}
	}

	report, err := h.janitorService.Run(cryptoAuditContext(c), req.DryRun)
	if err != nil {
		switch {
		case errors.Is(err, services.ErrJanitorAlreadyRunning):
			c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		case errors.Is(err, services.ErrJanitorLeaseLost):
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to run storage janitor"})
		}
		return
	}

	c.JSON(http.StatusOK, report)
}
