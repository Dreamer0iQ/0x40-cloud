package handlers

import (
	"context"
	"errors"
	"net/http"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

type TokenHandler struct {
	tokenService   *services.TokenService
	stepUpVerifier func(ctx context.Context, userID uint, currentPassword, totpCode string) error
}

func NewTokenHandler(tokenService *services.TokenService) *TokenHandler {
	return &TokenHandler{
		tokenService: tokenService,
	}
}

// SetStepUpVerifier attaches a step-up re-authentication callback (e.g. authService.VerifyStepUpContext)
// enforced before minting Personal Access Tokens.
func (h *TokenHandler) SetStepUpVerifier(verifier func(ctx context.Context, userID uint, currentPassword, totpCode string) error) {
	h.stepUpVerifier = verifier
}

// CreateToken handles POST /api/auth/tokens (session-only, step-up protected).
func (h *TokenHandler) CreateToken(c *gin.Context) {
	userID, ok := getContextUserID(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}

	var req struct {
		models.CreateAPITokenRequest
		CurrentPassword string `json:"current_password"`
		TOTPCode        string `json:"totp_code"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}

	if h.stepUpVerifier != nil {
		if err := h.stepUpVerifier(c.Request.Context(), userID, req.CurrentPassword, req.TOTPCode); err != nil {
			writeStepUpError(c, err)
			return
		}
	}

	token, rawToken, err := h.tokenService.CreateTokenWithContext(c.Request.Context(), userID, req.CreateAPITokenRequest)
	if err != nil {
		if errors.Is(err, services.ErrInvalidInput) {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create token"})
		return
	}

	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusCreated, gin.H{
		"token":     token,
		"raw_token": rawToken,
	})
}

// ListTokens handles GET /api/auth/tokens (session-only).
func (h *TokenHandler) ListTokens(c *gin.Context) {
	userID, ok := getContextUserID(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}

	tokens, err := h.tokenService.ListTokens(userID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list tokens"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"tokens": tokens,
	})
}

// RevokeToken handles DELETE /api/auth/tokens/:id (session-only).
func (h *TokenHandler) RevokeToken(c *gin.Context) {
	userID, ok := getContextUserID(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}

	tokenID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid token id"})
		return
	}

	if err := h.tokenService.RevokeTokenWithContext(c.Request.Context(), userID, tokenID); err != nil {
		if errors.Is(err, services.ErrAPITokenNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to revoke token"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "token revoked"})
}
