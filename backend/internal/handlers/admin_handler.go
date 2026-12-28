package handlers

import (
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/gin-gonic/gin"
)

type AdminHandler struct {
	adminService        *services.AdminService
	notificationService *services.NotificationService
	stepUpVerifier      StepUpVerifierFunc
}

func NewAdminHandler(adminService *services.AdminService) *AdminHandler {
	return &AdminHandler{
		adminService: adminService,
	}
}

// SetNotificationService attaches an optional NotificationService for admin test alerts.
func (h *AdminHandler) SetNotificationService(ns *services.NotificationService) {
	h.notificationService = ns
}

// SetStepUpVerifier attaches a session-aware step-up re-authentication callback
// (e.g. authService.VerifyStepUpSessionContext) enforced before high-privilege
// administrative mutations (UpdateUser, DeleteUser, UpdateSettings).
func (h *AdminHandler) SetStepUpVerifier(verifier StepUpVerifierFunc) {
	h.stepUpVerifier = verifier
}

func (h *AdminHandler) GetStats(c *gin.Context) {
	stats, err := h.adminService.GetSystemStats(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load system statistics"})
		return
	}

	c.JSON(http.StatusOK, stats)
}

func (h *AdminHandler) ListUsers(c *gin.Context) {
	users, err := h.adminService.ListUsers()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list users"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"users": users})
}

func (h *AdminHandler) UpdateUser(c *gin.Context) {
	adminID, ok := getContextUserID(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}

	targetID64, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil || targetID64 == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid user id"})
		return
	}

	var req struct {
		services.AdminUpdateUserRequest
		CurrentPassword string `json:"current_password"`
		TOTPCode        string `json:"totp_code"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}

	if h.stepUpVerifier != nil {
		sessionID, _ := getContextSessionID(c)
		if err := h.stepUpVerifier(c.Request.Context(), adminID, sessionID, req.CurrentPassword, req.TOTPCode); err != nil {
			writeStepUpError(c, err)
			return
		}
	}

	updated, err := h.adminService.UpdateUser(c.Request.Context(), adminID, uint(targetID64), &req.AdminUpdateUserRequest)
	if err != nil {
		switch {
		case errors.Is(err, services.ErrUserNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		case errors.Is(err, services.ErrInvalidInput),
			errors.Is(err, services.ErrCannotDemoteLastAdmin),
			errors.Is(err, services.ErrCannotDeactivateSelf):
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update user"})
		}
		return
	}

	c.JSON(http.StatusOK, updated)
}

func (h *AdminHandler) DeleteUser(c *gin.Context) {
	adminID, ok := getContextUserID(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}

	targetID64, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil || targetID64 == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid user id"})
		return
	}

	if h.stepUpVerifier != nil {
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

	if err := h.adminService.DeleteUser(c.Request.Context(), adminID, uint(targetID64)); err != nil {
		switch {
		case errors.Is(err, services.ErrUserNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		case errors.Is(err, services.ErrCannotDeleteSelf),
			errors.Is(err, services.ErrCannotDeleteLastAdmin):
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to delete user"})
		}
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "user deleted successfully"})
}

func (h *AdminHandler) GetSettings(c *gin.Context) {
	settings, err := h.adminService.GetSettings()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load system settings"})
		return
	}

	c.JSON(http.StatusOK, settings)
}

func (h *AdminHandler) UpdateSettings(c *gin.Context) {
	var req struct {
		models.UpdateSystemSettingsRequest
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

	settings, err := h.adminService.UpdateSettingsWithContext(c.Request.Context(), &req.UpdateSystemSettingsRequest)
	if err != nil {
		if errors.Is(err, services.ErrSSRFBlocked) {
			c.JSON(http.StatusBadRequest, gin.H{"error": services.ErrSSRFBlocked.Error()})
			return
		}
		if errors.Is(err, services.ErrInvalidInput) {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		log.Printf("admin settings update failed: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update system settings"})
		return
	}

	c.JSON(http.StatusOK, settings)
}

// GetPublicBranding serves safe public instance branding metadata (GET /api/public/branding).
func (h *AdminHandler) GetPublicBranding(c *gin.Context) {
	c.JSON(http.StatusOK, h.adminService.GetPublicBranding())
}

// SendTestNotification dispatches a synchronous test alert across configured notification channels
// (POST /api/admin/notifications/test).
func (h *AdminHandler) SendTestNotification(c *gin.Context) {
	if h.notificationService == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "notification service is not configured"})
		return
	}

	if err := h.notificationService.SendTest(c.Request.Context()); err != nil {
		if errors.Is(err, services.ErrSSRFBlocked) {
			c.JSON(http.StatusBadRequest, gin.H{"error": services.ErrSSRFBlocked.Error()})
			return
		}
		if errors.Is(err, services.ErrInvalidInput) {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		log.Printf("admin test notification delivery failed: %v", err)
		c.JSON(http.StatusBadGateway, gin.H{"error": "failed to deliver test notification"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "test notification sent"})
}

func (h *AdminHandler) ListUserPublicLinks(c *gin.Context) {
	targetID64, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil || targetID64 == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid user id"})
		return
	}

	links, err := h.adminService.ListUserPublicLinks(c.Request.Context(), uint(targetID64))
	if err != nil {
		if errors.Is(err, services.ErrUserNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load user public links"})
		return
	}

	c.JSON(http.StatusOK, links)
}

func (h *AdminHandler) RevokeUserShare(c *gin.Context) {
	adminID, ok := getContextUserID(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	targetID64, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil || targetID64 == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid user id"})
		return
	}
	shareID64, err := strconv.ParseUint(c.Param("shareId"), 10, 64)
	if err != nil || shareID64 == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid share id"})
		return
	}

	if h.stepUpVerifier != nil {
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

	if err := h.adminService.RevokeUserShare(c.Request.Context(), adminID, uint(targetID64), uint(shareID64)); err != nil {
		if errors.Is(err, services.ErrUserNotFound) || errors.Is(err, services.ErrShareNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to revoke user share"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "share revoked"})
}

func (h *AdminHandler) RevokeUserDropBox(c *gin.Context) {
	adminID, ok := getContextUserID(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	targetID64, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil || targetID64 == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid user id"})
		return
	}
	boxID64, err := strconv.ParseUint(c.Param("dropBoxId"), 10, 64)
	if err != nil || boxID64 == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid drop-box id"})
		return
	}

	if h.stepUpVerifier != nil {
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

	if err := h.adminService.RevokeUserDropBox(c.Request.Context(), adminID, uint(targetID64), uint(boxID64)); err != nil {
		if errors.Is(err, services.ErrUserNotFound) || errors.Is(err, services.ErrDropBoxNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to revoke user drop-box"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "drop-box revoked"})
}

func (h *AdminHandler) RevokeAllUserPublicLinks(c *gin.Context) {
	adminID, ok := getContextUserID(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	targetID64, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil || targetID64 == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid user id"})
		return
	}

	if h.stepUpVerifier != nil {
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

	sharesRevoked, boxesRevoked, err := h.adminService.RevokeAllUserPublicLinks(c.Request.Context(), adminID, uint(targetID64))
	if err != nil {
		if errors.Is(err, services.ErrUserNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to revoke user public links"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message":            "user public links revoked",
		"shares_revoked":     sharesRevoked,
		"drop_boxes_revoked": boxesRevoked,
	})
}

// GrantStepUpUnlock temporarily grants a 15m (default, max 60m) step-up unlock window
// for an active user (POST /api/admin/users/:id/grant-step-up).
func (h *AdminHandler) GrantStepUpUnlock(c *gin.Context) {
	adminID, ok := getContextUserID(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	targetID64, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil || targetID64 == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid user id"})
		return
	}

	var req struct {
		DurationMinutes int    `json:"duration_minutes"`
		CurrentPassword string `json:"current_password"`
		TOTPCode        string `json:"totp_code"`
	}
	if c.Request.Body != nil {
		if err := c.ShouldBindJSON(&req); err != nil && !errors.Is(err, io.EOF) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
			return
		}
	}

	if h.stepUpVerifier != nil {
		sessionID, _ := getContextSessionID(c)
		if err := h.stepUpVerifier(c.Request.Context(), adminID, sessionID, req.CurrentPassword, req.TOTPCode); err != nil {
			writeStepUpError(c, err)
			return
		}
	}

	duration := 15 * time.Minute
	if req.DurationMinutes > 0 {
		duration = time.Duration(req.DurationMinutes) * time.Minute
	}

	unlockUntil, err := h.adminService.GrantStepUpUnlock(c.Request.Context(), adminID, uint(targetID64), duration)
	if err != nil {
		switch {
		case errors.Is(err, services.ErrUserNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		case errors.Is(err, services.ErrCannotUnlockSelf),
			errors.Is(err, services.ErrInvalidInput):
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		case errors.Is(err, services.ErrAccountDeactivated):
			c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
		default:
			log.Printf("grant step-up unlock failed for user %d: %v", targetID64, err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to grant step-up unlock"})
		}
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message":              "temporary step-up unlock granted",
		"step_up_unlock_until": unlockUntil,
	})
}
