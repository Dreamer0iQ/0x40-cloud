package handlers

import (
	"errors"
	"log"
	"net/http"
	"strconv"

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
