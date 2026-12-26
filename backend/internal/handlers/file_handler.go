package handlers

import (
	"context"
	"errors"
	"log"
	"net/http"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

type FileHandler struct {
	fileService     *services.FileService
	activityService *services.ActivityService
}

func NewFileHandler(fileService *services.FileService, activityService *services.ActivityService) *FileHandler {
	return &FileHandler{
		fileService:     fileService,
		activityService: activityService,
	}
}

func extractUserID(c *gin.Context) (uint, bool) {
	userIDRaw, exists := c.Get("user_id")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return 0, false
	}
	userID, ok := userIDRaw.(uint)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return 0, false
	}
	return userID, true
}

func auditContext(c *gin.Context, userID uint) context.Context {
	username := ""
	if raw, exists := c.Get("username"); exists {
		if u, ok := raw.(string); ok {
			username = u
		}
	}
	return services.WithAuditActor(c.Request.Context(), services.AuditActor{
		UserID:   userID,
		Username: username,
		IP:       c.ClientIP(),
	})
}

func parseUUIDList(raw []string) ([]uuid.UUID, error) {
	ids := make([]uuid.UUID, 0, len(raw))
	for _, s := range raw {
		id, err := uuid.Parse(s)
		if err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, nil
}

func writeFileServiceError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, services.ErrInvalidInput):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrAccessDenied):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrFileNotFound),
		errors.Is(err, services.ErrFolderNotFound),
		errors.Is(err, services.ErrThumbnailNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrFolderExists),
		errors.Is(err, services.ErrPathConflict):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrPreconditionFailed):
		c.JSON(http.StatusPreconditionFailed, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrFileTooLarge),
		errors.Is(err, services.ErrQuotaExceeded):
		c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrQuotaBusy):
		c.Header("Retry-After", "1")
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
	default:
		// SEC-68: Log internal error server-side and never leak raw details to clients.
		log.Printf("Internal file service error (%s %s): %v", c.Request.Method, c.FullPath(), err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"})
	}
}
