package handlers

import (
	"errors"
	"net/http"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/gin-gonic/gin"
)

const dropBoxMultipartOverheadBytes int64 = 2 * 1024 * 1024 // 2 MiB for form metadata & boundaries

type DropBoxHandler struct {
	service          *services.DropBoxService
	cookieSecureMode string
}

func NewDropBoxHandler(service *services.DropBoxService, cookieSecureMode string) *DropBoxHandler {
	return &DropBoxHandler{
		service:          service,
		cookieSecureMode: cookieSecureMode,
	}
}

func dropBoxAccessCookieName(token string) string {
	return "dropbox_access_" + token
}

func (h *DropBoxHandler) isDropBoxUnlocked(c *gin.Context, token string) bool {
	cookieVal, err := c.Cookie(dropBoxAccessCookieName(token))
	if err != nil || cookieVal == "" {
		return false
	}
	return h.service.VerifyDropBoxAccess(token, cookieVal)
}

func writeDropBoxError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, services.ErrDropBoxNotFound),
		errors.Is(err, services.ErrFileNotFound),
		errors.Is(err, services.ErrFolderNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrDropBoxInactive),
		errors.Is(err, services.ErrDropBoxExpired),
		errors.Is(err, services.ErrDropBoxLimitReached):
		c.JSON(http.StatusGone, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrDropBoxLocked):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error(), "locked": true})
	case errors.Is(err, services.ErrAccessDenied):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrDropBoxInvalidPassword):
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrFileTooLarge),
		errors.Is(err, services.ErrQuotaExceeded):
		c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrInvalidInput):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
	}
}

// CreateDropBox creates a new encrypted write-only drop-box for the authenticated user.
func (h *DropBoxHandler) CreateDropBox(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	var req models.CreateDropBoxRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "title and folder_path are required"})
		return
	}

	box, err := h.service.CreateDropBox(userID, req)
	if err != nil {
		writeDropBoxError(c, err)
		return
	}

	c.JSON(http.StatusCreated, box)
}

// ListDropBoxes returns all drop-boxes owned by the authenticated user.
func (h *DropBoxHandler) ListDropBoxes(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	boxes, err := h.service.ListUserDropBoxes(userID)
	if err != nil {
		writeDropBoxError(c, err)
		return
	}

	c.JSON(http.StatusOK, boxes)
}

// ToggleDropBox pauses or resumes a drop-box owned by the authenticated user.
func (h *DropBoxHandler) ToggleDropBox(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	token := c.Param("token")
	box, err := h.service.ToggleDropBox(userID, token)
	if err != nil {
		writeDropBoxError(c, err)
		return
	}

	c.JSON(http.StatusOK, box)
}

// DeleteDropBox permanently deletes a drop-box link owned by the authenticated user.
func (h *DropBoxHandler) DeleteDropBox(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	token := c.Param("token")
	if err := h.service.DeleteDropBox(userID, token); err != nil {
		writeDropBoxError(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "drop-box deleted"})
}

// GetPublicDropBox returns safe public metadata for an active drop-box without leaking
// owner details, password hashes, or destination folder paths.
func (h *DropBoxHandler) GetPublicDropBox(c *gin.Context) {
	token := c.Param("token")
	unlocked := h.isDropBoxUnlocked(c, token)

	info, err := h.service.GetPublicDropBoxInfo(token, unlocked)
	if err != nil {
		writeDropBoxError(c, err)
		return
	}

	c.JSON(http.StatusOK, info)
}

// UnlockDropBox validates a drop-box password and sets a signed httpOnly dropbox_access_<token> cookie.
func (h *DropBoxHandler) UnlockDropBox(c *gin.Context) {
	token := c.Param("token")

	var req struct {
		Password string `json:"password" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "password is required"})
		return
	}

	if err := h.service.VerifyDropBoxPassword(token, req.Password); err != nil {
		writeDropBoxError(c, err)
		return
	}

	signedVal := h.service.SignDropBoxAccess(token)
	secure := utils.ShouldUseSecureCookie(c, h.cookieSecureMode)

	http.SetCookie(c.Writer, &http.Cookie{
		Name:     dropBoxAccessCookieName(token),
		Value:    signedVal,
		Path:     "/",
		MaxAge:   86400,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})

	c.JSON(http.StatusOK, gin.H{"unlocked": true})
}

// UploadToDropBox accepts a write-only anonymous multipart upload into an active drop-box,
// encrypting on-the-fly directly into the owner's configured folder.
func (h *DropBoxHandler) UploadToDropBox(c *gin.Context) {
	token := c.Param("token")
	unlocked := h.isDropBoxUnlocked(c, token)

	// Enforce active/unlocked status and cap multipart body size BEFORE reading the stream.
	box, err := h.service.PreflightUpload(token, unlocked)
	if err != nil {
		writeDropBoxError(c, err)
		return
	}

	if box.MaxFileSize > 0 {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, box.MaxFileSize+dropBoxMultipartOverheadBytes)
	}

	fileHeader, err := c.FormFile("file")
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": services.ErrFileTooLarge.Error()})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "no file provided"})
		return
	}

	senderName := c.PostForm("sender_name")

	receipt, err := h.service.UploadToDropBox(c.Request.Context(), token, unlocked, fileHeader, senderName)
	if err != nil {
		writeDropBoxError(c, err)
		return
	}

	c.JSON(http.StatusCreated, receipt)
}
