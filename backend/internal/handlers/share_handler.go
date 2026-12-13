package handlers

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

type ShareHandler struct {
	service          *services.ShareService
	cookieSecureMode string
}

func NewShareHandler(service *services.ShareService, cookieSecureMode string) *ShareHandler {
	return &ShareHandler{
		service:          service,
		cookieSecureMode: cookieSecureMode,
	}
}

func shareAccessCookieName(token string) string {
	return "share_access_" + token
}

func (h *ShareHandler) isShareUnlocked(c *gin.Context, token string) bool {
	cookieVal, err := c.Cookie(shareAccessCookieName(token))
	if err != nil || cookieVal == "" {
		return false
	}
	return h.service.VerifyShareAccess(token, cookieVal)
}

func writeShareError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, services.ErrShareNotFound),
		errors.Is(err, services.ErrFileNotFound),
		errors.Is(err, services.ErrFolderNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrShareExpired),
		errors.Is(err, services.ErrShareLimitReached):
		c.JSON(http.StatusGone, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrShareLocked):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error(), "locked": true})
	case errors.Is(err, services.ErrSharePreviewDisabled),
		errors.Is(err, services.ErrAccessDenied):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrShareInvalidPassword):
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrInvalidInput):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
	}
}

func parseOptionalFileIDQuery(c *gin.Context) (*uuid.UUID, bool) {
	raw := c.Query("file_id")
	if raw == "" {
		return nil, true
	}
	parsed, err := uuid.Parse(raw)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid file_id"})
		return nil, false
	}
	return &parsed, true
}

// CreateShare creates a public share link for a single file (or folder marker by ID).
func (h *ShareHandler) CreateShare(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	fileID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid file ID"})
		return
	}

	var req models.CreateShareRequest
	if err := c.ShouldBindJSON(&req); err != nil && !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	share, err := h.service.CreateShare(userID, fileID, req)
	if err != nil {
		writeShareError(c, err)
		return
	}

	c.JSON(http.StatusCreated, share)
}

// CreateFolderShare creates a public share link for a virtual folder.
func (h *ShareHandler) CreateFolderShare(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	var req models.CreateFolderShareRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "path is required"})
		return
	}

	share, err := h.service.CreateFolderShare(userID, req)
	if err != nil {
		writeShareError(c, err)
		return
	}

	c.JSON(http.StatusCreated, share)
}

// ListShares returns all share links created by the authenticated user.
func (h *ShareHandler) ListShares(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	shares, err := h.service.ListUserShares(userID)
	if err != nil {
		writeShareError(c, err)
		return
	}

	c.JSON(http.StatusOK, shares)
}

// RevokeShare deletes a share link owned by the authenticated user.
func (h *ShareHandler) RevokeShare(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	token := c.Param("token")
	if err := h.service.RevokeShare(userID, token); err != nil {
		writeShareError(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "share revoked"})
}

// GetSharedFile returns safe public share metadata without leaking internal keys or emails.
func (h *ShareHandler) GetSharedFile(c *gin.Context) {
	token := c.Param("token")
	unlocked := h.isShareUnlocked(c, token)

	info, err := h.service.GetPublicShareInfo(token, unlocked)
	if err != nil {
		writeShareError(c, err)
		return
	}

	c.JSON(http.StatusOK, info)
}

// UnlockShare validates a share password and sets a signed httpOnly share_access_<token> cookie.
func (h *ShareHandler) UnlockShare(c *gin.Context) {
	token := c.Param("token")

	var req struct {
		Password string `json:"password" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "password is required"})
		return
	}

	if err := h.service.VerifySharePassword(token, req.Password); err != nil {
		writeShareError(c, err)
		return
	}

	signedVal := h.service.SignShareAccess(token)
	secure := utils.ShouldUseSecureCookie(c, h.cookieSecureMode)

	http.SetCookie(c.Writer, &http.Cookie{
		Name:     shareAccessCookieName(token),
		Value:    signedVal,
		Path:     "/",
		MaxAge:   86400,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})

	c.JSON(http.StatusOK, gin.H{"unlocked": true})
}

// PreviewSharedFile streams an inline preview (with HTTP Range 206 support) for a shared file
// or a specific ?file_id= inside a shared folder, enforcing password unlock and allow_preview.
func (h *ShareHandler) PreviewSharedFile(c *gin.Context) {
	token := c.Param("token")
	fileID, ok := parseOptionalFileIDQuery(c)
	if !ok {
		return
	}
	unlocked := h.isShareUnlocked(c, token)

	target, err := h.service.ResolvePublicShareTarget(token, fileID, unlocked, false)
	if err != nil {
		writeShareError(c, err)
		return
	}

	byteRange, hasRange, rangeErr := utils.ParseRangeHeader(c.GetHeader("Range"), target.File.Size)
	if rangeErr != nil {
		c.Header("Content-Range", fmt.Sprintf("bytes */%d", target.File.Size))
		c.AbortWithStatus(http.StatusRequestedRangeNotSatisfiable)
		return
	}

	mimeType := target.File.MimeType
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}

	c.Header("Content-Type", mimeType)
	c.Header("Content-Disposition", utils.FormatContentDisposition(true, target.File.OriginalName))
	c.Header("Accept-Ranges", "bytes")
	c.Header("X-Content-Type-Options", "nosniff")
	if mimeType == "image/svg+xml" {
		c.Header("Content-Security-Policy", "default-src 'none'; sandbox")
	}

	if hasRange && byteRange != nil {
		contentLen := byteRange.End - byteRange.Start + 1
		c.Header("Content-Range", fmt.Sprintf("bytes %d-%d/%d", byteRange.Start, byteRange.End, target.File.Size))
		c.Header("Content-Length", strconv.FormatInt(contentLen, 10))
		c.Status(http.StatusPartialContent)
	} else {
		c.Header("Content-Length", strconv.FormatInt(target.File.Size, 10))
		c.Status(http.StatusOK)
	}

	if err := h.service.StreamTarget(c.Request.Context(), target, byteRange, c.Writer); err != nil {
		log.Printf("Warning: preview shared file %s failed: %v", token, err)
	}
}

// DownloadSharedFile atomically increments the share download counter and streams either
// a single file (with HTTP Range support), a specific ?file_id= inside a shared folder,
// or the entire shared folder recursively as a ZIP archive.
func (h *ShareHandler) DownloadSharedFile(c *gin.Context) {
	token := c.Param("token")
	fileID, ok := parseOptionalFileIDQuery(c)
	if !ok {
		return
	}
	unlocked := h.isShareUnlocked(c, token)

	target, err := h.service.ResolvePublicShareTarget(token, fileID, unlocked, true)
	if err != nil {
		writeShareError(c, err)
		return
	}

	var byteRange *utils.ByteRange
	var hasRange bool
	if !target.IsZip {
		var rangeErr error
		byteRange, hasRange, rangeErr = utils.ParseRangeHeader(c.GetHeader("Range"), target.File.Size)
		if rangeErr != nil {
			c.Header("Content-Range", fmt.Sprintf("bytes */%d", target.File.Size))
			c.AbortWithStatus(http.StatusRequestedRangeNotSatisfiable)
			return
		}
	}

	// Atomically enforce limit & expiration BEFORE sending headers/bytes.
	if err := h.service.ConsumeDownloadSlot(token); err != nil {
		writeShareError(c, err)
		return
	}

	if target.Share != nil && target.Share.BurnAfterRead {
		// Clear any share unlock cookie before response headers are committed.
		secure := utils.ShouldUseSecureCookie(c, h.cookieSecureMode)
		http.SetCookie(c.Writer, &http.Cookie{
			Name:     shareAccessCookieName(token),
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			Expires:  time.Unix(0, 0),
			HttpOnly: true,
			Secure:   secure,
			SameSite: http.SameSiteLaxMode,
		})
		// Permanently delete the share record immediately after streaming finishes.
		defer func() {
			if burnErr := h.service.BurnIfRequired(token); burnErr != nil {
				log.Printf("Warning: failed to burn share %s after download: %v", token, burnErr)
			}
		}()
	}

	if target.IsZip {
		zipName := "folder.zip"
		if target.FolderName != "" {
			zipName = target.FolderName + ".zip"
		}
		c.Header("Content-Type", "application/zip")
		c.Header("Content-Disposition", utils.FormatContentDisposition(false, zipName))
		c.Header("X-Content-Type-Options", "nosniff")
		c.Status(http.StatusOK)

		if err := h.service.StreamTarget(c.Request.Context(), target, nil, c.Writer); err != nil {
			log.Printf("Warning: download shared folder zip %s failed: %v", token, err)
		}
		return
	}

	mimeType := target.File.MimeType
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}

	c.Header("Content-Type", mimeType)
	c.Header("Content-Disposition", utils.FormatContentDisposition(false, target.File.OriginalName))
	if target.Share != nil && target.Share.BurnAfterRead {
		c.Header("Accept-Ranges", "none")
	} else {
		c.Header("Accept-Ranges", "bytes")
	}
	c.Header("X-Content-Type-Options", "nosniff")

	if hasRange && byteRange != nil {
		contentLen := byteRange.End - byteRange.Start + 1
		c.Header("Content-Range", fmt.Sprintf("bytes %d-%d/%d", byteRange.Start, byteRange.End, target.File.Size))
		c.Header("Content-Length", strconv.FormatInt(contentLen, 10))
		c.Status(http.StatusPartialContent)
	} else {
		c.Header("Content-Length", strconv.FormatInt(target.File.Size, 10))
		c.Status(http.StatusOK)
	}

	if err := h.service.StreamTarget(c.Request.Context(), target, byteRange, c.Writer); err != nil {
		log.Printf("Warning: download shared file %s failed: %v", token, err)
	}
}
