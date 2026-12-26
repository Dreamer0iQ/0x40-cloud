package handlers

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strings"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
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

func dropBoxAccessCookiePath(token string) string {
	return "/api/public/drop/" + token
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
	case errors.Is(err, services.ErrFileNotFound),
		errors.Is(err, services.ErrDropBoxNotFound),
		errors.Is(err, services.ErrFolderNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrPathConflict),
		errors.Is(err, services.ErrFolderExists):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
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
	case errors.Is(err, services.ErrDropBoxTooManyAttempts):
		c.JSON(http.StatusTooManyRequests, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrDropBoxBusy):
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
	case errors.Is(err, context.DeadlineExceeded):
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "request timed out, please retry"})
	case errors.Is(err, context.Canceled):
		c.JSON(http.StatusRequestTimeout, gin.H{"error": "request canceled"})
	case errors.Is(err, services.ErrFileTooLarge),
		errors.Is(err, services.ErrQuotaExceeded):
		c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrInvalidInput):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	default:
		// SEC-68: Log internal error server-side and never leak raw details to clients.
		log.Printf("Internal dropbox service error (%s %s): %v", c.Request.Method, c.FullPath(), err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"})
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

	box, err := h.service.CreateDropBoxWithContext(auditContext(c, userID), userID, req)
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
	if err := h.service.DeleteDropBoxWithContext(auditContext(c, userID), userID, token); err != nil {
		writeDropBoxError(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "drop-box deleted"})
}

// GetPublicDropBox returns safe public metadata for an active drop-box without leaking
// owner details, password hashes, or destination folder paths. When locked == true, returns
// ONLY minimal lock state without leaking title, description, PQ key, or quotas (SEC-38).
func (h *DropBoxHandler) GetPublicDropBox(c *gin.Context) {
	token := c.Param("token")
	unlocked := h.isDropBoxUnlocked(c, token)

	info, err := h.service.GetPublicDropBoxInfo(token, unlocked)
	if err != nil {
		writeDropBoxError(c, err)
		return
	}

	if info.Locked {
		c.JSON(http.StatusOK, gin.H{
			"token":        info.Token,
			"has_password": true,
			"locked":       true,
		})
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

	if err := h.service.VerifyDropBoxPasswordContext(c.Request.Context(), token, req.Password); err != nil {
		writeDropBoxError(c, err)
		return
	}

	signedVal := h.service.SignDropBoxAccess(token)
	secure := utils.ShouldUseSecureCookie(c, h.cookieSecureMode)

	http.SetCookie(c.Writer, &http.Cookie{
		Name:     dropBoxAccessCookieName(token),
		Value:    signedVal,
		Path:     dropBoxAccessCookiePath(token),
		MaxAge:   86400,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})

	c.JSON(http.StatusOK, gin.H{"unlocked": true})
}

// InitDropBoxUpload pre-allocates an object_key and short-lived HMAC upload_token
// so browser WASM clients can encrypt files client-side with X25519 + ML-KEM-768
// before uploading ciphertext to the Drop-Box.
// POST /api/public/drop/:token/init
func (h *DropBoxHandler) InitDropBoxUpload(c *gin.Context) {
	token := c.Param("token")
	unlocked := h.isDropBoxUnlocked(c, token)

	initResp, err := h.service.InitPreEncryptedUploadWithContext(c.Request.Context(), token, unlocked)
	if err != nil {
		writeDropBoxError(c, err)
		return
	}

	c.JSON(http.StatusOK, initResp)
}

// UploadToDropBox accepts a write-only anonymous multipart upload into an active drop-box.
// When X-0x40-PreEncrypted: 1 is set, the server validates and stores the client-side PQ
// 0X40V2 ciphertext stream untouched without ever seeing plaintext; otherwise it encrypts
// on-the-fly directly into the owner's configured folder.
func (h *DropBoxHandler) UploadToDropBox(c *gin.Context) {
	token := c.Param("token")
	unlocked := h.isDropBoxUnlocked(c, token)
	isPreEncrypted := strings.TrimSpace(c.GetHeader("X-0x40-PreEncrypted")) == "1"

	// Enforce active/unlocked status and cap multipart body size BEFORE reading the stream.
	box, err := h.service.PreflightUpload(token, unlocked)
	if err != nil {
		writeDropBoxError(c, err)
		return
	}

	if box.MaxFileSize > 0 {
		maxBody := box.MaxFileSize + dropBoxMultipartOverheadBytes
		if isPreEncrypted {
			maxBody = crypto.EncryptedSizeWithExt(box.MaxFileSize, crypto.DefaultChunkSize, crypto.MaxExtHeaderSize) + dropBoxMultipartOverheadBytes
		}
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBody)
	}

	// Immediately clean up any >32 MiB multipart temp spill files on exit (both success and error/413/quota rejections).
	defer func() {
		if c.Request != nil && c.Request.MultipartForm != nil {
			_ = c.Request.MultipartForm.RemoveAll()
		}
	}()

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

	var receipt *services.DropBoxReceipt
	if isPreEncrypted {
		uploadToken := strings.TrimSpace(c.PostForm("upload_token"))
		if uploadToken == "" {
			uploadToken = strings.TrimSpace(c.GetHeader("X-0x40-Upload-Token"))
		}
		originalFilename := c.PostForm("original_filename")
		originalMime := c.PostForm("original_mime")
		plaintextSHA256 := c.PostForm("plaintext_sha256")
		receipt, err = h.service.UploadPreEncryptedToDropBox(
			c.Request.Context(),
			token,
			unlocked,
			uploadToken,
			fileHeader,
			originalFilename,
			originalMime,
			plaintextSHA256,
			senderName,
		)
	} else {
		receipt, err = h.service.UploadToDropBox(c.Request.Context(), token, unlocked, fileHeader, senderName)
	}
	if err != nil {
		writeDropBoxError(c, err)
		return
	}

	c.JSON(http.StatusCreated, receipt)
}
