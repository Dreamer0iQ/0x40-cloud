package handlers

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/gin-gonic/gin"
)

type UploadHandler struct {
	uploadService *services.UploadService
}

func NewUploadHandler(uploadService *services.UploadService) *UploadHandler {
	return &UploadHandler{
		uploadService: uploadService,
	}
}

func writeUploadError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, services.ErrUploadNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrPreconditionFailed):
		c.JSON(http.StatusPreconditionFailed, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrUploadInProgress),
		errors.Is(err, services.ErrUploadLockLost):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrUploadIncomplete):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	default:
		writeFileServiceError(c, err)
	}
}

// InitUpload starts a resumable chunked upload session.
func (h *UploadHandler) InitUpload(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	precond, err := parseFilePrecondition(c, true)
	if err != nil {
		if errors.Is(err, services.ErrPreconditionFailed) {
			c.JSON(http.StatusPreconditionFailed, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	var req services.InitUploadRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "request body too large"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "filename and valid metadata are required"})
		return
	}
	req.Precondition = precond

	status, err := h.uploadService.InitUpload(c.Request.Context(), userID, req)
	if err != nil {
		writeUploadError(c, err)
		return
	}

	if status.Deduplicated {
		c.JSON(http.StatusOK, status)
		return
	}
	c.JSON(http.StatusCreated, status)
}

// UploadChunk receives a single raw binary chunk for an active upload session.
func (h *UploadHandler) UploadChunk(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	uploadID := c.Param("upload_id")
	chunkIndex, err := strconv.Atoi(c.Param("index"))
	if err != nil || chunkIndex < 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid chunk index"})
		return
	}

	res, err := h.uploadService.UploadChunk(c.Request.Context(), userID, uploadID, chunkIndex, c.Request.Body)
	if err != nil {
		writeUploadError(c, err)
		return
	}

	c.JSON(http.StatusOK, res)
}

// GetUploadStatus returns which chunks have been received for an upload session.
func (h *UploadHandler) GetUploadStatus(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	uploadID := c.Param("upload_id")
	status, err := h.uploadService.GetUploadStatus(c.Request.Context(), userID, uploadID)
	if err != nil {
		writeUploadError(c, err)
		return
	}

	c.JSON(http.StatusOK, status)
}

// CompleteUpload verifies all chunks, encrypts and stores the assembled file, and returns 201 File.
func (h *UploadHandler) CompleteUpload(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	precond, err := parseFilePrecondition(c, true)
	if err != nil {
		if errors.Is(err, services.ErrPreconditionFailed) {
			c.JSON(http.StatusPreconditionFailed, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	uploadID := c.Param("upload_id")
	file, err := h.uploadService.CompleteUploadWithPrecondition(c.Request.Context(), userID, uploadID, precond)
	if err != nil {
		writeUploadError(c, err)
		return
	}

	c.JSON(http.StatusCreated, file)
}

// CancelUpload aborts an in-progress chunked upload and deletes temporary chunks.
func (h *UploadHandler) CancelUpload(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	uploadID := c.Param("upload_id")
	if err := h.uploadService.CancelUpload(c.Request.Context(), userID, uploadID); err != nil {
		writeUploadError(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "upload cancelled"})
}
