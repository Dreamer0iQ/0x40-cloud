package handlers

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strconv"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

func (h *FileHandler) Upload(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	file, err := c.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "no file provided"})
		return
	}

	virtualPath := c.PostForm("virtual_path")
	if virtualPath == "" {
		virtualPath = "/"
	}
	folderName := c.PostForm("folder_name")

	uploadedFile, err := h.fileService.UploadFileWithPath(c.Request.Context(), userID, file, virtualPath, folderName)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}

	c.JSON(http.StatusCreated, uploadedFile)
}

func (h *FileHandler) GetUserFiles(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	files, err := h.fileService.GetUserFiles(userID)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}
	if files == nil {
		files = []models.File{}
	}

	c.JSON(http.StatusOK, gin.H{"files": files})
}

func (h *FileHandler) GetRecentFiles(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	limit := 5
	if limitParam := c.Query("limit"); limitParam != "" {
		if parsedLimit, err := strconv.Atoi(limitParam); err == nil && parsedLimit > 0 {
			limit = parsedLimit
		}
	}

	files, err := h.fileService.GetRecentFiles(userID, limit)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}
	if files == nil {
		files = []models.File{}
	}

	c.JSON(http.StatusOK, gin.H{"files": files})
}

func (h *FileHandler) DownloadFile(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	fileID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid file ID"})
		return
	}

	file, err := h.fileService.GetFile(fileID, userID)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}

	if file.MimeType == "inode/directory" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "cannot download folder directly; use download-folder endpoint"})
		return
	}

	byteRange, hasRange, rangeErr := utils.ParseRangeHeader(c.GetHeader("Range"), file.Size)
	if rangeErr != nil {
		c.Header("Content-Range", fmt.Sprintf("bytes */%d", file.Size))
		c.AbortWithStatus(http.StatusRequestedRangeNotSatisfiable)
		return
	}

	inline := c.Query("inline") == "true" || c.Query("preview") == "true"

	if h.activityService != nil && (!hasRange || (byteRange != nil && byteRange.Start == 0)) {
		actType := services.ActivityDownload
		if inline {
			actType = services.ActivityView
		}
		go func(uid uint, fid uuid.UUID, t services.ActivityType) {
			if recErr := h.activityService.RecordActivity(context.Background(), uid, fid, t); recErr != nil {
				log.Printf("Warning: failed to record %s activity: %v", t, recErr)
			}
		}(userID, fileID, actType)
	}

	mimeType := file.MimeType
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}

	// Set ALL response headers and HTTP status BEFORE writing a single byte to c.Writer.
	c.Header("Content-Type", mimeType)
	c.Header("Content-Disposition", utils.FormatContentDisposition(inline, file.OriginalName))
	c.Header("Accept-Ranges", "bytes")
	c.Header("X-Content-Type-Options", "nosniff")
	if mimeType == "image/svg+xml" {
		c.Header("Content-Security-Policy", "default-src 'none'; sandbox")
	}

	if hasRange && byteRange != nil {
		contentLen := byteRange.End - byteRange.Start + 1
		c.Header("Content-Range", fmt.Sprintf("bytes %d-%d/%d", byteRange.Start, byteRange.End, file.Size))
		c.Header("Content-Length", strconv.FormatInt(contentLen, 10))
		c.Status(http.StatusPartialContent)
	} else {
		c.Header("Content-Length", strconv.FormatInt(file.Size, 10))
		c.Status(http.StatusOK)
	}

	if err := h.fileService.StreamFile(c.Request.Context(), file, byteRange, c.Writer); err != nil {
		log.Printf("Warning: stream file %s failed: %v", file.ID, err)
	}
}

func (h *FileHandler) GetThumbnail(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	fileID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid file ID"})
		return
	}

	thumbBytes, err := h.fileService.GetThumbnailBytes(c.Request.Context(), fileID, userID)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}

	c.Header("Content-Type", "image/jpeg")
	c.Header("Content-Length", strconv.Itoa(len(thumbBytes)))
	c.Header("Cache-Control", "private, max-age=86400")
	c.Header("X-Content-Type-Options", "nosniff")
	c.Data(http.StatusOK, "image/jpeg", thumbBytes)
}

func (h *FileHandler) DeleteFile(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	fileID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid file ID"})
		return
	}

	if err := h.fileService.DeleteFile(fileID, userID); err != nil {
		writeFileServiceError(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "file deleted successfully"})
}

func (h *FileHandler) RenameFile(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	fileID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid file ID"})
		return
	}

	var req struct {
		NewName string `json:"new_name" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "new_name is required"})
		return
	}

	file, err := h.fileService.RenameFile(fileID, userID, req.NewName)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"id":            file.ID,
		"original_name": file.OriginalName,
		"updated_at":    file.UpdatedAt,
	})
}

func (h *FileHandler) GetSuggestedFiles(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	limit := 10
	if limitParam := c.Query("limit"); limitParam != "" {
		if parsedLimit, err := strconv.Atoi(limitParam); err == nil && parsedLimit > 0 {
			limit = parsedLimit
		}
	}

	if h.activityService == nil {
		c.JSON(http.StatusOK, gin.H{"files": []models.File{}})
		return
	}

	files, err := h.activityService.GetSuggestedFiles(c.Request.Context(), userID, limit)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}

	files, err = h.fileService.EnrichFilesWithStarred(files, userID)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"files": files})
}

func (h *FileHandler) ToggleStarred(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	fileID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid file ID"})
		return
	}

	isStarred, err := h.fileService.ToggleStarred(fileID, userID)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}

	msg := "file unstarred"
	if isStarred {
		msg = "file starred"
	}
	c.JSON(http.StatusOK, gin.H{
		"is_starred": isStarred,
		"message":    msg,
	})
}

func (h *FileHandler) GetStarredFiles(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	files, err := h.fileService.GetStarredFiles(userID)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}
	if files == nil {
		files = []models.File{}
	}

	c.JSON(http.StatusOK, gin.H{"files": files})
}

func (h *FileHandler) MoveFile(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	fileID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid file ID"})
		return
	}

	var req struct {
		NewPath string `json:"new_path" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "new_path is required"})
		return
	}

	file, err := h.fileService.MoveFile(fileID, userID, req.NewPath)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"id":           file.ID,
		"virtual_path": file.VirtualPath,
		"message":      "file moved successfully",
	})
}

func (h *FileHandler) GetDeletedFiles(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	files, err := h.fileService.GetDeletedFiles(userID)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}
	if files == nil {
		files = []models.File{}
	}

	c.JSON(http.StatusOK, gin.H{"files": files})
}

func (h *FileHandler) EmptyTrash(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	deletedCount, err := h.fileService.EmptyTrash(c.Request.Context(), userID)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message":       "trash emptied successfully",
		"deleted_count": deletedCount,
	})
}

func (h *FileHandler) RestoreFile(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	fileID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid file ID"})
		return
	}

	if err := h.fileService.RestoreFile(fileID, userID); err != nil {
		writeFileServiceError(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "file restored successfully"})
}

func (h *FileHandler) DeleteFilePermanently(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	fileID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid file ID"})
		return
	}

	if err := h.fileService.DeleteFilePermanently(c.Request.Context(), fileID, userID); err != nil {
		writeFileServiceError(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "file deleted permanently"})
}

func (h *FileHandler) GetImages(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	limit := 50
	if limitParam := c.Query("limit"); limitParam != "" {
		if parsedLimit, err := strconv.Atoi(limitParam); err == nil && parsedLimit > 0 {
			limit = parsedLimit
		}
	}
	if limit > 500 {
		limit = 500
	}

	files, err := h.fileService.GetImages(userID, limit)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}
	if files == nil {
		files = []models.File{}
	}

	c.JSON(http.StatusOK, gin.H{"files": files})
}

func (h *FileHandler) GetStorageStats(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	stats, err := h.fileService.GetStorageStats(c.Request.Context(), userID)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}

	c.JSON(http.StatusOK, stats)
}

func (h *FileHandler) SearchFiles(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	query := c.Query("q")
	if query == "" {
		c.JSON(http.StatusOK, gin.H{"files": []models.File{}})
		return
	}

	limit := 20
	if limitParam := c.Query("limit"); limitParam != "" {
		if parsedLimit, err := strconv.Atoi(limitParam); err == nil && parsedLimit > 0 {
			limit = parsedLimit
		}
	}

	files, err := h.fileService.SearchFiles(userID, query, limit)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}
	if files == nil {
		files = []models.File{}
	}

	c.JSON(http.StatusOK, gin.H{"files": files})
}

func (h *FileHandler) BatchAction(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	var req struct {
		Action     string   `json:"action" binding:"required"`
		FileIDs    []string `json:"file_ids" binding:"required"`
		TargetPath string   `json:"target_path"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "action and file_ids are required"})
		return
	}

	ids, err := parseUUIDList(req.FileIDs)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid file ID in file_ids"})
		return
	}

	affected, err := h.fileService.BatchAction(c.Request.Context(), userID, req.Action, ids, req.TargetPath)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"affected": affected})
}

func (h *FileHandler) BatchDownload(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	var req struct {
		FileIDs []string `json:"file_ids" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "file_ids is required"})
		return
	}

	ids, err := parseUUIDList(req.FileIDs)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid file ID in file_ids"})
		return
	}

	// Validate before writing headers so missing/empty selections return proper HTTP errors.
	if err := h.fileService.HasBatchDownloadFiles(userID, ids); err != nil {
		writeFileServiceError(c, err)
		return
	}

	c.Header("Content-Type", "application/zip")
	c.Header("Content-Disposition", utils.FormatContentDisposition(false, "files.zip"))
	c.Header("X-Content-Type-Options", "nosniff")
	c.Status(http.StatusOK)

	if err := h.fileService.DownloadBatchAsZip(c.Request.Context(), userID, ids, c.Writer); err != nil {
		log.Printf("Warning: batch download failed: %v", err)
	}
}
