package handlers

import (
	"log"
	"net/http"
	"path"
	"strings"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/gin-gonic/gin"
)

func (h *FileHandler) GetFilesByPath(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	virtualPath := c.Query("path")
	if virtualPath == "" {
		virtualPath = "/"
	}

	sanitizedPath, err := utils.SanitizePath(virtualPath)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid path"})
		return
	}

	files, err := h.fileService.GetFilesByPathContext(c.Request.Context(), userID, sanitizedPath)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}
	if files == nil {
		files = []models.File{}
	}

	c.JSON(http.StatusOK, gin.H{"files": files})
}

func (h *FileHandler) ToggleStarredFolder(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	var req struct {
		Path string `json:"path" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "path is required"})
		return
	}

	sanitizedPath, err := utils.SanitizePath(req.Path)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid path"})
		return
	}

	isStarred, err := h.fileService.ToggleStarredFolder(sanitizedPath, userID)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}

	msg := "folder unstarred"
	if isStarred {
		msg = "folder starred"
	}
	c.JSON(http.StatusOK, gin.H{
		"is_starred": isStarred,
		"message":    msg,
	})
}

func (h *FileHandler) DownloadFolder(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	rawPath := c.Query("path")
	if rawPath == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "path is required"})
		return
	}

	sanitizedPath, err := utils.SanitizePath(rawPath)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid path"})
		return
	}

	// P0-2: Resolve, deduplicate, and limit-check folder ZIP entries BEFORE committing
	// HTTP 200 / application/zip headers so errors return clean JSON 400/404/413/500.
	preparedZip, err := h.fileService.PrepareFolderZip(c.Request.Context(), userID, sanitizedPath)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}

	zipName := "archive.zip"
	if sanitizedPath != "/" {
		base := path.Base(strings.TrimSuffix(sanitizedPath, "/"))
		if base != "" && base != "." && base != "/" {
			zipName = base + ".zip"
		}
	}

	c.Header("Content-Type", "application/zip")
	c.Header("Content-Disposition", utils.FormatContentDisposition(false, zipName))
	c.Header("X-Content-Type-Options", "nosniff")
	c.Status(http.StatusOK)

	if err := preparedZip.WriteTo(c.Request.Context(), c.Writer); err != nil {
		log.Printf("Warning: failed to stream folder zip %s: %v", sanitizedPath, err)
	}
}

func (h *FileHandler) DeleteFolder(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	rawPath := c.Query("path")
	if rawPath == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "path is required"})
		return
	}

	sanitizedPath, err := utils.SanitizePath(rawPath)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid path"})
		return
	}

	if err := h.fileService.DeleteFolder(sanitizedPath, userID); err != nil {
		writeFileServiceError(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "folder deleted successfully"})
}

func (h *FileHandler) CreateFolder(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	var req struct {
		Path string `json:"path"`
		Name string `json:"name" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "name is required"})
		return
	}

	cleanName, err := utils.SanitizeFilename(req.Name)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid folder name"})
		return
	}

	sanitizedPath, err := utils.SanitizePath(req.Path)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid path"})
		return
	}

	file, err := h.fileService.CreateFolder(userID, sanitizedPath, cleanName)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}

	c.JSON(http.StatusCreated, gin.H{"folder": file})
}

func (h *FileHandler) RenameFolder(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	var req struct {
		Path    string `json:"path" binding:"required"`
		NewName string `json:"new_name" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "path and new_name are required"})
		return
	}

	newPath, err := h.fileService.RenameFolder(userID, req.Path, req.NewName)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message":  "folder renamed successfully",
		"new_path": newPath,
	})
}
