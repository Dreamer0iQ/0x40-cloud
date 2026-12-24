package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const (
	uploadMultipartOverheadBytes int64 = 4 << 20 // 4 MiB for multipart headers & form metadata (SEC-10)
	maxFileListLimit             int   = 200     // upper cap for ?limit= query parameters (SEC-68)
	svgSandboxCSP                      = "default-src 'none'; frame-ancestors 'none'; sandbox"
)

func cleanupMultipartForm(c *gin.Context) {
	if c != nil && c.Request != nil && c.Request.MultipartForm != nil {
		_ = c.Request.MultipartForm.RemoveAll()
	}
}

func writeFileOpError(c *gin.Context, err error) {
	if errors.Is(err, services.ErrPreconditionFailed) {
		c.JSON(http.StatusPreconditionFailed, gin.H{"error": services.ErrPreconditionFailed.Error()})
		return
	}
	writeFileServiceError(c, err)
}

func normalizePreconditionETag(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && (s[0] == 'W' || s[0] == 'w') && s[1] == '/' {
		s = strings.TrimSpace(s[2:])
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	return strings.ToLower(strings.TrimSpace(s))
}

func parseFilePrecondition(c *gin.Context, allowIfNoneMatch bool) (services.FilePrecondition, error) {
	var p services.FilePrecondition

	if rawIfMatch := strings.TrimSpace(c.GetHeader("If-Match")); rawIfMatch != "" {
		if rawIfMatch == "*" {
			p.MustExist = true
		} else {
			norm := normalizePreconditionETag(rawIfMatch)
			if norm == "" {
				p.Conflict = true
			} else {
				p.ExpectedSHA256 = norm
			}
		}
	}

	if rawExpected := strings.TrimSpace(c.GetHeader("X-Expected-SHA256")); rawExpected != "" {
		norm := normalizePreconditionETag(rawExpected)
		if norm == "" {
			p.Conflict = true
		} else if p.ExpectedSHA256 != "" && !strings.EqualFold(p.ExpectedSHA256, norm) {
			p.Conflict = true
		} else {
			p.ExpectedSHA256 = norm
		}
	}

	if allowIfNoneMatch {
		if rawIfNoneMatch := strings.TrimSpace(c.GetHeader("If-None-Match")); rawIfNoneMatch != "" {
			if rawIfNoneMatch == "*" {
				p.MustNotExist = true
			}
		}
	}

	if p.MustNotExist && (p.MustExist || p.ExpectedSHA256 != "") {
		p.Conflict = true
	}

	if p.Conflict {
		return p, services.ErrPreconditionFailed
	}

	return p, nil
}

func (h *FileHandler) Upload(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	precond, err := parseFilePrecondition(c, true)
	if err != nil {
		writeFileOpError(c, err)
		return
	}

	// Register multipart temp-file cleanup BEFORE calling c.FormFile so >32 MiB spill
	// files in /tmp/multipart-* are always removed immediately on return (including errors/quota rejections).
	defer cleanupMultipartForm(c)

	// SEC-10: Bound raw multipart body BEFORE parsing c.FormFile so oversized uploads are
	// rejected cleanly with 413 Request Entity Too Large instead of buffering gigabytes in RAM/tmp.
	if maxUpload := h.fileService.GetMaxUploadSize(); maxUpload > 0 {
		maxBody := maxUpload + uploadMultipartOverheadBytes
		if c.Request.ContentLength > maxBody {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": services.ErrFileTooLarge.Error()})
			return
		}
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBody)
	}

	file, err := c.FormFile("file")
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": services.ErrFileTooLarge.Error()})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "no file provided"})
		return
	}

	virtualPath := c.PostForm("virtual_path")
	if virtualPath == "" {
		virtualPath = "/"
	}
	folderName := c.PostForm("folder_name")

	uploadedFile, err := h.fileService.UploadFileWithPathAndPrecondition(c.Request.Context(), userID, file, virtualPath, folderName, precond)
	if err != nil {
		writeFileOpError(c, err)
		return
	}

	c.JSON(http.StatusCreated, uploadedFile)
}

func (h *FileHandler) GetUserFiles(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	limitParam := strings.TrimSpace(c.Query("limit"))
	if limitParam == "" {
		files, err := h.fileService.GetUserFilesContext(c.Request.Context(), userID)
		if err != nil {
			writeFileServiceError(c, err)
			return
		}
		if files == nil {
			files = []models.File{}
		}
		c.JSON(http.StatusOK, gin.H{"files": files})
		return
	}

	limit, err := strconv.Atoi(limitParam)
	if err != nil || limit < 1 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid limit parameter"})
		return
	}
	if limit > services.MaxUserFilesPageLimit {
		limit = services.MaxUserFilesPageLimit
	}

	offset := 0
	if offsetParam := strings.TrimSpace(c.Query("offset")); offsetParam != "" {
		parsedOffset, parseErr := strconv.Atoi(offsetParam)
		if parseErr != nil || parsedOffset < 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid offset parameter"})
			return
		}
		offset = parsedOffset
	}

	files, total, err := h.fileService.GetUserFilesPaginatedContext(c.Request.Context(), userID, limit, offset)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}
	if files == nil {
		files = []models.File{}
	}

	nextOffset := offset + len(files)
	c.JSON(http.StatusOK, gin.H{
		"files":       files,
		"total":       total,
		"limit":       limit,
		"offset":      offset,
		"has_more":    int64(nextOffset) < total,
		"next_offset": nextOffset,
	})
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
	if limit > maxFileListLimit {
		limit = maxFileListLimit
	}

	files, err := h.fileService.GetRecentFilesContext(c.Request.Context(), userID, limit)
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

	file, err := h.fileService.GetFileContext(c.Request.Context(), fileID, userID)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}

	if file.MimeType == "inode/directory" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "cannot download folder directly; use download-folder endpoint"})
		return
	}

	// Offline-key PQ/E2EE files are never decrypted by the server; always stream raw
	// 0X40V2 ciphertext as an attachment with metadata headers for local `0x40 decrypt`.
	if file.IsE2EE {
		prepared, err := h.fileService.PrepareRawObjectStream(c.Request.Context(), file)
		if err != nil {
			writeFileServiceError(c, err)
			return
		}
		defer prepared.Close()

		if h.activityService != nil {
			h.activityService.RecordActivityAsync(userID, fileID, services.ActivityDownload)
		}

		encFilename := file.OriginalName
		if !strings.HasSuffix(encFilename, ".0x40enc") {
			encFilename += ".0x40enc"
		}

		c.Header("X-0x40-E2EE", "true")
		c.Header("X-0x40-Object-Key", file.ObjectKey)
		if file.PQKeyFingerprint != "" {
			c.Header("X-0x40-PQ-Fingerprint", file.PQKeyFingerprint)
		}
		c.Header("Content-Type", "application/octet-stream")
		c.Header("Content-Disposition", utils.FormatContentDisposition(false, encFilename))
		c.Header("X-Content-Type-Options", "nosniff")
		if file.EncryptedSize > 0 {
			c.Header("Content-Length", strconv.FormatInt(file.EncryptedSize, 10))
		}
		c.Status(http.StatusOK)

		if err := prepared.StreamTo(c.Writer); err != nil {
			log.Printf("Warning: stream raw E2EE file %s failed: %v", file.ID, err)
		}
		return
	}

	// Ignore Range requests on Zstd-compressed streams so tiny byte-range probes cannot
	// trigger full-file Zstd decompression amplification (SEC-63 / P1-7).
	var (
		byteRange *utils.ByteRange
		hasRange  bool
	)
	if !file.IsCompressed {
		var rangeErr error
		byteRange, hasRange, rangeErr = utils.ParseRangeHeader(c.GetHeader("Range"), file.Size)
		if rangeErr != nil {
			c.Header("Content-Range", fmt.Sprintf("bytes */%d", file.Size))
			c.AbortWithStatus(http.StatusRequestedRangeNotSatisfiable)
			return
		}
	}

	// Open & authenticate the storage stream BEFORE committing HTTP 200/206 headers so
	// missing or corrupted storage objects return clean JSON 404/500 errors.
	prepared, err := h.fileService.PrepareFileStream(c.Request.Context(), file, byteRange)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}
	defer prepared.Close()

	inline := c.Query("inline") == "true" || c.Query("preview") == "true"

	if h.activityService != nil && (!prepared.IsRange() || (byteRange != nil && byteRange.Start == 0)) {
		actType := services.ActivityDownload
		if inline {
			actType = services.ActivityView
		}
		h.activityService.RecordActivityAsync(userID, fileID, actType)
	}

	mimeType := file.MimeType
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}

	// Set ALL response headers and HTTP status BEFORE writing a single byte to c.Writer.
	c.Header("Content-Type", mimeType)
	c.Header("Content-Disposition", utils.FormatContentDisposition(inline, file.OriginalName))
	if file.IsCompressed || prepared.IsCompressed() {
		// SEC-63: Avoid advertising byte-range support on Zstd-compressed streams.
		c.Header("Accept-Ranges", "none")
	} else {
		c.Header("Accept-Ranges", "bytes")
	}
	c.Header("X-Content-Type-Options", "nosniff")
	if strings.HasPrefix(strings.ToLower(mimeType), "image/svg") {
		// SEC-45: Prevent SVG framing & script execution.
		c.Header("Content-Security-Policy", svgSandboxCSP)
	}

	if hasRange && byteRange != nil && prepared.IsRange() {
		contentLen := byteRange.End - byteRange.Start + 1
		c.Header("Content-Range", fmt.Sprintf("bytes %d-%d/%d", byteRange.Start, byteRange.End, file.Size))
		c.Header("Content-Length", strconv.FormatInt(contentLen, 10))
		c.Status(http.StatusPartialContent)
	} else {
		c.Header("Content-Length", strconv.FormatInt(file.Size, 10))
		c.Status(http.StatusOK)
	}

	if err := prepared.StreamTo(c.Writer); err != nil {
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

	precond, err := parseFilePrecondition(c, false)
	if err != nil {
		writeFileOpError(c, err)
		return
	}

	if err := h.fileService.DeleteFileWithPrecondition(c.Request.Context(), fileID, userID, precond); err != nil {
		writeFileOpError(c, err)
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
	if limit > maxFileListLimit {
		limit = maxFileListLimit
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

	files, err = h.fileService.EnrichFilesWithStarredContext(c.Request.Context(), files, userID)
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

	files, err := h.fileService.GetStarredFilesContext(c.Request.Context(), userID)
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

	files, err := h.fileService.GetDeletedFilesContext(c.Request.Context(), userID)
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

	files, err := h.fileService.GetImagesContext(c.Request.Context(), userID, limit)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}
	if files == nil {
		files = []models.File{}
	}

	c.JSON(http.StatusOK, gin.H{"files": files})
}

func (h *FileHandler) GetMediaTimeline(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	mediaType := strings.TrimSpace(c.DefaultQuery("type", "all"))
	cursor := strings.TrimSpace(c.Query("cursor"))

	limit := 60
	if limitParam := strings.TrimSpace(c.Query("limit")); limitParam != "" {
		parsedLimit, err := strconv.Atoi(limitParam)
		if err != nil || parsedLimit <= 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid limit parameter"})
			return
		}
		limit = parsedLimit
	}
	if limit > 200 {
		limit = 200
	}

	res, err := h.fileService.GetMediaTimelineContext(c.Request.Context(), userID, mediaType, cursor, limit)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}

	c.JSON(http.StatusOK, res)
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
	if strings.TrimSpace(query) == "" {
		c.JSON(http.StatusOK, gin.H{"files": []models.File{}})
		return
	}

	limit := repositories.DefaultSearchLimit
	if limitParam := c.Query("limit"); limitParam != "" {
		if parsedLimit, err := strconv.Atoi(limitParam); err == nil && parsedLimit > 0 {
			limit = parsedLimit
		}
	}
	limit = repositories.NormalizeSearchLimit(limit)

	files, err := h.fileService.SearchFilesContext(c.Request.Context(), userID, query, limit)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}
	if files == nil {
		files = []models.File{}
	}

	c.JSON(http.StatusOK, gin.H{"files": files})
}

func (h *FileHandler) GetDuplicates(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	res, err := h.fileService.FindDuplicatesContext(c.Request.Context(), userID)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}

	c.JSON(http.StatusOK, res)
}

func (h *FileHandler) UpdateFileContent(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	fileID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid file ID"})
		return
	}

	precond, err := parseFilePrecondition(c, false)
	if err != nil {
		writeFileOpError(c, err)
		return
	}

	var content []byte
	contentType := strings.ToLower(strings.TrimSpace(c.ContentType()))
	if contentType == "application/json" {
		// Allow extra overhead for JSON string escaping while bounding total memory.
		maxBody := services.MaxTextEditSize*2 + 64*1024
		rawBody, readErr := io.ReadAll(io.LimitReader(c.Request.Body, maxBody+1))
		if readErr != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "failed to read request body"})
			return
		}
		if int64(len(rawBody)) > maxBody {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "content exceeds maximum allowed size (10 MiB)"})
			return
		}
		var req struct {
			Content *string `json:"content"`
		}
		if err := json.Unmarshal(rawBody, &req); err != nil || req.Content == nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "content field is required"})
			return
		}
		content = []byte(*req.Content)
	} else {
		rawBody, readErr := io.ReadAll(io.LimitReader(c.Request.Body, services.MaxTextEditSize+1))
		if readErr != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "failed to read request body"})
			return
		}
		if int64(len(rawBody)) > services.MaxTextEditSize {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "content exceeds maximum allowed size (10 MiB)"})
			return
		}
		content = rawBody
	}

	updated, err := h.fileService.UpdateTextContentWithPrecondition(c.Request.Context(), userID, fileID, content, precond)
	if err != nil {
		writeFileOpError(c, err)
		return
	}

	c.JSON(http.StatusOK, updated)
}

func (h *FileHandler) CopyFiles(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	var req struct {
		FileIDs    []string `json:"file_ids" binding:"required"`
		TargetPath string   `json:"target_path"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "file_ids is required"})
		return
	}
	if len(req.FileIDs) > services.MaxBatchFileIDs {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("cannot copy more than %d items at once", services.MaxBatchFileIDs)})
		return
	}

	copied, err := h.fileService.CopyFiles(c.Request.Context(), userID, req.FileIDs, req.TargetPath)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}
	if copied == nil {
		copied = []models.File{}
	}

	c.JSON(http.StatusCreated, gin.H{
		"files":  copied,
		"copied": len(copied),
	})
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
	if len(req.FileIDs) > services.MaxBatchFileIDs {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("cannot process more than %d items at once", services.MaxBatchFileIDs)})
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
	if len(req.FileIDs) > services.MaxBatchFileIDs {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("cannot download more than %d items at once", services.MaxBatchFileIDs)})
		return
	}

	ids, err := parseUUIDList(req.FileIDs)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid file ID in file_ids"})
		return
	}

	// SEC-35: Resolve, deduplicate, and limit-check ZIP entries ONCE before writing headers.
	preparedZip, err := h.fileService.PrepareBatchZipContext(c.Request.Context(), userID, ids)
	if err != nil {
		writeFileServiceError(c, err)
		return
	}

	c.Header("Content-Type", "application/zip")
	c.Header("Content-Disposition", utils.FormatContentDisposition(false, "files.zip"))
	c.Header("X-Content-Type-Options", "nosniff")
	c.Status(http.StatusOK)

	if err := preparedZip.WriteTo(c.Request.Context(), c.Writer); err != nil {
		log.Printf("Warning: batch download failed: %v", err)
	}
}

func writeVersionServiceError(c *gin.Context, err error) {
	if errors.Is(err, services.ErrVersionNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	writeFileServiceError(c, err)
}

func formatVersionDownloadName(originalName string, versionNumber int) string {
	ext := filepath.Ext(originalName)
	stem := strings.TrimSuffix(originalName, ext)
	if stem == "" {
		return fmt.Sprintf("%s-v%d", originalName, versionNumber)
	}
	return fmt.Sprintf("%s-v%d%s", stem, versionNumber, ext)
}

func (h *FileHandler) ListVersions(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	fileID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid file ID"})
		return
	}

	file, versions, err := h.fileService.ListFileVersionsContext(c.Request.Context(), fileID, userID)
	if err != nil {
		writeVersionServiceError(c, err)
		return
	}
	if versions == nil {
		versions = []models.FileVersion{}
	}

	c.JSON(http.StatusOK, gin.H{
		"file_id": file.ID,
		"current": gin.H{
			"original_name": file.OriginalName,
			"size":          file.Size,
			"sha256":        file.SHA256,
			"mime_type":     file.MimeType,
			"updated_at":    file.UpdatedAt,
		},
		"versions": versions,
	})
}

func (h *FileHandler) DownloadVersion(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	fileID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid file ID"})
		return
	}
	versionID, err := uuid.Parse(c.Param("version_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid version ID"})
		return
	}

	file, version, err := h.fileService.GetFileVersionContext(c.Request.Context(), fileID, versionID, userID)
	if err != nil {
		writeVersionServiceError(c, err)
		return
	}

	prepared, err := h.fileService.PrepareVersionStream(c.Request.Context(), version)
	if err != nil {
		writeVersionServiceError(c, err)
		return
	}
	defer prepared.Close()

	mimeType := version.MimeType
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}
	downloadName := formatVersionDownloadName(file.OriginalName, version.VersionNumber)

	c.Header("Content-Type", mimeType)
	c.Header("Content-Disposition", utils.FormatContentDisposition(false, downloadName))
	c.Header("Content-Length", strconv.FormatInt(version.Size, 10))
	c.Header("X-Content-Type-Options", "nosniff")
	if strings.HasPrefix(strings.ToLower(mimeType), "image/svg") {
		c.Header("Content-Security-Policy", svgSandboxCSP)
	}
	c.Status(http.StatusOK)

	if err := prepared.StreamTo(c.Writer); err != nil {
		log.Printf("Warning: stream file version %s (file %s) failed: %v", version.ID, file.ID, err)
	}
}

func (h *FileHandler) RestoreVersion(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	fileID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid file ID"})
		return
	}
	versionID, err := uuid.Parse(c.Param("version_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid version ID"})
		return
	}

	updated, err := h.fileService.RestoreFileVersion(c.Request.Context(), fileID, versionID, userID)
	if err != nil {
		writeVersionServiceError(c, err)
		return
	}

	c.JSON(http.StatusOK, updated)
}

func (h *FileHandler) DeleteVersion(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	fileID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid file ID"})
		return
	}
	versionID, err := uuid.Parse(c.Param("version_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid version ID"})
		return
	}

	if err := h.fileService.DeleteFileVersion(c.Request.Context(), fileID, versionID, userID); err != nil {
		writeVersionServiceError(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "version deleted"})
}
