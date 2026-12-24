package handlers

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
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

func shareAccessCookiePath(token string) string {
	return "/api/public/share/" + token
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
		errors.Is(err, services.ErrFolderNotFound),
		errors.Is(err, services.ErrThumbnailNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrShareExpired),
		errors.Is(err, services.ErrShareLimitReached):
		c.JSON(http.StatusGone, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrShareLocked):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error(), "locked": true})
	case errors.Is(err, services.ErrSharePreviewDisabled),
		errors.Is(err, services.ErrAccessDenied),
		errors.Is(err, crypto.ErrE2EEFile):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrShareInvalidPassword):
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrShareTooManyAttempts):
		c.JSON(http.StatusTooManyRequests, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrShareBurnInProgress):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrShareBurnUnavailable):
		log.Printf("Burn-after-read lease unavailable (%s %s): %v", c.Request.Method, c.FullPath(), err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": services.ErrShareBurnUnavailable.Error()})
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
		log.Printf("Internal share service error (%s %s): %v", c.Request.Method, c.FullPath(), err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"})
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
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}

	share, err := h.service.CreateShareWithContext(auditContext(c, userID), userID, fileID, req)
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

	share, err := h.service.CreateFolderShareWithContext(auditContext(c, userID), userID, req)
	if err != nil {
		writeShareError(c, err)
		return
	}

	c.JSON(http.StatusCreated, share)
}

// CreateZKShare accepts a client-encrypted 0X40V2 ciphertext upload whose decryption key
// remains strictly in the client's `#key=` URL fragment.
// POST /api/shares/zk
func (h *ShareHandler) CreateZKShare(c *gin.Context) {
	userID, ok := extractUserID(c)
	if !ok {
		return
	}

	// Cap total multipart upload body at 128 MiB + 2 MiB overhead before parsing multipart.
	const maxZKShareUploadBodyBytes = (128 << 20) + (2 << 20)
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxZKShareUploadBodyBytes)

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
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "encrypted file exceeds maximum allowed ZK share size (128 MiB)"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "encrypted file is required"})
		return
	}

	originalName := strings.TrimSpace(c.PostForm("original_name"))
	if originalName == "" {
		originalName = strings.TrimSpace(c.PostForm("filename"))
	}
	mimeType := strings.TrimSpace(c.PostForm("mime_type"))
	objectKey := strings.TrimSpace(c.PostForm("object_key"))

	var plaintextSize int64
	rawSize := strings.TrimSpace(c.PostForm("plaintext_size"))
	if rawSize == "" {
		rawSize = strings.TrimSpace(c.PostForm("size"))
	}
	if rawSize != "" {
		parsedSize, parseErr := strconv.ParseInt(rawSize, 10, 64)
		if parseErr != nil || parsedSize < 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid plaintext_size"})
			return
		}
		plaintextSize = parsedSize
	}

	var req models.CreateShareRequest
	req.Password = c.PostForm("password")
	req.SenderNote = c.PostForm("sender_note")
	rawLimit := strings.TrimSpace(c.PostForm("limit"))
	if rawLimit == "" {
		rawLimit = strings.TrimSpace(c.PostForm("download_limit"))
	}
	if rawLimit != "" {
		parsedLimit, parseErr := strconv.Atoi(rawLimit)
		if parseErr != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid limit"})
			return
		}
		req.Limit = &parsedLimit
	}
	if rawExp := strings.TrimSpace(c.PostForm("expires_at")); rawExp != "" {
		parsedExp, parseErr := time.Parse(time.RFC3339, rawExp)
		if parseErr != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid expires_at timestamp (expected RFC3339)"})
			return
		}
		req.ExpiresAt = &parsedExp
	} else if rawHours := strings.TrimSpace(c.PostForm("expires_in_hours")); rawHours != "" {
		hours, parseErr := strconv.Atoi(rawHours)
		if parseErr != nil || hours <= 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid expires_in_hours"})
			return
		}
		exp := time.Now().UTC().Add(time.Duration(hours) * time.Hour)
		req.ExpiresAt = &exp
	}
	if rawPreview := strings.TrimSpace(c.PostForm("allow_preview")); rawPreview != "" {
		parsedPreview, parseErr := strconv.ParseBool(rawPreview)
		if parseErr != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid allow_preview"})
			return
		}
		req.AllowPreview = &parsedPreview
	}
	if rawBurn := strings.TrimSpace(c.PostForm("burn_after_read")); rawBurn != "" {
		parsedBurn, parseErr := strconv.ParseBool(rawBurn)
		if parseErr != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid burn_after_read"})
			return
		}
		req.BurnAfterRead = parsedBurn
	}

	share, err := h.service.CreateZKShare(
		auditContext(c, userID),
		userID,
		fileHeader,
		originalName,
		mimeType,
		plaintextSize,
		objectKey,
		req,
	)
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
	if err := h.service.RevokeShareWithContext(auditContext(c, userID), userID, token); err != nil {
		writeShareError(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "share revoked"})
}

// GetSharedFile returns safe public share metadata without leaking internal keys or emails.
// When locked == true, returns ONLY minimal branding & lock state (SEC-38).
func (h *ShareHandler) GetSharedFile(c *gin.Context) {
	token := c.Param("token")
	unlocked := h.isShareUnlocked(c, token)

	info, err := h.service.GetPublicShareInfo(token, unlocked)
	if err != nil {
		writeShareError(c, err)
		return
	}

	if info.Locked {
		c.JSON(http.StatusOK, gin.H{
			"token":            info.Token,
			"share_type":       info.ShareType,
			"has_password":     true,
			"locked":           true,
			"instance_name":    info.InstanceName,
			"instance_tagline": info.InstanceTagline,
		})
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

	if err := h.service.VerifySharePasswordContext(c.Request.Context(), token, req.Password); err != nil {
		writeShareError(c, err)
		return
	}

	signedVal := h.service.SignShareAccess(token)
	secure := utils.ShouldUseSecureCookie(c, h.cookieSecureMode)

	http.SetCookie(c.Writer, &http.Cookie{
		Name:     shareAccessCookieName(token),
		Value:    signedVal,
		Path:     shareAccessCookiePath(token),
		MaxAge:   86400,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})

	c.JSON(http.StatusOK, gin.H{"unlocked": true})
}

type downstreamTrackingWriter struct {
	ctx           context.Context
	dst           io.Writer
	onFirstWrite  func() error
	firstWritten  bool
	firstWriteErr error
	writtenBytes  int64
	writeErr      error
}

func (w *downstreamTrackingWriter) Write(p []byte) (int, error) {
	if w.ctx != nil {
		if err := w.ctx.Err(); err != nil {
			if cause := context.Cause(w.ctx); cause != nil {
				return 0, cause
			}
			return 0, err
		}
	}
	if w.firstWriteErr != nil {
		return 0, w.firstWriteErr
	}
	if len(p) > 0 && !w.firstWritten {
		if w.onFirstWrite != nil {
			if err := w.onFirstWrite(); err != nil {
				w.firstWriteErr = err
				return 0, err
			}
		}
		w.firstWritten = true
	}
	n, err := w.dst.Write(p)
	if n > 0 {
		w.writtenBytes += int64(n)
	}
	if err != nil && w.writeErr == nil {
		w.writeErr = err
	}
	return n, err
}

func (h *ShareHandler) clearShareUnlockCookie(c *gin.Context, token string) {
	secure := utils.ShouldUseSecureCookie(c, h.cookieSecureMode)
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     shareAccessCookieName(token),
		Value:    "",
		Path:     shareAccessCookiePath(token),
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

func clearPreparedDownloadHeaders(c *gin.Context) {
	hdr := c.Writer.Header()
	hdr.Del("Content-Type")
	hdr.Del("Content-Length")
	hdr.Del("Content-Range")
	hdr.Del("Content-Disposition")
	hdr.Del("Accept-Ranges")
	hdr.Del("Content-Security-Policy")
	hdr.Del("X-0x40-ZK")
	hdr.Del("X-0x40-Object-Key")
}

// PreviewSharedFile streams an inline preview (with HTTP Range 206 support) for a shared file,
// a Zero-Knowledge ciphertext blob, or a specific ?file_id= inside a shared folder, enforcing
// password unlock, allow_preview, and storage preflight BEFORE writing 200/206 headers (P0-2).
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

	totalSize := target.ZKCiphertextLen
	if !target.IsZK {
		totalSize = target.File.Size
	}

	// P1-7: Check IsCompressed BEFORE parsing Range so compressed shares ignore Range
	// (including out-of-bounds ranges) and serve 200 OK full body consistently with file_handler_files.go.
	isCompressed := !target.IsZK && target.File != nil && target.File.IsCompressed
	var (
		byteRange *utils.ByteRange
		hasRange  bool
	)
	if !isCompressed {
		var rangeErr error
		byteRange, hasRange, rangeErr = utils.ParseRangeHeader(c.GetHeader("Range"), totalSize)
		if rangeErr != nil {
			c.Header("Content-Range", fmt.Sprintf("bytes */%d", totalSize))
			c.AbortWithStatus(http.StatusRequestedRangeNotSatisfiable)
			return
		}
	}

	// P0-2: Preflight storage/stream BEFORE committing 200/206 response headers.
	prepared, err := h.service.PreparePublicShareStream(c.Request.Context(), target, byteRange)
	if err != nil {
		writeShareError(c, err)
		return
	}
	defer prepared.Close()

	if target.IsZK {
		c.Header("Content-Type", "application/octet-stream")
		c.Header("X-0x40-ZK", "1")
		c.Header("X-0x40-Object-Key", target.ZKObjectKey)
		c.Header("Content-Disposition", utils.FormatContentDisposition(true, target.Share.ZKFileName))
		c.Header("Accept-Ranges", "bytes")
		c.Header("X-Content-Type-Options", "nosniff")
	} else {
		mimeType := target.File.MimeType
		if mimeType == "" {
			mimeType = "application/octet-stream"
		}
		c.Header("Content-Type", mimeType)
		c.Header("Content-Disposition", utils.FormatContentDisposition(true, target.File.OriginalName))
		if target.File.IsCompressed || prepared.IsCompressed() {
			// SEC-63: Do not advertise byte-range support on compressed streams.
			c.Header("Accept-Ranges", "none")
		} else {
			c.Header("Accept-Ranges", "bytes")
		}
		c.Header("X-Content-Type-Options", "nosniff")
		if strings.HasPrefix(strings.ToLower(mimeType), "image/svg") {
			c.Header("Content-Security-Policy", svgSandboxCSP)
		}
	}

	if hasRange && byteRange != nil && prepared.IsRange() {
		contentLen := byteRange.End - byteRange.Start + 1
		c.Header("Content-Range", fmt.Sprintf("bytes %d-%d/%d", byteRange.Start, byteRange.End, totalSize))
		c.Header("Content-Length", strconv.FormatInt(contentLen, 10))
		c.Status(http.StatusPartialContent)
	} else {
		c.Header("Content-Length", strconv.FormatInt(totalSize, 10))
		c.Status(http.StatusOK)
	}

	if err := prepared.StreamTo(c.Writer); err != nil {
		log.Printf("Warning: preview shared file %s failed: %v", token, err)
	}
}

// DownloadSharedFile preflights storage FIRST, ignores HTTP Range headers on Burn-After-Read
// and compressed shares (always serving full 200 OK with Accept-Ranges: none), cancels
// streaming immediately if a Redis Burn-After-Read lease fencing token is lost, preserves
// Burn-After-Read shares if upstream storage/AEAD fails before any byte is written, and
// atomically consumes/burns synchronously BEFORE writing byte 1 to c.Writer (closing both
// SIGKILL/OOM and client TCP-reset bypasses, P1-2).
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

	isBurn := target.BurnAfterRead || (target.Share != nil && target.Share.BurnAfterRead)
	streamCtx := c.Request.Context()

	// For Burn-After-Read shares, serialize in-flight full-body downloads via a lease whose
	// context cancels immediately if fencing is lost (renewed == 0) or renewal fails past expiry.
	// Re-resolve target AFTER acquiring the lease to eliminate any TOCTOU window where another
	// downloader finished burning the share right before we acquired the lease.
	if isBurn {
		var (
			releaseBurn func()
			leaseErr    error
		)
		streamCtx, releaseBurn, leaseErr = h.service.AcquireBurnDownloadLeaseWithContext(streamCtx, token)
		if leaseErr != nil {
			writeShareError(c, leaseErr)
			return
		}
		defer releaseBurn()

		target, err = h.service.ResolvePublicShareTarget(token, fileID, unlocked, true)
		if err != nil {
			writeShareError(c, err)
			return
		}
	}

	var (
		byteRange *utils.ByteRange
		hasRange  bool
		totalSize int64
	)
	if !target.IsZip {
		if target.IsZK {
			totalSize = target.ZKCiphertextLen
		} else {
			totalSize = target.File.Size
		}
		isCompressed := !target.IsZK && target.File != nil && target.File.IsCompressed
		// P0 / P1-7: Ignore any incoming Range header completely for Burn-After-Read shares
		// and Zstd-compressed streams (consistent with file_handler_files.go) so partial or
		// out-of-bounds Range probes never return 416 or truncate a one-time share.
		if !isBurn && !isCompressed {
			var rangeErr error
			byteRange, hasRange, rangeErr = utils.ParseRangeHeader(c.GetHeader("Range"), totalSize)
			if rangeErr != nil {
				c.Header("Content-Range", fmt.Sprintf("bytes */%d", totalSize))
				c.AbortWithStatus(http.StatusRequestedRangeNotSatisfiable)
				return
			}
		}
	}

	// Defer post-stream ZK blob cleanup BEFORE prepared.Close() so LIFO order guarantees:
	// 1. prepared.Close() finishes reading & closes the storage stream,
	// 2. CleanupBurnedZKObject deletes the ZK blob after streaming completes,
	// 3. releaseBurn() releases the burn lease.
	var burnedZKObjectKey string
	defer func() {
		if burnedZKObjectKey != "" {
			h.service.CleanupBurnedZKObject(context.Background(), burnedZKObjectKey)
		}
	}()

	// P0-2: Preflight storage/stream BEFORE ConsumeDownloadSlot, BEFORE AtomicConsumeAndBurnShare,
	// and BEFORE writing HTTP 200/206 headers so transient S3 errors or missing blobs
	// return clean 404/500 JSON and NEVER destroy a burn-after-read share or its ZK blob.
	prepared, err := h.service.PreparePublicShareStream(streamCtx, target, byteRange)
	if err != nil {
		writeShareError(c, err)
		return
	}
	defer prepared.Close()

	// For non-burn shares, atomically enforce limit & expiration right after preflight.
	// For burn-after-read shares, atomically validate & delete the share row in ONE DB tx
	// synchronously on the first authenticated payload byte (or post-loop for 0-byte files).
	if !isBurn {
		if err := h.service.ConsumeDownloadSlot(token); err != nil {
			writeShareError(c, err)
			return
		}
	}

	hasBurnPassword := isBurn && target.Share != nil && target.Share.PasswordHash != ""
	var (
		burnedOnce sync.Once
		burnErr    error
	)
	burnNow := func() error {
		burnedOnce.Do(func() {
			zkKey, bErr := h.service.AtomicConsumeAndBurnShare(token)
			if bErr != nil {
				if !errors.Is(bErr, services.ErrShareExpired) &&
					!errors.Is(bErr, services.ErrShareLimitReached) &&
					!errors.Is(bErr, services.ErrShareNotFound) {
					log.Printf("Warning: failed to atomically consume & burn share %s before first-byte write: %v", token, bErr)
				}
				burnErr = bErr
				return
			}
			burnedZKObjectKey = zkKey
		})
		return burnErr
	}

	tracker := &downstreamTrackingWriter{
		ctx: streamCtx,
		dst: c.Writer,
	}
	if isBurn {
		// P1-1 / P1-2: Fail-closed first-byte atomic burn — runs synchronously on the very first
		// authenticated payload byte BEFORE writing byte 1 to c.Writer. If AtomicConsumeAndBurnShare
		// returns an error, Write aborts immediately with ZERO payload bytes written and the handler
		// returns 503/410 JSON without clearing the unlock cookie or sending 200 OK.
		tracker.onFirstWrite = func() error {
			if err := burnNow(); err != nil {
				return err
			}
			if hasBurnPassword {
				h.clearShareUnlockCookie(c, token)
			}
			return nil
		}
	}

	if target.IsZip {
		zipName := "folder.zip"
		if target.FolderName != "" {
			zipName = target.FolderName + ".zip"
		}
		c.Header("Content-Type", "application/zip")
		c.Header("Content-Disposition", utils.FormatContentDisposition(false, zipName))
		c.Header("Accept-Ranges", "none")
		c.Header("X-Content-Type-Options", "nosniff")
		c.Status(http.StatusOK)
	} else {
		if target.IsZK {
			c.Header("Content-Type", "application/octet-stream")
			c.Header("X-0x40-ZK", "1")
			c.Header("X-0x40-Object-Key", target.ZKObjectKey)
			c.Header("Content-Disposition", utils.FormatContentDisposition(false, target.Share.ZKFileName))
		} else {
			mimeType := target.File.MimeType
			if mimeType == "" {
				mimeType = "application/octet-stream"
			}
			c.Header("Content-Type", mimeType)
			c.Header("Content-Disposition", utils.FormatContentDisposition(false, target.File.OriginalName))
			if strings.HasPrefix(strings.ToLower(mimeType), "image/svg") {
				c.Header("Content-Security-Policy", svgSandboxCSP)
			}
		}

		if isBurn || (!target.IsZK && target.File != nil && (target.File.IsCompressed || prepared.IsCompressed())) {
			c.Header("Accept-Ranges", "none")
		} else {
			c.Header("Accept-Ranges", "bytes")
		}
		c.Header("X-Content-Type-Options", "nosniff")

		if !isBurn && hasRange && byteRange != nil && prepared.IsRange() {
			contentLen := byteRange.End - byteRange.Start + 1
			c.Header("Content-Range", fmt.Sprintf("bytes %d-%d/%d", byteRange.Start, byteRange.End, totalSize))
			c.Header("Content-Length", strconv.FormatInt(contentLen, 10))
			c.Status(http.StatusPartialContent)
		} else {
			c.Header("Content-Length", strconv.FormatInt(totalSize, 10))
			c.Status(http.StatusOK)
		}
	}

	streamErr := prepared.StreamTo(tracker)
	if streamErr != nil {
		if target.IsZip {
			log.Printf("Warning: download shared folder zip %s failed: %v", token, streamErr)
		} else {
			log.Printf("Warning: download shared file %s failed: %v", token, streamErr)
		}
	}

	if tracker.firstWriteErr != nil {
		if tracker.writtenBytes == 0 && !c.Writer.Written() {
			clearPreparedDownloadHeaders(c)
			writeShareError(c, tracker.firstWriteErr)
		}
		return
	}

	if isBurn && (streamErr == nil || tracker.writtenBytes > 0 || tracker.firstWritten) {
		// Handles 0-byte empty files (where Write was never called); no-op when already burned in onFirstWrite.
		if bErr := burnNow(); bErr != nil {
			if tracker.writtenBytes == 0 && !c.Writer.Written() {
				clearPreparedDownloadHeaders(c)
				writeShareError(c, bErr)
			}
			return
		}
		// For 0-byte empty files (where Write was never called), clear the unlock cookie
		// after burn fires and before headers are flushed.
		if hasBurnPassword && !tracker.firstWritten && !c.Writer.Written() {
			h.clearShareUnlockCookie(c, token)
			c.Writer.WriteHeaderNow()
		}
		return
	}

	// Upstream storage/AEAD failed (or fencing was lost) before any payload byte was written:
	// preserve share & unlock cookie and return a clean JSON error instead of an empty 200 response.
	if streamErr != nil && tracker.writtenBytes == 0 && tracker.writeErr == nil && !c.Writer.Written() {
		clearPreparedDownloadHeaders(c)
		writeShareError(c, streamErr)
	}
}

// ThumbnailSharedFile streams the decrypted JPEG thumbnail for an image inside an active,
// unlocked, preview-enabled public file or folder share.
// GET /api/public/share/:token/thumbnail/:file_id
func (h *ShareHandler) ThumbnailSharedFile(c *gin.Context) {
	token := c.Param("token")
	fileID, err := uuid.Parse(c.Param("file_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid file ID"})
		return
	}
	unlocked := h.isShareUnlocked(c, token)

	thumbBytes, err := h.service.GetSharedFileThumbnail(c.Request.Context(), token, fileID, unlocked)
	if err != nil {
		writeShareError(c, err)
		return
	}

	c.Header("Content-Type", "image/jpeg")
	c.Header("Content-Length", strconv.Itoa(len(thumbBytes)))
	c.Header("Cache-Control", "private, max-age=300")
	c.Header("X-Content-Type-Options", "nosniff")
	c.Data(http.StatusOK, "image/jpeg", thumbBytes)
}
