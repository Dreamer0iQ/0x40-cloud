package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	ChunkUploadThreshold int64         = 5 * 1024 * 1024 // 5 MiB: files > 5 MiB use resumable chunked upload
	DefaultChunkSize     int64         = 5 * 1024 * 1024 // 5 MiB chunks
	minServerChunkSize   int64         = 1024            // 1 KiB lower bound for server-reported ChunkSize
	maxServerChunkSize   int64         = 64 << 20        // 64 MiB upper bound for server-reported ChunkSize
	maxJSONResponseBytes int64         = 32 << 20        // 32 MiB cap for JSON API responses
	MaxChunkRetries                    = 3
	MaxHTTPRetries                     = 3
	MaxRetryBackoff                    = 30 * time.Second
	MaxRetryAfterDelay                 = 5 * time.Minute
	UploadSessionMaxAge                = 24 * time.Hour
	ZeroUUID                           = "00000000-0000-0000-0000-000000000000"
	defaultFileListPageSize            = 1000
)

var (
	errRedirectBlocked = errors.New("redirect blocked by security policy")

	// ErrPreconditionFailed is returned when the server rejects a conditional
	// upload or delete with HTTP 412 Precondition Failed due to a concurrent
	// remote modification (If-Match / If-None-Match / X-Expected-SHA256 mismatch).
	ErrPreconditionFailed = errors.New("precondition failed: remote file was modified concurrently")
)

// ProgressFunc receives cumulative bytes transferred and total expected bytes (-1 if unknown).
type ProgressFunc func(transferred, total int64)

// APIError represents an HTTP error response from the 0x40 Cloud API.
type APIError struct {
	StatusCode int
	Message    string
	Body       string
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	msg := sanitizeTerminalString(e.Message)
	if msg != "" {
		return fmt.Sprintf("API error (%d): %s", e.StatusCode, msg)
	}
	return fmt.Sprintf("API error (%d): %s", e.StatusCode, http.StatusText(e.StatusCode))
}

func (e *APIError) Unwrap() error {
	if e != nil && e.StatusCode == http.StatusPreconditionFailed {
		return ErrPreconditionFailed
	}
	return nil
}

func isAPIStatus(err error, status int) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == status
}

func isRetryableError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errRedirectBlocked) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode == http.StatusTooManyRequests || apiErr.StatusCode >= 500
	}
	return true
}

func isRetryableJSONStatus(method string, status int) bool {
	if status == http.StatusTooManyRequests {
		return true
	}
	if status == http.StatusBadGateway || status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout {
		return true
	}
	if status >= 500 && (method == http.MethodGet || method == http.MethodHead || method == http.MethodPut || method == http.MethodDelete) {
		return true
	}
	return false
}

// parseRetryAfter parses an HTTP Retry-After header containing either
// non-negative delay-seconds or an HTTP-date (RFC1123, RFC850, ANSI C).
func parseRetryAfter(raw string, now time.Time) (time.Duration, bool) {
	val := strings.TrimSpace(raw)
	if val == "" {
		return 0, false
	}
	if secs, err := strconv.ParseInt(val, 10, 64); err == nil {
		if secs < 0 {
			secs = 0
		}
		d := time.Duration(secs) * time.Second
		if d > MaxRetryAfterDelay {
			d = MaxRetryAfterDelay
		}
		return d, true
	}
	if t, err := http.ParseTime(val); err == nil {
		d := t.Sub(now)
		if d < 0 {
			d = 0
		}
		if d > MaxRetryAfterDelay {
			d = MaxRetryAfterDelay
		}
		return d, true
	}
	return 0, false
}

// User matches backend models.UserResponse from GET /api/auth/me.
type User struct {
	ID           uint      `json:"id"`
	Username     string    `json:"username"`
	Email        string    `json:"email"`
	Role         string    `json:"role"`
	IsActive     bool      `json:"is_active"`
	StorageLimit int64     `json:"storage_limit"`
	TOTPEnabled  bool      `json:"totp_enabled"`
	CreatedAt    time.Time `json:"created_at"`
}

// StorageStats matches backend models.StorageStats from GET /api/files/storage.
type StorageStats struct {
	TotalUsed      int64  `json:"total_used"`
	ImageSize      int64  `json:"image_size"`
	VideoSize      int64  `json:"video_size"`
	AudioSize      int64  `json:"audio_size"`
	DocSize        int64  `json:"doc_size"`
	OtherSize      int64  `json:"other_size"`
	TrashSize      int64  `json:"trash_size"`
	VersionsSize   int64  `json:"versions_size"`
	Limit          int64  `json:"limit"`
	PhysicalTotal  int64  `json:"physical_total"`
	PhysicalFree   int64  `json:"physical_free"`
	StorageBackend string `json:"storage_backend"`
}

// FileItem matches backend models.File JSON representation.
type FileItem struct {
	ID               string    `json:"id"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
	UserID           uint      `json:"user_id"`
	Filename         string    `json:"filename"`
	OriginalName     string    `json:"original_name"`
	StorageBackend   string    `json:"storage_backend"`
	VirtualPath      string    `json:"virtual_path"`
	FolderName       string    `json:"folder_name"`
	SHA256           string    `json:"sha256"`
	MimeType         string    `json:"mime_type"`
	Size             int64     `json:"size"`
	EncryptedSize    int64     `json:"encrypted_size"`
	HasThumbnail     bool      `json:"has_thumbnail"`
	IsStarred        bool      `json:"is_starred"`
	IsE2EE           bool      `json:"is_e2ee"`
	PQKeyFingerprint string    `json:"pq_key_fingerprint,omitempty"`
}

// FileVersion matches backend models.FileVersion JSON representation.
type FileVersion struct {
	ID             string    `json:"id"`
	FileID         string    `json:"file_id"`
	UserID         uint      `json:"user_id"`
	VersionNumber  int       `json:"version_number"`
	StorageBackend string    `json:"storage_backend"`
	SHA256         string    `json:"sha256"`
	MimeType       string    `json:"mime_type"`
	Size           int64     `json:"size"`
	EncryptedSize  int64     `json:"encrypted_size"`
	CreatedAt      time.Time `json:"created_at"`
}

// FileVersionsResponse matches GET /api/files/:id/versions.
type FileVersionsResponse struct {
	FileID   string        `json:"file_id"`
	Current  *FileItem     `json:"current,omitempty"`
	Versions []FileVersion `json:"versions"`
}

// DownloadStream wraps a file download HTTP stream together with response metadata,
// including v2.3.0 Post-Quantum E2EE headers.
type DownloadStream struct {
	Body          io.ReadCloser
	Filename      string
	ContentLength int64
	IsE2EE        bool
	ObjectKey     string
	PQFingerprint string
	SHA256        string
}

// IsDir reports whether the item represents a folder.
func (f FileItem) IsDir() bool {
	return f.MimeType == "inode/directory"
}

// FullPath returns the normalized virtual path + original name (e.g. "/backups/db.sql").
func (f FileItem) FullPath() string {
	dir := normalizeDirPath(f.VirtualPath)
	if f.OriginalName == "" {
		return dir
	}
	return dir + strings.TrimPrefix(f.OriginalName, "/")
}

// CreateShareRequest matches backend models.CreateShareRequest.
type CreateShareRequest struct {
	Password      string     `json:"password,omitempty"`
	Limit         *int       `json:"limit,omitempty"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	AllowPreview  *bool      `json:"allow_preview,omitempty"`
	BurnAfterRead bool       `json:"burn_after_read,omitempty"`
}

// CreateFolderShareRequest matches backend models.CreateFolderShareRequest.
type CreateFolderShareRequest struct {
	Path          string     `json:"path"`
	Password      string     `json:"password,omitempty"`
	Limit         *int       `json:"limit,omitempty"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	AllowPreview  *bool      `json:"allow_preview,omitempty"`
	BurnAfterRead bool       `json:"burn_after_read,omitempty"`
}

// SharedFile matches backend models.SharedFile JSON representation.
type SharedFile struct {
	ID            uint       `json:"id"`
	Token         string     `json:"token"`
	ShareType     string     `json:"share_type"`
	FileID        *string    `json:"file_id,omitempty"`
	FolderPath    string     `json:"folder_path,omitempty"`
	FolderName    string     `json:"folder_name,omitempty"`
	HasPassword   bool       `json:"has_password"`
	AllowPreview  bool       `json:"allow_preview"`
	BurnAfterRead bool       `json:"burn_after_read"`
	Downloads     int        `json:"downloads"`
	Limit         *int       `json:"limit"`
	ExpiresAt     *time.Time `json:"expires_at"`
	CreatedAt     time.Time  `json:"created_at"`
}

type InitUploadRequest struct {
	Filename    string `json:"filename"`
	Size        int64  `json:"size"`
	MimeType    string `json:"mime_type"`
	VirtualPath string `json:"virtual_path"`
	FolderName  string `json:"folder_name,omitempty"`
	ChunkSize   int64  `json:"chunk_size"`
	SHA256      string `json:"sha256,omitempty"`
}

type UploadStatusResponse struct {
	UploadID       string    `json:"upload_id"`
	ChunkSize      int64     `json:"chunk_size"`
	TotalChunks    int       `json:"total_chunks"`
	UploadedChunks []int     `json:"uploaded_chunks"`
	Deduplicated   bool      `json:"deduplicated,omitempty"`
	File           *FileItem `json:"file,omitempty"`
}

type ChunkUploadResponse struct {
	ChunkIndex    int `json:"chunk_index"`
	UploadedCount int `json:"uploaded_count"`
	TotalChunks   int `json:"total_chunks"`
}

// UploadOptions provides optional local file metadata for SHA-256 deduplication,
// persistent resumable upload sessions, and optimistic concurrency preconditions.
type UploadOptions struct {
	LocalPath            string
	ModTimeUnixNano      int64
	SHA256               string
	UploadsPath          string
	StatCachePath        string
	ExpectedRemoteSHA256 string
	RequireNotExists     bool
}

func applyPreconditionHeaders(h http.Header, expectedSHA256 string, requireNotExists bool) {
	if h == nil {
		return
	}
	if exp := strings.TrimSpace(expectedSHA256); exp != "" {
		h.Set("If-Match", `"`+exp+`"`)
		h.Set("X-Expected-SHA256", exp)
		return
	}
	if requireNotExists {
		h.Set("If-None-Match", "*")
	}
}

// UploadResult holds the uploaded FileItem along with deduplication and resume stats.
type UploadResult struct {
	File          *FileItem
	Size          int64
	Deduplicated  bool
	ResumedChunks int
}

// Client communicates with a 0x40 Cloud server over HTTP(S) using Bearer token auth.
type Client struct {
	BaseURL          string
	Token            string
	HTTPClient       *http.Client
	ChunkSize        int64
	ChunkThreshold   int64
	RetryBaseDelay   time.Duration
	UserAgent        string
	Now              func() time.Time
	Sleep            func(time.Duration)
	UploadsStatePath string
	StatCachePath    string
}

func canonicalHostPort(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return net.JoinHostPort(host, port)
}

func strictAPIRedirectCheck(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return fmt.Errorf("%w: stopped after 10 redirects", errRedirectBlocked)
	}
	if len(via) == 0 || via[0] == nil || via[0].URL == nil || req == nil || req.URL == nil {
		return fmt.Errorf("%w: missing redirect URL", errRedirectBlocked)
	}
	orig := via[0].URL
	next := req.URL
	if !strings.EqualFold(orig.Scheme, next.Scheme) {
		return fmt.Errorf("%w: refusing scheme change (%s -> %s)", errRedirectBlocked, orig.Scheme, next.Scheme)
	}
	if canonicalHostPort(orig) != canonicalHostPort(next) {
		return fmt.Errorf("%w: refusing cross-origin redirect (%s -> %s)", errRedirectBlocked, orig.Host, next.Host)
	}
	return nil
}

// DefaultHTTPClient returns an http.Client suitable for streaming large uploads/downloads
// with strict redirect enforcement to prevent Bearer token leakage across scheme or origin changes.
func DefaultHTTPClient() *http.Client {
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		ResponseHeaderTimeout: 2 * time.Minute,
	}
	return &http.Client{
		Transport:     transport,
		CheckRedirect: strictAPIRedirectCheck,
	}
}

// NewClient constructs a validated 0x40 API client.
func NewClient(baseURL, token string, httpClient *http.Client) (*Client, error) {
	normURL, err := normalizeServerURL(baseURL, nil)
	if err != nil {
		return nil, err
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, errors.New("authentication token is required")
	}
	if httpClient == nil {
		httpClient = DefaultHTTPClient()
	} else {
		copied := *httpClient
		origCheck := copied.CheckRedirect
		copied.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if err := strictAPIRedirectCheck(req, via); err != nil {
				return err
			}
			if origCheck != nil {
				return origCheck(req, via)
			}
			return nil
		}
		httpClient = &copied
	}
	return &Client{
		BaseURL:        normURL,
		Token:          token,
		HTTPClient:     httpClient,
		ChunkSize:      DefaultChunkSize,
		ChunkThreshold: ChunkUploadThreshold,
		RetryBaseDelay: 500 * time.Millisecond,
		UserAgent:      "0x40-cli/" + Version,
	}, nil
}

func (c *Client) chunkSize() int64 {
	if c.ChunkSize > 0 {
		return c.ChunkSize
	}
	return DefaultChunkSize
}

func (c *Client) chunkThreshold() int64 {
	if c.ChunkThreshold > 0 {
		return c.ChunkThreshold
	}
	return ChunkUploadThreshold
}

func (c *Client) retryBaseDelay() time.Duration {
	if c.RetryBaseDelay > 0 {
		return c.RetryBaseDelay
	}
	return 500 * time.Millisecond
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

const (
	finalizeResponseHeaderTimeout = 10 * time.Minute // matches Caddyfile 10m response_header_timeout for chunked /complete finalization
	cancelUploadTimeout           = 10 * time.Second
	uploadsLockTimeout            = 5 * time.Second
	uploadsLockRetryInterval      = 10 * time.Millisecond
)

func (c *Client) sleepContext(ctx context.Context, d time.Duration) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if d <= 0 {
		return nil
	}
	if c.Sleep != nil {
		c.Sleep(d)
		if ctx != nil {
			return ctx.Err()
		}
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	if ctx == nil {
		<-timer.C
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// completeUploadHTTPClient returns an http.Client with at least a 10-minute
// ResponseHeaderTimeout for chunked upload /complete calls (which reassemble,
// hash, encrypt, and upload multi-GB objects on the server), without mutating
// c.HTTPClient or extending timeouts on normal fast API requests.
func (c *Client) completeUploadHTTPClient() (*http.Client, func()) {
	if c.HTTPClient == nil {
		return DefaultHTTPClient(), func() {}
	}
	tr, ok := c.HTTPClient.Transport.(*http.Transport)
	if !ok || tr == nil {
		return c.HTTPClient, func() {}
	}
	if tr.ResponseHeaderTimeout == 0 || tr.ResponseHeaderTimeout >= finalizeResponseHeaderTimeout {
		return c.HTTPClient, func() {}
	}
	clonedTr := tr.Clone()
	clonedTr.ResponseHeaderTimeout = finalizeResponseHeaderTimeout
	copiedClient := *c.HTTPClient
	copiedClient.Transport = clonedTr
	return &copiedClient, clonedTr.CloseIdleConnections
}

// retryDelay computes exponential jittered backoff, honoring server-provided
// Retry-After when present.
func (c *Client) retryDelay(attempt int, retryAfter time.Duration, hasRetryAfter bool) time.Duration {
	if hasRetryAfter && retryAfter > 0 {
		jitterCap := retryAfter / 10
		if jitterCap > 250*time.Millisecond {
			jitterCap = 250 * time.Millisecond
		}
		if jitterCap > 0 {
			return retryAfter + time.Duration(rand.Int64N(int64(jitterCap)+1))
		}
		return retryAfter
	}

	if attempt < 1 {
		attempt = 1
	}
	shift := attempt - 1
	if shift > 10 {
		shift = 10
	}
	exp := c.retryBaseDelay() * time.Duration(1<<shift)
	if exp > MaxRetryBackoff {
		exp = MaxRetryBackoff
	}
	half := exp / 2
	if half <= 0 {
		return exp
	}
	return half + time.Duration(rand.Int64N(int64(half)+1))
}

func (c *Client) newRequest(method, apiPath string, body io.Reader) (*http.Request, error) {
	return c.newRequestWithContext(context.Background(), method, apiPath, body)
}

func (c *Client) newRequestWithContext(ctx context.Context, method, apiPath string, body io.Reader) (*http.Request, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	fullURL := c.BaseURL + apiPath
	req, err := http.NewRequestWithContext(ctx, method, fullURL, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	return req, nil
}

func decodeBoundedJSON(r io.Reader, limit int64, dst any) error {
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return err
	}
	if int64(len(raw)) > limit {
		return fmt.Errorf("JSON response exceeds safety limit of %d bytes", limit)
	}
	return json.Unmarshal(raw, dst)
}

func validateUploadStatus(status *UploadStatusResponse, totalSize int64) error {
	if status == nil {
		return errors.New("server returned nil chunked upload session")
	}
	if err := validateAPIPathID("upload_id", status.UploadID); err != nil {
		return fmt.Errorf("server returned invalid chunked upload session: %w", err)
	}
	if status.ChunkSize < minServerChunkSize || status.ChunkSize > maxServerChunkSize {
		return fmt.Errorf("server returned out-of-bounds chunk_size %d (allowed %d..%d)", status.ChunkSize, minServerChunkSize, maxServerChunkSize)
	}
	var wantChunks int64
	if totalSize == 0 {
		wantChunks = 1
	} else {
		wantChunks = (totalSize + status.ChunkSize - 1) / status.ChunkSize
	}
	if status.TotalChunks <= 0 || int64(status.TotalChunks) != wantChunks {
		return fmt.Errorf("server returned invalid total_chunks %d for size %d and chunk_size %d (expected %d)", status.TotalChunks, totalSize, status.ChunkSize, wantChunks)
	}
	return nil
}

func parseAPIError(resp *http.Response) error {
	return parseAPIErrorAt(resp, time.Now())
}

func parseAPIErrorAt(resp *http.Response, now time.Time) error {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	bodyText := strings.TrimSpace(string(raw))

	var payload struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	msg := ""
	if len(raw) > 0 && json.Unmarshal(raw, &payload) == nil {
		if payload.Error != "" {
			msg = payload.Error
		} else if payload.Message != "" {
			msg = payload.Message
		}
	}
	if msg == "" {
		if bodyText != "" {
			msg = bodyText
		} else {
			msg = http.StatusText(resp.StatusCode)
		}
	}

	retryAfter, _ := parseRetryAfter(resp.Header.Get("Retry-After"), now)
	return &APIError{
		StatusCode: resp.StatusCode,
		Message:    msg,
		Body:       bodyText,
		RetryAfter: retryAfter,
	}
}

func (c *Client) doJSON(method, apiPath string, reqBody any, dst any) error {
	return c.doJSONContext(context.Background(), method, apiPath, reqBody, dst)
}

func (c *Client) doJSONContext(ctx context.Context, method, apiPath string, reqBody any, dst any) error {
	return c.doJSONWithClientContext(ctx, c.HTTPClient, method, apiPath, reqBody, dst)
}

func (c *Client) doJSONWithClientContext(ctx context.Context, httpClient *http.Client, method, apiPath string, reqBody any, dst any) error {
	return c.doJSONWithHeadersContext(ctx, httpClient, method, apiPath, nil, reqBody, dst)
}

func (c *Client) doJSONWithHeadersContext(ctx context.Context, httpClient *http.Client, method, apiPath string, extraHeaders http.Header, reqBody any, dst any) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if httpClient == nil {
		httpClient = c.HTTPClient
	}
	var encoded []byte
	if reqBody != nil {
		var err error
		encoded, err = json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("failed to marshal request JSON: %w", err)
		}
	}

	var lastErr error
	var lastRetryAfter time.Duration
	var hasRetryAfter bool

	for attempt := 0; attempt <= MaxHTTPRetries; attempt++ {
		if attempt > 0 {
			if err := c.sleepContext(ctx, c.retryDelay(attempt, lastRetryAfter, hasRetryAfter)); err != nil {
				return err
			}
		}
		lastRetryAfter = 0
		hasRetryAfter = false

		var bodyReader io.Reader
		if encoded != nil {
			bodyReader = bytes.NewReader(encoded)
		}

		req, err := c.newRequestWithContext(ctx, method, apiPath, bodyReader)
		if err != nil {
			return err
		}
		if reqBody != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Accept", "application/json")
		for k, vals := range extraHeaders {
			for _, v := range vals {
				req.Header.Set(k, v)
			}
		}

		resp, err := httpClient.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("request %s %s failed: %w", method, apiPath, err)
			if !isRetryableError(err) {
				return lastErr
			}
			if method == http.MethodGet || method == http.MethodHead || method == http.MethodPut || method == http.MethodDelete {
				continue
			}
			return lastErr
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if dst != nil {
				decErr := decodeBoundedJSON(resp.Body, maxJSONResponseBytes, dst)
				_ = resp.Body.Close()
				if decErr != nil {
					return fmt.Errorf("failed to decode JSON response from %s %s: %w", method, apiPath, decErr)
				}
				return nil
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxJSONResponseBytes))
			_ = resp.Body.Close()
			return nil
		}

		rawRetryHeader := resp.Header.Get("Retry-After")
		apiErr := parseAPIErrorAt(resp, c.now())
		_ = resp.Body.Close()
		lastErr = apiErr
		if isRetryableJSONStatus(method, resp.StatusCode) && attempt < MaxHTTPRetries {
			if d, ok := parseRetryAfter(rawRetryHeader, c.now()); ok {
				lastRetryAfter = d
				hasRetryAfter = true
			}
			continue
		}
		return apiErr
	}

	return lastErr
}

// GetMe calls GET /api/auth/me and returns the authenticated user profile.
func (c *Client) GetMe() (*User, error) {
	var user User
	if err := c.doJSON(http.MethodGet, "/api/auth/me", nil, &user); err != nil {
		return nil, err
	}
	return &user, nil
}

// GetStorageStats calls GET /api/files/storage and returns storage usage and backend info.
func (c *Client) GetStorageStats() (*StorageStats, error) {
	var stats StorageStats
	if err := c.doJSON(http.MethodGet, "/api/files/storage", nil, &stats); err != nil {
		return nil, err
	}
	return &stats, nil
}

// ListByPath calls GET /api/files/by-path?path=<path>.
func (c *Client) ListByPath(remotePath string) ([]FileItem, error) {
	return c.ListByPathContext(context.Background(), remotePath)
}

// ListByPathContext calls GET /api/files/by-path?path=<path> honoring ctx cancellation.
func (c *Client) ListByPathContext(ctx context.Context, remotePath string) ([]FileItem, error) {
	clean, err := sanitizeVirtualPath(remotePath)
	if err != nil {
		return nil, err
	}
	q := url.Values{}
	q.Set("path", normalizeDirPath(clean))

	var resp struct {
		Files []FileItem `json:"files"`
	}
	if err := c.doJSONContext(ctx, http.MethodGet, "/api/files/by-path?"+q.Encode(), nil, &resp); err != nil {
		return nil, err
	}
	if resp.Files == nil {
		return []FileItem{}, nil
	}
	return resp.Files, nil
}

// ListFiles calls paginated GET /api/files?limit=1000&offset=<N> and returns all
// non-deleted files and folder markers without hitting the 32 MiB single-response cap.
func (c *Client) ListFiles() ([]FileItem, error) {
	return c.ListFilesContext(context.Background())
}

// ListFilesContext calls paginated GET /api/files?limit=1000&offset=<N> honoring ctx
// cancellation. Loops while has_more == true and falls back cleanly when talking to
// older servers that omit has_more.
func (c *Client) ListFilesContext(ctx context.Context) ([]FileItem, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	offset := 0
	var all []FileItem
	seenIDs := make(map[string]struct{})

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		q := url.Values{}
		q.Set("limit", strconv.Itoa(defaultFileListPageSize))
		q.Set("offset", strconv.Itoa(offset))

		var resp struct {
			Files   []FileItem `json:"files"`
			HasMore *bool      `json:"has_more,omitempty"`
			Total   *int64     `json:"total,omitempty"`
		}
		if err := c.doJSONContext(ctx, http.MethodGet, "/api/files?"+q.Encode(), nil, &resp); err != nil {
			return nil, err
		}

		for _, item := range resp.Files {
			if item.ID != "" {
				if _, dup := seenIDs[item.ID]; dup {
					continue
				}
				seenIDs[item.ID] = struct{}{}
			}
			all = append(all, item)
		}

		// Older servers ignore ?limit=&offset= and omit "has_more" -> return page 1 cleanly.
		// Also break if has_more is false or an empty page is returned (guard against loops).
		if resp.HasMore == nil || !*resp.HasMore || len(resp.Files) == 0 {
			break
		}
		offset += len(resp.Files)
	}

	if all == nil {
		return []FileItem{}, nil
	}
	return all, nil
}

// GetAllFiles calls paginated GET /api/files and returns all non-deleted files and folder markers.
func (c *Client) GetAllFiles() ([]FileItem, error) {
	return c.ListFilesContext(context.Background())
}

// GetAllFilesContext calls paginated GET /api/files honoring ctx cancellation.
func (c *Client) GetAllFilesContext(ctx context.Context) ([]FileItem, error) {
	return c.ListFilesContext(ctx)
}

// CreateFolder calls POST /api/files/folder to create a single folder under parentPath.
func (c *Client) CreateFolder(parentPath, name string) (*FileItem, error) {
	return c.CreateFolderContext(context.Background(), parentPath, name)
}

// CreateFolderContext calls POST /api/files/folder honoring ctx cancellation.
func (c *Client) CreateFolderContext(ctx context.Context, parentPath, name string) (*FileItem, error) {
	cleanParent, err := sanitizeVirtualPath(parentPath)
	if err != nil {
		return nil, err
	}
	cleanName, err := sanitizeFilename(name)
	if err != nil {
		return nil, err
	}

	reqBody := struct {
		Path string `json:"path"`
		Name string `json:"name"`
	}{
		Path: normalizeDirPath(cleanParent),
		Name: cleanName,
	}

	var resp struct {
		Folder FileItem `json:"folder"`
	}
	if err := c.doJSONContext(ctx, http.MethodPost, "/api/files/folder", reqBody, &resp); err != nil {
		return nil, err
	}
	return &resp.Folder, nil
}

// EnsureFolderPath creates each missing segment of remotePath (e.g. "/a/b/c").
// Existing folders (HTTP 409 Conflict) are ignored cleanly. Returns created=true if
// the final leaf segment was newly created.
func (c *Client) EnsureFolderPath(remotePath string) (created bool, err error) {
	clean, err := sanitizeVirtualPath(remotePath)
	if err != nil {
		return false, err
	}
	trimmed := strings.Trim(clean, "/")
	if trimmed == "" {
		return false, nil
	}

	segments := strings.Split(trimmed, "/")
	cur := "/"
	for i, seg := range segments {
		_, createErr := c.CreateFolder(cur, seg)
		if createErr != nil {
			if isAPIStatus(createErr, http.StatusConflict) {
				if i == len(segments)-1 {
					created = false
				}
			} else {
				return false, fmt.Errorf("failed to create folder %s%s: %w", cur, seg, createErr)
			}
		} else if i == len(segments)-1 {
			created = true
		}
		cur = cur + seg + "/"
	}
	return created, nil
}

type progressReader struct {
	r      io.Reader
	base   int64
	read   int64
	total  int64
	notify ProgressFunc
}

func (p *progressReader) Read(buf []byte) (int, error) {
	n, err := p.r.Read(buf)
	if n > 0 {
		p.read += int64(n)
		if p.notify != nil {
			p.notify(p.base+p.read, p.total)
		}
	}
	return n, err
}

// persistedUploadSession tracks an active chunked upload session in uploads.json
// so interrupted uploads can query /api/files/uploads/:id/status and resume only
// missing chunks.
type persistedUploadSession struct {
	UploadID        string    `json:"upload_id"`
	ServerURL       string    `json:"server_url"`
	LocalPath       string    `json:"local_path"`
	RemotePath      string    `json:"remote_path"`
	Size            int64     `json:"size"`
	ModTimeUnixNano int64     `json:"mod_time_unix_nano"`
	ChunkSize       int64     `json:"chunk_size"`
	CreatedAt       time.Time `json:"created_at"`
}

func makeUploadSessionKey(serverURL, absLocalPath, remotePath string, size, modTimeUnixNano int64) string {
	return fmt.Sprintf("%s|%s|%d|%d|%s", serverURL, absLocalPath, size, modTimeUnixNano, remotePath)
}

var uploadsProcessMu sync.Mutex

// withUploadsLock serializes read-modify-write updates to uploads.json both
// across goroutines in-process and across concurrent CLI processes via an OS
// advisory lock on <storePath>.lock.
func withUploadsLock(storePath string, fn func()) {
	uploadsProcessMu.Lock()
	defer uploadsProcessMu.Unlock()

	dir := filepath.Dir(storePath)
	if dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o700)
	}
	lockPath := storePath + ".lock"
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		fn()
		return
	}
	defer f.Close()

	deadline := time.Now().Add(uploadsLockTimeout)
	locked := false
	for {
		lockErr := lockFileNonBlocking(f)
		if lockErr == nil {
			locked = true
			break
		}
		if !errors.Is(lockErr, errLockBusy) || time.Now().After(deadline) {
			break
		}
		time.Sleep(uploadsLockRetryInterval)
	}
	if locked {
		defer func() { _ = unlockFile(f) }()
	}
	fn()
}

func loadUploadSessionsUnlocked(storePath string, now time.Time) map[string]persistedUploadSession {
	out := make(map[string]persistedUploadSession)
	if strings.TrimSpace(storePath) == "" {
		return out
	}
	st, err := os.Lstat(storePath)
	if err != nil || !st.Mode().IsRegular() {
		return out
	}
	f, err := os.Open(storePath)
	if err != nil {
		return out
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, maxStatCacheBytes+1))
	_ = f.Close()
	if readErr != nil || int64(len(raw)) > maxStatCacheBytes || len(strings.TrimSpace(string(raw))) == 0 {
		return out
	}
	var decoded map[string]persistedUploadSession
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return out
	}
	cutoff := now.Add(-UploadSessionMaxAge)
	for k, sess := range decoded {
		if sess.UploadID == "" {
			continue
		}
		if !sess.CreatedAt.IsZero() && sess.CreatedAt.Before(cutoff) {
			continue
		}
		out[k] = sess
	}
	return out
}

func loadUploadSessions(storePath string, now time.Time) map[string]persistedUploadSession {
	if strings.TrimSpace(storePath) == "" {
		return make(map[string]persistedUploadSession)
	}
	var out map[string]persistedUploadSession
	withUploadsLock(storePath, func() {
		out = loadUploadSessionsUnlocked(storePath, now)
	})
	return out
}

func saveUploadSession(storePath, key string, sess persistedUploadSession, now time.Time) {
	if strings.TrimSpace(storePath) == "" || key == "" || sess.UploadID == "" {
		return
	}
	withUploadsLock(storePath, func() {
		sessions := loadUploadSessionsUnlocked(storePath, now)
		sessions[key] = sess
		_ = writeJSONFileAtomic(storePath, ".0x40-uploads-*.tmp", 0o600, sessions)
	})
}

func deleteUploadSession(storePath, key string, now time.Time) {
	if strings.TrimSpace(storePath) == "" || key == "" {
		return
	}
	withUploadsLock(storePath, func() {
		sessions := loadUploadSessionsUnlocked(storePath, now)
		if _, ok := sessions[key]; !ok {
			return
		}
		delete(sessions, key)
		_ = writeJSONFileAtomic(storePath, ".0x40-uploads-*.tmp", 0o600, sessions)
	})
}

// GetUploadStatus calls GET /api/files/uploads/:upload_id/status to discover
// which chunks have already been persisted on the server.
func (c *Client) GetUploadStatus(uploadID string) (*UploadStatusResponse, error) {
	return c.GetUploadStatusContext(context.Background(), uploadID)
}

// GetUploadStatusContext calls GET /api/files/uploads/:upload_id/status honoring ctx cancellation.
func (c *Client) GetUploadStatusContext(ctx context.Context, uploadID string) (*UploadStatusResponse, error) {
	if err := validateAPIPathID("upload_id", uploadID); err != nil {
		return nil, err
	}
	statusPath := fmt.Sprintf("/api/files/uploads/%s/status", url.PathEscape(uploadID))
	var status UploadStatusResponse
	if err := c.doJSONContext(ctx, http.MethodGet, statusPath, nil, &status); err != nil {
		return nil, err
	}
	return &status, nil
}

// UploadFile uploads file using chunked resumable upload if size > ChunkThreshold,
// or direct multipart upload otherwise.
func (c *Client) UploadFile(file *os.File, filename, virtualPath string, size int64, progress ProgressFunc) (*FileItem, error) {
	res, err := c.UploadFileWithOptions(file, filename, virtualPath, size, UploadOptions{}, progress)
	if err != nil {
		return nil, err
	}
	return res.File, nil
}

// UploadFileWithOptions uploads a local file using direct multipart upload (<= threshold)
// or resumable chunked upload with pre-upload SHA-256 deduplication and persistent resume
// (> threshold).
func (c *Client) UploadFileWithOptions(file *os.File, filename, virtualPath string, size int64, opts UploadOptions, progress ProgressFunc) (*UploadResult, error) {
	return c.UploadFileWithOptionsContext(context.Background(), file, filename, virtualPath, size, opts, progress)
}

// UploadFileWithOptionsContext behaves like UploadFileWithOptions while honoring ctx cancellation.
func (c *Client) UploadFileWithOptionsContext(ctx context.Context, file *os.File, filename, virtualPath string, size int64, opts UploadOptions, progress ProgressFunc) (*UploadResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if size > c.chunkThreshold() {
		return c.UploadFileChunkedWithOptionsContext(ctx, filename, virtualPath, file, size, opts, progress)
	}
	item, err := c.uploadFileDirectWithPreconditionsContext(ctx, filename, virtualPath, file, size, opts.ExpectedRemoteSHA256, opts.RequireNotExists, progress)
	if err != nil {
		return nil, err
	}
	return &UploadResult{
		File: item,
		Size: size,
	}, nil
}

// UploadFileDirect streams a multipart upload to POST /api/files/upload (used for files <= 5 MiB).
// If r implements io.ReadSeeker, transient 429/503 responses are retried with Retry-After support.
func (c *Client) UploadFileDirect(filename, virtualPath string, r io.Reader, size int64, progress ProgressFunc) (*FileItem, error) {
	return c.UploadFileDirectContext(context.Background(), filename, virtualPath, r, size, progress)
}

// UploadFileDirectContext streams a multipart upload to POST /api/files/upload with context cancellation.
func (c *Client) UploadFileDirectContext(ctx context.Context, filename, virtualPath string, r io.Reader, size int64, progress ProgressFunc) (*FileItem, error) {
	return c.uploadFileDirectWithPreconditionsContext(ctx, filename, virtualPath, r, size, "", false, progress)
}

func (c *Client) uploadFileDirectWithPreconditionsContext(ctx context.Context, filename, virtualPath string, r io.Reader, size int64, expectedRemoteSHA256 string, requireNotExists bool, progress ProgressFunc) (*FileItem, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cleanName, err := sanitizeFilename(filename)
	if err != nil {
		return nil, err
	}
	cleanPath, err := sanitizeVirtualPath(virtualPath)
	if err != nil {
		return nil, err
	}
	cleanPath = normalizeDirPath(cleanPath)

	rs, seekable := r.(io.ReadSeeker)
	var startOffset int64
	if seekable {
		off, sErr := rs.Seek(0, io.SeekCurrent)
		if sErr == nil {
			startOffset = off
		} else {
			seekable = false
		}
	}

	maxAttempts := 1
	if seekable {
		maxAttempts = MaxHTTPRetries + 1
	}

	var lastErr error
	var lastRetryAfter time.Duration
	var hasRetryAfter bool

	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			if err := c.sleepContext(ctx, c.retryDelay(attempt, lastRetryAfter, hasRetryAfter)); err != nil {
				return nil, err
			}
			if _, sErr := rs.Seek(startOffset, io.SeekStart); sErr != nil {
				return nil, fmt.Errorf("failed to rewind upload stream for retry: %w", sErr)
			}
		}
		lastRetryAfter = 0
		hasRetryAfter = false

		item, retryAfter, gotRetryAfter, retryable, upErr := c.uploadFileDirectOnce(ctx, cleanName, cleanPath, r, size, expectedRemoteSHA256, requireNotExists, progress)
		if upErr == nil {
			return item, nil
		}
		lastErr = upErr
		if seekable && retryable && isRetryableError(upErr) && attempt+1 < maxAttempts {
			lastRetryAfter = retryAfter
			hasRetryAfter = gotRetryAfter
			continue
		}
		return nil, upErr
	}
	return nil, lastErr
}

func (c *Client) uploadFileDirectOnce(ctx context.Context, cleanName, cleanPath string, r io.Reader, size int64, expectedRemoteSHA256 string, requireNotExists bool, progress ProgressFunc) (*FileItem, time.Duration, bool, bool, error) {
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	contentType := mw.FormDataContentType()

	writeErrCh := make(chan error, 1)
	go func() {
		var wErr error
		defer func() {
			if wErr != nil {
				_ = pw.CloseWithError(wErr)
			} else {
				_ = pw.Close()
			}
			writeErrCh <- wErr
		}()

		if err := mw.WriteField("virtual_path", cleanPath); err != nil {
			wErr = err
			return
		}
		part, err := mw.CreateFormFile("file", cleanName)
		if err != nil {
			wErr = err
			return
		}
		var src io.Reader = r
		if progress != nil {
			src = &progressReader{r: r, total: size, notify: progress}
		}
		src = &ctxReader{ctx: ctx, r: src}
		if _, err := io.Copy(part, src); err != nil {
			wErr = err
			return
		}
		if err := mw.Close(); err != nil {
			wErr = err
			return
		}
	}()

	req, err := c.newRequestWithContext(ctx, http.MethodPost, "/api/files/upload", pr)
	if err != nil {
		_ = pr.Close()
		<-writeErrCh
		return nil, 0, false, false, err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", "application/json")
	applyPreconditionHeaders(req.Header, expectedRemoteSHA256, requireNotExists)

	resp, doErr := c.HTTPClient.Do(req)
	if doErr != nil {
		_ = pr.Close()
		wErr := <-writeErrCh
		if ctxErr := ctx.Err(); ctxErr != nil {
			if errors.Is(doErr, ctxErr) {
				return nil, 0, false, false, fmt.Errorf("direct upload canceled: %w", doErr)
			}
			return nil, 0, false, false, fmt.Errorf("direct upload canceled: %w", ctxErr)
		}
		if wErr != nil && !errors.Is(wErr, io.ErrClosedPipe) && errors.Is(doErr, wErr) {
			return nil, 0, false, false, fmt.Errorf("direct upload body read failed: %w", wErr)
		}
		return nil, 0, false, isRetryableError(doErr), fmt.Errorf("direct upload request failed: %w", doErr)
	}
	defer resp.Body.Close()

	_ = pr.Close()
	wErr := <-writeErrCh

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		rawRetryHeader := resp.Header.Get("Retry-After")
		apiErr := parseAPIErrorAt(resp, c.now())
		retryAfter, hasRA := parseRetryAfter(rawRetryHeader, c.now())
		retryable := resp.StatusCode == http.StatusTooManyRequests ||
			resp.StatusCode == http.StatusBadGateway ||
			resp.StatusCode == http.StatusServiceUnavailable ||
			resp.StatusCode == http.StatusGatewayTimeout
		return nil, retryAfter, hasRA, retryable, apiErr
	}
	if wErr != nil && !errors.Is(wErr, io.ErrClosedPipe) {
		return nil, 0, false, false, fmt.Errorf("direct upload body stream error: %w", wErr)
	}

	var uploaded FileItem
	if err := decodeBoundedJSON(resp.Body, maxJSONResponseBytes, &uploaded); err != nil {
		return nil, 0, false, false, fmt.Errorf("failed to decode upload response: %w", err)
	}
	if progress != nil && size >= 0 {
		progress(size, size)
	}
	return &uploaded, 0, false, false, nil
}

// UploadStream uploads an unknown-length stream (such as stdin) in O(1) memory.
// Streams up to ChunkThreshold (default 5 MiB) are uploaded directly in memory
// without touching disk. Larger streams spool through a single 32 KiB buffer
// into a private 0600 temporary file while hashing SHA-256 on the fly, then
// stream ChunkSize (default 5 MiB) chunks via the resumable chunked upload API
// (supporting pre-upload SHA-256 deduplication) and delete the temp file on exit.
func (c *Client) UploadStream(filename, virtualPath string, r io.Reader, progress ProgressFunc) (*UploadResult, error) {
	return c.UploadStreamContext(context.Background(), filename, virtualPath, r, progress)
}

// UploadStreamContext behaves like UploadStream while honoring ctx cancellation
// (e.g. SIGINT/SIGTERM) so temporary spool files are always cleaned up cleanly.
func (c *Client) UploadStreamContext(ctx context.Context, filename, virtualPath string, r io.Reader, progress ProgressFunc) (*UploadResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cleanName, err := sanitizeFilename(filename)
	if err != nil {
		return nil, err
	}
	cleanPath, err := sanitizeVirtualPath(virtualPath)
	if err != nil {
		return nil, err
	}
	cleanPath = normalizeDirPath(cleanPath)

	threshold := c.chunkThreshold()
	chunkSize := c.chunkSize()

	srcReader := &ctxReader{ctx: ctx, r: r}

	// Probe up to threshold + 1 byte in memory: streams <= threshold never touch disk.
	firstBuf := make([]byte, threshold+1)
	n, readErr := io.ReadFull(srcReader, firstBuf)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if int64(n) <= threshold && (errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF)) {
		item, err := c.UploadFileDirectContext(ctx, cleanName, cleanPath, bytes.NewReader(firstBuf[:n]), int64(n), progress)
		if err != nil {
			return nil, err
		}
		return &UploadResult{File: item, Size: int64(n)}, nil
	}
	if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		return nil, fmt.Errorf("failed to read input stream: %w", readErr)
	}

	sampleLen := n
	if sampleLen > 512 {
		sampleLen = 512
	}
	mimeType := detectMimeTypeFromSample(firstBuf[:sampleLen], cleanName)

	// Stream exceeds threshold: spool to a private 0600 temp file while hashing SHA-256
	// through a single 32 KiB copy buffer to maintain O(1) RAM regardless of stream size.
	tmpFile, err := os.CreateTemp("", "0x40-stdin-*")
	if err != nil {
		return nil, fmt.Errorf("failed to create stdin spool file: %w", err)
	}
	tmpPath := tmpFile.Name()
	var cleanupOnce sync.Once
	cleanupSpool := func() {
		cleanupOnce.Do(func() {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		})
	}
	defer cleanupSpool()

	watchDone := make(chan struct{})
	if ctx.Done() != nil {
		go func() {
			select {
			case <-ctx.Done():
				cleanupSpool()
			case <-watchDone:
			}
		}()
	}
	defer close(watchDone)

	if err := tmpFile.Chmod(0o600); err != nil {
		return nil, fmt.Errorf("failed to secure stdin spool file: %w", err)
	}

	hasher := sha256.New()
	if _, err := tmpFile.Write(firstBuf[:n]); err != nil {
		return nil, fmt.Errorf("failed to write stdin spool file: %w", err)
	}
	_, _ = hasher.Write(firstBuf[:n])
	totalBytes := int64(n)
	firstBuf = nil // release initial probe buffer before streaming

	if readErr == nil {
		copyBuf := make([]byte, 32*1024)
		copied, copyErr := io.CopyBuffer(io.MultiWriter(tmpFile, hasher), srcReader, copyBuf)
		if copyErr != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("failed to spool input stream: %w", copyErr)
		}
		totalBytes += copied
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	initReq := InitUploadRequest{
		Filename:    cleanName,
		Size:        totalBytes,
		MimeType:    mimeType,
		VirtualPath: cleanPath,
		ChunkSize:   chunkSize,
		SHA256:      hex.EncodeToString(hasher.Sum(nil)),
	}

	var status UploadStatusResponse
	if err := c.doJSONContext(ctx, http.MethodPost, "/api/files/uploads/init", initReq, &status); err != nil {
		return nil, fmt.Errorf("failed to initialize chunked stdin upload: %w", err)
	}
	if status.Deduplicated && status.File != nil {
		if progress != nil {
			progress(totalBytes, totalBytes)
		}
		return &UploadResult{
			File:         status.File,
			Size:         totalBytes,
			Deduplicated: true,
		}, nil
	}
	if err := validateUploadStatus(&status, totalBytes); err != nil {
		return nil, err
	}

	uploadedSet := make(map[int]bool, len(status.UploadedChunks))
	for _, idx := range status.UploadedChunks {
		uploadedSet[idx] = true
	}

	// Stream chunks from the spooled temp file using a single reusable buffer (O(1) RAM).
	chunkBuf := make([]byte, status.ChunkSize)
	var uploadedBytes int64
	for i := 0; i < status.TotalChunks; i++ {
		if ctx.Err() != nil {
			c.cancelUploadBestEffort(status.UploadID)
			return nil, ctx.Err()
		}
		offset := int64(i) * status.ChunkSize
		chunkLen := status.ChunkSize
		if offset+chunkLen > totalBytes {
			chunkLen = totalBytes - offset
		}
		if chunkLen < 0 {
			chunkLen = 0
		}

		if uploadedSet[i] {
			uploadedBytes += chunkLen
			continue
		}

		chunkData := chunkBuf[:chunkLen]
		if chunkLen > 0 {
			sr := io.NewSectionReader(tmpFile, offset, chunkLen)
			if _, err := io.ReadFull(sr, chunkData); err != nil {
				c.cancelUploadBestEffort(status.UploadID)
				return nil, fmt.Errorf("failed to read stdin chunk %d from spool file: %w", i+1, err)
			}
		}

		if err := c.uploadChunkWithRetryContext(ctx, status.UploadID, i, chunkData, uploadedBytes, totalBytes, progress); err != nil {
			c.cancelUploadBestEffort(status.UploadID)
			return nil, fmt.Errorf("failed to upload stdin chunk %d/%d: %w", i+1, status.TotalChunks, err)
		}
		uploadedBytes += chunkLen
	}

	var completed FileItem
	completePath := fmt.Sprintf("/api/files/uploads/%s/complete", url.PathEscape(status.UploadID))
	completeClient, cleanupComplete := c.completeUploadHTTPClient()
	defer cleanupComplete()
	if err := c.doJSONWithClientContext(ctx, completeClient, http.MethodPost, completePath, nil, &completed); err != nil {
		return nil, fmt.Errorf("failed to complete chunked stdin upload: %w", err)
	}
	if progress != nil {
		progress(totalBytes, totalBytes)
	}
	return &UploadResult{
		File: &completed,
		Size: totalBytes,
	}, nil
}

// UploadFileChunked performs a resumable chunked upload via:
//   - POST /api/files/uploads/init (with pre-upload SHA-256 deduplication)
//   - PUT  /api/files/uploads/:upload_id/chunks/:index (with retries on transient failures)
//   - POST /api/files/uploads/:upload_id/complete
func (c *Client) UploadFileChunked(filename, virtualPath string, file *os.File, size int64, progress ProgressFunc) (*FileItem, error) {
	res, err := c.UploadFileChunkedWithOptions(filename, virtualPath, file, size, UploadOptions{}, progress)
	if err != nil {
		return nil, err
	}
	return res.File, nil
}

// UploadFileChunkedWithOptions performs a resumable chunked upload with pre-upload
// SHA-256 deduplication and persistent session resume stored in uploads.json.
func (c *Client) UploadFileChunkedWithOptions(filename, virtualPath string, file *os.File, size int64, opts UploadOptions, progress ProgressFunc) (*UploadResult, error) {
	return c.UploadFileChunkedWithOptionsContext(context.Background(), filename, virtualPath, file, size, opts, progress)
}

// UploadFileChunkedWithOptionsContext behaves like UploadFileChunkedWithOptions
// while honoring ctx cancellation across status, init, chunk transfers, retries, and complete.
func (c *Client) UploadFileChunkedWithOptionsContext(ctx context.Context, filename, virtualPath string, file *os.File, size int64, opts UploadOptions, progress ProgressFunc) (*UploadResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cleanName, err := sanitizeFilename(filename)
	if err != nil {
		return nil, err
	}
	cleanPath, err := sanitizeVirtualPath(virtualPath)
	if err != nil {
		return nil, err
	}
	cleanPath = normalizeDirPath(cleanPath)

	localPath := opts.LocalPath
	modTimeNS := opts.ModTimeUnixNano
	if file != nil && (localPath == "" || modTimeNS == 0) {
		if st, stErr := file.Stat(); stErr == nil {
			if modTimeNS == 0 {
				modTimeNS = st.ModTime().UnixNano()
			}
		}
		if localPath == "" && file.Name() != "" {
			localPath = file.Name()
		}
	}
	absLocalPath := ""
	if localPath != "" {
		if abs, absErr := filepath.Abs(localPath); absErr == nil {
			absLocalPath = abs
		} else {
			absLocalPath = localPath
		}
	}

	uploadsPath := opts.UploadsPath
	if uploadsPath == "" {
		uploadsPath = c.UploadsStatePath
	}
	statCachePath := opts.StatCachePath
	if statCachePath == "" {
		statCachePath = c.StatCachePath
	}

	remoteFullPath := cleanPath + cleanName
	sessionKey := ""
	if uploadsPath != "" && absLocalPath != "" {
		sessionKey = makeUploadSessionKey(c.BaseURL, absLocalPath, remoteFullPath, size, modTimeNS)
	}

	var (
		status        UploadStatusResponse
		resumed       bool
		resumedChunks int
	)

	// 1. Check persistent upload store for an interrupted session to resume.
	if sessionKey != "" {
		sessions := loadUploadSessions(uploadsPath, c.now())
		if saved, ok := sessions[sessionKey]; ok && saved.UploadID != "" {
			st, stErr := c.GetUploadStatusContext(ctx, saved.UploadID)
			if stErr == nil && validateUploadStatus(st, size) == nil {
				status = *st
				resumed = true
				resumedChunks = len(st.UploadedChunks)
			} else if stErr != nil && ctx.Err() != nil {
				return nil, ctx.Err()
			} else if stErr != nil && (isAPIStatus(stErr, http.StatusNotFound) || isAPIStatus(stErr, http.StatusGone) || isAPIStatus(stErr, http.StatusBadRequest)) {
				deleteUploadSession(uploadsPath, sessionKey, c.now())
			}
		}
	}

	// 2. If not resuming an active server session, compute SHA-256 and initialize upload.
	if !resumed {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		shaHex := strings.TrimSpace(opts.SHA256)
		if shaHex == "" && file != nil {
			shaHex, err = computeFileSHA256WithCache(ctx, file, absLocalPath, size, modTimeNS, statCachePath)
			if err != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				return nil, fmt.Errorf("failed to compute SHA-256 for %s: %w", cleanName, err)
			}
		}

		mimeType := detectFileMimeType(file, cleanName)
		initReq := InitUploadRequest{
			Filename:    cleanName,
			Size:        size,
			MimeType:    mimeType,
			VirtualPath: cleanPath,
			ChunkSize:   c.chunkSize(),
			SHA256:      shaHex,
		}

		var precondHeaders http.Header
		if strings.TrimSpace(opts.ExpectedRemoteSHA256) != "" || opts.RequireNotExists {
			precondHeaders = make(http.Header)
			applyPreconditionHeaders(precondHeaders, opts.ExpectedRemoteSHA256, opts.RequireNotExists)
		}

		if err := c.doJSONWithHeadersContext(ctx, c.HTTPClient, http.MethodPost, "/api/files/uploads/init", precondHeaders, initReq, &status); err != nil {
			return nil, fmt.Errorf("failed to initialize chunked upload: %w", err)
		}

		// Instant server-side SHA-256 deduplication: skip all chunk transfers!
		if status.Deduplicated && status.File != nil {
			if sessionKey != "" {
				deleteUploadSession(uploadsPath, sessionKey, c.now())
			}
			if progress != nil && size >= 0 {
				progress(size, size)
			}
			return &UploadResult{
				File:         status.File,
				Size:         size,
				Deduplicated: true,
			}, nil
		}

		if err := validateUploadStatus(&status, size); err != nil {
			return nil, err
		}

		if sessionKey != "" {
			saveUploadSession(uploadsPath, sessionKey, persistedUploadSession{
				UploadID:        status.UploadID,
				ServerURL:       c.BaseURL,
				LocalPath:       absLocalPath,
				RemotePath:      remoteFullPath,
				Size:            size,
				ModTimeUnixNano: modTimeNS,
				ChunkSize:       status.ChunkSize,
				CreatedAt:       c.now().UTC(),
			}, c.now())
		}
	}

	uploadedSet := make(map[int]bool, len(status.UploadedChunks))
	var completedBytes int64
	for _, idx := range status.UploadedChunks {
		if idx >= 0 && idx < status.TotalChunks && !uploadedSet[idx] {
			uploadedSet[idx] = true
			offset := int64(idx) * status.ChunkSize
			chunkLen := status.ChunkSize
			if offset+chunkLen > size {
				chunkLen = size - offset
			}
			if chunkLen > 0 {
				completedBytes += chunkLen
			}
		}
	}
	if progress != nil && completedBytes > 0 {
		progress(completedBytes, size)
	}

	buf := make([]byte, status.ChunkSize)
	for i := 0; i < status.TotalChunks; i++ {
		if err := ctx.Err(); err != nil {
			if sessionKey == "" {
				c.cancelUploadBestEffort(status.UploadID)
			}
			return nil, err
		}
		if uploadedSet[i] {
			continue
		}

		offset := int64(i) * status.ChunkSize
		chunkLen := status.ChunkSize
		if size == 0 {
			chunkLen = 0
		} else if offset+chunkLen > size {
			chunkLen = size - offset
		}
		if chunkLen < 0 {
			chunkLen = 0
		}

		chunkData := buf[:chunkLen]
		if chunkLen > 0 {
			sr := io.NewSectionReader(file, offset, chunkLen)
			if _, err := io.ReadFull(sr, chunkData); err != nil {
				c.cancelUploadBestEffort(status.UploadID)
				if sessionKey != "" {
					deleteUploadSession(uploadsPath, sessionKey, c.now())
				}
				return nil, fmt.Errorf("failed to read chunk %d from file: %w", i, err)
			}
		}

		if err := c.uploadChunkWithRetryContext(ctx, status.UploadID, i, chunkData, completedBytes, size, progress); err != nil {
			// Preserve persisted session on retryable/network errors and user cancellation
			// so re-running `0x40 put` can query /status and resume only missing chunks.
			if sessionKey == "" || (!isRetryableError(err) && !errors.Is(err, context.Canceled) && ctx.Err() == nil) {
				c.cancelUploadBestEffort(status.UploadID)
				if sessionKey != "" {
					deleteUploadSession(uploadsPath, sessionKey, c.now())
				}
			}
			return nil, fmt.Errorf("failed to upload chunk %d/%d: %w", i+1, status.TotalChunks, err)
		}
		completedBytes += chunkLen
	}

	if err := ctx.Err(); err != nil {
		if sessionKey == "" {
			c.cancelUploadBestEffort(status.UploadID)
		}
		return nil, err
	}

	var completed FileItem
	completePath := fmt.Sprintf("/api/files/uploads/%s/complete", url.PathEscape(status.UploadID))
	completeClient, cleanupComplete := c.completeUploadHTTPClient()
	defer cleanupComplete()
	var completeHeaders http.Header
	if strings.TrimSpace(opts.ExpectedRemoteSHA256) != "" || opts.RequireNotExists {
		completeHeaders = make(http.Header)
		applyPreconditionHeaders(completeHeaders, opts.ExpectedRemoteSHA256, opts.RequireNotExists)
	}
	if err := c.doJSONWithHeadersContext(ctx, completeClient, http.MethodPost, completePath, completeHeaders, nil, &completed); err != nil {
		if sessionKey != "" && (isAPIStatus(err, http.StatusNotFound) || isAPIStatus(err, http.StatusBadRequest) || errors.Is(err, ErrPreconditionFailed)) {
			deleteUploadSession(uploadsPath, sessionKey, c.now())
		}
		return nil, fmt.Errorf("failed to complete chunked upload: %w", err)
	}

	if sessionKey != "" {
		deleteUploadSession(uploadsPath, sessionKey, c.now())
	}

	if progress != nil && size >= 0 {
		progress(size, size)
	}
	return &UploadResult{
		File:          &completed,
		Size:          size,
		ResumedChunks: resumedChunks,
	}, nil
}

func computeFileSHA256WithCache(ctx context.Context, file *os.File, absPath string, size, modTimeNS int64, cachePath string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}

	var sc *StatCache
	if cachePath != "" && absPath != "" {
		if loaded, err := LoadStatCache(cachePath); err == nil {
			sc = loaded
			if cached, ok := sc.Lookup(absPath, size, modTimeNS); ok {
				return cached, nil
			}
		}
	}

	h := sha256.New()
	if size > 0 {
		sr := io.NewSectionReader(file, 0, size)
		buf := make([]byte, 32*1024)
		if _, err := io.CopyBuffer(h, &ctxReader{ctx: ctx, r: sr}, buf); err != nil {
			return "", err
		}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if sc != nil && absPath != "" {
		sc.Put(absPath, size, modTimeNS, sum)
		_ = sc.Save()
	}
	return sum, nil
}

func (c *Client) uploadChunkWithRetry(uploadID string, index int, data []byte, baseOffset, totalSize int64, progress ProgressFunc) error {
	return c.uploadChunkWithRetryContext(context.Background(), uploadID, index, data, baseOffset, totalSize, progress)
}

func (c *Client) uploadChunkWithRetryContext(ctx context.Context, uploadID string, index int, data []byte, baseOffset, totalSize int64, progress ProgressFunc) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateAPIPathID("upload_id", uploadID); err != nil {
		return err
	}
	chunkPath := fmt.Sprintf("/api/files/uploads/%s/chunks/%d", url.PathEscape(uploadID), index)
	var lastErr error
	var lastRetryAfter time.Duration
	var hasRetryAfter bool

	for attempt := 0; attempt <= MaxChunkRetries; attempt++ {
		if attempt > 0 {
			if err := c.sleepContext(ctx, c.retryDelay(attempt, lastRetryAfter, hasRetryAfter)); err != nil {
				return err
			}
		}
		lastRetryAfter = 0
		hasRetryAfter = false

		var body io.Reader = bytes.NewReader(data)
		if progress != nil {
			body = &progressReader{
				r:      body,
				base:   baseOffset,
				total:  totalSize,
				notify: progress,
			}
		}

		req, err := c.newRequestWithContext(ctx, http.MethodPut, chunkPath, body)
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("Accept", "application/json")
		req.ContentLength = int64(len(data))

		resp, err := c.HTTPClient.Do(req)
		if err != nil {
			lastErr = err
			if isRetryableError(err) {
				continue
			}
			return err
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxJSONResponseBytes))
			_ = resp.Body.Close()
			return nil
		}

		rawRetryHeader := resp.Header.Get("Retry-After")
		apiErr := parseAPIErrorAt(resp, c.now())
		_ = resp.Body.Close()
		lastErr = apiErr
		if isRetryableError(apiErr) {
			if d, ok := parseRetryAfter(rawRetryHeader, c.now()); ok {
				lastRetryAfter = d
				hasRetryAfter = true
			}
			continue
		}
		return apiErr
	}

	return lastErr
}

func (c *Client) cancelUploadBestEffort(uploadID string) {
	if err := validateAPIPathID("upload_id", uploadID); err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), cancelUploadTimeout)
	defer cancel()
	cancelPath := fmt.Sprintf("/api/files/uploads/%s", url.PathEscape(uploadID))
	_ = c.doJSONContext(ctx, http.MethodDelete, cancelPath, nil, nil)
}

func detectFileMimeType(file *os.File, filename string) string {
	var sample []byte
	if file != nil {
		var buf [512]byte
		n, err := file.ReadAt(buf[:], 0)
		if n > 0 && (err == nil || errors.Is(err, io.EOF)) {
			sample = buf[:n]
		}
	}
	return detectMimeTypeFromSample(sample, filename)
}

func detectMimeTypeFromSample(sample []byte, filename string) string {
	if ext := filepath.Ext(filename); ext != "" {
		if byExt := mime.TypeByExtension(ext); byExt != "" {
			if mediaType, _, err := mime.ParseMediaType(byExt); err == nil && mediaType != "" {
				return mediaType
			}
			return byExt
		}
	}
	if len(sample) > 0 {
		return http.DetectContentType(sample)
	}
	return "application/octet-stream"
}

// OpenDownloadStream opens GET /api/files/:id/download and returns the body stream
// together with Content-Disposition filename, Content-Length, and v2.3.0 E2EE headers.
func (c *Client) OpenDownloadStream(fileID string) (*DownloadStream, error) {
	return c.OpenDownloadStreamContext(context.Background(), fileID)
}

// OpenDownloadStreamContext opens GET /api/files/:id/download honoring ctx cancellation.
func (c *Client) OpenDownloadStreamContext(ctx context.Context, fileID string) (*DownloadStream, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateAPIPathID("file_id", fileID); err != nil {
		return nil, err
	}
	dlPath := fmt.Sprintf("/api/files/%s/download", url.PathEscape(fileID))

	var lastErr error
	var lastRetryAfter time.Duration
	var hasRetryAfter bool

	for attempt := 0; attempt <= MaxHTTPRetries; attempt++ {
		if attempt > 0 {
			if err := c.sleepContext(ctx, c.retryDelay(attempt, lastRetryAfter, hasRetryAfter)); err != nil {
				return nil, err
			}
		}
		lastRetryAfter = 0
		hasRetryAfter = false

		req, err := c.newRequestWithContext(ctx, http.MethodGet, dlPath, nil)
		if err != nil {
			return nil, err
		}

		resp, err := c.HTTPClient.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("download request failed: %w", err)
			if !isRetryableError(err) {
				return nil, lastErr
			}
			continue
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			suggestedName := ""
			if cd := resp.Header.Get("Content-Disposition"); cd != "" {
				if _, params, err := mime.ParseMediaType(cd); err == nil {
					if fn := strings.TrimSpace(params["filename"]); fn != "" {
						suggestedName = fn
					}
				}
			}

			return &DownloadStream{
				Body:          resp.Body,
				Filename:      suggestedName,
				ContentLength: resp.ContentLength,
				IsE2EE:        strings.EqualFold(strings.TrimSpace(resp.Header.Get("X-0x40-E2EE")), "true"),
				ObjectKey:     strings.TrimSpace(resp.Header.Get("X-0x40-Object-Key")),
				PQFingerprint: strings.TrimSpace(resp.Header.Get("X-0x40-PQ-Fingerprint")),
				SHA256:        strings.TrimSpace(resp.Header.Get("X-0x40-SHA256")),
			}, nil
		}

		rawRetryHeader := resp.Header.Get("Retry-After")
		apiErr := parseAPIErrorAt(resp, c.now())
		_ = resp.Body.Close()
		lastErr = apiErr
		if isRetryableJSONStatus(http.MethodGet, resp.StatusCode) && attempt < MaxHTTPRetries {
			if d, ok := parseRetryAfter(rawRetryHeader, c.now()); ok {
				lastRetryAfter = d
				hasRetryAfter = true
			}
			continue
		}
		return nil, apiErr
	}

	return nil, lastErr
}

// OpenDownload opens GET /api/files/:id/download and returns the body stream,
// suggested filename from Content-Disposition (if present), and Content-Length (-1 if unknown).
func (c *Client) OpenDownload(fileID string) (io.ReadCloser, string, int64, error) {
	return c.OpenDownloadContext(context.Background(), fileID)
}

// OpenDownloadContext behaves like OpenDownload while honoring ctx cancellation.
func (c *Client) OpenDownloadContext(ctx context.Context, fileID string) (io.ReadCloser, string, int64, error) {
	dl, err := c.OpenDownloadStreamContext(ctx, fileID)
	if err != nil {
		return nil, "", 0, err
	}
	return dl.Body, dl.Filename, dl.ContentLength, nil
}

// DownloadFile streams a remote file by ID directly into dst.
func (c *Client) DownloadFile(fileID string, dst io.Writer) error {
	return c.DownloadFileContext(context.Background(), fileID, dst)
}

// DownloadFileContext streams a remote file by ID directly into dst honoring ctx cancellation.
func (c *Client) DownloadFileContext(ctx context.Context, fileID string, dst io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	rc, _, _, err := c.OpenDownloadContext(ctx, fileID)
	if err != nil {
		return err
	}
	defer rc.Close()

	if _, err := io.Copy(dst, &ctxReader{ctx: ctx, r: rc}); err != nil {
		return fmt.Errorf("failed to download file %s: %w", fileID, err)
	}
	return nil
}

// DeleteFile calls DELETE /api/files/:id.
func (c *Client) DeleteFile(fileID string) error {
	return c.DeleteFileContext(context.Background(), fileID)
}

// DeleteFileContext calls DELETE /api/files/:id honoring ctx cancellation.
func (c *Client) DeleteFileContext(ctx context.Context, fileID string) error {
	return c.DeleteFileIfMatchContext(ctx, fileID, "")
}

// DeleteFileIfMatch calls DELETE /api/files/:id with optimistic concurrency headers
// (If-Match: "<expectedSHA256>" and X-Expected-SHA256: <expectedSHA256>) when
// expectedSHA256 is non-empty, returning ErrPreconditionFailed on HTTP 412.
func (c *Client) DeleteFileIfMatch(fileID, expectedSHA256 string) error {
	return c.DeleteFileIfMatchContext(context.Background(), fileID, expectedSHA256)
}

// DeleteFileIfMatchContext calls DELETE /api/files/:id with optional optimistic
// concurrency precondition headers honoring ctx cancellation.
func (c *Client) DeleteFileIfMatchContext(ctx context.Context, fileID, expectedSHA256 string) error {
	if err := validateAPIPathID("file_id", fileID); err != nil {
		return err
	}
	delPath := fmt.Sprintf("/api/files/%s", url.PathEscape(fileID))
	var hdrs http.Header
	if strings.TrimSpace(expectedSHA256) != "" {
		hdrs = make(http.Header)
		applyPreconditionHeaders(hdrs, expectedSHA256, false)
	}
	return c.doJSONWithHeadersContext(ctx, c.HTTPClient, http.MethodDelete, delPath, hdrs, nil, nil)
}

// DeleteFolder calls DELETE /api/files/folder?path=<path>.
func (c *Client) DeleteFolder(remotePath string) error {
	clean, err := sanitizeVirtualPath(remotePath)
	if err != nil {
		return err
	}
	if clean == "/" {
		return errors.New("cannot delete root directory")
	}
	q := url.Values{}
	q.Set("path", clean)
	return c.doJSON(http.MethodDelete, "/api/files/folder?"+q.Encode(), nil, nil)
}

// CreateShare calls POST /api/files/:id/share.
func (c *Client) CreateShare(fileID string, req CreateShareRequest) (*SharedFile, error) {
	return c.CreateShareContext(context.Background(), fileID, req)
}

// CreateShareContext calls POST /api/files/:id/share honoring ctx cancellation.
func (c *Client) CreateShareContext(ctx context.Context, fileID string, req CreateShareRequest) (*SharedFile, error) {
	if err := validateAPIPathID("file_id", fileID); err != nil {
		return nil, err
	}
	sharePath := fmt.Sprintf("/api/files/%s/share", url.PathEscape(fileID))
	var share SharedFile
	if err := c.doJSONContext(ctx, http.MethodPost, sharePath, req, &share); err != nil {
		return nil, err
	}
	return &share, nil
}

// CreateFolderShare calls POST /api/files/folder/share.
func (c *Client) CreateFolderShare(req CreateFolderShareRequest) (*SharedFile, error) {
	var share SharedFile
	if err := c.doJSON(http.MethodPost, "/api/files/folder/share", req, &share); err != nil {
		return nil, err
	}
	return &share, nil
}

// ListFileVersions calls GET /api/files/:id/versions and returns historical CoW versions.
func (c *Client) ListFileVersions(fileID string) (*FileVersionsResponse, error) {
	return c.ListFileVersionsContext(context.Background(), fileID)
}

// ListFileVersionsContext calls GET /api/files/:id/versions honoring ctx cancellation.
func (c *Client) ListFileVersionsContext(ctx context.Context, fileID string) (*FileVersionsResponse, error) {
	if err := validateAPIPathID("file_id", fileID); err != nil {
		return nil, err
	}
	verPath := fmt.Sprintf("/api/files/%s/versions", url.PathEscape(fileID))
	var resp FileVersionsResponse
	if err := c.doJSONContext(ctx, http.MethodGet, verPath, nil, &resp); err != nil {
		return nil, err
	}
	if resp.Versions == nil {
		resp.Versions = []FileVersion{}
	}
	return &resp, nil
}

// RestoreFileVersion calls POST /api/files/:id/versions/:version_id/restore and returns the restored file.
func (c *Client) RestoreFileVersion(fileID, versionID string) (*FileItem, error) {
	if err := validateAPIPathID("file_id", fileID); err != nil {
		return nil, err
	}
	if err := validateAPIPathID("version_id", versionID); err != nil {
		return nil, err
	}
	restorePath := fmt.Sprintf("/api/files/%s/versions/%s/restore", url.PathEscape(fileID), url.PathEscape(versionID))
	var restored FileItem
	if err := c.doJSON(http.MethodPost, restorePath, nil, &restored); err != nil {
		return nil, err
	}
	return &restored, nil
}

// ResolveRemoteTarget accepts either a UUID or a human virtual path like "/backups/db.sql".
// For paths, it lists the parent directory via ListByPath and locates the matching entry.
// For UUIDs, it fetches current file metadata (including SHA256) via ListFileVersionsContext.
func (c *Client) ResolveRemoteTarget(remotePathOrUUID string) (*FileItem, error) {
	return c.ResolveRemoteTargetContext(context.Background(), remotePathOrUUID)
}

// ResolveRemoteTargetContext behaves like ResolveRemoteTarget while honoring ctx cancellation.
func (c *Client) ResolveRemoteTargetContext(ctx context.Context, remotePathOrUUID string) (*FileItem, error) {
	raw := strings.TrimSpace(remotePathOrUUID)
	if raw == "" {
		return nil, errors.New("remote target path or UUID is required")
	}

	if isUUID(raw) {
		id := strings.ToLower(raw)
		vers, err := c.ListFileVersionsContext(ctx, id)
		if err == nil && vers != nil && vers.Current != nil {
			item := *vers.Current
			if item.ID == "" {
				item.ID = id
			}
			return &item, nil
		}
		if err != nil && ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return &FileItem{ID: id}, nil
	}

	preferDir := strings.HasSuffix(raw, "/")
	clean, err := sanitizeVirtualPath(raw)
	if err != nil {
		return nil, err
	}
	if clean == "/" {
		return nil, errors.New("cannot target root directory '/'")
	}

	trimmed := strings.TrimSuffix(clean, "/")
	lastSlash := strings.LastIndex(trimmed, "/")
	if lastSlash < 0 {
		return nil, fmt.Errorf("invalid remote path: %s", remotePathOrUUID)
	}

	parentDir := normalizeDirPath(trimmed[:lastSlash+1])
	baseName := trimmed[lastSlash+1:]
	if baseName == "" {
		return nil, fmt.Errorf("invalid remote path: %s", remotePathOrUUID)
	}

	items, err := c.ListByPathContext(ctx, parentDir)
	if err != nil {
		return nil, fmt.Errorf("failed to list remote directory %s: %w", parentDir, err)
	}

	var matched *FileItem
	for i := range items {
		item := items[i]
		if item.OriginalName != baseName {
			continue
		}
		if matched == nil {
			copyItem := item
			matched = &copyItem
			continue
		}
		// Prefer dir if trailing slash was given; otherwise prefer non-dir file, then newest.
		if preferDir && item.IsDir() && !matched.IsDir() {
			copyItem := item
			matched = &copyItem
			continue
		}
		if !preferDir && !item.IsDir() && matched.IsDir() {
			copyItem := item
			matched = &copyItem
			continue
		}
		if item.UpdatedAt.After(matched.UpdatedAt) || item.CreatedAt.After(matched.CreatedAt) {
			copyItem := item
			matched = &copyItem
		}
	}

	if matched == nil {
		return nil, fmt.Errorf("remote target not found: %s", remotePathOrUUID)
	}
	return matched, nil
}

// --- Path & identifier utilities ---

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
	}
	return true
}

func sanitizeVirtualPath(inputPath string) (string, error) {
	if inputPath == "" {
		return "/", nil
	}
	if !utf8.ValidString(inputPath) {
		return "", errors.New("invalid path: not valid UTF-8")
	}
	if strings.ContainsRune(inputPath, '\\') || strings.ContainsAny(inputPath, "<>:\"|?*") {
		return "", fmt.Errorf("invalid path %q: contains forbidden characters", inputPath)
	}
	for _, r := range inputPath {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("invalid path %q: contains control characters", inputPath)
		}
	}
	for _, seg := range strings.Split(inputPath, "/") {
		if seg == ".." {
			return "", fmt.Errorf("invalid path %q: path traversal is not allowed", inputPath)
		}
	}
	cleaned := path.Clean("/" + inputPath)
	if !strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("invalid path %q", inputPath)
	}
	return cleaned, nil
}

func normalizeDirPath(p string) string {
	if p == "" || p == "/" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	return p
}

func sanitizeFilename(name string) (string, error) {
	if !utf8.ValidString(name) {
		return "", errors.New("invalid filename: not valid UTF-8")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' {
			return "", fmt.Errorf("invalid filename %q", name)
		}
	}
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || trimmed == "." || trimmed == ".." {
		return "", fmt.Errorf("invalid filename %q", name)
	}
	if utf8.RuneCountInString(trimmed) > 255 {
		return "", fmt.Errorf("invalid filename %q: exceeds 255 characters", name)
	}
	return trimmed, nil
}
