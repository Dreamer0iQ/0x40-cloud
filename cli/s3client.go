package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	s3EmptyPayloadSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	s3DefaultRegion      = "us-east-1"
	s3MaxListPages       = 100000
	maxS3ListXMLBytes    = 32 << 20 // 32 MiB cap on ListObjectsV2 XML page
)

// S3Config holds connection and signing settings for the zero-dependency
// AWS Signature Version 4 S3 client.
type S3Config struct {
	Bucket       string
	Endpoint     string
	Region       string
	AccessKey    string
	SecretKey    string
	SessionToken string
	Prefix       string
	UsePathStyle bool
}

// S3ObjectInfo represents a single object returned by ListObjectsV2.
type S3ObjectInfo struct {
	Key          string `xml:"Key"`
	Size         int64  `xml:"Size"`
	ETag         string `xml:"ETag"`
	LastModified string `xml:"LastModified"`
}

// S3Error represents an XML or HTTP error returned by an S3-compatible endpoint.
type S3Error struct {
	StatusCode int
	Code       string `xml:"Code"`
	Message    string `xml:"Message"`
	RequestID  string `xml:"RequestId"`
	RetryAfter time.Duration
}

func (e *S3Error) Error() string {
	code := sanitizeTerminalString(e.Code)
	msg := sanitizeTerminalString(e.Message)
	if code != "" && msg != "" {
		return fmt.Sprintf("S3 error (%d %s): %s", e.StatusCode, code, msg)
	}
	if code != "" {
		return fmt.Sprintf("S3 error (%d %s)", e.StatusCode, code)
	}
	if msg != "" {
		return fmt.Sprintf("S3 error (%d): %s", e.StatusCode, msg)
	}
	return fmt.Sprintf("S3 error (%d): %s", e.StatusCode, http.StatusText(e.StatusCode))
}

// IsNotFound reports whether the S3 error indicates a missing object or key.
func (e *S3Error) IsNotFound() bool {
	if e == nil {
		return false
	}
	return e.StatusCode == http.StatusNotFound ||
		strings.EqualFold(e.Code, "NoSuchKey") ||
		strings.EqualFold(e.Code, "NotFound")
}

func isS3NotFound(err error) bool {
	var s3Err *S3Error
	return errors.As(err, &s3Err) && s3Err.IsNotFound()
}

type s3ListObjectsV2XML struct {
	XMLName               xml.Name       `xml:"ListBucketResult"`
	Name                  string         `xml:"Name"`
	Prefix                string         `xml:"Prefix"`
	KeyCount              int            `xml:"KeyCount"`
	MaxKeys               int            `xml:"MaxKeys"`
	IsTruncated           bool           `xml:"IsTruncated"`
	NextContinuationToken string         `xml:"NextContinuationToken"`
	Contents              []S3ObjectInfo `xml:"Contents"`
}

// S3Client is a pure-Go, zero-dependency AWS Signature Version 4 S3 client
// supporting ListObjectsV2 (with pagination) and GetObject across AWS S3,
// Cloudflare R2, MinIO, Backblaze B2, and Yandex Object Storage.
type S3Client struct {
	cfg            S3Config
	scheme         string
	host           string
	basePath       string
	httpClient     *http.Client
	Now            func() time.Time
	Sleep          func(time.Duration)
	RetryBaseDelay time.Duration
	UserAgent      string
}

func validateS3BucketName(bucket string) error {
	if len(bucket) < 3 || len(bucket) > 63 {
		return fmt.Errorf("s3: invalid bucket name %q (must be 3-63 characters)", bucket)
	}
	if strings.Contains(bucket, "..") {
		return fmt.Errorf("s3: invalid bucket name %q (consecutive dots not allowed)", bucket)
	}
	for i := 0; i < len(bucket); i++ {
		c := bucket[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if i == 0 || i == len(bucket)-1 {
			if !isAlphaNum {
				return fmt.Errorf("s3: invalid bucket name %q (must start and end with lowercase letter or digit)", bucket)
			}
		} else if !isAlphaNum && c != '-' && c != '.' {
			return fmt.Errorf("s3: invalid bucket name %q (only lowercase letters, digits, hyphens, and dots allowed)", bucket)
		}
	}
	return nil
}

func validateS3RegionName(region string) error {
	if len(region) < 1 || len(region) > 64 {
		return fmt.Errorf("s3: invalid region %q", region)
	}
	for i := 0; i < len(region); i++ {
		c := region[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 || i == len(region)-1 {
			if !isAlphaNum {
				return fmt.Errorf("s3: invalid region %q", region)
			}
		} else if !isAlphaNum && c != '-' {
			return fmt.Errorf("s3: invalid region %q", region)
		}
	}
	return nil
}

// NewS3Client validates cfg and builds a ready-to-use SigV4 S3 client.
func NewS3Client(cfg S3Config, httpClient *http.Client) (*S3Client, error) {
	cfg.Bucket = strings.TrimSpace(cfg.Bucket)
	if cfg.Bucket == "" {
		return nil, errors.New("s3: bucket is required (pass --s3-bucket or set S3_BUCKET)")
	}
	if err := validateS3BucketName(cfg.Bucket); err != nil {
		return nil, err
	}
	cfg.AccessKey = strings.TrimSpace(cfg.AccessKey)
	cfg.SecretKey = strings.TrimSpace(cfg.SecretKey)
	if cfg.AccessKey == "" || cfg.SecretKey == "" {
		return nil, errors.New("s3: access key and secret key are required (pass --s3-access-key/--s3-secret-key or set S3_ACCESS_KEY/S3_SECRET_KEY)")
	}
	cfg.Region = strings.TrimSpace(cfg.Region)
	if cfg.Region == "" {
		cfg.Region = s3DefaultRegion
	}
	if err := validateS3RegionName(cfg.Region); err != nil {
		return nil, err
	}
	cfg.Endpoint = strings.TrimSpace(cfg.Endpoint)
	cfg.Prefix = strings.Trim(strings.TrimSpace(cfg.Prefix), "/")

	var scheme, host, basePath string
	if cfg.Endpoint == "" {
		scheme = "https"
		if cfg.UsePathStyle {
			host = fmt.Sprintf("s3.%s.amazonaws.com", cfg.Region)
		} else {
			host = fmt.Sprintf("%s.s3.%s.amazonaws.com", cfg.Bucket, cfg.Region)
		}
	} else {
		rawEndpoint := cfg.Endpoint
		if !strings.Contains(rawEndpoint, "://") {
			rawEndpoint = "https://" + rawEndpoint
		}
		u, err := url.Parse(rawEndpoint)
		if err != nil {
			return nil, fmt.Errorf("s3: invalid endpoint %q: %w", cfg.Endpoint, err)
		}
		scheme = strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return nil, fmt.Errorf("s3: unsupported endpoint scheme %q", u.Scheme)
		}
		if u.User != nil {
			return nil, fmt.Errorf("s3: endpoint %q must not contain userinfo", cfg.Endpoint)
		}
		if u.Host == "" || u.Hostname() == "" {
			return nil, fmt.Errorf("s3: endpoint %q missing host", cfg.Endpoint)
		}
		if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(rawEndpoint, "#") {
			return nil, fmt.Errorf("s3: endpoint %q must not contain query or fragment", cfg.Endpoint)
		}
		basePath = strings.TrimRight(u.Path, "/")
		if cfg.UsePathStyle {
			host = u.Host
		} else {
			host = cfg.Bucket + "." + u.Host
		}
	}

	if httpClient == nil {
		httpClient = DefaultHTTPClient()
	}
	// Shallow-copy httpClient so we never mutate a caller-supplied client, and disable
	// automatic redirects which break AWS SigV4 signatures on 301/307 bucket-region redirects.
	s3HTTPClient := *httpClient
	s3HTTPClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	return &S3Client{
		cfg:            cfg,
		scheme:         scheme,
		host:           canonicalizeHost(scheme, host),
		basePath:       basePath,
		httpClient:     &s3HTTPClient,
		RetryBaseDelay: 250 * time.Millisecond,
		UserAgent:      "0x40-cli/" + Version,
	}, nil
}

func (c *S3Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *S3Client) sleepContext(ctx context.Context, d time.Duration) error {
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

func (c *S3Client) fullObjectKey(key string) string {
	clean := strings.TrimLeft(strings.TrimSpace(key), "/")
	if c.cfg.Prefix == "" {
		return clean
	}
	if clean == "" {
		return c.cfg.Prefix + "/"
	}
	return c.cfg.Prefix + "/" + clean
}

// StripPrefix removes the configured S3 prefix from a full bucket key.
func (c *S3Client) StripPrefix(fullKey string) (string, bool) {
	if fullKey == "" || strings.HasSuffix(fullKey, "/") {
		return "", false
	}
	key := fullKey
	if c.cfg.Prefix != "" {
		p := c.cfg.Prefix + "/"
		if !strings.HasPrefix(key, p) {
			return "", false
		}
		key = strings.TrimPrefix(key, p)
	}
	if key == "" || strings.HasSuffix(key, "/") {
		return "", false
	}
	return key, true
}

// ListObjectsV2 lists all objects matching subPrefix (combined with cfg.Prefix)
// and transparently paginates via NextContinuationToken.
func (c *S3Client) ListObjectsV2(ctx context.Context, subPrefix string) ([]S3ObjectInfo, error) {
	return c.ListObjectsV2WithMaxKeys(ctx, subPrefix, 0)
}

// ListObjectsV2WithMaxKeys lists objects with an optional max-keys page size (0 = server default).
func (c *S3Client) ListObjectsV2WithMaxKeys(ctx context.Context, subPrefix string, maxKeys int) ([]S3ObjectInfo, error) {
	effectivePrefix := ""
	cleanSub := strings.TrimLeft(strings.TrimSpace(subPrefix), "/")
	switch {
	case c.cfg.Prefix != "" && cleanSub != "":
		effectivePrefix = c.cfg.Prefix + "/" + cleanSub
	case c.cfg.Prefix != "":
		effectivePrefix = c.cfg.Prefix + "/"
	default:
		effectivePrefix = cleanSub
	}

	var (
		all       []S3ObjectInfo
		contToken string
	)

	for page := 0; page < s3MaxListPages; page++ {
		q := url.Values{}
		q.Set("list-type", "2")
		if effectivePrefix != "" {
			q.Set("prefix", effectivePrefix)
		}
		if contToken != "" {
			q.Set("continuation-token", contToken)
		}
		if maxKeys > 0 {
			q.Set("max-keys", strconv.Itoa(maxKeys))
		}

		resp, err := c.doSignedGetWithRetry(ctx, "", q)
		if err != nil {
			return nil, fmt.Errorf("s3: ListObjectsV2: %w", err)
		}

		xmlData, readErr := io.ReadAll(io.LimitReader(resp.Body, maxS3ListXMLBytes+1))
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("s3: read ListObjectsV2 XML: %w", readErr)
		}
		if int64(len(xmlData)) > maxS3ListXMLBytes {
			return nil, fmt.Errorf("s3: ListObjectsV2 XML response exceeds safety limit of %d bytes", maxS3ListXMLBytes)
		}

		var parsed s3ListObjectsV2XML
		if decErr := xml.Unmarshal(xmlData, &parsed); decErr != nil {
			return nil, fmt.Errorf("s3: decode ListObjectsV2 XML: %w", decErr)
		}

		all = append(all, parsed.Contents...)
		if !parsed.IsTruncated || parsed.NextContinuationToken == "" {
			break
		}
		if parsed.NextContinuationToken == contToken {
			return nil, errors.New("s3: ListObjectsV2 returned duplicate NextContinuationToken")
		}
		contToken = parsed.NextContinuationToken
	}

	return all, nil
}

// GetObject fetches key (automatically prepending cfg.Prefix) and returns the
// streaming response body and content length (-1 if unknown).
func (c *S3Client) GetObject(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	fullKey := c.fullObjectKey(key)
	if fullKey == "" {
		return nil, 0, errors.New("s3: object key is empty")
	}
	resp, err := c.doSignedGetWithRetry(ctx, fullKey, nil)
	if err != nil {
		return nil, 0, err
	}
	return resp.Body, resp.ContentLength, nil
}

// retryDelay computes exponential jittered backoff, honoring server-provided
// Retry-After when present (matching Client.retryDelay).
func (c *S3Client) retryDelay(attempt int, retryAfter time.Duration, hasRetryAfter bool) time.Duration {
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

	baseDelay := c.RetryBaseDelay
	if baseDelay <= 0 {
		baseDelay = 250 * time.Millisecond
	}
	if attempt < 1 {
		attempt = 1
	}
	shift := attempt - 1
	if shift > 10 {
		shift = 10
	}
	exp := baseDelay * time.Duration(1<<shift)
	if exp > MaxRetryBackoff {
		exp = MaxRetryBackoff
	}
	half := exp / 2
	if half <= 0 {
		return exp
	}
	return half + time.Duration(rand.Int64N(int64(half)+1))
}

func (c *S3Client) doSignedGetWithRetry(ctx context.Context, rawKey string, query url.Values) (*http.Response, error) {
	var lastErr error
	var lastRetryAfter time.Duration
	var hasRetryAfter bool

	for attempt := 0; attempt <= MaxHTTPRetries; attempt++ {
		if attempt > 0 {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			delay := c.retryDelay(attempt, lastRetryAfter, hasRetryAfter)
			if err := c.sleepContext(ctx, delay); err != nil {
				return nil, err
			}
		}
		lastRetryAfter = 0
		hasRetryAfter = false

		req, err := c.newSignedRequest(ctx, http.MethodGet, rawKey, query)
		if err != nil {
			return nil, err
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return resp, nil
		}

		rawRetry := resp.Header.Get("Retry-After")
		s3Err := parseS3Error(resp, c.now())
		_ = resp.Body.Close()
		lastErr = s3Err

		retryable := resp.StatusCode == http.StatusTooManyRequests ||
			resp.StatusCode == http.StatusInternalServerError ||
			resp.StatusCode == http.StatusBadGateway ||
			resp.StatusCode == http.StatusServiceUnavailable ||
			resp.StatusCode == http.StatusGatewayTimeout ||
			strings.EqualFold(s3Err.Code, "SlowDown")
		if retryable && attempt < MaxHTTPRetries {
			if d, ok := parseRetryAfter(rawRetry, c.now()); ok {
				lastRetryAfter = d
				hasRetryAfter = true
			}
			continue
		}
		return nil, s3Err
	}

	return nil, lastErr
}

func (c *S3Client) newSignedRequest(ctx context.Context, method, rawKey string, query url.Values) (*http.Request, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	var rawPath string
	if c.cfg.UsePathStyle {
		if rawKey == "" {
			rawPath = c.basePath + "/" + c.cfg.Bucket
		} else {
			rawPath = c.basePath + "/" + c.cfg.Bucket + "/" + rawKey
		}
	} else {
		if rawKey == "" {
			if c.basePath == "" {
				rawPath = "/"
			} else {
				rawPath = c.basePath + "/"
			}
		} else {
			rawPath = c.basePath + "/" + rawKey
		}
	}
	if !strings.HasPrefix(rawPath, "/") {
		rawPath = "/" + rawPath
	}

	canonicalURI := awsURIEncode(rawPath, false)
	canonicalQuery := buildCanonicalQueryString(query)

	reqURL := &url.URL{
		Scheme:   c.scheme,
		Host:     c.host,
		Path:     rawPath,
		RawPath:  canonicalURI,
		RawQuery: canonicalQuery,
	}

	req, err := http.NewRequestWithContext(ctx, method, reqURL.String(), nil)
	if err != nil {
		return nil, err
	}
	// Preserve exact URL fields so net/http sends the exact canonical URI and query we sign.
	req.URL = reqURL
	req.Host = c.host
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}

	signAWSV4(req, canonicalURI, canonicalQuery, s3EmptyPayloadSHA256, c.cfg.AccessKey, c.cfg.SecretKey, c.cfg.SessionToken, c.cfg.Region, "s3", c.now().UTC())
	return req, nil
}

// signAWSV4 computes and attaches AWS Signature Version 4 headers to req.
func signAWSV4(req *http.Request, canonicalURI, canonicalQuery, payloadHash, accessKey, secretKey, sessionToken, region, service string, now time.Time) {
	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := now.UTC().Format("20060102")

	req.Header.Set("x-amz-content-sha256", payloadHash)
	req.Header.Set("x-amz-date", amzDate)
	if sessionToken != "" {
		req.Header.Set("x-amz-security-token", sessionToken)
	}

	headersToSign := map[string]string{
		"host":                 strings.ToLower(strings.TrimSpace(req.Host)),
		"x-amz-content-sha256": payloadHash,
		"x-amz-date":           amzDate,
	}
	if sessionToken != "" {
		headersToSign["x-amz-security-token"] = strings.TrimSpace(sessionToken)
	}

	headerNames := make([]string, 0, len(headersToSign))
	for k := range headersToSign {
		headerNames = append(headerNames, k)
	}
	sort.Strings(headerNames)

	var canonicalHeaders strings.Builder
	for _, k := range headerNames {
		canonicalHeaders.WriteString(k)
		canonicalHeaders.WriteByte(':')
		canonicalHeaders.WriteString(headersToSign[k])
		canonicalHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(headerNames, ";")

	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	crHash := sha256.Sum256([]byte(canonicalRequest))
	credentialScope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credentialScope,
		hex.EncodeToString(crHash[:]),
	}, "\n")

	signingKey := deriveAWSV4SigningKey(secretKey, dateStamp, region, service)
	defer clear(signingKey)
	sigBytes := hmacSHA256Bytes(signingKey, []byte(stringToSign))
	defer clear(sigBytes)
	signature := hex.EncodeToString(sigBytes)

	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, credentialScope, signedHeaders, signature)
	req.Header.Set("Authorization", authHeader)
}

func deriveAWSV4SigningKey(secretKey, dateStamp, region, service string) []byte {
	secret := append([]byte("AWS4"), secretKey...)
	defer clear(secret)
	kDate := hmacSHA256Bytes(secret, []byte(dateStamp))
	defer clear(kDate)
	kRegion := hmacSHA256Bytes(kDate, []byte(region))
	defer clear(kRegion)
	kService := hmacSHA256Bytes(kRegion, []byte(service))
	defer clear(kService)
	return hmacSHA256Bytes(kService, []byte("aws4_request"))
}

func hmacSHA256Bytes(key, msg []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(msg)
	return mac.Sum(nil)
}

func canonicalizeHost(scheme, host string) string {
	h := strings.TrimSpace(host)
	if scheme == "https" && strings.HasSuffix(h, ":443") {
		return strings.TrimSuffix(h, ":443")
	}
	if scheme == "http" && strings.HasSuffix(h, ":80") {
		return strings.TrimSuffix(h, ":80")
	}
	return h
}

// awsURIEncode implements RFC 3986 percent-encoding required by AWS Signature Version 4.
// When encodeSlash is false, '/' bytes are preserved (for canonical URI paths).
func awsURIEncode(s string, encodeSlash bool) string {
	const hexUpper = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s) + 16)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else if c == '/' && !encodeSlash {
			b.WriteByte('/')
		} else {
			b.WriteByte('%')
			b.WriteByte(hexUpper[c>>4])
			b.WriteByte(hexUpper[c&0x0f])
		}
	}
	return b.String()
}

func buildCanonicalQueryString(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	type kv struct {
		k string
		v string
	}
	var pairs []kv
	for k, vals := range q {
		ek := awsURIEncode(k, true)
		if len(vals) == 0 {
			pairs = append(pairs, kv{k: ek, v: ""})
			continue
		}
		for _, v := range vals {
			pairs = append(pairs, kv{k: ek, v: awsURIEncode(v, true)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	var b strings.Builder
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.k)
		b.WriteByte('=')
		b.WriteString(p.v)
	}
	return b.String()
}

func parseS3Error(resp *http.Response, now time.Time) *S3Error {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	retryAfter, _ := parseRetryAfter(resp.Header.Get("Retry-After"), now)
	s3Err := &S3Error{
		StatusCode: resp.StatusCode,
		RetryAfter: retryAfter,
	}
	if len(raw) > 0 {
		_ = xml.Unmarshal(raw, s3Err)
		if s3Err.Message == "" && s3Err.Code == "" {
			s3Err.Message = strings.TrimSpace(string(raw))
		}
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		loc := strings.TrimSpace(resp.Header.Get("Location"))
		bucketRegion := strings.TrimSpace(resp.Header.Get("x-amz-bucket-region"))
		var hints []string
		if bucketRegion != "" {
			hints = append(hints, fmt.Sprintf("bucket region is %q (pass --s3-region %s)", bucketRegion, bucketRegion))
		}
		if loc != "" {
			hints = append(hints, fmt.Sprintf("redirect Location: %s", loc))
		}
		if len(hints) == 0 {
			hints = append(hints, "check --s3-region, --s3-endpoint, and --s3-path-style")
		}
		if s3Err.Code == "" {
			s3Err.Code = "PermanentRedirect"
		}
		if s3Err.Message != "" {
			s3Err.Message = fmt.Sprintf("%s (%s)", s3Err.Message, strings.Join(hints, "; "))
		} else {
			s3Err.Message = fmt.Sprintf("S3 endpoint redirected request (%s)", strings.Join(hints, "; "))
		}
		return s3Err
	}
	if s3Err.Message == "" && s3Err.Code == "" {
		s3Err.Message = http.StatusText(resp.StatusCode)
	}
	return s3Err
}
