package utils

import (
	"bytes"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"
)

var (
	ErrInvalidRange        = errors.New("invalid range header")
	ErrRangeNotSatisfiable = errors.New("range not satisfiable")
)

// ByteRange represents an inclusive HTTP byte range [Start, End].
type ByteRange struct {
	Start int64
	End   int64 // inclusive
}

// FormatContentDisposition builds an RFC 6266 / RFC 5987 safe Content-Disposition header
// with an ASCII fallback filename and UTF-8 percent-encoded filename* parameter.
func FormatContentDisposition(inline bool, filename string) string {
	dispType := "attachment"
	if inline {
		dispType = "inline"
	}

	// Strip CR, LF, quotes, backslashes, and control characters to prevent header injection.
	var cleaned strings.Builder
	cleaned.Grow(len(filename))
	for _, r := range filename {
		if r < 0x20 || r == 0x7f || r == '"' || r == '\\' {
			continue
		}
		cleaned.WriteRune(r)
	}

	cleanName := strings.TrimSpace(cleaned.String())
	if cleanName == "" {
		cleanName = "download"
	}

	// Build printable ASCII fallback (non-ASCII runes become '_').
	var asciiBuf strings.Builder
	asciiBuf.Grow(len(cleanName))
	for _, r := range cleanName {
		if r >= 0x20 && r <= 0x7e && r != '"' && r != '\\' && r != ';' {
			asciiBuf.WriteRune(r)
		} else {
			asciiBuf.WriteByte('_')
		}
	}
	asciiFallback := strings.TrimSpace(asciiBuf.String())
	if asciiFallback == "" {
		asciiFallback = "download"
	}

	encoded := encodeRFC5987(cleanName)
	return fmt.Sprintf(`%s; filename="%s"; filename*=UTF-8''%s`, dispType, asciiFallback, encoded)
}

func encodeRFC5987(s string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s) * 2)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isRFC5987AttrChar(c) {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0x0f])
		}
	}
	return b.String()
}

// isRFC5987AttrChar reports whether c is an RFC 5987 Section 3.2.1 attr-char.
func isRFC5987AttrChar(c byte) bool {
	if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '!', '#', '$', '&', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	default:
		return false
	}
}

// ParseRangeHeader parses a single HTTP Range header ("bytes=start-end", "bytes=start-",
// or "bytes=-suffix") against totalSize. Returns (nil, false, nil) when rangeHeader is empty.
func ParseRangeHeader(rangeHeader string, totalSize int64) (*ByteRange, bool, error) {
	h := strings.TrimSpace(rangeHeader)
	if h == "" {
		return nil, false, nil
	}

	if len(h) < 6 || !strings.EqualFold(h[:6], "bytes=") {
		return nil, true, ErrInvalidRange
	}

	spec := strings.TrimSpace(h[6:])
	if spec == "" || strings.ContainsRune(spec, ',') {
		return nil, true, ErrInvalidRange
	}

	parts := strings.Split(spec, "-")
	if len(parts) != 2 {
		return nil, true, ErrInvalidRange
	}

	startStr := strings.TrimSpace(parts[0])
	endStr := strings.TrimSpace(parts[1])

	if startStr == "" && endStr == "" {
		return nil, true, ErrInvalidRange
	}

	if totalSize <= 0 {
		return nil, true, ErrRangeNotSatisfiable
	}

	// Suffix byte range: bytes=-<suffix>
	if startStr == "" {
		if !isASCIIUint(endStr) {
			return nil, true, ErrInvalidRange
		}
		suffix, err := strconv.ParseInt(endStr, 10, 64)
		if err != nil {
			return nil, true, ErrInvalidRange
		}
		if suffix == 0 {
			return nil, true, ErrRangeNotSatisfiable
		}
		if suffix >= totalSize {
			return &ByteRange{Start: 0, End: totalSize - 1}, true, nil
		}
		return &ByteRange{Start: totalSize - suffix, End: totalSize - 1}, true, nil
	}

	if !isASCIIUint(startStr) {
		return nil, true, ErrInvalidRange
	}
	start, err := strconv.ParseInt(startStr, 10, 64)
	if err != nil {
		return nil, true, ErrInvalidRange
	}

	// Open-ended byte range: bytes=<start>-
	if endStr == "" {
		if start >= totalSize {
			return nil, true, ErrRangeNotSatisfiable
		}
		return &ByteRange{Start: start, End: totalSize - 1}, true, nil
	}

	// Bounded byte range: bytes=<start>-<end>
	if !isASCIIUint(endStr) {
		return nil, true, ErrInvalidRange
	}
	end, err := strconv.ParseInt(endStr, 10, 64)
	if err != nil {
		return nil, true, ErrInvalidRange
	}
	if start > end {
		return nil, true, ErrInvalidRange
	}
	if start >= totalSize {
		return nil, true, ErrRangeNotSatisfiable
	}
	if end >= totalSize {
		end = totalSize - 1
	}

	return &ByteRange{Start: start, End: end}, true, nil
}

func isASCIIUint(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

var extensionMimeMap = map[string]string{
	// Video
	".mp4":  "video/mp4",
	".m4v":  "video/mp4",
	".webm": "video/webm",
	".mov":  "video/quicktime",
	".mkv":  "video/x-matroska",
	".avi":  "video/x-msvideo",
	".ogv":  "video/ogg",

	// Audio
	".mp3":  "audio/mpeg",
	".wav":  "audio/wav",
	".ogg":  "audio/ogg",
	".oga":  "audio/ogg",
	".flac": "audio/flac",
	".aac":  "audio/aac",
	".m4a":  "audio/mp4",
	".opus": "audio/opus",

	// Images
	".jpg":  "image/jpeg",
	".jpeg": "image/jpeg",
	".png":  "image/png",
	".gif":  "image/gif",
	".webp": "image/webp",
	".bmp":  "image/bmp",
	".ico":  "image/x-icon",
	".tif":  "image/tiff",
	".tiff": "image/tiff",
	".avif": "image/avif",
	".heic": "image/heic",
	".heif": "image/heif",

	// Documents
	".pdf":  "application/pdf",
	".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
	".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
	".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
	".doc":  "application/msword",
	".xls":  "application/vnd.ms-excel",
	".ppt":  "application/vnd.ms-powerpoint",
	".odt":  "application/vnd.oasis.opendocument.text",
	".ods":  "application/vnd.oasis.opendocument.spreadsheet",
	".odp":  "application/vnd.oasis.opendocument.presentation",
	".epub": "application/epub+zip",
	".rtf":  "application/rtf",

	// Text / structured / code
	".txt":      "text/plain; charset=utf-8",
	".log":      "text/plain; charset=utf-8",
	".md":       "text/markdown; charset=utf-8",
	".markdown": "text/markdown; charset=utf-8",
	".csv":      "text/csv; charset=utf-8",
	".json":     "application/json",
	".yaml":     "application/x-yaml",
	".yml":      "application/x-yaml",
	".toml":     "application/toml",
	".css":      "text/plain; charset=utf-8",
	".ts":       "text/plain; charset=utf-8",
	".tsx":      "text/plain; charset=utf-8",
	".go":       "text/plain; charset=utf-8",
	".py":       "text/plain; charset=utf-8",
	".rs":       "text/plain; charset=utf-8",
	".c":        "text/plain; charset=utf-8",
	".cpp":      "text/plain; charset=utf-8",
	".h":        "text/plain; charset=utf-8",
	".hpp":      "text/plain; charset=utf-8",
	".java":     "text/plain; charset=utf-8",
	".kt":       "text/plain; charset=utf-8",
	".rb":       "text/plain; charset=utf-8",
	".sh":       "text/plain; charset=utf-8",
	".sql":      "text/plain; charset=utf-8",
	".ini":      "text/plain; charset=utf-8",
	".env":      "text/plain; charset=utf-8",

	// Archives
	".zip": "application/zip",
	".gz":  "application/gzip",
	".tar": "application/x-tar",
	".7z":  "application/x-7z-compressed",
	".rar": "application/vnd.rar",
}

var dangerousExtensions = map[string]bool{
	".html":   true,
	".htm":    true,
	".xhtml":  true,
	".xht":    true,
	".shtml":  true,
	".mhtml":  true,
	".mht":    true,
	".js":     true,
	".mjs":    true,
	".cjs":    true,
	".jsx":    true,
	".vbs":    true,
	".swf":    true,
	".php":    true,
	".jsp":    true,
	".asp":    true,
	".aspx":   true,
	".svg":    true,
	".svgz":   true,
	".xml":    true,
	".xsl":    true,
	".xslt":   true,
	".rdf":    true,
	".atom":   true,
	".rss":    true,
	".mathml": true,
	".mml":    true,
	".xul":    true,
	".wml":    true,
}

var binaryDangerousExtensions = map[string]bool{
	".swf":  true,
	".svgz": true,
}

// safePassiveMimeAllowlist is the strict allowlist of passive MIME types permitted
// by DetectSafeMimeType (SEC-01). Any XML, SVG, HTML, multipart, script, or unknown
// MIME type is neutralized to application/octet-stream (or text/plain; charset=utf-8
// for text extensions).
var safePassiveMimeAllowlist = map[string]string{
	// Documents
	"application/pdf":                                                           "application/pdf",
	"application/msword":                                                        "application/msword",
	"application/vnd.ms-excel":                                                  "application/vnd.ms-excel",
	"application/vnd.ms-powerpoint":                                             "application/vnd.ms-powerpoint",
	"application/vnd.openxmlformats-officedocument.wordprocessingml.document":   "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
	"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":         "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
	"application/vnd.openxmlformats-officedocument.presentationml.presentation": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
	"application/vnd.oasis.opendocument.text":                                   "application/vnd.oasis.opendocument.text",
	"application/vnd.oasis.opendocument.spreadsheet":                            "application/vnd.oasis.opendocument.spreadsheet",
	"application/vnd.oasis.opendocument.presentation":                           "application/vnd.oasis.opendocument.presentation",
	"application/rtf":      "application/rtf",
	"application/epub+zip": "application/epub+zip",

	// Images (strictly excluding image/svg*)
	"image/jpeg":               "image/jpeg",
	"image/png":                "image/png",
	"image/gif":                "image/gif",
	"image/webp":               "image/webp",
	"image/avif":               "image/avif",
	"image/heic":               "image/heic",
	"image/heif":               "image/heif",
	"image/bmp":                "image/bmp",
	"image/x-icon":             "image/x-icon",
	"image/vnd.microsoft.icon": "image/vnd.microsoft.icon",
	"image/tiff":               "image/tiff",

	// Video (standard types)
	"video/mp4":        "video/mp4",
	"video/webm":       "video/webm",
	"video/quicktime":  "video/quicktime",
	"video/x-matroska": "video/x-matroska",
	"video/x-msvideo":  "video/x-msvideo",
	"video/ogg":        "video/ogg",
	"video/mpeg":       "video/mpeg",
	"video/3gpp":       "video/3gpp",
	"video/3gpp2":      "video/3gpp2",

	// Audio (standard types)
	"audio/mpeg":   "audio/mpeg",
	"audio/wav":    "audio/wav",
	"audio/x-wav":  "audio/x-wav",
	"audio/wave":   "audio/wave",
	"audio/ogg":    "audio/ogg",
	"audio/flac":   "audio/flac",
	"audio/x-flac": "audio/x-flac",
	"audio/aac":    "audio/aac",
	"audio/mp4":    "audio/mp4",
	"audio/opus":   "audio/opus",
	"audio/webm":   "audio/webm",

	// Text / structured passive types
	"text/plain":         "text/plain; charset=utf-8",
	"text/csv":           "text/csv; charset=utf-8",
	"text/markdown":      "text/markdown; charset=utf-8",
	"application/json":   "application/json",
	"application/x-yaml": "application/x-yaml",
	"application/toml":   "application/toml",

	// Archives / generic binary
	"application/zip":             "application/zip",
	"application/gzip":            "application/gzip",
	"application/x-gzip":          "application/gzip",
	"application/x-tar":           "application/x-tar",
	"application/x-7z-compressed": "application/x-7z-compressed",
	"application/vnd.rar":         "application/vnd.rar",
	"application/octet-stream":    "application/octet-stream",
}

func isSafePlainTextExtension(ext string) bool {
	mapped, ok := extensionMimeMap[ext]
	return ok && strings.HasPrefix(mapped, "text/")
}

func isDangerousActiveMime(m string) bool {
	base := baseMediaType(m)
	if base == "" {
		return false
	}
	if strings.HasPrefix(base, "text/html") ||
		base == "text/xml" ||
		base == "application/xml" ||
		strings.HasSuffix(base, "+xml") ||
		strings.HasPrefix(base, "image/svg") ||
		strings.HasPrefix(base, "multipart/") {
		return true
	}
	switch base {
	case "text/javascript",
		"application/javascript",
		"application/x-javascript",
		"text/ecmascript",
		"application/ecmascript",
		"text/xsl",
		"text/cache-manifest",
		"message/rfc822",
		"application/x-shockwave-flash",
		"application/x-httpd-php":
		return true
	default:
		return false
	}
}

func baseMediaType(m string) string {
	mediaType, _, err := mime.ParseMediaType(m)
	if err != nil {
		if idx := strings.IndexByte(m, ';'); idx >= 0 {
			m = m[:idx]
		}
		return strings.ToLower(strings.TrimSpace(m))
	}
	return strings.ToLower(strings.TrimSpace(mediaType))
}

func neutralizeUnsafeMime(ext string) string {
	if isSafePlainTextExtension(ext) {
		return "text/plain; charset=utf-8"
	}
	return "application/octet-stream"
}

func hasPDFMagic(sample []byte) bool {
	return bytes.HasPrefix(bytes.TrimLeft(sample, " \t\r\n"), []byte("%PDF-"))
}

// DetectSafeMimeType determines a safe passive MIME type by sniffing sample bytes with
// http.DetectContentType, refining generic container/text types using the file extension,
// and enforcing a strict allowlist of passive MIME types so active HTML/JS/XML/SVG/multipart
// payloads cannot trigger stored XSS.
func DetectSafeMimeType(sample []byte, filename string, clientMime string) string {
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(filename)))

	// Never serve dangerous active script/HTML/XML/SVG file extensions as active MIME types.
	if dangerousExtensions[ext] {
		if binaryDangerousExtensions[ext] {
			return "application/octet-stream"
		}
		return "text/plain; charset=utf-8"
	}

	sniffed := "application/octet-stream"
	if len(sample) > 0 {
		sniffed = http.DetectContentType(sample)
	}
	sniffedBase := baseMediaType(sniffed)

	// If content itself sniffs as HTML, XML, SVG, multipart, or other active content, neutralize immediately.
	if isDangerousActiveMime(sniffedBase) {
		return neutralizeUnsafeMime(ext)
	}

	// Refine with extension when sample is empty or sniffed type is generic/container.
	if mapped, ok := extensionMimeMap[ext]; ok {
		switch {
		case ext == ".pdf":
			if len(sample) == 0 || hasPDFMagic(sample) {
				return mapped
			}
		case len(sample) == 0:
			return mapped
		case sniffedBase == "application/octet-stream":
			return mapped
		case sniffedBase == "application/zip" && (ext == ".docx" || ext == ".xlsx" || ext == ".pptx" || ext == ".odt" || ext == ".ods" || ext == ".odp" || ext == ".epub"):
			return mapped
		case sniffedBase == "text/plain" && (strings.HasPrefix(mapped, "text/") || mapped == "application/json" || mapped == "application/x-yaml" || mapped == "application/toml"):
			return mapped
		case sniffedBase == "video/mp4" && ext == ".m4a":
			return mapped
		case sniffedBase == "application/ogg" && (ext == ".ogg" || ext == ".oga" || ext == ".ogv" || ext == ".opus"):
			return mapped
		}
	}

	// Fallback to strictly allowlisted passive clientMime only when content is opaque octet-stream.
	result := sniffed
	if baseMediaType(result) == "application/octet-stream" && strings.TrimSpace(clientMime) != "" {
		if mediaType, _, err := mime.ParseMediaType(clientMime); err == nil {
			clientBase := strings.ToLower(strings.TrimSpace(mediaType))
			if !isDangerousActiveMime(clientBase) && clientBase != "application/octet-stream" {
				if clientBase == "application/pdf" && len(sample) > 0 && !hasPDFMagic(sample) {
					// Refuse to claim application/pdf when sample bytes lack %PDF- magic.
				} else if canonical, ok := safePassiveMimeAllowlist[clientBase]; ok {
					result = canonical
				}
			}
		}
	}

	resultBase := baseMediaType(result)
	if isDangerousActiveMime(resultBase) {
		return neutralizeUnsafeMime(ext)
	}
	if canonical, ok := safePassiveMimeAllowlist[resultBase]; ok {
		return canonical
	}
	return neutralizeUnsafeMime(ext)
}

var (
	trustedProxyMu   sync.RWMutex
	trustedProxyNets = ParseTrustedProxyCIDRs([]string{"127.0.0.1/8", "::1/128"})
)

// ParseTrustedProxyCIDRs parses CIDR ranges or bare IP addresses into []*net.IPNet.
// Catch-all wildcards (0.0.0.0/0, ::/0, ::ffff:0:0/96) and malformed entries are ignored.
func ParseTrustedProxyCIDRs(cidrs []string) []*net.IPNet {
	if len(cidrs) == 0 {
		return nil
	}
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, raw := range cidrs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.EqualFold(trimmed, "none") {
			continue
		}
		if prefix, err := netip.ParsePrefix(trimmed); err == nil {
			addr := prefix.Addr().Unmap()
			bits := prefix.Bits()
			if prefix.Addr().Is4In6() && bits >= 96 {
				bits -= 96
			}
			// Reject catch-all wildcards that would trust X-Forwarded-Proto from the entire internet.
			if bits <= 0 {
				continue
			}
			norm, normErr := addr.Prefix(bits)
			if normErr != nil {
				continue
			}
			norm = norm.Masked()
			totalBits := norm.Addr().BitLen()
			out = append(out, &net.IPNet{
				IP:   net.IP(norm.Addr().AsSlice()),
				Mask: net.CIDRMask(norm.Bits(), totalBits),
			})
			continue
		}
		if addr, err := netip.ParseAddr(trimmed); err == nil {
			unmapped := addr.Unmap()
			totalBits := unmapped.BitLen()
			out = append(out, &net.IPNet{
				IP:   net.IP(unmapped.AsSlice()),
				Mask: net.CIDRMask(totalBits, totalBits),
			})
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// SetTrustedProxyCIDRs configures the package-level trusted reverse proxy CIDRs used by
// RequestSchemeDefault and ShouldUseSecureCookie. Passing nil/empty disables trusting
// X-Forwarded-Proto headers completely.
func SetTrustedProxyCIDRs(cidrs []string) {
	parsed := ParseTrustedProxyCIDRs(cidrs)
	trustedProxyMu.Lock()
	trustedProxyNets = parsed
	trustedProxyMu.Unlock()
}

// TrustedProxyCIDRs returns a copy of the currently configured package-level trusted proxy CIDRs.
func TrustedProxyCIDRs() []*net.IPNet {
	trustedProxyMu.RLock()
	defer trustedProxyMu.RUnlock()
	if len(trustedProxyNets) == 0 {
		return nil
	}
	cp := make([]*net.IPNet, len(trustedProxyNets))
	copy(cp, trustedProxyNets)
	return cp
}

func isRemoteAddrTrustedProxy(remoteAddr string, trustedProxies []*net.IPNet) bool {
	if len(trustedProxies) == 0 {
		return false
	}
	trimmed := strings.TrimSpace(remoteAddr)
	if trimmed == "" {
		return false
	}
	host := trimmed
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip := net.IP(addr.Unmap().AsSlice())
	for _, network := range trustedProxies {
		if network == nil {
			continue
		}
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

// rightmostForwardedProto returns the rightmost non-empty hop across all X-Forwarded-Proto
// header lines, matching the hop appended by our closest trusted reverse proxy.
func rightmostForwardedProto(headers http.Header) string {
	vals := headers.Values("X-Forwarded-Proto")
	for i := len(vals) - 1; i >= 0; i-- {
		parts := strings.Split(vals[i], ",")
		for j := len(parts) - 1; j >= 0; j-- {
			if hop := strings.TrimSpace(parts[j]); hop != "" {
				return hop
			}
		}
	}
	return ""
}

// RequestScheme returns the effective request scheme ("https" or "http").
// It returns "https" when r.TLS != nil; otherwise it ONLY consults X-Forwarded-Proto
// when the direct TCP peer r.RemoteAddr matches a CIDR in trustedProxies, reading the
// rightmost comma-separated hop (closest trusted proxy) so untrusted client-injected
// leftmost values cannot spoof HTTPS.
func RequestScheme(r *http.Request, trustedProxies []*net.IPNet) string {
	if r == nil {
		return "http"
	}
	if r.TLS != nil {
		return "https"
	}
	if isRemoteAddrTrustedProxy(r.RemoteAddr, trustedProxies) {
		proto := rightmostForwardedProto(r.Header)
		if strings.EqualFold(proto, "https") {
			return "https"
		}
		if strings.EqualFold(proto, "http") {
			return "http"
		}
	}
	return "http"
}

// RequestSchemeDefault returns RequestScheme using the package-level TrustedProxyCIDRs
// (loopback-only by default, or configured from GIN_TRUSTED_PROXIES via SetTrustedProxyCIDRs).
func RequestSchemeDefault(r *http.Request) string {
	return RequestScheme(r, TrustedProxyCIDRs())
}

// ShouldUseSecureCookie determines whether auth/session cookies should set the Secure attribute.
// Mode "true" always returns true; "false" always returns false; "auto" (default) returns true
// when the request arrived over TLS or via a trusted HTTPS reverse proxy.
func ShouldUseSecureCookie(c *gin.Context, cookieSecureMode string) bool {
	switch strings.ToLower(strings.TrimSpace(cookieSecureMode)) {
	case "true", "1", "yes":
		return true
	case "false", "0", "no":
		return false
	default:
		if c == nil || c.Request == nil {
			return false
		}
		return RequestSchemeDefault(c.Request) == "https"
	}
}
