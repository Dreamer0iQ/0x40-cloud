package spa

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/middleware"
	"github.com/gin-gonic/gin"
)

func TestInjectOpenGraphMeta_EscapesHTMLAndInjectsBeforeHeadClose(t *testing.T) {
	baseHTML := []byte(`<!doctype html><html><head><title>0x40 Cloud</title></head><body>app</body></html>`)

	out := InjectOpenGraphMeta(
		baseHTML,
		`Summer "2026" <script>alert(1)</script>`,
		`Photos & notes for Alice > Bob`,
		`https://cloud.example.com/share/abc?x=1&y=2`,
	)
	got := string(out)

	if strings.Contains(got, "<script>") {
		t.Fatalf("expected raw script tag to be escaped, got:\n%s", got)
	}
	if !strings.Contains(got, `<meta property="og:title" content="Summer &#34;2026&#34; &lt;script&gt;alert(1)&lt;/script&gt;" />`) {
		t.Fatalf("missing escaped og:title, got:\n%s", got)
	}
	if !strings.Contains(got, `<meta property="og:description" content="Photos &amp; notes for Alice &gt; Bob" />`) {
		t.Fatalf("missing escaped og:description, got:\n%s", got)
	}
	if !strings.Contains(got, `<meta property="og:type" content="website" />`) {
		t.Fatalf("missing og:type, got:\n%s", got)
	}
	if !strings.Contains(got, `<meta name="twitter:card" content="summary" />`) {
		t.Fatalf("missing twitter:card, got:\n%s", got)
	}
	if !strings.Contains(got, `<meta property="og:url" content="https://cloud.example.com/share/abc?x=1&amp;y=2" />`) {
		t.Fatalf("missing escaped og:url, got:\n%s", got)
	}

	headEnd := strings.Index(got, "</head>")
	ogIdx := strings.Index(got, `property="og:title"`)
	if headEnd < 0 || ogIdx < 0 || ogIdx > headEnd {
		t.Fatalf("expected OG tags before </head>, headEnd=%d ogIdx=%d", headEnd, ogIdx)
	}
}

func TestRenderOGHTML_EscapesAndBuildsMinimalDocument(t *testing.T) {
	got := string(RenderOGHTML(
		`Report "Q4" <script>evil()</script>`,
		`Shared & verified > all`,
		`https://cloud.example.com/share/tok?a=1&b=2`,
	))

	if !strings.HasPrefix(got, "<!doctype html>\n") {
		t.Fatalf("expected HTML5 doctype, got:\n%s", got)
	}
	if strings.Contains(got, "<script>") {
		t.Fatalf("raw script tag must be escaped, got:\n%s", got)
	}
	for _, want := range []string{
		`<title>Report &#34;Q4&#34; &lt;script&gt;evil()&lt;/script&gt;</title>`,
		`<meta name="description" content="Shared &amp; verified &gt; all" />`,
		`<meta property="og:type" content="website" />`,
		`<meta name="twitter:card" content="summary" />`,
		`<meta property="og:title" content="Report &#34;Q4&#34; &lt;script&gt;evil()&lt;/script&gt;" />`,
		`<meta name="twitter:title" content="Report &#34;Q4&#34; &lt;script&gt;evil()&lt;/script&gt;" />`,
		`<meta property="og:description" content="Shared &amp; verified &gt; all" />`,
		`<meta name="twitter:description" content="Shared &amp; verified &gt; all" />`,
		`<meta property="og:url" content="https://cloud.example.com/share/tok?a=1&amp;b=2" />`,
		`</head>`,
		`<body></body>`,
		`</html>`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("RenderOGHTML missing %q in:\n%s", want, got)
		}
	}

	// Empty pageURL omits og:url cleanly.
	noURL := string(RenderOGHTML("Public Share", "Encrypted file.", ""))
	if strings.Contains(noURL, `og:url`) {
		t.Fatalf("expected og:url omitted when pageURL is empty, got:\n%s", noURL)
	}
}

func TestSPA_DynamicOpenGraphInjectionOnShareAndDropRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)

	fsys := fstest.MapFS{
		"index.html": {Data: []byte(`<!doctype html><html><head><title>0x40 Cloud</title></head><body>SPA</body></html>`)},
	}

	var resolvedPaths []string
	SetOGResolver(func(reqPath string) (string, string, bool) {
		resolvedPaths = append(resolvedPaths, reqPath)
		switch reqPath {
		case "/share/public-gallery":
			return "Iceland Trip · Studio Cloud", "Selected RAW exports for review.", true
		case "/share/locked-secret":
			// Simulates password-protected share: must not leak filename
			return "Protected Share · Studio Cloud", "Password-protected encrypted share on Studio Cloud.", true
		case "/drop/client-intake":
			return "Q4 Tax Uploads", "Upload signed PDFs securely.", true
		default:
			return "", "", false
		}
	})
	t.Cleanup(func() { SetOGResolver(nil) })

	r := gin.New()
	RegisterRoutesWithFS(r, fsys)

	// 1. Unlocked public share gets dynamic OG tags
	req1 := httptest.NewRequest(http.MethodGet, "https://vault.example.com/share/public-gallery", nil)
	w1 := httptest.NewRecorder()
	r.ServeHTTP(w1, req1)
	if w1.Code != http.StatusOK {
		t.Fatalf("GET /share/public-gallery status=%d", w1.Code)
	}
	if !strings.Contains(w1.Body.String(), `og:title" content="Iceland Trip · Studio Cloud"`) {
		t.Fatalf("missing og:title in response: %s", w1.Body.String())
	}
	if !strings.Contains(w1.Body.String(), `og:description" content="Selected RAW exports for review."`) {
		t.Fatalf("missing og:description in response: %s", w1.Body.String())
	}

	// 2. Drop-Box route gets dynamic OG tags
	req2 := httptest.NewRequest(http.MethodGet, "https://vault.example.com/drop/client-intake", nil)
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("GET /drop/client-intake status=%d", w2.Code)
	}
	if !strings.Contains(w2.Body.String(), `og:title" content="Q4 Tax Uploads"`) {
		t.Fatalf("missing dropbox og:title: %s", w2.Body.String())
	}

	// 3. Regular app route (/dashboard) does NOT trigger OG resolver
	req3 := httptest.NewRequest(http.MethodGet, "https://vault.example.com/dashboard", nil)
	w3 := httptest.NewRecorder()
	r.ServeHTTP(w3, req3)
	if w3.Code != http.StatusOK {
		t.Fatalf("GET /dashboard status=%d", w3.Code)
	}
	if strings.Contains(w3.Body.String(), `og:title`) {
		t.Fatalf("did not expect og:title on /dashboard: %s", w3.Body.String())
	}
	for _, p := range resolvedPaths {
		if p == "/dashboard" {
			t.Fatalf("resolver should not be invoked for non-public route %q", p)
		}
	}
}

func TestBuildPublicRequestURL_AllowedOriginsValidation(t *testing.T) {
	t.Cleanup(func() { SetAllowedOrigins(nil) })

	// Without configured allowed origins, spoofed Host must NOT be reflected.
	SetAllowedOrigins(nil)
	reqNoCfg := httptest.NewRequest(http.MethodGet, "http://evil.attacker.test/share/tok1", nil)
	reqNoCfg.Header.Set("X-Forwarded-Proto", "https")
	if got := buildPublicRequestURL(reqNoCfg); got != "" {
		t.Fatalf("expected empty og:url when allowed origins unconfigured, got %q", got)
	}

	// With configured allowed origins, matching host uses canonical origin; spoofed host falls back to primary origin.
	SetAllowedOrigins([]string{"https://cloud.example.com", "https://alt.example.com:8443", "*"})

	reqMatch := httptest.NewRequest(http.MethodGet, "http://alt.example.com:8443/share/tok2", nil)
	if got := buildPublicRequestURL(reqMatch); got != "https://alt.example.com:8443/share/tok2" {
		t.Fatalf("expected canonical matching origin, got %q", got)
	}

	reqSpoof := httptest.NewRequest(http.MethodGet, "http://evil.attacker.test/share/tok3", nil)
	reqSpoof.Header.Set("X-Forwarded-Proto", "http")
	if got := buildPublicRequestURL(reqSpoof); got != "https://cloud.example.com/share/tok3" {
		t.Fatalf("expected spoofed host to fall back to primary allowed origin, got %q", got)
	}

	// When both http and https origins exist for the same host, buildPublicRequestURL MUST use
	// utils.RequestSchemeDefault (ignoring untrusted peers and honoring only the rightmost trusted hop).
	SetAllowedOrigins([]string{"http://dual.example.com", "https://dual.example.com"})

	reqUntrustedPeer := httptest.NewRequest(http.MethodGet, "http://dual.example.com/share/tok4", nil)
	reqUntrustedPeer.RemoteAddr = "203.0.113.55:44321"
	reqUntrustedPeer.Header.Set("X-Forwarded-Proto", "https")
	if got := buildPublicRequestURL(reqUntrustedPeer); got != "http://dual.example.com/share/tok4" {
		t.Fatalf("expected untrusted peer X-Forwarded-Proto to be ignored, got %q", got)
	}

	reqTrustedSpoofLeft := httptest.NewRequest(http.MethodGet, "http://dual.example.com/share/tok5", nil)
	reqTrustedSpoofLeft.RemoteAddr = "127.0.0.1:44322"
	reqTrustedSpoofLeft.Header.Set("X-Forwarded-Proto", "https, http")
	if got := buildPublicRequestURL(reqTrustedSpoofLeft); got != "http://dual.example.com/share/tok5" {
		t.Fatalf("expected rightmost trusted proxy hop (http) to win over spoofed leftmost (https), got %q", got)
	}

	reqTrustedRightHTTPS := httptest.NewRequest(http.MethodGet, "http://dual.example.com/share/tok6", nil)
	reqTrustedRightHTTPS.RemoteAddr = "127.0.0.1:44323"
	reqTrustedRightHTTPS.Header.Set("X-Forwarded-Proto", "http, https")
	if got := buildPublicRequestURL(reqTrustedRightHTTPS); got != "https://dual.example.com/share/tok6" {
		t.Fatalf("expected rightmost trusted proxy hop (https) to select https origin, got %q", got)
	}
}

func TestRegisterOGCrawlerFallback(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Cleanup(func() {
		SetOGResolver(nil)
		SetAllowedOrigins(nil)
	})

	resolverCalls := 0
	SetOGResolver(func(reqPath string) (string, string, bool) {
		resolverCalls++
		switch reqPath {
		case "/share/public-gallery":
			return "Iceland Trip · Studio Cloud", "Selected RAW exports for review.", true
		case "/share/locked-secret":
			// Simulates password-protected share: generic metadata only, never leaks secret filename/note.
			return "Protected Share · Studio Cloud", "Password-protected encrypted share on Studio Cloud.", true
		case "/share/xss-payload":
			return `Title <script>alert("xss")</script>`, `Notes & "quotes" > evil`, true
		case "/drop/client-intake":
			return "Q4 Tax Uploads", "Upload signed PDFs securely.", true
		default:
			return "", "", false
		}
	})
	SetAllowedOrigins([]string{"https://cloud.example.com", "https://alt.example.com:8443"})

	r := gin.New()
	r.Use(middleware.SecurityHeadersMiddleware())
	mwCalled := 0
	blockAll := false
	rateLimiter := func(c *gin.Context) {
		mwCalled++
		if blockAll {
			c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": "rate limit exceeded"})
			return
		}
		c.Next()
	}
	RegisterOGCrawlerFallback(r, rateLimiter)

	// 1. Valid public share GET with matching allowed origin.
	reqShare := httptest.NewRequest(http.MethodGet, "http://alt.example.com:8443/share/public-gallery", nil)
	reqShare.RemoteAddr = "198.51.100.10:40001"
	wShare := httptest.NewRecorder()
	r.ServeHTTP(wShare, reqShare)
	if wShare.Code != http.StatusOK {
		t.Fatalf("GET /share/public-gallery: status=%d body=%s", wShare.Code, wShare.Body.String())
	}
	if ct := wShare.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Fatalf("Content-Type = %q, want text/html; charset=utf-8", ct)
	}
	if cc := wShare.Header().Get("Cache-Control"); cc != "no-cache" {
		t.Fatalf("Cache-Control = %q, want no-cache", cc)
	}
	if csp := wShare.Header().Get("Content-Security-Policy"); csp != SPASecurityCSP {
		t.Fatalf("CSP = %q, want SPASecurityCSP", csp)
	}
	body := wShare.Body.String()
	for _, want := range []string{
		`<title>Iceland Trip · Studio Cloud</title>`,
		`<meta property="og:title" content="Iceland Trip · Studio Cloud" />`,
		`<meta property="og:description" content="Selected RAW exports for review." />`,
		`<meta property="og:url" content="https://alt.example.com:8443/share/public-gallery" />`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("GET /share/public-gallery missing %q in:\n%s", want, body)
		}
	}

	// 2. Valid public share HEAD returns 200 with headers, Content-Length, and empty body.
	reqHead := httptest.NewRequest(http.MethodHead, "http://alt.example.com:8443/share/public-gallery", nil)
	reqHead.RemoteAddr = "198.51.100.11:40002"
	wHead := httptest.NewRecorder()
	r.ServeHTTP(wHead, reqHead)
	if wHead.Code != http.StatusOK {
		t.Fatalf("HEAD /share/public-gallery: status=%d", wHead.Code)
	}
	if ct := wHead.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Fatalf("HEAD Content-Type = %q, want text/html; charset=utf-8", ct)
	}
	if cc := wHead.Header().Get("Cache-Control"); cc != "no-cache" {
		t.Fatalf("HEAD Cache-Control = %q, want no-cache", cc)
	}
	if csp := wHead.Header().Get("Content-Security-Policy"); csp != SPASecurityCSP {
		t.Fatalf("HEAD CSP = %q, want SPASecurityCSP", csp)
	}
	if wHead.Body.Len() != 0 {
		t.Fatalf("HEAD response must have empty body, got %d bytes", wHead.Body.Len())
	}
	if wHead.Header().Get("Content-Length") == "" {
		t.Fatalf("HEAD response expected non-empty Content-Length")
	}

	// 3. Valid drop-box GET with spoofed Host falls back strictly to primary ALLOWED_ORIGINS entry.
	reqDrop := httptest.NewRequest(http.MethodGet, "http://evil.attacker.test/drop/client-intake", nil)
	reqDrop.RemoteAddr = "198.51.100.12:40003"
	reqDrop.Header.Set("X-Forwarded-Proto", "http")
	wDrop := httptest.NewRecorder()
	r.ServeHTTP(wDrop, reqDrop)
	if wDrop.Code != http.StatusOK {
		t.Fatalf("GET /drop/client-intake: status=%d", wDrop.Code)
	}
	dropBody := wDrop.Body.String()
	if strings.Contains(dropBody, "evil.attacker.test") {
		t.Fatalf("spoofed Host leaked into og:url:\n%s", dropBody)
	}
	if !strings.Contains(dropBody, `<meta property="og:url" content="https://cloud.example.com/drop/client-intake" />`) {
		t.Fatalf("expected primary ALLOWED_ORIGINS fallback in og:url:\n%s", dropBody)
	}
	if !strings.Contains(dropBody, `<meta property="og:title" content="Q4 Tax Uploads" />`) {
		t.Fatalf("missing dropbox og:title:\n%s", dropBody)
	}

	// 4. Valid drop-box HEAD.
	reqDropHead := httptest.NewRequest(http.MethodHead, "https://cloud.example.com/drop/client-intake", nil)
	reqDropHead.RemoteAddr = "198.51.100.13:40004"
	wDropHead := httptest.NewRecorder()
	r.ServeHTTP(wDropHead, reqDropHead)
	if wDropHead.Code != http.StatusOK || wDropHead.Body.Len() != 0 {
		t.Fatalf("HEAD /drop/client-intake: status=%d bodyLen=%d", wDropHead.Code, wDropHead.Body.Len())
	}

	// 5. Locked share serves generic metadata without leaking private filename/notes.
	reqLocked := httptest.NewRequest(http.MethodGet, "https://cloud.example.com/share/locked-secret", nil)
	reqLocked.RemoteAddr = "198.51.100.14:40005"
	wLocked := httptest.NewRecorder()
	r.ServeHTTP(wLocked, reqLocked)
	if wLocked.Code != http.StatusOK {
		t.Fatalf("GET /share/locked-secret: status=%d", wLocked.Code)
	}
	if !strings.Contains(wLocked.Body.String(), "Protected Share · Studio Cloud") {
		t.Fatalf("expected generic locked share metadata, got:\n%s", wLocked.Body.String())
	}

	// 6. Malicious HTML characters are strictly escaped.
	reqXSS := httptest.NewRequest(http.MethodGet, "https://cloud.example.com/share/xss-payload", nil)
	reqXSS.RemoteAddr = "198.51.100.15:40006"
	wXSS := httptest.NewRecorder()
	r.ServeHTTP(wXSS, reqXSS)
	if wXSS.Code != http.StatusOK {
		t.Fatalf("GET /share/xss-payload: status=%d", wXSS.Code)
	}
	if strings.Contains(wXSS.Body.String(), "<script>") {
		t.Fatalf("unescaped <script> in OG fallback HTML:\n%s", wXSS.Body.String())
	}
	if !strings.Contains(wXSS.Body.String(), `Title &lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt;`) {
		t.Fatalf("expected HTML-escaped title in:\n%s", wXSS.Body.String())
	}

	// 7. Unknown/invalid share or drop token returns 404 JSON cleanly (never HTML).
	for _, unknownPath := range []string{"/share/does-not-exist", "/drop/does-not-exist"} {
		reqMiss := httptest.NewRequest(http.MethodGet, "https://cloud.example.com"+unknownPath, nil)
		reqMiss.RemoteAddr = "198.51.100.16:40007"
		wMiss := httptest.NewRecorder()
		r.ServeHTTP(wMiss, reqMiss)
		if wMiss.Code != http.StatusNotFound {
			t.Fatalf("GET %s: status=%d, want 404", unknownPath, wMiss.Code)
		}
		var errBody map[string]any
		if err := json.Unmarshal(wMiss.Body.Bytes(), &errBody); err != nil || errBody["error"] == nil {
			t.Fatalf("GET %s: expected JSON error response, got %q", unknownPath, wMiss.Body.String())
		}
	}

	// 8. When ALLOWED_ORIGINS is empty, og:url is omitted (never reflects Host).
	SetAllowedOrigins(nil)
	reqNoOrigin := httptest.NewRequest(http.MethodGet, "http://evil.attacker.test/share/public-gallery", nil)
	reqNoOrigin.RemoteAddr = "198.51.100.17:40008"
	wNoOrigin := httptest.NewRecorder()
	r.ServeHTTP(wNoOrigin, reqNoOrigin)
	if wNoOrigin.Code != http.StatusOK {
		t.Fatalf("GET without allowed origins: status=%d", wNoOrigin.Code)
	}
	if strings.Contains(wNoOrigin.Body.String(), "og:url") || strings.Contains(wNoOrigin.Body.String(), "evil.attacker.test") {
		t.Fatalf("expected og:url omitted when ALLOWED_ORIGINS empty, got:\n%s", wNoOrigin.Body.String())
	}

	// 9. Supplied rate-limit middleware runs BEFORE OGResolver and can abort with 429.
	callsBefore := resolverCalls
	blockAll = true
	reqRL := httptest.NewRequest(http.MethodGet, "https://cloud.example.com/share/public-gallery", nil)
	reqRL.RemoteAddr = "198.51.100.18:40009"
	wRL := httptest.NewRecorder()
	r.ServeHTTP(wRL, reqRL)
	if wRL.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 from rate-limit middleware, got %d", wRL.Code)
	}
	if resolverCalls != callsBefore {
		t.Fatalf("OGResolver must not be invoked when rate-limit middleware aborts")
	}
	if mwCalled == 0 {
		t.Fatalf("expected middleware to be invoked")
	}

	// 10. Nil OGResolver returns 404 JSON cleanly.
	blockAll = false
	SetOGResolver(nil)
	reqNilResolver := httptest.NewRequest(http.MethodGet, "https://cloud.example.com/share/public-gallery", nil)
	reqNilResolver.RemoteAddr = "198.51.100.19:40010"
	wNilResolver := httptest.NewRecorder()
	r.ServeHTTP(wNilResolver, reqNilResolver)
	if wNilResolver.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when OGResolver is nil, got %d", wNilResolver.Code)
	}
}

func TestOGRateLimiter_IPv6Prefix64AndMappedIPv4(t *testing.T) {
	lim := newOGRateLimiter(3, ogRateLimitWindow, 100)

	// Three distinct IPv6 /128 addresses inside the same /64 MUST share one bucket.
	if !lim.allow("2001:db8:cafe:1111::1") {
		t.Fatalf("1st /128 in /64 should be allowed")
	}
	if !lim.allow("2001:db8:cafe:1111::2") {
		t.Fatalf("2nd /128 in /64 should be allowed")
	}
	if !lim.allow("2001:db8:cafe:1111:dead:beef::ffff") {
		t.Fatalf("3rd /128 in /64 should be allowed")
	}
	if lim.allow("2001:db8:cafe:1111:9999::1") {
		t.Fatalf("4th /128 in same IPv6 /64 MUST be rejected by shared /64 bucket")
	}

	// Distinct /64 gets an independent bucket.
	if !lim.allow("2001:db8:cafe:2222::1") {
		t.Fatalf("distinct IPv6 /64 should be allowed")
	}

	// Native IPv4 and IPv4-in-IPv6 mapped address share the exact same bucket.
	if !lim.allow("198.51.100.99") || !lim.allow("::ffff:198.51.100.99") || !lim.allow("198.51.100.99") {
		t.Fatalf("first 3 IPv4 / IPv4-in-IPv6 hits should be allowed")
	}
	if lim.allow("::ffff:198.51.100.99") {
		t.Fatalf("4th hit via IPv4-in-IPv6 MUST be rejected by shared IPv4 bucket")
	}
}

