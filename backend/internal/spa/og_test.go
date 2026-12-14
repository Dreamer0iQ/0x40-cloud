package spa

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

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
}
