package utils

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestSanitizeValidateAndJoinPaths(t *testing.T) {
	valid := map[string]string{
		"":              "/",
		"/":             "/",
		"docs":          "/docs",
		"/docs/":        "/docs",
		"/docs/2026/q1": "/docs/2026/q1",
		"//a//b/":       "/a/b",
		"/report..v2":   "/report..v2",
		"/папка/файл":   "/папка/файл",
	}
	for in, want := range valid {
		got, err := SanitizePath(in)
		if err != nil {
			t.Errorf("SanitizePath(%q) unexpected error: %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("SanitizePath(%q) = %q, want %q", in, got, want)
		}
		if !ValidatePath(in) {
			t.Errorf("ValidatePath(%q) = false, want true", in)
		}
	}

	invalid := []string{
		"..",
		"/..",
		"/../etc/passwd",
		"/docs/../secret",
		`docs\sub`,
		"/bad<name>",
		"/bad|name",
		"/bad\x00name",
		"/bad\nname",
	}
	for _, in := range invalid {
		if _, err := SanitizePath(in); err == nil {
			t.Errorf("SanitizePath(%q) expected error, got nil", in)
		}
		if ValidatePath(in) {
			t.Errorf("ValidatePath(%q) = true, want false", in)
		}
	}

	got, err := JoinPaths("/docs", "2026/q1")
	if err != nil || got != "/docs/2026/q1" {
		t.Fatalf("JoinPaths(/docs, 2026/q1) = %q, %v", got, err)
	}
	if _, err := JoinPaths("/docs", "../secret"); err == nil {
		t.Fatal("expected JoinPaths to reject traversal")
	}
}

func TestSanitizeFilename(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"report.pdf", "report.pdf"},
		{"  trimmed.txt  ", "trimmed.txt"},
		{"отчёт 2026.docx", "отчёт 2026.docx"},
		{".gitignore", ".gitignore"},
		{strings.Repeat("ж", 255), strings.Repeat("ж", 255)},
	}
	for _, tc := range valid {
		got, err := SanitizeFilename(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("SanitizeFilename(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}

	invalid := []string{
		"",
		"   ",
		".",
		"..",
		"a/b.txt",
		`a\b.txt`,
		"a\x00b.txt",
		"a\nb.txt",
		"a\rb.txt",
		"a\tb.txt",
		"a\x1fb.txt",
		"a\x7fb.txt",
		strings.Repeat("a", 256),
		strings.Repeat("ж", 256),
		string([]byte{0xff, 0xfe}),
	}
	for _, in := range invalid {
		if got, err := SanitizeFilename(in); err == nil {
			t.Errorf("SanitizeFilename(%q) succeeded with %q, want error", in, got)
		}
	}
}

func TestFormatContentDisposition(t *testing.T) {
	got := FormatContentDisposition(false, "report.pdf")
	want := `attachment; filename="report.pdf"; filename*=UTF-8''report.pdf`
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	gotInline := FormatContentDisposition(true, "my photo.jpg")
	wantInline := `inline; filename="my photo.jpg"; filename*=UTF-8''my%20photo.jpg`
	if gotInline != wantInline {
		t.Fatalf("got %q, want %q", gotInline, wantInline)
	}

	gotUTF8 := FormatContentDisposition(false, "привет.txt")
	if !strings.HasPrefix(gotUTF8, `attachment; filename="______.txt"; filename*=UTF-8''%D0%BF%D1%80%D0%B8%D0%B2%D0%B5%D1%82.txt`) {
		t.Fatalf("unexpected UTF-8 disposition: %q", gotUTF8)
	}

	injected := FormatContentDisposition(false, "evil\"\r\nX-Injected: true\\test.txt")
	if strings.ContainsAny(injected, "\r\n\\") {
		t.Fatalf("disposition still contains CRLF or backslash: %q", injected)
	}
	if strings.Count(injected, `"`) != 2 {
		t.Fatalf("disposition contains unescaped extra quotes: %q", injected)
	}

	emptyFallback := FormatContentDisposition(false, "\r\n\"\\")
	if !strings.Contains(emptyFallback, `filename="download"`) {
		t.Fatalf("expected fallback filename=download, got %q", emptyFallback)
	}
}

func TestParseRangeHeader(t *testing.T) {
	// No header
	r, hasRange, err := ParseRangeHeader("", 1000)
	if r != nil || hasRange || err != nil {
		t.Fatalf("empty header: got (%+v, %v, %v), want (nil, false, nil)", r, hasRange, err)
	}

	valid := []struct {
		header    string
		totalSize int64
		wantStart int64
		wantEnd   int64
	}{
		{"bytes=0-99", 1000, 0, 99},
		{"bytes=0-0", 1, 0, 0},
		{"bytes=500-", 1000, 500, 999},
		{"bytes=-200", 1000, 800, 999},
		{"bytes=-5000", 1000, 0, 999},   // suffix > totalSize clamps to full
		{"bytes=100-5000", 1000, 100, 999}, // end >= totalSize clamps to totalSize-1
		{"BYTES=10-20", 100, 10, 20},
	}
	for _, tc := range valid {
		got, has, err := ParseRangeHeader(tc.header, tc.totalSize)
		if err != nil || !has || got == nil {
			t.Errorf("ParseRangeHeader(%q, %d) failed: r=%+v has=%v err=%v", tc.header, tc.totalSize, got, has, err)
			continue
		}
		if got.Start != tc.wantStart || got.End != tc.wantEnd {
			t.Errorf("ParseRangeHeader(%q, %d) = [%d,%d], want [%d,%d]", tc.header, tc.totalSize, got.Start, got.End, tc.wantStart, tc.wantEnd)
		}
	}

	invalid := []struct {
		header    string
		totalSize int64
	}{
		{"items=0-10", 100},
		{"bytes=", 100},
		{"bytes=-", 100},
		{"bytes=0-10, 20-30", 100},
		{"bytes=50-10", 100},
		{"bytes=100-", 100},
		{"bytes=100-150", 100},
		{"bytes=-0", 100},
		{"bytes=0-0", 0},
		{"bytes=abc-10", 100},
		{"bytes=+0-10", 100},
		{"bytes=0--5", 100},
	}
	for _, tc := range invalid {
		got, has, err := ParseRangeHeader(tc.header, tc.totalSize)
		if err == nil || !has || got != nil {
			t.Errorf("ParseRangeHeader(%q, %d): expected error with hasRange=true, got (%+v, %v, %v)", tc.header, tc.totalSize, got, has, err)
		}
	}
}

func TestDetectSafeMimeType(t *testing.T) {
	zipHeader := []byte{'P', 'K', 0x03, 0x04, 0x14, 0x00, 0x00, 0x00}
	pngHeader := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 0x0d}
	pdfHeader := []byte("%PDF-1.7\n%test\n")
	xmlBody := []byte(`<?xml version="1.0" encoding="UTF-8"?><html xmlns="http://www.w3.org/1999/xhtml"><script>alert(1)</script></html>`)
	binaryBlob := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07}

	cases := []struct {
		name       string
		sample     []byte
		filename   string
		clientMime string
		want       string
	}{
		{"png magic", pngHeader, "photo.png", "image/png", "image/png"},
		{"mp4 binary", binaryBlob, "video.mp4", "", "video/mp4"},
		{"mp3 binary", binaryBlob, "track.mp3", "", "audio/mpeg"},
		{"webp binary", binaryBlob, "pic.webp", "", "image/webp"},
		{"heic binary", binaryBlob, "IMG_001.HEIC", "", "image/heic"},
		{"svg neutralized even without script tag", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><circle r="5"/></svg>`), "icon.svg", "image/svg+xml", "text/plain; charset=utf-8"},
		{"xss svg neutralized", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`), "evil.svg", "image/svg+xml", "text/plain; charset=utf-8"},
		{"svg empty sample neutralized", nil, "logo.svg", "image/svg+xml", "text/plain; charset=utf-8"},
		{"svgz binary neutralized", binaryBlob, "logo.svgz", "image/svg+xml", "application/octet-stream"},
		{"pdf empty", nil, "doc.pdf", "", "application/pdf"},
		{"pdf valid magic", pdfHeader, "doc.pdf", "", "application/pdf"},
		{"pdf with XML body neutralized", xmlBody, "evil.pdf", "application/pdf", "application/octet-stream"},
		{"pdf with binary non-pdf body neutralized", binaryBlob, "fake.pdf", "application/pdf", "application/octet-stream"},
		{"pdf.0x40enc with wap xhtml+xml clientMime neutralized", nil, "doc.pdf.0x40enc", "application/vnd.wap.xhtml+xml", "application/octet-stream"},
		{"pdf.0x40enc with mathml+xml clientMime neutralized", nil, "doc.pdf.0x40enc", "application/mathml+xml", "application/octet-stream"},
		{"pdf.0x40enc with rdf+xml clientMime neutralized", nil, "doc.pdf.0x40enc", "application/rdf+xml", "application/octet-stream"},
		{"pdf.0x40enc with atom+xml clientMime neutralized", nil, "doc.pdf.0x40enc", "application/atom+xml", "application/octet-stream"},
		{"pdf.0x40enc with rss+xml clientMime neutralized", nil, "doc.pdf.0x40enc", "application/rss+xml", "application/octet-stream"},
		{"pdf.0x40enc with svg clientMime neutralized", nil, "doc.pdf.0x40enc", "image/svg+xml", "application/octet-stream"},
		{"pdf.0x40enc with text/xml clientMime neutralized", nil, "doc.pdf.0x40enc", "text/xml", "application/octet-stream"},
		{"pdf.0x40enc with application/xml clientMime neutralized", nil, "doc.pdf.0x40enc", "application/xml", "application/octet-stream"},
		{"pdf.0x40enc with text/html clientMime neutralized", nil, "doc.pdf.0x40enc", "text/html; charset=utf-8", "application/octet-stream"},
		{"pdf.0x40enc with multipart clientMime neutralized", nil, "doc.pdf.0x40enc", "multipart/related", "application/octet-stream"},
		{"pdf.0x40enc with unknown non-allowlisted clientMime neutralized", nil, "doc.pdf.0x40enc", "application/x-custom-active", "application/octet-stream"},
		{"pdf.0x40enc with allowlisted pdf clientMime preserved", nil, "doc.pdf.0x40enc", "application/pdf", "application/pdf"},
		{"xml extension neutralized", xmlBody, "feed.xml", "application/xml", "text/plain; charset=utf-8"},
		{"xml sniffed in txt neutralized to text/plain", xmlBody, "notes.txt", "text/xml", "text/plain; charset=utf-8"},
		{"docx zip", zipHeader, "report.docx", "", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
		{"xlsx zip", zipHeader, "budget.xlsx", "", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"},
		{"markdown", []byte("# Title\nHello"), "README.md", "", "text/markdown; charset=utf-8"},
		{"json", []byte(`{"ok": true}`), "config.json", "", "application/json"},
		{"typescript", []byte("export const x: number = 1;\n"), "index.ts", "video/mp2t", "text/plain; charset=utf-8"},
		{"go source", []byte("package main\n"), "main.go", "", "text/plain; charset=utf-8"},
		{"html neutralized", []byte("<!DOCTYPE html><html><body>hi</body></html>"), "page.html", "text/html", "text/plain; charset=utf-8"},
		{"html sniffed in txt neutralized", []byte("<html><script>alert(1)</script></html>"), "notes.txt", "text/plain", "text/plain; charset=utf-8"},
		{"js extension neutralized", []byte("console.log('hi')"), "app.js", "application/javascript", "text/plain; charset=utf-8"},
		{"untrusted client text/html ignored", binaryBlob, "unknown.bin", "text/html", "application/octet-stream"},
		{"malformed client mime ignored", binaryBlob, "unknown.bin", "bad\r\nX-Inject: 1", "application/octet-stream"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := DetectSafeMimeType(tc.sample, tc.filename, tc.clientMime)
			if got != tc.want {
				t.Fatalf("DetectSafeMimeType(%q, clientMime=%q) = %q, want %q", tc.filename, tc.clientMime, got, tc.want)
			}
		})
	}
}

func TestShouldUseSecureCookieAndRequestScheme(t *testing.T) {
	gin.SetMode(gin.TestMode)

	origProxies := TrustedProxyCIDRs()
	t.Cleanup(func() {
		trustedProxyMu.Lock()
		trustedProxyNets = origProxies
		trustedProxyMu.Unlock()
	})
	SetTrustedProxyCIDRs([]string{"127.0.0.1/8", "::1/128", "172.18.0.0/16"})

	newCtx := func(remoteAddr string, withTLS bool, xfProtos ...string) *gin.Context {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		if remoteAddr != "" {
			req.RemoteAddr = remoteAddr
		}
		if withTLS {
			req.TLS = &tls.ConnectionState{}
		}
		for _, p := range xfProtos {
			req.Header.Add("X-Forwarded-Proto", p)
		}
		c.Request = req
		return c
	}

	if !ShouldUseSecureCookie(newCtx("203.0.113.5:1234", false), "true") {
		t.Fatal("mode=true must return true")
	}
	if ShouldUseSecureCookie(newCtx("127.0.0.1:1234", true, "https"), "false") {
		t.Fatal("mode=false must return false")
	}
	if ShouldUseSecureCookie(newCtx("127.0.0.1:1234", false), "auto") {
		t.Fatal("mode=auto over plain HTTP must return false")
	}
	if !ShouldUseSecureCookie(newCtx("203.0.113.5:1234", true), "auto") {
		t.Fatal("mode=auto with direct TLS must return true even from untrusted peer")
	}

	// Trusted proxy peer honors X-Forwarded-Proto.
	if !ShouldUseSecureCookie(newCtx("127.0.0.1:43210", false, "https"), "auto") {
		t.Fatal("mode=auto with trusted loopback proxy and X-Forwarded-Proto: https must return true")
	}
	if !ShouldUseSecureCookie(newCtx("[::ffff:172.18.0.5]:43210", false, "HTTPS"), "auto") {
		t.Fatal("mode=auto with trusted IPv4-mapped Docker proxy and X-Forwarded-Proto: HTTPS must return true")
	}
	if ShouldUseSecureCookie(newCtx("127.0.0.1:43210", false, "http"), "auto") {
		t.Fatal("mode=auto with X-Forwarded-Proto: http must return false")
	}

	// P1-3: Rightmost hop wins (client spoofed leftmost "https", trusted proxy appended "http").
	if ShouldUseSecureCookie(newCtx("127.0.0.1:43210", false, "https, http"), "auto") {
		t.Fatal("mode=auto with X-Forwarded-Proto: https, http must parse rightmost hop (http -> false)")
	}
	if !ShouldUseSecureCookie(newCtx("127.0.0.1:43210", false, "http, https"), "auto") {
		t.Fatal("mode=auto with X-Forwarded-Proto: http, https must parse rightmost hop (https -> true)")
	}
	// Multiple X-Forwarded-Proto headers: last header's rightmost hop wins.
	if ShouldUseSecureCookie(newCtx("127.0.0.1:43210", false, "https", "http"), "auto") {
		t.Fatal("mode=auto with duplicate X-Forwarded-Proto headers [https, http] must use rightmost hop (http -> false)")
	}

	// P1-3: Untrusted direct peer MUST NEVER be allowed to spoof X-Forwarded-Proto: https.
	if ShouldUseSecureCookie(newCtx("203.0.113.5:5555", false, "https"), "auto") {
		t.Fatal("mode=auto MUST ignore spoofed X-Forwarded-Proto: https from untrusted peer")
	}
	if got := RequestScheme(newCtx("192.0.2.1:1234", false, "https").Request, ParseTrustedProxyCIDRs([]string{"127.0.0.1/8"})); got != "http" {
		t.Fatalf("RequestScheme(untrusted peer) = %q, want http", got)
	}

	// Passing nil disables all proxy trust; catch-all wildcards are rejected.
	if parsed := ParseTrustedProxyCIDRs([]string{"0.0.0.0/0", "::/0", "::ffff:0:0/96"}); len(parsed) != 0 {
		t.Fatalf("expected catch-all wildcards to be rejected, got %v", parsed)
	}
	SetTrustedProxyCIDRs(nil)
	if ShouldUseSecureCookie(newCtx("127.0.0.1:43210", false, "https"), "auto") {
		t.Fatal("mode=auto MUST ignore X-Forwarded-Proto when trusted proxies are disabled (nil)")
	}
}
