package middleware

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func init() {
	gin.SetMode(gin.TestMode)
}

func newCSRFTestRouter(allowedOrigins []string) *gin.Engine {
	r := gin.New()
	r.Use(CSRFMiddleware(allowedOrigins))

	okHandler := func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true})
	}
	r.GET("/api/test", okHandler)
	r.HEAD("/api/test", okHandler)
	r.OPTIONS("/api/test", okHandler)
	r.POST("/api/test", okHandler)
	r.PUT("/api/test", okHandler)
	r.PATCH("/api/test", okHandler)
	r.DELETE("/api/test", okHandler)
	return r
}

func TestCSRFMiddleware(t *testing.T) {
	router := newCSRFTestRouter([]string{"http://localhost:5173", "https://cloud.example.com"})

	t.Run("GET passes even with cross-site headers", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://api.local/api/test", nil)
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		req.Header.Set("Origin", "https://evil.example")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for GET, got %d", rec.Code)
		}
	})

	t.Run("HEAD and OPTIONS pass", func(t *testing.T) {
		for _, method := range []string{http.MethodHead, http.MethodOptions} {
			req := httptest.NewRequest(method, "http://api.local/api/test", nil)
			req.Header.Set("Sec-Fetch-Site", "cross-site")
			req.Header.Set("Origin", "https://evil.example")
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200 for %s, got %d", method, rec.Code)
			}
		}
	})

	t.Run("PAT Bearer auth (0x40_pat_) passes on mutating requests", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "http://api.local/api/test", nil)
		req.Header.Set("Authorization", "Bearer 0x40_pat_testtoken123456")
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		req.Header.Set("Origin", "https://evil.example")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for PAT Bearer POST, got %d", rec.Code)
		}
	})

	t.Run("non-PAT Bearer auth does NOT bypass CSRF protection", func(t *testing.T) {
		for _, authVal := range []string{"Bearer my-jwt-token", "Bearer dummy", "Bearer 0x40_pat_"} {
			req := httptest.NewRequest(http.MethodPost, "http://api.local/api/test", nil)
			req.Header.Set("Authorization", authVal)
			req.Header.Set("Sec-Fetch-Site", "cross-site")
			req.Header.Set("Origin", "https://evil.example")
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Fatalf("auth=%q: expected 403 for non-PAT Bearer cross-site POST, got %d", authVal, rec.Code)
			}
		}
	})

	t.Run("Sec-Fetch-Site same-origin passes", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "http://api.local/api/test", nil)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Origin", "http://api.local")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for same-origin POST, got %d", rec.Code)
		}
	})

	t.Run("Sec-Fetch-Site cross-site blocked 403 on all mutating methods", func(t *testing.T) {
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
			req := httptest.NewRequest(method, "http://api.local/api/test", nil)
			req.Header.Set("Sec-Fetch-Site", "cross-site")
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Fatalf("expected 403 for %s with Sec-Fetch-Site: cross-site, got %d", method, rec.Code)
			}
			var body map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("failed to parse JSON response: %v", err)
			}
			if body["error"] != "cross-site request blocked" {
				t.Fatalf("unexpected error body: %v", body)
			}
		}
	})

	t.Run("disallowed Origin blocked 403", func(t *testing.T) {
		for _, badOrigin := range []string{"https://evil.example", "http://evil.local:8080", "null"} {
			req := httptest.NewRequest(http.MethodPost, "http://api.local/api/test", nil)
			req.Header.Set("Origin", badOrigin)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Fatalf("expected 403 for disallowed Origin %q, got %d", badOrigin, rec.Code)
			}
		}
	})

	t.Run("allowed Origin passes", func(t *testing.T) {
		for _, goodOrigin := range []string{"http://localhost:5173", "https://cloud.example.com", "https://cloud.example.com:443"} {
			req := httptest.NewRequest(http.MethodPost, "http://api.local/api/test", nil)
			req.Header.Set("Origin", goodOrigin)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200 for allowed Origin %q, got %d", goodOrigin, rec.Code)
			}
		}
	})

	t.Run("same-host HTTPS behind reverse proxy passes", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodDelete, "http://mycloud.internal/api/test", nil)
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("Origin", "https://mycloud.internal")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for reverse-proxied same-origin HTTPS request, got %d", rec.Code)
		}
	})

	t.Run("scheme mismatch against Host blocked 403", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "http://mycloud.internal/api/test", nil)
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("Origin", "http://mycloud.internal")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for http Origin against https Host, got %d", rec.Code)
		}
	})

	t.Run("public drop-box upload allows same-origin and non-browser while blocking cross-site", func(t *testing.T) {
		router.POST("/api/public/drop/:token/upload", func(c *gin.Context) {
			c.JSON(http.StatusCreated, gin.H{"ok": true})
		})

		// Same-origin browser multipart upload
		reqSame := httptest.NewRequest(http.MethodPost, "http://api.local/api/public/drop/tok123/upload", nil)
		reqSame.Header.Set("Sec-Fetch-Site", "same-origin")
		reqSame.Header.Set("Origin", "http://api.local")
		recSame := httptest.NewRecorder()
		router.ServeHTTP(recSame, reqSame)
		if recSame.Code != http.StatusCreated {
			t.Fatalf("expected 201 for same-origin drop-box upload, got %d", recSame.Code)
		}

		// Non-browser client (no Origin or Sec-Fetch-Site)
		reqCLI := httptest.NewRequest(http.MethodPost, "http://api.local/api/public/drop/tok123/upload", nil)
		recCLI := httptest.NewRecorder()
		router.ServeHTTP(recCLI, reqCLI)
		if recCLI.Code != http.StatusCreated {
			t.Fatalf("expected 201 for non-browser drop-box upload, got %d", recCLI.Code)
		}

		// Cross-site browser request blocked
		reqCross := httptest.NewRequest(http.MethodPost, "http://api.local/api/public/drop/tok123/upload", nil)
		reqCross.Header.Set("Sec-Fetch-Site", "cross-site")
		reqCross.Header.Set("Origin", "https://evil.example")
		recCross := httptest.NewRecorder()
		router.ServeHTTP(recCross, reqCross)
		if recCross.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for cross-site drop-box upload, got %d", recCross.Code)
		}
	})

	t.Run("WebDAV /dav routes bypass cookie CSRF check", func(t *testing.T) {
		router.PUT("/dav/*filepath", func(c *gin.Context) {
			c.Status(http.StatusCreated)
		})
		req := httptest.NewRequest(http.MethodPut, "http://api.local/dav/notes.txt", nil)
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		req.Header.Set("Origin", "https://evil.example")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("expected 201 for WebDAV PUT, got %d", rec.Code)
		}
	})

	t.Run("cookie-authenticated POST without Sec-Fetch-Site or Origin verifies Referer (SEC-65)", func(t *testing.T) {
		// Missing Referer -> 403
		reqNoRef := httptest.NewRequest(http.MethodPost, "http://api.local/api/test", nil)
		reqNoRef.AddCookie(&http.Cookie{Name: "auth_token", Value: "sess.jwt.token"})
		recNoRef := httptest.NewRecorder()
		router.ServeHTTP(recNoRef, reqNoRef)
		if recNoRef.Code != http.StatusForbidden {
			t.Fatalf("cookie POST without Origin/Sec-Fetch-Site/Referer: expected 403, got %d", recNoRef.Code)
		}

		// Cross-site Referer -> 403
		reqEvilRef := httptest.NewRequest(http.MethodPost, "http://api.local/api/test", nil)
		reqEvilRef.AddCookie(&http.Cookie{Name: "auth_token", Value: "sess.jwt.token"})
		reqEvilRef.Header.Set("Referer", "https://evil.example/csrf.html")
		recEvilRef := httptest.NewRecorder()
		router.ServeHTTP(recEvilRef, reqEvilRef)
		if recEvilRef.Code != http.StatusForbidden {
			t.Fatalf("cookie POST with cross-site Referer: expected 403, got %d", recEvilRef.Code)
		}

		// Allowed origin Referer -> 200
		reqGoodRef := httptest.NewRequest(http.MethodPost, "http://api.local/api/test", nil)
		reqGoodRef.AddCookie(&http.Cookie{Name: "auth_token", Value: "sess.jwt.token"})
		reqGoodRef.Header.Set("Referer", "https://cloud.example.com/settings?tab=security")
		recGoodRef := httptest.NewRecorder()
		router.ServeHTTP(recGoodRef, reqGoodRef)
		if recGoodRef.Code != http.StatusOK {
			t.Fatalf("cookie POST with allowed Referer: expected 200, got %d", recGoodRef.Code)
		}

		// Same-host Referer -> 200
		reqSameRef := httptest.NewRequest(http.MethodPost, "http://api.local/api/test", nil)
		reqSameRef.AddCookie(&http.Cookie{Name: "auth_token", Value: "sess.jwt.token"})
		reqSameRef.Header.Set("Referer", "http://api.local/files")
		recSameRef := httptest.NewRecorder()
		router.ServeHTTP(recSameRef, reqSameRef)
		if recSameRef.Code != http.StatusOK {
			t.Fatalf("cookie POST with same-host Referer: expected 200, got %d", recSameRef.Code)
		}
	})
}

func TestSecurityHeadersMiddlewareCSP(t *testing.T) {
	r := gin.New()
	r.Use(SecurityHeadersMiddleware())
	r.GET("/api/json", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})
	r.GET("/api/svg", func(c *gin.Context) {
		c.Header("Content-Security-Policy", "default-src 'none'; sandbox")
		c.Data(http.StatusOK, "image/svg+xml", []byte("<svg/>"))
	})

	t.Run("default API CSP and Permissions-Policy", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/json", nil)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		want := "default-src 'none'; frame-ancestors 'none'"
		if got := rec.Header().Get("Content-Security-Policy"); got != want {
			t.Fatalf("CSP=%q, want %q", got, want)
		}
		wantPP := "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
		if got := rec.Header().Get("Permissions-Policy"); got != wantPP {
			t.Fatalf("Permissions-Policy=%q, want %q", got, wantPP)
		}
	})

	t.Run("handler override preserved for SVG sandbox", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/svg", nil)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		want := "default-src 'none'; sandbox"
		if got := rec.Header().Get("Content-Security-Policy"); got != want {
			t.Fatalf("CSP=%q, want %q", got, want)
		}
	})
}
