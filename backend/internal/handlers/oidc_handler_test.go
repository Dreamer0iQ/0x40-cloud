package handlers

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

func TestOIDCHandler_BrowserCallbackErrorsRedirectAndReturnToPreserved(t *testing.T) {
	gin.SetMode(gin.TestMode)

	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}

	var (
		mu        sync.Mutex
		nextNonce string
		nextSub   = "oidc-sub-alice"
		nextEmail = "alice@example.com"
	)

	var idpSrv *httptest.Server
	idpSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 idpSrv.URL,
				"authorization_endpoint": idpSrv.URL + "/authorize",
				"token_endpoint":         idpSrv.URL + "/token",
				"jwks_uri":               idpSrv.URL + "/jwks",
			})
		case "/jwks":
			w.Header().Set("Content-Type", "application/json")
			nB64 := base64.RawURLEncoding.EncodeToString(privKey.N.Bytes())
			eB64 := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(privKey.E)).Bytes())
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kty": "RSA",
					"use": "sig",
					"kid": "k1",
					"alg": "RS256",
					"n":   nB64,
					"e":   eB64,
				}},
			})
		case "/token":
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			mu.Lock()
			nonce := nextNonce
			sub := nextSub
			email := nextEmail
			mu.Unlock()

			now := time.Now().UTC()
			tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
				"iss":                idpSrv.URL,
				"aud":                "cid-test",
				"sub":                sub,
				"email":              email,
				"email_verified":     true,
				"preferred_username": "alice",
				"nonce":              nonce,
				"auth_time":          now.Unix(),
				"iat":                now.Unix(),
				"exp":                now.Add(5 * time.Minute).Unix(),
			})
			tok.Header["kid"] = "k1"
			signed, signErr := tok.SignedString(privKey)
			if signErr != nil {
				http.Error(w, signErr.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "mock-access",
				"id_token":     signed,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idpSrv.Close()

	db, err := config.InitDatabase(&config.Config{
		Database: config.DatabaseConfig{
			Driver:     "sqlite",
			SQLitePath: filepath.Join(t.TempDir(), "oidc_handler_test.db"),
		},
	})
	if err != nil {
		t.Fatalf("InitDatabase: %v", err)
	}
	sqlDB, _ := db.DB()
	t.Cleanup(func() { _ = sqlDB.Close() })

	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)
	cfg := &config.Config{
		JWT:     config.JWTConfig{Secret: "oidc-handler-jwt-secret-0123456789", Expiration: "24h"},
		Storage: config.StorageConfig{EncryptionKeyBytes: make([]byte, 32)},
	}
	settingsSvc := services.NewSettingsService(settingsRepo, userRepo, cfg)
	authSvc := services.NewAuthService(userRepo, sessionRepo, settingsSvc, nil, cfg)

	disabledOIDCSvc := services.NewOIDCService(userRepo, authSvc, nil, "state-sec", services.OIDCConfig{}, services.ForwardAuthConfig{})
	disabledHandler := NewOIDCHandler(disabledOIDCSvc, false, nil, "off", time.Hour)

	oidcSvc := services.NewOIDCService(
		userRepo,
		authSvc,
		nil,
		"state-secret-test-0123456789abcdef",
		services.OIDCConfig{
			DisplayName:       "MockIdP",
			IssuerURL:         idpSrv.URL,
			ClientID:          "cid-test",
			ClientSecret:      "csecret",
			RedirectURL:       "https://cloud.example.com/api/auth/oidc/callback",
			AutoRegister:      true,
			AutoLinkByEmail:   true,
			AllowInsecureHTTP: true,
			HTTPClient:        idpSrv.Client(),
		},
		services.ForwardAuthConfig{},
	)
	h := NewOIDCHandler(oidcSvc, false, nil, "off", time.Hour)

	r := gin.New()
	r.GET("/disabled/callback", disabledHandler.OIDCCallback)
	r.GET("/api/auth/oidc/login", h.BeginOIDCLogin)
	r.GET("/api/auth/oidc/callback", h.OIDCCallback)

	// 1. Browser callback errors redirect 302 to /login?oidc_error=<code> instead of rendering raw JSON.
	errCases := []struct {
		name     string
		url      string
		accept   string
		wantCode int
		wantLoc  string
	}{
		{
			name:     "browser disabled OIDC redirects to login",
			url:      "/disabled/callback",
			accept:   "text/html,application/xhtml+xml",
			wantCode: http.StatusFound,
			wantLoc:  "/login?oidc_error=oidc_disabled",
		},
		{
			name:     "API client disabled OIDC keeps JSON 403",
			url:      "/disabled/callback",
			accept:   "application/json",
			wantCode: http.StatusForbidden,
		},
		{
			name:     "browser IdP access_denied redirects to login",
			url:      "/api/auth/oidc/callback?error=access_denied&error_description=User+cancelled",
			accept:   "text/html",
			wantCode: http.StatusFound,
			wantLoc:  "/login?oidc_error=access_denied",
		},
		{
			name:     "browser arbitrary IdP error normalizes to provider_error",
			url:      "/api/auth/oidc/callback?error=weird_injected_param",
			accept:   "text/html",
			wantCode: http.StatusFound,
			wantLoc:  "/login?oidc_error=provider_error",
		},
		{
			name:     "browser invalid state redirects to login",
			url:      "/api/auth/oidc/callback?state=bad&code=abc",
			accept:   "text/html",
			wantCode: http.StatusFound,
			wantLoc:  "/login?oidc_error=invalid_state",
		},
		{
			name:     "API client invalid state returns JSON 401",
			url:      "/api/auth/oidc/callback?state=bad&code=abc",
			accept:   "application/json",
			wantCode: http.StatusUnauthorized,
		},
	}

	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.url, nil)
			if tc.accept != "" {
				req.Header.Set("Accept", tc.accept)
			}
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d (body=%s loc=%s)", rec.Code, tc.wantCode, rec.Body.String(), rec.Header().Get("Location"))
			}
			if tc.wantLoc != "" && rec.Header().Get("Location") != tc.wantLoc {
				t.Fatalf("Location = %q, want %q", rec.Header().Get("Location"), tc.wantLoc)
			}
		})
	}

	// Helper to run login+callback and verify resulting redirect target.
	runOIDCFlow := func(returnToQuery string) (int, string) {
		loginReq := httptest.NewRequest(http.MethodGet, "/api/auth/oidc/login"+returnToQuery, nil)
		loginRec := httptest.NewRecorder()
		r.ServeHTTP(loginRec, loginReq)
		if loginRec.Code != http.StatusFound {
			t.Fatalf("BeginOIDCLogin(%s) status = %d", returnToQuery, loginRec.Code)
		}
		authLoc, _ := url.Parse(loginRec.Header().Get("Location"))
		state := authLoc.Query().Get("state")
		nonce := authLoc.Query().Get("nonce")

		mu.Lock()
		nextNonce = nonce
		mu.Unlock()

		var stateCookie *http.Cookie
		for _, ck := range loginRec.Result().Cookies() {
			if ck.Name == oidcStateCookieName {
				stateCookie = ck
			}
		}
		if stateCookie == nil {
			t.Fatalf("expected oidc_state cookie")
		}

		cbReq := httptest.NewRequest(http.MethodGet, "/api/auth/oidc/callback?state="+url.QueryEscape(state)+"&code=code-1", nil)
		cbReq.Header.Set("Accept", "text/html")
		cbReq.AddCookie(stateCookie)
		cbRec := httptest.NewRecorder()
		r.ServeHTTP(cbRec, cbReq)
		return cbRec.Code, cbRec.Header().Get("Location")
	}

	// 2. Preserves safe in-app return_to (including query parameters).
	code, loc := runOIDCFlow("?step_up=1&return_to=" + url.QueryEscape("/settings?tab=profile"))
	if code != http.StatusFound || loc != "/settings?tab=profile" {
		t.Fatalf("OIDC return_to safe path: code=%d loc=%q, want 302 /settings?tab=profile", code, loc)
	}

	// 3. Rejects open-redirect and self-loop targets back to "/".
	for _, bad := range []string{"//evil.com", "https://evil.com/phish", `/\evil.com`, "/api/auth/logout", "/login"} {
		c, l := runOIDCFlow("?return_to=" + url.QueryEscape(bad))
		if c != http.StatusFound || l != "/" {
			t.Fatalf("unsafe return_to %q: code=%d loc=%q, want 302 /", bad, c, l)
		}
	}

	// 4. Deactivated user callback redirects to account_disabled when browser accepts text/html.
	if err := db.Model(&models.User{}).Where("email = ?", "alice@example.com").Update("is_active", false).Error; err != nil {
		t.Fatalf("deactivate alice: %v", err)
	}
	cDisabled, lDisabled := runOIDCFlow("?return_to=/admin")
	if cDisabled != http.StatusFound || !strings.HasPrefix(lDisabled, "/login?oidc_error=account_disabled") {
		t.Fatalf("disabled user callback: code=%d loc=%q, want 302 /login?oidc_error=account_disabled", cDisabled, lDisabled)
	}
}
