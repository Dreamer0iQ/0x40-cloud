package middleware

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

type stubSessionValidator struct {
	validToken string
	claims     *services.SessionClaims
}

func (s *stubSessionValidator) ValidateSessionToken(_ context.Context, tokenString string) (*services.SessionClaims, error) {
	if s.validToken != "" && tokenString == s.validToken {
		return s.claims, nil
	}
	return nil, services.ErrInvalidToken
}

type mwMemTokenStore struct {
	mu     sync.Mutex
	byID   map[uuid.UUID]*models.APIToken
	byHash map[string]*models.APIToken
}

func newMWMemTokenStore() *mwMemTokenStore {
	return &mwMemTokenStore{
		byID:   make(map[uuid.UUID]*models.APIToken),
		byHash: make(map[string]*models.APIToken),
	}
}

func (m *mwMemTokenStore) Create(token *models.APIToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *token
	m.byID[cp.ID] = &cp
	m.byHash[cp.TokenHash] = &cp
	return nil
}

func (m *mwMemTokenStore) FindByHash(tokenHash string) (*models.APIToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tok, ok := m.byHash[tokenHash]
	if !ok {
		return nil, nil
	}
	cp := *tok
	return &cp, nil
}

func (m *mwMemTokenStore) FindByID(id uuid.UUID) (*models.APIToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tok, ok := m.byID[id]
	if !ok {
		return nil, nil
	}
	cp := *tok
	return &cp, nil
}

func (m *mwMemTokenStore) FindActiveByUserID(userID uint) ([]models.APIToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []models.APIToken
	for _, tok := range m.byID {
		if tok.UserID == userID && tok.RevokedAt == nil {
			out = append(out, *tok)
		}
	}
	return out, nil
}

func (m *mwMemTokenStore) UpdateLastUsed(id uuid.UUID, t time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if tok, ok := m.byID[id]; ok {
		ts := t
		tok.LastUsedAt = &ts
	}
	return nil
}

func (m *mwMemTokenStore) Revoke(id uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if tok, ok := m.byID[id]; ok && tok.RevokedAt == nil {
		now := time.Now().UTC()
		tok.RevokedAt = &now
	}
	return nil
}

type mwMemUserStore struct {
	mu    sync.Mutex
	users map[uint]*models.User
}

func newMWMemUserStore(users ...*models.User) *mwMemUserStore {
	m := &mwMemUserStore{users: make(map[uint]*models.User)}
	for _, u := range users {
		cp := *u
		m.users[cp.ID] = &cp
	}
	return m
}

func (m *mwMemUserStore) FindByID(id uint) (*models.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return nil, nil
	}
	cp := *u
	return &cp, nil
}

func newTestTokenService(t *testing.T, users ...*models.User) *services.TokenService {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	svc, err := services.NewTokenServiceWithStores(newMWMemTokenStore(), newMWMemUserStore(users...), key)
	if err != nil {
		t.Fatalf("NewTokenServiceWithStores: %v", err)
	}
	return svc
}

func TestAuthMiddlewarePATAndSession(t *testing.T) {
	sessionID := uuid.New()
	alice := &models.User{
		ID:       7,
		Username: "alice",
		Email:    "alice@example.com",
		Role:     models.RoleUser,
		IsActive: true,
	}
	tokenSvc := newTestTokenService(t, alice)
	createdPAT, rawPAT, err := tokenSvc.CreateToken(alice.ID, models.CreateAPITokenRequest{
		Name:   "CLI",
		Scopes: []string{models.ScopeFilesRead, models.ScopeSharesWrite},
	})
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}

	sessionStub := &stubSessionValidator{
		validToken: "valid-session-jwt",
		claims: &services.SessionClaims{
			UserID:    alice.ID,
			SessionID: sessionID,
			Email:     alice.Email,
			Username:  alice.Username,
			Role:      alice.Role,
			ExpiresAt: time.Now().Add(time.Hour),
		},
	}

	buildRouter := func(mw gin.HandlerFunc) *gin.Engine {
		r := gin.New()
		r.GET("/whoami", mw, func(c *gin.Context) {
			resp := gin.H{
				"auth_method": c.GetString("auth_method"),
				"user_id":     c.MustGet("user_id"),
				"user_role":   c.GetString("user_role"),
				"email":       c.GetString("email"),
				"username":    c.GetString("username"),
			}
			if sid, ok := c.Get("session_id"); ok {
				resp["session_id"] = sid.(uuid.UUID).String()
			}
			if tid, ok := c.Get("token_id"); ok {
				resp["token_id"] = tid.(uuid.UUID).String()
			}
			if scopes, ok := c.Get("token_scopes"); ok {
				resp["token_scopes"] = scopes
			}
			c.JSON(http.StatusOK, resp)
		})
		return r
	}

	router := buildRouter(authMiddleware(sessionStub, tokenSvc))

	t.Run("public AuthMiddleware accepts real PAT when authService is nil", func(t *testing.T) {
		patOnlyRouter := buildRouter(AuthMiddleware(nil, tokenSvc))
		req := httptest.NewRequest(http.MethodGet, "/whoami", nil)
		req.Header.Set("Authorization", "Bearer "+rawPAT)
		rec := httptest.NewRecorder()
		patOnlyRouter.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if body["auth_method"] != AuthMethodPAT {
			t.Fatalf("auth_method=%v, want %q", body["auth_method"], AuthMethodPAT)
		}
		if body["token_id"] != createdPAT.ID.String() {
			t.Fatalf("token_id=%v, want %q", body["token_id"], createdPAT.ID.String())
		}
		if _, hasSession := body["session_id"]; hasSession {
			t.Fatalf("PAT auth must not set session_id")
		}
		if body["email"] != alice.Email || body["username"] != alice.Username || body["user_role"] != alice.Role {
			t.Fatalf("unexpected identity claims: %v", body)
		}
	})

	t.Run("session cookie authenticates as session", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/whoami", nil)
		req.AddCookie(&http.Cookie{Name: "auth_token", Value: "valid-session-jwt"})
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if body["auth_method"] != AuthMethodSession {
			t.Fatalf("auth_method=%v, want %q", body["auth_method"], AuthMethodSession)
		}
		if body["session_id"] != sessionID.String() {
			t.Fatalf("session_id=%v, want %q", body["session_id"], sessionID.String())
		}
		if _, hasScopes := body["token_scopes"]; hasScopes {
			t.Fatalf("session auth must not set token_scopes")
		}
	})

	t.Run("Bearer JWT authenticates as session", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/whoami", nil)
		req.Header.Set("Authorization", "Bearer valid-session-jwt")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		var body map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		if body["auth_method"] != AuthMethodSession || body["session_id"] != sessionID.String() {
			t.Fatalf("unexpected body: %v", body)
		}
	})

	t.Run("explicit Bearer PAT takes precedence over session cookie and never falls back on invalid PAT", func(t *testing.T) {
		// Valid PAT + valid session cookie -> auth_method must be "pat"
		reqValid := httptest.NewRequest(http.MethodGet, "/whoami", nil)
		reqValid.AddCookie(&http.Cookie{Name: "auth_token", Value: "valid-session-jwt"})
		reqValid.Header.Set("Authorization", "Bearer "+rawPAT)
		recValid := httptest.NewRecorder()
		router.ServeHTTP(recValid, reqValid)
		if recValid.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", recValid.Code)
		}
		var body map[string]any
		_ = json.Unmarshal(recValid.Body.Bytes(), &body)
		if body["auth_method"] != AuthMethodPAT {
			t.Fatalf("expected PAT precedence over cookie, got auth_method=%v", body["auth_method"])
		}

		// Invalid PAT + valid session cookie -> MUST fail 401 (no silent downgrade to cookie)
		reqBad := httptest.NewRequest(http.MethodGet, "/whoami", nil)
		reqBad.AddCookie(&http.Cookie{Name: "auth_token", Value: "valid-session-jwt"})
		reqBad.Header.Set("Authorization", "Bearer 0x40_pat_0000000000000000000000000000000000000000000000000000000000000000")
		recBad := httptest.NewRecorder()
		router.ServeHTTP(recBad, reqBad)
		if recBad.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for invalid PAT even with cookie present, got %d", recBad.Code)
		}
	})

	t.Run("Bearer PAT rejected 401 when tokenService is nil", func(t *testing.T) {
		noPATRouter := buildRouter(authMiddleware(sessionStub, nil))
		req := httptest.NewRequest(http.MethodGet, "/whoami", nil)
		req.Header.Set("Authorization", "Bearer "+rawPAT)
		rec := httptest.NewRecorder()
		noPATRouter.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 when tokenService is nil, got %d", rec.Code)
		}
	})

	t.Run("missing or malformed authorization rejected 401", func(t *testing.T) {
		for _, authHeader := range []string{"", "Basic dXNlcjpwYXNz", "Bearer ", "Token abc"} {
			req := httptest.NewRequest(http.MethodGet, "/whoami", nil)
			if authHeader != "" {
				req.Header.Set("Authorization", authHeader)
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("header=%q: expected 401, got %d", authHeader, rec.Code)
			}
		}
	})

	t.Run("explicit Authorization header never falls back to valid session cookie", func(t *testing.T) {
		// Expired/invalid Bearer JWT + valid session cookie -> MUST fail 401 (no silent cookie fallback).
		reqBadJWT := httptest.NewRequest(http.MethodGet, "/whoami", nil)
		reqBadJWT.AddCookie(&http.Cookie{Name: "auth_token", Value: "valid-session-jwt"})
		reqBadJWT.Header.Set("Authorization", "Bearer expired-or-invalid-jwt")
		recBadJWT := httptest.NewRecorder()
		router.ServeHTTP(recBadJWT, reqBadJWT)
		if recBadJWT.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for invalid Bearer JWT even with valid cookie present, got %d (%s)", recBadJWT.Code, recBadJWT.Body.String())
		}

		// Malformed Authorization header + valid session cookie -> MUST fail 401 with invalid format error.
		for _, badHeader := range []string{"Basic dXNlcjpwYXNz", "Bearer ", "Token abc"} {
			reqMalformed := httptest.NewRequest(http.MethodGet, "/whoami", nil)
			reqMalformed.AddCookie(&http.Cookie{Name: "auth_token", Value: "valid-session-jwt"})
			reqMalformed.Header.Set("Authorization", badHeader)
			recMalformed := httptest.NewRecorder()
			router.ServeHTTP(recMalformed, reqMalformed)
			if recMalformed.Code != http.StatusUnauthorized {
				t.Fatalf("header=%q with valid cookie: expected 401, got %d (%s)", badHeader, recMalformed.Code, recMalformed.Body.String())
			}
			var body map[string]string
			_ = json.Unmarshal(recMalformed.Body.Bytes(), &body)
			if body["error"] != "invalid authorization header format" {
				t.Fatalf("header=%q: error=%q, want %q", badHeader, body["error"], "invalid authorization header format")
			}
		}
	})

	t.Run("revoked PAT immediately returns 401", func(t *testing.T) {
		if err := tokenSvc.RevokeToken(alice.ID, createdPAT.ID); err != nil {
			t.Fatalf("RevokeToken: %v", err)
		}
		req := httptest.NewRequest(http.MethodGet, "/whoami", nil)
		req.Header.Set("Authorization", "Bearer "+rawPAT)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for revoked PAT, got %d", rec.Code)
		}
	})
}

func TestSessionOnlyMiddleware(t *testing.T) {
	alice := &models.User{ID: 1, Username: "alice", Email: "alice@example.com", Role: models.RoleAdmin, IsActive: true}
	tokenSvc := newTestTokenService(t, alice)
	_, rawPAT, err := tokenSvc.CreateToken(alice.ID, models.CreateAPITokenRequest{
		Name:   "All Scopes PAT",
		Scopes: models.ValidTokenScopes,
	})
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	sessionStub := &stubSessionValidator{
		validToken: "session-jwt",
		claims: &services.SessionClaims{
			UserID:    alice.ID,
			SessionID: uuid.New(),
			Email:     alice.Email,
			Username:  alice.Username,
			Role:      alice.Role,
		},
	}

	r := gin.New()
	r.POST("/api/auth/tokens", authMiddleware(sessionStub, tokenSvc), SessionOnlyMiddleware(), func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})
	r.GET("/raw-session-only", SessionOnlyMiddleware(), func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})

	t.Run("session allowed", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/tokens", nil)
		req.AddCookie(&http.Cookie{Name: "auth_token", Value: "session-jwt"})
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for session, got %d", rec.Code)
		}
	})

	t.Run("PAT blocked 403 with exact error message", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/tokens", nil)
		req.Header.Set("Authorization", "Bearer "+rawPAT)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for PAT, got %d", rec.Code)
		}
		var body map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		const wantErr = "personal access tokens cannot access this endpoint"
		if body["error"] != wantErr {
			t.Fatalf("error=%q, want %q", body["error"], wantErr)
		}
	})

	t.Run("missing auth_method fails closed 403", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/raw-session-only", nil)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 without auth_method, got %d", rec.Code)
		}
	})
}

func TestRequireScopeMiddleware(t *testing.T) {
	alice := &models.User{ID: 1, Username: "alice", Email: "alice@example.com", Role: models.RoleUser, IsActive: true}
	tokenSvc := newTestTokenService(t, alice)

	makePAT := func(scopes ...string) string {
		_, raw, err := tokenSvc.CreateToken(alice.ID, models.CreateAPITokenRequest{
			Name:   "test",
			Scopes: scopes,
		})
		if err != nil {
			t.Fatalf("CreateToken(%v): %v", scopes, err)
		}
		return raw
	}

	patFilesRead := makePAT(models.ScopeFilesRead)
	patFilesWrite := makePAT(models.ScopeFilesWrite)
	patSharesWrite := makePAT(models.ScopeSharesWrite)
	patDAVRead := makePAT(models.ScopeDAVRead)
	patDAVWrite := makePAT(models.ScopeDAVWrite)

	sessionStub := &stubSessionValidator{
		validToken: "session-jwt",
		claims: &services.SessionClaims{
			UserID:    alice.ID,
			SessionID: uuid.New(),
			Email:     alice.Email,
			Username:  alice.Username,
			Role:      alice.Role,
		},
	}

	r := gin.New()
	protected := r.Group("/api", authMiddleware(sessionStub, tokenSvc))
	ok := func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"ok": true}) }
	protected.GET("/files", RequireScope(models.ScopeFilesRead), ok)
	protected.POST("/files", RequireScope(models.ScopeFilesWrite), ok)
	protected.POST("/shares", RequireScope(models.ScopeSharesWrite), ok)
	protected.GET("/dav-check", RequireScope(models.ScopeDAVRead), ok)
	protected.PUT("/dav-check", RequireScope(models.ScopeDAVWrite), ok)

	type check struct {
		method string
		path   string
		want   int
	}
	cases := []struct {
		name      string
		bearer    string
		useCookie bool
		checks    []check
	}{
		{
			name:      "session passes all scopes",
			useCookie: true,
			checks: []check{
				{http.MethodGet, "/api/files", http.StatusOK},
				{http.MethodPost, "/api/files", http.StatusOK},
				{http.MethodPost, "/api/shares", http.StatusOK},
				{http.MethodGet, "/api/dav-check", http.StatusOK},
				{http.MethodPut, "/api/dav-check", http.StatusOK},
			},
		},
		{
			name:   "files:read PAT",
			bearer: patFilesRead,
			checks: []check{
				{http.MethodGet, "/api/files", http.StatusOK},
				{http.MethodPost, "/api/files", http.StatusForbidden},
				{http.MethodPost, "/api/shares", http.StatusForbidden},
				{http.MethodGet, "/api/dav-check", http.StatusForbidden},
				{http.MethodPut, "/api/dav-check", http.StatusForbidden},
			},
		},
		{
			name:   "files:write PAT implies files:read",
			bearer: patFilesWrite,
			checks: []check{
				{http.MethodGet, "/api/files", http.StatusOK},
				{http.MethodPost, "/api/files", http.StatusOK},
				{http.MethodPost, "/api/shares", http.StatusForbidden},
				{http.MethodGet, "/api/dav-check", http.StatusForbidden},
				{http.MethodPut, "/api/dav-check", http.StatusForbidden},
			},
		},
		{
			name:   "shares:write PAT",
			bearer: patSharesWrite,
			checks: []check{
				{http.MethodGet, "/api/files", http.StatusForbidden},
				{http.MethodPost, "/api/files", http.StatusForbidden},
				{http.MethodPost, "/api/shares", http.StatusOK},
				{http.MethodGet, "/api/dav-check", http.StatusForbidden},
				{http.MethodPut, "/api/dav-check", http.StatusForbidden},
			},
		},
		{
			name:   "dav:read PAT",
			bearer: patDAVRead,
			checks: []check{
				{http.MethodGet, "/api/files", http.StatusForbidden},
				{http.MethodPost, "/api/files", http.StatusForbidden},
				{http.MethodPost, "/api/shares", http.StatusForbidden},
				{http.MethodGet, "/api/dav-check", http.StatusOK},
				{http.MethodPut, "/api/dav-check", http.StatusForbidden},
			},
		},
		{
			name:   "dav:write PAT implies dav:read",
			bearer: patDAVWrite,
			checks: []check{
				{http.MethodGet, "/api/files", http.StatusForbidden},
				{http.MethodPost, "/api/files", http.StatusForbidden},
				{http.MethodPost, "/api/shares", http.StatusForbidden},
				{http.MethodGet, "/api/dav-check", http.StatusOK},
				{http.MethodPut, "/api/dav-check", http.StatusOK},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, chk := range tc.checks {
				req := httptest.NewRequest(chk.method, chk.path, nil)
				if tc.useCookie {
					req.AddCookie(&http.Cookie{Name: "auth_token", Value: "session-jwt"})
				} else {
					req.Header.Set("Authorization", "Bearer "+tc.bearer)
				}
				rec := httptest.NewRecorder()
				r.ServeHTTP(rec, req)
				if rec.Code != chk.want {
					t.Fatalf("%s %s: got %d, want %d (body=%s)", chk.method, chk.path, rec.Code, chk.want, rec.Body.String())
				}
			}
		})
	}
}

func TestAdminMiddlewareBlocksAdminPAT(t *testing.T) {
	adminUser := &models.User{ID: 1, Username: "root", Email: "root@example.com", Role: models.RoleAdmin, IsActive: true}
	tokenSvc := newTestTokenService(t, adminUser)
	_, adminPAT, err := tokenSvc.CreateToken(adminUser.ID, models.CreateAPITokenRequest{
		Name:   "Admin PAT",
		Scopes: models.ValidTokenScopes,
	})
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	sessionStub := &stubSessionValidator{
		validToken: "admin-session",
		claims: &services.SessionClaims{
			UserID:    adminUser.ID,
			SessionID: uuid.New(),
			Email:     adminUser.Email,
			Username:  adminUser.Username,
			Role:      models.RoleAdmin,
		},
	}

	r := gin.New()
	r.GET("/api/admin/stats", authMiddleware(sessionStub, tokenSvc), AdminMiddleware(), func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})

	// Admin session allowed
	reqSess := httptest.NewRequest(http.MethodGet, "/api/admin/stats", nil)
	reqSess.AddCookie(&http.Cookie{Name: "auth_token", Value: "admin-session"})
	recSess := httptest.NewRecorder()
	r.ServeHTTP(recSess, reqSess)
	if recSess.Code != http.StatusOK {
		t.Fatalf("expected 200 for admin session, got %d", recSess.Code)
	}

	// Admin PAT blocked 403
	reqPAT := httptest.NewRequest(http.MethodGet, "/api/admin/stats", nil)
	reqPAT.Header.Set("Authorization", "Bearer "+adminPAT)
	recPAT := httptest.NewRecorder()
	r.ServeHTTP(recPAT, reqPAT)
	if recPAT.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for admin PAT, got %d", recPAT.Code)
	}
}
