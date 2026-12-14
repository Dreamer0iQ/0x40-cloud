package services

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/golang-jwt/jwt/v5"
)

type memOIDCUserStore struct {
	mu     sync.Mutex
	users  map[uint]*models.User
	nextID uint
}

func newMemOIDCUserStore(initial ...*models.User) *memOIDCUserStore {
	m := &memOIDCUserStore{
		users:  make(map[uint]*models.User),
		nextID: 1,
	}
	for _, u := range initial {
		cp := *u
		if cp.ID == 0 {
			cp.ID = m.nextID
			m.nextID++
		} else if cp.ID >= m.nextID {
			m.nextID = cp.ID + 1
		}
		m.users[cp.ID] = &cp
	}
	return m
}

func (m *memOIDCUserStore) FindByOIDC(issuer, subject string) (*models.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if u.OIDCIssuer == issuer && u.OIDCSubject == subject {
			cp := *u
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *memOIDCUserStore) FindByEmail(email string) (*models.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	want := strings.ToLower(strings.TrimSpace(email))
	for _, u := range m.users {
		if strings.ToLower(u.Email) == want {
			cp := *u
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *memOIDCUserStore) FindByUsername(username string) (*models.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if u.Username == username {
			cp := *u
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *memOIDCUserStore) Create(user *models.User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if user.Role == "" {
		user.Role = models.RoleUser
	}
	user.ID = m.nextID
	m.nextID++
	cp := *user
	m.users[cp.ID] = &cp
	return nil
}

func (m *memOIDCUserStore) Update(user *models.User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *user
	m.users[cp.ID] = &cp
	return nil
}

type mockOIDCProvider struct {
	server  *httptest.Server
	rsaKey  *rsa.PrivateKey
	ecKey   *ecdsa.PrivateKey
	mu      sync.Mutex
	codes   map[string]mockOIDCAuthCode
	signAlg string // "RS256" or "ES256"
	// Optional overrides for negative security testing:
	overrideNonce   string
	overrideAud     string
	overrideAZP     string
	overrideExpPast bool
	overrideBadKey  bool
	userinfoPayload map[string]any
}

type mockOIDCAuthCode struct {
	CodeChallenge string
	Nonce         string
	RedirectURI   string
	Sub           string
	Email         string
	EmailVerified bool
	PreferredUser string
}

func newMockOIDCProvider(t *testing.T) *mockOIDCProvider {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}

	p := &mockOIDCProvider{
		rsaKey:  rsaKey,
		ecKey:   ecKey,
		codes:   make(map[string]mockOIDCAuthCode),
		signAlg: "RS256",
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 p.server.URL,
			"authorization_endpoint": p.server.URL + "/authorize",
			"token_endpoint":         p.server.URL + "/token",
			"jwks_uri":               p.server.URL + "/jwks",
			"userinfo_endpoint":      p.server.URL + "/userinfo",
		})
	})

	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		eBytes := big.NewInt(int64(p.rsaKey.PublicKey.E)).Bytes()
		xBytes := make([]byte, 32)
		yBytes := make([]byte, 32)
		p.ecKey.PublicKey.X.FillBytes(xBytes)
		p.ecKey.PublicKey.Y.FillBytes(yBytes)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{
					"kty": "RSA",
					"use": "sig",
					"kid": "rsa-key-1",
					"alg": "RS256",
					"n":   base64.RawURLEncoding.EncodeToString(p.rsaKey.PublicKey.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(eBytes),
				},
				{
					"kty": "EC",
					"use": "sig",
					"kid": "ec-key-1",
					"alg": "ES256",
					"crv": "P-256",
					"x":   base64.RawURLEncoding.EncodeToString(xBytes),
					"y":   base64.RawURLEncoding.EncodeToString(yBytes),
				},
			},
		})
	})

	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		code := r.FormValue("code")
		verifier := r.FormValue("code_verifier")
		redirectURI := r.FormValue("redirect_uri")

		p.mu.Lock()
		rec, ok := p.codes[code]
		if ok {
			delete(p.codes, code)
		}
		signAlg := p.signAlg
		overrideNonce := p.overrideNonce
		overrideAud := p.overrideAud
		overrideAZP := p.overrideAZP
		overrideExpPast := p.overrideExpPast
		overrideBadKey := p.overrideBadKey
		p.mu.Unlock()

		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_grant"})
			return
		}
		// Strictly verify PKCE S256 code_verifier against stored code_challenge!
		sum := sha256.Sum256([]byte(verifier))
		gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
		if gotChallenge != rec.CodeChallenge || redirectURI != rec.RedirectURI {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_grant", "error_description": "pkce mismatch"})
			return
		}

		nonce := rec.Nonce
		if overrideNonce != "" {
			nonce = overrideNonce
		}
		aud := r.FormValue("client_id")
		if overrideAud != "" {
			aud = overrideAud
		}
		exp := time.Now().Add(5 * time.Minute)
		if overrideExpPast {
			exp = time.Now().Add(-5 * time.Minute)
		}

		claims := oidcIDTokenClaims{
			Nonce:             nonce,
			AuthorizedParty:   overrideAZP,
			Email:             rec.Email,
			EmailVerified:     rec.EmailVerified,
			PreferredUsername: rec.PreferredUser,
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer:    p.server.URL,
				Subject:   rec.Sub,
				Audience:  jwt.ClaimStrings{aud},
				ExpiresAt: jwt.NewNumericDate(exp),
				IssuedAt:  jwt.NewNumericDate(time.Now()),
			},
		}

		var (
			tok    *jwt.Token
			signed string
			err    error
		)
		if signAlg == "ES256" {
			tok = jwt.NewWithClaims(jwt.SigningMethodES256, claims)
			tok.Header["kid"] = "ec-key-1"
			signed, err = tok.SignedString(p.ecKey)
		} else {
			tok = jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
			tok.Header["kid"] = "rsa-key-1"
			signingKey := p.rsaKey
			if overrideBadKey {
				signingKey, _ = rsa.GenerateKey(rand.Reader, 2048)
			}
			signed, err = tok.SignedString(signingKey)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "mock-access-token",
			"token_type":   "Bearer",
			"id_token":     signed,
			"expires_in":   300,
		})
	})

	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		payload := p.userinfoPayload
		p.mu.Unlock()
		if payload == nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(payload)
	})

	p.server = httptest.NewServer(mux)
	t.Cleanup(p.server.Close)
	return p
}

// issueCodeFromAuthURL simulates the IdP /authorize endpoint parsing PKCE & nonce params.
func (p *mockOIDCProvider) issueCodeFromAuthURL(t *testing.T, authURL, code, sub, email string, emailVerified bool, preferredUser string) {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("url.Parse(authURL): %v", err)
	}
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("nonce") == "" {
		t.Fatalf("authorization URL missing PKCE S256 or nonce: %s", authURL)
	}
	p.mu.Lock()
	p.codes[code] = mockOIDCAuthCode{
		CodeChallenge: q.Get("code_challenge"),
		Nonce:         q.Get("nonce"),
		RedirectURI:   q.Get("redirect_uri"),
		Sub:           sub,
		Email:         email,
		EmailVerified: emailVerified,
		PreferredUser: preferredUser,
	}
	p.mu.Unlock()
}

func TestOIDCFullPKCEAndJWKSFlow(t *testing.T) {
	ctx := context.Background()
	idp := newMockOIDCProvider(t)
	userStore := newMemOIDCUserStore()
	issuer := &mockSessionIssuer{}
	audit := &mockAuditRecorder{}

	svc := NewOIDCService(
		userStore,
		issuer,
		nil,
		"test-jwt-secret-for-oidc-signing",
		OIDCConfig{
			DisplayName:  "Pocket ID",
			IssuerURL:    idp.server.URL,
			ClientID:     "0x40-cloud-client",
			ClientSecret: "super-secret-client",
			RedirectURL:  "https://cloud.example.com/api/auth/oidc/callback",
			AutoRegister: true,
			HTTPClient:   idp.server.Client(),
		},
		ForwardAuthConfig{},
	)
	svc.SetAuditRecorder(audit)

	if !svc.IsOIDCEnabled() || svc.OIDCDisplayName() != "Pocket ID" {
		t.Fatalf("expected OIDC enabled with display name Pocket ID")
	}
	if svc.IsForwardAuthEnabled() {
		t.Fatalf("expected ForwardAuth disabled when unconfigured")
	}

	// 1. First OIDC user auto-provisions as RoleUser only (RS256 + PKCE S256; P1-6 no implicit admin).
	authURL, state, err := svc.BeginOIDCLogin(ctx, "")
	if err != nil {
		t.Fatalf("BeginOIDCLogin: %v", err)
	}
	stateCookie := svc.SignStateCookie(state)
	if !svc.VerifyStateCookie(state, stateCookie) || svc.VerifyStateCookie(state, "tampered") {
		t.Fatalf("state cookie HMAC verification failed")
	}

	idp.issueCodeFromAuthURL(t, authURL, "code-admin-1", "sub-alice-001", "alice@example.com", true, "alice")
	authResp, token, err := svc.CompleteOIDCCallback(ctx, state, "code-admin-1", "Mozilla/5.0", "10.0.0.10")
	if err != nil {
		t.Fatalf("CompleteOIDCCallback(first user): %v", err)
	}
	if authResp.User.Role != models.RoleUser || authResp.User.Email != "alice@example.com" || token == "" {
		t.Fatalf("expected first OIDC user to have RoleUser (never implicit admin), got %+v", authResp.User)
	}
	if !audit.hasAction("auth.oidc.login") {
		t.Fatalf("expected auth.oidc.login audit event")
	}

	// Replaying the same state must fail (single-use consumption).
	if _, _, err := svc.CompleteOIDCCallback(ctx, state, "code-admin-1", "Mozilla/5.0", "10.0.0.10"); !errors.Is(err, ErrOIDCInvalidState) {
		t.Fatalf("expected ErrOIDCInvalidState on state replay, got %v", err)
	}

	// 2. Subsequent login with ES256 resolves existing user by (oidc_issuer, oidc_subject).
	idp.mu.Lock()
	idp.signAlg = "ES256"
	idp.mu.Unlock()
	authURL2, state2, err := svc.BeginOIDCLogin(ctx, "")
	if err != nil {
		t.Fatalf("BeginOIDCLogin(ES256): %v", err)
	}
	idp.issueCodeFromAuthURL(t, authURL2, "code-admin-2", "sub-alice-001", "alice@example.com", true, "alice")
	authResp2, _, err := svc.CompleteOIDCCallback(ctx, state2, "code-admin-2", "Mozilla/5.0", "10.0.0.11")
	if err != nil {
		t.Fatalf("CompleteOIDCCallback(ES256): %v", err)
	}
	if authResp2.User.ID != authResp.User.ID {
		t.Fatalf("expected existing user ID %d, got %d", authResp.User.ID, authResp2.User.ID)
	}

	// 3. Second distinct OIDC user gets RoleUser (not admin).
	authURL3, state3, err := svc.BeginOIDCLogin(ctx, "")
	if err != nil {
		t.Fatalf("BeginOIDCLogin(second user): %v", err)
	}
	idp.issueCodeFromAuthURL(t, authURL3, "code-bob-1", "sub-bob-002", "bob@example.com", true, "bob")
	authResp3, _, err := svc.CompleteOIDCCallback(ctx, state3, "code-bob-1", "Mozilla/5.0", "10.0.0.12")
	if err != nil {
		t.Fatalf("CompleteOIDCCallback(bob): %v", err)
	}
	if authResp3.User.Role != models.RoleUser {
		t.Fatalf("expected second user to have RoleUser, got %q", authResp3.User.Role)
	}
}

func TestOIDCVerifiedEmailLinkingAndSecurityRejections(t *testing.T) {
	ctx := context.Background()
	idp := newMockOIDCProvider(t)
	existingLocal := &models.User{
		ID:       10,
		Username: "carol",
		Email:    "carol@example.com",
		Role:     models.RoleUser,
		IsActive: true,
	}
	userStore := newMemOIDCUserStore(existingLocal)
	issuer := &mockSessionIssuer{}

	// Default AutoLinkByEmail=false MUST refuse to auto-link existing local accounts even with verified email (P1-5).
	defaultSvc := NewOIDCService(
		userStore,
		issuer,
		nil,
		"test-jwt-secret",
		OIDCConfig{
			IssuerURL:    idp.server.URL,
			ClientID:     "client-123",
			RedirectURL:  "https://cloud.example.com/api/auth/oidc/callback",
			AutoRegister: false,
			HTTPClient:   idp.server.Client(),
		},
		ForwardAuthConfig{},
	)

	authURL, state, err := defaultSvc.BeginOIDCLogin(ctx, "")
	if err != nil {
		t.Fatalf("BeginOIDCLogin(default auto-link false): %v", err)
	}
	idp.issueCodeFromAuthURL(t, authURL, "code-default-blocked", "sub-carol", "carol@example.com", true, "carol")
	if _, _, err := defaultSvc.CompleteOIDCCallback(ctx, state, "code-default-blocked", "UA", "1.2.3.4"); !errors.Is(err, ErrOIDCIdentityConflict) {
		t.Fatalf("expected ErrOIDCIdentityConflict when AutoLinkByEmail is default false, got %v", err)
	}
	if reloaded, _ := userStore.FindByEmail("carol@example.com"); reloaded.OIDCSubject != "" {
		t.Fatalf("local user must remain unlinked when AutoLinkByEmail=false, got sub=%q", reloaded.OIDCSubject)
	}

	// Explicit opt-in AutoLinkByEmail=true allows verified-email linking of eligible regular accounts.
	svc := NewOIDCService(
		userStore,
		issuer,
		nil,
		"test-jwt-secret",
		OIDCConfig{
			IssuerURL:       idp.server.URL,
			ClientID:        "client-123",
			RedirectURL:     "https://cloud.example.com/api/auth/oidc/callback",
			AutoRegister:    false,
			AutoLinkByEmail: true,
			HTTPClient:      idp.server.Client(),
		},
		ForwardAuthConfig{},
	)

	// Unverified email must NOT link to existing local account even with AutoLinkByEmail=true.
	authURL, state, err = svc.BeginOIDCLogin(ctx, "")
	if err != nil {
		t.Fatalf("BeginOIDCLogin: %v", err)
	}
	idp.issueCodeFromAuthURL(t, authURL, "code-unverified", "sub-attacker", "carol@example.com", false, "carol")
	if _, _, err := svc.CompleteOIDCCallback(ctx, state, "code-unverified", "UA", "1.2.3.4"); !errors.Is(err, ErrOIDCRegistrationDisabled) {
		t.Fatalf("expected unverified email to NOT link local account (ErrOIDCRegistrationDisabled), got %v", err)
	}

	// Verified email links cleanly to existing local user when AutoLinkByEmail=true.
	authURL, state, err = svc.BeginOIDCLogin(ctx, "")
	if err != nil {
		t.Fatalf("BeginOIDCLogin: %v", err)
	}
	idp.issueCodeFromAuthURL(t, authURL, "code-verified", "sub-carol", "carol@example.com", true, "carol")
	resp, _, err := svc.CompleteOIDCCallback(ctx, state, "code-verified", "UA", "1.2.3.4")
	if err != nil {
		t.Fatalf("CompleteOIDCCallback(verified email link): %v", err)
	}
	if resp.User.ID != existingLocal.ID {
		t.Fatalf("expected linked user ID %d, got %d", existingLocal.ID, resp.User.ID)
	}

	// Nonce mismatch must be rejected!
	idp.mu.Lock()
	idp.overrideNonce = "wrong-nonce"
	idp.mu.Unlock()
	authURL, state, _ = svc.BeginOIDCLogin(ctx, "")
	idp.issueCodeFromAuthURL(t, authURL, "code-bad-nonce", "sub-carol", "carol@example.com", true, "carol")
	if _, _, err := svc.CompleteOIDCCallback(ctx, state, "code-bad-nonce", "UA", "1.2.3.4"); !errors.Is(err, ErrOIDCInvalidIDToken) {
		t.Fatalf("expected ErrOIDCInvalidIDToken on nonce mismatch, got %v", err)
	}

	// Wrong audience must be rejected!
	idp.mu.Lock()
	idp.overrideNonce = ""
	idp.overrideAud = "other-client"
	idp.mu.Unlock()
	authURL, state, _ = svc.BeginOIDCLogin(ctx, "")
	idp.issueCodeFromAuthURL(t, authURL, "code-bad-aud", "sub-carol", "carol@example.com", true, "carol")
	if _, _, err := svc.CompleteOIDCCallback(ctx, state, "code-bad-aud", "UA", "1.2.3.4"); !errors.Is(err, ErrOIDCInvalidIDToken) {
		t.Fatalf("expected ErrOIDCInvalidIDToken on audience mismatch, got %v", err)
	}

	// Expired ID token must be rejected!
	idp.mu.Lock()
	idp.overrideAud = ""
	idp.overrideExpPast = true
	idp.mu.Unlock()
	authURL, state, _ = svc.BeginOIDCLogin(ctx, "")
	idp.issueCodeFromAuthURL(t, authURL, "code-expired", "sub-carol", "carol@example.com", true, "carol")
	if _, _, err := svc.CompleteOIDCCallback(ctx, state, "code-expired", "UA", "1.2.3.4"); !errors.Is(err, ErrOIDCInvalidIDToken) {
		t.Fatalf("expected ErrOIDCInvalidIDToken on expired token, got %v", err)
	}

	// Forged RSA signature (signed by unknown key) must be rejected!
	idp.mu.Lock()
	idp.overrideExpPast = false
	idp.overrideBadKey = true
	idp.mu.Unlock()
	authURL, state, _ = svc.BeginOIDCLogin(ctx, "")
	idp.issueCodeFromAuthURL(t, authURL, "code-bad-sig", "sub-carol", "carol@example.com", true, "carol")
	if _, _, err := svc.CompleteOIDCCallback(ctx, state, "code-bad-sig", "UA", "1.2.3.4"); !errors.Is(err, ErrOIDCInvalidIDToken) {
		t.Fatalf("expected ErrOIDCInvalidIDToken on invalid signature, got %v", err)
	}
}

func TestForwardAuthTrustedAndUntrustedIPRejection(t *testing.T) {
	ctx := context.Background()
	userStore := newMemOIDCUserStore()
	issuer := &mockSessionIssuer{}
	audit := &mockAuditRecorder{}

	// Fail-closed: header without TrustedCIDRs must stay disabled.
	noCIDRSvc := NewOIDCService(userStore, issuer, nil, "secret", OIDCConfig{}, ForwardAuthConfig{
		Header:       "Remote-User",
		TrustedCIDRs: nil,
		AutoRegister: true,
	})
	if noCIDRSvc.IsForwardAuthEnabled() {
		t.Fatalf("ForwardAuth must fail-closed when TrustedCIDRs is empty")
	}
	headers := http.Header{}
	headers.Set("Remote-User", "alice")
	if _, _, err := noCIDRSvc.LoginWithForwardAuth(ctx, "127.0.0.1:43210", headers, "UA", "127.0.0.1"); !errors.Is(err, ErrForwardAuthDisabled) {
		t.Fatalf("expected ErrForwardAuthDisabled, got %v", err)
	}

	// Fail-closed: TrustedCIDRs without Header must stay disabled.
	noHeaderSvc := NewOIDCService(userStore, issuer, nil, "secret", OIDCConfig{}, ForwardAuthConfig{
		Header:       "",
		TrustedCIDRs: []string{"127.0.0.1/32"},
		AutoRegister: true,
	})
	if noHeaderSvc.IsForwardAuthEnabled() {
		t.Fatalf("ForwardAuth must fail-closed when Header is empty")
	}

	// Properly configured ForwardAuth trusting loopback + Docker proxy subnet.
	svc := NewOIDCService(userStore, issuer, nil, "secret", OIDCConfig{}, ForwardAuthConfig{
		Header:       "Remote-User",
		EmailHeader:  "Remote-Email",
		TrustedCIDRs: []string{"127.0.0.1/32", "172.18.0.0/16"},
		AutoRegister: true,
	})
	svc.SetAuditRecorder(audit)

	if !svc.IsForwardAuthEnabled() {
		t.Fatalf("expected ForwardAuth enabled when both Header and TrustedCIDRs are configured")
	}

	// Untrusted TCP RemoteAddr MUST be rejected EVEN WITH spoofed X-Forwarded-For / X-Real-IP headers!
	spoofedHeaders := http.Header{}
	spoofedHeaders.Set("Remote-User", "admin")
	spoofedHeaders.Set("X-Forwarded-For", "127.0.0.1")
	spoofedHeaders.Set("X-Real-IP", "127.0.0.1")
	if _, _, err := svc.LoginWithForwardAuth(ctx, "203.0.113.55:51234", spoofedHeaders, "EvilUA", "127.0.0.1"); !errors.Is(err, ErrForwardAuthUntrustedProxy) {
		t.Fatalf("expected ErrForwardAuthUntrustedProxy for untrusted RemoteAddr despite spoofed XFF, got %v", err)
	}
	if !audit.hasAction("auth.forward_auth.rejected") {
		t.Fatalf("expected auth.forward_auth.rejected audit event")
	}

	// Trusted proxy peer IP succeeds and auto-provisions first user as RoleUser only (P1-6).
	goodHeaders := http.Header{}
	goodHeaders.Set("Remote-User", "jdoe")
	goodHeaders.Set("Remote-Email", "jdoe@corp.local")
	resp, tok, err := svc.LoginWithForwardAuth(ctx, "172.18.0.4:55123", goodHeaders, "Browser/1.0", "198.51.100.1")
	if err != nil {
		t.Fatalf("LoginWithForwardAuth(trusted): %v", err)
	}
	if resp.User.Username != "jdoe" || resp.User.Email != "jdoe@corp.local" || resp.User.Role != models.RoleUser || tok == "" {
		t.Fatalf("unexpected ForwardAuth user (must be RoleUser, never implicit admin): %+v tok=%q", resp.User, tok)
	}
	if !audit.hasAction("auth.forward_auth.login") {
		t.Fatalf("expected auth.forward_auth.login audit event")
	}

	// IPv4-mapped IPv6 peer address ([::ffff:172.18.0.9]:4444) also matches 172.18.0.0/16 cleanly.
	resp2, _, err := svc.LoginWithForwardAuth(ctx, "[::ffff:172.18.0.9]:4444", goodHeaders, "Browser/1.0", "198.51.100.2")
	if err != nil {
		t.Fatalf("LoginWithForwardAuth(ipv4-mapped ipv6): %v", err)
	}
	if resp2.User.ID != resp.User.ID {
		t.Fatalf("expected existing user ID %d, got %d", resp.User.ID, resp2.User.ID)
	}

	// Missing identity header returns ErrForwardAuthMissingUser.
	if _, _, err := svc.LoginWithForwardAuth(ctx, "127.0.0.1:1234", http.Header{}, "UA", "127.0.0.1"); !errors.Is(err, ErrForwardAuthMissingUser) {
		t.Fatalf("expected ErrForwardAuthMissingUser, got %v", err)
	}

	// Duplicate identity headers MUST fail closed with ErrForwardAuthUntrustedProxy.
	dupHeaders := http.Header{}
	dupHeaders.Add("Remote-User", "spoofed-admin")
	dupHeaders.Add("Remote-User", "jdoe")
	if _, _, err := svc.LoginWithForwardAuth(ctx, "127.0.0.1:1234", dupHeaders, "UA", "127.0.0.1"); !errors.Is(err, ErrForwardAuthUntrustedProxy) {
		t.Fatalf("expected ErrForwardAuthUntrustedProxy on duplicate identity header, got %v", err)
	}
}

func TestOIDCSecurityHardening(t *testing.T) {
	ctx := context.Background()

	// 1. OIDC must NEVER auto-link by email to a local account that has 2FA (TOTP) enabled,
	// even when AutoLinkByEmail is explicitly enabled.
	idp := newMockOIDCProvider(t)

	userStore := newMemOIDCUserStore(&models.User{
		ID:          10,
		Username:    "local2fa",
		Email:       "protected@example.com",
		Role:        models.RoleAdmin,
		IsActive:    true,
		TOTPEnabled: true,
	})
	issuer := &mockSessionIssuer{}
	svc := NewOIDCService(
		userStore,
		issuer,
		nil,
		"oidc-hardening-test-secret",
		OIDCConfig{
			DisplayName:     "MockIdP",
			IssuerURL:       idp.server.URL,
			ClientID:        "client-123",
			ClientSecret:    "secret-456",
			RedirectURL:     "https://cloud.example.com/api/auth/oidc/callback",
			AutoRegister:    true,
			AutoLinkByEmail: true,
			HTTPClient:      idp.server.Client(),
		},
		ForwardAuthConfig{},
	)

	authURL, state, err := svc.BeginOIDCLogin(ctx, "")
	if err != nil {
		t.Fatalf("BeginOIDCLogin: %v", err)
	}
	idp.issueCodeFromAuthURL(t, authURL, "code-2fa-bypass", "sub-attacker", "protected@example.com", true, "local2fa")
	if _, _, err := svc.CompleteOIDCCallback(ctx, state, "code-2fa-bypass", "UA", "1.2.3.4"); !errors.Is(err, ErrOIDCIdentityConflict) {
		t.Fatalf("expected ErrOIDCIdentityConflict when auto-linking local 2FA user, got %v", err)
	}

	// 2. parseJWKPublicKey must reject weak <2048-bit RSA keys.
	weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("rsa.GenerateKey(1024): %v", err)
	}
	weakJWK := jwkKey{
		Kty: "RSA",
		Kid: "weak-rsa",
		N:   base64.RawURLEncoding.EncodeToString(weakKey.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(weakKey.E)).Bytes()),
	}
	if _, err := parseJWKPublicKey(weakJWK); err == nil {
		t.Fatalf("expected parseJWKPublicKey to reject 1024-bit RSA key")
	}

	// 3. UserInfo fallback MUST ignore responses with empty sub (never adopt spoofed email).
	idp.mu.Lock()
	idp.userinfoPayload = map[string]any{
		"sub":            "",
		"email":          "spoofed@example.com",
		"email_verified": true,
	}
	idp.mu.Unlock()

	authURL2, state2, err := svc.BeginOIDCLogin(ctx, "")
	if err != nil {
		t.Fatalf("BeginOIDCLogin(#2): %v", err)
	}
	idp.issueCodeFromAuthURL(t, authURL2, "code-empty-ui-sub", "sub-real-user", "", false, "realuser")
	resp, _, err := svc.CompleteOIDCCallback(ctx, state2, "code-empty-ui-sub", "UA", "1.2.3.4")
	if err != nil {
		t.Fatalf("CompleteOIDCCallback(empty ui sub): %v", err)
	}
	if resp.User.Email == "spoofed@example.com" {
		t.Fatalf("UserInfo response with empty sub must be ignored, got email %q", resp.User.Email)
	}
}

func TestOIDC_SQLiteMigrationAndSec06Sec33Sec61Hardening(t *testing.T) {
	ctx := context.Background()

	// 1. Real SQLite integration test using config.InitDatabase (PRAGMA foreign_keys=ON)
	// including legacy o_id_c_issuer / o_id_c_subject column rename -> oidc_issuer / oidc_subject (SEC-23).
	dbPath := filepath.Join(t.TempDir(), "oidc_sec23.db")
	dbCfg := &config.Config{
		Database: config.DatabaseConfig{
			Driver:     "sqlite",
			SQLitePath: dbPath,
		},
	}

	// First create a DB with GORM, then downgrade users.oidc_* columns to legacy v2.6.0/v2.6.1
	// GORM names (o_id_c_issuer / o_id_c_subject) to test the real upgrade path end-to-end.
	db0, err := config.InitDatabase(dbCfg)
	if err != nil {
		t.Fatalf("InitDatabase(#1): %v", err)
	}
	if err := db0.Exec("DROP INDEX IF EXISTS idx_users_oidc_issuer").Error; err != nil {
		t.Fatalf("drop idx_users_oidc_issuer: %v", err)
	}
	if err := db0.Exec("DROP INDEX IF EXISTS idx_users_oidc_subject").Error; err != nil {
		t.Fatalf("drop idx_users_oidc_subject: %v", err)
	}
	if err := db0.Exec("ALTER TABLE users RENAME COLUMN oidc_issuer TO o_id_c_issuer").Error; err != nil {
		t.Fatalf("downgrade oidc_issuer -> o_id_c_issuer: %v", err)
	}
	if err := db0.Exec("ALTER TABLE users RENAME COLUMN oidc_subject TO o_id_c_subject").Error; err != nil {
		t.Fatalf("downgrade oidc_subject -> o_id_c_subject: %v", err)
	}
	if err := db0.Exec(
		`INSERT INTO users (username, email, password, role, is_active, o_id_c_issuer, o_id_c_subject) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		"legacyoidc", "legacy@example.com", "hash", models.RoleUser, true, "https://idp.legacy.test", "sub-legacy-1",
	).Error; err != nil {
		t.Fatalf("INSERT legacy oidc user: %v", err)
	}
	sqlDB0, _ := db0.DB()
	_ = sqlDB0.Close()

	// Re-open through config.InitDatabase -> must rename o_id_c_* -> oidc_* and enable foreign_keys=ON.
	db, err := config.InitDatabase(dbCfg)
	if err != nil {
		t.Fatalf("InitDatabase(#2 after legacy table): %v", err)
	}
	sqlDB, _ := db.DB()
	defer sqlDB.Close()

	var fkEnabled int
	if err := db.Raw("PRAGMA foreign_keys").Scan(&fkEnabled).Error; err != nil || fkEnabled != 1 {
		t.Fatalf("expected PRAGMA foreign_keys=1, got %d (err=%v)", fkEnabled, err)
	}

	userRepo := repositories.NewUserRepository(db)
	foundLegacy, err := userRepo.FindByOIDC("https://idp.legacy.test", "sub-legacy-1")
	if err != nil || foundLegacy == nil || foundLegacy.Email != "legacy@example.com" {
		t.Fatalf("FindByOIDC after legacy rename failed: user=%+v err=%v", foundLegacy, err)
	}

	// 2. SEC-06: Disabled local user must NOT be mutated/linked on OIDC login;
	// passkey-protected user and admin user must be blocked from verified-email auto-linking.
	disabledUser := &models.User{
		Username: "disabledlocal",
		Email:    "disabled@example.com",
		Password: "hash",
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := userRepo.Create(disabledUser); err != nil {
		t.Fatalf("create disabledUser: %v", err)
	}
	disabledUser.IsActive = false
	if err := userRepo.Update(disabledUser); err != nil {
		t.Fatalf("deactivate disabledUser: %v", err)
	}

	passkeyUser := &models.User{
		Username: "pkuser",
		Email:    "pkuser@example.com",
		Password: "hash",
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := userRepo.Create(passkeyUser); err != nil {
		t.Fatalf("create passkeyUser: %v", err)
	}

	adminUser := &models.User{
		Username: "localadmin",
		Email:    "admin@example.com",
		Password: "hash",
		Role:     models.RoleAdmin,
		IsActive: true,
	}
	if err := userRepo.Create(adminUser); err != nil {
		t.Fatalf("create adminUser: %v", err)
	}

	idp := newMockOIDCProvider(t)
	issuer := &mockSessionIssuer{}
	svc := NewOIDCService(
		userRepo,
		issuer,
		nil,
		"super-secret-oidc-jwt-key-for-hkdf-test",
		OIDCConfig{
			DisplayName:     "SQLiteIdP",
			IssuerURL:       idp.server.URL,
			ClientID:        "client-sqlite",
			RedirectURL:     "https://cloud.example.com/api/auth/oidc/callback",
			AutoRegister:    false,
			AutoLinkByEmail: true,
			HTTPClient:      idp.server.Client(),
		},
		ForwardAuthConfig{},
	)
	svc.SetPasskeyChecker(func(userID uint) (bool, error) {
		return userID == passkeyUser.ID, nil
	})

	// SEC-61: HKDF-derived state HMAC key must not equal raw jwtSecret bytes.
	if string(svc.stateHMACKey) == "super-secret-oidc-jwt-key-for-hkdf-test" || len(svc.stateHMACKey) != 32 {
		t.Fatalf("expected 32-byte HKDF-derived stateHMACKey distinct from raw jwtSecret")
	}

	// Disabled local account -> ErrAccountDeactivated AND OIDCIssuer/OIDCSubject remain empty in DB!
	authURL, state, err := svc.BeginOIDCLogin(ctx, "")
	if err != nil {
		t.Fatalf("BeginOIDCLogin(disabled): %v", err)
	}
	idp.issueCodeFromAuthURL(t, authURL, "code-disabled", "sub-disabled-attacker", disabledUser.Email, true, "disabledlocal")
	if _, _, err := svc.CompleteOIDCCallback(ctx, state, "code-disabled", "UA", "10.0.0.1"); !errors.Is(err, ErrAccountDeactivated) {
		t.Fatalf("expected ErrAccountDeactivated for disabled local user, got %v", err)
	}
	reloadedDisabled, _ := userRepo.FindByID(disabledUser.ID)
	if reloadedDisabled.OIDCIssuer != "" || reloadedDisabled.OIDCSubject != "" {
		t.Fatalf("disabled account was mutated with OIDC link! issuer=%q sub=%q", reloadedDisabled.OIDCIssuer, reloadedDisabled.OIDCSubject)
	}

	// Passkey-protected account -> ErrOIDCIdentityConflict!
	authURL, state, _ = svc.BeginOIDCLogin(ctx, "")
	idp.issueCodeFromAuthURL(t, authURL, "code-pk-bypass", "sub-pk-attacker", passkeyUser.Email, true, "pkuser")
	if _, _, err := svc.CompleteOIDCCallback(ctx, state, "code-pk-bypass", "UA", "10.0.0.2"); !errors.Is(err, ErrOIDCIdentityConflict) {
		t.Fatalf("expected ErrOIDCIdentityConflict for passkey-protected user, got %v", err)
	}

	// Admin account -> ErrOIDCIdentityConflict!
	authURL, state, _ = svc.BeginOIDCLogin(ctx, "")
	idp.issueCodeFromAuthURL(t, authURL, "code-admin-bypass", "sub-admin-attacker", adminUser.Email, true, "localadmin")
	if _, _, err := svc.CompleteOIDCCallback(ctx, state, "code-admin-bypass", "UA", "10.0.0.3"); !errors.Is(err, ErrOIDCIdentityConflict) {
		t.Fatalf("expected ErrOIDCIdentityConflict for local admin account, got %v", err)
	}

	// 3. SEC-33: ForwardAuth rejects 0.0.0.0/0 and ::/0 wildcards AND blocks email-header fallback onto admin or mismatched username.
	wildcardSvc := NewOIDCService(userRepo, issuer, nil, "secret", OIDCConfig{}, ForwardAuthConfig{
		Header:       "Remote-User",
		TrustedCIDRs: []string{"0.0.0.0/0", "::/0", "::ffff:0:0/96"},
		AutoRegister: false,
	})
	if wildcardSvc.IsForwardAuthEnabled() {
		t.Fatalf("expected ForwardAuth to reject 0.0.0.0/0 and ::/0 and stay disabled")
	}

	faSvc := NewOIDCService(userRepo, issuer, nil, "secret", OIDCConfig{}, ForwardAuthConfig{
		Header:       "Remote-User",
		EmailHeader:  "Remote-Email",
		TrustedCIDRs: []string{"127.0.0.1/32"},
		AutoRegister: false,
	})
	// Attempt to bind unknown Remote-User onto local admin via Remote-Email fallback -> rejected!
	hdrAdminFallback := http.Header{}
	hdrAdminFallback.Set("Remote-User", "attacker-user")
	hdrAdminFallback.Set("Remote-Email", adminUser.Email)
	if _, _, err := faSvc.LoginWithForwardAuth(ctx, "127.0.0.1:1234", hdrAdminFallback, "UA", "127.0.0.1"); !errors.Is(err, ErrOIDCIdentityConflict) {
		t.Fatalf("expected ErrOIDCIdentityConflict for email-header fallback onto admin, got %v", err)
	}
	// Attempt to bind mismatched Remote-User onto regular user via Remote-Email fallback -> rejected!
	hdrMismatch := http.Header{}
	hdrMismatch.Set("Remote-User", "completely-different-user")
	hdrMismatch.Set("Remote-Email", passkeyUser.Email)
	if _, _, err := faSvc.LoginWithForwardAuth(ctx, "127.0.0.1:1234", hdrMismatch, "UA", "127.0.0.1"); !errors.Is(err, ErrOIDCIdentityConflict) {
		t.Fatalf("expected ErrOIDCIdentityConflict for email-header fallback with mismatched username, got %v", err)
	}
}

func TestOIDCEndpointSchemeAndSSRFGuards(t *testing.T) {
	ctx := context.Background()

	// 1. Direct validateOIDCEndpointURL policy checks.
	disallowed := []string{
		"javascript:alert(1)",
		"data:text/html,<script>alert(1)</script>",
		"file:///etc/passwd",
		"http://idp.example.com/auth",
		"http://10.0.0.5:9000/auth",
		"https://169.254.169.254/latest/meta-data",
		"https://169.254.170.2/v2/credentials",
		"https://[fd00:ec2::254]/latest/meta-data",
		"https://100.100.100.200/latest/meta-data",
		"https://metadata.google.internal/computeMetadata/v1",
		"https://user:pass@idp.example.com/auth",
	}
	for _, raw := range disallowed {
		if _, err := validateOIDCEndpointURL(raw, false); !errors.Is(err, ErrOIDCInvalidEndpoint) {
			t.Fatalf("expected ErrOIDCInvalidEndpoint for %q, got %v", raw, err)
		}
	}

	// Allowed URLs: HTTPS public/RFC1918 LAN/Docker IdPs and HTTP loopback.
	allowed := []string{
		"https://auth.example.com/application/o/cloud/",
		"https://10.0.0.5:9443/realms/main",
		"https://172.18.0.10:8443/oidc",
		"https://192.168.1.50/oidc",
		"http://127.0.0.1:8080/oidc",
		"http://localhost:9000/oidc",
		"http://[::1]:8080/oidc",
	}
	for _, raw := range allowed {
		if _, err := validateOIDCEndpointURL(raw, false); err != nil {
			t.Fatalf("expected %q to be allowed, got %v", raw, err)
		}
	}

	// Dev mode opt-in allows HTTP LAN IdPs while STILL blocking javascript: and cloud metadata!
	if _, err := validateOIDCEndpointURL("http://10.0.0.5:9000/oidc", true); err != nil {
		t.Fatalf("expected dev-mode AllowInsecureHTTP to permit HTTP LAN IdP, got %v", err)
	}
	if _, err := validateOIDCEndpointURL("http://169.254.169.254/latest/meta-data", true); !errors.Is(err, ErrOIDCInvalidEndpoint) {
		t.Fatalf("expected cloud metadata to remain blocked even with AllowInsecureHTTP=true, got %v", err)
	}
	if _, err := validateOIDCEndpointURL("javascript:alert(1)", true); !errors.Is(err, ErrOIDCInvalidEndpoint) {
		t.Fatalf("expected javascript: to remain blocked even with AllowInsecureHTTP=true, got %v", err)
	}

	// 2. Malicious discovery document returning javascript: authorization_endpoint MUST be rejected.
	var badDiscSrv *httptest.Server
	badDiscSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 badDiscSrv.URL,
			"authorization_endpoint": "javascript:alert(document.domain)",
			"token_endpoint":         badDiscSrv.URL + "/token",
			"jwks_uri":               badDiscSrv.URL + "/jwks",
		})
	}))
	defer badDiscSrv.Close()

	badSvc := NewOIDCService(newMemOIDCUserStore(), &mockSessionIssuer{}, nil, "secret", OIDCConfig{
		IssuerURL:  badDiscSrv.URL,
		ClientID:   "cid",
		HTTPClient: badDiscSrv.Client(),
	}, ForwardAuthConfig{})
	if _, _, err := badSvc.BeginOIDCLogin(ctx, "https://cloud.example.com/cb"); !errors.Is(err, ErrOIDCInvalidEndpoint) {
		t.Fatalf("expected ErrOIDCInvalidEndpoint for javascript: authorization_endpoint, got %v", err)
	}

	// 3. HTTP redirects from discovery endpoint MUST NOT be followed (CheckRedirect -> ErrUseLastResponse).
	redirectedTargetHit := false
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectedTargetHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/.well-known/openid-configuration", http.StatusFound)
	}))
	defer redirectSrv.Close()

	redirSvc := NewOIDCService(newMemOIDCUserStore(), &mockSessionIssuer{}, nil, "secret", OIDCConfig{
		IssuerURL:  redirectSrv.URL,
		ClientID:   "cid",
		HTTPClient: redirectSrv.Client(),
	}, ForwardAuthConfig{})
	if _, _, err := redirSvc.BeginOIDCLogin(ctx, "https://cloud.example.com/cb"); err == nil {
		t.Fatalf("expected discovery HTTP 302 redirect to fail")
	}
	if redirectedTargetHit {
		t.Fatalf("OIDC HTTP client followed redirect to target server!")
	}

	// 4. Hardened HTTP client DialContext MUST refuse cloud metadata IP directly before any connection.
	hardened := hardenOIDCHTTPClient(nil)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://169.254.169.254/latest/meta-data/", nil)
	if _, err := hardened.Do(req); !errors.Is(err, ErrOIDCInvalidEndpoint) {
		t.Fatalf("expected hardened DialContext to reject 169.254.169.254 with ErrOIDCInvalidEndpoint, got %v", err)
	}

	// 5. Empty jwtSecret MUST generate distinct ephemeral 32-byte keys (never deterministic zero key).
	ephemeralA := NewOIDCService(newMemOIDCUserStore(), &mockSessionIssuer{}, nil, "", OIDCConfig{}, ForwardAuthConfig{})
	ephemeralB := NewOIDCService(newMemOIDCUserStore(), &mockSessionIssuer{}, nil, "", OIDCConfig{}, ForwardAuthConfig{})
	if len(ephemeralA.stateHMACKey) != 32 || len(ephemeralB.stateHMACKey) != 32 {
		t.Fatalf("expected 32-byte ephemeral stateHMACKey")
	}
	if ephemeralA.SignStateCookie("same-state") == ephemeralB.SignStateCookie("same-state") {
		t.Fatalf("empty jwtSecret produced deterministic identical OIDC state HMAC across instances")
	}
}

func TestOIDC_AZPValidationAndIPv6TransitionSSRF(t *testing.T) {
	ctx := context.Background()

	// 1. OIDC Core 1.0 §3.1.3.7: Whenever azp is present (even on single-audience ID tokens),
	// azp MUST equal ClientID.
	idp := newMockOIDCProvider(t)
	userStore := newMemOIDCUserStore()
	issuer := &mockSessionIssuer{}
	svc := NewOIDCService(
		userStore,
		issuer,
		nil,
		"oidc-azp-test-secret",
		OIDCConfig{
			DisplayName:  "AZPIdP",
			IssuerURL:    idp.server.URL,
			ClientID:     "client-123",
			RedirectURL:  "https://cloud.example.com/api/auth/oidc/callback",
			AutoRegister: true,
			HTTPClient:   idp.server.Client(),
		},
		ForwardAuthConfig{},
	)

	// Single-audience token with aud=["client-123"] but mismatched azp="evil-client" -> REJECT!
	idp.mu.Lock()
	idp.overrideAZP = "evil-client"
	idp.mu.Unlock()
	authURL, state, err := svc.BeginOIDCLogin(ctx, "")
	if err != nil {
		t.Fatalf("BeginOIDCLogin(bad azp): %v", err)
	}
	idp.issueCodeFromAuthURL(t, authURL, "code-bad-azp", "sub-azp-1", "azp@example.com", true, "azpuser")
	if _, _, err := svc.CompleteOIDCCallback(ctx, state, "code-bad-azp", "UA", "10.0.0.1"); !errors.Is(err, ErrOIDCInvalidIDToken) {
		t.Fatalf("expected ErrOIDCInvalidIDToken when single-audience token has mismatched azp, got %v", err)
	}

	// Single-audience token with matching azp="client-123" -> ACCEPT!
	idp.mu.Lock()
	idp.overrideAZP = "client-123"
	idp.mu.Unlock()
	authURL, state, err = svc.BeginOIDCLogin(ctx, "")
	if err != nil {
		t.Fatalf("BeginOIDCLogin(good azp): %v", err)
	}
	idp.issueCodeFromAuthURL(t, authURL, "code-good-azp", "sub-azp-1", "azp@example.com", true, "azpuser")
	if resp, _, err := svc.CompleteOIDCCallback(ctx, state, "code-good-azp", "UA", "10.0.0.1"); err != nil || resp == nil {
		t.Fatalf("expected matching azp to succeed, got resp=%v err=%v", resp, err)
	}

	// 2. IPv6 transition prefixes (NAT64, 6to4, Teredo) MUST be blocked by isBlockedMetadataIP
	// and validateOIDCEndpointURL to prevent metadata SSRF tunneling.
	blockedTransitionIPs := []string{
		"64:ff9b::a9fe:a9fe",                  // NAT64 well-known (169.254.169.254)
		"64:ff9b:1::a9fe:a9fe",                // NAT64 local-use
		"2002:a9fe:a9fe::1",                   // 6to4 embedding 169.254.169.254
		"2001:0:4136:e378:8000:63bf:3fff:fdd2", // Teredo
	}
	for _, rawIP := range blockedTransitionIPs {
		addr := netip.MustParseAddr(rawIP)
		if !isBlockedMetadataIP(addr) {
			t.Fatalf("expected isBlockedMetadataIP(%q) = true, got false", rawIP)
		}
		if _, err := validateOIDCEndpointURL("https://["+rawIP+"]/oidc", false); !errors.Is(err, ErrOIDCInvalidEndpoint) {
			t.Fatalf("expected validateOIDCEndpointURL to block %q with ErrOIDCInvalidEndpoint, got %v", rawIP, err)
		}
	}
}

func TestOIDC_SelectJWK_ECCurveMatching(t *testing.T) {
	k256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P256): %v", err)
	}
	k384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P384): %v", err)
	}
	k521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P521): %v", err)
	}

	// JWKS containing P-256, P-384, and P-521 EC keys WITHOUT explicit "alg".
	keys := []parsedJWK{
		{Kid: "ec-p256", Kty: "EC", Crv: "P-256", Key: &k256.PublicKey},
		{Kid: "ec-p384", Kty: "EC", Crv: "P-384", Key: &k384.PublicKey},
		{Kid: "ec-p521", Kty: "EC", Crv: "P-521", Key: &k521.PublicKey},
	}

	// Omitted kid MUST unambiguously select the curve matching ES256/ES384/ES512.
	if got, ok := selectJWK(keys, "", "ES256"); !ok || got != &k256.PublicKey {
		t.Fatalf("selectJWK(no kid, ES256): ok=%v got=%v, want P-256 key", ok, got)
	}
	if got, ok := selectJWK(keys, "", "ES384"); !ok || got != &k384.PublicKey {
		t.Fatalf("selectJWK(no kid, ES384): ok=%v got=%v, want P-384 key", ok, got)
	}
	if got, ok := selectJWK(keys, "", "ES512"); !ok || got != &k521.PublicKey {
		t.Fatalf("selectJWK(no kid, ES512): ok=%v got=%v, want P-521 key", ok, got)
	}

	// Matching kid + matching curve succeeds; matching kid + mismatched curve MUST be rejected!
	if got, ok := selectJWK(keys, "ec-p384", "ES384"); !ok || got != &k384.PublicKey {
		t.Fatalf("selectJWK(ec-p384, ES384): ok=%v got=%v", ok, got)
	}
	if _, ok := selectJWK(keys, "ec-p384", "ES256"); ok {
		t.Fatalf("selectJWK(ec-p384, ES256) MUST reject P-384 key for ES256")
	}
	if _, ok := selectJWK(keys, "ec-p256", "ES384"); ok {
		t.Fatalf("selectJWK(ec-p256, ES384) MUST reject P-256 key for ES384")
	}
	if _, ok := selectJWK(keys, "ec-p256", "ES512"); ok {
		t.Fatalf("selectJWK(ec-p256, ES512) MUST reject P-256 key for ES512")
	}
	if _, ok := selectJWK(keys, "ec-p521", "ES256"); ok {
		t.Fatalf("selectJWK(ec-p521, ES256) MUST reject P-521 key for ES256")
	}
}

func TestOIDC_AndForwardAuth_AutoProvisionSetsHasLocalPasswordFalse(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "oidc_passwordless.db")
	db, err := config.InitDatabase(&config.Config{
		Database: config.DatabaseConfig{
			Driver:     "sqlite",
			SQLitePath: dbPath,
		},
	})
	if err != nil {
		t.Fatalf("InitDatabase: %v", err)
	}
	sqlDB, _ := db.DB()
	defer sqlDB.Close()

	userRepo := repositories.NewUserRepository(db)
	idp := newMockOIDCProvider(t)
	issuer := &mockSessionIssuer{}
	svc := NewOIDCService(
		userRepo,
		issuer,
		nil,
		"oidc-passwordless-test-secret",
		OIDCConfig{
			DisplayName:  "PasswordlessIdP",
			IssuerURL:    idp.server.URL,
			ClientID:     "client-pwless",
			RedirectURL:  "https://cloud.example.com/api/auth/oidc/callback",
			AutoRegister: true,
			HTTPClient:   idp.server.Client(),
		},
		ForwardAuthConfig{
			Header:       "Remote-User",
			EmailHeader:  "Remote-Email",
			TrustedCIDRs: []string{"127.0.0.1/32"},
			AutoRegister: true,
		},
	)

	// 1. OIDC auto-provisioned user MUST persist HasLocalPassword=false in SQLite and UserResponse!
	authURL, state, err := svc.BeginOIDCLogin(ctx, "")
	if err != nil {
		t.Fatalf("BeginOIDCLogin: %v", err)
	}
	idp.issueCodeFromAuthURL(t, authURL, "code-pwless-1", "sub-pwless-1", "sso-alice@example.com", true, "sso_alice")
	oidcResp, _, err := svc.CompleteOIDCCallback(ctx, state, "code-pwless-1", "UA", "10.0.0.1")
	if err != nil {
		t.Fatalf("CompleteOIDCCallback: %v", err)
	}
	if oidcResp.User.HasLocalPassword {
		t.Fatalf("expected OIDC auto-provisioned UserResponse.HasLocalPassword=false, got true")
	}
	reloadedOIDC, err := userRepo.FindByID(oidcResp.User.ID)
	if err != nil || reloadedOIDC == nil || reloadedOIDC.HasLocalPassword {
		t.Fatalf("expected OIDC user persisted in SQLite with HasLocalPassword=false, got user=%+v err=%v", reloadedOIDC, err)
	}

	// 2. ForwardAuth auto-provisioned user MUST persist HasLocalPassword=false in SQLite and UserResponse!
	faHeaders := http.Header{}
	faHeaders.Set("Remote-User", "fa_bob")
	faHeaders.Set("Remote-Email", "fa-bob@example.com")
	faResp, _, err := svc.LoginWithForwardAuth(ctx, "127.0.0.1:4444", faHeaders, "UA", "10.0.0.2")
	if err != nil {
		t.Fatalf("LoginWithForwardAuth: %v", err)
	}
	if faResp.User.HasLocalPassword {
		t.Fatalf("expected ForwardAuth auto-provisioned UserResponse.HasLocalPassword=false, got true")
	}
	reloadedFA, err := userRepo.FindByID(faResp.User.ID)
	if err != nil || reloadedFA == nil || reloadedFA.HasLocalPassword {
		t.Fatalf("expected ForwardAuth user persisted in SQLite with HasLocalPassword=false, got user=%+v err=%v", reloadedFA, err)
	}
}



