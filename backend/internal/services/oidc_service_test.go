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
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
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

func (m *memOIDCUserStore) CreateWithFirstAdminRole(user *models.User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.users) == 0 {
		user.Role = models.RoleAdmin
	} else {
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

	// 1. First OIDC user auto-provisions as RoleAdmin (RS256 + PKCE S256).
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
		t.Fatalf("CompleteOIDCCallback(admin): %v", err)
	}
	if authResp.User.Role != models.RoleAdmin || authResp.User.Email != "alice@example.com" || token == "" {
		t.Fatalf("expected first OIDC user to become admin, got %+v", authResp.User)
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

	svc := NewOIDCService(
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

	// Unverified email must NOT link to existing local account (prevents account takeover).
	authURL, state, err := svc.BeginOIDCLogin(ctx, "")
	if err != nil {
		t.Fatalf("BeginOIDCLogin: %v", err)
	}
	idp.issueCodeFromAuthURL(t, authURL, "code-unverified", "sub-attacker", "carol@example.com", false, "carol")
	if _, _, err := svc.CompleteOIDCCallback(ctx, state, "code-unverified", "UA", "1.2.3.4"); !errors.Is(err, ErrOIDCRegistrationDisabled) {
		t.Fatalf("expected unverified email to NOT link local account (ErrOIDCRegistrationDisabled), got %v", err)
	}

	// Verified email links cleanly to existing local user.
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

	// Trusted proxy peer IP succeeds and auto-provisions first user as RoleAdmin.
	goodHeaders := http.Header{}
	goodHeaders.Set("Remote-User", "jdoe")
	goodHeaders.Set("Remote-Email", "jdoe@corp.local")
	resp, tok, err := svc.LoginWithForwardAuth(ctx, "172.18.0.4:55123", goodHeaders, "Browser/1.0", "198.51.100.1")
	if err != nil {
		t.Fatalf("LoginWithForwardAuth(trusted): %v", err)
	}
	if resp.User.Username != "jdoe" || resp.User.Email != "jdoe@corp.local" || resp.User.Role != models.RoleAdmin || tok == "" {
		t.Fatalf("unexpected ForwardAuth user: %+v tok=%q", resp.User, tok)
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

	// 1. OIDC must NEVER auto-link by email to a local account that has 2FA (TOTP) enabled.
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
			DisplayName:  "MockIdP",
			IssuerURL:    idp.server.URL,
			ClientID:     "client-123",
			ClientSecret: "secret-456",
			RedirectURL:  "https://cloud.example.com/api/auth/oidc/callback",
			AutoRegister: true,
			HTTPClient:   idp.server.Client(),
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
