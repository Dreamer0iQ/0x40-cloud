package services

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"

	appcrypto "github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/golang-jwt/jwt/v5"
	"github.com/redis/go-redis/v9"
)

const (
	oidcStateTTL           = 10 * time.Minute
	oidcDiscoveryCacheTTL  = 1 * time.Hour
	oidcJWKSCacheTTL       = 15 * time.Minute
	oidcJWKSMinRefreshWait = 30 * time.Second
	oidcMaxDiscoveryBytes  = 1 << 20 // 1 MiB
	oidcMaxJWKSBytes       = 2 << 20 // 2 MiB
	oidcMaxTokenRespBytes  = 1 << 20 // 1 MiB
)

var (
	ErrOIDCDisabled             = errors.New("OIDC authentication is not configured")
	ErrOIDCInvalidState         = errors.New("invalid or expired OIDC state")
	ErrOIDCExchangeFailed       = errors.New("OIDC authorization code exchange failed")
	ErrOIDCInvalidIDToken       = errors.New("invalid OIDC ID token")
	ErrOIDCInvalidEndpoint      = errors.New("invalid or disallowed OIDC endpoint URL")
	ErrOIDCRegistrationDisabled = errors.New("automatic account provisioning via OIDC is disabled")
	ErrOIDCIdentityConflict     = errors.New("account email is already linked to a different OIDC identity")

	ErrForwardAuthDisabled       = errors.New("forward-auth login is disabled")
	ErrForwardAuthUntrustedProxy = errors.New("forward-auth request rejected from untrusted source IP")
	ErrForwardAuthMissingUser    = errors.New("forward-auth identity header is missing")
	ErrForwardAuthUserNotFound   = errors.New("forward-auth user does not exist and auto-provisioning is disabled")
)

// OIDCUserStore abstracts user lookup and provisioning operations for OIDC & ForwardAuth.
type OIDCUserStore interface {
	FindByOIDC(issuer, subject string) (*models.User, error)
	FindByEmail(email string) (*models.User, error)
	FindByUsername(username string) (*models.User, error)
	Create(user *models.User) error
	Update(user *models.User) error
}

// passwordlessUserCreator is optionally implemented by user stores (including *repositories.UserRepository)
// to atomically insert a passwordless user (has_local_password = false) in a single SQL INSERT.
type passwordlessUserCreator interface {
	CreatePasswordless(user *models.User) error
}

var (
	_ OIDCUserStore           = (*repositories.UserRepository)(nil)
	_ passwordlessUserCreator = (*repositories.UserRepository)(nil)
)

// StepUpSessionIssuer is an optional extension of SessionIssuer (implemented by *AuthService)
// that records verified step-up timestamps on newly issued sessions and detects existing
// active or recently revoked sessions to block silent ForwardAuth step-up refresh loops.
type StepUpSessionIssuer interface {
	IssueSessionForUserWithStepUp(user *models.User, userAgent, ipAddress string, stepUpVerifiedAt *time.Time) (*models.AuthResponse, string, error)
	HasActiveOrRecentSessionForUser(ctx context.Context, userID uint, window time.Duration) (bool, error)
}

var _ StepUpSessionIssuer = (*AuthService)(nil)

// OIDCLoginOptions configures optional OpenID Connect authorization request parameters.
type OIDCLoginOptions struct {
	// StepUp requests fresh interactive re-authentication (prompt=login & max_age=0)
	// and marks require_fresh_auth in the single-use OIDC state record.
	StepUp bool
	// ReturnTo specifies a sanitized in-app relative redirect path after callback completion.
	ReturnTo string
}

// OIDCConfig configures standard OpenID Connect Authorization Code + PKCE SSO.
type OIDCConfig struct {
	DisplayName       string
	IssuerURL         string
	ClientID          string
	ClientSecret      string
	RedirectURL       string
	Scopes            []string
	AutoRegister      bool
	AutoLinkByEmail   bool
	AllowInsecureHTTP bool
	HTTPClient        *http.Client
}

// ForwardAuthConfig configures trusted reverse-proxy header SSO (e.g. Authelia / Authentik / Traefik).
// Strictly fail-closed: disabled unless BOTH Header != "" AND len(TrustedCIDRs) > 0 with at least
// one valid CIDR/IP prefix.
type ForwardAuthConfig struct {
	Header       string
	EmailHeader  string
	NameHeader   string
	TrustedCIDRs []string
	AutoRegister bool
}

type oidcDiscoveryDoc struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
}

type oidcStateRecord struct {
	Nonce            string `json:"nonce"`
	CodeVerifier     string `json:"code_verifier"`
	RedirectURL      string `json:"redirect_url"`
	RequireFreshAuth bool   `json:"require_fresh_auth,omitempty"`
	ReturnTo         string `json:"return_to,omitempty"`
}

// SanitizeOIDCReturnTo validates an in-app relative post-login redirect target,
// rejecting open redirects (scheme-relative //, full URLs, backslashes, control chars)
// and redirect loops (/login, /api/). Invalid inputs safely normalize to "/".
func SanitizeOIDCReturnTo(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 512 || !strings.HasPrefix(trimmed, "/") {
		return "/"
	}
	if strings.HasPrefix(trimmed, "//") || strings.Contains(trimmed, "\\") || strings.Contains(trimmed, "://") {
		return "/"
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return "/"
		}
	}
	pathOnly := trimmed
	if idx := strings.IndexAny(pathOnly, "?#"); idx >= 0 {
		pathOnly = pathOnly[:idx]
	}
	lowerPath := strings.ToLower(pathOnly)
	if lowerPath == "/login" || strings.HasPrefix(lowerPath, "/login/") || lowerPath == "/api" || strings.HasPrefix(lowerPath, "/api/") {
		return "/"
	}
	return trimmed
}

type jwkDocument struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type parsedJWK struct {
	Kid string
	Kty string
	Alg string
	Crv string
	Key any // *rsa.PublicKey or *ecdsa.PublicKey
}

type oidcTokenResponse struct {
	AccessToken string `json:"access_token"`
	IDToken     string `json:"id_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	Error       string `json:"error"`
	ErrorDesc   string `json:"error_description"`
}

type oidcIDTokenClaims struct {
	Nonce             string           `json:"nonce"`
	Email             string           `json:"email"`
	EmailVerified     bool             `json:"email_verified"`
	PreferredUsername string           `json:"preferred_username"`
	Name              string           `json:"name"`
	AuthorizedParty   string           `json:"azp"`
	AuthTime          *jwt.NumericDate `json:"auth_time,omitempty"`
	jwt.RegisteredClaims
}

type oidcUserinfoResponse struct {
	Sub               string `json:"sub"`
	Email             string `json:"email"`
	EmailVerified     bool   `json:"email_verified"`
	PreferredUsername string `json:"preferred_username"`
	Name              string `json:"name"`
}

// OIDCService implements pure-Go OIDC Discovery + PKCE S256 + JWKS (RS256/ES256)
// ID token verification AND fail-closed trusted ForwardAuth login.
type OIDCService struct {
	userRepo      OIDCUserStore
	sessionIssuer SessionIssuer
	audit         AuditRecorder
	stateStore    *ephemeralStore
	jwtSecret     string
	stateHMACKey  []byte
	hasPasskeys   func(userID uint) (bool, error)

	oidcCfg         OIDCConfig
	forwardCfg      ForwardAuthConfig
	trustedPrefixes []netip.Prefix
	httpClient      *http.Client

	cacheMu         sync.RWMutex
	discoveryDoc    *oidcDiscoveryDoc
	discoveryExpiry time.Time
	jwks            []parsedJWK
	jwksURI         string
	jwksExpiry      time.Time
	jwksLastRefresh time.Time
}

func NewOIDCService(
	userRepo OIDCUserStore,
	sessionIssuer SessionIssuer,
	redisClient *redis.Client,
	jwtSecret string,
	oidcCfg OIDCConfig,
	forwardCfg ForwardAuthConfig,
) *OIDCService {
	client := hardenOIDCHTTPClient(oidcCfg.HTTPClient)

	oidcCfg.IssuerURL = strings.TrimSpace(oidcCfg.IssuerURL)
	oidcCfg.ClientID = strings.TrimSpace(oidcCfg.ClientID)
	oidcCfg.ClientSecret = strings.TrimSpace(oidcCfg.ClientSecret)
	oidcCfg.RedirectURL = strings.TrimSpace(oidcCfg.RedirectURL)
	oidcCfg.DisplayName = strings.TrimSpace(oidcCfg.DisplayName)

	forwardCfg.Header = strings.TrimSpace(forwardCfg.Header)
	forwardCfg.EmailHeader = strings.TrimSpace(forwardCfg.EmailHeader)
	forwardCfg.NameHeader = strings.TrimSpace(forwardCfg.NameHeader)

	prefixes := parseTrustedCIDRs(forwardCfg.TrustedCIDRs)

	var stateHMACKey []byte
	if strings.TrimSpace(jwtSecret) != "" {
		if derived, err := appcrypto.DeriveSubkeyFromSecret([]byte(jwtSecret), appcrypto.PurposeOIDCState); err == nil {
			stateHMACKey = derived
		} else {
			sum := sha256.Sum256(append([]byte(appcrypto.PurposeOIDCState+":"), []byte(jwtSecret)...))
			stateHMACKey = sum[:]
		}
	} else {
		// Never derive deterministic state HMAC keys when jwtSecret is empty;
		// generate a fresh ephemeral 32-byte CSPRNG key per instance instead.
		stateHMACKey = make([]byte, 32)
		if _, err := rand.Read(stateHMACKey); err != nil {
			panic("oidc service: failed to generate ephemeral state HMAC key: " + err.Error())
		}
	}

	return &OIDCService{
		userRepo:        userRepo,
		sessionIssuer:   sessionIssuer,
		stateStore:      newEphemeralStore(redisClient, "oidc:state:"),
		jwtSecret:       jwtSecret,
		stateHMACKey:    stateHMACKey,
		oidcCfg:         oidcCfg,
		forwardCfg:      forwardCfg,
		trustedPrefixes: prefixes,
		httpClient:      client,
	}
}

// SetAuditRecorder attaches an optional AuditRecorder for OIDC and ForwardAuth security events.
func (s *OIDCService) SetAuditRecorder(recorder AuditRecorder) {
	s.audit = recorder
}

// SetPasskeyChecker installs an optional lookup returning whether userID has any registered
// WebAuthn passkeys so OIDC verified-email auto-linking refuses to bypass passkey protection (SEC-06).
func (s *OIDCService) SetPasskeyChecker(fn func(userID uint) (bool, error)) {
	s.hasPasskeys = fn
}

func (s *OIDCService) recordAudit(actorID uint, actorUsername, action, target, ip string, metadata map[string]any) {
	if s.audit != nil {
		s.audit.Record(actorID, actorUsername, action, target, ip, metadata)
	}
}

// IsOIDCEnabled reports whether OIDC SSO is configured.
func (s *OIDCService) IsOIDCEnabled() bool {
	return s.oidcCfg.IssuerURL != "" && s.oidcCfg.ClientID != ""
}

// OIDCDisplayName returns the human-readable SSO button label.
func (s *OIDCService) OIDCDisplayName() string {
	if s.oidcCfg.DisplayName != "" {
		return s.oidcCfg.DisplayName
	}
	return "SSO"
}

// IsForwardAuthEnabled reports whether ForwardAuth is configured and safe to use.
// Strictly fail-closed: requires BOTH a non-empty identity header AND at least one valid trusted CIDR.
func (s *OIDCService) IsForwardAuthEnabled() bool {
	return s.forwardCfg.Header != "" && len(s.trustedPrefixes) > 0
}

// SignStateCookie computes an HMAC-SHA256 signature binding an OIDC state token to the caller's cookie
// using a domain-separated HKDF subkey derived from jwtSecret (SEC-61).
func (s *OIDCService) SignStateCookie(state string) string {
	key := s.stateHMACKey
	if len(key) == 0 {
		if strings.TrimSpace(s.jwtSecret) != "" {
			if derived, err := appcrypto.DeriveSubkeyFromSecret([]byte(s.jwtSecret), appcrypto.PurposeOIDCState); err == nil {
				key = derived
			}
		}
		if len(key) == 0 {
			ephemeral := make([]byte, 32)
			_, _ = rand.Read(ephemeral)
			key = ephemeral
		}
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("oidc-state-v1:" + state))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyStateCookie validates an OIDC state cookie signature in constant time.
func (s *OIDCService) VerifyStateCookie(state, sig string) bool {
	if state == "" || sig == "" {
		return false
	}
	expected := s.SignStateCookie(state)
	return hmac.Equal([]byte(expected), []byte(sig))
}

// BeginOIDCLogin generates PKCE (S256), cryptographic state and nonce, persists them in the
// single-use TTL store, and returns the IdP authorization URL and state value.
func (s *OIDCService) BeginOIDCLogin(ctx context.Context, fallbackRedirectURL string) (authURL string, state string, err error) {
	return s.BeginOIDCLoginWithOptions(ctx, fallbackRedirectURL, OIDCLoginOptions{})
}

// BeginOIDCLoginWithOptions generates PKCE (S256), cryptographic state and nonce, persists them in
// the single-use TTL store, and returns the IdP authorization URL and state value. When opts.StepUp
// is true, passes prompt=login & max_age=0 and records require_fresh_auth=true in the state record.
func (s *OIDCService) BeginOIDCLoginWithOptions(
	ctx context.Context,
	fallbackRedirectURL string,
	opts OIDCLoginOptions,
) (authURL string, state string, err error) {
	if !s.IsOIDCEnabled() {
		return "", "", ErrOIDCDisabled
	}

	doc, err := s.getDiscovery(ctx)
	if err != nil {
		return "", "", fmt.Errorf("failed to load OIDC discovery metadata: %w", err)
	}

	parsedAuthURL, err := validateOIDCEndpointURL(doc.AuthorizationEndpoint, s.oidcCfg.AllowInsecureHTTP)
	if err != nil {
		return "", "", fmt.Errorf("invalid OIDC authorization_endpoint: %w", err)
	}

	redirectURL := s.oidcCfg.RedirectURL
	if redirectURL == "" {
		redirectURL = strings.TrimSpace(fallbackRedirectURL)
	}
	if redirectURL == "" {
		return "", "", fmt.Errorf("%w: redirect URL is required", ErrInvalidInput)
	}

	state, err = generateRandomBase64URL(32)
	if err != nil {
		return "", "", err
	}
	nonce, err := generateRandomBase64URL(32)
	if err != nil {
		return "", "", err
	}
	codeVerifier, err := generateRandomBase64URL(48)
	if err != nil {
		return "", "", err
	}

	challengeSum := sha256.Sum256([]byte(codeVerifier))
	codeChallenge := base64.RawURLEncoding.EncodeToString(challengeSum[:])

	rec := oidcStateRecord{
		Nonce:            nonce,
		CodeVerifier:     codeVerifier,
		RedirectURL:      redirectURL,
		RequireFreshAuth: opts.StepUp,
		ReturnTo:         SanitizeOIDCReturnTo(opts.ReturnTo),
	}
	encodedRec, err := json.Marshal(rec)
	if err != nil {
		return "", "", fmt.Errorf("failed to encode OIDC state: %w", err)
	}
	if err := s.stateStore.Set(ctx, state, encodedRec, oidcStateTTL); err != nil {
		return "", "", fmt.Errorf("failed to persist OIDC state: %w", err)
	}

	scopes := s.oidcCfg.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email"}
	}

	q := parsedAuthURL.Query()
	q.Set("response_type", "code")
	q.Set("client_id", s.oidcCfg.ClientID)
	q.Set("redirect_uri", redirectURL)
	q.Set("scope", strings.Join(scopes, " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", codeChallenge)
	q.Set("code_challenge_method", "S256")
	if opts.StepUp {
		q.Set("prompt", "login")
		q.Set("max_age", "0")
	}
	parsedAuthURL.RawQuery = q.Encode()

	return parsedAuthURL.String(), state, nil
}

// resolveOIDCStepUpTime determines whether an OIDC callback proved fresh interactive
// authentication eligible to stamp Session.StepUpVerifiedAt.
// Strictly fail-closed:
//   - The ID token MUST include a non-zero auth_time claim (per OIDC Core 1.0 §3.1.2.1,
//     compliant IdPs MUST return auth_time whenever max_age=0 is requested). Omitting
//     auth_time ALWAYS returns nil — even when step_up=1 (prompt=login & max_age=0) was
//     requested — so non-compliant IdPs that ignore max_age/prompt=login can never mint
//     step-up privileges silently.
//   - auth_time MUST be within stepUpFreshSessionWindow (10m) and not blatantly
//     future-dated (>30s skew).
func resolveOIDCStepUpTime(authTimeClaim *jwt.NumericDate, _ bool, now time.Time) *time.Time {
	if authTimeClaim == nil || authTimeClaim.Time.IsZero() {
		return nil
	}
	authTime := authTimeClaim.Time.UTC()
	if authTime.After(now.Add(stepUpClockSkewTolerance)) {
		return nil
	}
	if now.Sub(authTime) > stepUpFreshSessionWindow {
		return nil
	}
	if authTime.After(now) {
		authTime = now.UTC()
	}
	return &authTime
}

// CompleteOIDCCallback consumes the single-use OIDC state, exchanges the authorization code
// with PKCE verification, cryptographically verifies the ID token against the IdP's JWKS,
// resolves or provisions the user, and issues a standard session via SessionIssuer.
func (s *OIDCService) CompleteOIDCCallback(
	ctx context.Context,
	state string,
	code string,
	userAgent string,
	ipAddress string,
) (*models.AuthResponse, string, error) {
	authResp, token, _, err := s.CompleteOIDCCallbackWithReturnTo(ctx, state, code, userAgent, ipAddress)
	return authResp, token, err
}

// CompleteOIDCCallbackWithReturnTo performs the complete OIDC callback verification and
// also returns the sanitized in-app ReturnTo path stored in the single-use OIDC state record.
func (s *OIDCService) CompleteOIDCCallbackWithReturnTo(
	ctx context.Context,
	state string,
	code string,
	userAgent string,
	ipAddress string,
) (*models.AuthResponse, string, string, error) {
	if !s.IsOIDCEnabled() {
		return nil, "", "/", ErrOIDCDisabled
	}
	if s.sessionIssuer == nil {
		return nil, "", "/", errors.New("oidc service: session issuer is not configured")
	}

	state = strings.TrimSpace(state)
	code = strings.TrimSpace(code)
	if state == "" || code == "" {
		return nil, "", "/", ErrOIDCInvalidState
	}

	rawRec, found, err := s.stateStore.Take(ctx, state)
	if err != nil {
		return nil, "", "/", fmt.Errorf("failed to load OIDC state: %w", err)
	}
	if !found {
		return nil, "", "/", ErrOIDCInvalidState
	}

	var rec oidcStateRecord
	if err := json.Unmarshal(rawRec, &rec); err != nil {
		return nil, "", "/", ErrOIDCInvalidState
	}

	doc, err := s.getDiscovery(ctx)
	if err != nil {
		return nil, "", "/", fmt.Errorf("failed to load OIDC discovery metadata: %w", err)
	}

	tokenResp, err := s.exchangeCode(ctx, doc.TokenEndpoint, code, rec.CodeVerifier, rec.RedirectURL)
	if err != nil {
		return nil, "", "/", err
	}
	if strings.TrimSpace(tokenResp.IDToken) == "" {
		return nil, "", "/", fmt.Errorf("%w: token endpoint response missing id_token", ErrOIDCInvalidIDToken)
	}

	claims, err := s.verifyIDToken(ctx, doc, tokenResp.IDToken, rec.Nonce)
	if err != nil {
		return nil, "", "/", err
	}

	email := strings.ToLower(strings.TrimSpace(claims.Email))
	emailVerified := claims.EmailVerified
	preferredUsername := strings.TrimSpace(claims.PreferredUsername)
	displayName := strings.TrimSpace(claims.Name)

	// Optional fallback to userinfo_endpoint when the IdP omits profile/email claims from id_token.
	if email == "" && doc.UserinfoEndpoint != "" && strings.TrimSpace(tokenResp.AccessToken) != "" {
		if ui, uiErr := s.fetchUserinfo(ctx, doc.UserinfoEndpoint, tokenResp.AccessToken); uiErr == nil && ui != nil {
			if ui.Sub != "" && ui.Sub == claims.Subject {
				if ui.Email != "" {
					email = strings.ToLower(strings.TrimSpace(ui.Email))
					emailVerified = ui.EmailVerified
				}
				if preferredUsername == "" {
					preferredUsername = strings.TrimSpace(ui.PreferredUsername)
				}
				if displayName == "" {
					displayName = strings.TrimSpace(ui.Name)
				}
			}
		}
	}

	canonicalIssuer := normalizeIssuer(doc.Issuer)
	user, err := s.resolveOrProvisionOIDCUser(canonicalIssuer, claims.Subject, email, emailVerified, preferredUsername, displayName)
	if err != nil {
		return nil, "", "/", err
	}
	if !user.IsActive {
		return nil, "", "/", ErrAccountDeactivated
	}

	stepUpVerifiedAt := resolveOIDCStepUpTime(claims.AuthTime, rec.RequireFreshAuth, time.Now().UTC())

	var (
		authResp *models.AuthResponse
		token    string
	)
	if stepUpIssuer, ok := s.sessionIssuer.(StepUpSessionIssuer); ok {
		authResp, token, err = stepUpIssuer.IssueSessionForUserWithStepUp(user, userAgent, ipAddress, stepUpVerifiedAt)
	} else {
		authResp, token, err = s.sessionIssuer.IssueSessionForUser(user, userAgent, ipAddress)
	}
	if err != nil {
		return nil, "", "/", fmt.Errorf("failed to issue OIDC session: %w", err)
	}
	resolvedToken := ResolveIssuedToken(authResp, token)
	if authResp == nil {
		authResp = &models.AuthResponse{
			Token: resolvedToken,
			User:  user.ToResponse(),
		}
	} else if authResp.Token == "" {
		authResp.Token = resolvedToken
	}

	s.recordAudit(user.ID, user.Username, "auth.oidc.login", canonicalIssuer, ipAddress, map[string]any{
		"issuer":          canonicalIssuer,
		"subject":         claims.Subject,
		"step_up_stamped": stepUpVerifiedAt != nil,
	})

	return authResp, resolvedToken, SanitizeOIDCReturnTo(rec.ReturnTo), nil
}

// IsTrustedForwardProxy verifies whether the direct TCP peer remoteAddr (NOT X-Forwarded-For)
// belongs to one of the configured TrustedCIDRs.
func (s *OIDCService) IsTrustedForwardProxy(remoteAddr string) bool {
	if !s.IsForwardAuthEnabled() {
		return false
	}
	addr, ok := parsePeerIP(remoteAddr)
	if !ok {
		return false
	}
	for _, prefix := range s.trustedPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// LoginWithForwardAuth authenticates a user from a trusted reverse proxy identity header.
// Strictly fail-closed: verifies RemoteAddr directly against TrustedCIDRs before trusting
// any proxy header.
func (s *OIDCService) LoginWithForwardAuth(
	ctx context.Context,
	remoteAddr string,
	headers http.Header,
	userAgent string,
	clientIP string,
) (*models.AuthResponse, string, error) {
	if !s.IsForwardAuthEnabled() {
		return nil, "", ErrForwardAuthDisabled
	}
	if s.sessionIssuer == nil {
		return nil, "", errors.New("oidc service: session issuer is not configured")
	}

	if !s.IsTrustedForwardProxy(remoteAddr) {
		s.recordAudit(0, "", "auth.forward_auth.rejected", remoteAddr, remoteAddr, map[string]any{
			"reason": "untrusted_peer_ip",
		})
		return nil, "", ErrForwardAuthUntrustedProxy
	}

	idValues := headers.Values(s.forwardCfg.Header)
	if len(idValues) > 1 {
		s.recordAudit(0, "", "auth.forward_auth.rejected", s.forwardCfg.Header, remoteAddr, map[string]any{
			"reason": "duplicate_identity_header",
		})
		return nil, "", ErrForwardAuthUntrustedProxy
	}
	rawIdentity := strings.TrimSpace(headers.Get(s.forwardCfg.Header))
	if rawIdentity == "" {
		return nil, "", ErrForwardAuthMissingUser
	}

	var headerEmail string
	if s.forwardCfg.EmailHeader != "" {
		if len(headers.Values(s.forwardCfg.EmailHeader)) > 1 {
			s.recordAudit(0, "", "auth.forward_auth.rejected", s.forwardCfg.EmailHeader, remoteAddr, map[string]any{
				"reason": "duplicate_email_header",
			})
			return nil, "", ErrForwardAuthUntrustedProxy
		}
		headerEmail = strings.ToLower(strings.TrimSpace(headers.Get(s.forwardCfg.EmailHeader)))
	}

	user, err := s.resolveOrProvisionForwardUser(rawIdentity, headerEmail)
	if err != nil {
		return nil, "", err
	}
	if !user.IsActive {
		return nil, "", ErrAccountDeactivated
	}

	auditIP := strings.TrimSpace(clientIP)
	if auditIP == "" {
		auditIP = remoteAddr
	}

	var (
		authResp         *models.AuthResponse
		token            string
		stepUpVerifiedAt *time.Time
	)
	if stepUpIssuer, ok := s.sessionIssuer.(StepUpSessionIssuer); ok {
		// ForwardAuth proxies cannot enforce interactive prompt=login or emit auth_time.
		// Strictly restrict StepUpVerifiedAt stamping to the initial 10-minute account
		// onboarding window when NO other active session exists and NO session was revoked
		// recently. Once the account is older than stepUpFreshSessionWindow (or has any
		// active/recent session), bare Remote-User ForwardAuth ALWAYS leaves
		// StepUpVerifiedAt = nil so logout + wait 10m01s + /forward-login, natural 24h
		// expiry, or non-Redis restarts can NEVER silently refresh step-up privileges.
		now := time.Now().UTC()
		inOnboardingWindow := !user.CreatedAt.IsZero() &&
			!user.CreatedAt.After(now.Add(stepUpClockSkewTolerance)) &&
			now.Sub(user.CreatedAt) <= stepUpFreshSessionWindow
		if inOnboardingWindow {
			hasActiveOrRecent, checkErr := stepUpIssuer.HasActiveOrRecentSessionForUser(ctx, user.ID, stepUpFreshSessionWindow)
			if checkErr == nil && !hasActiveOrRecent {
				stepUpVerifiedAt = &now
			}
		}
		authResp, token, err = stepUpIssuer.IssueSessionForUserWithStepUp(user, userAgent, auditIP, stepUpVerifiedAt)
	} else {
		authResp, token, err = s.sessionIssuer.IssueSessionForUser(user, userAgent, auditIP)
	}
	if err != nil {
		return nil, "", fmt.Errorf("failed to issue forward-auth session: %w", err)
	}
	resolvedToken := ResolveIssuedToken(authResp, token)
	if authResp == nil {
		authResp = &models.AuthResponse{
			Token: resolvedToken,
			User:  user.ToResponse(),
		}
	} else if authResp.Token == "" {
		authResp.Token = resolvedToken
	}

	s.recordAudit(user.ID, user.Username, "auth.forward_auth.login", s.forwardCfg.Header, auditIP, map[string]any{
		"peer_addr":       remoteAddr,
		"header":          s.forwardCfg.Header,
		"step_up_stamped": stepUpVerifiedAt != nil,
	})

	return authResp, resolvedToken, nil
}

func (s *OIDCService) getDiscovery(ctx context.Context) (*oidcDiscoveryDoc, error) {
	now := time.Now()
	s.cacheMu.RLock()
	if s.discoveryDoc != nil && now.Before(s.discoveryExpiry) {
		doc := *s.discoveryDoc
		s.cacheMu.RUnlock()
		return &doc, nil
	}
	s.cacheMu.RUnlock()

	if _, err := validateOIDCEndpointURL(s.oidcCfg.IssuerURL, s.oidcCfg.AllowInsecureHTTP); err != nil {
		return nil, fmt.Errorf("invalid OIDC issuer URL: %w", err)
	}

	wellKnownURL := strings.TrimRight(s.oidcCfg.IssuerURL, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wellKnownURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("discovery endpoint returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, oidcMaxDiscoveryBytes))
	if err != nil {
		return nil, err
	}

	var doc oidcDiscoveryDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("invalid discovery JSON: %w", err)
	}
	if doc.Issuer == "" {
		doc.Issuer = s.oidcCfg.IssuerURL
	}
	if normalizeIssuer(doc.Issuer) != normalizeIssuer(s.oidcCfg.IssuerURL) {
		return nil, fmt.Errorf("OIDC discovery issuer mismatch: got %q, expected %q", doc.Issuer, s.oidcCfg.IssuerURL)
	}
	if doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" || doc.JWKSURI == "" {
		return nil, errors.New("OIDC discovery document missing required endpoints")
	}
	if _, err := validateOIDCEndpointURL(doc.AuthorizationEndpoint, s.oidcCfg.AllowInsecureHTTP); err != nil {
		return nil, fmt.Errorf("invalid OIDC authorization_endpoint: %w", err)
	}
	if _, err := validateOIDCEndpointURL(doc.TokenEndpoint, s.oidcCfg.AllowInsecureHTTP); err != nil {
		return nil, fmt.Errorf("invalid OIDC token_endpoint: %w", err)
	}
	if _, err := validateOIDCEndpointURL(doc.JWKSURI, s.oidcCfg.AllowInsecureHTTP); err != nil {
		return nil, fmt.Errorf("invalid OIDC jwks_uri: %w", err)
	}
	if strings.TrimSpace(doc.UserinfoEndpoint) != "" {
		if _, err := validateOIDCEndpointURL(doc.UserinfoEndpoint, s.oidcCfg.AllowInsecureHTTP); err != nil {
			return nil, fmt.Errorf("invalid OIDC userinfo_endpoint: %w", err)
		}
	}

	s.cacheMu.Lock()
	docCopy := doc
	s.discoveryDoc = &docCopy
	s.discoveryExpiry = now.Add(oidcDiscoveryCacheTTL)
	s.cacheMu.Unlock()

	return &doc, nil
}

func (s *OIDCService) getJWKS(ctx context.Context, jwksURI string, forceRefresh bool) ([]parsedJWK, error) {
	if _, err := validateOIDCEndpointURL(jwksURI, s.oidcCfg.AllowInsecureHTTP); err != nil {
		return nil, fmt.Errorf("invalid OIDC jwks_uri: %w", err)
	}

	now := time.Now()
	s.cacheMu.RLock()
	if s.jwksURI == jwksURI && len(s.jwks) > 0 && now.Before(s.jwksExpiry) {
		if !forceRefresh || now.Sub(s.jwksLastRefresh) < oidcJWKSMinRefreshWait {
			out := make([]parsedJWK, len(s.jwks))
			copy(out, s.jwks)
			s.cacheMu.RUnlock()
			return out, nil
		}
	}
	s.cacheMu.RUnlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWKS endpoint returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, oidcMaxJWKSBytes))
	if err != nil {
		return nil, err
	}

	var doc jwkDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("invalid JWKS JSON: %w", err)
	}

	parsed := make([]parsedJWK, 0, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		pub, parseErr := parseJWKPublicKey(k)
		if parseErr != nil {
			continue
		}
		parsed = append(parsed, parsedJWK{
			Kid: k.Kid,
			Kty: k.Kty,
			Alg: k.Alg,
			Crv: k.Crv,
			Key: pub,
		})
	}
	if len(parsed) == 0 {
		return nil, errors.New("JWKS contained no usable RS256/ES256 signing keys")
	}

	s.cacheMu.Lock()
	s.jwks = parsed
	s.jwksURI = jwksURI
	s.jwksExpiry = now.Add(oidcJWKSCacheTTL)
	s.jwksLastRefresh = now
	out := make([]parsedJWK, len(parsed))
	copy(out, parsed)
	s.cacheMu.Unlock()

	return out, nil
}

func parseJWKPublicKey(k jwkKey) (any, error) {
	switch k.Kty {
	case "RSA":
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil || len(nBytes) < 256 {
			return nil, errors.New("invalid RSA modulus: minimum 2048 bits required")
		}
		n := new(big.Int).SetBytes(nBytes)
		if n.BitLen() < 2048 {
			return nil, errors.New("invalid RSA modulus: minimum 2048 bits required")
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil || len(eBytes) == 0 || len(eBytes) > 8 {
			return nil, errors.New("invalid RSA exponent")
		}
		var e uint64
		for _, b := range eBytes {
			e = (e << 8) | uint64(b)
		}
		if e < 3 || e%2 == 0 || e > uint64(^uint(0)>>1) {
			return nil, errors.New("invalid RSA public exponent value")
		}
		return &rsa.PublicKey{
			N: n,
			E: int(e),
		}, nil

	case "EC":
		var (
			curve     elliptic.Curve
			ecdhCurve ecdh.Curve
			coordLen  int
		)
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
			ecdhCurve = ecdh.P256()
			coordLen = 32
		case "P-384":
			curve = elliptic.P384()
			ecdhCurve = ecdh.P384()
			coordLen = 48
		case "P-521":
			curve = elliptic.P521()
			ecdhCurve = ecdh.P521()
			coordLen = 66
		default:
			return nil, fmt.Errorf("unsupported EC curve %q", k.Crv)
		}

		xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(xBytes) == 0 || len(xBytes) > coordLen {
			return nil, errors.New("invalid EC X coordinate")
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil || len(yBytes) == 0 || len(yBytes) > coordLen {
			return nil, errors.New("invalid EC Y coordinate")
		}

		// Validate the uncompressed SEC1 point is on the curve using crypto/ecdh.
		uncompressed := make([]byte, 1+2*coordLen)
		uncompressed[0] = 0x04
		copy(uncompressed[1+(coordLen-len(xBytes)):1+coordLen], xBytes)
		copy(uncompressed[1+coordLen+(coordLen-len(yBytes)):], yBytes)
		if _, err := ecdhCurve.NewPublicKey(uncompressed); err != nil {
			return nil, fmt.Errorf("EC point not on curve: %w", err)
		}

		return &ecdsa.PublicKey{
			Curve: curve,
			X:     new(big.Int).SetBytes(xBytes),
			Y:     new(big.Int).SetBytes(yBytes),
		}, nil

	default:
		return nil, fmt.Errorf("unsupported JWK key type %q", k.Kty)
	}
}

func (s *OIDCService) exchangeCode(
	ctx context.Context,
	tokenEndpoint string,
	code string,
	codeVerifier string,
	redirectURL string,
) (*oidcTokenResponse, error) {
	if _, err := validateOIDCEndpointURL(tokenEndpoint, s.oidcCfg.AllowInsecureHTTP); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOIDCExchangeFailed, err)
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURL)
	form.Set("client_id", s.oidcCfg.ClientID)
	form.Set("code_verifier", codeVerifier)
	if s.oidcCfg.ClientSecret != "" {
		form.Set("client_secret", s.oidcCfg.ClientSecret)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOIDCExchangeFailed, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOIDCExchangeFailed, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, oidcMaxTokenRespBytes))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOIDCExchangeFailed, err)
	}

	var tokenResp oidcTokenResponse
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return nil, fmt.Errorf("%w: invalid token endpoint JSON (status %d)", ErrOIDCExchangeFailed, resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || tokenResp.Error != "" {
		return nil, fmt.Errorf("%w: status=%d error=%s", ErrOIDCExchangeFailed, resp.StatusCode, tokenResp.Error)
	}
	return &tokenResp, nil
}

func (s *OIDCService) verifyIDToken(
	ctx context.Context,
	doc *oidcDiscoveryDoc,
	rawIDToken string,
	expectedNonce string,
) (*oidcIDTokenClaims, error) {
	validAlgs := []string{
		jwt.SigningMethodRS256.Alg(),
		jwt.SigningMethodRS384.Alg(),
		jwt.SigningMethodRS512.Alg(),
		jwt.SigningMethodES256.Alg(),
		jwt.SigningMethodES384.Alg(),
		jwt.SigningMethodES512.Alg(),
	}

	parseWithKeys := func(keys []parsedJWK) (*oidcIDTokenClaims, bool, error) {
		claims := &oidcIDTokenClaims{}
		keyNotFound := false
		tok, err := jwt.ParseWithClaims(
			rawIDToken,
			claims,
			func(token *jwt.Token) (any, error) {
				alg := token.Method.Alg()
				kid, _ := token.Header["kid"].(string)
				k, ok := selectJWK(keys, kid, alg)
				if !ok {
					keyNotFound = true
					return nil, errors.New("matching JWK not found")
				}
				return k, nil
			},
			jwt.WithValidMethods(validAlgs),
			jwt.WithExpirationRequired(),
			jwt.WithLeeway(30*time.Second),
		)
		if err != nil || !tok.Valid {
			return nil, keyNotFound, err
		}
		return claims, false, nil
	}

	keys, err := s.getJWKS(ctx, doc.JWKSURI, false)
	if err != nil {
		return nil, fmt.Errorf("%w: failed to fetch JWKS: %v", ErrOIDCInvalidIDToken, err)
	}

	claims, keyNotFound, err := parseWithKeys(keys)
	if err != nil && keyNotFound {
		// Retry once after forcing a JWKS refresh to handle IdP key rotation.
		if refreshed, refErr := s.getJWKS(ctx, doc.JWKSURI, true); refErr == nil {
			claims, _, err = parseWithKeys(refreshed)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOIDCInvalidIDToken, err)
	}

	// Verify iss matches discovery issuer.
	if normalizeIssuer(claims.Issuer) != normalizeIssuer(doc.Issuer) {
		return nil, fmt.Errorf("%w: issuer mismatch", ErrOIDCInvalidIDToken)
	}

	// Verify aud contains ClientID (and azp matches ClientID when multiple audiences exist).
	audMatched := false
	for _, aud := range claims.Audience {
		if aud == s.oidcCfg.ClientID {
			audMatched = true
			break
		}
	}
	if !audMatched {
		return nil, fmt.Errorf("%w: audience mismatch", ErrOIDCInvalidIDToken)
	}
	if len(claims.Audience) > 1 && claims.AuthorizedParty != s.oidcCfg.ClientID {
		return nil, fmt.Errorf("%w: authorized party mismatch", ErrOIDCInvalidIDToken)
	}
	if claims.AuthorizedParty != "" && claims.AuthorizedParty != s.oidcCfg.ClientID {
		return nil, fmt.Errorf("%w: authorized party mismatch", ErrOIDCInvalidIDToken)
	}

	// Verify nonce in constant time.
	if expectedNonce == "" || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(expectedNonce)) != 1 {
		return nil, fmt.Errorf("%w: nonce mismatch", ErrOIDCInvalidIDToken)
	}

	if strings.TrimSpace(claims.Subject) == "" {
		return nil, fmt.Errorf("%w: missing subject claim", ErrOIDCInvalidIDToken)
	}

	return claims, nil
}

func ecCurveMatchesAlg(key any, crv, alg string) bool {
	var (
		wantCurve elliptic.Curve
		wantCrv   string
	)
	switch alg {
	case jwt.SigningMethodES256.Alg():
		wantCurve = elliptic.P256()
		wantCrv = "P-256"
	case jwt.SigningMethodES384.Alg():
		wantCurve = elliptic.P384()
		wantCrv = "P-384"
	case jwt.SigningMethodES512.Alg():
		wantCurve = elliptic.P521()
		wantCrv = "P-521"
	default:
		return false
	}
	if ecPub, ok := key.(*ecdsa.PublicKey); ok && ecPub != nil && ecPub.Curve != nil {
		if ecPub.Curve != wantCurve {
			return false
		}
		return crv == "" || crv == wantCrv
	}
	return crv == wantCrv
}

func selectJWK(keys []parsedJWK, kid, alg string) (any, bool) {
	wantKty := ""
	switch alg {
	case jwt.SigningMethodRS256.Alg(), jwt.SigningMethodRS384.Alg(), jwt.SigningMethodRS512.Alg():
		wantKty = "RSA"
	case jwt.SigningMethodES256.Alg(), jwt.SigningMethodES384.Alg(), jwt.SigningMethodES512.Alg():
		wantKty = "EC"
	default:
		return nil, false
	}

	matchesKey := func(k parsedJWK) bool {
		if k.Kty != wantKty {
			return false
		}
		if k.Alg != "" && k.Alg != alg {
			return false
		}
		if wantKty == "EC" && !ecCurveMatchesAlg(k.Key, k.Crv, alg) {
			return false
		}
		return true
	}

	if kid != "" {
		for _, k := range keys {
			if k.Kid == kid && matchesKey(k) {
				return k.Key, true
			}
		}
		return nil, false
	}

	// When token omits kid, accept only if there is an unambiguous matching key.
	var matched any
	matches := 0
	for _, k := range keys {
		if matchesKey(k) {
			matched = k.Key
			matches++
		}
	}
	if matches == 1 {
		return matched, true
	}
	return nil, false
}

func (s *OIDCService) fetchUserinfo(ctx context.Context, userinfoURL, accessToken string) (*oidcUserinfoResponse, error) {
	if _, err := validateOIDCEndpointURL(userinfoURL, s.oidcCfg.AllowInsecureHTTP); err != nil {
		return nil, fmt.Errorf("invalid OIDC userinfo_endpoint: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, userinfoURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("userinfo returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, oidcMaxTokenRespBytes))
	if err != nil {
		return nil, err
	}
	var ui oidcUserinfoResponse
	if err := json.Unmarshal(body, &ui); err != nil {
		return nil, err
	}
	return &ui, nil
}

func (s *OIDCService) updateUserColumns(user *models.User, fields map[string]any) error {
	if updater, ok := s.userRepo.(userColumnUpdater); ok {
		return updater.UpdateColumns(user.ID, fields)
	}
	return s.userRepo.Update(user)
}

func (s *OIDCService) createPasswordlessUser(user *models.User) error {
	user.HasLocalPassword = false
	if creator, ok := s.userRepo.(passwordlessUserCreator); ok {
		return creator.CreatePasswordless(user)
	}
	return s.userRepo.Create(user)
}

func (s *OIDCService) resolveOrProvisionOIDCUser(
	issuer string,
	subject string,
	email string,
	emailVerified bool,
	preferredUsername string,
	displayName string,
) (*models.User, error) {
	// 1. Primary lookup by immutable (oidc_issuer, oidc_subject) pair.
	existing, err := s.userRepo.FindByOIDC(issuer, subject)
	if err != nil {
		return nil, fmt.Errorf("failed to lookup OIDC user: %w", err)
	}
	if existing != nil {
		return existing, nil
	}

	// 2. Link an existing local account ONLY when explicitly opted in via OIDC_AUTO_LINK_BY_EMAIL=true,
	// email is verified by the IdP, the local account is active, and it is NOT protected by TOTP 2FA,
	// passkeys, or admin privileges (P1-5 / SEC-06).
	if email != "" && emailVerified {
		byEmail, err := s.userRepo.FindByEmail(email)
		if err != nil {
			return nil, fmt.Errorf("failed to lookup user by email: %w", err)
		}
		if byEmail != nil {
			// Check account status BEFORE any policy check or mutation so disabled accounts are never modified.
			if !byEmail.IsActive {
				return nil, ErrAccountDeactivated
			}
			if !s.oidcCfg.AutoLinkByEmail {
				return nil, ErrOIDCIdentityConflict
			}
			if byEmail.TOTPEnabled || byEmail.Role == models.RoleAdmin {
				return nil, ErrOIDCIdentityConflict
			}
			if s.hasPasskeys != nil {
				hasPK, pkErr := s.hasPasskeys(byEmail.ID)
				if pkErr != nil {
					return nil, fmt.Errorf("failed to check user passkeys: %w", pkErr)
				}
				if hasPK {
					return nil, ErrOIDCIdentityConflict
				}
			}
			if byEmail.OIDCSubject != "" && (byEmail.OIDCIssuer != issuer || byEmail.OIDCSubject != subject) {
				return nil, ErrOIDCIdentityConflict
			}
			byEmail.OIDCIssuer = issuer
			byEmail.OIDCSubject = subject
			if err := s.updateUserColumns(byEmail, map[string]any{
				"oidc_issuer":  issuer,
				"oidc_subject": subject,
			}); err != nil {
				return nil, fmt.Errorf("failed to link OIDC identity: %w", err)
			}
			return byEmail, nil
		}
	}

	// 3. Auto-provision if enabled.
	if !s.oidcCfg.AutoRegister {
		return nil, ErrOIDCRegistrationDisabled
	}

	username, err := s.allocateUniqueUsername(preferredUsername, displayName, email)
	if err != nil {
		return nil, err
	}

	userEmail := email
	if userEmail == "" {
		userEmail = username + "@oidc.local"
	} else {
		// If unverified email collides with an existing local user, refuse to link or overwrite.
		if dup, findErr := s.userRepo.FindByEmail(userEmail); findErr == nil && dup != nil {
			return nil, ErrOIDCIdentityConflict
		}
	}

	passwordHash, err := generateUnguessablePasswordHash()
	if err != nil {
		return nil, err
	}

	// P1-6: OIDC auto-provisioning always creates RoleUser only; initial admin
	// bootstrap happens exclusively via /api/setup/init (CreateFirstAdminIfEmpty).
	newUser := &models.User{
		Username:         username,
		Email:            userEmail,
		Password:         passwordHash,
		HasLocalPassword: false,
		Role:             models.RoleUser,
		IsActive:         true,
		StorageLimit:     0,
		OIDCIssuer:       issuer,
		OIDCSubject:      subject,
	}
	if err := s.createPasswordlessUser(newUser); err != nil {
		return nil, fmt.Errorf("failed to provision OIDC user: %w", err)
	}
	return newUser, nil
}

func (s *OIDCService) resolveOrProvisionForwardUser(rawIdentity, headerEmail string) (*models.User, error) {
	var (
		user *models.User
		err  error
	)

	// When the primary identity header carries an email address (common with Cloudflare Access,
	// Authentik, and Authelia), look up strictly by email FIRST and NEVER fall back to FindByUsername,
	// preventing account takeover via a squatted "victim@corp.com" username.
	if strings.Contains(rawIdentity, "@") {
		user, err = s.userRepo.FindByEmail(strings.ToLower(rawIdentity))
		if err != nil {
			return nil, fmt.Errorf("failed to lookup forward-auth user by email: %w", err)
		}
		if user != nil {
			if headerEmail != "" && !strings.EqualFold(user.Email, headerEmail) {
				return nil, ErrOIDCIdentityConflict
			}
			return user, nil
		}
	} else {
		user, err = s.findUsernameConflict(rawIdentity)
		if err != nil {
			return nil, fmt.Errorf("failed to lookup forward-auth user: %w", err)
		}
		if user != nil {
			// When the trusted proxy also supplies an email header, verify it agrees with
			// the matched account's email so a squatted non-email username cannot hijack
			// another user authenticated under a separate email by the IdP.
			if headerEmail != "" && !strings.EqualFold(user.Email, headerEmail) {
				return nil, ErrOIDCIdentityConflict
			}
			return user, nil
		}
	}

	if headerEmail != "" {
		user, err = s.userRepo.FindByEmail(headerEmail)
		if err != nil {
			return nil, fmt.Errorf("failed to lookup forward-auth user by email header: %w", err)
		}
		if user != nil {
			// SEC-33: Never allow TRUSTED_PROXY_EMAIL_HEADER fallback onto an admin account
			// or an account whose username/email does not match the primary identity header.
			if user.Role == models.RoleAdmin {
				return nil, ErrOIDCIdentityConflict
			}
			if !strings.EqualFold(user.Username, rawIdentity) && !strings.EqualFold(user.Email, rawIdentity) {
				return nil, ErrOIDCIdentityConflict
			}
			return user, nil
		}
	}

	if !s.forwardCfg.AutoRegister {
		return nil, ErrForwardAuthUserNotFound
	}

	email := headerEmail
	if email == "" && strings.Contains(rawIdentity, "@") {
		email = strings.ToLower(rawIdentity)
	}

	username, err := s.allocateUniqueUsername(rawIdentity, "", email)
	if err != nil {
		return nil, err
	}
	if email == "" {
		email = username + "@forwardauth.local"
	}

	passwordHash, err := generateUnguessablePasswordHash()
	if err != nil {
		return nil, err
	}

	// P1-6: ForwardAuth auto-provisioning always creates RoleUser only.
	newUser := &models.User{
		Username:         username,
		Email:            email,
		Password:         passwordHash,
		HasLocalPassword: false,
		Role:             models.RoleUser,
		IsActive:         true,
		StorageLimit:     0,
	}
	if err := s.createPasswordlessUser(newUser); err != nil {
		return nil, fmt.Errorf("failed to provision forward-auth user: %w", err)
	}
	return newUser, nil
}

func (s *OIDCService) findUsernameConflict(candidate string) (*models.User, error) {
	if ciFinder, ok := s.userRepo.(caseInsensitiveUsernameFinder); ok {
		return ciFinder.FindByUsernameInsensitive(candidate)
	}
	return s.userRepo.FindByUsername(candidate)
}

func (s *OIDCService) allocateUniqueUsername(candidates ...string) (string, error) {
	base := ""
	for _, cand := range candidates {
		cleaned := sanitizeUsernameCandidate(cand)
		if len(cleaned) >= utils.UsernameMinLength {
			base = cleaned
			break
		}
	}
	if base == "" {
		base = "user"
	}
	if len(base) > 40 {
		base = strings.TrimRight(base[:40], "._-")
		if _, err := utils.ValidateUsername(base); err != nil {
			base = "user"
		}
	}

	if _, err := utils.ValidateUsername(base); err == nil {
		if existing, err := s.findUsernameConflict(base); err != nil {
			return "", fmt.Errorf("failed to check username availability: %w", err)
		} else if existing == nil {
			return base, nil
		}
	}

	for i := 0; i < 10; i++ {
		suffix, err := generateRandomHex(4)
		if err != nil {
			return "", err
		}
		candidate := base + "_" + suffix
		if len(candidate) > utils.UsernameMaxLength {
			candidate = candidate[:utils.UsernameMaxLength]
		}
		if _, err := utils.ValidateUsername(candidate); err != nil {
			continue
		}
		existing, err := s.findUsernameConflict(candidate)
		if err != nil {
			return "", fmt.Errorf("failed to check username availability: %w", err)
		}
		if existing == nil {
			return candidate, nil
		}
	}
	return "", errors.New("unable to allocate unique username")
}

func sanitizeUsernameCandidate(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexByte(s, '@'); idx > 0 {
		s = s[:idx]
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.':
			if r >= 'A' && r <= 'Z' {
				r += 'a' - 'A'
			}
			b.WriteRune(r)
		case unicode.IsSpace(r):
			b.WriteByte('_')
		}
	}
	cleaned := strings.Trim(b.String(), "._-")
	for strings.Contains(cleaned, "..") {
		cleaned = strings.ReplaceAll(cleaned, "..", ".")
	}
	cleaned = strings.Trim(cleaned, "._-")
	if len(cleaned) > 40 {
		cleaned = strings.TrimRight(cleaned[:40], "._-")
	}
	if _, err := utils.ValidateUsername(cleaned); err != nil {
		return ""
	}
	return cleaned
}

func generateUnguessablePasswordHash() (string, error) {
	rawPass, err := generateRandomBase64URL(48)
	if err != nil {
		return "", err
	}
	hashed, err := appcrypto.HashPassword(rawPass)
	if err != nil {
		return "", fmt.Errorf("failed to hash provisioned password: %w", err)
	}
	return hashed, nil
}

func normalizeIssuer(raw string) string {
	return strings.TrimRight(strings.TrimSpace(raw), "/")
}

func parseTrustedCIDRs(rawCIDRs []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(rawCIDRs))
	for _, raw := range rawCIDRs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if prefix, err := netip.ParsePrefix(trimmed); err == nil {
			addr := prefix.Addr().Unmap()
			bits := prefix.Bits()
			if prefix.Addr().Is4In6() && bits >= 96 {
				bits -= 96
			}
			// SEC-33: Reject catch-all wildcards (0.0.0.0/0, ::/0, ::ffff:0:0/96) that would trust the entire internet.
			if bits <= 0 {
				continue
			}
			if normPrefix, normErr := addr.Prefix(bits); normErr == nil {
				out = append(out, normPrefix.Masked())
				continue
			}
		}
		if addr, err := netip.ParseAddr(trimmed); err == nil {
			unmapped := addr.Unmap()
			out = append(out, netip.PrefixFrom(unmapped, unmapped.BitLen()))
		}
	}
	return out
}

func parsePeerIP(remoteAddr string) (netip.Addr, bool) {
	trimmed := strings.TrimSpace(remoteAddr)
	if trimmed == "" {
		return netip.Addr{}, false
	}
	host := trimmed
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

var oidcBlockedMetadataPrefixes = func() []netip.Prefix {
	raw := []string{
		"169.254.0.0/16",     // AWS / GCP / Azure / ECS link-local metadata (169.254.169.254, 169.254.170.2)
		"100.100.100.200/32", // Alibaba Cloud metadata
		"fd00:ec2::254/128",  // AWS IMDSv2 IPv6
		"fe80::/10",          // IPv6 link-local
		"64:ff9b::/96",       // RFC 6052 Well-Known NAT64 IPv4-embedded IPv6
		"64:ff9b:1::/48",     // RFC 8215 Local-Use NAT64
		"2002::/16",          // RFC 3056 6to4 IPv4-embedded IPv6
		"2001::/32",          // RFC 4380 Teredo IPv4-tunneled IPv6
	}
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
		}
	}
	return out
}()

func isBlockedMetadataIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	unmapped := addr.Unmap()
	if unmapped.IsUnspecified() {
		return true
	}
	for _, prefix := range oidcBlockedMetadataPrefixes {
		if prefix.Contains(unmapped) {
			return true
		}
	}
	return false
}

func isBlockedMetadataHost(host string) bool {
	clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if clean == "" {
		return true
	}
	switch clean {
	case "metadata.google.internal",
		"metadata.goog",
		"metadata.azure.internal",
		"metadata.packet.net",
		"instance-data",
		"instance-data.ec2.internal":
		return true
	}
	if addr, err := netip.ParseAddr(strings.Trim(clean, "[]")); err == nil {
		return isBlockedMetadataIP(addr)
	}
	return false
}

func isOIDCLoopbackHost(host string) bool {
	clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if clean == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(strings.Trim(clean, "[]"))
	if err != nil {
		return false
	}
	return addr.Unmap().IsLoopback()
}

// validateOIDCEndpointURL enforces HTTPS for OIDC issuer and discovered endpoints
// (allowing HTTP only for loopback hosts or explicit dev-mode opt-in), strictly
// rejects non-HTTP(S) schemes (javascript:, data:, file:, etc.), embedded credentials,
// and cloud metadata endpoints while still permitting RFC1918 LAN/Docker IdPs.
func validateOIDCEndpointURL(rawURL string, allowInsecureHTTP bool) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: empty URL", ErrOIDCInvalidEndpoint)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOIDCInvalidEndpoint, err)
	}
	scheme := strings.ToLower(u.Scheme)
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("%w: missing host", ErrOIDCInvalidEndpoint)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: userinfo not allowed in OIDC URL", ErrOIDCInvalidEndpoint)
	}

	switch scheme {
	case "https":
		// Allowed.
	case "http":
		if !allowInsecureHTTP && !isOIDCLoopbackHost(host) {
			return nil, fmt.Errorf("%w: plain HTTP is only allowed for loopback hosts", ErrOIDCInvalidEndpoint)
		}
	default:
		return nil, fmt.Errorf("%w: unsupported scheme %q", ErrOIDCInvalidEndpoint, scheme)
	}

	if isBlockedMetadataHost(host) {
		return nil, fmt.Errorf("%w: host %q is blocked", ErrOIDCInvalidEndpoint, host)
	}

	return u, nil
}

// hardenOIDCHTTPClient clones base (or creates a default 10s client), disables HTTP
// redirect following, and wraps DialContext to block cloud metadata IP addresses
// (preventing SSRF and DNS-rebinding against IMDS while still allowing LAN/Docker IdPs).
func hardenOIDCHTTPClient(base *http.Client) *http.Client {
	var client http.Client
	if base != nil {
		client = *base
	}
	if client.Timeout <= 0 {
		client.Timeout = 10 * time.Second
	}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	var tr *http.Transport
	switch existing := client.Transport.(type) {
	case nil:
		if dt, ok := http.DefaultTransport.(*http.Transport); ok {
			tr = dt.Clone()
		} else {
			tr = &http.Transport{}
		}
	case *http.Transport:
		tr = existing.Clone()
	default:
		// Custom RoundTripper supplied by tests/caller: keep it with redirect guard intact.
		return &client
	}

	baseDial := tr.DialContext
	if baseDial == nil {
		dialer := &net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}
		baseDial = dialer.DialContext
	}

	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid dial address %q", ErrOIDCInvalidEndpoint, address)
		}
		if isBlockedMetadataHost(host) {
			return nil, fmt.Errorf("%w: connection to metadata host %q blocked", ErrOIDCInvalidEndpoint, host)
		}
		if addr, parseErr := netip.ParseAddr(strings.Trim(host, "[]")); parseErr == nil {
			if isBlockedMetadataIP(addr) {
				return nil, fmt.Errorf("%w: connection to metadata IP %q blocked", ErrOIDCInvalidEndpoint, addr.String())
			}
			return baseDial(ctx, network, address)
		}

		ips, lookupErr := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if lookupErr != nil {
			return nil, lookupErr
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses resolved for OIDC host %q", host)
		}
		for _, ip := range ips {
			if isBlockedMetadataIP(ip) {
				return nil, fmt.Errorf("%w: OIDC host %q resolved to blocked metadata IP %s", ErrOIDCInvalidEndpoint, host, ip.String())
			}
		}

		var lastErr error
		for _, ip := range ips {
			conn, dialErr := baseDial(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}

	client.Transport = tr
	return &client
}

