package services

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	appcrypto "github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/google/uuid"
)

const (
	patRandomBytes            = 32
	patRawTokenLen            = len(models.PATRawPrefix) + patRandomBytes*2 // 9 + 64 = 73
	patMaxNameRunes           = 80
	patMaxExpiryDays          = 3650 // 10 years
	patLastUsedUpdateThrottle = 5 * time.Minute
)

var (
	ErrAPITokenNotFound = errors.New("token not found")
)

// APITokenStore defines persistence operations required by TokenService.
type APITokenStore interface {
	Create(token *models.APIToken) error
	FindByHash(tokenHash string) (*models.APIToken, error)
	FindByID(id uuid.UUID) (*models.APIToken, error)
	FindActiveByUserID(userID uint) ([]models.APIToken, error)
	UpdateLastUsed(id uuid.UUID, t time.Time) error
	Revoke(id uuid.UUID) error
}

// TokenUserStore defines user lookup operations required by TokenService.
type TokenUserStore interface {
	FindByID(id uint) (*models.User, error)
}

// Compile-time interface satisfaction checks.
var (
	_ APITokenStore  = (*repositories.APITokenRepository)(nil)
	_ TokenUserStore = (*repositories.UserRepository)(nil)
)

// TokenClaims holds the validated identity and granted scopes for a Personal Access Token.
type TokenClaims struct {
	TokenID  uuid.UUID
	UserID   uint
	Username string
	Email    string
	Role     string
	Scopes   []string
}

// HasScope reports whether this token satisfies the requested permission scope.
// Write scopes imply their corresponding read scopes:
//   - files:write implies files:read
//   - dav:write implies dav:read
func (tc *TokenClaims) HasScope(scope string) bool {
	if tc == nil {
		return false
	}
	return models.ScopesSatisfy(tc.Scopes, scope)
}

type TokenService struct {
	tokenRepo APITokenStore
	userRepo  TokenUserStore
	patPepper []byte
	nowFunc   func() time.Time
	audit     AuditRecorder

	pepperMu        sync.RWMutex
	fallbackPeppers [][]byte
}

// SetAuditRecorder attaches an optional AuditRecorder for API token lifecycle events.
func (s *TokenService) SetAuditRecorder(recorder AuditRecorder) {
	s.audit = recorder
}

func (s *TokenService) recordAudit(ctx context.Context, actorID uint, action, target string, metadata map[string]any) {
	if s.audit == nil {
		return
	}
	actor := auditActorFromContext(ctx)
	username := actor.Username
	if username == "" && s.userRepo != nil {
		if u, err := s.userRepo.FindByID(actorID); err == nil && u != nil {
			username = u.Username
		}
	}
	s.audit.Record(actorID, username, action, target, actor.IP, metadata)
}

func NewTokenService(
	tokenRepo *repositories.APITokenRepository,
	userRepo *repositories.UserRepository,
	masterKey []byte,
) (*TokenService, error) {
	var tStore APITokenStore
	if tokenRepo != nil {
		tStore = tokenRepo
	}
	var uStore TokenUserStore
	if userRepo != nil {
		uStore = userRepo
	}
	return NewTokenServiceWithStores(tStore, uStore, masterKey)
}

// NewTokenServiceWithStores constructs a TokenService backed by custom store implementations.
func NewTokenServiceWithStores(
	tokenStore APITokenStore,
	userStore TokenUserStore,
	masterKey []byte,
) (*TokenService, error) {
	patPepper, err := appcrypto.DeriveSubkey(masterKey, appcrypto.PurposePATPepper)
	if err != nil {
		return nil, fmt.Errorf("failed to derive PAT pepper: %w", err)
	}
	return &TokenService{
		tokenRepo: tokenStore,
		userRepo:  userStore,
		patPepper: patPepper,
		nowFunc:   time.Now,
	}, nil
}

// SetPreviousMasterKey derives and registers the PAT HMAC pepper for ENCRYPTION_KEY_PREVIOUS
// so existing Personal Access Tokens continue verifying after ENCRYPTION_KEY rotation.
func (s *TokenService) SetPreviousMasterKey(prevMasterKey []byte) error {
	if len(prevMasterKey) == 0 {
		return nil
	}
	prevPepper, err := appcrypto.DeriveSubkey(prevMasterKey, appcrypto.PurposePATPepper)
	if err != nil {
		return fmt.Errorf("failed to derive previous PAT pepper: %w", err)
	}
	s.AddFallbackPeppers([][]byte{prevPepper})
	clear(prevPepper)
	return nil
}

// SetFallbackPeppers registers legacy 32-byte PAT HMAC verification peppers
// (e.g. unwrapped from CryptoService across one or more master key rotations).
func (s *TokenService) SetFallbackPeppers(peppers [][]byte) {
	s.AddFallbackPeppers(peppers)
}

// AddFallbackPeppers merges additional 32-byte PAT HMAC verification peppers without duplicates.
func (s *TokenService) AddFallbackPeppers(peppers [][]byte) {
	if len(peppers) == 0 {
		return
	}
	s.pepperMu.Lock()
	defer s.pepperMu.Unlock()
	for _, p := range peppers {
		s.fallbackPeppers = appendUniqueKey(s.fallbackPeppers, s.patPepper, p)
	}
}

func (s *TokenService) copyFallbackPeppers() [][]byte {
	s.pepperMu.RLock()
	defer s.pepperMu.RUnlock()
	if len(s.fallbackPeppers) == 0 {
		return nil
	}
	out := make([][]byte, 0, len(s.fallbackPeppers))
	for _, p := range s.fallbackPeppers {
		cp := make([]byte, len(p))
		copy(cp, p)
		out = append(out, cp)
	}
	return out
}

func (s *TokenService) now() time.Time {
	if s.nowFunc != nil {
		return s.nowFunc()
	}
	return time.Now()
}

func hashTokenWithPepper(pepper []byte, rawToken string) string {
	mac := hmac.New(sha256.New, pepper)
	mac.Write([]byte(rawToken))
	return hex.EncodeToString(mac.Sum(nil))
}

// hashToken returns hex(HMAC-SHA256(patPepper, rawToken)).
func (s *TokenService) hashToken(rawToken string) string {
	return hashTokenWithPepper(s.patPepper, rawToken)
}

func validateAndNormalizeScopes(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: at least one valid scope is required", ErrInvalidInput)
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, scope := range raw {
		if !models.IsValidTokenScope(scope) {
			return nil, fmt.Errorf("%w: unknown scope %q", ErrInvalidInput, scope)
		}
		if _, exists := seen[scope]; exists {
			continue
		}
		seen[scope] = struct{}{}
		out = append(out, scope)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: at least one valid scope is required", ErrInvalidInput)
	}
	return out, nil
}

func isWellFormedRawPAT(rawToken string) bool {
	if len(rawToken) != patRawTokenLen || !strings.HasPrefix(rawToken, models.PATRawPrefix) {
		return false
	}
	hexPart := rawToken[len(models.PATRawPrefix):]
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

func (s *TokenService) CreateToken(userID uint, req models.CreateAPITokenRequest) (*models.PersonalAccessTokenResponse, string, error) {
	return s.CreateTokenWithContext(context.Background(), userID, req)
}

func (s *TokenService) CreateTokenWithContext(ctx context.Context, userID uint, req models.CreateAPITokenRequest) (*models.PersonalAccessTokenResponse, string, error) {
	if userID == 0 {
		return nil, "", fmt.Errorf("%w: user_id is required", ErrInvalidInput)
	}
	if s.tokenRepo == nil {
		return nil, "", errors.New("token store unavailable")
	}

	name := strings.TrimSpace(req.Name)
	nameLen := utf8.RuneCountInString(name)
	if nameLen < 1 || nameLen > patMaxNameRunes {
		return nil, "", fmt.Errorf("%w: token name must be between 1 and %d characters", ErrInvalidInput, patMaxNameRunes)
	}

	scopes, err := validateAndNormalizeScopes(req.Scopes)
	if err != nil {
		return nil, "", err
	}

	if req.ExpiresInDays < 0 || req.ExpiresInDays > patMaxExpiryDays {
		return nil, "", fmt.Errorf("%w: expires_in_days must be between 0 and %d", ErrInvalidInput, patMaxExpiryDays)
	}

	rawBytes := make([]byte, patRandomBytes)
	if _, err := rand.Read(rawBytes); err != nil {
		return nil, "", fmt.Errorf("failed to generate token entropy: %w", err)
	}
	rawToken := models.PATRawPrefix + hex.EncodeToString(rawBytes)
	clear(rawBytes)

	tokenHash := s.hashToken(rawToken)
	scopesJSON, err := json.Marshal(scopes)
	if err != nil {
		return nil, "", fmt.Errorf("failed to encode scopes: %w", err)
	}

	now := s.now().UTC()
	var expiresAt *time.Time
	if req.ExpiresInDays > 0 {
		exp := now.Add(time.Duration(req.ExpiresInDays) * 24 * time.Hour)
		expiresAt = &exp
	}

	record := &models.APIToken{
		ID:          uuid.New(),
		UserID:      userID,
		Name:        name,
		TokenHash:   tokenHash,
		TokenPrefix: rawToken[:models.PATDisplayPrefixLen],
		Scopes:      string(scopesJSON),
		ExpiresAt:   expiresAt,
		CreatedAt:   now,
	}

	if err := s.tokenRepo.Create(record); err != nil {
		return nil, "", fmt.Errorf("failed to create token: %w", err)
	}

	s.recordAudit(ctx, userID, "token.create", record.ID.String(), map[string]any{
		"name":         record.Name,
		"token_prefix": record.TokenPrefix,
		"scopes":       scopes,
	})

	resp := record.ToResponse()
	return &resp, rawToken, nil
}

func (s *TokenService) ListTokens(userID uint) ([]models.PersonalAccessTokenResponse, error) {
	if s.tokenRepo == nil {
		return nil, errors.New("token store unavailable")
	}

	tokens, err := s.tokenRepo.FindActiveByUserID(userID)
	if err != nil {
		return nil, err
	}

	result := make([]models.PersonalAccessTokenResponse, 0, len(tokens))
	for i := range tokens {
		result = append(result, tokens[i].ToResponse())
	}
	return result, nil
}

func (s *TokenService) RevokeToken(userID uint, tokenID uuid.UUID) error {
	return s.RevokeTokenWithContext(context.Background(), userID, tokenID)
}

func (s *TokenService) RevokeTokenWithContext(ctx context.Context, userID uint, tokenID uuid.UUID) error {
	if tokenID == uuid.Nil {
		return ErrAPITokenNotFound
	}
	if s.tokenRepo == nil {
		return errors.New("token store unavailable")
	}

	token, err := s.tokenRepo.FindByID(tokenID)
	if err != nil {
		return err
	}
	if token == nil || token.UserID != userID || token.RevokedAt != nil {
		return ErrAPITokenNotFound
	}

	if err := s.tokenRepo.Revoke(tokenID); err != nil {
		return err
	}

	s.recordAudit(ctx, userID, "token.revoke", tokenID.String(), map[string]any{
		"name":         token.Name,
		"token_prefix": token.TokenPrefix,
	})
	return nil
}

func (s *TokenService) validateTokenInternal(ctx context.Context, rawToken string) (*models.APIToken, *TokenClaims, time.Time, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, nil, time.Time{}, err
		}
	}
	if !isWellFormedRawPAT(rawToken) {
		return nil, nil, time.Time{}, ErrInvalidToken
	}
	if s.tokenRepo == nil || s.userRepo == nil {
		return nil, nil, time.Time{}, ErrInvalidToken
	}

	tokenHash := s.hashToken(rawToken)
	token, err := s.tokenRepo.FindByHash(tokenHash)
	if err != nil {
		return nil, nil, time.Time{}, ErrInvalidToken
	}
	if token == nil {
		fallbacks := s.copyFallbackPeppers()
		for _, fbPepper := range fallbacks {
			fbHash := hashTokenWithPepper(fbPepper, rawToken)
			clear(fbPepper)
			fbToken, fbErr := s.tokenRepo.FindByHash(fbHash)
			if fbErr != nil {
				for _, rem := range fallbacks {
					clear(rem)
				}
				return nil, nil, time.Time{}, ErrInvalidToken
			}
			if fbToken != nil {
				token = fbToken
				tokenHash = fbHash
				for _, rem := range fallbacks {
					clear(rem)
				}
				break
			}
		}
	}
	if token == nil {
		return nil, nil, time.Time{}, ErrInvalidToken
	}
	if !hmac.Equal([]byte(token.TokenHash), []byte(tokenHash)) {
		return nil, nil, time.Time{}, ErrInvalidToken
	}
	if token.RevokedAt != nil {
		return nil, nil, time.Time{}, ErrInvalidToken
	}

	now := s.now().UTC()
	if token.ExpiresAt != nil && !now.Before(*token.ExpiresAt) {
		return nil, nil, time.Time{}, ErrInvalidToken
	}

	user, err := s.userRepo.FindByID(token.UserID)
	if err != nil || user == nil || !user.IsActive {
		return nil, nil, time.Time{}, ErrInvalidToken
	}

	parsedScopes := token.ParseScopes()
	validScopes := make([]string, 0, len(parsedScopes))
	for _, sc := range parsedScopes {
		if models.IsValidTokenScope(sc) {
			validScopes = append(validScopes, sc)
		}
	}
	if len(validScopes) == 0 {
		return nil, nil, time.Time{}, ErrInvalidToken
	}

	role := user.Role
	if role == "" {
		role = models.RoleUser
	}

	claims := &TokenClaims{
		TokenID:  token.ID,
		UserID:   user.ID,
		Username: user.Username,
		Email:    user.Email,
		Role:     role,
		Scopes:   validScopes,
	}
	return token, claims, now, nil
}

func (s *TokenService) maybeTouchLastUsed(token *models.APIToken, now time.Time) {
	if token == nil || s.tokenRepo == nil {
		return
	}
	if token.LastUsedAt == nil || now.Sub(*token.LastUsedAt) >= patLastUsedUpdateThrottle {
		_ = s.tokenRepo.UpdateLastUsed(token.ID, now)
	}
}

func (s *TokenService) ValidateToken(ctx context.Context, rawToken string) (*TokenClaims, error) {
	token, claims, now, err := s.validateTokenInternal(ctx, rawToken)
	if err != nil {
		return nil, err
	}
	s.maybeTouchLastUsed(token, now)
	return claims, nil
}

func (s *TokenService) AuthenticateBasic(ctx context.Context, usernameOrEmail, rawToken string) (*TokenClaims, error) {
	// Immediately reject non-PAT credentials (e.g. main account passwords).
	if !strings.HasPrefix(rawToken, models.PATRawPrefix) {
		return nil, ErrInvalidToken
	}
	if strings.TrimSpace(usernameOrEmail) == "" {
		return nil, ErrInvalidToken
	}

	token, claims, now, err := s.validateTokenInternal(ctx, rawToken)
	if err != nil {
		return nil, err
	}

	if !strings.EqualFold(claims.Email, usernameOrEmail) && !strings.EqualFold(claims.Username, usernameOrEmail) {
		return nil, ErrInvalidToken
	}

	s.maybeTouchLastUsed(token, now)
	return claims, nil
}
