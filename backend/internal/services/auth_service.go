package services

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	appcrypto "github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"
)

const (
	twoFAChallengeTTL      = 5 * time.Minute
	twoFAUserLockoutTTL    = 15 * time.Minute
	twoFAMaxAttempts       = 5
	loginLockoutTTL        = 15 * time.Minute
	loginMaxFailedAttempts = 10
	totpReplayTTL          = 90 * time.Second
	backupCodeReplayTTL    = 2 * time.Minute
	lastUsedUpdateThrottle = time.Minute
	backupCodeCount          = 8
	backupCodeAlphabet       = "ABCDEFGHJKMNPQRSTUVWXYZ23456789" // 31 unambiguous chars (no 0/O/1/I/L)
	totpIssuer               = "0x40 Cloud"
	maxLocalAuthMapEntries   = 50000
	stepUpFreshSessionWindow = 10 * time.Minute
	stepUpClockSkewTolerance = 30 * time.Second
)

var (
	// twoFAIncrScript atomically increments a 2FA failure counter and guarantees a positive TTL (SEC-30).
	twoFAIncrScript = redis.NewScript(`
local current = redis.call("INCR", KEYS[1])
if current == 1 then
	redis.call("PEXPIRE", KEYS[1], ARGV[1])
elseif redis.call("PTTL", KEYS[1]) < 0 then
	redis.call("PEXPIRE", KEYS[1], ARGV[1])
end
return current
`)

	ErrRegistrationDisabled = errors.New("registration is disabled")
	ErrInvalidCredentials   = errors.New("invalid credentials")
	ErrTooManyLoginAttempts = errors.New("too many failed login attempts, please try again later")
	ErrAccountDeactivated   = errors.New("account is deactivated")
	ErrAccountAlreadyExists = errors.New("an account with these details already exists")
	ErrInvalidUsername      = utils.ErrInvalidUsername
	ErrPasswordTooLong      = errors.New("password must be at most 1024 bytes")
	ErrInvalid2FAChallenge  = errors.New("invalid or expired 2FA challenge")
	ErrInvalid2FACode       = errors.New("invalid 2FA code")
	Err2FARequired          = errors.New("2FA code is required")
	ErrTooMany2FAAttempts   = errors.New("too many failed 2FA attempts")
	Err2FAAlreadyEnabled    = errors.New("2FA is already enabled")
	Err2FANotEnabled        = errors.New("2FA is not enabled")
	Err2FANotSetup          = errors.New("2FA setup has not been initiated")
	ErrInvalidPassword      = errors.New("current password is incorrect")
	ErrStepUpReauthRequired = errors.New("fresh SSO sign-in required within the last 10 minutes")
	ErrSessionNotFound      = errors.New("session not found")
	ErrUserNotFound         = errors.New("user not found")
	ErrInvalidToken         = errors.New("invalid or expired token")
)

// ChangePasswordOptions carries optional extensions for AuthService.ChangePasswordWithOptions
// while preserving full compatibility with models.ChangePasswordRequest.
type ChangePasswordOptions struct {
	RevokeAPITokens *bool
	TOTPCode        string
}

type SessionClaims struct {
	UserID    uint
	SessionID uuid.UUID
	Email     string
	Username  string
	Role      string
	ExpiresAt time.Time
}

type jwtClaims struct {
	UserID   uint   `json:"user_id"`
	Role     string `json:"role"`
	Email    string `json:"email"`
	Username string `json:"username"`
	jwt.RegisteredClaims
}

type authUserStore interface {
	FindByEmail(email string) (*models.User, error)
	FindByUsername(username string) (*models.User, error)
	FindByID(id uint) (*models.User, error)
	Create(user *models.User) error
	Update(user *models.User) error
}

// caseInsensitiveUsernameFinder is optionally implemented by user stores (including
// *repositories.UserRepository) to reject case-colliding usernames (e.g. Admin vs admin).
type caseInsensitiveUsernameFinder interface {
	FindByUsernameInsensitive(username string) (*models.User, error)
}

// userTokenRevoker is optionally wired (e.g. repositories.APITokenRepository) so password
// changes can also revoke persistent Personal Access Tokens.
type userTokenRevoker interface {
	RevokeAllForUser(userID uint) error
}

// backupCodeCASStore is optionally implemented by user stores (including repositories.UserRepository)
// to atomically consume one-time 2FA backup codes via database compare-and-swap (SEC-30).
type backupCodeCASStore interface {
	CompareAndSwapBackupCodes(userID uint, expectedBackupCodes, newBackupCodes string) (bool, error)
}

// userColumnUpdater is optionally implemented by user stores (including repositories.UserRepository)
// to perform targeted column updates without clobbering concurrently modified user columns.
type userColumnUpdater interface {
	UpdateColumns(userID uint, fields map[string]any) error
}

var (
	_ authUserStore      = (*repositories.UserRepository)(nil)
	_ backupCodeCASStore = (*repositories.UserRepository)(nil)
	_ userColumnUpdater  = (*repositories.UserRepository)(nil)
	_ userTokenRevoker   = (*repositories.APITokenRepository)(nil)
)

type twoFAAttemptRecord struct {
	count     int
	expiresAt time.Time
}

type local2FAChallenge struct {
	userID    uint
	expiresAt time.Time
}

type AuthService struct {
	userRepo        authUserStore
	sessionRepo     *repositories.SessionRepository
	settingsService *SettingsService
	redisClient     *redis.Client
	Config          *config.Config
	totpKey         []byte
	backupPepper    []byte
	audit           AuditRecorder
	tokenRevoker    userTokenRevoker

	pepperMu              sync.RWMutex
	fallbackBackupPeppers [][]byte

	backupCodeMu sync.Mutex

	attemptsMu           sync.Mutex
	localAttempts        map[string]twoFAAttemptRecord
	localLoginAttempts   map[string]twoFAAttemptRecord
	local2FAChallenges   map[string]local2FAChallenge
	localTOTPUsed              map[string]time.Time
	localBackupUsed            map[string]time.Time
	localRevokedSessions       map[uuid.UUID]time.Time
	localRecentUserRevocations map[uint]time.Time
}

// SetAuditRecorder attaches an optional AuditRecorder for authentication & 2FA security events.
func (s *AuthService) SetAuditRecorder(recorder AuditRecorder) {
	s.audit = recorder
}

// SetAPITokenRevoker attaches an optional PAT store (e.g. *repositories.APITokenRepository)
// so ChangePassword can revoke persistent API tokens alongside interactive sessions.
func (s *AuthService) SetAPITokenRevoker(revoker userTokenRevoker) {
	s.tokenRevoker = revoker
}

func (s *AuthService) recordAudit(actorID uint, actorUsername, action, target, ip string, metadata map[string]any) {
	if s.audit != nil {
		s.audit.Record(actorID, actorUsername, action, target, ip, metadata)
	}
}

func NewAuthService(
	userRepo *repositories.UserRepository,
	sessionRepo *repositories.SessionRepository,
	settingsService *SettingsService,
	redisClient *redis.Client,
	cfg *config.Config,
) *AuthService {
	var uStore authUserStore
	if userRepo != nil {
		uStore = userRepo
	}
	return newAuthServiceWithStore(uStore, sessionRepo, settingsService, redisClient, cfg)
}

func newAuthServiceWithStore(
	userStore authUserStore,
	sessionRepo *repositories.SessionRepository,
	settingsService *SettingsService,
	redisClient *redis.Client,
	cfg *config.Config,
) *AuthService {
	var (
		totpKey         []byte
		backupPepper    []byte
		fallbackPeppers [][]byte
	)
	if cfg != nil && len(cfg.Storage.EncryptionKeyBytes) == 32 {
		if k, err := appcrypto.DeriveSubkey(cfg.Storage.EncryptionKeyBytes, appcrypto.PurposeTOTPSecret); err == nil {
			totpKey = k
		}
		if p, err := appcrypto.DeriveSubkey(cfg.Storage.EncryptionKeyBytes, appcrypto.PurposeBackupPepper); err == nil {
			backupPepper = p
		}
	}
	if cfg != nil && len(cfg.Storage.PreviousEncryptionKeyBytes) == 32 &&
		!bytes.Equal(cfg.Storage.PreviousEncryptionKeyBytes, cfg.Storage.EncryptionKeyBytes) {
		if prevP, err := appcrypto.DeriveSubkey(cfg.Storage.PreviousEncryptionKeyBytes, appcrypto.PurposeBackupPepper); err == nil {
			fallbackPeppers = appendUniqueKey(fallbackPeppers, backupPepper, prevP)
		}
	}

	return &AuthService{
		userRepo:                   userStore,
		sessionRepo:                sessionRepo,
		settingsService:            settingsService,
		redisClient:                redisClient,
		Config:                     cfg,
		totpKey:                    totpKey,
		backupPepper:               backupPepper,
		fallbackBackupPeppers:      fallbackPeppers,
		localAttempts:              make(map[string]twoFAAttemptRecord),
		localLoginAttempts:         make(map[string]twoFAAttemptRecord),
		local2FAChallenges:         make(map[string]local2FAChallenge),
		localTOTPUsed:              make(map[string]time.Time),
		localBackupUsed:            make(map[string]time.Time),
		localRevokedSessions:       make(map[uuid.UUID]time.Time),
		localRecentUserRevocations: make(map[uint]time.Time),
	}
}

// SetPreviousMasterKey derives and registers the backup-code HMAC pepper for a
// rotated ENCRYPTION_KEY_PREVIOUS so existing 2FA backup codes keep verifying.
func (s *AuthService) SetPreviousMasterKey(prevMasterKey []byte) error {
	if len(prevMasterKey) == 0 {
		return nil
	}
	prevPepper, err := appcrypto.DeriveSubkey(prevMasterKey, appcrypto.PurposeBackupPepper)
	if err != nil {
		return fmt.Errorf("failed to derive previous backup code pepper: %w", err)
	}
	s.AddFallbackBackupPeppers([][]byte{prevPepper})
	clear(prevPepper)
	return nil
}

// SetFallbackBackupPeppers replaces/merges legacy 32-byte backup-code HMAC peppers
// (e.g. unwrapped from CryptoService after master key rotation).
func (s *AuthService) SetFallbackBackupPeppers(peppers [][]byte) {
	s.AddFallbackBackupPeppers(peppers)
}

// AddFallbackBackupPeppers registers additional 32-byte backup-code HMAC verification peppers.
func (s *AuthService) AddFallbackBackupPeppers(peppers [][]byte) {
	if len(peppers) == 0 {
		return
	}
	primary, _ := s.backupCodePepper()
	s.pepperMu.Lock()
	defer s.pepperMu.Unlock()
	for _, p := range peppers {
		if len(p) != 32 {
			continue
		}
		s.fallbackBackupPeppers = appendUniqueKey(s.fallbackBackupPeppers, primary, p)
	}
}

func appendUniqueKey(existing [][]byte, primary []byte, candidate []byte) [][]byte {
	if len(candidate) != 32 {
		return existing
	}
	if len(primary) == 32 && bytes.Equal(primary, candidate) {
		return existing
	}
	for _, k := range existing {
		if bytes.Equal(k, candidate) {
			return existing
		}
	}
	cp := make([]byte, len(candidate))
	copy(cp, candidate)
	return append(existing, cp)
}

func (s *AuthService) totpEncryptionKey() ([]byte, error) {
	if len(s.totpKey) == 32 {
		return s.totpKey, nil
	}
	if s.Config != nil && len(s.Config.Storage.EncryptionKeyBytes) == 32 {
		return appcrypto.DeriveSubkey(s.Config.Storage.EncryptionKeyBytes, appcrypto.PurposeTOTPSecret)
	}
	return nil, appcrypto.ErrInvalidKey
}

func (s *AuthService) backupCodePepper() ([]byte, error) {
	if len(s.backupPepper) == 32 {
		return s.backupPepper, nil
	}
	if s.Config != nil && len(s.Config.Storage.EncryptionKeyBytes) == 32 {
		return appcrypto.DeriveSubkey(s.Config.Storage.EncryptionKeyBytes, appcrypto.PurposeBackupPepper)
	}
	return nil, appcrypto.ErrInvalidKey
}

func (s *AuthService) fallbackBackupCodePeppers(primary []byte) [][]byte {
	s.pepperMu.RLock()
	out := make([][]byte, 0, len(s.fallbackBackupPeppers)+1)
	for _, p := range s.fallbackBackupPeppers {
		cp := make([]byte, len(p))
		copy(cp, p)
		out = append(out, cp)
	}
	s.pepperMu.RUnlock()

	if s.Config != nil && len(s.Config.Storage.PreviousEncryptionKeyBytes) == 32 {
		if prev, err := appcrypto.DeriveSubkey(s.Config.Storage.PreviousEncryptionKeyBytes, appcrypto.PurposeBackupPepper); err == nil {
			out = appendUniqueKey(out, primary, prev)
			clear(prev)
		}
	}
	return out
}

func revokedSessionKey(sessionID uuid.UUID) string {
	return fmt.Sprintf("revoked:session:%s", sessionID.String())
}

func twoFAChallengeKey(token string) string {
	return fmt.Sprintf("2fa:challenge:%s", token)
}

func twoFAAttemptsKey(token string) string {
	return fmt.Sprintf("2fa:attempts:%s", token)
}

func twoFAUserScope(userID uint) string {
	return fmt.Sprintf("user:%d", userID)
}

func twoFAEnableScope(userID uint) string {
	return fmt.Sprintf("enable:%d", userID)
}

func loginAcctScope(normalizedEmail string) string {
	sum := sha256.Sum256([]byte("login:acct:" + normalizedEmail))
	return hex.EncodeToString(sum[:])
}

func loginAttemptsKey(scope string) string {
	return fmt.Sprintf("login:attempts:%s", scope)
}

func (s *AuthService) checkLoginAttempts(ctx context.Context, scope string) error {
	scope = strings.TrimSpace(scope)
	if scope == "" {
		return nil
	}
	if s.redisClient != nil {
		attempts, err := s.redisClient.Get(ctx, loginAttemptsKey(scope)).Int()
		if err == nil {
			if attempts >= loginMaxFailedAttempts {
				return ErrTooManyLoginAttempts
			}
			return nil
		}
		if errors.Is(err, redis.Nil) {
			return nil
		}
		// Fall through to local in-memory attempt tracker on Redis errors (fail closed).
	}

	s.attemptsMu.Lock()
	defer s.attemptsMu.Unlock()
	if s.localLoginAttempts == nil {
		return nil
	}
	rec, ok := s.localLoginAttempts[scope]
	if !ok {
		return nil
	}
	if time.Now().After(rec.expiresAt) {
		delete(s.localLoginAttempts, scope)
		return nil
	}
	if rec.count >= loginMaxFailedAttempts {
		return ErrTooManyLoginAttempts
	}
	return nil
}

func (s *AuthService) recordLoginFailure(ctx context.Context, scope string) error {
	scope = strings.TrimSpace(scope)
	if scope == "" {
		return nil
	}
	if s.redisClient != nil {
		key := loginAttemptsKey(scope)
		ttlMs := loginLockoutTTL.Milliseconds()
		if ttlMs <= 0 {
			ttlMs = 1000
		}
		attempts, err := twoFAIncrScript.Run(ctx, s.redisClient, []string{key}, ttlMs).Int64()
		if err == nil {
			if attempts >= loginMaxFailedAttempts {
				return ErrTooManyLoginAttempts
			}
			return nil
		}
		// Fall through to local in-memory attempt tracker on Redis errors (fail closed).
	}

	s.attemptsMu.Lock()
	defer s.attemptsMu.Unlock()
	if s.localLoginAttempts == nil {
		s.localLoginAttempts = make(map[string]twoFAAttemptRecord)
	}
	now := time.Now()
	limit := localAuthMapLimit
	if limit <= 0 {
		limit = maxLocalAuthMapEntries
	}
	if _, exists := s.localLoginAttempts[scope]; !exists && len(s.localLoginAttempts) >= limit {
		pruneExpiredOrOldestAttempts(s.localLoginAttempts, now, limit)
	}
	rec := s.localLoginAttempts[scope]
	if rec.count == 0 || now.After(rec.expiresAt) {
		rec = twoFAAttemptRecord{
			count:     1,
			expiresAt: now.Add(loginLockoutTTL),
		}
	} else {
		rec.count++
	}
	s.localLoginAttempts[scope] = rec
	if rec.count >= loginMaxFailedAttempts {
		return ErrTooManyLoginAttempts
	}
	return nil
}

func (s *AuthService) clearLoginAttempts(ctx context.Context, scope string) {
	scope = strings.TrimSpace(scope)
	if scope == "" {
		return
	}
	if s.redisClient != nil {
		_ = s.redisClient.Del(ctx, loginAttemptsKey(scope)).Err()
	}
	s.attemptsMu.Lock()
	delete(s.localLoginAttempts, scope)
	s.attemptsMu.Unlock()
}

// Check2FAAttempt returns ErrTooMany2FAAttempts if the given scope has reached
// the maximum failed 2FA verification attempts within the current window.
func (s *AuthService) Check2FAAttempt(ctx context.Context, scope string) error {
	scope = strings.TrimSpace(scope)
	if scope == "" {
		return nil
	}
	if s.redisClient != nil {
		attempts, err := s.redisClient.Get(ctx, twoFAAttemptsKey(scope)).Int()
		if err == nil {
			if attempts >= twoFAMaxAttempts {
				return ErrTooMany2FAAttempts
			}
			return nil
		}
		if errors.Is(err, redis.Nil) {
			return nil
		}
		// Fall through to local in-memory attempt tracker on Redis errors (fail closed).
	}

	s.attemptsMu.Lock()
	defer s.attemptsMu.Unlock()
	if s.localAttempts == nil {
		return nil
	}
	rec, ok := s.localAttempts[scope]
	if !ok {
		return nil
	}
	if time.Now().After(rec.expiresAt) {
		delete(s.localAttempts, scope)
		return nil
	}
	if rec.count >= twoFAMaxAttempts {
		return ErrTooMany2FAAttempts
	}
	return nil
}

func (s *AuthService) record2FAFailure(ctx context.Context, scope string) error {
	return s.record2FAFailureWithTTL(ctx, scope, twoFAChallengeTTL)
}

var localAuthMapLimit = maxLocalAuthMapEntries

func (s *AuthService) record2FAFailureWithTTL(ctx context.Context, scope string, ttl time.Duration) error {
	scope = strings.TrimSpace(scope)
	if scope == "" {
		return nil
	}
	if ttl <= 0 {
		ttl = twoFAChallengeTTL
	}
	if s.redisClient != nil {
		key := twoFAAttemptsKey(scope)
		ttlMs := ttl.Milliseconds()
		if ttlMs <= 0 {
			ttlMs = 1000
		}
		attempts, err := twoFAIncrScript.Run(ctx, s.redisClient, []string{key}, ttlMs).Int64()
		if err == nil {
			if attempts >= twoFAMaxAttempts {
				return ErrTooMany2FAAttempts
			}
			return nil
		}
		// Fall through to local in-memory attempt tracker on Redis errors (fail closed).
	}

	s.attemptsMu.Lock()
	defer s.attemptsMu.Unlock()
	if s.localAttempts == nil {
		s.localAttempts = make(map[string]twoFAAttemptRecord)
	}
	now := time.Now()
	limit := localAuthMapLimit
	if limit <= 0 {
		limit = maxLocalAuthMapEntries
	}
	if _, exists := s.localAttempts[scope]; !exists && len(s.localAttempts) >= limit {
		pruneExpiredOrOldestAttempts(s.localAttempts, now, limit)
	}
	rec := s.localAttempts[scope]
	if rec.count == 0 || now.After(rec.expiresAt) {
		rec = twoFAAttemptRecord{
			count:     1,
			expiresAt: now.Add(ttl),
		}
	} else {
		rec.count++
	}
	s.localAttempts[scope] = rec
	if rec.count >= twoFAMaxAttempts {
		return ErrTooMany2FAAttempts
	}
	return nil
}

func pruneExpiredOrOldestAttempts(m map[string]twoFAAttemptRecord, now time.Time, limit int) {
	for k, rec := range m {
		if !now.Before(rec.expiresAt) {
			delete(m, k)
		}
	}
	for len(m) >= limit {
		var (
			oldestKey string
			oldestExp time.Time
			found     bool
		)
		for k, rec := range m {
			if !found || rec.expiresAt.Before(oldestExp) {
				oldestKey = k
				oldestExp = rec.expiresAt
				found = true
			}
		}
		if !found {
			break
		}
		delete(m, oldestKey)
	}
}

func pruneExpiredOrOldestTimeMap[K comparable](m map[K]time.Time, now time.Time, limit int) {
	for k, exp := range m {
		if !now.Before(exp) {
			delete(m, k)
		}
	}
	for len(m) >= limit {
		var (
			oldestKey K
			oldestExp time.Time
			found     bool
		)
		for k, exp := range m {
			if !found || exp.Before(oldestExp) {
				oldestKey = k
				oldestExp = exp
				found = true
			}
		}
		if !found {
			break
		}
		delete(m, oldestKey)
	}
}

func pruneExpiredOrOldestChallenges(m map[string]local2FAChallenge, now time.Time, limit int) {
	for k, ch := range m {
		if !now.Before(ch.expiresAt) {
			delete(m, k)
		}
	}
	for len(m) >= limit {
		var (
			oldestKey string
			oldestExp time.Time
			found     bool
		)
		for k, ch := range m {
			if !found || ch.expiresAt.Before(oldestExp) {
				oldestKey = k
				oldestExp = ch.expiresAt
				found = true
			}
		}
		if !found {
			break
		}
		delete(m, oldestKey)
	}
}

func (s *AuthService) clear2FAAttempts(ctx context.Context, scope string) {
	scope = strings.TrimSpace(scope)
	if scope == "" {
		return
	}
	if s.redisClient != nil {
		_ = s.redisClient.Del(ctx, twoFAAttemptsKey(scope)).Err()
	}
	s.attemptsMu.Lock()
	delete(s.localAttempts, scope)
	s.attemptsMu.Unlock()
}

func totpUsedKey(userID uint, normalizedCode string) string {
	return fmt.Sprintf("totp:used:%d:%s", userID, normalizedCode)
}

func backupCodeUsedKey(userID uint, codeHash string) string {
	return fmt.Sprintf("2fa:backup:used:%d:%s", userID, codeHash)
}

func totpAAD(userID uint) string {
	return fmt.Sprintf("totp:%d", userID)
}

// consumeBackupCodeReplayGuard prevents concurrent replay of the same one-time backup code
// across requests or replicas before/during database CAS persistence (SEC-30).
func (s *AuthService) consumeBackupCodeReplayGuard(ctx context.Context, userID uint, codeHash string) error {
	key := backupCodeUsedKey(userID, codeHash)
	if s.redisClient != nil {
		ok, err := s.redisClient.SetNX(ctx, key, "1", backupCodeReplayTTL).Result()
		if err != nil {
			return fmt.Errorf("failed to record backup code replay protection: %w", err)
		}
		if !ok {
			return ErrInvalid2FACode
		}
		return nil
	}

	s.attemptsMu.Lock()
	defer s.attemptsMu.Unlock()
	if s.localBackupUsed == nil {
		s.localBackupUsed = make(map[string]time.Time)
	}
	now := time.Now()
	limit := localAuthMapLimit
	if limit <= 0 {
		limit = maxLocalAuthMapEntries
	}
	if len(s.localBackupUsed) >= limit {
		pruneExpiredOrOldestTimeMap(s.localBackupUsed, now, limit)
	}
	if exp, exists := s.localBackupUsed[key]; exists && now.Before(exp) {
		return ErrInvalid2FACode
	}
	s.localBackupUsed[key] = now.Add(backupCodeReplayTTL)
	return nil
}

// consumeBackupCodeAtomic removes a matched one-time backup code from user.BackupCodes
// atomically using database CompareAndSwapBackupCodes (when supported by userRepo) plus
// a short-lived replay guard so concurrent requests can never double-spend the same code (SEC-30).
func (s *AuthService) consumeBackupCodeAtomic(ctx context.Context, user *models.User, cleanCode string, matchedIdx int, hashes []string) error {
	if user == nil || matchedIdx < 0 || matchedIdx >= len(hashes) {
		return ErrInvalid2FACode
	}

	matchedHash := hashes[matchedIdx]
	if err := s.consumeBackupCodeReplayGuard(ctx, user.ID, matchedHash); err != nil {
		return err
	}

	if casStore, ok := s.userRepo.(backupCodeCASStore); ok {
		currentUser := user
		currentIdx := matchedIdx
		currentHashes := hashes

		for attempt := 0; attempt < 4; attempt++ {
			expectedRaw := currentUser.BackupCodes
			remaining := make([]string, 0, len(currentHashes)-1)
			remaining = append(remaining, currentHashes[:currentIdx]...)
			remaining = append(remaining, currentHashes[currentIdx+1:]...)

			encoded, marshalErr := json.Marshal(remaining)
			if marshalErr != nil {
				return fmt.Errorf("failed to update backup codes: %w", marshalErr)
			}

			swapped, err := casStore.CompareAndSwapBackupCodes(user.ID, expectedRaw, string(encoded))
			if err != nil {
				return fmt.Errorf("failed to persist consumed backup code: %w", err)
			}
			if swapped {
				user.BackupCodes = string(encoded)
				return nil
			}

			// Row changed concurrently: reload user and check whether this exact code is still unspent.
			refreshed, findErr := s.userRepo.FindByID(user.ID)
			if findErr != nil {
				return fmt.Errorf("failed to reload user for backup code CAS retry: %w", findErr)
			}
			if refreshed == nil {
				return ErrInvalid2FACode
			}
			nextIdx, nextHashes, matchErr := s.matchBackupCodeInRawJSON(refreshed.BackupCodes, cleanCode)
			if matchErr != nil {
				return matchErr
			}
			if nextIdx < 0 {
				return ErrInvalid2FACode
			}
			currentUser = refreshed
			currentIdx = nextIdx
			currentHashes = nextHashes
		}
		return ErrInvalid2FACode
	}

	// Fallback for custom stores that do not implement backupCodeCASStore: serialize in-process.
	s.backupCodeMu.Lock()
	defer s.backupCodeMu.Unlock()

	refreshed, err := s.userRepo.FindByID(user.ID)
	if err != nil {
		return err
	}
	if refreshed == nil {
		return ErrInvalid2FACode
	}
	idx, latestHashes, err := s.matchBackupCodeInRawJSON(refreshed.BackupCodes, cleanCode)
	if err != nil {
		return err
	}
	if idx < 0 {
		return ErrInvalid2FACode
	}

	remaining := make([]string, 0, len(latestHashes)-1)
	remaining = append(remaining, latestHashes[:idx]...)
	remaining = append(remaining, latestHashes[idx+1:]...)
	encoded, marshalErr := json.Marshal(remaining)
	if marshalErr != nil {
		return fmt.Errorf("failed to update backup codes: %w", marshalErr)
	}
	refreshed.BackupCodes = string(encoded)
	if err := s.updateUserColumns(refreshed, map[string]any{
		"backup_codes": refreshed.BackupCodes,
	}); err != nil {
		return fmt.Errorf("failed to persist consumed backup code: %w", err)
	}
	user.BackupCodes = refreshed.BackupCodes
	return nil
}

func (s *AuthService) updateUserColumns(user *models.User, fields map[string]any) error {
	if updater, ok := s.userRepo.(userColumnUpdater); ok {
		return updater.UpdateColumns(user.ID, fields)
	}
	return s.userRepo.Update(user)
}

// consumeTOTPCode prevents replay of a valid 6-digit TOTP code within its ±30s skew window
// by atomically marking it used in Redis (or an in-memory TTL map when Redis is disabled) for 90 seconds.
func (s *AuthService) consumeTOTPCode(ctx context.Context, userID uint, code string) error {
	normalizedCode := strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	key := totpUsedKey(userID, normalizedCode)

	if s.redisClient != nil {
		ok, err := s.redisClient.SetNX(ctx, key, "1", totpReplayTTL).Result()
		if err != nil {
			return fmt.Errorf("failed to record TOTP replay protection: %w", err)
		}
		if !ok {
			return ErrInvalid2FACode
		}
		return nil
	}

	s.attemptsMu.Lock()
	defer s.attemptsMu.Unlock()
	if s.localTOTPUsed == nil {
		s.localTOTPUsed = make(map[string]time.Time)
	}
	now := time.Now()
	limit := localAuthMapLimit
	if limit <= 0 {
		limit = maxLocalAuthMapEntries
	}
	if len(s.localTOTPUsed) > 1024 {
		pruneExpiredOrOldestTimeMap(s.localTOTPUsed, now, limit)
	}
	if exp, exists := s.localTOTPUsed[key]; exists && now.Before(exp) {
		return ErrInvalid2FACode
	}
	s.localTOTPUsed[key] = now.Add(totpReplayTTL)
	return nil
}

func (s *AuthService) store2FAChallenge(ctx context.Context, challengeToken string, userID uint) error {
	if s.redisClient != nil {
		if err := s.redisClient.Set(
			ctx,
			twoFAChallengeKey(challengeToken),
			strconv.FormatUint(uint64(userID), 10),
			twoFAChallengeTTL,
		).Err(); err != nil {
			return fmt.Errorf("failed to store 2FA challenge: %w", err)
		}
		return nil
	}

	s.attemptsMu.Lock()
	defer s.attemptsMu.Unlock()
	if s.local2FAChallenges == nil {
		s.local2FAChallenges = make(map[string]local2FAChallenge)
	}
	now := time.Now()
	limit := localAuthMapLimit
	if limit <= 0 {
		limit = maxLocalAuthMapEntries
	}
	if len(s.local2FAChallenges) > 1024 {
		pruneExpiredOrOldestChallenges(s.local2FAChallenges, now, limit)
	}
	s.local2FAChallenges[challengeToken] = local2FAChallenge{
		userID:    userID,
		expiresAt: now.Add(twoFAChallengeTTL),
	}
	return nil
}

func (s *AuthService) lookup2FAChallenge(ctx context.Context, challengeToken string) (uint, error) {
	if s.redisClient != nil {
		userIDStr, err := s.redisClient.Get(ctx, twoFAChallengeKey(challengeToken)).Result()
		if err != nil {
			if errors.Is(err, redis.Nil) {
				return 0, ErrInvalid2FAChallenge
			}
			return 0, fmt.Errorf("failed to read 2FA challenge: %w", err)
		}
		userID64, err := strconv.ParseUint(userIDStr, 10, 64)
		if err != nil || userID64 == 0 {
			s.delete2FAChallenge(ctx, challengeToken)
			return 0, ErrInvalid2FAChallenge
		}
		return uint(userID64), nil
	}

	s.attemptsMu.Lock()
	defer s.attemptsMu.Unlock()
	if s.local2FAChallenges == nil {
		return 0, ErrInvalid2FAChallenge
	}
	ch, ok := s.local2FAChallenges[challengeToken]
	if !ok {
		return 0, ErrInvalid2FAChallenge
	}
	if !time.Now().Before(ch.expiresAt) || ch.userID == 0 {
		delete(s.local2FAChallenges, challengeToken)
		return 0, ErrInvalid2FAChallenge
	}
	return ch.userID, nil
}

func (s *AuthService) consume2FAChallenge(ctx context.Context, challengeToken string) (bool, error) {
	if s.redisClient != nil {
		deleted, err := s.redisClient.Del(ctx, twoFAChallengeKey(challengeToken)).Result()
		if err != nil {
			return false, fmt.Errorf("failed to consume 2FA challenge: %w", err)
		}
		_ = s.redisClient.Del(ctx, twoFAAttemptsKey(challengeToken)).Err()
		return deleted > 0, nil
	}

	s.attemptsMu.Lock()
	defer s.attemptsMu.Unlock()
	ch, ok := s.local2FAChallenges[challengeToken]
	delete(s.local2FAChallenges, challengeToken)
	delete(s.localAttempts, challengeToken)
	if !ok || !time.Now().Before(ch.expiresAt) {
		return false, nil
	}
	return true, nil
}

func (s *AuthService) delete2FAChallenge(ctx context.Context, challengeToken string) {
	if s.redisClient != nil {
		_ = s.redisClient.Del(ctx, twoFAChallengeKey(challengeToken), twoFAAttemptsKey(challengeToken)).Err()
		return
	}
	s.attemptsMu.Lock()
	delete(s.local2FAChallenges, challengeToken)
	delete(s.localAttempts, challengeToken)
	s.attemptsMu.Unlock()
}

func (s *AuthService) TokenDuration() time.Duration {
	if s.Config == nil {
		return 24 * time.Hour
	}
	d, err := time.ParseDuration(s.Config.JWT.Expiration)
	if err != nil || d <= 0 {
		return 24 * time.Hour
	}
	return d
}

func (s *AuthService) IsRegistrationDisabled() bool {
	if s.settingsService != nil {
		return s.settingsService.IsRegistrationDisabled()
	}
	if s.Config != nil {
		return s.Config.Auth.DisableRegistration
	}
	return false
}

func (s *AuthService) Register(ctx context.Context, req *models.RegisterRequest, userAgent, ip string) (*models.AuthResponse, error) {
	if s.IsRegistrationDisabled() {
		return nil, ErrRegistrationDisabled
	}

	email := strings.ToLower(strings.TrimSpace(req.Email))
	username, err := utils.ValidateUsername(req.Username)
	if err != nil {
		return nil, err
	}

	existingByEmail, err := s.userRepo.FindByEmail(email)
	if err != nil {
		return nil, err
	}
	var existingByUsername *models.User
	if ciFinder, ok := s.userRepo.(caseInsensitiveUsernameFinder); ok {
		existingByUsername, err = ciFinder.FindByUsernameInsensitive(username)
	} else {
		existingByUsername, err = s.userRepo.FindByUsername(username)
	}
	if err != nil {
		return nil, err
	}
	if existingByEmail != nil || existingByUsername != nil {
		return nil, ErrAccountAlreadyExists
	}

	hashedPassword, err := hashPasswordContext(ctx, req.Password)
	if err != nil {
		return nil, err
	}

	// P1-6: Self-registration always provisions RoleUser only; initial administrator
	// bootstrap happens exclusively via /api/setup/init (CreateFirstAdminIfEmpty).
	user := &models.User{
		Username:         username,
		Email:            email,
		Password:         hashedPassword,
		HasLocalPassword: true,
		Role:             models.RoleUser,
		IsActive:         true,
		StorageLimit:     0,
	}

	if err := s.userRepo.Create(user); err != nil {
		if isUniqueConstraintError(err) {
			return nil, ErrAccountAlreadyExists
		}
		return nil, fmt.Errorf("failed to create user: %w", err)
	}

	token, err := s.createSessionAndToken(user, userAgent, ip)
	if err != nil {
		return nil, err
	}

	s.recordAudit(user.ID, user.Username, "auth.register", user.Email, ip, map[string]any{
		"role": user.Role,
	})

	return &models.AuthResponse{
		Token: token,
		User:  user.ToResponse(),
	}, nil
}

func (s *AuthService) Login(ctx context.Context, req *models.LoginRequest, userAgent, ip string) (*models.AuthResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	acctScope := loginAcctScope(email)

	// P1-3: Enforce per-account login backoff BEFORE querying DB or running Argon2id so
	// distributed IP/IPv6 attackers cannot brute-force non-2FA accounts or starve authArgon2Sem.
	if err := s.checkLoginAttempts(ctx, acctScope); err != nil {
		s.recordAudit(0, "", "auth.login.failed", email, ip, map[string]any{
			"reason": "too_many_login_attempts",
		})
		return nil, err
	}

	// Reject oversized passwords BEFORE querying the database so existing and
	// non-existing accounts behave identically with zero timing side-channel (SEC-26).
	if len(req.Password) > appcrypto.MaxPasswordBytes {
		s.recordAudit(0, "", "auth.login.failed", email, ip, map[string]any{
			"reason": "invalid_credentials",
		})
		if limitErr := s.recordLoginFailure(ctx, acctScope); limitErr != nil {
			return nil, limitErr
		}
		return nil, ErrInvalidCredentials
	}

	user, err := s.userRepo.FindByEmail(email)
	if err != nil {
		return nil, err
	}
	if user == nil {
		if err := appcrypto.DummyVerifyPasswordContext(ctx, req.Password); err != nil {
			return nil, err
		}
		s.recordAudit(0, "", "auth.login.failed", email, ip, map[string]any{
			"reason": "invalid_credentials",
		})
		if limitErr := s.recordLoginFailure(ctx, acctScope); limitErr != nil {
			return nil, limitErr
		}
		return nil, ErrInvalidCredentials
	}

	ok, needsRehash, err := appcrypto.VerifyPasswordContext(ctx, user.Password, req.Password)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		s.recordAudit(user.ID, user.Username, "auth.login.failed", email, ip, map[string]any{
			"reason": "invalid_credentials",
		})
		if limitErr := s.recordLoginFailure(ctx, acctScope); limitErr != nil {
			return nil, limitErr
		}
		return nil, ErrInvalidCredentials
	}
	if !ok {
		s.recordAudit(user.ID, user.Username, "auth.login.failed", email, ip, map[string]any{
			"reason": "invalid_credentials",
		})
		if limitErr := s.recordLoginFailure(ctx, acctScope); limitErr != nil {
			return nil, limitErr
		}
		return nil, ErrInvalidCredentials
	}

	s.clearLoginAttempts(ctx, acctScope)

	if !user.IsActive {
		s.recordAudit(user.ID, user.Username, "auth.login.failed", email, ip, map[string]any{
			"reason": "account_deactivated",
		})
		return nil, ErrAccountDeactivated
	}

	// Transparently upgrade legacy bcrypt or older Argon2id hashes on successful login.
	if needsRehash {
		if upgraded, hashErr := hashPasswordContext(ctx, req.Password); hashErr == nil {
			user.Password = upgraded
			_ = s.updateUserColumns(user, map[string]any{
				"password": upgraded,
			})
		}
	}

	if user.TOTPEnabled {
		challengeToken, err := generateRandomHex(32)
		if err != nil {
			return nil, fmt.Errorf("failed to generate 2FA challenge: %w", err)
		}

		if err := s.store2FAChallenge(ctx, challengeToken, user.ID); err != nil {
			return nil, err
		}

		return &models.AuthResponse{
			Requires2FA:    true,
			ChallengeToken: challengeToken,
			User:           user.ToResponse(),
		}, nil
	}

	token, err := s.createSessionAndToken(user, userAgent, ip)
	if err != nil {
		return nil, err
	}

	s.recordAudit(user.ID, user.Username, "auth.login", user.Email, ip, map[string]any{
		"method": "password",
	})

	return &models.AuthResponse{
		Token: token,
		User:  user.ToResponse(),
	}, nil
}

func (s *AuthService) CompleteLogin2FA(ctx context.Context, challengeToken, code, userAgent, ip string) (*models.AuthResponse, error) {
	challengeToken = strings.TrimSpace(challengeToken)
	code = strings.TrimSpace(code)
	if challengeToken == "" || code == "" {
		return nil, ErrInvalid2FAChallenge
	}

	// Check rate limit on this challenge token before validating.
	if err := s.Check2FAAttempt(ctx, challengeToken); err != nil {
		s.delete2FAChallenge(ctx, challengeToken)
		return nil, err
	}

	userID, err := s.lookup2FAChallenge(ctx, challengeToken)
	if err != nil {
		return nil, err
	}

	// Also enforce per-user 2FA lockout (5 failures / 15m across all challenges for userID).
	userScope := twoFAUserScope(userID)
	if err := s.Check2FAAttempt(ctx, userScope); err != nil {
		s.delete2FAChallenge(ctx, challengeToken)
		return nil, err
	}

	user, err := s.userRepo.FindByID(userID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		s.delete2FAChallenge(ctx, challengeToken)
		return nil, ErrInvalid2FAChallenge
	}
	if !user.IsActive {
		s.delete2FAChallenge(ctx, challengeToken)
		s.recordAudit(user.ID, user.Username, "auth.login.failed", user.Email, ip, map[string]any{
			"reason": "account_deactivated",
		})
		return nil, ErrAccountDeactivated
	}
	if !user.TOTPEnabled || user.TOTPSecret == "" {
		s.delete2FAChallenge(ctx, challengeToken)
		return nil, ErrInvalid2FAChallenge
	}

	valid, backupIdx, hashes, err := s.checkTOTPOrBackupCode(ctx, user, code)
	if err != nil {
		return nil, err
	}
	if !valid {
		s.recordAudit(user.ID, user.Username, "auth.login.failed", user.Email, ip, map[string]any{
			"reason": "invalid_2fa_code",
		})
		chalLimitErr := s.record2FAFailure(ctx, challengeToken)
		userLimitErr := s.record2FAFailureWithTTL(ctx, userScope, twoFAUserLockoutTTL)
		if errors.Is(chalLimitErr, ErrTooMany2FAAttempts) || errors.Is(userLimitErr, ErrTooMany2FAAttempts) {
			s.delete2FAChallenge(ctx, challengeToken)
			return nil, ErrTooMany2FAAttempts
		}
		return nil, ErrInvalid2FACode
	}

	// Atomically consume the challenge token so concurrent requests cannot reuse it.
	consumed, err := s.consume2FAChallenge(ctx, challengeToken)
	if err != nil {
		return nil, err
	}
	if !consumed {
		return nil, ErrInvalid2FAChallenge
	}

	// If a one-time backup code was used, consume it atomically via DB CAS + replay guard
	// BEFORE issuing a session so parallel challenges cannot double-spend the same code (SEC-30).
	if backupIdx >= 0 {
		if err := s.consumeBackupCodeAtomic(ctx, user, code, backupIdx, hashes); err != nil {
			return nil, err
		}
	}

	s.clear2FAAttempts(ctx, userScope)

	token, err := s.createSessionAndToken(user, userAgent, ip)
	if err != nil {
		return nil, err
	}

	s.recordAudit(user.ID, user.Username, "auth.login", user.Email, ip, map[string]any{
		"method":      "password+2fa",
		"backup_code": backupIdx >= 0,
	})

	return &models.AuthResponse{
		Token: token,
		User:  user.ToResponse(),
	}, nil
}

func (s *AuthService) ValidateSessionToken(ctx context.Context, tokenString string) (*SessionClaims, error) {
	claims, sessionID, err := s.parseJWT(tokenString, false)
	if err != nil {
		return nil, ErrInvalidToken
	}

	// Fast-path check against Redis or in-memory revocation cache.
	if s.isSessionRevokedInCache(ctx, sessionID) {
		return nil, ErrInvalidToken
	}

	// Verify session exists in DB, is not revoked, and is not expired.
	session, err := s.sessionRepo.FindByID(sessionID)
	if err != nil || session == nil {
		return nil, ErrInvalidToken
	}
	if session.RevokedAt != nil {
		s.cacheRevokedSession(ctx, session.ID, session.ExpiresAt)
		return nil, ErrInvalidToken
	}
	now := time.Now()
	if now.After(session.ExpiresAt) || session.UserID != claims.UserID {
		return nil, ErrInvalidToken
	}

	// Verify user still exists and is active.
	user, err := s.userRepo.FindByID(session.UserID)
	if err != nil || user == nil || !user.IsActive {
		return nil, ErrInvalidToken
	}

	// Throttle LastUsedAt updates to avoid DB writes on every request.
	if now.Sub(session.LastUsedAt) >= lastUsedUpdateThrottle {
		_ = s.sessionRepo.UpdateLastUsed(session.ID, now)
	}

	role := user.Role
	if role == "" {
		role = models.RoleUser
	}

	return &SessionClaims{
		UserID:    user.ID,
		SessionID: session.ID,
		Email:     user.Email,
		Username:  user.Username,
		Role:      role,
		ExpiresAt: session.ExpiresAt,
	}, nil
}

func (s *AuthService) Logout(ctx context.Context, sessionID uuid.UUID) error {
	session, err := s.sessionRepo.FindByID(sessionID)
	if err != nil {
		return err
	}

	if err := s.sessionRepo.Revoke(sessionID); err != nil {
		return err
	}

	expiresAt := time.Now().Add(s.TokenDuration())
	if session != nil {
		expiresAt = session.ExpiresAt
		if session.UserID > 0 {
			s.recordUserSessionRevocation(ctx, session.UserID, stepUpFreshSessionWindow)
		}
	}
	s.cacheRevokedSession(ctx, sessionID, expiresAt)
	return nil
}

// RevokeToken extracts a signed token's session ID and revokes it in DB and Redis.
// Used by the public logout endpoint where middleware may not have populated session_id.
func (s *AuthService) RevokeToken(ctx context.Context, tokenString string) error {
	if strings.TrimSpace(tokenString) == "" {
		return nil
	}
	_, sessionID, err := s.parseJWT(tokenString, true)
	if err != nil {
		return nil
	}
	return s.Logout(ctx, sessionID)
}

func (s *AuthService) ListSessions(userID uint, currentSessionID uuid.UUID) ([]models.SessionResponse, error) {
	sessions, err := s.sessionRepo.FindActiveByUserID(userID)
	if err != nil {
		return nil, err
	}
	result := make([]models.SessionResponse, 0, len(sessions))
	for i := range sessions {
		result = append(result, sessions[i].ToResponse(currentSessionID))
	}
	return result, nil
}

func (s *AuthService) RevokeSession(ctx context.Context, userID uint, sessionID uuid.UUID) error {
	session, err := s.sessionRepo.FindByID(sessionID)
	if err != nil {
		return err
	}
	if session == nil || session.UserID != userID {
		return ErrSessionNotFound
	}
	return s.Logout(ctx, sessionID)
}

func (s *AuthService) RevokeOtherSessions(ctx context.Context, userID uint, currentSessionID uuid.UUID) error {
	activeSessions, err := s.sessionRepo.FindActiveByUserID(userID)
	if err != nil {
		return err
	}
	if err := s.sessionRepo.RevokeAllExcept(userID, currentSessionID); err != nil {
		return err
	}
	revokedAny := false
	for _, sess := range activeSessions {
		if sess.ID != currentSessionID {
			s.cacheRevokedSession(ctx, sess.ID, sess.ExpiresAt)
			revokedAny = true
		}
	}
	if revokedAny {
		s.recordUserSessionRevocation(ctx, userID, stepUpFreshSessionWindow)
	}
	return nil
}

func (s *AuthService) RevokeAllUserSessions(ctx context.Context, userID uint) error {
	activeSessions, err := s.sessionRepo.FindActiveByUserID(userID)
	if err != nil {
		return err
	}
	if err := s.sessionRepo.RevokeAllForUser(userID); err != nil {
		return err
	}
	for _, sess := range activeSessions {
		s.cacheRevokedSession(ctx, sess.ID, sess.ExpiresAt)
	}
	if len(activeSessions) > 0 {
		s.recordUserSessionRevocation(ctx, userID, stepUpFreshSessionWindow)
	}
	return nil
}

func (s *AuthService) ChangePassword(ctx context.Context, userID uint, currentSessionID uuid.UUID, req *models.ChangePasswordRequest) error {
	return s.ChangePasswordWithOptions(ctx, userID, currentSessionID, req, ChangePasswordOptions{})
}

// VerifyStepUpContext enforces fresh re-authentication (current password plus
// mandatory live TOTP or single-use backup code whenever 2FA is enabled) before
// high-privilege session-only actions. Delegates to VerifyStepUpSessionContext
// with uuid.Nil for backward compatibility.
func (s *AuthService) VerifyStepUpContext(ctx context.Context, userID uint, currentPassword, totpCode string) error {
	return s.VerifyStepUpSessionContext(ctx, userID, uuid.Nil, currentPassword, totpCode)
}

// VerifyStepUpSessionContext enforces fresh re-authentication before high-privilege
// session-only actions (2FA setup, passkey enrollment/revocation, PAT minting, admin &
// crypto control-plane mutations):
//   - Always enforces the unified twoFAUserScope(userID) lockout (5 failures / 15m).
//   - Password accounts (user.HasLocalPassword == true) unconditionally require a valid
//     non-empty currentPassword.
//   - Passwordless OIDC/ForwardAuth auto-provisioned accounts (user.HasLocalPassword == false)
//     require an active, unrevoked current session with a verified fresh StepUpVerifiedAt
//     timestamp (and CreatedAt) within the last 10 minutes — silent IdP cookie re-issues
//     with stale auth_time or silent ForwardAuth re-logins leave StepUpVerifiedAt nil and
//     fail closed with ErrStepUpReauthRequired.
//   - Whenever user.TOTPEnabled is true, both account types unconditionally require a valid
//     live TOTP code or atomic single-use backup code.
func (s *AuthService) VerifyStepUpSessionContext(
	ctx context.Context,
	userID uint,
	sessionID uuid.UUID,
	currentPassword, totpCode string,
) error {
	return s.verifyStepUpSessionContext(ctx, userID, sessionID, currentPassword, totpCode, false)
}

// VerifyFactorEnrollmentStepUpSessionContext is identical to VerifyStepUpSessionContext
// except it also honors a bounded admin-granted StepUpUnlockUntil window strictly for
// setting an initial local password or registering a first passkey on a stale
// passwordless ForwardAuth/SSO account. It must NEVER be used for admin, crypto, PAT,
// or factor-removal operations.
func (s *AuthService) VerifyFactorEnrollmentStepUpSessionContext(
	ctx context.Context,
	userID uint,
	sessionID uuid.UUID,
	currentPassword, totpCode string,
) error {
	return s.verifyStepUpSessionContext(ctx, userID, sessionID, currentPassword, totpCode, true)
}

func (s *AuthService) verifyStepUpSessionContext(
	ctx context.Context,
	userID uint,
	sessionID uuid.UUID,
	currentPassword, totpCode string,
	allowAdminUnlock bool,
) error {
	if ctx == nil {
		ctx = context.Background()
	}
	attemptScope := twoFAUserScope(userID)
	if err := s.Check2FAAttempt(ctx, attemptScope); err != nil {
		return err
	}

	if len(currentPassword) > appcrypto.MaxPasswordBytes {
		return ErrPasswordTooLong
	}

	user, err := s.userRepo.FindByID(userID)
	if err != nil {
		return err
	}
	if user == nil {
		return ErrUserNotFound
	}
	if !user.IsActive {
		return ErrAccountDeactivated
	}

	if user.HasLocalPassword {
		if currentPassword == "" {
			return ErrInvalidPassword
		}
		ok, _, verifyErr := appcrypto.VerifyPasswordContext(ctx, user.Password, currentPassword)
		if verifyErr != nil {
			if errors.Is(verifyErr, context.Canceled) || errors.Is(verifyErr, context.DeadlineExceeded) {
				return verifyErr
			}
			if limitErr := s.record2FAFailureWithTTL(ctx, attemptScope, twoFAUserLockoutTTL); limitErr != nil {
				return limitErr
			}
			return ErrInvalidPassword
		}
		if !ok {
			if limitErr := s.record2FAFailureWithTTL(ctx, attemptScope, twoFAUserLockoutTTL); limitErr != nil {
				return limitErr
			}
			return ErrInvalidPassword
		}
	} else {
		if sessionID == uuid.Nil || s.sessionRepo == nil || s.isSessionRevokedInCache(ctx, sessionID) {
			return ErrStepUpReauthRequired
		}
		session, sessErr := s.sessionRepo.FindByID(sessionID)
		if sessErr != nil {
			return sessErr
		}
		now := time.Now()
		nowUTC := now.UTC()
		if session == nil ||
			session.UserID != userID ||
			session.RevokedAt != nil ||
			now.After(session.ExpiresAt) {
			return ErrStepUpReauthRequired
		}
		hasFreshInitialSession := !session.CreatedAt.IsZero() &&
			now.Sub(session.CreatedAt) <= stepUpFreshSessionWindow &&
			session.StepUpVerifiedAt != nil &&
			!session.StepUpVerifiedAt.IsZero() &&
			now.Sub(*session.StepUpVerifiedAt) <= stepUpFreshSessionWindow &&
			!session.StepUpVerifiedAt.After(now.Add(stepUpClockSkewTolerance))
		hasPasskeyStepUp := session.StepUpReverifiedAt != nil &&
			!session.StepUpReverifiedAt.IsZero() &&
			now.Sub(*session.StepUpReverifiedAt) <= stepUpFreshSessionWindow &&
			!session.StepUpReverifiedAt.After(now.Add(stepUpClockSkewTolerance))
		hasAdminStepUpUnlock := allowAdminUnlock && user.StepUpUnlockUntil != nil && nowUTC.Before(*user.StepUpUnlockUntil)
		if !hasFreshInitialSession && !hasPasskeyStepUp && !hasAdminStepUpUnlock {
			return ErrStepUpReauthRequired
		}
	}

	if user.TOTPEnabled {
		if strings.TrimSpace(totpCode) == "" {
			return Err2FARequired
		}
		valid, backupIdx, hashes, err := s.checkTOTPOrBackupCode(ctx, user, totpCode)
		if err != nil {
			return err
		}
		if !valid {
			if limitErr := s.record2FAFailureWithTTL(ctx, attemptScope, twoFAUserLockoutTTL); limitErr != nil {
				return limitErr
			}
			return ErrInvalid2FACode
		}
		if backupIdx >= 0 {
			if err := s.consumeBackupCodeAtomic(ctx, user, totpCode, backupIdx, hashes); err != nil {
				return err
			}
		}
	}

	s.clear2FAAttempts(ctx, attemptScope)
	return nil
}

// MarkSessionStepUpVerified records an explicit post-login step-up verification timestamp
// (e.g. from FIDO2/Passkey UV=1 assertion) on an active, unrevoked session owned by userID.
func (s *AuthService) MarkSessionStepUpVerified(ctx context.Context, userID uint, sessionID uuid.UUID, verifiedAt time.Time) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if sessionID == uuid.Nil || s.sessionRepo == nil || s.isSessionRevokedInCache(ctx, sessionID) {
		return ErrStepUpReauthRequired
	}
	user, err := s.userRepo.FindByID(userID)
	if err != nil {
		return err
	}
	if user == nil {
		return ErrUserNotFound
	}
	if !user.IsActive {
		return ErrAccountDeactivated
	}
	session, err := s.sessionRepo.FindByID(sessionID)
	if err != nil {
		return err
	}
	now := time.Now()
	if session == nil || session.UserID != userID || session.RevokedAt != nil || now.After(session.ExpiresAt) {
		return ErrStepUpReauthRequired
	}
	if verifiedAt.IsZero() {
		verifiedAt = now.UTC()
	}
	return s.sessionRepo.UpdateStepUpReverifiedAt(sessionID, verifiedAt.UTC())
}

// ChangePasswordWithOptions updates (or initializes for passwordless SSO accounts)
// the user's local password after verifying step-up re-authentication via
// VerifyStepUpSessionContext (sharing the unified twoFAUserScope(userID)
// 5-failure / 15m lockout bucket with Disable2FA and Login2FA):
//   - Local-password accounts (HasLocalPassword == true) require a valid non-empty CurrentPassword.
//   - Passwordless SSO accounts (HasLocalPassword == false) require an active, unrevoked
//     current session created within the last 10 minutes (otherwise ErrStepUpReauthRequired),
//     and flip HasLocalPassword = true once the new local password is saved.
//   - Whenever TOTPEnabled is true, both account types require a valid live TOTP or backup code.
//
// Revokes other sessions by default and revokes Personal Access Tokens when enabled
// (defaults to matching revoke_other_sessions, overridable via opts.RevokeAPITokens).
func (s *AuthService) ChangePasswordWithOptions(
	ctx context.Context,
	userID uint,
	currentSessionID uuid.UUID,
	req *models.ChangePasswordRequest,
	opts ChangePasswordOptions,
) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if req == nil {
		return ErrInvalidPassword
	}

	totpCode := strings.TrimSpace(opts.TOTPCode)
	if totpCode == "" {
		totpCode = strings.TrimSpace(req.TOTPCode)
	}

	if err := s.VerifyFactorEnrollmentStepUpSessionContext(ctx, userID, currentSessionID, req.CurrentPassword, totpCode); err != nil {
		return err
	}

	// Reload after VerifyStepUpSessionContext so any atomically consumed one-time
	// backup code is preserved when we persist the updated password hash.
	user, err := s.userRepo.FindByID(userID)
	if err != nil {
		return err
	}
	if user == nil {
		return ErrUserNotFound
	}

	hashedPassword, err := hashPasswordContext(ctx, req.NewPassword)
	if err != nil {
		return err
	}

	wasPasswordless := !user.HasLocalPassword
	user.Password = hashedPassword
	user.HasLocalPassword = true
	user.StepUpUnlockUntil = nil
	if err := s.updateUserColumns(user, map[string]any{
		"password":             hashedPassword,
		"has_local_password":   true,
		"step_up_unlock_until": nil,
	}); err != nil {
		return fmt.Errorf("failed to update password: %w", err)
	}

	revokeOthers := req.ShouldRevokeOtherSessions()
	if revokeOthers {
		if err := s.RevokeOtherSessions(ctx, userID, currentSessionID); err != nil {
			return fmt.Errorf("password changed but failed to revoke other sessions: %w", err)
		}
	}

	revokePATs := revokeOthers
	if opts.RevokeAPITokens != nil {
		revokePATs = *opts.RevokeAPITokens
	}
	if revokePATs && s.tokenRevoker != nil {
		if err := s.tokenRevoker.RevokeAllForUser(userID); err != nil {
			return fmt.Errorf("password changed but failed to revoke API tokens: %w", err)
		}
	}

	actor := auditActorFromContext(ctx)
	s.recordAudit(user.ID, user.Username, "auth.password.change", user.Email, actor.IP, map[string]any{
		"revoke_other_sessions": revokeOthers,
		"revoke_api_tokens":     revokePATs,
		"initial_local_set":     wasPasswordless,
	})

	return nil
}

func (s *AuthService) Setup2FA(userID uint) (secret string, otpauthURL string, err error) {
	user, err := s.userRepo.FindByID(userID)
	if err != nil {
		return "", "", err
	}
	if user == nil {
		return "", "", ErrUserNotFound
	}
	if user.TOTPEnabled {
		return "", "", Err2FAAlreadyEnabled
	}

	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      totpIssuer,
		AccountName: user.Email,
	})
	if err != nil {
		return "", "", fmt.Errorf("failed to generate TOTP key: %w", err)
	}

	totpKey, err := s.totpEncryptionKey()
	if err != nil {
		return "", "", fmt.Errorf("failed to derive TOTP encryption key: %w", err)
	}

	encryptedSecret, err := appcrypto.EncryptBytes(
		totpKey,
		totpAAD(user.ID),
		[]byte(key.Secret()),
	)
	if err != nil {
		return "", "", fmt.Errorf("failed to encrypt TOTP secret: %w", err)
	}

	user.TOTPSecret = encryptedSecret
	user.TOTPEnabled = false
	if err := s.updateUserColumns(user, map[string]any{
		"totp_secret":  encryptedSecret,
		"totp_enabled": false,
	}); err != nil {
		return "", "", fmt.Errorf("failed to save TOTP secret: %w", err)
	}

	return key.Secret(), key.URL(), nil
}

func (s *AuthService) VerifyAndEnable2FA(userID uint, code string) ([]string, error) {
	return s.VerifyAndEnable2FAWithContext(context.Background(), userID, code)
}

func (s *AuthService) VerifyAndEnable2FAWithContext(ctx context.Context, userID uint, code string) ([]string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	enableScope := twoFAEnableScope(userID)
	userScope := twoFAUserScope(userID)

	if err := s.Check2FAAttempt(ctx, enableScope); err != nil {
		return nil, err
	}
	if err := s.Check2FAAttempt(ctx, userScope); err != nil {
		return nil, err
	}

	user, err := s.userRepo.FindByID(userID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, ErrUserNotFound
	}
	if user.TOTPEnabled {
		return nil, Err2FAAlreadyEnabled
	}
	if user.TOTPSecret == "" {
		return nil, Err2FANotSetup
	}

	totpKey, err := s.totpEncryptionKey()
	if err != nil {
		return nil, fmt.Errorf("failed to derive TOTP encryption key: %w", err)
	}

	secretBytes, err := appcrypto.DecryptBytes(
		totpKey,
		totpAAD(user.ID),
		user.TOTPSecret,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt TOTP secret: %w", err)
	}
	defer clear(secretBytes)

	cleanCode := strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if !totp.Validate(cleanCode, string(secretBytes)) {
		enableErr := s.record2FAFailureWithTTL(ctx, enableScope, twoFAUserLockoutTTL)
		userErr := s.record2FAFailureWithTTL(ctx, userScope, twoFAUserLockoutTTL)
		if errors.Is(enableErr, ErrTooMany2FAAttempts) || errors.Is(userErr, ErrTooMany2FAAttempts) {
			return nil, ErrTooMany2FAAttempts
		}
		return nil, ErrInvalid2FACode
	}

	if err := s.consumeTOTPCode(ctx, user.ID, cleanCode); err != nil {
		return nil, err
	}

	pepper, err := s.backupCodePepper()
	if err != nil {
		return nil, fmt.Errorf("failed to derive backup code pepper: %w", err)
	}

	plaintextCodes, hashedCodes, err := generateBackupCodes(pepper, backupCodeCount)
	if err != nil {
		return nil, fmt.Errorf("failed to generate backup codes: %w", err)
	}

	encodedHashes, err := json.Marshal(hashedCodes)
	if err != nil {
		return nil, fmt.Errorf("failed to encode backup codes: %w", err)
	}

	user.BackupCodes = string(encodedHashes)
	user.TOTPEnabled = true
	if err := s.updateUserColumns(user, map[string]any{
		"backup_codes": string(encodedHashes),
		"totp_enabled": true,
	}); err != nil {
		return nil, fmt.Errorf("failed to enable 2FA: %w", err)
	}

	s.clear2FAAttempts(ctx, enableScope)
	actor := auditActorFromContext(ctx)
	s.recordAudit(user.ID, user.Username, "auth.2fa.enable", user.Email, actor.IP, map[string]any{
		"backup_codes_generated": len(plaintextCodes),
	})

	return plaintextCodes, nil
}

func (s *AuthService) Disable2FA(userID uint, password, code string) error {
	return s.Disable2FAWithSessionContext(context.Background(), userID, uuid.Nil, password, code)
}

func (s *AuthService) Disable2FAWithContext(ctx context.Context, userID uint, password, code string) error {
	return s.Disable2FAWithSessionContext(ctx, userID, uuid.Nil, password, code)
}

// Disable2FAWithSessionContext disables 2FA after verifying unified step-up
// re-authentication via VerifyStepUpSessionContext:
//   - Local-password accounts (HasLocalPassword == true) require both a valid password
//     and a valid live TOTP or single-use backup code.
//   - Passwordless SSO accounts (HasLocalPassword == false) require both a fresh active
//     session (<= 10m) and a valid live TOTP or single-use backup code.
func (s *AuthService) Disable2FAWithSessionContext(
	ctx context.Context,
	userID uint,
	sessionID uuid.UUID,
	password, code string,
) error {
	if ctx == nil {
		ctx = context.Background()
	}
	attemptScope := twoFAUserScope(userID)

	if err := s.Check2FAAttempt(ctx, attemptScope); err != nil {
		return err
	}

	user, err := s.userRepo.FindByID(userID)
	if err != nil {
		return err
	}
	if user == nil {
		return ErrUserNotFound
	}
	if !user.TOTPEnabled {
		return Err2FANotEnabled
	}

	if err := s.VerifyStepUpSessionContext(ctx, userID, sessionID, password, code); err != nil {
		return err
	}

	// Reload user after VerifyStepUpSessionContext (which atomically consumes any
	// one-time backup code before we persist the disable update).
	user, err = s.userRepo.FindByID(userID)
	if err != nil {
		return err
	}
	if user == nil {
		return ErrUserNotFound
	}
	if !user.TOTPEnabled {
		return Err2FANotEnabled
	}

	user.TOTPSecret = ""
	user.BackupCodes = ""
	user.TOTPEnabled = false
	if err := s.updateUserColumns(user, map[string]any{
		"totp_secret":  "",
		"backup_codes": "",
		"totp_enabled": false,
	}); err != nil {
		return fmt.Errorf("failed to disable 2FA: %w", err)
	}

	s.clear2FAAttempts(ctx, attemptScope)
	actor := auditActorFromContext(ctx)
	s.recordAudit(user.ID, user.Username, "auth.2fa.disable", user.Email, actor.IP, nil)
	return nil
}

func (s *AuthService) GetUserByID(id uint) (*models.User, error) {
	user, err := s.userRepo.FindByID(id)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, ErrUserNotFound
	}
	return user, nil
}

// IssueSessionForUser creates a persistent DB session and signed JWT token for an authenticated user,
// stamping StepUpVerifiedAt = now (used by Passkeys, Setup Wizard, and interactive logins).
func (s *AuthService) IssueSessionForUser(user *models.User, userAgent, ipAddress string) (*models.AuthResponse, string, error) {
	now := time.Now().UTC()
	return s.IssueSessionForUserWithStepUp(user, userAgent, ipAddress, &now)
}

// IssueSessionForUserWithStepUp creates a persistent DB session and signed JWT token with an
// explicit StepUpVerifiedAt timestamp (or nil when the authentication event did NOT prove fresh
// interactive re-authentication, e.g., silent OIDC re-issue with stale auth_time or silent
// ForwardAuth proxy-header re-login).
func (s *AuthService) IssueSessionForUserWithStepUp(
	user *models.User,
	userAgent, ipAddress string,
	stepUpVerifiedAt *time.Time,
) (*models.AuthResponse, string, error) {
	if user == nil {
		return nil, "", ErrUserNotFound
	}
	if !user.IsActive {
		return nil, "", ErrAccountDeactivated
	}

	token, err := s.createSessionAndTokenWithStepUp(user, userAgent, ipAddress, stepUpVerifiedAt)
	if err != nil {
		return nil, "", err
	}

	resp := &models.AuthResponse{
		Token: token,
		User:  user.ToResponse(),
	}
	return resp, token, nil
}

// HasActiveOrRecentSessionForUser reports whether userID currently has any active unrevoked
// session OR had a session revoked within window. Used by ForwardAuth login to ensure silent
// proxy-header re-login or logout+re-login loops cannot infinitely refresh StepUpVerifiedAt.
func (s *AuthService) HasActiveOrRecentSessionForUser(ctx context.Context, userID uint, window time.Duration) (bool, error) {
	if userID == 0 || s.sessionRepo == nil {
		return false, nil
	}
	active, err := s.sessionRepo.FindActiveByUserID(userID)
	if err != nil {
		return true, err // fail closed
	}
	if len(active) > 0 {
		return true, nil
	}
	if window > 0 && s.hasRecentUserSessionRevocation(ctx, userID) {
		return true, nil
	}
	return false, nil
}

func (s *AuthService) createSessionAndToken(user *models.User, userAgent, ip string) (string, error) {
	now := time.Now().UTC()
	return s.createSessionAndTokenWithStepUp(user, userAgent, ip, &now)
}

func (s *AuthService) createSessionAndTokenWithStepUp(user *models.User, userAgent, ip string, stepUpVerifiedAt *time.Time) (string, error) {
	now := time.Now()
	expiresAt := now.Add(s.TokenDuration())
	sessionID := uuid.New()

	var stepUpCopy *time.Time
	if stepUpVerifiedAt != nil && !stepUpVerifiedAt.IsZero() {
		t := stepUpVerifiedAt.UTC()
		stepUpCopy = &t
	}

	session := &models.Session{
		ID:               sessionID,
		UserID:           user.ID,
		UserAgent:        truncateString(userAgent, 512),
		IPAddress:        truncateString(ip, 64),
		LastUsedAt:       now,
		ExpiresAt:        expiresAt,
		StepUpVerifiedAt: stepUpCopy,
	}

	if err := s.sessionRepo.Create(session); err != nil {
		return "", fmt.Errorf("failed to create session: %w", err)
	}

	role := user.Role
	if role == "" {
		role = models.RoleUser
	}

	claims := jwtClaims{
		UserID:   user.ID,
		Role:     role,
		Email:    user.Email,
		Username: user.Username,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        sessionID.String(),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			IssuedAt:  jwt.NewNumericDate(now),
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString([]byte(s.Config.JWT.Secret))
	if err != nil {
		return "", fmt.Errorf("failed to sign token: %w", err)
	}
	return signed, nil
}

func (s *AuthService) parseJWT(tokenString string, allowExpired bool) (*jwtClaims, uuid.UUID, error) {
	opts := []jwt.ParserOption{
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
	}
	if allowExpired {
		opts = append(opts, jwt.WithoutClaimsValidation())
	}

	claims := &jwtClaims{}
	token, err := jwt.ParseWithClaims(tokenString, claims, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, ErrInvalidToken
		}
		return []byte(s.Config.JWT.Secret), nil
	}, opts...)
	if err != nil || !token.Valid {
		return nil, uuid.Nil, ErrInvalidToken
	}

	sessionID, err := uuid.Parse(claims.ID)
	if err != nil || sessionID == uuid.Nil || claims.UserID == 0 {
		return nil, uuid.Nil, ErrInvalidToken
	}

	return claims, sessionID, nil
}

func (s *AuthService) isSessionRevokedInCache(ctx context.Context, sessionID uuid.UUID) bool {
	if s.redisClient != nil {
		exists, redisErr := s.redisClient.Exists(ctx, revokedSessionKey(sessionID)).Result()
		return redisErr == nil && exists > 0
	}
	s.attemptsMu.Lock()
	defer s.attemptsMu.Unlock()
	if s.localRevokedSessions == nil {
		return false
	}
	exp, ok := s.localRevokedSessions[sessionID]
	if !ok {
		return false
	}
	if !time.Now().Before(exp) {
		delete(s.localRevokedSessions, sessionID)
		return false
	}
	return true
}

func (s *AuthService) cacheRevokedSession(ctx context.Context, sessionID uuid.UUID, expiresAt time.Time) {
	ttl := time.Until(expiresAt)
	if ttl <= 0 {
		return
	}
	if s.redisClient != nil {
		_ = s.redisClient.Set(ctx, revokedSessionKey(sessionID), "1", ttl).Err()
		return
	}
	s.attemptsMu.Lock()
	defer s.attemptsMu.Unlock()
	if s.localRevokedSessions == nil {
		s.localRevokedSessions = make(map[uuid.UUID]time.Time)
	}
	now := time.Now()
	limit := localAuthMapLimit
	if limit <= 0 {
		limit = maxLocalAuthMapEntries
	}
	if len(s.localRevokedSessions) > 2048 {
		pruneExpiredOrOldestTimeMap(s.localRevokedSessions, now, limit)
	}
	s.localRevokedSessions[sessionID] = expiresAt
}

func recentUserRevocationKey(userID uint) string {
	return fmt.Sprintf("auth:recent_session_revoked:%d", userID)
}

func (s *AuthService) recordUserSessionRevocation(ctx context.Context, userID uint, window time.Duration) {
	if userID == 0 || window <= 0 {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if s.redisClient != nil {
		_ = s.redisClient.Set(ctx, recentUserRevocationKey(userID), "1", window).Err()
		return
	}
	s.attemptsMu.Lock()
	defer s.attemptsMu.Unlock()
	if s.localRecentUserRevocations == nil {
		s.localRecentUserRevocations = make(map[uint]time.Time)
	}
	now := time.Now()
	limit := localAuthMapLimit
	if limit <= 0 {
		limit = maxLocalAuthMapEntries
	}
	if len(s.localRecentUserRevocations) > 2048 {
		pruneExpiredOrOldestTimeMap(s.localRecentUserRevocations, now, limit)
	}
	s.localRecentUserRevocations[userID] = now.Add(window)
}

func (s *AuthService) hasRecentUserSessionRevocation(ctx context.Context, userID uint) bool {
	if userID == 0 {
		return false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if s.redisClient != nil {
		exists, redisErr := s.redisClient.Exists(ctx, recentUserRevocationKey(userID)).Result()
		if redisErr != nil {
			// Fail closed on Redis errors so ForwardAuth cannot falsely refresh step-up.
			return true
		}
		return exists > 0
	}
	s.attemptsMu.Lock()
	defer s.attemptsMu.Unlock()
	if s.localRecentUserRevocations == nil {
		return false
	}
	exp, ok := s.localRecentUserRevocations[userID]
	if !ok {
		return false
	}
	if !time.Now().Before(exp) {
		delete(s.localRecentUserRevocations, userID)
		return false
	}
	return true
}

// checkTOTPOrBackupCode validates a TOTP code or a backup code against the user.
// Returns (valid, matchedBackupIndex, parsedBackupHashes, err).
// matchedBackupIndex is -1 if matched via TOTP or if invalid.
func (s *AuthService) checkTOTPOrBackupCode(ctx context.Context, user *models.User, code string) (bool, int, []string, error) {
	cleanCode := strings.TrimSpace(code)
	if cleanCode == "" {
		return false, -1, nil, nil
	}

	if user.TOTPSecret != "" {
		totpKey, err := s.totpEncryptionKey()
		if err != nil {
			return false, -1, nil, fmt.Errorf("failed to derive TOTP encryption key: %w", err)
		}
		secretBytes, err := appcrypto.DecryptBytes(
			totpKey,
			totpAAD(user.ID),
			user.TOTPSecret,
		)
		if err != nil {
			return false, -1, nil, fmt.Errorf("failed to decrypt TOTP secret: %w", err)
		}
		totpCandidate := strings.ReplaceAll(cleanCode, " ", "")
		matchedTOTP := totp.Validate(totpCandidate, string(secretBytes))
		clear(secretBytes)
		if matchedTOTP {
			if err := s.consumeTOTPCode(ctx, user.ID, totpCandidate); err != nil {
				if errors.Is(err, ErrInvalid2FACode) {
					return false, -1, nil, nil
				}
				return false, -1, nil, err
			}
			return true, -1, nil, nil
		}
	}

	matchedIdx, hashes, err := s.matchBackupCodeInRawJSON(user.BackupCodes, cleanCode)
	if err != nil {
		return false, -1, nil, err
	}
	if matchedIdx >= 0 {
		return true, matchedIdx, hashes, nil
	}
	return false, -1, hashes, nil
}

func (s *AuthService) matchBackupCodeInRawJSON(rawBackupCodes, cleanCode string) (int, []string, error) {
	if rawBackupCodes == "" {
		return -1, nil, nil
	}

	var hashes []string
	if err := json.Unmarshal([]byte(rawBackupCodes), &hashes); err != nil {
		return -1, nil, nil
	}

	pepper, err := s.backupCodePepper()
	if err != nil {
		return -1, nil, fmt.Errorf("failed to derive backup code pepper: %w", err)
	}

	if matchedIdx := matchBackupCodeWithPepper(pepper, cleanCode, hashes); matchedIdx >= 0 {
		return matchedIdx, hashes, nil
	}

	// Fallback: verify against previous master key pepper(s) so rotating ENCRYPTION_KEY
	// never invalidates existing 2FA backup codes.
	fallbacks := s.fallbackBackupCodePeppers(pepper)
	for _, fbPepper := range fallbacks {
		matchedIdx := matchBackupCodeWithPepper(fbPepper, cleanCode, hashes)
		clear(fbPepper)
		if matchedIdx >= 0 {
			for _, rem := range fallbacks {
				clear(rem)
			}
			return matchedIdx, hashes, nil
		}
	}

	return -1, hashes, nil
}

func matchBackupCodeWithPepper(pepper []byte, cleanCode string, hashes []string) int {
	candidateMAC := computeBackupCodeMAC(pepper, cleanCode)
	matchedIdx := -1
	for i, storedHash := range hashes {
		storedMAC, decErr := hex.DecodeString(storedHash)
		if decErr != nil {
			continue
		}
		if hmac.Equal(storedMAC, candidateMAC) {
			matchedIdx = i
		}
	}
	return matchedIdx
}

func hashPassword(password string) (string, error) {
	return hashPasswordContext(context.Background(), password)
}

func hashPasswordContext(ctx context.Context, password string) (string, error) {
	hashed, err := appcrypto.HashPasswordContext(ctx, password)
	if err != nil {
		if errors.Is(err, appcrypto.ErrPasswordTooLong) {
			return "", ErrPasswordTooLong
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return "", err
		}
		return "", fmt.Errorf("failed to hash password: %w", err)
	}
	return hashed, nil
}

func generateRandomHex(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func generateBackupCodes(pepper []byte, count int) (plaintext []string, hashes []string, err error) {
	plaintext = make([]string, 0, count)
	hashes = make([]string, 0, count)

	for i := 0; i < count; i++ {
		code, genErr := generateSingleBackupCode()
		if genErr != nil {
			return nil, nil, genErr
		}
		plaintext = append(plaintext, code)
		hashes = append(hashes, hashBackupCode(pepper, code))
	}
	return plaintext, hashes, nil
}

func generateSingleBackupCode() (string, error) {
	const rawLen = 8
	chars := make([]byte, rawLen)
	alphabetLen := byte(len(backupCodeAlphabet))
	maxUnbiased := 255 - (256 % int(alphabetLen))

	buf := make([]byte, 16)
	pos := 0
	for pos < rawLen {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			if int(b) > maxUnbiased {
				continue
			}
			chars[pos] = backupCodeAlphabet[b%alphabetLen]
			pos++
			if pos == rawLen {
				break
			}
		}
	}
	return string(chars[:4]) + "-" + string(chars[4:]), nil
}

func normalizeBackupCode(code string) string {
	cleaned := strings.ToUpper(strings.TrimSpace(code))
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	cleaned = strings.ReplaceAll(cleaned, " ", "")
	return cleaned
}

func computeBackupCodeMAC(pepper []byte, code string) []byte {
	mac := hmac.New(sha256.New, pepper)
	mac.Write([]byte(normalizeBackupCode(code)))
	return mac.Sum(nil)
}

func hashBackupCode(pepper []byte, code string) string {
	return hex.EncodeToString(computeBackupCodeMAC(pepper, code))
}

func truncateString(s string, maxLen int) string {
	if maxLen <= 0 {
		return ""
	}
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "")
	}
	if len(s) <= maxLen {
		return s
	}
	n := 0
	for n < len(s) {
		_, size := utf8.DecodeRuneInString(s[n:])
		if size <= 0 || n+size > maxLen {
			break
		}
		n += size
	}
	return s[:n]
}
