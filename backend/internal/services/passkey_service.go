package services

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	appcrypto "github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const (
	passkeyCeremonyTTL  = 5 * time.Minute
	passkeyMaxNameRunes = 120
	passkeyHandlePrefix = "0x40-user-"
)

var (
	ErrPasskeyDisabled          = errors.New("passkey authentication is disabled")
	ErrPasskeyNotFound          = errors.New("passkey not found")
	ErrPasskeyCeremonyInvalid   = errors.New("passkey ceremony expired or invalid")
	ErrPasskeyNoCredentials     = errors.New("no passkeys registered for this account")
	ErrPasskeyCloneDetected     = errors.New("authenticator clone warning detected")
	ErrPasskeyAlreadyRegistered = errors.New("this passkey is already registered")
	ErrPasskeyVerifyFailed      = errors.New("passkey verification failed")
)

// PasskeyStore abstracts persistence for WebAuthn credentials.
type PasskeyStore interface {
	Create(cred *models.PasskeyCredential) error
	ListByUserID(userID uint) ([]models.PasskeyCredential, error)
	FindByCredentialID(credentialID string) (*models.PasskeyCredential, error)
	UpdateCredentialJSON(id uuid.UUID, credentialJSON string, signCount uint32, lastUsedAt time.Time) error
	DeleteByIDAndUserID(id uuid.UUID, userID uint) (bool, error)
}

// atomicPasskeyStore is optionally implemented by PasskeyStore implementations
// (including *repositories.PasskeyRepository) to atomically compare-and-swap sign_count
// against concurrent replay or counter downgrades.
type atomicPasskeyStore interface {
	UpdateCredentialJSONAtomic(id uuid.UUID, prevSignCount, newSignCount uint32, credentialJSON string, lastUsedAt time.Time) (bool, error)
}

// PasskeyUserStore abstracts user lookup operations required by PasskeyService.
type PasskeyUserStore interface {
	FindByID(id uint) (*models.User, error)
	FindByEmail(email string) (*models.User, error)
}

type passkeyUserColumnUpdater interface {
	UpdateColumns(id uint, updates map[string]any) error
}

var (
	_ PasskeyStore       = (*repositories.PasskeyRepository)(nil)
	_ atomicPasskeyStore = (*repositories.PasskeyRepository)(nil)
	_ PasskeyUserStore   = (*repositories.UserRepository)(nil)
)

// PasskeyConfig configures WebAuthn Relying Party settings.
// When RPID is empty, RPID and RPOrigins are derived dynamically from each request's
// Origin/Host headers and strictly validated against AllowedOrigins / RPOrigins (fail-closed).
type PasskeyConfig struct {
	Disabled       bool
	RPDisplayName  string
	RPID           string
	RPOrigins      []string
	AllowedOrigins []string
	// DummyIDSecret seeds deterministic synthetic credential IDs for unknown/disabled emails
	// in BeginLogin so repeated probes cannot distinguish real vs nonexistent accounts (SEC-31).
	DummyIDSecret []byte
}

type passkeyCeremonyRecord struct {
	UserID       uint                 `json:"user_id"`
	Purpose      string               `json:"purpose,omitempty"`
	Discoverable bool                 `json:"discoverable"`
	Dummy        bool                 `json:"dummy,omitempty"`
	RPID         string               `json:"rp_id"`
	RPOrigins    []string             `json:"rp_origins"`
	Session      webauthn.SessionData `json:"session"`
}

// PasskeyService implements FIDO2 / WebAuthn passkey registration, management, and login
// (including usernameless/discoverable resident-key login).
type PasskeyService struct {
	passkeyRepo   PasskeyStore
	userRepo      PasskeyUserStore
	sessionIssuer SessionIssuer
	stepUpMarker  func(context.Context, uint, uuid.UUID, time.Time) error
	audit         AuditRecorder
	ceremonies    *ephemeralStore
	cfg           PasskeyConfig

	dummyMu    sync.RWMutex
	dummyIDKey []byte
}

func derivePasskeyDummyKey(secret []byte) []byte {
	if len(secret) == 0 {
		rnd := make([]byte, 32)
		_, _ = rand.Read(rnd)
		secret = rnd
	}
	if derived, err := appcrypto.DeriveSubkeyFromSecret(secret, appcrypto.PurposePasskeyDummyID); err == nil {
		return derived
	}
	sum := sha256.Sum256(append([]byte(appcrypto.PurposePasskeyDummyID+":"), secret...))
	out := make([]byte, len(sum))
	copy(out, sum[:])
	return out
}

func NewPasskeyService(
	passkeyRepo PasskeyStore,
	userRepo PasskeyUserStore,
	sessionIssuer SessionIssuer,
	redisClient *redis.Client,
	cfg PasskeyConfig,
) *PasskeyService {
	return &PasskeyService{
		passkeyRepo:   passkeyRepo,
		userRepo:      userRepo,
		sessionIssuer: sessionIssuer,
		ceremonies:    newEphemeralStore(redisClient, "webauthn:ceremony:"),
		cfg:           cfg,
		dummyIDKey:    derivePasskeyDummyKey(cfg.DummyIDSecret),
	}
}

// SetDummyIDSecret configures the secret used to derive deterministic synthetic passkey
// credential IDs via HKDF("passkey-dummy-id") + HMAC-SHA256(email) (SEC-31).
func (s *PasskeyService) SetDummyIDSecret(secret []byte) {
	if s == nil || len(secret) == 0 {
		return
	}
	derived := derivePasskeyDummyKey(secret)
	s.dummyMu.Lock()
	if len(s.dummyIDKey) > 0 {
		clear(s.dummyIDKey)
	}
	s.dummyIDKey = derived
	s.dummyMu.Unlock()
}

func (s *PasskeyService) deriveDummyCredentialID(normalizedEmail string) []byte {
	s.dummyMu.RLock()
	key := s.dummyIDKey
	s.dummyMu.RUnlock()
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("passkey-dummy-id:"))
	mac.Write([]byte(normalizedEmail))
	return mac.Sum(nil)
}

// SetAuditRecorder attaches an optional AuditRecorder for passkey security events.
func (s *PasskeyService) SetAuditRecorder(recorder AuditRecorder) {
	s.audit = recorder
}

// SetStepUpMarker attaches a callback that marks an active session as freshly
// step-up verified after a UV=1 WebAuthn assertion (used for passwordless ForwardAuth users).
func (s *PasskeyService) SetStepUpMarker(fn func(context.Context, uint, uuid.UUID, time.Time) error) {
	s.stepUpMarker = fn
}

// IsEnabled reports whether passkey authentication is enabled.
func (s *PasskeyService) IsEnabled() bool {
	return !s.cfg.Disabled
}

func (s *PasskeyService) recordAudit(actorID uint, actorUsername, action, target, ip string, metadata map[string]any) {
	if s.audit != nil {
		s.audit.Record(actorID, actorUsername, action, target, ip, metadata)
	}
}

// BeginRegistration initiates a WebAuthn registration ceremony for the authenticated user.
func (s *PasskeyService) BeginRegistration(
	ctx context.Context,
	userID uint,
	reqOrigin string,
	reqHost string,
	reqScheme string,
) (*protocol.CredentialCreation, string, error) {
	if !s.IsEnabled() {
		return nil, "", ErrPasskeyDisabled
	}

	user, err := s.userRepo.FindByID(userID)
	if err != nil {
		return nil, "", fmt.Errorf("failed to load user: %w", err)
	}
	if user == nil {
		return nil, "", ErrUserNotFound
	}
	if !user.IsActive {
		return nil, "", ErrAccountDeactivated
	}

	storedCreds, err := s.passkeyRepo.ListByUserID(user.ID)
	if err != nil {
		return nil, "", fmt.Errorf("failed to list existing passkeys: %w", err)
	}
	waUser := buildWebAuthnUser(user, storedCreds)

	wa, rpID, rpOrigins, err := s.buildWebAuthn(reqOrigin, reqHost, reqScheme)
	if err != nil {
		return nil, "", fmt.Errorf("failed to initialize webauthn relying party: %w", err)
	}

	exclusions := make([]protocol.CredentialDescriptor, 0, len(waUser.creds))
	for i := range waUser.creds {
		exclusions = append(exclusions, waUser.creds[i].Descriptor())
	}

	opts := []webauthn.RegistrationOption{
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementPreferred),
	}
	if len(exclusions) > 0 {
		opts = append(opts, webauthn.WithExclusions(exclusions))
	}

	creation, session, err := wa.BeginRegistration(waUser, opts...)
	if err != nil {
		return nil, "", fmt.Errorf("failed to begin passkey registration: %w", err)
	}

	ceremonyID, err := generateRandomBase64URL(32)
	if err != nil {
		return nil, "", err
	}

	rec := passkeyCeremonyRecord{
		UserID:    user.ID,
		RPID:      rpID,
		RPOrigins: rpOrigins,
		Session:   *session,
	}
	encoded, err := json.Marshal(rec)
	if err != nil {
		return nil, "", fmt.Errorf("failed to serialize ceremony state: %w", err)
	}
	if err := s.ceremonies.Set(ctx, "reg:"+ceremonyID, encoded, passkeyCeremonyTTL); err != nil {
		return nil, "", fmt.Errorf("failed to store passkey ceremony state: %w", err)
	}

	return creation, ceremonyID, nil
}

// FinishRegistration verifies a browser WebAuthn attestation response and stores the new passkey.
func (s *PasskeyService) FinishRegistration(
	ctx context.Context,
	userID uint,
	ceremonyID string,
	name string,
	rawCredentialJSON []byte,
	ipAddress string,
) (*models.PasskeyInfo, error) {
	if !s.IsEnabled() {
		return nil, ErrPasskeyDisabled
	}
	ceremonyID = strings.TrimSpace(ceremonyID)
	if ceremonyID == "" || len(rawCredentialJSON) == 0 {
		return nil, ErrPasskeyCeremonyInvalid
	}

	rawRec, found, err := s.ceremonies.Take(ctx, "reg:"+ceremonyID)
	if err != nil {
		return nil, fmt.Errorf("failed to load passkey ceremony state: %w", err)
	}
	if !found {
		return nil, ErrPasskeyCeremonyInvalid
	}

	var rec passkeyCeremonyRecord
	if err := json.Unmarshal(rawRec, &rec); err != nil {
		return nil, ErrPasskeyCeremonyInvalid
	}
	if rec.UserID != userID || (rec.Purpose != "" && rec.Purpose != "reg") {
		return nil, ErrPasskeyCeremonyInvalid
	}

	user, err := s.userRepo.FindByID(userID)
	if err != nil {
		return nil, fmt.Errorf("failed to load user: %w", err)
	}
	if user == nil {
		return nil, ErrUserNotFound
	}
	if !user.IsActive {
		return nil, ErrAccountDeactivated
	}

	storedCreds, err := s.passkeyRepo.ListByUserID(user.ID)
	if err != nil {
		return nil, fmt.Errorf("failed to load existing passkeys: %w", err)
	}
	waUser := buildWebAuthnUser(user, storedCreds)

	wa, err := s.newWebAuthnInstance(rec.RPID, rec.RPOrigins)
	if err != nil {
		return nil, fmt.Errorf("failed to restore webauthn relying party: %w", err)
	}

	parsedCreation, err := protocol.ParseCredentialCreationResponseBytes(rawCredentialJSON)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPasskeyVerifyFailed, err)
	}

	cred, err := wa.CreateCredential(waUser, rec.Session, parsedCreation)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPasskeyVerifyFailed, err)
	}
	// SEC-32: Explicitly verify User Verified (UV=1) on the current registration ceremony.
	if !parsedCreation.Response.AttestationObject.AuthData.Flags.HasUserVerified() {
		return nil, fmt.Errorf("%w: user verification (UV=1) is required", ErrPasskeyVerifyFailed)
	}

	credIDB64 := base64.RawURLEncoding.EncodeToString(cred.ID)
	existing, err := s.passkeyRepo.FindByCredentialID(credIDB64)
	if err != nil {
		return nil, fmt.Errorf("failed to check existing passkey: %w", err)
	}
	if existing != nil {
		return nil, ErrPasskeyAlreadyRegistered
	}

	credJSON, err := json.Marshal(cred)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize webauthn credential: %w", err)
	}

	cleanName := sanitizePasskeyName(name)
	record := &models.PasskeyCredential{
		ID:             uuid.New(),
		UserID:         user.ID,
		CredentialID:   credIDB64,
		Name:           cleanName,
		CredentialJSON: string(credJSON),
		SignCount:      cred.Authenticator.SignCount,
		CreatedAt:      time.Now().UTC(),
	}
	if err := s.passkeyRepo.Create(record); err != nil {
		return nil, fmt.Errorf("failed to persist passkey: %w", err)
	}
	if user.StepUpUnlockUntil != nil {
		if updater, ok := s.userRepo.(passkeyUserColumnUpdater); ok {
			if clearErr := updater.UpdateColumns(user.ID, map[string]any{
				"step_up_unlock_until": nil,
			}); clearErr != nil {
				return nil, fmt.Errorf("failed to clear temporary step-up unlock: %w", clearErr)
			}
		}
	}

	s.recordAudit(user.ID, user.Username, "auth.passkey.register", record.ID.String(), ipAddress, map[string]any{
		"passkey_id": record.ID.String(),
		"name":       record.Name,
	})

	info := record.ToInfo()
	return &info, nil
}

// ListPasskeys returns all passkeys registered by userID.
func (s *PasskeyService) ListPasskeys(userID uint) ([]models.PasskeyInfo, error) {
	creds, err := s.passkeyRepo.ListByUserID(userID)
	if err != nil {
		return nil, fmt.Errorf("failed to list passkeys: %w", err)
	}
	out := make([]models.PasskeyInfo, 0, len(creds))
	for i := range creds {
		out = append(out, creds[i].ToInfo())
	}
	return out, nil
}

// DeletePasskey removes a passkey owned by userID.
func (s *PasskeyService) DeletePasskey(userID uint, passkeyID uuid.UUID, ipAddress string) error {
	deleted, err := s.passkeyRepo.DeleteByIDAndUserID(passkeyID, userID)
	if err != nil {
		return fmt.Errorf("failed to delete passkey: %w", err)
	}
	if !deleted {
		return ErrPasskeyNotFound
	}

	username := ""
	if user, lookupErr := s.userRepo.FindByID(userID); lookupErr == nil && user != nil {
		username = user.Username
	}
	s.recordAudit(userID, username, "auth.passkey.delete", passkeyID.String(), ipAddress, map[string]any{
		"passkey_id": passkeyID.String(),
	})
	return nil
}

// BeginLogin initiates a WebAuthn authentication ceremony.
// When email is empty, a discoverable/usernameless resident-key passkey login is started;
// when email is supplied, the ceremony targets that account's registered passkeys.
func (s *PasskeyService) BeginLogin(
	ctx context.Context,
	email string,
	reqOrigin string,
	reqHost string,
	reqScheme string,
) (*protocol.CredentialAssertion, string, error) {
	if !s.IsEnabled() {
		return nil, "", ErrPasskeyDisabled
	}

	wa, rpID, rpOrigins, err := s.buildWebAuthn(reqOrigin, reqHost, reqScheme)
	if err != nil {
		return nil, "", fmt.Errorf("failed to initialize webauthn relying party: %w", err)
	}

	trimmedEmail := strings.ToLower(strings.TrimSpace(email))
	var (
		assertion *protocol.CredentialAssertion
		session   *webauthn.SessionData
		rec       passkeyCeremonyRecord
	)

	if trimmedEmail == "" {
		assertion, session, err = wa.BeginDiscoverableLogin(
			webauthn.WithUserVerification(protocol.VerificationRequired),
		)
		if err != nil {
			return nil, "", fmt.Errorf("failed to begin discoverable passkey login: %w", err)
		}
		rec = passkeyCeremonyRecord{
			UserID:       0,
			Discoverable: true,
			RPID:         rpID,
			RPOrigins:    rpOrigins,
			Session:      *session,
		}
	} else {
		user, lookupErr := s.userRepo.FindByEmail(trimmedEmail)
		if lookupErr != nil {
			return nil, "", fmt.Errorf("failed to lookup user: %w", lookupErr)
		}

		var waUser *webAuthnUser
		if user != nil && user.IsActive {
			storedCreds, listErr := s.passkeyRepo.ListByUserID(user.ID)
			if listErr != nil {
				return nil, "", fmt.Errorf("failed to load user passkeys: %w", listErr)
			}
			waUser = buildWebAuthnUser(user, storedCreds)
		}

		// Anti-enumeration (SEC-31): never differentiate nonexistent, deactivated, or no-passkey
		// accounts by HTTP status or rotating IDs; emit a deterministic synthetic credential ID
		// derived via HMAC-SHA256(HKDF("passkey-dummy-id"), email) that always fails in FinishLogin.
		if waUser == nil || len(waUser.creds) == 0 {
			assertion, session, err = wa.BeginDiscoverableLogin(
				webauthn.WithUserVerification(protocol.VerificationRequired),
			)
			if err != nil {
				return nil, "", fmt.Errorf("failed to begin passkey login: %w", err)
			}
			fakeID := s.deriveDummyCredentialID(trimmedEmail)
			assertion.Response.AllowedCredentials = []protocol.CredentialDescriptor{
				{
					Type:         protocol.PublicKeyCredentialType,
					CredentialID: protocol.URLEncodedBase64(fakeID),
				},
			}
			rec = passkeyCeremonyRecord{
				UserID:       0,
				Discoverable: false,
				Dummy:        true,
				RPID:         rpID,
				RPOrigins:    rpOrigins,
				Session:      *session,
			}
		} else {
			assertion, session, err = wa.BeginLogin(
				waUser,
				webauthn.WithUserVerification(protocol.VerificationRequired),
			)
			if err != nil {
				return nil, "", fmt.Errorf("failed to begin passkey login: %w", err)
			}
			rec = passkeyCeremonyRecord{
				UserID:       user.ID,
				Discoverable: false,
				RPID:         rpID,
				RPOrigins:    rpOrigins,
				Session:      *session,
			}
		}
	}

	ceremonyID, err := generateRandomBase64URL(32)
	if err != nil {
		return nil, "", err
	}

	encoded, err := json.Marshal(rec)
	if err != nil {
		return nil, "", fmt.Errorf("failed to serialize login ceremony state: %w", err)
	}
	if err := s.ceremonies.Set(ctx, "login:"+ceremonyID, encoded, passkeyCeremonyTTL); err != nil {
		return nil, "", fmt.Errorf("failed to store login ceremony state: %w", err)
	}

	return assertion, ceremonyID, nil
}

// FinishLogin verifies a WebAuthn assertion response, updates credential SignCount and
// LastUsedAt, and issues a standard session + JWT via SessionIssuer.
func (s *PasskeyService) FinishLogin(
	ctx context.Context,
	ceremonyID string,
	rawAssertionJSON []byte,
	userAgent string,
	ipAddress string,
) (*models.AuthResponse, string, error) {
	if !s.IsEnabled() {
		return nil, "", ErrPasskeyDisabled
	}
	if s.sessionIssuer == nil {
		return nil, "", errors.New("passkey service: session issuer is not configured")
	}

	ceremonyID = strings.TrimSpace(ceremonyID)
	if ceremonyID == "" || len(rawAssertionJSON) == 0 {
		return nil, "", ErrPasskeyCeremonyInvalid
	}

	rawRec, found, err := s.ceremonies.Take(ctx, "login:"+ceremonyID)
	if err != nil {
		return nil, "", fmt.Errorf("failed to load passkey login ceremony: %w", err)
	}
	if !found {
		return nil, "", ErrPasskeyCeremonyInvalid
	}

	var rec passkeyCeremonyRecord
	if err := json.Unmarshal(rawRec, &rec); err != nil {
		return nil, "", ErrPasskeyCeremonyInvalid
	}
	if rec.Dummy || (rec.Purpose != "" && rec.Purpose != "login") {
		return nil, "", ErrPasskeyVerifyFailed
	}

	wa, err := s.newWebAuthnInstance(rec.RPID, rec.RPOrigins)
	if err != nil {
		return nil, "", fmt.Errorf("failed to restore webauthn relying party: %w", err)
	}

	parsedAssertion, err := protocol.ParseCredentialRequestResponseBytes(rawAssertionJSON)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrPasskeyVerifyFailed, err)
	}

	var (
		matchedUser *models.User
		verified    *webauthn.Credential
	)

	if rec.Discoverable {
		var resolvedUser *models.User
		handler := func(rawID, userHandle []byte) (webauthn.User, error) {
			var u *models.User
			if len(rawID) > 0 {
				credIDB64 := base64.RawURLEncoding.EncodeToString(rawID)
				stored, findErr := s.passkeyRepo.FindByCredentialID(credIDB64)
				if findErr != nil {
					return nil, findErr
				}
				if stored != nil {
					u, findErr = s.userRepo.FindByID(stored.UserID)
					if findErr != nil {
						return nil, findErr
					}
					if u != nil && len(userHandle) > 0 && !bytes.Equal(userHandle, userHandleFromID(u.ID)) {
						return nil, ErrPasskeyVerifyFailed
					}
				}
			}
			if u == nil && len(userHandle) > 0 {
				if uid, ok := parseUserHandle(userHandle); ok {
					var findErr error
					u, findErr = s.userRepo.FindByID(uid)
					if findErr != nil {
						return nil, findErr
					}
				}
			}
			if u == nil {
				return nil, ErrPasskeyNotFound
			}
			// SEC-31: Do NOT short-circuit on !u.IsActive before cryptographic signature verification.
			storedCreds, listErr := s.passkeyRepo.ListByUserID(u.ID)
			if listErr != nil {
				return nil, listErr
			}
			resolvedUser = u
			return buildWebAuthnUser(u, storedCreds), nil
		}

		_, verified, err = wa.ValidatePasskeyLogin(handler, rec.Session, parsedAssertion)
		if err != nil {
			return nil, "", fmt.Errorf("%w: %v", ErrPasskeyVerifyFailed, err)
		}
		matchedUser = resolvedUser
	} else {
		u, findErr := s.userRepo.FindByID(rec.UserID)
		if findErr != nil {
			return nil, "", fmt.Errorf("failed to load user: %w", findErr)
		}
		if u == nil {
			return nil, "", ErrUserNotFound
		}
		// SEC-31: Verify cryptographic assertion BEFORE checking !u.IsActive.
		storedCreds, listErr := s.passkeyRepo.ListByUserID(u.ID)
		if listErr != nil {
			return nil, "", fmt.Errorf("failed to load user passkeys: %w", listErr)
		}
		waUser := buildWebAuthnUser(u, storedCreds)

		verified, err = wa.ValidateLogin(waUser, rec.Session, parsedAssertion)
		if err != nil {
			return nil, "", fmt.Errorf("%w: %v", ErrPasskeyVerifyFailed, err)
		}
		matchedUser = u
	}

	if matchedUser == nil || verified == nil {
		return nil, "", ErrPasskeyVerifyFailed
	}
	// SEC-32: Check UV=1 on the CURRENT assertion's AuthenticatorData (not latched credential flags).
	if !parsedAssertion.Response.AuthenticatorData.Flags.HasUserVerified() {
		return nil, "", fmt.Errorf("%w: user verification (UV=1) is required", ErrPasskeyVerifyFailed)
	}
	// SEC-31: Check active status strictly AFTER cryptographic assertion & UV verification.
	if !matchedUser.IsActive {
		return nil, "", ErrAccountDeactivated
	}

	credIDB64 := base64.RawURLEncoding.EncodeToString(verified.ID)
	dbCred, err := s.passkeyRepo.FindByCredentialID(credIDB64)
	if err != nil {
		return nil, "", fmt.Errorf("failed to lookup matched passkey: %w", err)
	}
	if dbCred == nil || dbCred.UserID != matchedUser.ID {
		return nil, "", ErrPasskeyVerifyFailed
	}

	if verified.Authenticator.CloneWarning {
		s.recordAudit(matchedUser.ID, matchedUser.Username, "auth.passkey.clone_warning", dbCred.ID.String(), ipAddress, map[string]any{
			"passkey_id": dbCred.ID.String(),
			"sign_count": verified.Authenticator.SignCount,
		})
		return nil, "", ErrPasskeyCloneDetected
	}

	now := time.Now().UTC()
	updatedJSON, err := json.Marshal(verified)
	if err != nil {
		return nil, "", fmt.Errorf("failed to serialize updated passkey state: %w", err)
	}
	if atomicStore, ok := s.passkeyRepo.(atomicPasskeyStore); ok {
		updated, updateErr := atomicStore.UpdateCredentialJSONAtomic(
			dbCred.ID,
			dbCred.SignCount,
			verified.Authenticator.SignCount,
			string(updatedJSON),
			now,
		)
		if updateErr != nil {
			return nil, "", fmt.Errorf("failed to update passkey sign count: %w", updateErr)
		}
		if !updated {
			s.recordAudit(matchedUser.ID, matchedUser.Username, "auth.passkey.clone_warning", dbCred.ID.String(), ipAddress, map[string]any{
				"passkey_id":      dbCred.ID.String(),
				"prev_sign_count": dbCred.SignCount,
				"sign_count":      verified.Authenticator.SignCount,
			})
			return nil, "", ErrPasskeyCloneDetected
		}
	} else {
		if err := s.passkeyRepo.UpdateCredentialJSON(dbCred.ID, string(updatedJSON), verified.Authenticator.SignCount, now); err != nil {
			return nil, "", fmt.Errorf("failed to update passkey sign count: %w", err)
		}
	}

	authResp, token, err := s.sessionIssuer.IssueSessionForUser(matchedUser, userAgent, ipAddress)
	if err != nil {
		return nil, "", fmt.Errorf("failed to issue session: %w", err)
	}
	resolvedToken := ResolveIssuedToken(authResp, token)
	if authResp == nil {
		authResp = &models.AuthResponse{
			Token: resolvedToken,
			User:  matchedUser.ToResponse(),
		}
	} else if authResp.Token == "" {
		authResp.Token = resolvedToken
	}

	s.recordAudit(matchedUser.ID, matchedUser.Username, "auth.passkey.login", dbCred.ID.String(), ipAddress, map[string]any{
		"passkey_id":   dbCred.ID.String(),
		"discoverable": rec.Discoverable,
		"sign_count":   verified.Authenticator.SignCount,
	})

	return authResp, resolvedToken, nil
}

// BeginStepUp initiates a WebAuthn UV=1 assertion ceremony for an authenticated user
// to re-verify their current session for privileged step-up operations.
func (s *PasskeyService) BeginStepUp(
	ctx context.Context,
	userID uint,
	reqOrigin string,
	reqHost string,
	reqScheme string,
) (*protocol.CredentialAssertion, string, error) {
	if !s.IsEnabled() {
		return nil, "", ErrPasskeyDisabled
	}

	user, err := s.userRepo.FindByID(userID)
	if err != nil {
		return nil, "", fmt.Errorf("failed to load user: %w", err)
	}
	if user == nil {
		return nil, "", ErrUserNotFound
	}
	if !user.IsActive {
		return nil, "", ErrAccountDeactivated
	}

	storedCreds, err := s.passkeyRepo.ListByUserID(user.ID)
	if err != nil {
		return nil, "", fmt.Errorf("failed to list user passkeys: %w", err)
	}
	if len(storedCreds) == 0 {
		return nil, "", ErrPasskeyNoCredentials
	}

	wa, rpID, rpOrigins, err := s.buildWebAuthn(reqOrigin, reqHost, reqScheme)
	if err != nil {
		return nil, "", fmt.Errorf("failed to initialize webauthn relying party: %w", err)
	}

	waUser := buildWebAuthnUser(user, storedCreds)
	assertion, session, err := wa.BeginLogin(
		waUser,
		webauthn.WithUserVerification(protocol.VerificationRequired),
	)
	if err != nil {
		return nil, "", fmt.Errorf("failed to begin passkey step-up: %w", err)
	}

	ceremonyID, err := generateRandomBase64URL(32)
	if err != nil {
		return nil, "", err
	}

	rec := passkeyCeremonyRecord{
		UserID:    user.ID,
		Purpose:   "step_up",
		RPID:      rpID,
		RPOrigins: rpOrigins,
		Session:   *session,
	}
	encoded, err := json.Marshal(rec)
	if err != nil {
		return nil, "", fmt.Errorf("failed to serialize step-up ceremony state: %w", err)
	}
	if err := s.ceremonies.Set(ctx, "stepup:"+ceremonyID, encoded, passkeyCeremonyTTL); err != nil {
		return nil, "", fmt.Errorf("failed to store step-up ceremony state: %w", err)
	}

	return assertion, ceremonyID, nil
}

// FinishStepUp verifies a UV=1 WebAuthn assertion for the current user's session,
// updates credential SignCount/LastUsedAt, and marks the session freshly step-up verified.
func (s *PasskeyService) FinishStepUp(
	ctx context.Context,
	userID uint,
	sessionID uuid.UUID,
	ceremonyID string,
	rawAssertionJSON []byte,
	ipAddress string,
) (time.Time, error) {
	if !s.IsEnabled() {
		return time.Time{}, ErrPasskeyDisabled
	}
	if s.stepUpMarker == nil {
		return time.Time{}, errors.New("passkey service: step-up marker is not configured")
	}
	if sessionID == uuid.Nil {
		return time.Time{}, ErrStepUpReauthRequired
	}

	ceremonyID = strings.TrimSpace(ceremonyID)
	if ceremonyID == "" || len(rawAssertionJSON) == 0 {
		return time.Time{}, ErrPasskeyCeremonyInvalid
	}

	rawRec, found, err := s.ceremonies.Take(ctx, "stepup:"+ceremonyID)
	if err != nil {
		return time.Time{}, fmt.Errorf("failed to load step-up ceremony: %w", err)
	}
	if !found {
		return time.Time{}, ErrPasskeyCeremonyInvalid
	}

	var rec passkeyCeremonyRecord
	if err := json.Unmarshal(rawRec, &rec); err != nil {
		return time.Time{}, ErrPasskeyCeremonyInvalid
	}
	if rec.Purpose != "step_up" || rec.Discoverable || rec.Dummy || rec.UserID == 0 || rec.UserID != userID {
		return time.Time{}, ErrPasskeyCeremonyInvalid
	}

	user, err := s.userRepo.FindByID(userID)
	if err != nil {
		return time.Time{}, fmt.Errorf("failed to load user: %w", err)
	}
	if user == nil {
		return time.Time{}, ErrUserNotFound
	}
	if !user.IsActive {
		return time.Time{}, ErrAccountDeactivated
	}

	storedCreds, err := s.passkeyRepo.ListByUserID(user.ID)
	if err != nil {
		return time.Time{}, fmt.Errorf("failed to load user passkeys: %w", err)
	}
	if len(storedCreds) == 0 {
		return time.Time{}, ErrPasskeyNoCredentials
	}

	wa, err := s.newWebAuthnInstance(rec.RPID, rec.RPOrigins)
	if err != nil {
		return time.Time{}, fmt.Errorf("failed to restore webauthn relying party: %w", err)
	}

	parsedAssertion, err := protocol.ParseCredentialRequestResponseBytes(rawAssertionJSON)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: %v", ErrPasskeyVerifyFailed, err)
	}

	waUser := buildWebAuthnUser(user, storedCreds)
	verified, err := wa.ValidateLogin(waUser, rec.Session, parsedAssertion)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: %v", ErrPasskeyVerifyFailed, err)
	}
	if !parsedAssertion.Response.AuthenticatorData.Flags.HasUserVerified() {
		return time.Time{}, fmt.Errorf("%w: user verification (UV=1) is required", ErrPasskeyVerifyFailed)
	}

	credIDB64 := base64.RawURLEncoding.EncodeToString(verified.ID)
	dbCred, err := s.passkeyRepo.FindByCredentialID(credIDB64)
	if err != nil {
		return time.Time{}, fmt.Errorf("failed to lookup matched passkey: %w", err)
	}
	if dbCred == nil || dbCred.UserID != user.ID {
		return time.Time{}, ErrPasskeyVerifyFailed
	}

	if verified.Authenticator.CloneWarning {
		s.recordAudit(user.ID, user.Username, "auth.passkey.clone_warning", dbCred.ID.String(), ipAddress, map[string]any{
			"passkey_id": dbCred.ID.String(),
			"sign_count": verified.Authenticator.SignCount,
		})
		return time.Time{}, ErrPasskeyCloneDetected
	}

	now := time.Now().UTC()
	updatedJSON, err := json.Marshal(verified)
	if err != nil {
		return time.Time{}, fmt.Errorf("failed to serialize updated passkey state: %w", err)
	}
	if atomicStore, ok := s.passkeyRepo.(atomicPasskeyStore); ok {
		updated, updateErr := atomicStore.UpdateCredentialJSONAtomic(
			dbCred.ID,
			dbCred.SignCount,
			verified.Authenticator.SignCount,
			string(updatedJSON),
			now,
		)
		if updateErr != nil {
			return time.Time{}, fmt.Errorf("failed to update passkey sign count: %w", updateErr)
		}
		if !updated {
			return time.Time{}, ErrPasskeyCloneDetected
		}
	} else {
		if err := s.passkeyRepo.UpdateCredentialJSON(dbCred.ID, string(updatedJSON), verified.Authenticator.SignCount, now); err != nil {
			return time.Time{}, fmt.Errorf("failed to update passkey sign count: %w", err)
		}
	}

	if err := s.stepUpMarker(ctx, user.ID, sessionID, now); err != nil {
		return time.Time{}, err
	}

	s.recordAudit(user.ID, user.Username, "auth.passkey.step_up", dbCred.ID.String(), ipAddress, map[string]any{
		"passkey_id": dbCred.ID.String(),
		"sign_count": verified.Authenticator.SignCount,
	})
	return now, nil
}

func (s *PasskeyService) buildWebAuthn(reqOrigin, reqHost, reqScheme string) (*webauthn.WebAuthn, string, []string, error) {
	configuredOrigins := cleanPasskeyOrigins(s.cfg.RPOrigins)
	allowedOrigins := cleanPasskeyOrigins(s.cfg.AllowedOrigins)
	rpID := strings.TrimSpace(s.cfg.RPID)

	var origins []string
	if rpID != "" {
		// Strict RPID configured explicitly.
		origins = configuredOrigins
		if len(origins) == 0 {
			origins = defaultOriginsForRPID(rpID)
		}
	} else {
		// Self-hosted dynamic fallback from request Origin / Host.
		// SEC-64: Strictly fail closed unless a non-empty parsed origin allowlist is configured
		// via RPOrigins or AllowedOrigins so unconfigured/wildcard CORS cannot trust arbitrary origins.
		allowlist := configuredOrigins
		if len(allowlist) == 0 {
			allowlist = allowedOrigins
		}
		if len(allowlist) == 0 {
			return nil, "", nil, fmt.Errorf("%w: no trusted passkey origins configured", ErrPasskeyVerifyFailed)
		}

		var candidateOrigin string
		if normOrigin, host, ok := parseValidHTTPOrigin(reqOrigin); ok {
			rpID = host
			candidateOrigin = normOrigin
		} else if hostOnly := extractHostname(reqHost); hostOnly != "" {
			rpID = hostOnly
			scheme := strings.ToLower(strings.TrimSpace(reqScheme))
			if scheme != "http" && scheme != "https" {
				if isLoopbackHost(hostOnly) {
					scheme = "http"
				} else {
					scheme = "https"
				}
			}
			if normHostOrigin, _, ok := parseValidHTTPOrigin(scheme + "://" + strings.TrimSpace(reqHost)); ok {
				candidateOrigin = normHostOrigin
			} else {
				candidateOrigin = scheme + "://" + strings.TrimSpace(reqHost)
			}
		}

		if candidateOrigin == "" || !originInList(candidateOrigin, allowlist) {
			return nil, "", nil, fmt.Errorf("%w: untrusted passkey origin", ErrPasskeyVerifyFailed)
		}
		origins = []string{candidateOrigin}
	}

	wa, err := s.newWebAuthnInstance(rpID, origins)
	if err != nil {
		return nil, "", nil, err
	}
	return wa, rpID, origins, nil
}

func originInList(target string, allowed []string) bool {
	for _, a := range allowed {
		if a == target {
			return true
		}
	}
	return false
}

func (s *PasskeyService) newWebAuthnInstance(rpID string, rpOrigins []string) (*webauthn.WebAuthn, error) {
	displayName := strings.TrimSpace(s.cfg.RPDisplayName)
	if displayName == "" {
		displayName = "0x40 Cloud"
	}
	return webauthn.New(&webauthn.Config{
		RPDisplayName: displayName,
		RPID:          rpID,
		RPOrigins:     rpOrigins,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationRequired,
		},
		AttestationPreference: protocol.PreferNoAttestation,
	})
}

type webAuthnUser struct {
	user  *models.User
	creds []webauthn.Credential
}

func buildWebAuthnUser(user *models.User, records []models.PasskeyCredential) *webAuthnUser {
	creds := make([]webauthn.Credential, 0, len(records))
	for i := range records {
		var c webauthn.Credential
		if err := json.Unmarshal([]byte(records[i].CredentialJSON), &c); err == nil && len(c.ID) > 0 {
			creds = append(creds, c)
		}
	}
	return &webAuthnUser{
		user:  user,
		creds: creds,
	}
}

func (u *webAuthnUser) WebAuthnID() []byte {
	return userHandleFromID(u.user.ID)
}

func (u *webAuthnUser) WebAuthnName() string {
	if strings.TrimSpace(u.user.Email) != "" {
		return u.user.Email
	}
	return u.user.Username
}

func (u *webAuthnUser) WebAuthnDisplayName() string {
	if strings.TrimSpace(u.user.Username) != "" {
		return u.user.Username
	}
	return u.user.Email
}

func (u *webAuthnUser) WebAuthnCredentials() []webauthn.Credential {
	return u.creds
}

func userHandleFromID(userID uint) []byte {
	return []byte(passkeyHandlePrefix + strconv.FormatUint(uint64(userID), 10))
}

func parseUserHandle(handle []byte) (uint, bool) {
	s := string(handle)
	if !strings.HasPrefix(s, passkeyHandlePrefix) {
		return 0, false
	}
	id, err := strconv.ParseUint(strings.TrimPrefix(s, passkeyHandlePrefix), 10, 64)
	if err != nil || id == 0 {
		return 0, false
	}
	return uint(id), true
}

func sanitizePasskeyName(raw string) string {
	valid := strings.ToValidUTF8(raw, "")
	var b strings.Builder
	b.Grow(len(valid))
	for _, r := range valid {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	cleaned := strings.TrimSpace(b.String())
	if cleaned == "" {
		return "Passkey"
	}
	if utf8.RuneCountInString(cleaned) > passkeyMaxNameRunes {
		cleaned = strings.TrimSpace(truncateRunes(cleaned, passkeyMaxNameRunes))
	}
	if cleaned == "" {
		return "Passkey"
	}
	return cleaned
}

func cleanPasskeyOrigins(raw []string) []string {
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if norm, _, ok := parseValidHTTPOrigin(item); ok {
			out = append(out, norm)
		}
	}
	return out
}

func parseValidHTTPOrigin(raw string) (normalized string, hostname string, ok bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", false
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" || u.User != nil {
		return "", "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", false
	}
	host := strings.ToLower(u.Host)
	if scheme == "http" && strings.HasSuffix(host, ":80") {
		host = strings.TrimSuffix(host, ":80")
	} else if scheme == "https" && strings.HasSuffix(host, ":443") {
		host = strings.TrimSuffix(host, ":443")
	}
	hn := strings.ToLower(u.Hostname())
	if hn == "" {
		return "", "", false
	}
	return scheme + "://" + host, hn, true
}

func extractHostname(rawHost string) string {
	trimmed := strings.TrimSpace(rawHost)
	if trimmed == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		return strings.ToLower(strings.Trim(h, "[]"))
	}
	return strings.ToLower(strings.Trim(trimmed, "[]"))
}

func isLoopbackHost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func defaultOriginsForRPID(rpID string) []string {
	if isLoopbackHost(strings.ToLower(rpID)) {
		return []string{"http://" + rpID, "https://" + rpID}
	}
	return []string{"https://" + rpID}
}
