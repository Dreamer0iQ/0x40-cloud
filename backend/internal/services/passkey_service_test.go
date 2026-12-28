package services

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/google/uuid"
)

type memPasskeyStore struct {
	mu    sync.Mutex
	creds map[uuid.UUID]*models.PasskeyCredential
}

func newMemPasskeyStore() *memPasskeyStore {
	return &memPasskeyStore{
		creds: make(map[uuid.UUID]*models.PasskeyCredential),
	}
}

func (m *memPasskeyStore) Create(cred *models.PasskeyCredential) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if cred.ID == uuid.Nil {
		cred.ID = uuid.New()
	}
	if cred.CreatedAt.IsZero() {
		cred.CreatedAt = time.Now().UTC()
	}
	cp := *cred
	m.creds[cp.ID] = &cp
	return nil
}

func (m *memPasskeyStore) ListByUserID(userID uint) ([]models.PasskeyCredential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []models.PasskeyCredential
	for _, c := range m.creds {
		if c.UserID == userID {
			out = append(out, *c)
		}
	}
	return out, nil
}

func (m *memPasskeyStore) FindByCredentialID(credentialID string) (*models.PasskeyCredential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.creds {
		if c.CredentialID == credentialID {
			cp := *c
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *memPasskeyStore) UpdateCredentialJSON(id uuid.UUID, credentialJSON string, signCount uint32, lastUsedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.creds[id]
	if !ok {
		return ErrPasskeyNotFound
	}
	c.CredentialJSON = credentialJSON
	c.SignCount = signCount
	t := lastUsedAt
	c.LastUsedAt = &t
	return nil
}

func (m *memPasskeyStore) UpdateCredentialJSONAtomic(id uuid.UUID, prevSignCount, newSignCount uint32, credentialJSON string, lastUsedAt time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.creds[id]
	if !ok {
		return false, nil
	}
	if prevSignCount == 0 && newSignCount == 0 {
		if c.SignCount != 0 {
			return false, nil
		}
	} else {
		if newSignCount <= prevSignCount || c.SignCount != prevSignCount || c.SignCount >= newSignCount {
			return false, nil
		}
	}
	c.CredentialJSON = credentialJSON
	c.SignCount = newSignCount
	t := lastUsedAt
	c.LastUsedAt = &t
	return true, nil
}

func (m *memPasskeyStore) DeleteByIDAndUserID(id uuid.UUID, userID uint) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.creds[id]
	if !ok || c.UserID != userID {
		return false, nil
	}
	delete(m.creds, id)
	return true, nil
}

type mockSessionIssuer struct {
	mu          sync.Mutex
	issuedUsers []uint
	tokenPrefix string
}

func (m *mockSessionIssuer) IssueSessionForUser(user *models.User, userAgent, ipAddress string) (*models.AuthResponse, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.issuedUsers = append(m.issuedUsers, user.ID)
	tok := "hdr.payload." + user.Username
	if m.tokenPrefix != "" {
		tok = m.tokenPrefix + "." + user.Username + ".sig"
	}
	return &models.AuthResponse{
		Token: tok,
		User:  user.ToResponse(),
	}, tok, nil
}

type mockAuditEvent struct {
	ActorID       uint
	ActorUsername string
	Action        string
	Target        string
	IP            string
	Metadata      map[string]any
}

type mockAuditRecorder struct {
	mu     sync.Mutex
	events []mockAuditEvent
}

func (m *mockAuditRecorder) Record(actorID uint, actorUsername, action, target, ip string, metadata map[string]any) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, mockAuditEvent{
		ActorID:       actorID,
		ActorUsername: actorUsername,
		Action:        action,
		Target:        target,
		IP:            ip,
		Metadata:      metadata,
	})
}

func (m *mockAuditRecorder) hasAction(action string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, ev := range m.events {
		if ev.Action == action {
			return true
		}
	}
	return false
}

// --- Minimal deterministic CBOR encoder & virtual ECDSA P-256 FIDO2 authenticator for tests ---

func cborUint(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{(major << 5) | byte(n)}
	case n <= 0xff:
		return []byte{(major << 5) | 24, byte(n)}
	case n <= 0xffff:
		out := []byte{(major << 5) | 25, 0, 0}
		binary.BigEndian.PutUint16(out[1:], uint16(n))
		return out
	default:
		out := []byte{(major << 5) | 26, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(out[1:], uint32(n))
		return out
	}
}

func cborNegInt(v int64) []byte {
	// CBOR major type 1 encodes -1 - n.
	return cborUint(1, uint64(-1-v))
}

func cborBytes(b []byte) []byte {
	return append(cborUint(2, uint64(len(b))), b...)
}

func cborText(s string) []byte {
	return append(cborUint(3, uint64(len(s))), []byte(s)...)
}

type virtualAuthenticator struct {
	priv       *ecdsa.PrivateKey
	credID     []byte
	userHandle []byte
	signCount  uint32
}

func newVirtualAuthenticator(t *testing.T, userHandle any) *virtualAuthenticator {
	t.Helper()
	var handleBytes []byte
	switch v := userHandle.(type) {
	case []byte:
		handleBytes = append([]byte(nil), v...)
	case protocol.URLEncodedBase64:
		handleBytes = append([]byte(nil), []byte(v)...)
	case string:
		handleBytes = []byte(v)
	default:
		t.Fatalf("unsupported userHandle type %T", userHandle)
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	credID := make([]byte, 32)
	if _, err := rand.Read(credID); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return &virtualAuthenticator{
		priv:       priv,
		credID:     credID,
		userHandle: handleBytes,
		signCount:  1,
	}
}

func (a *virtualAuthenticator) encodeCOSEPublicKey() []byte {
	xBytes := make([]byte, 32)
	yBytes := make([]byte, 32)
	a.priv.PublicKey.X.FillBytes(xBytes)
	a.priv.PublicKey.Y.FillBytes(yBytes)

	var buf bytes.Buffer
	buf.Write(cborUint(5, 5)) // map(5)
	// 1: 2 (kty: EC2)
	buf.Write(cborUint(0, 1))
	buf.Write(cborUint(0, 2))
	// 3: -7 (alg: ES256)
	buf.Write(cborUint(0, 3))
	buf.Write(cborNegInt(-7))
	// -1: 1 (crv: P-256)
	buf.Write(cborNegInt(-1))
	buf.Write(cborUint(0, 1))
	// -2: x
	buf.Write(cborNegInt(-2))
	buf.Write(cborBytes(xBytes))
	// -3: y
	buf.Write(cborNegInt(-3))
	buf.Write(cborBytes(yBytes))
	return buf.Bytes()
}

func (a *virtualAuthenticator) makeAttestationJSON(t *testing.T, rpID, origin, challengeB64 string) []byte {
	t.Helper()
	clientData, err := json.Marshal(map[string]any{
		"type":      "webauthn.create",
		"challenge": challengeB64,
		"origin":    origin,
	})
	if err != nil {
		t.Fatalf("marshal clientData: %v", err)
	}

	rpHash := sha256.Sum256([]byte(rpID))
	coseKey := a.encodeCOSEPublicKey()

	var authData bytes.Buffer
	authData.Write(rpHash[:])
	// Flags: UP (0x01) | UV (0x04) | AT (0x40) = 0x45
	authData.WriteByte(0x45)
	var cnt [4]byte
	binary.BigEndian.PutUint32(cnt[:], a.signCount)
	authData.Write(cnt[:])
	// 16-byte zero AAGUID
	authData.Write(make([]byte, 16))
	var idLen [2]byte
	binary.BigEndian.PutUint16(idLen[:], uint16(len(a.credID)))
	authData.Write(idLen[:])
	authData.Write(a.credID)
	authData.Write(coseKey)

	// CBOR attestationObject: {"fmt":"none","attStmt":{},"authData":authData}
	var attObj bytes.Buffer
	attObj.Write(cborUint(5, 3))
	attObj.Write(cborText("fmt"))
	attObj.Write(cborText("none"))
	attObj.Write(cborText("attStmt"))
	attObj.Write(cborUint(5, 0))
	attObj.Write(cborText("authData"))
	attObj.Write(cborBytes(authData.Bytes()))

	credIDB64 := base64.RawURLEncoding.EncodeToString(a.credID)
	payload, err := json.Marshal(map[string]any{
		"id":    credIDB64,
		"rawId": credIDB64,
		"type":  "public-key",
		"response": map[string]any{
			"attestationObject": base64.RawURLEncoding.EncodeToString(attObj.Bytes()),
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
		},
	})
	if err != nil {
		t.Fatalf("marshal attestation response: %v", err)
	}
	return payload
}

func (a *virtualAuthenticator) makeAssertionJSON(t *testing.T, rpID, origin, challengeB64 string, signCount uint32, includeUserHandle bool) []byte {
	t.Helper()
	clientData, err := json.Marshal(map[string]any{
		"type":      "webauthn.get",
		"challenge": challengeB64,
		"origin":    origin,
	})
	if err != nil {
		t.Fatalf("marshal assertion clientData: %v", err)
	}

	rpHash := sha256.Sum256([]byte(rpID))
	var authData bytes.Buffer
	authData.Write(rpHash[:])
	// Flags: UP (0x01) | UV (0x04) = 0x05
	authData.WriteByte(0x05)
	var cnt [4]byte
	binary.BigEndian.PutUint32(cnt[:], signCount)
	authData.Write(cnt[:])

	clientDataHash := sha256.Sum256(clientData)
	signedPayload := append(append([]byte(nil), authData.Bytes()...), clientDataHash[:]...)
	digest := sha256.Sum256(signedPayload)
	sig, err := ecdsa.SignASN1(rand.Reader, a.priv, digest[:])
	if err != nil {
		t.Fatalf("ecdsa.SignASN1: %v", err)
	}

	respObj := map[string]any{
		"authenticatorData": base64.RawURLEncoding.EncodeToString(authData.Bytes()),
		"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
		"signature":         base64.RawURLEncoding.EncodeToString(sig),
	}
	if includeUserHandle && len(a.userHandle) > 0 {
		respObj["userHandle"] = base64.RawURLEncoding.EncodeToString(a.userHandle)
	}

	credIDB64 := base64.RawURLEncoding.EncodeToString(a.credID)
	payload, err := json.Marshal(map[string]any{
		"id":       credIDB64,
		"rawId":    credIDB64,
		"type":     "public-key",
		"response": respObj,
	})
	if err != nil {
		t.Fatalf("marshal assertion response: %v", err)
	}
	return payload
}

func TestPasskeyRegisterLoginDiscoverableAndLifecycle(t *testing.T) {
	ctx := context.Background()
	alice := &models.User{
		ID:       7,
		Username: "alice",
		Email:    "alice@example.com",
		Role:     models.RoleAdmin,
		IsActive: true,
	}
	userStore := newMemAuthUserStore(alice)
	pkStore := newMemPasskeyStore()
	issuer := &mockSessionIssuer{}
	audit := &mockAuditRecorder{}

	const (
		origin = "https://cloud.local.test"
		rpID   = "cloud.local.test"
	)

	// Dynamic RPID fallback (self-hosted setup: RPID empty, derived from Origin validated against AllowedOrigins).
	svc := NewPasskeyService(pkStore, userStore, issuer, nil, PasskeyConfig{
		RPDisplayName:  "0x40 Cloud Test",
		AllowedOrigins: []string{origin},
	})
	svc.SetAuditRecorder(audit)

	// 1. BeginRegistration derives RPID dynamically from Origin.
	creation, regCeremonyID, err := svc.BeginRegistration(ctx, alice.ID, origin, rpID, "https")
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	if creation.Response.RelyingParty.ID != rpID {
		t.Fatalf("expected dynamic RPID %q, got %q", rpID, creation.Response.RelyingParty.ID)
	}

	auth := newVirtualAuthenticator(t, creation.Response.User.ID)
	attJSON := auth.makeAttestationJSON(t, rpID, origin, creation.Response.Challenge.String())

	// 2. FinishRegistration stores credential and audits auth.passkey.register.
	info, err := svc.FinishRegistration(ctx, alice.ID, regCeremonyID, "MacBook Touch ID", attJSON, "10.0.0.5")
	if err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}
	if info.Name != "MacBook Touch ID" || info.SignCount != 1 {
		t.Fatalf("unexpected PasskeyInfo: %+v", info)
	}
	if !audit.hasAction("auth.passkey.register") {
		t.Fatalf("expected auth.passkey.register audit event")
	}

	// Replaying the same ceremony ID must fail (single-use store).
	if _, err := svc.FinishRegistration(ctx, alice.ID, regCeremonyID, "Replay", attJSON, "10.0.0.5"); !errors.Is(err, ErrPasskeyCeremonyInvalid) {
		t.Fatalf("expected ErrPasskeyCeremonyInvalid on ceremony replay, got %v", err)
	}

	// ListPasskeys returns the registered passkey.
	listed, err := svc.ListPasskeys(alice.ID)
	if err != nil || len(listed) != 1 || listed[0].ID != info.ID {
		t.Fatalf("ListPasskeys unexpected: len=%d err=%v", len(listed), err)
	}

	// 3. Targeted login with email updates SignCount (1 -> 2) & LastUsedAt and issues session.
	assertionOpts, loginCeremonyID, err := svc.BeginLogin(ctx, alice.Email, origin, rpID, "https")
	if err != nil {
		t.Fatalf("BeginLogin(email): %v", err)
	}
	assertJSON := auth.makeAssertionJSON(t, rpID, origin, assertionOpts.Response.Challenge.String(), 2, false)
	authResp, tok, err := svc.FinishLogin(ctx, loginCeremonyID, assertJSON, "TestBrowser/1.0", "10.0.0.6")
	if err != nil {
		t.Fatalf("FinishLogin(email): %v", err)
	}
	if authResp.User.ID != alice.ID || tok == "" {
		t.Fatalf("unexpected FinishLogin response: resp=%+v tok=%q", authResp, tok)
	}
	if !audit.hasAction("auth.passkey.login") {
		t.Fatalf("expected auth.passkey.login audit event")
	}
	updatedList, _ := svc.ListPasskeys(alice.ID)
	if updatedList[0].SignCount != 2 || updatedList[0].LastUsedAt == nil {
		t.Fatalf("expected updated SignCount=2 and LastUsedAt!=nil, got %+v", updatedList[0])
	}

	// 4. Discoverable / usernameless login (empty email!) resolves resident passkey and updates SignCount (2 -> 5).
	discOpts, discCeremonyID, err := svc.BeginLogin(ctx, "", origin, rpID, "https")
	if err != nil {
		t.Fatalf("BeginLogin(discoverable): %v", err)
	}
	if len(discOpts.Response.AllowedCredentials) != 0 {
		t.Fatalf("expected empty AllowedCredentials for discoverable login")
	}
	discAssertJSON := auth.makeAssertionJSON(t, rpID, origin, discOpts.Response.Challenge.String(), 5, true)
	discResp, discTok, err := svc.FinishLogin(ctx, discCeremonyID, discAssertJSON, "TestBrowser/2.0", "10.0.0.7")
	if err != nil {
		t.Fatalf("FinishLogin(discoverable): %v", err)
	}
	if discResp.User.ID != alice.ID || discTok == "" {
		t.Fatalf("unexpected discoverable login response: resp=%+v tok=%q", discResp, discTok)
	}

	// 5. Clone warning detection: counter regressing (5 -> 3) must be rejected!
	cloneOpts, cloneCeremonyID, err := svc.BeginLogin(ctx, "", origin, rpID, "https")
	if err != nil {
		t.Fatalf("BeginLogin(clone check): %v", err)
	}
	cloneAssertJSON := auth.makeAssertionJSON(t, rpID, origin, cloneOpts.Response.Challenge.String(), 3, true)
	if _, _, err := svc.FinishLogin(ctx, cloneCeremonyID, cloneAssertJSON, "CloneUA", "10.0.0.8"); !errors.Is(err, ErrPasskeyCloneDetected) {
		t.Fatalf("expected ErrPasskeyCloneDetected on non-increasing sign count, got %v", err)
	}

	// 6. Owner isolation on DeletePasskey + successful delete + audit event.
	if err := svc.DeletePasskey(999, info.ID, "10.0.0.9"); !errors.Is(err, ErrPasskeyNotFound) {
		t.Fatalf("expected ErrPasskeyNotFound when another user deletes passkey, got %v", err)
	}
	if err := svc.DeletePasskey(alice.ID, info.ID, "10.0.0.9"); err != nil {
		t.Fatalf("DeletePasskey: %v", err)
	}
	if !audit.hasAction("auth.passkey.delete") {
		t.Fatalf("expected auth.passkey.delete audit event")
	}
	afterDel, _ := svc.ListPasskeys(alice.ID)
	if len(afterDel) != 0 {
		t.Fatalf("expected 0 passkeys after delete, got %d", len(afterDel))
	}
}

func TestPasskeyStrictRPIDAndDisabledMode(t *testing.T) {
	ctx := context.Background()
	alice := &models.User{ID: 1, Username: "alice", Email: "alice@example.com", IsActive: true}
	userStore := newMemAuthUserStore(alice)
	pkStore := newMemPasskeyStore()
	issuer := &mockSessionIssuer{}

	disabledSvc := NewPasskeyService(pkStore, userStore, issuer, nil, PasskeyConfig{Disabled: true})
	if disabledSvc.IsEnabled() {
		t.Fatalf("expected IsEnabled=false when Disabled=true")
	}
	if _, _, err := disabledSvc.BeginRegistration(ctx, 1, "https://app.example.com", "app.example.com", "https"); !errors.Is(err, ErrPasskeyDisabled) {
		t.Fatalf("expected ErrPasskeyDisabled, got %v", err)
	}

	strictSvc := NewPasskeyService(pkStore, userStore, issuer, nil, PasskeyConfig{
		RPDisplayName: "0x40 Cloud",
		RPID:          "vault.example.com",
		RPOrigins:     []string{"https://vault.example.com"},
	})
	creation, ceremonyID, err := strictSvc.BeginRegistration(ctx, 1, "https://evil.attacker.test", "evil.attacker.test", "https")
	if err != nil {
		t.Fatalf("BeginRegistration(strict): %v", err)
	}
	if creation.Response.RelyingParty.ID != "vault.example.com" {
		t.Fatalf("strict RPID must ignore untrusted request Origin, got %q", creation.Response.RelyingParty.ID)
	}

	// Attestation from wrong origin must be rejected!
	auth := newVirtualAuthenticator(t, creation.Response.User.ID)
	badOriginAtt := auth.makeAttestationJSON(t, "vault.example.com", "https://evil.attacker.test", creation.Response.Challenge.String())
	if _, err := strictSvc.FinishRegistration(ctx, 1, ceremonyID, "Evil Key", badOriginAtt, "1.2.3.4"); !errors.Is(err, ErrPasskeyVerifyFailed) {
		t.Fatalf("expected ErrPasskeyVerifyFailed for origin mismatch, got %v", err)
	}
}

func (a *virtualAuthenticator) makeAssertionJSONWithFlags(t *testing.T, rpID, origin, challengeB64 string, signCount uint32, flags byte, includeUserHandle bool) []byte {
	t.Helper()
	clientData, err := json.Marshal(map[string]any{
		"type":      "webauthn.get",
		"challenge": challengeB64,
		"origin":    origin,
	})
	if err != nil {
		t.Fatalf("marshal assertion clientData: %v", err)
	}

	rpHash := sha256.Sum256([]byte(rpID))
	var authData bytes.Buffer
	authData.Write(rpHash[:])
	authData.WriteByte(flags)
	var cnt [4]byte
	binary.BigEndian.PutUint32(cnt[:], signCount)
	authData.Write(cnt[:])

	clientDataHash := sha256.Sum256(clientData)
	signedPayload := append(append([]byte(nil), authData.Bytes()...), clientDataHash[:]...)
	digest := sha256.Sum256(signedPayload)
	sig, err := ecdsa.SignASN1(rand.Reader, a.priv, digest[:])
	if err != nil {
		t.Fatalf("ecdsa.SignASN1: %v", err)
	}

	respObj := map[string]any{
		"authenticatorData": base64.RawURLEncoding.EncodeToString(authData.Bytes()),
		"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
		"signature":         base64.RawURLEncoding.EncodeToString(sig),
	}
	if includeUserHandle && len(a.userHandle) > 0 {
		respObj["userHandle"] = base64.RawURLEncoding.EncodeToString(a.userHandle)
	}

	credIDB64 := base64.RawURLEncoding.EncodeToString(a.credID)
	payload, err := json.Marshal(map[string]any{
		"id":       credIDB64,
		"rawId":    credIDB64,
		"type":     "public-key",
		"response": respObj,
	})
	if err != nil {
		t.Fatalf("marshal assertion response: %v", err)
	}
	return payload
}

func TestPasskeySecurityHardening(t *testing.T) {
	ctx := context.Background()
	alice := &models.User{ID: 7, Username: "alice", Email: "alice@example.com", IsActive: true}
	deactivated := &models.User{ID: 8, Username: "banned", Email: "banned@example.com", IsActive: false}
	userStore := newMemAuthUserStore(alice, deactivated)
	pkStore := newMemPasskeyStore()
	issuer := &mockSessionIssuer{}

	const (
		origin = "https://cloud.example.com"
		rpID   = "cloud.example.com"
	)

	svc := NewPasskeyService(pkStore, userStore, issuer, nil, PasskeyConfig{
		RPDisplayName:  "0x40 Cloud",
		AllowedOrigins: []string{origin},
	})

	// 1. Dynamic RPID mode with AllowedOrigins MUST reject untrusted Origin/Host headers.
	if _, _, err := svc.BeginRegistration(ctx, alice.ID, "https://attacker.evil", "attacker.evil", "https"); !errors.Is(err, ErrPasskeyVerifyFailed) {
		t.Fatalf("expected ErrPasskeyVerifyFailed for untrusted dynamic origin, got %v", err)
	}
	if _, _, err := svc.BeginLogin(ctx, "", "https://attacker.evil", "attacker.evil", "https"); !errors.Is(err, ErrPasskeyVerifyFailed) {
		t.Fatalf("expected ErrPasskeyVerifyFailed for untrusted dynamic login origin, got %v", err)
	}

	// Register a passkey for alice from allowed origin.
	creation, regCeremony, err := svc.BeginRegistration(ctx, alice.ID, origin, rpID, "https")
	if err != nil {
		t.Fatalf("BeginRegistration(allowed): %v", err)
	}
	if creation.Response.AuthenticatorSelection.UserVerification != protocol.VerificationRequired {
		t.Fatalf("expected VerificationRequired on registration, got %q", creation.Response.AuthenticatorSelection.UserVerification)
	}
	auth := newVirtualAuthenticator(t, creation.Response.User.ID)
	attJSON := auth.makeAttestationJSON(t, rpID, origin, creation.Response.Challenge.String())
	if _, err := svc.FinishRegistration(ctx, alice.ID, regCeremony, "YubiKey", attJSON, "10.0.0.1"); err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}

	// 2. FinishLogin MUST reject UV=0 assertions (UP=1, UV=0 -> flags=0x01).
	assertionOpts, loginCeremony, err := svc.BeginLogin(ctx, alice.Email, origin, rpID, "https")
	if err != nil {
		t.Fatalf("BeginLogin(alice): %v", err)
	}
	if assertionOpts.Response.UserVerification != protocol.VerificationRequired {
		t.Fatalf("expected VerificationRequired on login, got %q", assertionOpts.Response.UserVerification)
	}
	uvZeroJSON := auth.makeAssertionJSONWithFlags(t, rpID, origin, assertionOpts.Response.Challenge.String(), 2, 0x01, false)
	if _, _, err := svc.FinishLogin(ctx, loginCeremony, uvZeroJSON, "TestUA", "10.0.0.2"); !errors.Is(err, ErrPasskeyVerifyFailed) {
		t.Fatalf("expected ErrPasskeyVerifyFailed for UV=0 assertion, got %v", err)
	}

	// 3. Anti-enumeration: BeginLogin with nonexistent or deactivated email returns synthetic
	// 200 challenge (NOT 403/404) and FinishLogin always rejects the dummy ceremony.
	for _, probeEmail := range []string{"nobody@example.com", deactivated.Email} {
		dummyOpts, dummyCeremony, err := svc.BeginLogin(ctx, probeEmail, origin, rpID, "https")
		if err != nil {
			t.Fatalf("BeginLogin(%q) leaked status via error: %v", probeEmail, err)
		}
		if len(dummyOpts.Response.AllowedCredentials) != 1 || dummyCeremony == "" {
			t.Fatalf("BeginLogin(%q) expected synthetic AllowedCredentials(1), got %+v", probeEmail, dummyOpts.Response.AllowedCredentials)
		}
		fakeAssert := auth.makeAssertionJSON(t, rpID, origin, dummyOpts.Response.Challenge.String(), 3, false)
		if _, _, err := svc.FinishLogin(ctx, dummyCeremony, fakeAssert, "TestUA", "10.0.0.3"); !errors.Is(err, ErrPasskeyVerifyFailed) {
			t.Fatalf("FinishLogin(dummy %q) expected ErrPasskeyVerifyFailed, got %v", probeEmail, err)
		}
	}

	// 4. SEC-31: Deterministic synthetic fakeID across repeated probes for the same unknown email.
	svc.SetDummyIDSecret([]byte("passkey-dummy-test-secret-32-bytes-long!"))
	probe1, _, err := svc.BeginLogin(ctx, "unknown@example.com", origin, rpID, "https")
	if err != nil {
		t.Fatalf("BeginLogin(probe1): %v", err)
	}
	probe2, _, err := svc.BeginLogin(ctx, "UNKNOWN@example.com", origin, rpID, "https")
	if err != nil {
		t.Fatalf("BeginLogin(probe2): %v", err)
	}
	probeOther, _, err := svc.BeginLogin(ctx, "other@example.com", origin, rpID, "https")
	if err != nil {
		t.Fatalf("BeginLogin(probeOther): %v", err)
	}
	if !bytes.Equal(probe1.Response.AllowedCredentials[0].CredentialID, probe2.Response.AllowedCredentials[0].CredentialID) {
		t.Fatalf("expected deterministic dummy credential ID across repeated probes for the same email")
	}
	if bytes.Equal(probe1.Response.AllowedCredentials[0].CredentialID, probeOther.Response.AllowedCredentials[0].CredentialID) {
		t.Fatalf("expected distinct dummy credential IDs for different emails")
	}

	// 5. SEC-32: Registration MUST reject UV=0 attestation (UP=1, UV=0, AT=1 -> flags=0x41).
	reg2Opts, reg2Ceremony, err := svc.BeginRegistration(ctx, alice.ID, origin, rpID, "https")
	if err != nil {
		t.Fatalf("BeginRegistration(uv0): %v", err)
	}
	authUV0 := newVirtualAuthenticator(t, reg2Opts.Response.User.ID)
	attUV0 := authUV0.makeAttestationJSONWithFlags(t, rpID, origin, reg2Opts.Response.Challenge.String(), 0x41)
	if _, err := svc.FinishRegistration(ctx, alice.ID, reg2Ceremony, "NoUVKey", attUV0, "10.0.0.4"); !errors.Is(err, ErrPasskeyVerifyFailed) {
		t.Fatalf("expected ErrPasskeyVerifyFailed on UV=0 registration, got %v", err)
	}

	// 6. SEC-32: Legacy credential whose stored CredentialJSON has Flags.UserVerified=false
	// MUST still succeed login when the CURRENT assertion sets UV=1 (0x05).
	aliceCreds, _ := pkStore.ListByUserID(alice.ID)
	if len(aliceCreds) != 1 {
		t.Fatalf("expected 1 stored passkey for alice, got %d", len(aliceCreds))
	}
	var credObj map[string]any
	if err := json.Unmarshal([]byte(aliceCreds[0].CredentialJSON), &credObj); err != nil {
		t.Fatalf("unmarshal stored cred: %v", err)
	}
	credObj["flags"] = map[string]any{"userPresent": true, "userVerified": false}
	mutatedJSON, _ := json.Marshal(credObj)
	_ = pkStore.UpdateCredentialJSON(aliceCreds[0].ID, string(mutatedJSON), aliceCreds[0].SignCount, time.Now().UTC())

	legOpts, legCeremony, err := svc.BeginLogin(ctx, alice.Email, origin, rpID, "https")
	if err != nil {
		t.Fatalf("BeginLogin(legacy UV=false): %v", err)
	}
	legAssert := auth.makeAssertionJSONWithFlags(t, rpID, origin, legOpts.Response.Challenge.String(), 5, 0x05, false)
	if _, _, err := svc.FinishLogin(ctx, legCeremony, legAssert, "TestUA", "10.0.0.5"); err != nil {
		t.Fatalf("expected fresh UV=1 assertion to succeed on legacy UV=false stored credential, got %v", err)
	}

	// 7. SEC-31: Deactivated user status checked strictly AFTER cryptographic verification.
	// Deactivate alice AFTER registration; forged signature must fail with ErrPasskeyVerifyFailed (NOT ErrAccountDeactivated),
	// whereas a valid cryptographic signature fails with ErrAccountDeactivated.
	alice.IsActive = false
	_ = userStore.Update(alice)

	discBadOpts, discBadCeremony, err := svc.BeginLogin(ctx, "", origin, rpID, "https")
	if err != nil {
		t.Fatalf("BeginLogin(discoverable deactivated bad sig): %v", err)
	}
	// Wrong challenge -> invalid signature!
	badSigAssert := auth.makeAssertionJSON(t, rpID, origin, "wrong-challenge-for-sig-check", 6, true)
	if _, _, err := svc.FinishLogin(ctx, discBadCeremony, badSigAssert, "TestUA", "10.0.0.6"); !errors.Is(err, ErrPasskeyVerifyFailed) {
		t.Fatalf("expected invalid signature on deactivated user to return ErrPasskeyVerifyFailed (not ErrAccountDeactivated), got %v", err)
	}
	_ = discBadOpts

	discGoodOpts, discGoodCeremony, err := svc.BeginLogin(ctx, "", origin, rpID, "https")
	if err != nil {
		t.Fatalf("BeginLogin(discoverable deactivated good sig): %v", err)
	}
	goodSigAssert := auth.makeAssertionJSON(t, rpID, origin, discGoodOpts.Response.Challenge.String(), 7, true)
	if _, _, err := svc.FinishLogin(ctx, discGoodCeremony, goodSigAssert, "TestUA", "10.0.0.7"); !errors.Is(err, ErrAccountDeactivated) {
		t.Fatalf("expected valid signature on deactivated user to return ErrAccountDeactivated, got %v", err)
	}

	// 8. SEC-64: buildWebAuthn fails closed when RPID is empty and AllowedOrigins/RPOrigins are empty or wildcard.
	for _, cfg := range []PasskeyConfig{
		{RPDisplayName: "Empty"},
		{RPDisplayName: "Wildcard", AllowedOrigins: []string{"*"}},
	} {
		unconfiguredSvc := NewPasskeyService(pkStore, userStore, issuer, nil, cfg)
		if _, _, err := unconfiguredSvc.BeginLogin(ctx, "", origin, rpID, "https"); !errors.Is(err, ErrPasskeyVerifyFailed) {
			t.Fatalf("expected fail-closed ErrPasskeyVerifyFailed for config %+v, got %v", cfg, err)
		}
	}
}

func (a *virtualAuthenticator) makeAttestationJSONWithFlags(t *testing.T, rpID, origin, challengeB64 string, flags byte) []byte {
	t.Helper()
	clientData, err := json.Marshal(map[string]any{
		"type":      "webauthn.create",
		"challenge": challengeB64,
		"origin":    origin,
	})
	if err != nil {
		t.Fatalf("marshal clientData: %v", err)
	}

	rpHash := sha256.Sum256([]byte(rpID))
	coseKey := a.encodeCOSEPublicKey()

	var authData bytes.Buffer
	authData.Write(rpHash[:])
	authData.WriteByte(flags)
	var cnt [4]byte
	binary.BigEndian.PutUint32(cnt[:], a.signCount)
	authData.Write(cnt[:])
	authData.Write(make([]byte, 16))
	var idLen [2]byte
	binary.BigEndian.PutUint16(idLen[:], uint16(len(a.credID)))
	authData.Write(idLen[:])
	authData.Write(a.credID)
	authData.Write(coseKey)

	var attObj bytes.Buffer
	attObj.Write(cborUint(5, 3))
	attObj.Write(cborText("fmt"))
	attObj.Write(cborText("none"))
	attObj.Write(cborText("attStmt"))
	attObj.Write(cborUint(5, 0))
	attObj.Write(cborText("authData"))
	attObj.Write(cborBytes(authData.Bytes()))

	credIDB64 := base64.RawURLEncoding.EncodeToString(a.credID)
	payload, err := json.Marshal(map[string]any{
		"id":    credIDB64,
		"rawId": credIDB64,
		"type":  "public-key",
		"response": map[string]any{
			"attestationObject": base64.RawURLEncoding.EncodeToString(attObj.Bytes()),
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
		},
	})
	if err != nil {
		t.Fatalf("marshal attestation response: %v", err)
	}
	return payload
}

type barrierPasskeyStore struct {
	*repositories.PasskeyRepository
	beforeAtomic func()
}

func (b *barrierPasskeyStore) UpdateCredentialJSONAtomic(
	id uuid.UUID,
	prevSignCount, newSignCount uint32,
	credentialJSON string,
	lastUsedAt time.Time,
) (bool, error) {
	if b.beforeAtomic != nil {
		b.beforeAtomic()
	}
	return b.PasskeyRepository.UpdateCredentialJSONAtomic(id, prevSignCount, newSignCount, credentialJSON, lastUsedAt)
}

func TestPasskeyService_AtomicSignCountRejectsConcurrentAndStaleReplay(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "passkey_atomic.db")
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
	t.Cleanup(func() { _ = sqlDB.Close() })

	userRepo := repositories.NewUserRepository(db)
	pkRepo := repositories.NewPasskeyRepository(db)
	alice := &models.User{
		Username: "alice_pk",
		Email:    "alice_pk@example.com",
		Password: "hash",
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := userRepo.Create(alice); err != nil {
		t.Fatalf("create alice: %v", err)
	}

	const (
		origin = "https://vault.local.test"
		rpID   = "vault.local.test"
	)

	// 1. Concurrent non-zero sign_count race: two concurrent logins both verified against
	//    DB sign_count=1 and asserting sign_count=2 hit the barrier right before CAS update.
	//    Exactly ONE must succeed; the other MUST fail closed with ErrPasskeyCloneDetected
	//    and record auth.passkey.clone_warning.
	var (
		barrierMu sync.Mutex
		arrived   int
		releaseCh = make(chan struct{})
	)
	wrappedStore := &barrierPasskeyStore{
		PasskeyRepository: pkRepo,
		beforeAtomic: func() {
			barrierMu.Lock()
			arrived++
			if arrived == 2 {
				close(releaseCh)
			}
			barrierMu.Unlock()
			<-releaseCh
		},
	}
	issuer := &mockSessionIssuer{}
	audit := &mockAuditRecorder{}
	svc := NewPasskeyService(wrappedStore, userRepo, issuer, nil, PasskeyConfig{
		RPDisplayName: "0x40 Cloud",
		RPID:          rpID,
		RPOrigins:     []string{origin},
	})
	svc.SetAuditRecorder(audit)

	// Register non-zero counter passkey (signCount = 1).
	creation, regCeremony, err := svc.BeginRegistration(ctx, alice.ID, origin, rpID, "https")
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	authNonZero := newVirtualAuthenticator(t, creation.Response.User.ID)
	attJSON := authNonZero.makeAttestationJSON(t, rpID, origin, creation.Response.Challenge.String())
	if _, err := svc.FinishRegistration(ctx, alice.ID, regCeremony, "Hardware Key", attJSON, "10.0.0.1"); err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}

	optsA, cerA, err := svc.BeginLogin(ctx, alice.Email, origin, rpID, "https")
	if err != nil {
		t.Fatalf("BeginLogin(A): %v", err)
	}
	optsB, cerB, err := svc.BeginLogin(ctx, alice.Email, origin, rpID, "https")
	if err != nil {
		t.Fatalf("BeginLogin(B): %v", err)
	}
	assertA := authNonZero.makeAssertionJSON(t, rpID, origin, optsA.Response.Challenge.String(), 2, false)
	assertB := authNonZero.makeAssertionJSON(t, rpID, origin, optsB.Response.Challenge.String(), 2, false)

	var (
		wg   sync.WaitGroup
		errA error
		errB error
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _, errA = svc.FinishLogin(ctx, cerA, assertA, "UA-A", "10.0.0.2")
	}()
	go func() {
		defer wg.Done()
		_, _, errB = svc.FinishLogin(ctx, cerB, assertB, "UA-B", "10.0.0.3")
	}()
	wg.Wait()

	if (errA == nil && errB == nil) || (errA != nil && errB != nil) {
		t.Fatalf("expected exactly one concurrent login to succeed and one to fail, got errA=%v errB=%v", errA, errB)
	}
	loserErr := errA
	if loserErr == nil {
		loserErr = errB
	}
	if !errors.Is(loserErr, ErrPasskeyCloneDetected) {
		t.Fatalf("concurrent replay loser error = %v, want ErrPasskeyCloneDetected", loserErr)
	}
	if !audit.hasAction("auth.passkey.clone_warning") {
		t.Fatalf("expected auth.passkey.clone_warning audit event on atomic sign_count CAS failure")
	}

	// 2. Zero-counter authenticator (sign_count = 0 -> 0, e.g. iCloud Keychain / Windows Hello)
	//    continues to authenticate cleanly across multiple logins.
	wrappedStore.beforeAtomic = nil
	regZeroOpts, regZeroCer, err := svc.BeginRegistration(ctx, alice.ID, origin, rpID, "https")
	if err != nil {
		t.Fatalf("BeginRegistration(zero-counter): %v", err)
	}
	authZero := newVirtualAuthenticator(t, regZeroOpts.Response.User.ID)
	authZero.signCount = 0
	attZeroJSON := authZero.makeAttestationJSON(t, rpID, origin, regZeroOpts.Response.Challenge.String())
	if _, err := svc.FinishRegistration(ctx, alice.ID, regZeroCer, "iCloud Passkey", attZeroJSON, "10.0.0.4"); err != nil {
		t.Fatalf("FinishRegistration(zero-counter): %v", err)
	}

	for i := 0; i < 2; i++ {
		zOpts, zCer, err := svc.BeginLogin(ctx, alice.Email, origin, rpID, "https")
		if err != nil {
			t.Fatalf("BeginLogin(zero %d): %v", i, err)
		}
		zAssert := authZero.makeAssertionJSON(t, rpID, origin, zOpts.Response.Challenge.String(), 0, false)
		if _, _, err := svc.FinishLogin(ctx, zCer, zAssert, "Safari", "10.0.0.5"); err != nil {
			t.Fatalf("FinishLogin(zero %d): %v", i, err)
		}
	}
}

func TestPasskeyStepUp_UnblocksStalePasswordlessSessionWithUV1(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "passkey_stepup.db")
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
	t.Cleanup(func() { _ = sqlDB.Close() })

	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)
	pkRepo := repositories.NewPasskeyRepository(db)

	cfg := &config.Config{
		JWT:     config.JWTConfig{Secret: "test-jwt-secret-pk-stepup", Expiration: "24h"},
		Storage: config.StorageConfig{EncryptionKeyBytes: makeTestMasterKey(0x32)},
	}
	settingsSvc := NewSettingsService(settingsRepo, userRepo, cfg)
	authSvc := NewAuthService(userRepo, sessionRepo, settingsSvc, nil, cfg)

	const (
		origin = "https://vault.local.test"
		rpID   = "vault.local.test"
	)
	pkSvc := NewPasskeyService(pkRepo, userRepo, authSvc, nil, PasskeyConfig{
		RPDisplayName: "0x40 Cloud",
		RPID:          rpID,
		RPOrigins:     []string{origin},
	})
	pkSvc.SetStepUpMarker(authSvc.MarkSessionStepUpVerified)

	user := &models.User{
		Username:         "fwd_pk",
		Email:            "fwd_pk@example.com",
		Password:         "!",
		HasLocalPassword: true,
		Role:             models.RoleUser,
		IsActive:         true,
	}
	if err := userRepo.Create(user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	_ = userRepo.UpdateColumns(user.ID, map[string]any{"has_local_password": false})
	user, _ = userRepo.FindByID(user.ID)

	_, tok, err := authSvc.IssueSessionForUser(user, "UA", "10.0.0.1")
	if err != nil {
		t.Fatalf("IssueSessionForUser: %v", err)
	}
	claims, err := authSvc.ValidateSessionToken(ctx, tok)
	if err != nil {
		t.Fatalf("ValidateSessionToken: %v", err)
	}

	// Register a passkey while session is still fresh, then age the session past 10 minutes.
	creation, regCer, err := pkSvc.BeginRegistration(ctx, user.ID, origin, rpID, "https")
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	auth := newVirtualAuthenticator(t, creation.Response.User.ID)
	attJSON := auth.makeAttestationJSON(t, rpID, origin, creation.Response.Challenge.String())
	if _, err := pkSvc.FinishRegistration(ctx, user.ID, regCer, "Biometric Key", attJSON, "10.0.0.1"); err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}

	staleTS := time.Now().UTC().Add(-30 * time.Minute)
	if err := db.Model(&models.Session{}).Where("id = ?", claims.SessionID).Updates(map[string]any{
		"created_at":          staleTS,
		"step_up_verified_at": staleTS,
	}).Error; err != nil {
		t.Fatalf("age session: %v", err)
	}

	if err := authSvc.VerifyStepUpSessionContext(ctx, user.ID, claims.SessionID, "", ""); !errors.Is(err, ErrStepUpReauthRequired) {
		t.Fatalf("expected ErrStepUpReauthRequired on aged session, got %v", err)
	}

	// Non-UV assertion (UP only = 0x01) must fail closed.
	optsNoUV, cerNoUV, err := pkSvc.BeginStepUp(ctx, user.ID, origin, rpID, "https")
	if err != nil {
		t.Fatalf("BeginStepUp(no-uv): %v", err)
	}
	assertNoUV := auth.makeAssertionJSONWithFlags(t, rpID, origin, optsNoUV.Response.Challenge.String(), 2, 0x01, false)
	if _, err := pkSvc.FinishStepUp(ctx, user.ID, claims.SessionID, cerNoUV, assertNoUV, "10.0.0.1"); !errors.Is(err, ErrPasskeyVerifyFailed) {
		t.Fatalf("FinishStepUp without UV=1 = %v, want ErrPasskeyVerifyFailed", err)
	}

	// UV=1 assertion marks session step-up verified without resetting CreatedAt, unblocking ChangePassword.
	optsUV, cerUV, err := pkSvc.BeginStepUp(ctx, user.ID, origin, rpID, "https")
	if err != nil {
		t.Fatalf("BeginStepUp(uv): %v", err)
	}
	assertUV := auth.makeAssertionJSON(t, rpID, origin, optsUV.Response.Challenge.String(), 2, false)
	if _, err := pkSvc.FinishStepUp(ctx, user.ID, claims.SessionID, cerUV, assertUV, "10.0.0.1"); err != nil {
		t.Fatalf("FinishStepUp(uv): %v", err)
	}
	if err := authSvc.ChangePasswordWithOptions(ctx, user.ID, claims.SessionID, &models.ChangePasswordRequest{
		NewPassword: "PasskeyStepUpPW!2026",
	}, ChangePasswordOptions{}); err != nil {
		t.Fatalf("ChangePasswordWithOptions after passkey step-up: %v", err)
	}
}

func TestPasskeyService_FinishRegistrationClearsStepUpUnlockUntil(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "passkey_clear_unlock.db")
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
	t.Cleanup(func() { _ = sqlDB.Close() })

	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)
	pkRepo := repositories.NewPasskeyRepository(db)

	cfg := &config.Config{
		JWT:     config.JWTConfig{Secret: "test-jwt-secret-pk-clear-unlock", Expiration: "24h"},
		Storage: config.StorageConfig{EncryptionKeyBytes: makeTestMasterKey(0x33)},
	}
	settingsSvc := NewSettingsService(settingsRepo, userRepo, cfg)
	authSvc := NewAuthService(userRepo, sessionRepo, settingsSvc, nil, cfg)

	const (
		origin = "https://vault.local.test"
		rpID   = "vault.local.test"
	)
	pkSvc := NewPasskeyService(pkRepo, userRepo, authSvc, nil, PasskeyConfig{
		RPDisplayName: "0x40 Cloud",
		RPID:          rpID,
		RPOrigins:     []string{origin},
	})

	unlockUntil := time.Now().UTC().Add(15 * time.Minute)
	user := &models.User{
		Username:          "fwd_unlock_pk",
		Email:             "fwd_unlock_pk@example.com",
		Password:          "!",
		HasLocalPassword:  true,
		Role:              models.RoleUser,
		IsActive:          true,
		StepUpUnlockUntil: &unlockUntil,
	}
	if err := userRepo.Create(user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := userRepo.UpdateColumns(user.ID, map[string]any{"has_local_password": false}); err != nil {
		t.Fatalf("mark passwordless: %v", err)
	}

	creation, regCer, err := pkSvc.BeginRegistration(ctx, user.ID, origin, rpID, "https")
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	auth := newVirtualAuthenticator(t, creation.Response.User.ID)
	attJSON := auth.makeAttestationJSON(t, rpID, origin, creation.Response.Challenge.String())
	if _, err := pkSvc.FinishRegistration(ctx, user.ID, regCer, "Security Key", attJSON, "10.0.0.9"); err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}

	reloaded, err := userRepo.FindByID(user.ID)
	if err != nil || reloaded == nil {
		t.Fatalf("FindByID: %v", err)
	}
	if reloaded.StepUpUnlockUntil != nil {
		t.Fatalf("expected StepUpUnlockUntil cleared after passkey FinishRegistration, got %v", *reloaded.StepUpUnlockUntil)
	}
}

