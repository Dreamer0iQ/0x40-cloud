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
	"strings"
	"sync"
	"testing"
	"time"

	appcrypto "github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/google/uuid"
)

type memAPITokenStore struct {
	mu              sync.Mutex
	byID            map[uuid.UUID]*models.APIToken
	byHash          map[string]*models.APIToken
	findByHashCalls int
	updateUsedCalls int
}

func newMemAPITokenStore() *memAPITokenStore {
	return &memAPITokenStore{
		byID:   make(map[uuid.UUID]*models.APIToken),
		byHash: make(map[string]*models.APIToken),
	}
}

func cloneAPIToken(t *models.APIToken) *models.APIToken {
	if t == nil {
		return nil
	}
	cp := *t
	if t.LastUsedAt != nil {
		v := *t.LastUsedAt
		cp.LastUsedAt = &v
	}
	if t.ExpiresAt != nil {
		v := *t.ExpiresAt
		cp.ExpiresAt = &v
	}
	if t.RevokedAt != nil {
		v := *t.RevokedAt
		cp.RevokedAt = &v
	}
	return &cp
}

func (m *memAPITokenStore) Create(token *models.APIToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := cloneAPIToken(token)
	m.byID[cp.ID] = cp
	m.byHash[cp.TokenHash] = cp
	return nil
}

func (m *memAPITokenStore) FindByHash(tokenHash string) (*models.APIToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.findByHashCalls++
	tok, ok := m.byHash[tokenHash]
	if !ok {
		return nil, nil
	}
	return cloneAPIToken(tok), nil
}

func (m *memAPITokenStore) FindByID(id uuid.UUID) (*models.APIToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tok, ok := m.byID[id]
	if !ok {
		return nil, nil
	}
	return cloneAPIToken(tok), nil
}

func (m *memAPITokenStore) FindActiveByUserID(userID uint) ([]models.APIToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []models.APIToken
	for _, tok := range m.byID {
		if tok.UserID == userID && tok.RevokedAt == nil {
			out = append(out, *cloneAPIToken(tok))
		}
	}
	return out, nil
}

func (m *memAPITokenStore) UpdateLastUsed(id uuid.UUID, t time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.updateUsedCalls++
	if tok, ok := m.byID[id]; ok {
		ts := t
		tok.LastUsedAt = &ts
	}
	return nil
}

func (m *memAPITokenStore) Revoke(id uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if tok, ok := m.byID[id]; ok && tok.RevokedAt == nil {
		now := time.Now().UTC()
		tok.RevokedAt = &now
	}
	return nil
}

func (m *memAPITokenStore) getStats() (findByHashCalls, updateUsedCalls int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.findByHashCalls, m.updateUsedCalls
}

type memTokenUserStore struct {
	mu    sync.Mutex
	users map[uint]*models.User
}

func newMemTokenUserStore(users ...*models.User) *memTokenUserStore {
	m := &memTokenUserStore{users: make(map[uint]*models.User)}
	for _, u := range users {
		cp := *u
		m.users[cp.ID] = &cp
	}
	return m
}

func (m *memTokenUserStore) FindByID(id uint) (*models.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return nil, nil
	}
	cp := *u
	return &cp, nil
}

func (m *memTokenUserStore) setActive(id uint, active bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u, ok := m.users[id]; ok {
		u.IsActive = active
	}
}

func testMasterKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return key
}

func TestNewTokenServiceKeyDerivation(t *testing.T) {
	t.Run("rejects invalid master key lengths", func(t *testing.T) {
		for _, bad := range [][]byte{nil, {}, make([]byte, 16), make([]byte, 31), make([]byte, 33)} {
			if _, err := NewTokenService(nil, nil, bad); !errors.Is(err, appcrypto.ErrInvalidKey) {
				t.Fatalf("len=%d: expected ErrInvalidKey, got %v", len(bad), err)
			}
		}
	})

	t.Run("HKDF PAT pepper is domain-separated from all other purposes", func(t *testing.T) {
		masterKey := testMasterKey(t)
		patPepper, err := appcrypto.DeriveSubkey(masterKey, appcrypto.PurposePATPepper)
		if err != nil {
			t.Fatalf("DeriveSubkey(PurposePATPepper): %v", err)
		}
		if len(patPepper) != 32 || bytes.Equal(patPepper, masterKey) {
			t.Fatalf("invalid PAT pepper derivation")
		}
		for _, otherPurpose := range []string{
			appcrypto.PurposeFileKEK,
			appcrypto.PurposeTOTPSecret,
			appcrypto.PurposeBackupPepper,
			appcrypto.PurposeManifest,
		} {
			otherKey, err := appcrypto.DeriveSubkey(masterKey, otherPurpose)
			if err != nil {
				t.Fatalf("DeriveSubkey(%q): %v", otherPurpose, err)
			}
			if bytes.Equal(patPepper, otherKey) {
				t.Fatalf("PurposePATPepper collided with %q", otherPurpose)
			}
		}
	})

	t.Run("different master keys yield different HMAC hashes", func(t *testing.T) {
		svc1, err := NewTokenServiceWithStores(newMemAPITokenStore(), newMemTokenUserStore(), testMasterKey(t))
		if err != nil {
			t.Fatalf("svc1: %v", err)
		}
		svc2, err := NewTokenServiceWithStores(newMemAPITokenStore(), newMemTokenUserStore(), testMasterKey(t))
		if err != nil {
			t.Fatalf("svc2: %v", err)
		}
		sample := "0x40_pat_" + strings.Repeat("a", 64)
		if svc1.hashToken(sample) == svc2.hashToken(sample) {
			t.Fatalf("expected distinct HMAC hashes for different master keys")
		}
	})
}

func TestCreateTokenFormatHashingAndValidation(t *testing.T) {
	masterKey := testMasterKey(t)
	tokenStore := newMemAPITokenStore()
	userStore := newMemTokenUserStore(&models.User{
		ID:       1,
		Username: "alice",
		Email:    "alice@example.com",
		Role:     models.RoleUser,
		IsActive: true,
	})
	svc, err := NewTokenServiceWithStores(tokenStore, userStore, masterKey)
	if err != nil {
		t.Fatalf("NewTokenServiceWithStores: %v", err)
	}

	t.Run("generates valid format, HMAC hash, prefix, and DTO", func(t *testing.T) {
		fixedNow := time.Date(2026, 12, 13, 10, 8, 0, 0, time.UTC)
		svc.nowFunc = func() time.Time { return fixedNow }

		resp, rawToken, err := svc.CreateToken(1, models.CreateAPITokenRequest{
			Name:          "  MacBook Finder WebDAV  ",
			Scopes:        []string{models.ScopeDAVRead, models.ScopeDAVWrite, models.ScopeDAVRead},
			ExpiresInDays: 90,
		})
		if err != nil {
			t.Fatalf("CreateToken: %v", err)
		}

		// Raw token format: "0x40_pat_" + 64 lowercase hex chars
		if !strings.HasPrefix(rawToken, "0x40_pat_") {
			t.Fatalf("rawToken missing prefix: %q", rawToken)
		}
		hexSuffix := strings.TrimPrefix(rawToken, "0x40_pat_")
		if len(hexSuffix) != 64 {
			t.Fatalf("expected 64 hex chars, got %d", len(hexSuffix))
		}
		decoded, err := hex.DecodeString(hexSuffix)
		if err != nil || len(decoded) != 32 {
			t.Fatalf("suffix is not 32 random bytes hex: err=%v len=%d", err, len(decoded))
		}
		if hexSuffix != strings.ToLower(hexSuffix) {
			t.Fatalf("expected lowercase hex suffix, got %q", hexSuffix)
		}

		// Response fields
		if resp.Name != "MacBook Finder WebDAV" {
			t.Fatalf("Name=%q, want trimmed name", resp.Name)
		}
		if resp.Prefix != rawToken[:16] {
			t.Fatalf("Prefix=%q, want %q", resp.Prefix, rawToken[:16])
		}
		if len(resp.Scopes) != 2 || resp.Scopes[0] != models.ScopeDAVRead || resp.Scopes[1] != models.ScopeDAVWrite {
			t.Fatalf("unexpected deduplicated scopes: %v", resp.Scopes)
		}
		if resp.LastUsedAt != nil {
			t.Fatalf("expected nil LastUsedAt on creation, got %v", resp.LastUsedAt)
		}
		wantExp := fixedNow.Add(90 * 24 * time.Hour)
		if resp.ExpiresAt == nil || !resp.ExpiresAt.Equal(wantExp) {
			t.Fatalf("ExpiresAt=%v, want %v", resp.ExpiresAt, wantExp)
		}

		// Verify DB record stores HMAC-SHA256(patPepper, rawToken), NEVER plaintext!
		stored, err := tokenStore.FindByID(resp.ID)
		if err != nil || stored == nil {
			t.Fatalf("FindByID failed: %v", err)
		}
		pepper, err := appcrypto.DeriveSubkey(masterKey, appcrypto.PurposePATPepper)
		if err != nil {
			t.Fatalf("DeriveSubkey: %v", err)
		}
		mac := hmac.New(sha256.New, pepper)
		mac.Write([]byte(rawToken))
		wantHash := hex.EncodeToString(mac.Sum(nil))

		if stored.TokenHash != wantHash {
			t.Fatalf("stored TokenHash=%q, want %q", stored.TokenHash, wantHash)
		}
		if stored.TokenHash == rawToken || strings.Contains(stored.TokenHash, "0x40_pat_") {
			t.Fatalf("plaintext token must never be stored")
		}

		// DTO JSON must never leak hash or full raw token
		rawJSON, err := json.Marshal(resp)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		jsonStr := string(rawJSON)
		if strings.Contains(jsonStr, rawToken) || strings.Contains(jsonStr, stored.TokenHash) || strings.Contains(jsonStr, "token_hash") {
			t.Fatalf("response JSON leaked secret material: %s", jsonStr)
		}

		// Consecutive token generation must produce unique tokens
		resp2, rawToken2, err := svc.CreateToken(1, models.CreateAPITokenRequest{
			Name:   "No Expiry Token",
			Scopes: []string{models.ScopeFilesRead},
		})
		if err != nil {
			t.Fatalf("second CreateToken: %v", err)
		}
		if rawToken2 == rawToken || resp2.ID == resp.ID {
			t.Fatalf("expected distinct tokens across calls")
		}
		if resp2.ExpiresAt != nil {
			t.Fatalf("expected nil ExpiresAt when expires_in_days is 0/omitted, got %v", resp2.ExpiresAt)
		}
	})

	t.Run("accepts 80-rune unicode name and rejects invalid inputs", func(t *testing.T) {
		okName := strings.Repeat("Ж", 80)
		if _, _, err := svc.CreateToken(1, models.CreateAPITokenRequest{
			Name:   okName,
			Scopes: []string{models.ScopeFilesRead},
		}); err != nil {
			t.Fatalf("expected 80-rune name to succeed, got %v", err)
		}

		badCases := []struct {
			label  string
			userID uint
			req    models.CreateAPITokenRequest
		}{
			{"zero user", 0, models.CreateAPITokenRequest{Name: "Valid", Scopes: []string{models.ScopeFilesRead}}},
			{"empty name", 1, models.CreateAPITokenRequest{Name: "", Scopes: []string{models.ScopeFilesRead}}},
			{"whitespace name", 1, models.CreateAPITokenRequest{Name: "   \t ", Scopes: []string{models.ScopeFilesRead}}},
			{"81 ascii name", 1, models.CreateAPITokenRequest{Name: strings.Repeat("a", 81), Scopes: []string{models.ScopeFilesRead}}},
			{"81 unicode name", 1, models.CreateAPITokenRequest{Name: strings.Repeat("Ж", 81), Scopes: []string{models.ScopeFilesRead}}},
			{"nil scopes", 1, models.CreateAPITokenRequest{Name: "Valid", Scopes: nil}},
			{"empty scopes", 1, models.CreateAPITokenRequest{Name: "Valid", Scopes: []string{}}},
			{"unknown scope", 1, models.CreateAPITokenRequest{Name: "Valid", Scopes: []string{"admin:all"}}},
			{"wildcard scope", 1, models.CreateAPITokenRequest{Name: "Valid", Scopes: []string{"*"}}},
			{"blank scope", 1, models.CreateAPITokenRequest{Name: "Valid", Scopes: []string{""}}},
			{"padded scope", 1, models.CreateAPITokenRequest{Name: "Valid", Scopes: []string{" files:read "}}},
			{"mixed valid and unknown scope", 1, models.CreateAPITokenRequest{Name: "Valid", Scopes: []string{models.ScopeFilesRead, "files:delete"}}},
			{"negative expiry", 1, models.CreateAPITokenRequest{Name: "Valid", Scopes: []string{models.ScopeFilesRead}, ExpiresInDays: -1}},
			{"excessive expiry", 1, models.CreateAPITokenRequest{Name: "Valid", Scopes: []string{models.ScopeFilesRead}, ExpiresInDays: 3651}},
		}

		for _, tc := range badCases {
			if _, _, err := svc.CreateToken(tc.userID, tc.req); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("%s: expected ErrInvalidInput, got %v", tc.label, err)
			}
		}
	})
}

func TestTokenClaimsHasScope(t *testing.T) {
	var nilClaims *TokenClaims
	if nilClaims.HasScope(models.ScopeFilesRead) {
		t.Fatalf("nil TokenClaims must return false")
	}

	cases := []struct {
		name    string
		granted []string
		want    map[string]bool
	}{
		{
			name:    "files:read only",
			granted: []string{models.ScopeFilesRead},
			want: map[string]bool{
				models.ScopeFilesRead:   true,
				models.ScopeFilesWrite:  false,
				models.ScopeSharesWrite: false,
				models.ScopeDAVRead:     false,
				models.ScopeDAVWrite:    false,
				"unknown":               false,
				"":                      false,
			},
		},
		{
			name:    "files:write implies files:read",
			granted: []string{models.ScopeFilesWrite},
			want: map[string]bool{
				models.ScopeFilesRead:   true,
				models.ScopeFilesWrite:  true,
				models.ScopeSharesWrite: false,
				models.ScopeDAVRead:     false,
				models.ScopeDAVWrite:    false,
			},
		},
		{
			name:    "dav:read only",
			granted: []string{models.ScopeDAVRead},
			want: map[string]bool{
				models.ScopeFilesRead:   false,
				models.ScopeFilesWrite:  false,
				models.ScopeSharesWrite: false,
				models.ScopeDAVRead:     true,
				models.ScopeDAVWrite:    false,
			},
		},
		{
			name:    "dav:write implies dav:read",
			granted: []string{models.ScopeDAVWrite},
			want: map[string]bool{
				models.ScopeFilesRead:   false,
				models.ScopeFilesWrite:  false,
				models.ScopeSharesWrite: false,
				models.ScopeDAVRead:     true,
				models.ScopeDAVWrite:    true,
			},
		},
		{
			name:    "shares:write is exact match only",
			granted: []string{models.ScopeSharesWrite},
			want: map[string]bool{
				models.ScopeFilesRead:   false,
				models.ScopeFilesWrite:  false,
				models.ScopeSharesWrite: true,
				models.ScopeDAVRead:     false,
				models.ScopeDAVWrite:    false,
			},
		},
		{
			name:    "unknown granted scope never matches",
			granted: []string{"admin:all"},
			want: map[string]bool{
				"admin:all":           false,
				models.ScopeFilesRead: false,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := &TokenClaims{Scopes: tc.granted}
			for reqScope, expected := range tc.want {
				if got := claims.HasScope(reqScope); got != expected {
					t.Fatalf("granted=%v HasScope(%q)=%v, want %v", tc.granted, reqScope, got, expected)
				}
			}
		})
	}
}

func TestValidateTokenLifecycleAndThrottling(t *testing.T) {
	masterKey := testMasterKey(t)
	tokenStore := newMemAPITokenStore()
	userStore := newMemTokenUserStore(&models.User{
		ID:       42,
		Username: "AliceDev",
		Email:    "alice@example.com",
		Role:     models.RoleAdmin,
		IsActive: true,
	})
	svc, err := NewTokenServiceWithStores(tokenStore, userStore, masterKey)
	if err != nil {
		t.Fatalf("NewTokenServiceWithStores: %v", err)
	}

	var clockMu sync.Mutex
	curTime := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	svc.nowFunc = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}
	setClock := func(ts time.Time) {
		clockMu.Lock()
		curTime = ts
		clockMu.Unlock()
	}

	created, rawToken, err := svc.CreateToken(42, models.CreateAPITokenRequest{
		Name:          "CLI Sync",
		Scopes:        []string{models.ScopeFilesWrite, models.ScopeSharesWrite},
		ExpiresInDays: 7,
	})
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}

	// 1st validation: succeeds and sets LastUsedAt
	claims, err := svc.ValidateToken(context.Background(), rawToken)
	if err != nil {
		t.Fatalf("ValidateToken: %v", err)
	}
	if claims.TokenID != created.ID || claims.UserID != 42 || claims.Username != "AliceDev" || claims.Email != "alice@example.com" || claims.Role != models.RoleAdmin {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if !claims.HasScope(models.ScopeFilesRead) || !claims.HasScope(models.ScopeFilesWrite) || !claims.HasScope(models.ScopeSharesWrite) || claims.HasScope(models.ScopeDAVRead) {
		t.Fatalf("unexpected scopes in claims: %v", claims.Scopes)
	}
	_, updates := tokenStore.getStats()
	if updates != 1 {
		t.Fatalf("expected 1 UpdateLastUsed call on first use, got %d", updates)
	}

	// Within 5-minute throttle window: should NOT write to DB again
	setClock(curTime.Add(2 * time.Minute))
	if _, err := svc.ValidateToken(context.Background(), rawToken); err != nil {
		t.Fatalf("ValidateToken(+2m): %v", err)
	}
	setClock(curTime.Add(2*time.Minute + 59*time.Second)) // total +4m59s
	if _, err := svc.ValidateToken(context.Background(), rawToken); err != nil {
		t.Fatalf("ValidateToken(+4m59s): %v", err)
	}
	_, updates = tokenStore.getStats()
	if updates != 1 {
		t.Fatalf("expected UpdateLastUsed to remain throttled at 1, got %d", updates)
	}

	// At >= 5 minutes since last update: should update LastUsedAt again
	setClock(curTime.Add(1 * time.Second)) // total +5m00s
	if _, err := svc.ValidateToken(context.Background(), rawToken); err != nil {
		t.Fatalf("ValidateToken(+5m): %v", err)
	}
	_, updates = tokenStore.getStats()
	if updates != 2 {
		t.Fatalf("expected UpdateLastUsed to fire after 5m throttle (count=2), got %d", updates)
	}

	// Concurrent reads under -race
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if c, err := svc.ValidateToken(context.Background(), rawToken); err != nil || c.UserID != 42 {
				t.Errorf("concurrent ValidateToken failed: claims=%+v err=%v", c, err)
			}
		}()
	}
	wg.Wait()

	// Malformed / unknown / wrong-pepper tokens rejected
	for _, bad := range []string{
		"",
		"not-a-pat",
		"0x40_pat_short",
		"0x40_pat_" + strings.Repeat("z", 64), // non-hex
		"0x40_pat_" + strings.Repeat("0", 64), // valid format, nonexistent
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig",
	} {
		if _, err := svc.ValidateToken(context.Background(), bad); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("token=%q: expected ErrInvalidToken, got %v", bad, err)
		}
	}

	otherSvc, _ := NewTokenServiceWithStores(tokenStore, userStore, testMasterKey(t))
	if _, err := otherSvc.ValidateToken(context.Background(), rawToken); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken with different master key, got %v", err)
	}

	// Deactivated user rejected
	userStore.setActive(42, false)
	if _, err := svc.ValidateToken(context.Background(), rawToken); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for deactivated user, got %v", err)
	}
	userStore.setActive(42, true)

	// Expired token rejected (exact boundary)
	setClock(*created.ExpiresAt)
	if _, err := svc.ValidateToken(context.Background(), rawToken); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken at exact expiration timestamp, got %v", err)
	}

	// Reset clock before expiry and verify revocation immediately invalidates token
	setClock(created.CreatedAt.Add(time.Hour))
	if _, err := svc.ValidateToken(context.Background(), rawToken); err != nil {
		t.Fatalf("expected token valid before expiry, got %v", err)
	}
	if err := svc.RevokeToken(42, created.ID); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	if _, err := svc.ValidateToken(context.Background(), rawToken); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken after revocation, got %v", err)
	}
}

func TestAuthenticateBasic(t *testing.T) {
	masterKey := testMasterKey(t)
	tokenStore := newMemAPITokenStore()
	userStore := newMemTokenUserStore(
		&models.User{ID: 1, Username: "AliceDev", Email: "alice@example.com", Role: models.RoleUser, IsActive: true},
		&models.User{ID: 2, Username: "BobOps", Email: "bob@example.com", Role: models.RoleUser, IsActive: true},
	)
	svc, err := NewTokenServiceWithStores(tokenStore, userStore, masterKey)
	if err != nil {
		t.Fatalf("NewTokenServiceWithStores: %v", err)
	}

	created, rawToken, err := svc.CreateToken(1, models.CreateAPITokenRequest{
		Name:   "Finder WebDAV",
		Scopes: []string{models.ScopeDAVWrite},
	})
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}

	t.Run("immediately rejects non-PAT user password without querying store", func(t *testing.T) {
		beforeLookups, _ := tokenStore.getStats()
		for _, pw := range []string{"MyAccountPassword123!", "", "0x40_not_pat_abc", "Bearer " + rawToken} {
			if _, err := svc.AuthenticateBasic(context.Background(), "alice@example.com", pw); !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("password=%q: expected ErrInvalidToken, got %v", pw, err)
			}
		}
		afterLookups, _ := tokenStore.getStats()
		if afterLookups != beforeLookups {
			t.Fatalf("non-PAT password must be rejected before store lookup (lookups went %d -> %d)", beforeLookups, afterLookups)
		}
	})

	t.Run("rejects mismatched username/email without updating last_used_at", func(t *testing.T) {
		for _, wrongID := range []string{"", "   ", "bob@example.com", "BobOps", "eve@example.com", "alice"} {
			if _, err := svc.AuthenticateBasic(context.Background(), wrongID, rawToken); !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("username=%q: expected ErrInvalidToken, got %v", wrongID, err)
			}
		}
		_, updates := tokenStore.getStats()
		if updates != 0 {
			t.Fatalf("mismatched Basic auth must not bump last_used_at, got %d updates", updates)
		}
	})

	t.Run("accepts case-insensitive email and username", func(t *testing.T) {
		for _, goodID := range []string{"alice@example.com", "ALICE@EXAMPLE.COM", "AliceDev", "alicedev"} {
			claims, err := svc.AuthenticateBasic(context.Background(), goodID, rawToken)
			if err != nil {
				t.Fatalf("username=%q: AuthenticateBasic failed: %v", goodID, err)
			}
			if claims.UserID != 1 || claims.TokenID != created.ID || !claims.HasScope(models.ScopeDAVRead) || !claims.HasScope(models.ScopeDAVWrite) {
				t.Fatalf("username=%q: unexpected claims %+v", goodID, claims)
			}
		}
		_, updates := tokenStore.getStats()
		if updates != 1 {
			t.Fatalf("expected throttled single last_used_at update across rapid Basic auth calls, got %d", updates)
		}
	})
}

func TestListAndRevokeTokensOwnerIsolation(t *testing.T) {
	masterKey := testMasterKey(t)
	tokenStore := newMemAPITokenStore()
	userStore := newMemTokenUserStore(
		&models.User{ID: 1, Username: "alice", Email: "alice@example.com", IsActive: true},
		&models.User{ID: 2, Username: "bob", Email: "bob@example.com", IsActive: true},
	)
	svc, err := NewTokenServiceWithStores(tokenStore, userStore, masterKey)
	if err != nil {
		t.Fatalf("NewTokenServiceWithStores: %v", err)
	}

	// Empty list returns non-nil slice so JSON marshals as []
	empty, err := svc.ListTokens(1)
	if err != nil {
		t.Fatalf("ListTokens(empty): %v", err)
	}
	if empty == nil || len(empty) != 0 {
		t.Fatalf("expected non-nil empty slice, got %#v", empty)
	}

	tokAlice, _, err := svc.CreateToken(1, models.CreateAPITokenRequest{Name: "Alice CLI", Scopes: []string{models.ScopeFilesRead}})
	if err != nil {
		t.Fatalf("CreateToken(alice): %v", err)
	}
	tokBob, _, err := svc.CreateToken(2, models.CreateAPITokenRequest{Name: "Bob DAV", Scopes: []string{models.ScopeDAVRead}})
	if err != nil {
		t.Fatalf("CreateToken(bob): %v", err)
	}

	aliceList, err := svc.ListTokens(1)
	if err != nil || len(aliceList) != 1 || aliceList[0].ID != tokAlice.ID {
		t.Fatalf("unexpected Alice list: %+v err=%v", aliceList, err)
	}
	bobList, err := svc.ListTokens(2)
	if err != nil || len(bobList) != 1 || bobList[0].ID != tokBob.ID {
		t.Fatalf("unexpected Bob list: %+v err=%v", bobList, err)
	}

	// Bob cannot revoke Alice's token
	if err := svc.RevokeToken(2, tokAlice.ID); !errors.Is(err, ErrAPITokenNotFound) {
		t.Fatalf("expected ErrAPITokenNotFound for cross-user revoke, got %v", err)
	}
	// Nil UUID and nonexistent UUID
	if err := svc.RevokeToken(1, uuid.Nil); !errors.Is(err, ErrAPITokenNotFound) {
		t.Fatalf("expected ErrAPITokenNotFound for uuid.Nil, got %v", err)
	}
	if err := svc.RevokeToken(1, uuid.New()); !errors.Is(err, ErrAPITokenNotFound) {
		t.Fatalf("expected ErrAPITokenNotFound for unknown id, got %v", err)
	}

	// Owner revokes successfully, disappears from list, and cannot be revoked twice
	if err := svc.RevokeToken(1, tokAlice.ID); err != nil {
		t.Fatalf("RevokeToken(alice): %v", err)
	}
	if err := svc.RevokeToken(1, tokAlice.ID); !errors.Is(err, ErrAPITokenNotFound) {
		t.Fatalf("expected ErrAPITokenNotFound on second revoke, got %v", err)
	}
	aliceAfter, err := svc.ListTokens(1)
	if err != nil || len(aliceAfter) != 0 {
		t.Fatalf("expected 0 active tokens after revoke, got %+v err=%v", aliceAfter, err)
	}
}

func TestTokenService_PreviousMasterKeyAndCryptoServiceFallback(t *testing.T) {
	ctx := context.Background()
	masterKey1 := testMasterKey(t)
	masterKey2 := testMasterKey(t)
	masterKey3 := testMasterKey(t)

	tokenStore := newMemAPITokenStore()
	userStore := newMemTokenUserStore(&models.User{
		ID:       1,
		Username: "alice",
		Email:    "alice@example.com",
		Role:     models.RoleUser,
		IsActive: true,
	})

	// 1. Issue a PAT under masterKey1.
	svc1, err := NewTokenServiceWithStores(tokenStore, userStore, masterKey1)
	if err != nil {
		t.Fatalf("svc1: %v", err)
	}
	pat1Resp, rawPAT1, err := svc1.CreateToken(1, models.CreateAPITokenRequest{
		Name:   "Legacy CLI Token",
		Scopes: []string{models.ScopeFilesRead, models.ScopeDAVRead},
	})
	if err != nil {
		t.Fatalf("CreateToken(v1): %v", err)
	}

	// 2. Rotate to masterKey2 WITHOUT fallback -> PAT1 is rejected.
	svc2NoFallback, err := NewTokenServiceWithStores(tokenStore, userStore, masterKey2)
	if err != nil {
		t.Fatalf("svc2NoFallback: %v", err)
	}
	if _, err := svc2NoFallback.ValidateToken(ctx, rawPAT1); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken without fallback pepper, got %v", err)
	}

	// 3. Register ENCRYPTION_KEY_PREVIOUS directly -> PAT1 validates via ValidateToken & AuthenticateBasic!
	if err := svc2NoFallback.SetPreviousMasterKey(masterKey1); err != nil {
		t.Fatalf("SetPreviousMasterKey: %v", err)
	}
	claims, err := svc2NoFallback.ValidateToken(ctx, rawPAT1)
	if err != nil || claims.TokenID != pat1Resp.ID || claims.UserID != 1 {
		t.Fatalf("ValidateToken(PAT1 with previous key): claims=%+v err=%v", claims, err)
	}
	davClaims, err := svc2NoFallback.AuthenticateBasic(ctx, "alice", rawPAT1)
	if err != nil || davClaims.TokenID != pat1Resp.ID {
		t.Fatalf("AuthenticateBasic(PAT1 with previous key): claims=%+v err=%v", davClaims, err)
	}

	// 4. Issue a second PAT under masterKey2.
	pat2Resp, rawPAT2, err := svc2NoFallback.CreateToken(1, models.CreateAPITokenRequest{
		Name:   "V2 Token",
		Scopes: []string{models.ScopeFilesWrite},
	})
	if err != nil {
		t.Fatalf("CreateToken(v2): %v", err)
	}

	// 5. Full CryptoService multi-rotation lifecycle: K1 -> K2 -> K3, then restart with ONLY K3 (no ENCRYPTION_KEY_PREVIOUS).
	backend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	keyStore := newMemEncryptionKeyStore()
	settingsStore := newMemCryptoSettingsStore()
	dataStore := newMemManifestDataStore()

	cs1 := NewCryptoServiceWithStores(keyStore, settingsStore, dataStore, backend)
	if _, _, err := cs1.BootstrapKeyRing(ctx, masterKey1, nil); err != nil {
		t.Fatalf("BootstrapKeyRing(K1): %v", err)
	}
	cs2 := NewCryptoServiceWithStores(keyStore, settingsStore, dataStore, backend)
	if _, rewrapped, err := cs2.BootstrapKeyRing(ctx, masterKey2, masterKey1); err != nil || !rewrapped {
		t.Fatalf("BootstrapKeyRing(K1->K2): rewrapped=%v err=%v", rewrapped, err)
	}
	cs3 := NewCryptoServiceWithStores(keyStore, settingsStore, dataStore, backend)
	if _, rewrapped, err := cs3.BootstrapKeyRing(ctx, masterKey3, masterKey2); err != nil || !rewrapped {
		t.Fatalf("BootstrapKeyRing(K2->K3): rewrapped=%v err=%v", rewrapped, err)
	}
	// Clean restart with ONLY masterKey3 (ENCRYPTION_KEY_PREVIOUS removed from .env!).
	csRestart := NewCryptoServiceWithStores(keyStore, settingsStore, dataStore, backend)
	if _, rewrapped, err := csRestart.BootstrapKeyRing(ctx, masterKey3, nil); err != nil || rewrapped {
		t.Fatalf("BootstrapKeyRing(K3 clean restart): rewrapped=%v err=%v", rewrapped, err)
	}

	svc3, err := NewTokenServiceWithStores(tokenStore, userStore, masterKey3)
	if err != nil {
		t.Fatalf("svc3: %v", err)
	}
	svc3.SetFallbackPeppers(csRestart.FallbackPATPeppers())

	// BOTH PAT1 (from K1) and PAT2 (from K2) must still validate under K3!
	if c1, err := svc3.ValidateToken(ctx, rawPAT1); err != nil || c1.TokenID != pat1Resp.ID {
		t.Fatalf("PAT1 failed after K1->K2->K3 rotation: claims=%+v err=%v", c1, err)
	}
	if c2, err := svc3.ValidateToken(ctx, rawPAT2); err != nil || c2.TokenID != pat2Resp.ID {
		t.Fatalf("PAT2 failed after K2->K3 rotation: claims=%+v err=%v", c2, err)
	}
}
