package services

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/redis/go-redis/v9"
)

// SessionIssuer creates an authenticated session and signed JWT token for a verified user.
// Implemented by AuthService (and mockable in unit tests) so Passkey, OIDC, and ForwardAuth
// services do not couple directly to AuthService internals.
type SessionIssuer interface {
	IssueSessionForUser(user *models.User, userAgent, ipAddress string) (*models.AuthResponse, string, error)
}

// AuditRecorder is an optional sink for recording security-relevant authentication events.
type AuditRecorder interface {
	Record(actorID uint, actorUsername, action, target, ip string, metadata map[string]any)
}

// AuthProvidersInfo describes which sign-in methods are currently enabled on this instance.
type AuthProvidersInfo struct {
	OIDCEnabled         bool   `json:"oidc_enabled"`
	OIDCDisplayName     string `json:"oidc_display_name"`
	PasskeysEnabled     bool   `json:"passkeys_enabled"`
	ForwardAuthEnabled  bool   `json:"forward_auth_enabled"`
	RegistrationEnabled bool   `json:"registration_enabled"`
}

// ResolveIssuedToken extracts the JWT session token from SessionIssuer.IssueSessionForUser results,
// supporting implementations that populate either the returned token string, AuthResponse.Token, or both.
func ResolveIssuedToken(resp *models.AuthResponse, token string) string {
	trimmed := strings.TrimSpace(token)
	if strings.Count(trimmed, ".") == 2 {
		return trimmed
	}
	if resp != nil && strings.TrimSpace(resp.Token) != "" {
		return strings.TrimSpace(resp.Token)
	}
	return trimmed
}

func generateRandomBase64URL(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("failed to generate random bytes: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

const maxLocalEphemeralEntries = 10000

type ephemeralEntry struct {
	data      []byte
	expiresAt time.Time
}

// ephemeralStore provides atomic single-use TTL storage for short-lived authentication
// ceremonies (WebAuthn SessionData, OIDC PKCE/state/nonce records). It uses Redis when
// available and falls back to a bounded, thread-safe in-memory TTL store otherwise.
type ephemeralStore struct {
	redisClient *redis.Client
	prefix      string

	mu      sync.Mutex
	entries map[string]ephemeralEntry
}

func newEphemeralStore(redisClient *redis.Client, prefix string) *ephemeralStore {
	return &ephemeralStore{
		redisClient: redisClient,
		prefix:      prefix,
		entries:     make(map[string]ephemeralEntry),
	}
}

func (s *ephemeralStore) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if strings.TrimSpace(key) == "" {
		return errors.New("ephemeral store: empty key")
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	fullKey := s.prefix + key

	if s.redisClient != nil {
		return s.redisClient.Set(ctx, fullKey, value, ttl).Err()
	}

	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.entries) >= maxLocalEphemeralEntries {
		for k, entry := range s.entries {
			if now.After(entry.expiresAt) {
				delete(s.entries, k)
			}
		}
		if len(s.entries) >= maxLocalEphemeralEntries {
			// Evict oldest entry to remain bounded under burst load.
			var oldestKey string
			var oldestExp time.Time
			for k, entry := range s.entries {
				if oldestKey == "" || entry.expiresAt.Before(oldestExp) {
					oldestKey = k
					oldestExp = entry.expiresAt
				}
			}
			if oldestKey != "" {
				delete(s.entries, oldestKey)
			}
		}
	}

	cp := make([]byte, len(value))
	copy(cp, value)
	s.entries[fullKey] = ephemeralEntry{
		data:      cp,
		expiresAt: now.Add(ttl),
	}
	return nil
}

// Take atomically retrieves and deletes the stored value so a ceremony or state token
// can never be replayed.
func (s *ephemeralStore) Take(ctx context.Context, key string) ([]byte, bool, error) {
	if strings.TrimSpace(key) == "" {
		return nil, false, nil
	}
	fullKey := s.prefix + key

	if s.redisClient != nil {
		raw, err := s.redisClient.GetDel(ctx, fullKey).Bytes()
		if err != nil {
			if errors.Is(err, redis.Nil) {
				return nil, false, nil
			}
			return nil, false, err
		}
		return raw, true, nil
	}

	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.entries[fullKey]
	if !ok {
		return nil, false, nil
	}
	delete(s.entries, fullKey)

	if now.After(entry.expiresAt) {
		return nil, false, nil
	}
	return entry.data, true, nil
}
