package models

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	PATRawPrefix        = "0x40_pat_"
	PATDisplayPrefixLen = 16

	ScopeFilesRead   = "files:read"
	ScopeFilesWrite  = "files:write"
	ScopeSharesWrite = "shares:write"
	ScopeDAVRead     = "dav:read"
	ScopeDAVWrite    = "dav:write"
)

// ValidTokenScopes lists all supported Personal Access Token permission scopes.
var ValidTokenScopes = []string{
	ScopeFilesRead,
	ScopeFilesWrite,
	ScopeSharesWrite,
	ScopeDAVRead,
	ScopeDAVWrite,
}

var validTokenScopeSet = map[string]struct{}{
	ScopeFilesRead:   {},
	ScopeFilesWrite:  {},
	ScopeSharesWrite: {},
	ScopeDAVRead:     {},
	ScopeDAVWrite:    {},
}

// IsValidTokenScope reports whether scope is one of ValidTokenScopes.
func IsValidTokenScope(scope string) bool {
	_, ok := validTokenScopeSet[scope]
	return ok
}

// ScopesSatisfy reports whether grantedScopes satisfies requiredScope.
// Write scopes imply their corresponding read scopes:
//   - files:write implies files:read
//   - dav:write implies dav:read
func ScopesSatisfy(grantedScopes []string, requiredScope string) bool {
	if !IsValidTokenScope(requiredScope) {
		return false
	}
	for _, s := range grantedScopes {
		if s == requiredScope {
			return true
		}
		if requiredScope == ScopeFilesRead && s == ScopeFilesWrite {
			return true
		}
		if requiredScope == ScopeDAVRead && s == ScopeDAVWrite {
			return true
		}
	}
	return false
}

// APIToken represents a scoped Personal Access Token stored in the database.
// Plaintext tokens are never persisted; only HMAC-SHA256 hashes keyed by the
// HKDF-derived PAT pepper and a 16-character display prefix are stored.
type APIToken struct {
	ID          uuid.UUID  `gorm:"type:uuid;primary_key" json:"id"`
	UserID      uint       `gorm:"not null;index" json:"user_id"`
	Name        string     `gorm:"not null;size:80" json:"name"`
	TokenHash   string     `gorm:"uniqueIndex;not null;size:64" json:"-"`
	TokenPrefix string     `gorm:"not null;size:16" json:"prefix"`
	Scopes      string     `gorm:"type:text;not null" json:"-"` // JSON array of ValidTokenScopes
	LastUsedAt  *time.Time `json:"last_used_at"`
	ExpiresAt   *time.Time `gorm:"index" json:"expires_at"`
	RevokedAt   *time.Time `gorm:"index" json:"revoked_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`

	User User `gorm:"foreignKey:UserID" json:"-"`
}

func (APIToken) TableName() string {
	return "api_tokens"
}

// ParseScopes decodes the stored JSON scope array into a slice of scope names.
func (t *APIToken) ParseScopes() []string {
	if t == nil || strings.TrimSpace(t.Scopes) == "" {
		return []string{}
	}
	var scopes []string
	if err := json.Unmarshal([]byte(t.Scopes), &scopes); err != nil || scopes == nil {
		return []string{}
	}
	return scopes
}

type CreateAPITokenRequest struct {
	Name          string   `json:"name"`
	Scopes        []string `json:"scopes"`
	ExpiresInDays int      `json:"expires_in_days"`
}

type PersonalAccessTokenResponse struct {
	ID         uuid.UUID  `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	Scopes     []string   `json:"scopes"`
	LastUsedAt *time.Time `json:"last_used_at"`
	ExpiresAt  *time.Time `json:"expires_at"`
	CreatedAt  time.Time  `json:"created_at"`
}

func (t *APIToken) ToResponse() PersonalAccessTokenResponse {
	return PersonalAccessTokenResponse{
		ID:         t.ID,
		Name:       t.Name,
		Prefix:     t.TokenPrefix,
		Scopes:     t.ParseScopes(),
		LastUsedAt: t.LastUsedAt,
		ExpiresAt:  t.ExpiresAt,
		CreatedAt:  t.CreatedAt,
	}
}
