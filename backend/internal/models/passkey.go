package models

import (
	"time"

	"github.com/google/uuid"
)

// PasskeyCredential persists a WebAuthn / FIDO2 credential owned by a user.
// Raw WebAuthn public key and authenticator state are stored in CredentialJSON
// and never serialized in API responses.
type PasskeyCredential struct {
	ID             uuid.UUID  `gorm:"type:uuid;primaryKey" json:"id"`
	UserID         uint       `gorm:"not null;index" json:"user_id"`
	CredentialID   string     `gorm:"uniqueIndex;not null;size:512" json:"credential_id"` // base64url encoded
	Name           string     `gorm:"not null;size:120;default:'Passkey'" json:"name"`
	CredentialJSON string     `gorm:"type:text;not null" json:"-"`
	SignCount      uint32     `gorm:"not null;default:0" json:"sign_count"`
	LastUsedAt     *time.Time `json:"last_used_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`

	User User `gorm:"foreignKey:UserID;constraint:OnDelete:CASCADE;" json:"-"`
}

func (PasskeyCredential) TableName() string {
	return "passkey_credentials"
}

// PasskeyInfo is the sanitized user-facing representation of a registered passkey.
type PasskeyInfo struct {
	ID           uuid.UUID  `json:"id"`
	CredentialID string     `json:"credential_id"`
	Name         string     `json:"name"`
	SignCount    uint32     `json:"sign_count"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
}

func (p *PasskeyCredential) ToInfo() PasskeyInfo {
	return PasskeyInfo{
		ID:           p.ID,
		CredentialID: p.CredentialID,
		Name:         p.Name,
		SignCount:    p.SignCount,
		LastUsedAt:   p.LastUsedAt,
		CreatedAt:    p.CreatedAt,
	}
}
