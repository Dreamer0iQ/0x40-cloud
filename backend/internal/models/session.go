package models

import (
	"time"

	"github.com/google/uuid"
)

type Session struct {
	ID               uuid.UUID  `gorm:"type:uuid;primary_key" json:"id"`
	UserID           uint       `gorm:"not null;index" json:"user_id"`
	UserAgent        string     `gorm:"size:512" json:"user_agent"`
	IPAddress        string     `gorm:"size:64" json:"ip_address"`
	LastUsedAt       time.Time  `gorm:"not null" json:"last_used_at"`
	ExpiresAt        time.Time  `gorm:"not null;index" json:"expires_at"`
	RevokedAt          *time.Time `gorm:"index" json:"revoked_at,omitempty"`
	StepUpVerifiedAt   *time.Time `json:"-"`
	StepUpReverifiedAt *time.Time `json:"-"`
	CreatedAt          time.Time  `json:"created_at"`
}

type SessionResponse struct {
	ID         uuid.UUID `json:"id"`
	UserAgent  string    `json:"user_agent"`
	IPAddress  string    `json:"ip_address"`
	LastUsedAt time.Time `json:"last_used_at"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	IsCurrent  bool      `json:"is_current"`
}

func (s *Session) ToResponse(currentSessionID uuid.UUID) SessionResponse {
	return SessionResponse{
		ID:         s.ID,
		UserAgent:  s.UserAgent,
		IPAddress:  s.IPAddress,
		LastUsedAt: s.LastUsedAt,
		CreatedAt:  s.CreatedAt,
		ExpiresAt:  s.ExpiresAt,
		IsCurrent:  s.ID == currentSessionID,
	}
}
