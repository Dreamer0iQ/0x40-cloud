package models

import (
	"time"

	"gorm.io/gorm"
)

const (
	RoleUser  = "user"
	RoleAdmin = "admin"
)

type User struct {
	ID        uint           `gorm:"primarykey" json:"id"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	DeletedAt gorm.DeletedAt `gorm:"index" json:"-"`

	Username         string `gorm:"uniqueIndex;not null;size:50" json:"username"`
	Email            string `gorm:"uniqueIndex;not null;size:100" json:"email"`
	Password         string `gorm:"not null" json:"-"`
	HasLocalPassword bool   `gorm:"not null;default:true" json:"has_local_password"`
	Role             string `gorm:"not null;default:'user';size:20" json:"role"`
	IsActive         bool   `gorm:"not null;default:true" json:"is_active"`
	StorageLimit     int64  `gorm:"not null;default:0" json:"storage_limit"` // 0 = use global default

	TOTPSecret  string `gorm:"type:text;default:''" json:"-"` // AES-256-GCM encrypted with HKDF totp-secret key
	TOTPEnabled bool   `gorm:"not null;default:false" json:"totp_enabled"`
	BackupCodes string `gorm:"type:text;default:''" json:"-"` // JSON array of HKDF-keyed HMAC-SHA256 hashed backup codes

	OIDCIssuer        string     `gorm:"column:oidc_issuer;size:255;index" json:"-"`
	OIDCSubject       string     `gorm:"column:oidc_subject;size:255;index" json:"-"`
	StepUpUnlockUntil *time.Time `json:"-"`
}

type RegisterRequest struct {
	Username        string `json:"username" binding:"required,min=3,max=50"`
	Email           string `json:"email" binding:"required,email"`
	Password        string `json:"password" binding:"required,min=8,max=128"`
	ConfirmPassword string `json:"confirm_password" binding:"required,eqfield=Password"`
}

type LoginRequest struct {
	Email    string `json:"email" binding:"required,email"`
	Password string `json:"password" binding:"required"`
}

type Login2FARequest struct {
	ChallengeToken string `json:"challenge_token" binding:"required"`
	Code           string `json:"code" binding:"required"`
}

type ChangePasswordRequest struct {
	CurrentPassword     string `json:"current_password"`
	NewPassword         string `json:"new_password" binding:"required,min=8,max=128"`
	RevokeOtherSessions *bool  `json:"revoke_other_sessions"`
	TOTPCode            string `json:"totp_code"`
}

// ShouldRevokeOtherSessions returns true by default when revoke_other_sessions is omitted.
func (r *ChangePasswordRequest) ShouldRevokeOtherSessions() bool {
	if r == nil || r.RevokeOtherSessions == nil {
		return true
	}
	return *r.RevokeOtherSessions
}

type Verify2FARequest struct {
	Code string `json:"code" binding:"required"`
}

type Disable2FARequest struct {
	Password        string `json:"password"`
	CurrentPassword string `json:"current_password"`
	Code            string `json:"code"`
	TOTPCode        string `json:"totp_code"`
}

type AuthResponse struct {
	Token          string       `json:"token,omitempty"`
	User           UserResponse `json:"user"`
	Requires2FA    bool         `json:"requires_2fa,omitempty"`
	ChallengeToken string       `json:"challenge_token,omitempty"`
}

type UserResponse struct {
	ID                uint       `json:"id"`
	Username          string     `json:"username"`
	Email             string     `json:"email"`
	Role              string     `json:"role"`
	IsActive          bool       `json:"is_active"`
	StorageLimit      int64      `json:"storage_limit"`
	TOTPEnabled       bool       `json:"totp_enabled"`
	HasLocalPassword  bool       `json:"has_local_password"`
	StepUpUnlockUntil *time.Time `json:"step_up_unlock_until,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
}

func (u *User) ToResponse() UserResponse {
	role := u.Role
	if role == "" {
		role = RoleUser
	}
	var activeUnlock *time.Time
	if u.StepUpUnlockUntil != nil && u.StepUpUnlockUntil.After(time.Now().UTC()) {
		t := u.StepUpUnlockUntil.UTC()
		activeUnlock = &t
	}
	return UserResponse{
		ID:                u.ID,
		Username:          u.Username,
		Email:             u.Email,
		Role:              role,
		IsActive:          u.IsActive,
		StorageLimit:      u.StorageLimit,
		TOTPEnabled:       u.TOTPEnabled,
		HasLocalPassword:  u.HasLocalPassword,
		StepUpUnlockUntil: activeUnlock,
		CreatedAt:         u.CreatedAt,
	}
}
