package models

import (
	"time"

	"github.com/google/uuid"
)

const (
	ShareTypeFile   = "file"
	ShareTypeFolder = "folder"
)

type SharedFile struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`

	Token        string     `gorm:"uniqueIndex;not null;size:128" json:"token"`
	UserID       uint       `gorm:"not null;index" json:"user_id"`
	ShareType    string     `gorm:"not null;default:'file';size:16" json:"share_type"`
	FileID       *uuid.UUID `gorm:"type:uuid;index" json:"file_id,omitempty"`
	FolderPath   string     `gorm:"default:''" json:"folder_path,omitempty"`
	FolderName   string     `gorm:"default:''" json:"folder_name,omitempty"`
	PasswordHash  string     `gorm:"default:''" json:"-"`
	HasPassword   bool       `gorm:"-" json:"has_password"`
	AllowPreview  bool       `gorm:"not null;default:true" json:"allow_preview"`
	BurnAfterRead bool       `gorm:"not null;default:false" json:"burn_after_read"`
	Downloads     int        `gorm:"not null;default:0" json:"downloads"`
	Limit         *int       `json:"limit"`      // nil means unlimited
	ExpiresAt     *time.Time `json:"expires_at"` // nil means never expires

	File *File `gorm:"foreignKey:FileID" json:"file,omitempty"`
	User User  `gorm:"foreignKey:UserID" json:"-"`
}

type CreateShareRequest struct {
	Password      string     `json:"password"`
	Limit         *int       `json:"limit"`
	ExpiresAt     *time.Time `json:"expires_at"`
	AllowPreview  *bool      `json:"allow_preview"`
	BurnAfterRead bool       `json:"burn_after_read"`
}

type CreateFolderShareRequest struct {
	Path          string     `json:"path" binding:"required"`
	Password      string     `json:"password"`
	Limit         *int       `json:"limit"`
	ExpiresAt     *time.Time `json:"expires_at"`
	AllowPreview  *bool      `json:"allow_preview"`
	BurnAfterRead bool       `json:"burn_after_read"`
}

type PublicFileMeta struct {
	ID           uuid.UUID `json:"id"`
	OriginalName string    `json:"original_name"`
	VirtualPath  string    `json:"virtual_path"`
	MimeType     string    `json:"mime_type"`
	Size         int64     `json:"size"`
	HasThumbnail bool      `json:"has_thumbnail"`
	CreatedAt    time.Time `json:"created_at"`
}

type PublicShareInfo struct {
	Token         string           `json:"token"`
	ShareType     string           `json:"share_type"`
	Name          string           `json:"name"`
	Size          int64            `json:"size"`
	MimeType      string           `json:"mime_type,omitempty"`
	HasPassword   bool             `json:"has_password"`
	Locked        bool             `json:"locked"`
	AllowPreview  bool             `json:"allow_preview"`
	BurnAfterRead bool             `json:"burn_after_read"`
	Downloads     int              `json:"downloads"`
	Limit         *int             `json:"limit"`
	ExpiresAt     *time.Time       `json:"expires_at"`
	CreatedAt     time.Time        `json:"created_at"`
	File          *PublicFileMeta  `json:"file,omitempty"`
	Files         []PublicFileMeta `json:"files,omitempty"`
}
