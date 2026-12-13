package models

import (
	"time"

	"github.com/google/uuid"
)

const (
	DefaultDropBoxMaxFileSize  int64 = 100 * 1024 * 1024  // 100 MiB
	DefaultDropBoxMaxTotalSize int64 = 1024 * 1024 * 1024 // 1 GiB
)

// DropBox represents an encrypted write-only file request link owned by a user.
type DropBox struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`

	Token              string     `gorm:"uniqueIndex;not null;size:128" json:"token"`
	UserID             uint       `gorm:"not null;index" json:"user_id"`
	Title              string     `gorm:"not null;size:120" json:"title"`
	Description        string     `gorm:"size:500;default:''" json:"description"`
	FolderPath         string     `gorm:"not null;default:'/'" json:"folder_path"`
	PasswordHash       string     `gorm:"default:''" json:"-"`
	HasPassword        bool       `gorm:"-" json:"has_password"`
	MaxFileSize        int64      `gorm:"not null;default:104857600" json:"max_file_size"`
	MaxTotalSize       int64      `gorm:"not null;default:1073741824" json:"max_total_size"`
	MaxFiles           *int       `json:"max_files"` // nil means unlimited
	UploadCount        int        `gorm:"not null;default:0" json:"upload_count"`
	TotalUploadedBytes int64      `gorm:"not null;default:0" json:"total_uploaded_bytes"`
	IsActive           bool       `gorm:"not null;default:true" json:"is_active"`
	ExpiresAt          *time.Time `json:"expires_at"` // nil means never expires

	User User `gorm:"foreignKey:UserID" json:"-"`
}

func (DropBox) TableName() string {
	return "drop_boxes"
}

type CreateDropBoxRequest struct {
	Title        string     `json:"title" binding:"required"`
	Description  string     `json:"description"`
	FolderPath   string     `json:"folder_path" binding:"required"`
	Password     string     `json:"password"`
	MaxFileSize  *int64     `json:"max_file_size"`
	MaxTotalSize *int64     `json:"max_total_size"`
	MaxFiles     *int       `json:"max_files"`
	ExpiresAt    *time.Time `json:"expires_at"`
}

// PublicDropBoxInfo is the sanitized public view of a Drop-Box.
// It never exposes FolderPath, PasswordHash, UserID, or owner details.
type PublicDropBoxInfo struct {
	Token          string     `json:"token"`
	Title          string     `json:"title"`
	Description    string     `json:"description"`
	HasPassword    bool       `json:"has_password"`
	Locked         bool       `json:"locked"`
	MaxFileSize    int64      `json:"max_file_size"`
	MaxTotalSize   int64      `json:"max_total_size"`
	RemainingBytes int64      `json:"remaining_bytes"`
	MaxFiles       *int       `json:"max_files"`
	UploadCount    int        `json:"upload_count"`
	ExpiresAt      *time.Time `json:"expires_at"`
	CreatedAt      time.Time  `json:"created_at"`
}

// DropBoxUploadReceipt is the safe minimal confirmation returned to anonymous uploaders.
type DropBoxUploadReceipt struct {
	ID           uuid.UUID `json:"id"`
	OriginalName string    `json:"original_name"`
	Size         int64     `json:"size"`
	MimeType     string    `json:"mime_type"`
	CreatedAt    time.Time `json:"created_at"`
}
