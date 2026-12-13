package models

import (
	"time"

	"github.com/google/uuid"
)

// FileVersion stores an immutable copy-on-write snapshot of a previous version of a File.
type FileVersion struct {
	ID             uuid.UUID `gorm:"type:uuid;primary_key" json:"id"`
	FileID         uuid.UUID `gorm:"type:uuid;not null;index" json:"file_id"`
	UserID         uint      `gorm:"not null;index" json:"user_id"`
	VersionNumber  int       `gorm:"not null" json:"version_number"`
	ObjectKey      string    `gorm:"not null;index" json:"-"`
	StorageBackend string    `gorm:"not null;default:'local';size:16" json:"storage_backend"`
	SHA256         string    `gorm:"not null;size:64" json:"sha256"`
	MimeType       string    `json:"mime_type"`
	Size           int64     `gorm:"not null" json:"size"`
	EncryptedSize  int64     `gorm:"not null" json:"encrypted_size"`
	ThumbnailKey   string    `gorm:"default:''" json:"-"`
	CreatedAt      time.Time `json:"created_at"`
}

func (FileVersion) TableName() string {
	return "file_versions"
}
