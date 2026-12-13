package models

import (
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

type File struct {
	ID        uuid.UUID      `gorm:"type:uuid;primary_key;default:gen_random_uuid()" json:"id"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	DeletedAt gorm.DeletedAt `gorm:"index" json:"-"`

	UserID         uint   `gorm:"not null;index" json:"user_id"`
	Filename       string `gorm:"not null" json:"filename"`
	OriginalName   string `gorm:"not null" json:"original_name"`
	ObjectKey      string `gorm:"not null;index" json:"-"` // NEVER expose internal storage key in API JSON
	StorageBackend string `gorm:"not null;default:'local';size:16" json:"storage_backend"`
	VirtualPath    string `gorm:"default:'/';index" json:"virtual_path"`
	FolderName     string `gorm:"default:''" json:"folder_name"`
	SHA256         string `gorm:"not null;index;size:64" json:"sha256"`
	MimeType       string `gorm:"index" json:"mime_type"`
	Size           int64  `gorm:"not null" json:"size"`
	EncryptedSize  int64  `gorm:"not null" json:"encrypted_size"`
	HasThumbnail     bool   `gorm:"not null;default:false" json:"has_thumbnail"`
	ThumbnailKey     string `gorm:"default:''" json:"-"`
	IsE2EE           bool   `gorm:"column:is_e2ee;not null;default:false" json:"is_e2ee"`
	PQKeyFingerprint string `gorm:"column:pq_key_fingerprint;size:32;default:''" json:"pq_key_fingerprint,omitempty"`

	User      User `gorm:"foreignKey:UserID" json:"-"`
	IsStarred bool `gorm:"-" json:"is_starred"`
}

type StorageStats struct {
	TotalUsed      int64  `json:"total_used"`
	ImageSize      int64  `json:"image_size"`
	VideoSize      int64  `json:"video_size"`
	AudioSize      int64  `json:"audio_size"`
	DocSize        int64  `json:"doc_size"`
	OtherSize      int64  `json:"other_size"`
	TrashSize      int64  `json:"trash_size"`
	VersionsSize   int64  `json:"versions_size"`
	Limit          int64  `json:"limit"`
	PhysicalTotal  int64  `json:"physical_total"`
	PhysicalFree   int64  `json:"physical_free"`
	StorageBackend string `json:"storage_backend"`
}
