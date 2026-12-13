package models

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

type File struct {
	ID        uuid.UUID      `gorm:"type:uuid;primary_key" json:"id"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	DeletedAt gorm.DeletedAt `gorm:"index;index:idx_files_user_deleted_path,priority:2" json:"-"`

	UserID           uint   `gorm:"not null;index;index:idx_files_user_deleted_path,priority:1;index:idx_files_user_sha256,priority:1" json:"user_id"`
	Filename         string `gorm:"not null" json:"filename"`
	OriginalName     string `gorm:"not null" json:"original_name"`
	ObjectKey        string `gorm:"not null;index" json:"-"` // NEVER expose internal storage key for server-encrypted files
	StorageBackend   string `gorm:"not null;default:'local';size:16" json:"storage_backend"`
	VirtualPath      string `gorm:"default:'/';index;index:idx_files_user_deleted_path,priority:3" json:"virtual_path"`
	FolderName       string `gorm:"default:''" json:"folder_name"`
	SHA256           string `gorm:"not null;index;index:idx_files_user_sha256,priority:2;size:64" json:"sha256"`
	MimeType         string `gorm:"index" json:"mime_type"`
	Size             int64  `gorm:"not null" json:"size"`
	EncryptedSize    int64  `gorm:"not null" json:"encrypted_size"`
	HasThumbnail     bool   `gorm:"not null;default:false" json:"has_thumbnail"`
	ThumbnailKey     string `gorm:"default:''" json:"-"`
	IsE2EE           bool   `gorm:"column:is_e2ee;not null;default:false" json:"is_e2ee"`
	PQKeyFingerprint string `gorm:"column:pq_key_fingerprint;size:32;default:''" json:"pq_key_fingerprint,omitempty"`

	TakenAt      *time.Time `gorm:"index" json:"taken_at,omitempty"`
	CameraMake   string     `gorm:"size:128;default:''" json:"camera_make,omitempty"`
	CameraModel  string     `gorm:"size:128;default:''" json:"camera_model,omitempty"`
	MediaWidth   int        `gorm:"not null;default:0" json:"media_width,omitempty"`
	MediaHeight  int        `gorm:"not null;default:0" json:"media_height,omitempty"`
	Orientation  int        `gorm:"not null;default:0" json:"orientation,omitempty"`
	GPSLat       *float64   `json:"gps_lat,omitempty"`
	GPSLon       *float64   `json:"gps_lon,omitempty"`
	IsCompressed bool       `gorm:"not null;default:false" json:"is_compressed,omitempty"`

	User      User `gorm:"foreignKey:UserID" json:"-"`
	IsStarred bool `gorm:"-" json:"is_starred"`
}

func (f *File) BeforeCreate(_ *gorm.DB) error {
	if f.ID == uuid.Nil {
		f.ID = uuid.New()
	}
	return nil
}

// MarshalJSON serializes File for API responses, exposing object_key ONLY when
// the file is offline-key E2EE (required by `0x40 decrypt --object-key <key>`).
// Server-encrypted files never emit object_key.
func (f File) MarshalJSON() ([]byte, error) {
	type fileAlias File
	out := struct {
		fileAlias
		E2EEObjectKey string `json:"object_key,omitempty"`
	}{
		fileAlias: fileAlias(f),
	}
	if f.IsE2EE {
		out.E2EEObjectKey = f.ObjectKey
	}
	return json.Marshal(out)
}

type MediaTimelineResponse struct {
	Files      []File `json:"files"`
	NextCursor string `json:"next_cursor,omitempty"`
	HasMore    bool   `json:"has_more"`
	Total      int64  `json:"total"`
}

type DuplicateGroup struct {
	SHA256      string `json:"sha256"`
	Size        int64  `json:"size"`
	Count       int    `json:"count"`
	WastedBytes int64  `json:"wasted_bytes"`
	Files       []File `json:"files"`
}

type DuplicatesResponse struct {
	Groups           []DuplicateGroup `json:"groups"`
	TotalGroups      int              `json:"total_groups"`
	TotalWastedBytes int64            `json:"total_wasted_bytes"`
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
