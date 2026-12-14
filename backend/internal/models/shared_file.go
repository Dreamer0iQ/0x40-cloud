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

	Token         string     `gorm:"uniqueIndex;not null;size:128" json:"token"`
	UserID        uint       `gorm:"not null;index" json:"user_id"`
	ShareType     string     `gorm:"not null;default:'file';size:16" json:"share_type"`
	FileID        *uuid.UUID `gorm:"type:uuid;index" json:"file_id,omitempty"`
	FolderPath    string     `gorm:"default:''" json:"folder_path,omitempty"`
	FolderName    string     `gorm:"default:''" json:"folder_name,omitempty"`
	PasswordHash  string     `gorm:"default:''" json:"-"`
	HasPassword   bool       `gorm:"-" json:"has_password"`
	AllowPreview  bool       `gorm:"not null;default:true" json:"allow_preview"`
	BurnAfterRead bool       `gorm:"not null;default:false" json:"burn_after_read"`
	SenderNote    string     `gorm:"size:500;default:''" json:"sender_note,omitempty"`
	Downloads     int        `gorm:"not null;default:0" json:"downloads"`
	Limit         *int       `json:"limit"`      // nil means unlimited
	ExpiresAt     *time.Time `gorm:"index" json:"expires_at"` // nil means never expires

	IsZK        bool   `gorm:"column:is_zk;not null;default:false" json:"is_zk"`
	ZKObjectKey string `gorm:"column:zk_object_key;size:512;default:'';uniqueIndex:idx_shared_files_zk_object_key,where:zk_object_key != ''" json:"zk_object_key,omitempty"`
	ZKFileName  string `gorm:"column:zk_file_name;size:255;default:''" json:"zk_file_name,omitempty"`
	ZKMimeType  string `gorm:"column:zk_mime_type;size:128;default:''" json:"zk_mime_type,omitempty"`
	ZKSize      int64  `gorm:"column:zk_size;not null;default:0" json:"zk_size,omitempty"`

	File *File `gorm:"foreignKey:FileID" json:"file,omitempty"`
	User User  `gorm:"foreignKey:UserID" json:"-"`
}

// ShareListItem is a concise summary DTO for a user's share link (file, folder, or zero-knowledge).
type ShareListItem struct {
	ID            uint       `json:"id"`
	Token         string     `json:"token"`
	ShareType     string     `json:"share_type"`
	FileID        *uuid.UUID `json:"file_id,omitempty"`
	Name          string     `json:"name"`
	MimeType      string     `json:"mime_type,omitempty"`
	Size          int64      `json:"size"`
	FolderPath    string     `json:"folder_path,omitempty"`
	HasPassword   bool       `json:"has_password"`
	AllowPreview  bool       `json:"allow_preview"`
	BurnAfterRead bool       `json:"burn_after_read"`
	SenderNote    string     `json:"sender_note,omitempty"`
	IsZK          bool       `json:"is_zk"`
	ZKObjectKey   string     `json:"zk_object_key,omitempty"`
	Downloads     int        `json:"downloads"`
	Limit         *int       `json:"limit"`
	ExpiresAt     *time.Time `json:"expires_at"`
	CreatedAt     time.Time  `json:"created_at"`
}

func (s *SharedFile) ToListItem() ShareListItem {
	item := ShareListItem{
		ID:            s.ID,
		Token:         s.Token,
		ShareType:     s.ShareType,
		FileID:        s.FileID,
		FolderPath:    s.FolderPath,
		HasPassword:   s.HasPassword || s.PasswordHash != "",
		AllowPreview:  s.AllowPreview,
		BurnAfterRead: s.BurnAfterRead,
		SenderNote:    s.SenderNote,
		IsZK:          s.IsZK,
		ZKObjectKey:   s.ZKObjectKey,
		Downloads:     s.Downloads,
		Limit:         s.Limit,
		ExpiresAt:     s.ExpiresAt,
		CreatedAt:     s.CreatedAt,
	}
	switch {
	case s.IsZK:
		item.Name = s.ZKFileName
		item.MimeType = s.ZKMimeType
		item.Size = s.ZKSize
	case s.ShareType == ShareTypeFolder:
		item.Name = s.FolderName
		item.MimeType = "inode/directory"
	case s.File != nil:
		item.Name = s.File.OriginalName
		item.MimeType = s.File.MimeType
		item.Size = s.File.Size
	}
	return item
}

type CreateShareRequest struct {
	Password      string     `json:"password"`
	Limit         *int       `json:"limit"`
	ExpiresAt     *time.Time `json:"expires_at"`
	AllowPreview  *bool      `json:"allow_preview"`
	BurnAfterRead bool       `json:"burn_after_read"`
	SenderNote    string     `json:"sender_note"`
}

type CreateFolderShareRequest struct {
	Path          string     `json:"path" binding:"required"`
	Password      string     `json:"password"`
	Limit         *int       `json:"limit"`
	ExpiresAt     *time.Time `json:"expires_at"`
	AllowPreview  *bool      `json:"allow_preview"`
	BurnAfterRead bool       `json:"burn_after_read"`
	SenderNote    string     `json:"sender_note"`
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
	Token           string           `json:"token"`
	ShareType       string           `json:"share_type"`
	Name            string           `json:"name"`
	Filename        string           `json:"filename,omitempty"`
	Size            int64            `json:"size"`
	MimeType        string           `json:"mime_type,omitempty"`
	HasPassword     bool             `json:"has_password"`
	Locked          bool             `json:"locked"`
	AllowPreview    bool             `json:"allow_preview"`
	BurnAfterRead   bool             `json:"burn_after_read"`
	SenderNote      string           `json:"sender_note,omitempty"`
	InstanceName    string           `json:"instance_name,omitempty"`
	InstanceTagline string           `json:"instance_tagline,omitempty"`
	IsZK            bool             `json:"is_zk"`
	ZKObjectKey     string           `json:"zk_object_key,omitempty"`
	Downloads       int              `json:"downloads"`
	Limit           *int             `json:"limit"`
	ExpiresAt       *time.Time       `json:"expires_at"`
	CreatedAt       time.Time        `json:"created_at"`
	File            *PublicFileMeta  `json:"file,omitempty"`
	Files           []PublicFileMeta `json:"files,omitempty"`
}
