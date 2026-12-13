package models

import "time"

const (
	SettingDisableRegistration = "disable_registration"
	SettingDefaultStorageLimit = "default_storage_limit"
	SettingMaxUploadSize       = "max_upload_size"
)

type SystemSetting struct {
	Key       string    `gorm:"primaryKey;size:100" json:"key"`
	Value     string    `gorm:"type:text;not null" json:"value"`
	UpdatedAt time.Time `json:"updated_at"`
}

type SystemSettingsDTO struct {
	DisableRegistration bool  `json:"disable_registration"`
	DefaultStorageLimit int64 `json:"default_storage_limit"`
	MaxUploadSize       int64 `json:"max_upload_size"`
}

type UpdateSystemSettingsRequest struct {
	DisableRegistration *bool  `json:"disable_registration"`
	DefaultStorageLimit *int64 `json:"default_storage_limit"`
	MaxUploadSize       *int64 `json:"max_upload_size"`
}
