package models

import "time"

const (
	SettingDisableRegistration = "disable_registration"
	SettingDefaultStorageLimit = "default_storage_limit"
	SettingMaxUploadSize       = "max_upload_size"
	SettingTrashRetentionDays  = "trash_retention_days"
	SettingMaxVersionsPerFile  = "max_versions_per_file"
	SettingPQRecoveryPublicKey = "pq_recovery_public_key"
	SettingLegacyHMACPeppers   = "legacy_hmac_peppers"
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
	TrashRetentionDays  int   `json:"trash_retention_days"`
	MaxVersionsPerFile  int   `json:"max_versions_per_file"`
}

type UpdateSystemSettingsRequest struct {
	DisableRegistration *bool  `json:"disable_registration"`
	DefaultStorageLimit *int64 `json:"default_storage_limit"`
	MaxUploadSize       *int64 `json:"max_upload_size"`
	TrashRetentionDays  *int   `json:"trash_retention_days"`
	MaxVersionsPerFile  *int   `json:"max_versions_per_file"`
}
