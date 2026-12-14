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
	SettingSetupCompleted      = "setup_completed"

	SettingInstanceName     = "instance_name"
	SettingInstanceTagline  = "instance_tagline"
	SettingWebhookURL       = "notify_webhook_url"
	SettingWebhookSecret    = "notify_webhook_secret"
	SettingTelegramBotToken = "notify_telegram_bot_token"
	SettingTelegramChatID   = "notify_telegram_chat_id"
	SettingNtfyURL          = "notify_ntfy_url"
	SettingNtfyTopic        = "notify_ntfy_topic"

	DefaultInstanceName = "0x40 Cloud"
)

type SystemSetting struct {
	Key       string    `gorm:"primaryKey;size:100" json:"key"`
	Value     string    `gorm:"type:text;not null" json:"value"`
	UpdatedAt time.Time `json:"updated_at"`
}

type SystemSettingsDTO struct {
	DisableRegistration     bool   `json:"disable_registration"`
	DefaultStorageLimit     int64  `json:"default_storage_limit"`
	MaxUploadSize           int64  `json:"max_upload_size"`
	TrashRetentionDays      int    `json:"trash_retention_days"`
	MaxVersionsPerFile      int    `json:"max_versions_per_file"`
	InstanceName            string `json:"instance_name"`
	InstanceTagline         string `json:"instance_tagline"`
	WebhookURL              string `json:"webhook_url"`
	WebhookSecretConfigured bool   `json:"webhook_secret_configured"`
	TelegramChatID          string `json:"telegram_chat_id"`
	TelegramBotConfigured   bool   `json:"telegram_bot_configured"`
	NtfyURL                 string `json:"ntfy_url"`
	NtfyTopic               string `json:"ntfy_topic"`
}

type UpdateSystemSettingsRequest struct {
	DisableRegistration *bool   `json:"disable_registration"`
	DefaultStorageLimit *int64  `json:"default_storage_limit"`
	MaxUploadSize       *int64  `json:"max_upload_size"`
	TrashRetentionDays  *int    `json:"trash_retention_days"`
	MaxVersionsPerFile  *int    `json:"max_versions_per_file"`
	InstanceName        *string `json:"instance_name"`
	InstanceTagline     *string `json:"instance_tagline"`
	WebhookURL          *string `json:"webhook_url"`
	WebhookSecret       *string `json:"webhook_secret"`
	TelegramBotToken    *string `json:"telegram_bot_token"`
	TelegramChatID      *string `json:"telegram_chat_id"`
	NtfyURL             *string `json:"ntfy_url"`
	NtfyTopic           *string `json:"ntfy_topic"`
}

type PublicBrandingDTO struct {
	InstanceName    string `json:"instance_name"`
	InstanceTagline string `json:"instance_tagline"`
}
