package services

import (
	"fmt"
	"log"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	appcrypto "github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"golang.org/x/sync/singleflight"
	"gorm.io/gorm"
)

const (
	settingsCacheTTL          = 10 * time.Second
	defaultTrashRetentionDays = 30
	defaultMaxVersionsPerFile = 10
	maxAllowedVersionsPerFile = 100
	maxInstanceNameRunes      = 80
	maxInstanceTaglineRunes   = 160
	maxSettingURLLen          = 512
	maxSettingSecretLen       = 256
	maxSettingTopicLen        = 128
	encryptedSettingPrefix    = "enc:v1:"
)

func settingSecretAAD(settingKey string) string {
	return "setting:" + settingKey
}

type settingsSnapshot struct {
	dto    models.SystemSettingsDTO
	notify NotificationConfig
}

// SettingsService manages dynamic runtime settings backed by SettingsRepository
// with fallback to static configuration, and implements QuotaProvider, VersionSettingsProvider,
// BrandingProvider, and NotificationConfigProvider.
type SettingsService struct {
	settingsRepo    *repositories.SettingsRepository
	userRepo        *repositories.UserRepository
	db              *gorm.DB
	cfg             *config.Config
	settingsKey     []byte
	prevSettingsKey []byte

	mu         sync.RWMutex
	cached     *settingsSnapshot
	cachedAt   time.Time
	cacheEpoch uint64
	sf         singleflight.Group
}

// Compile-time checks that SettingsService implements required provider interfaces.
var (
	_ QuotaProvider              = (*SettingsService)(nil)
	_ VersionSettingsProvider    = (*SettingsService)(nil)
	_ NotificationConfigProvider = (*SettingsService)(nil)
	_ gormDBProvider             = (*repositories.SettingsRepository)(nil)
)

func NewSettingsService(
	settingsRepo *repositories.SettingsRepository,
	userRepo *repositories.UserRepository,
	cfg *config.Config,
) *SettingsService {
	var (
		settingsKey     []byte
		prevSettingsKey []byte
	)
	if cfg != nil && len(cfg.Storage.EncryptionKeyBytes) == 32 {
		if k, err := appcrypto.DeriveSubkey(cfg.Storage.EncryptionKeyBytes, appcrypto.PurposeSettingsSecret); err == nil {
			settingsKey = k
		}
	}
	if cfg != nil && len(cfg.Storage.PreviousEncryptionKeyBytes) == 32 {
		if k, err := appcrypto.DeriveSubkey(cfg.Storage.PreviousEncryptionKeyBytes, appcrypto.PurposeSettingsSecret); err == nil {
			prevSettingsKey = k
		}
	}
	return &SettingsService{
		settingsRepo:    settingsRepo,
		userRepo:        userRepo,
		cfg:             cfg,
		settingsKey:     settingsKey,
		prevSettingsKey: prevSettingsKey,
	}
}

func (s *SettingsService) encryptSettingSecret(settingKey, plaintext string) (string, error) {
	trimmed := strings.TrimSpace(plaintext)
	if trimmed == "" {
		return "", nil
	}
	key := s.settingsKey
	if len(key) != 32 && s.cfg != nil && len(s.cfg.Storage.EncryptionKeyBytes) == 32 {
		if derived, err := appcrypto.DeriveSubkey(s.cfg.Storage.EncryptionKeyBytes, appcrypto.PurposeSettingsSecret); err == nil {
			key = derived
			defer clear(derived)
		}
	}
	if len(key) != 32 {
		return "", fmt.Errorf("settings encryption key is not configured")
	}
	sealed, err := appcrypto.EncryptBytes(key, settingSecretAAD(settingKey), []byte(trimmed))
	if err != nil {
		return "", fmt.Errorf("failed to encrypt %s: %w", settingKey, err)
	}
	return encryptedSettingPrefix + sealed, nil
}

func (s *SettingsService) decryptSettingSecret(settingKey, stored string) string {
	trimmed := strings.TrimSpace(stored)
	if trimmed == "" {
		return ""
	}
	if !strings.HasPrefix(trimmed, encryptedSettingPrefix) {
		// Transparent backward compatibility for legacy plaintext values prior to v2.6.2.
		return trimmed
	}
	encoded := strings.TrimPrefix(trimmed, encryptedSettingPrefix)
	aad := settingSecretAAD(settingKey)

	key := s.settingsKey
	if len(key) != 32 && s.cfg != nil && len(s.cfg.Storage.EncryptionKeyBytes) == 32 {
		if derived, err := appcrypto.DeriveSubkey(s.cfg.Storage.EncryptionKeyBytes, appcrypto.PurposeSettingsSecret); err == nil {
			key = derived
			defer clear(derived)
		}
	}
	if len(key) == 32 {
		if plain, err := appcrypto.DecryptBytes(key, aad, encoded); err == nil {
			res := string(plain)
			clear(plain)
			return res
		}
	}

	prevKey := s.prevSettingsKey
	if len(prevKey) != 32 && s.cfg != nil && len(s.cfg.Storage.PreviousEncryptionKeyBytes) == 32 {
		if derived, err := appcrypto.DeriveSubkey(s.cfg.Storage.PreviousEncryptionKeyBytes, appcrypto.PurposeSettingsSecret); err == nil {
			prevKey = derived
			defer clear(derived)
		}
	}
	if len(prevKey) == 32 {
		if plain, err := appcrypto.DecryptBytes(prevKey, aad, encoded); err == nil {
			res := string(plain)
			clear(plain)
			return res
		}
	}

	log.Printf("Warning: failed to decrypt system setting %q with active/previous encryption keys", settingKey)
	return ""
}

func (s *SettingsService) defaults() settingsSnapshot {
	dto := models.SystemSettingsDTO{
		TrashRetentionDays: defaultTrashRetentionDays,
		MaxVersionsPerFile: defaultMaxVersionsPerFile,
		InstanceName:       models.DefaultInstanceName,
		InstanceTagline:    "",
	}
	if s.cfg != nil {
		trashRetentionDays := s.cfg.Storage.TrashRetentionDays
		if trashRetentionDays < 0 {
			trashRetentionDays = defaultTrashRetentionDays
		}

		maxVersionsPerFile := s.cfg.Storage.MaxVersionsPerFile
		if maxVersionsPerFile < 0 {
			maxVersionsPerFile = defaultMaxVersionsPerFile
		}
		if maxVersionsPerFile > maxAllowedVersionsPerFile {
			maxVersionsPerFile = maxAllowedVersionsPerFile
		}

		dto.DisableRegistration = s.cfg.Auth.DisableRegistration
		dto.DefaultStorageLimit = s.cfg.Storage.Limit
		dto.MaxUploadSize = s.cfg.Storage.MaxUploadSize
		dto.TrashRetentionDays = trashRetentionDays
		dto.MaxVersionsPerFile = maxVersionsPerFile
	}
	return settingsSnapshot{
		dto: dto,
		notify: NotificationConfig{
			InstanceName: dto.InstanceName,
		},
	}
}

// SetDB attaches the GORM handle so UpdateSettings persists all updated settings atomically
// inside a single database transaction (P2).
func (s *SettingsService) SetDB(db *gorm.DB) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.db = db
	s.mu.Unlock()
}

func (s *SettingsService) settingsDB() *gorm.DB {
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()
	if db != nil {
		return db
	}
	if prov, ok := any(s.settingsRepo).(gormDBProvider); ok && prov != nil {
		return prov.DB()
	}
	return nil
}

func (s *SettingsService) loadSnapshot() (settingsSnapshot, error) {
	s.mu.RLock()
	if s.cached != nil && time.Since(s.cachedAt) < settingsCacheTTL {
		snap := *s.cached
		s.mu.RUnlock()
		return snap, nil
	}
	s.mu.RUnlock()

	val, err, _ := s.sf.Do("snapshot", func() (any, error) {
		s.mu.RLock()
		if s.cached != nil && time.Since(s.cachedAt) < settingsCacheTTL {
			snap := *s.cached
			s.mu.RUnlock()
			return snap, nil
		}
		startEpoch := s.cacheEpoch
		s.mu.RUnlock()

		snap := s.defaults()
		if s.settingsRepo != nil {
			rows, err := s.settingsRepo.GetAll()
			if err != nil {
				return snap, err
			}
			for _, row := range rows {
				switch row.Key {
				case models.SettingDisableRegistration:
					if val, err := strconv.ParseBool(row.Value); err == nil {
						snap.dto.DisableRegistration = val
					}
				case models.SettingDefaultStorageLimit:
					if val, err := strconv.ParseInt(row.Value, 10, 64); err == nil && val > 0 {
						snap.dto.DefaultStorageLimit = val
					}
				case models.SettingMaxUploadSize:
					if val, err := strconv.ParseInt(row.Value, 10, 64); err == nil && val > 0 {
						snap.dto.MaxUploadSize = val
					}
				case models.SettingTrashRetentionDays:
					if val, err := strconv.Atoi(row.Value); err == nil && val >= 0 {
						snap.dto.TrashRetentionDays = val
					}
				case models.SettingMaxVersionsPerFile:
					if val, err := strconv.Atoi(row.Value); err == nil && val >= 0 && val <= maxAllowedVersionsPerFile {
						snap.dto.MaxVersionsPerFile = val
					}
				case models.SettingInstanceName:
					if name := strings.TrimSpace(row.Value); name != "" {
						snap.dto.InstanceName = name
						snap.notify.InstanceName = name
					}
				case models.SettingInstanceTagline:
					snap.dto.InstanceTagline = strings.TrimSpace(row.Value)
				case models.SettingWebhookURL:
					val := strings.TrimSpace(row.Value)
					snap.dto.WebhookURL = redactURLCredentials(val)
					snap.notify.WebhookURL = val
				case models.SettingWebhookSecret:
					val := s.decryptSettingSecret(models.SettingWebhookSecret, row.Value)
					snap.notify.WebhookSecret = val
					snap.dto.WebhookSecretConfigured = val != ""
				case models.SettingTelegramBotToken:
					val := s.decryptSettingSecret(models.SettingTelegramBotToken, row.Value)
					snap.notify.TelegramBotToken = val
					snap.dto.TelegramBotConfigured = val != ""
				case models.SettingTelegramChatID:
					val := strings.TrimSpace(row.Value)
					snap.dto.TelegramChatID = val
					snap.notify.TelegramChatID = val
				case models.SettingNtfyURL:
					val := strings.TrimSpace(row.Value)
					snap.dto.NtfyURL = redactURLCredentials(val)
					snap.notify.NtfyURL = val
				case models.SettingNtfyTopic:
					val := strings.TrimSpace(row.Value)
					snap.dto.NtfyTopic = val
					snap.notify.NtfyTopic = val
				}
			}
		}

		s.mu.Lock()
		if s.cacheEpoch == startEpoch {
			copySnap := snap
			s.cached = &copySnap
			s.cachedAt = time.Now()
		}
		s.mu.Unlock()

		return snap, nil
	})
	snap, _ := val.(settingsSnapshot)
	if err != nil {
		return snap, err
	}
	return snap, nil
}

func (s *SettingsService) loadSettings() (models.SystemSettingsDTO, error) {
	snap, err := s.loadSnapshot()
	return snap.dto, err
}

func (s *SettingsService) invalidateCache() {
	s.mu.Lock()
	s.cacheEpoch++
	s.cached = nil
	s.cachedAt = time.Time{}
	s.mu.Unlock()
	s.sf.Forget("snapshot")
}

func (s *SettingsService) GetSettings() (*models.SystemSettingsDTO, error) {
	dto, err := s.loadSettings()
	if err != nil {
		return nil, err
	}
	return &dto, nil
}

// GetPublicBranding returns safe unauthenticated instance branding metadata.
func (s *SettingsService) GetPublicBranding() models.PublicBrandingDTO {
	if s == nil {
		return models.PublicBrandingDTO{InstanceName: models.DefaultInstanceName}
	}
	dto, err := s.loadSettings()
	if err != nil {
		return models.PublicBrandingDTO{InstanceName: models.DefaultInstanceName}
	}
	name := strings.TrimSpace(dto.InstanceName)
	if name == "" {
		name = models.DefaultInstanceName
	}
	return models.PublicBrandingDTO{
		InstanceName:    name,
		InstanceTagline: dto.InstanceTagline,
	}
}

// GetNotificationConfig implements NotificationConfigProvider, returning resolved alert channel config
// (including server-side secrets, never exposed to DTOs).
func (s *SettingsService) GetNotificationConfig() NotificationConfig {
	if s == nil {
		return NotificationConfig{InstanceName: models.DefaultInstanceName}
	}
	snap, err := s.loadSnapshot()
	if err != nil {
		return NotificationConfig{InstanceName: models.DefaultInstanceName}
	}
	return snap.notify
}

func validateOptionalHTTPURL(raw, fieldName string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) > maxSettingURLLen {
		return "", fmt.Errorf("%w: %s exceeds maximum length (%d)", ErrInvalidInput, fieldName, maxSettingURLLen)
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", fmt.Errorf("%w: %s must be a valid http:// or https:// URL", ErrInvalidInput, fieldName)
	}
	if u.User != nil {
		return "", fmt.Errorf("%w: %s must not contain embedded credentials", ErrInvalidInput, fieldName)
	}
	// SEC-29: Validate outbound URL against SSRF blocklist immediately on save.
	if _, ssrfErr := validateOutboundURL(trimmed, false); ssrfErr != nil {
		return "", fmt.Errorf("%w: %s: %w", ErrInvalidInput, fieldName, ssrfErr)
	}
	return trimmed, nil
}

func (s *SettingsService) UpdateSettings(req *models.UpdateSystemSettingsRequest) (*models.SystemSettingsDTO, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: request body is required", ErrInvalidInput)
	}

	if req.DefaultStorageLimit != nil && *req.DefaultStorageLimit <= 0 {
		return nil, fmt.Errorf("%w: default_storage_limit must be greater than 0", ErrInvalidInput)
	}
	if req.MaxUploadSize != nil && *req.MaxUploadSize <= 0 {
		return nil, fmt.Errorf("%w: max_upload_size must be greater than 0", ErrInvalidInput)
	}
	if req.TrashRetentionDays != nil && *req.TrashRetentionDays < 0 {
		return nil, fmt.Errorf("%w: trash_retention_days must be 0 or greater", ErrInvalidInput)
	}
	if req.MaxVersionsPerFile != nil && (*req.MaxVersionsPerFile < 0 || *req.MaxVersionsPerFile > maxAllowedVersionsPerFile) {
		return nil, fmt.Errorf("%w: max_versions_per_file must be between 0 and %d", ErrInvalidInput, maxAllowedVersionsPerFile)
	}

	var (
		instanceName    *string
		instanceTagline *string
		webhookURL      *string
		webhookSecret   *string
		telegramToken   *string
		telegramChatID  *string
		ntfyURL         *string
		ntfyTopic       *string
	)

	if req.InstanceName != nil {
		v := strings.TrimSpace(*req.InstanceName)
		if utf8.RuneCountInString(v) > maxInstanceNameRunes {
			return nil, fmt.Errorf("%w: instance_name must be at most %d characters", ErrInvalidInput, maxInstanceNameRunes)
		}
		if v == "" {
			v = models.DefaultInstanceName
		}
		instanceName = &v
	}
	if req.InstanceTagline != nil {
		v := strings.TrimSpace(*req.InstanceTagline)
		if utf8.RuneCountInString(v) > maxInstanceTaglineRunes {
			return nil, fmt.Errorf("%w: instance_tagline must be at most %d characters", ErrInvalidInput, maxInstanceTaglineRunes)
		}
		instanceTagline = &v
	}
	if req.WebhookURL != nil {
		v, err := validateOptionalHTTPURL(*req.WebhookURL, "webhook_url")
		if err != nil {
			return nil, err
		}
		webhookURL = &v
	}
	if req.WebhookSecret != nil {
		v := strings.TrimSpace(*req.WebhookSecret)
		if len(v) > maxSettingSecretLen {
			return nil, fmt.Errorf("%w: webhook_secret exceeds maximum length", ErrInvalidInput)
		}
		encVal, err := s.encryptSettingSecret(models.SettingWebhookSecret, v)
		if err != nil {
			return nil, err
		}
		webhookSecret = &encVal
	}
	if req.TelegramBotToken != nil {
		v := strings.TrimSpace(*req.TelegramBotToken)
		if len(v) > maxSettingSecretLen {
			return nil, fmt.Errorf("%w: telegram_bot_token exceeds maximum length", ErrInvalidInput)
		}
		encVal, err := s.encryptSettingSecret(models.SettingTelegramBotToken, v)
		if err != nil {
			return nil, err
		}
		telegramToken = &encVal
	}
	if req.TelegramChatID != nil {
		v := strings.TrimSpace(*req.TelegramChatID)
		if len(v) > maxSettingTopicLen {
			return nil, fmt.Errorf("%w: telegram_chat_id exceeds maximum length", ErrInvalidInput)
		}
		telegramChatID = &v
	}
	if req.NtfyURL != nil {
		v, err := validateOptionalHTTPURL(*req.NtfyURL, "ntfy_url")
		if err != nil {
			return nil, err
		}
		ntfyURL = &v
	}
	if req.NtfyTopic != nil {
		v := strings.Trim(strings.TrimSpace(*req.NtfyTopic), "/")
		if len(v) > maxSettingTopicLen {
			return nil, fmt.Errorf("%w: ntfy_topic exceeds maximum length", ErrInvalidInput)
		}
		if strings.ContainsAny(v, " \t\r\n/\\") || strings.Contains(v, "..") {
			return nil, fmt.Errorf("%w: ntfy_topic contains invalid characters", ErrInvalidInput)
		}
		ntfyTopic = &v
	}

	type settingKV struct {
		key string
		val string
	}
	updates := make([]settingKV, 0, 13)
	if req.DisableRegistration != nil {
		updates = append(updates, settingKV{models.SettingDisableRegistration, strconv.FormatBool(*req.DisableRegistration)})
	}
	if req.DefaultStorageLimit != nil {
		updates = append(updates, settingKV{models.SettingDefaultStorageLimit, strconv.FormatInt(*req.DefaultStorageLimit, 10)})
	}
	if req.MaxUploadSize != nil {
		updates = append(updates, settingKV{models.SettingMaxUploadSize, strconv.FormatInt(*req.MaxUploadSize, 10)})
	}
	if req.TrashRetentionDays != nil {
		updates = append(updates, settingKV{models.SettingTrashRetentionDays, strconv.Itoa(*req.TrashRetentionDays)})
	}
	if req.MaxVersionsPerFile != nil {
		updates = append(updates, settingKV{models.SettingMaxVersionsPerFile, strconv.Itoa(*req.MaxVersionsPerFile)})
	}
	if instanceName != nil {
		updates = append(updates, settingKV{models.SettingInstanceName, *instanceName})
	}
	if instanceTagline != nil {
		updates = append(updates, settingKV{models.SettingInstanceTagline, *instanceTagline})
	}
	if webhookURL != nil {
		updates = append(updates, settingKV{models.SettingWebhookURL, *webhookURL})
	}
	if webhookSecret != nil {
		updates = append(updates, settingKV{models.SettingWebhookSecret, *webhookSecret})
	}
	if telegramToken != nil {
		updates = append(updates, settingKV{models.SettingTelegramBotToken, *telegramToken})
	}
	if telegramChatID != nil {
		updates = append(updates, settingKV{models.SettingTelegramChatID, *telegramChatID})
	}
	if ntfyURL != nil {
		updates = append(updates, settingKV{models.SettingNtfyURL, *ntfyURL})
	}
	if ntfyTopic != nil {
		updates = append(updates, settingKV{models.SettingNtfyTopic, *ntfyTopic})
	}

	if len(updates) > 0 {
		if db := s.settingsDB(); db != nil {
			if err := db.Transaction(func(tx *gorm.DB) error {
				txRepo := repositories.NewSettingsRepository(tx)
				for _, kv := range updates {
					if err := txRepo.Set(kv.key, kv.val); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				return nil, err
			}
		} else {
			for _, kv := range updates {
				if err := s.settingsRepo.Set(kv.key, kv.val); err != nil {
					return nil, err
				}
			}
		}
	}

	s.invalidateCache()
	return s.GetSettings()
}

// GetRawSetting fetches an arbitrary system_settings value directly by key.
// Returns ("", nil) if the key is not set.
func (s *SettingsService) GetRawSetting(key string) (string, error) {
	if s.settingsRepo == nil {
		return "", nil
	}
	row, err := s.settingsRepo.Get(key)
	if err != nil {
		return "", err
	}
	if row == nil {
		return "", nil
	}
	return row.Value, nil
}

// SetRawSetting persists an arbitrary system_settings key/value and invalidates the settings cache.
func (s *SettingsService) SetRawSetting(key, value string) error {
	if s.settingsRepo == nil {
		return fmt.Errorf("settings repository is not configured")
	}
	if err := s.settingsRepo.Set(key, value); err != nil {
		return err
	}
	s.invalidateCache()
	return nil
}

func (s *SettingsService) IsRegistrationDisabled() bool {
	dto, err := s.loadSettings()
	if err != nil {
		return s.defaults().dto.DisableRegistration
	}
	return dto.DisableRegistration
}

func (s *SettingsService) GetDefaultStorageLimit() int64 {
	dto, err := s.loadSettings()
	if err != nil {
		return s.defaults().dto.DefaultStorageLimit
	}
	return dto.DefaultStorageLimit
}

// GetUserStorageLimitWithError resolves the user's effective storage limit (custom per-user
// quota when > 0, otherwise dynamic default storage limit) and surfaces database errors
// instead of silently falling back on DB failure (P2).
func (s *SettingsService) GetUserStorageLimitWithError(userID uint) (int64, error) {
	if s.userRepo != nil {
		user, err := s.userRepo.FindByID(userID)
		if err != nil {
			return 0, fmt.Errorf("failed to lookup user %d storage limit: %w", userID, err)
		}
		if user != nil && user.StorageLimit > 0 {
			return user.StorageLimit, nil
		}
	}
	dto, err := s.loadSettings()
	if err != nil {
		return 0, fmt.Errorf("failed to load default storage limit: %w", err)
	}
	return dto.DefaultStorageLimit, nil
}

// GetUserStorageLimit implements QuotaProvider.
// Returns the user's custom storage limit if configured (> 0),
// otherwise falls back to the dynamic default storage limit.
func (s *SettingsService) GetUserStorageLimit(userID uint) int64 {
	limit, err := s.GetUserStorageLimitWithError(userID)
	if err != nil {
		log.Printf("Warning: GetUserStorageLimit(%d) failed: %v", userID, err)
		return s.defaults().dto.DefaultStorageLimit
	}
	return limit
}

// GetMaxUploadSize implements QuotaProvider.
func (s *SettingsService) GetMaxUploadSize() int64 {
	dto, err := s.loadSettings()
	if err != nil {
		return s.defaults().dto.MaxUploadSize
	}
	return dto.MaxUploadSize
}

// GetTrashRetentionDays returns the configured trash auto-purge retention window in days (0 = disabled).
func (s *SettingsService) GetTrashRetentionDays() int {
	dto, err := s.loadSettings()
	if err != nil {
		return s.defaults().dto.TrashRetentionDays
	}
	return dto.TrashRetentionDays
}

// GetMaxVersionsPerFile implements VersionSettingsProvider and returns the maximum retained
// copy-on-write versions per file (0 = disabled).
func (s *SettingsService) GetMaxVersionsPerFile() int {
	dto, err := s.loadSettings()
	if err != nil {
		return s.defaults().dto.MaxVersionsPerFile
	}
	return dto.MaxVersionsPerFile
}
