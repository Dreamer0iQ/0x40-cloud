package services

import (
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
)

const (
	settingsCacheTTL          = 10 * time.Second
	defaultTrashRetentionDays = 30
	defaultMaxVersionsPerFile = 10
	maxAllowedVersionsPerFile = 100
)

// SettingsService manages dynamic runtime settings backed by SettingsRepository
// with fallback to static configuration, and implements QuotaProvider and VersionSettingsProvider.
type SettingsService struct {
	settingsRepo *repositories.SettingsRepository
	userRepo     *repositories.UserRepository
	cfg          *config.Config

	mu       sync.RWMutex
	cached   *models.SystemSettingsDTO
	cachedAt time.Time
}

// Compile-time checks that SettingsService implements QuotaProvider and VersionSettingsProvider.
var (
	_ QuotaProvider           = (*SettingsService)(nil)
	_ VersionSettingsProvider = (*SettingsService)(nil)
)

func NewSettingsService(
	settingsRepo *repositories.SettingsRepository,
	userRepo *repositories.UserRepository,
	cfg *config.Config,
) *SettingsService {
	return &SettingsService{
		settingsRepo: settingsRepo,
		userRepo:     userRepo,
		cfg:          cfg,
	}
}

func (s *SettingsService) defaults() models.SystemSettingsDTO {
	if s.cfg == nil {
		return models.SystemSettingsDTO{
			TrashRetentionDays: defaultTrashRetentionDays,
			MaxVersionsPerFile: defaultMaxVersionsPerFile,
		}
	}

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

	return models.SystemSettingsDTO{
		DisableRegistration: s.cfg.Auth.DisableRegistration,
		DefaultStorageLimit: s.cfg.Storage.Limit,
		MaxUploadSize:       s.cfg.Storage.MaxUploadSize,
		TrashRetentionDays:  trashRetentionDays,
		MaxVersionsPerFile:  maxVersionsPerFile,
	}
}

func (s *SettingsService) loadSettings() (models.SystemSettingsDTO, error) {
	s.mu.RLock()
	if s.cached != nil && time.Since(s.cachedAt) < settingsCacheTTL {
		dto := *s.cached
		s.mu.RUnlock()
		return dto, nil
	}
	s.mu.RUnlock()

	dto := s.defaults()
	if s.settingsRepo != nil {
		rows, err := s.settingsRepo.GetAll()
		if err != nil {
			return dto, err
		}
		for _, row := range rows {
			switch row.Key {
			case models.SettingDisableRegistration:
				if val, err := strconv.ParseBool(row.Value); err == nil {
					dto.DisableRegistration = val
				}
			case models.SettingDefaultStorageLimit:
				if val, err := strconv.ParseInt(row.Value, 10, 64); err == nil && val > 0 {
					dto.DefaultStorageLimit = val
				}
			case models.SettingMaxUploadSize:
				if val, err := strconv.ParseInt(row.Value, 10, 64); err == nil && val > 0 {
					dto.MaxUploadSize = val
				}
			case models.SettingTrashRetentionDays:
				if val, err := strconv.Atoi(row.Value); err == nil && val >= 0 {
					dto.TrashRetentionDays = val
				}
			case models.SettingMaxVersionsPerFile:
				if val, err := strconv.Atoi(row.Value); err == nil && val >= 0 && val <= maxAllowedVersionsPerFile {
					dto.MaxVersionsPerFile = val
				}
			}
		}
	}

	s.mu.Lock()
	copyDTO := dto
	s.cached = &copyDTO
	s.cachedAt = time.Now()
	s.mu.Unlock()

	return dto, nil
}

func (s *SettingsService) invalidateCache() {
	s.mu.Lock()
	s.cached = nil
	s.cachedAt = time.Time{}
	s.mu.Unlock()
}

func (s *SettingsService) GetSettings() (*models.SystemSettingsDTO, error) {
	dto, err := s.loadSettings()
	if err != nil {
		return nil, err
	}
	return &dto, nil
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

	if req.DisableRegistration != nil {
		if err := s.settingsRepo.Set(models.SettingDisableRegistration, strconv.FormatBool(*req.DisableRegistration)); err != nil {
			return nil, err
		}
	}
	if req.DefaultStorageLimit != nil {
		if err := s.settingsRepo.Set(models.SettingDefaultStorageLimit, strconv.FormatInt(*req.DefaultStorageLimit, 10)); err != nil {
			return nil, err
		}
	}
	if req.MaxUploadSize != nil {
		if err := s.settingsRepo.Set(models.SettingMaxUploadSize, strconv.FormatInt(*req.MaxUploadSize, 10)); err != nil {
			return nil, err
		}
	}
	if req.TrashRetentionDays != nil {
		if err := s.settingsRepo.Set(models.SettingTrashRetentionDays, strconv.Itoa(*req.TrashRetentionDays)); err != nil {
			return nil, err
		}
	}
	if req.MaxVersionsPerFile != nil {
		if err := s.settingsRepo.Set(models.SettingMaxVersionsPerFile, strconv.Itoa(*req.MaxVersionsPerFile)); err != nil {
			return nil, err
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
		return s.defaults().DisableRegistration
	}
	return dto.DisableRegistration
}

func (s *SettingsService) GetDefaultStorageLimit() int64 {
	dto, err := s.loadSettings()
	if err != nil {
		return s.defaults().DefaultStorageLimit
	}
	return dto.DefaultStorageLimit
}

// GetUserStorageLimit implements QuotaProvider.
// Returns the user's custom storage limit if configured (> 0),
// otherwise falls back to the dynamic default storage limit.
func (s *SettingsService) GetUserStorageLimit(userID uint) int64 {
	if s.userRepo != nil {
		user, err := s.userRepo.FindByID(userID)
		if err == nil && user != nil && user.StorageLimit > 0 {
			return user.StorageLimit
		}
	}
	return s.GetDefaultStorageLimit()
}

// GetMaxUploadSize implements QuotaProvider.
func (s *SettingsService) GetMaxUploadSize() int64 {
	dto, err := s.loadSettings()
	if err != nil {
		return s.defaults().MaxUploadSize
	}
	return dto.MaxUploadSize
}

// GetTrashRetentionDays returns the configured trash auto-purge retention window in days (0 = disabled).
func (s *SettingsService) GetTrashRetentionDays() int {
	dto, err := s.loadSettings()
	if err != nil {
		return s.defaults().TrashRetentionDays
	}
	return dto.TrashRetentionDays
}

// GetMaxVersionsPerFile implements VersionSettingsProvider and returns the maximum retained
// copy-on-write versions per file (0 = disabled).
func (s *SettingsService) GetMaxVersionsPerFile() int {
	dto, err := s.loadSettings()
	if err != nil {
		return s.defaults().MaxVersionsPerFile
	}
	return dto.MaxVersionsPerFile
}
