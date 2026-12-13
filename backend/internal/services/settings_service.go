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

const settingsCacheTTL = 10 * time.Second

// SettingsService manages dynamic runtime settings backed by SettingsRepository
// with fallback to static configuration, and implements QuotaProvider.
type SettingsService struct {
	settingsRepo *repositories.SettingsRepository
	userRepo     *repositories.UserRepository
	cfg          *config.Config

	mu       sync.RWMutex
	cached   *models.SystemSettingsDTO
	cachedAt time.Time
}

// Compile-time check that SettingsService implements QuotaProvider.
var _ QuotaProvider = (*SettingsService)(nil)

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
	return models.SystemSettingsDTO{
		DisableRegistration: s.cfg.Auth.DisableRegistration,
		DefaultStorageLimit: s.cfg.Storage.Limit,
		MaxUploadSize:       s.cfg.Storage.MaxUploadSize,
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

	s.invalidateCache()
	return s.GetSettings()
}

func (s *SettingsService) IsRegistrationDisabled() bool {
	dto, err := s.loadSettings()
	if err != nil {
		return s.cfg.Auth.DisableRegistration
	}
	return dto.DisableRegistration
}

func (s *SettingsService) GetDefaultStorageLimit() int64 {
	dto, err := s.loadSettings()
	if err != nil {
		return s.cfg.Storage.Limit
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
		return s.cfg.Storage.MaxUploadSize
	}
	return dto.MaxUploadSize
}
