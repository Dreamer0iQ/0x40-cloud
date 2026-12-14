package services

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/redis/go-redis/v9"
)

var (
	ErrCannotDemoteLastAdmin = errors.New("cannot demote the last active admin")
	ErrCannotDeactivateSelf  = errors.New("cannot deactivate your own account")
	ErrCannotDeleteSelf      = errors.New("cannot delete your own account")
	ErrCannotDeleteLastAdmin = errors.New("cannot delete the last active admin")
)

type SystemStats struct {
	TotalUsers     int64          `json:"total_users"`
	ActiveUsers    int64          `json:"active_users"`
	TotalFiles     int64          `json:"total_files"`
	TotalUsedBytes int64          `json:"total_used_bytes"`
	StorageBackend string         `json:"storage_backend"`
	StorageInfo    map[string]any `json:"storage_info"`
	PhysicalTotal  int64          `json:"physical_total"`
	PhysicalFree   int64          `json:"physical_free"`
}

type AdminUserInfo struct {
	ID             uint      `json:"id"`
	Username       string    `json:"username"`
	Email          string    `json:"email"`
	Role           string    `json:"role"`
	IsActive       bool      `json:"is_active"`
	TOTPEnabled    bool      `json:"totp_enabled"`
	StorageLimit   int64     `json:"storage_limit"`
	EffectiveLimit int64     `json:"effective_limit"`
	UsedBytes      int64     `json:"used_bytes"`
	FileCount      int64     `json:"file_count"`
	CreatedAt      time.Time `json:"created_at"`
}

type AdminUpdateUserRequest struct {
	StorageLimit *int64  `json:"storage_limit"`
	Role         *string `json:"role"`
	IsActive     *bool   `json:"is_active"`
}

type AdminService struct {
	userRepo        *repositories.UserRepository
	sessionRepo     *repositories.SessionRepository
	settingsService *SettingsService
	fileAdmin       FileAdminProvider
	storageBackend  storage.Backend
	redisClient     *redis.Client
	audit           AuditRecorder
}

func NewAdminService(
	userRepo *repositories.UserRepository,
	sessionRepo *repositories.SessionRepository,
	settingsService *SettingsService,
	fileAdmin FileAdminProvider,
	storageBackend storage.Backend,
	redisClient *redis.Client,
) *AdminService {
	return &AdminService{
		userRepo:        userRepo,
		sessionRepo:     sessionRepo,
		settingsService: settingsService,
		fileAdmin:       fileAdmin,
		storageBackend:  storageBackend,
		redisClient:     redisClient,
	}
}

// SetAuditRecorder attaches an optional AuditRecorder for admin management events.
func (s *AdminService) SetAuditRecorder(recorder AuditRecorder) {
	s.audit = recorder
}

func (s *AdminService) recordAudit(ctx context.Context, actorID uint, action, target string, metadata map[string]any) {
	if s.audit == nil {
		return
	}
	actor := auditActorFromContext(ctx)
	if actorID == 0 {
		actorID = actor.UserID
	}
	username := actor.Username
	if username == "" && actorID > 0 && s.userRepo != nil {
		if u, err := s.userRepo.FindByID(actorID); err == nil && u != nil {
			username = u.Username
		}
	}
	s.audit.Record(actorID, username, action, target, actor.IP, metadata)
}

func (s *AdminService) GetSystemStats(ctx context.Context) (*SystemStats, error) {
	users, err := s.userRepo.FindAll()
	if err != nil {
		return nil, fmt.Errorf("failed to fetch users: %w", err)
	}

	var activeUsers int64
	for _, u := range users {
		if u.IsActive {
			activeUsers++
		}
	}

	var totalFiles, totalUsed int64
	if s.fileAdmin != nil {
		totalFiles, totalUsed, err = s.fileAdmin.GetGlobalFileStats()
		if err != nil {
			return nil, fmt.Errorf("failed to fetch global file stats: %w", err)
		}
	}

	stats := &SystemStats{
		TotalUsers:     int64(len(users)),
		ActiveUsers:    activeUsers,
		TotalFiles:     totalFiles,
		TotalUsedBytes: totalUsed,
		StorageInfo:    map[string]any{},
	}

	if s.storageBackend != nil {
		stats.StorageBackend = s.storageBackend.Name()
		if info := s.storageBackend.Info(); info != nil {
			stats.StorageInfo = info
		}
		if total, free, ok := s.storageBackend.DiskUsage(ctx); ok {
			stats.PhysicalTotal = total
			stats.PhysicalFree = free
		}
	}

	return stats, nil
}

func (s *AdminService) ListUsers() ([]AdminUserInfo, error) {
	users, err := s.userRepo.FindAll()
	if err != nil {
		return nil, fmt.Errorf("failed to list users: %w", err)
	}

	usageMap := map[uint]UserStorageUsage{}
	if s.fileAdmin != nil {
		usageMap, err = s.fileAdmin.GetAllUsersStorageUsage()
		if err != nil {
			return nil, fmt.Errorf("failed to load user storage usage: %w", err)
		}
	}

	defaultLimit := s.settingsService.GetDefaultStorageLimit()
	result := make([]AdminUserInfo, 0, len(users))
	for i := range users {
		result = append(result, buildAdminUserInfo(&users[i], usageMap[users[i].ID], defaultLimit))
	}

	return result, nil
}

func (s *AdminService) UpdateUser(ctx context.Context, adminID, targetUserID uint, req *AdminUpdateUserRequest) (*AdminUserInfo, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: request body is required", ErrInvalidInput)
	}

	user, err := s.userRepo.FindByID(targetUserID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, ErrUserNotFound
	}

	wasAdmin := user.Role == models.RoleAdmin
	wasActive := user.IsActive

	if req.StorageLimit != nil {
		if *req.StorageLimit < 0 {
			return nil, fmt.Errorf("%w: storage_limit cannot be negative", ErrInvalidInput)
		}
		user.StorageLimit = *req.StorageLimit
	}

	if req.Role != nil {
		newRole := strings.ToLower(strings.TrimSpace(*req.Role))
		if newRole != models.RoleUser && newRole != models.RoleAdmin {
			return nil, fmt.Errorf("%w: role must be '%s' or '%s'", ErrInvalidInput, models.RoleUser, models.RoleAdmin)
		}
		if wasAdmin && wasActive && newRole != models.RoleAdmin {
			adminCount, err := s.userRepo.CountActiveAdmins()
			if err != nil {
				return nil, err
			}
			if adminCount <= 1 {
				return nil, ErrCannotDemoteLastAdmin
			}
		}
		user.Role = newRole
	}

	if req.IsActive != nil {
		if targetUserID == adminID && !*req.IsActive {
			return nil, ErrCannotDeactivateSelf
		}
		if wasAdmin && wasActive && !*req.IsActive {
			adminCount, err := s.userRepo.CountActiveAdmins()
			if err != nil {
				return nil, err
			}
			if adminCount <= 1 {
				return nil, ErrCannotDemoteLastAdmin
			}
		}
		user.IsActive = *req.IsActive
	}

	if err := s.userRepo.Update(user); err != nil {
		return nil, fmt.Errorf("failed to update user: %w", err)
	}

	// If the user is deactivated, revoke all active sessions immediately in DB and Redis.
	if !user.IsActive {
		if err := s.revokeAllUserSessions(ctx, targetUserID); err != nil {
			return nil, fmt.Errorf("user updated but failed to revoke sessions: %w", err)
		}
	}

	var usage UserStorageUsage
	if s.fileAdmin != nil {
		if usageMap, err := s.fileAdmin.GetAllUsersStorageUsage(); err == nil {
			usage = usageMap[user.ID]
		}
	}
	defaultLimit := s.settingsService.GetDefaultStorageLimit()
	info := buildAdminUserInfo(user, usage, defaultLimit)

	s.recordAudit(ctx, adminID, "admin.user.update", fmt.Sprintf("user:%d", user.ID), map[string]any{
		"target_user_id":  user.ID,
		"target_username": user.Username,
		"role":            user.Role,
		"is_active":       user.IsActive,
		"storage_limit":   user.StorageLimit,
	})
	return &info, nil
}

func (s *AdminService) DeleteUser(ctx context.Context, adminID, targetUserID uint) error {
	if targetUserID == adminID {
		return ErrCannotDeleteSelf
	}

	user, err := s.userRepo.FindByID(targetUserID)
	if err != nil {
		return err
	}
	if user == nil {
		return ErrUserNotFound
	}

	if user.Role == models.RoleAdmin && user.IsActive {
		adminCount, err := s.userRepo.CountActiveAdmins()
		if err != nil {
			return err
		}
		if adminCount <= 1 {
			return ErrCannotDeleteLastAdmin
		}
	}

	if err := s.revokeAllUserSessions(ctx, targetUserID); err != nil {
		return fmt.Errorf("failed to revoke user sessions: %w", err)
	}

	if s.fileAdmin != nil {
		if err := s.fileAdmin.DeleteAllUserFilesPermanently(ctx, targetUserID); err != nil {
			return fmt.Errorf("failed to delete user files: %w", err)
		}
	}

	if err := s.userRepo.DeletePermanently(targetUserID); err != nil {
		return fmt.Errorf("failed to delete user: %w", err)
	}

	s.recordAudit(ctx, adminID, "admin.user.delete", fmt.Sprintf("user:%d", targetUserID), map[string]any{
		"target_user_id":  targetUserID,
		"target_username": user.Username,
		"target_email":    user.Email,
	})
	return nil
}

func (s *AdminService) GetSettings() (*models.SystemSettingsDTO, error) {
	return s.settingsService.GetSettings()
}

func (s *AdminService) UpdateSettings(req *models.UpdateSystemSettingsRequest) (*models.SystemSettingsDTO, error) {
	return s.UpdateSettingsWithContext(context.Background(), req)
}

func (s *AdminService) UpdateSettingsWithContext(ctx context.Context, req *models.UpdateSystemSettingsRequest) (*models.SystemSettingsDTO, error) {
	dto, err := s.settingsService.UpdateSettings(req)
	if err != nil {
		return nil, err
	}
	meta := map[string]any{}
	if req != nil {
		if req.DisableRegistration != nil {
			meta["disable_registration"] = *req.DisableRegistration
		}
		if req.DefaultStorageLimit != nil {
			meta["default_storage_limit"] = *req.DefaultStorageLimit
		}
		if req.MaxUploadSize != nil {
			meta["max_upload_size"] = *req.MaxUploadSize
		}
		if req.TrashRetentionDays != nil {
			meta["trash_retention_days"] = *req.TrashRetentionDays
		}
		if req.MaxVersionsPerFile != nil {
			meta["max_versions_per_file"] = *req.MaxVersionsPerFile
		}
		if req.InstanceName != nil {
			meta["instance_name"] = *req.InstanceName
		}
	}
	s.recordAudit(ctx, 0, "admin.settings.update", "system_settings", meta)
	return dto, nil
}

func (s *AdminService) GetPublicBranding() models.PublicBrandingDTO {
	if s.settingsService == nil {
		return models.PublicBrandingDTO{InstanceName: models.DefaultInstanceName}
	}
	return s.settingsService.GetPublicBranding()
}

func (s *AdminService) revokeAllUserSessions(ctx context.Context, userID uint) error {
	if s.sessionRepo == nil {
		return nil
	}
	activeSessions, err := s.sessionRepo.FindActiveByUserID(userID)
	if err != nil {
		return err
	}
	if err := s.sessionRepo.RevokeAllForUser(userID); err != nil {
		return err
	}
	if s.redisClient != nil {
		for _, sess := range activeSessions {
			ttl := time.Until(sess.ExpiresAt)
			if ttl > 0 {
				_ = s.redisClient.Set(ctx, revokedSessionKey(sess.ID), "1", ttl).Err()
			}
		}
	}
	return nil
}

func buildAdminUserInfo(user *models.User, usage UserStorageUsage, defaultLimit int64) AdminUserInfo {
	role := user.Role
	if role == "" {
		role = models.RoleUser
	}
	effectiveLimit := user.StorageLimit
	if effectiveLimit <= 0 {
		effectiveLimit = defaultLimit
	}
	return AdminUserInfo{
		ID:             user.ID,
		Username:       user.Username,
		Email:          user.Email,
		Role:           role,
		IsActive:       user.IsActive,
		TOTPEnabled:    user.TOTPEnabled,
		StorageLimit:   user.StorageLimit,
		EffectiveLimit: effectiveLimit,
		UsedBytes:      usage.UsedBytes,
		FileCount:      usage.FileCount,
		CreatedAt:      user.CreatedAt,
	}
}
