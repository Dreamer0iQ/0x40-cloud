package services

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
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
	ErrCannotUnlockSelf      = errors.New("cannot grant temporary step-up unlock to your own account")
)

// atomicUserDeleter is optionally implemented by FileAdminProvider (FileService) to atomically
// delete all user-owned database rows (including passkeys, files, versions, shares, tokens,
// sessions, and the user row) in a single transaction before removing object-storage blobs (SEC-05).
type atomicUserDeleter interface {
	DeleteAllUserDataAndAccount(ctx context.Context, userID uint) error
}

// AdminShareStore defines share inspection and revocation methods used by AdminService.
type AdminShareStore interface {
	GetByUserID(userID uint) ([]models.SharedFile, error)
	DeleteByIDForUser(id, userID uint) (zkObjectKey string, deleted bool, err error)
	DeleteAllByUserID(userID uint) (zkObjectKeys []string, deletedCount int64, err error)
}

// AdminDropBoxStore defines drop-box inspection, pause, and revocation methods used by AdminService.
type AdminDropBoxStore interface {
	GetByUserID(userID uint) ([]models.DropBox, error)
	DeactivateByUserID(userID uint) (int64, error)
	DeleteByIDForUser(id, userID uint) (bool, error)
	DeleteAllByUserID(userID uint) (int64, error)
}

var (
	_ AdminShareStore   = (*repositories.SharedFileRepository)(nil)
	_ AdminDropBoxStore = (*repositories.DropBoxRepository)(nil)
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
	ID                uint       `json:"id"`
	Username          string     `json:"username"`
	Email             string     `json:"email"`
	Role              string     `json:"role"`
	IsActive          bool       `json:"is_active"`
	HasLocalPassword  bool       `json:"has_local_password"`
	TOTPEnabled       bool       `json:"totp_enabled"`
	StepUpUnlockUntil *time.Time `json:"step_up_unlock_until,omitempty"`
	StorageLimit      int64      `json:"storage_limit"`
	EffectiveLimit    int64      `json:"effective_limit"`
	UsedBytes         int64      `json:"used_bytes"`
	FileCount         int64      `json:"file_count"`
	CreatedAt         time.Time  `json:"created_at"`
}

type AdminUserDropBoxItem struct {
	ID                 uint       `json:"id"`
	Token              string     `json:"token"`
	Title              string     `json:"title"`
	FolderPath         string     `json:"folder_path"`
	HasPassword        bool       `json:"has_password"`
	IsActive           bool       `json:"is_active"`
	IsPQEncrypted      bool       `json:"is_pq_encrypted"`
	UploadCount        int        `json:"upload_count"`
	MaxFiles           *int       `json:"max_files"`
	TotalUploadedBytes int64      `json:"total_uploaded_bytes"`
	MaxTotalSize       int64      `json:"max_total_size"`
	ExpiresAt          *time.Time `json:"expires_at"`
	CreatedAt          time.Time  `json:"created_at"`
}

type AdminUserPublicLinks struct {
	Shares    []models.ShareListItem `json:"shares"`
	DropBoxes []AdminUserDropBoxItem `json:"drop_boxes"`
}

type AdminUpdateUserRequest struct {
	StorageLimit *int64  `json:"storage_limit"`
	Role         *string `json:"role"`
	IsActive     *bool   `json:"is_active"`
}

type AdminService struct {
	userRepo        *repositories.UserRepository
	sessionRepo     *repositories.SessionRepository
	shareRepo       AdminShareStore
	dropBoxRepo     AdminDropBoxStore
	settingsService *SettingsService
	fileAdmin       FileAdminProvider
	storageBackend  storage.Backend
	redisClient     *redis.Client
	audit           AuditRecorder
	adminOpMu       sync.Mutex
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

// SetShareRepository attaches a share store so admins can inspect and revoke user shares.
func (s *AdminService) SetShareRepository(repo AdminShareStore) {
	s.shareRepo = repo
}

// SetDropBoxRepository attaches a drop-box store so user deactivation pauses drop-boxes
// and admins can inspect or permanently revoke user drop-boxes.
func (s *AdminService) SetDropBoxRepository(repo AdminDropBoxStore) {
	s.dropBoxRepo = repo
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
	if req.StorageLimit != nil && *req.StorageLimit < 0 {
		return nil, fmt.Errorf("%w: storage_limit cannot be negative", ErrInvalidInput)
	}
	var normalizedRole string
	if req.Role != nil {
		normalizedRole = strings.ToLower(strings.TrimSpace(*req.Role))
		if normalizedRole != models.RoleUser && normalizedRole != models.RoleAdmin {
			return nil, fmt.Errorf("%w: role must be '%s' or '%s'", ErrInvalidInput, models.RoleUser, models.RoleAdmin)
		}
	}
	if req.IsActive != nil && targetUserID == adminID && !*req.IsActive {
		return nil, ErrCannotDeactivateSelf
	}

	s.adminOpMu.Lock()
	defer s.adminOpMu.Unlock()

	user, err := s.userRepo.UpdateUserGuardingLastAdmin(targetUserID, func(u *models.User, activeAdmins int64) error {
		wasAdmin := u.Role == models.RoleAdmin
		wasActive := u.IsActive

		if req.StorageLimit != nil {
			u.StorageLimit = *req.StorageLimit
		}
		if req.Role != nil {
			u.Role = normalizedRole
		}
		if req.IsActive != nil {
			u.IsActive = *req.IsActive
		}

		removesActiveAdmin := wasAdmin && wasActive && (u.Role != models.RoleAdmin || !u.IsActive)
		if removesActiveAdmin && activeAdmins <= 1 {
			return ErrCannotDemoteLastAdmin
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrCannotDemoteLastAdmin) {
			return nil, ErrCannotDemoteLastAdmin
		}
		return nil, fmt.Errorf("failed to update user: %w", err)
	}
	if user == nil {
		return nil, ErrUserNotFound
	}

	// If the user is deactivated, revoke all active sessions immediately in DB and Redis,
	// and pause any active Drop-Box links owned by the user.
	if !user.IsActive {
		if err := s.revokeAllUserSessions(ctx, targetUserID); err != nil {
			return nil, fmt.Errorf("user updated but failed to revoke sessions: %w", err)
		}
		if s.dropBoxRepo != nil {
			if _, err := s.dropBoxRepo.DeactivateByUserID(targetUserID); err != nil {
				return nil, fmt.Errorf("user updated but failed to deactivate drop-boxes: %w", err)
			}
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

	s.adminOpMu.Lock()
	defer s.adminOpMu.Unlock()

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

	if deleter, ok := s.fileAdmin.(atomicUserDeleter); ok {
		if err := deleter.DeleteAllUserDataAndAccount(ctx, targetUserID); err != nil {
			return fmt.Errorf("failed to delete user account and data: %w", err)
		}
	} else {
		if s.shareRepo != nil {
			zkKeys, _, shareErr := s.shareRepo.DeleteAllByUserID(targetUserID)
			if shareErr != nil {
				return fmt.Errorf("failed to delete user shares: %w", shareErr)
			}
			s.deleteZKKeysBestEffort(ctx, zkKeys)
		}
		if s.dropBoxRepo != nil {
			if _, boxErr := s.dropBoxRepo.DeleteAllByUserID(targetUserID); boxErr != nil {
				return fmt.Errorf("failed to delete user drop-boxes: %w", boxErr)
			}
		}
		if s.fileAdmin != nil {
			if err := s.fileAdmin.DeleteAllUserFilesPermanently(ctx, targetUserID); err != nil {
				return fmt.Errorf("failed to delete user files: %w", err)
			}
		}

		if err := s.userRepo.DeletePermanentlyGuardingLastAdmin(targetUserID, ErrCannotDeleteLastAdmin); err != nil {
			if errors.Is(err, ErrCannotDeleteLastAdmin) {
				return ErrCannotDeleteLastAdmin
			}
			return fmt.Errorf("failed to delete user: %w", err)
		}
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
		if req.InstanceTagline != nil {
			meta["instance_tagline"] = *req.InstanceTagline
		}
		if req.WebhookURL != nil {
			meta["webhook_url"] = redactURLCredentials(*req.WebhookURL)
		}
		if req.WebhookSecret != nil {
			if strings.TrimSpace(*req.WebhookSecret) == "" {
				meta["webhook_secret_cleared"] = true
			} else {
				meta["webhook_secret_updated"] = true
			}
		}
		if req.TelegramBotToken != nil {
			if strings.TrimSpace(*req.TelegramBotToken) == "" {
				meta["telegram_bot_token_cleared"] = true
			} else {
				meta["telegram_bot_token_updated"] = true
			}
		}
		if req.TelegramChatID != nil {
			meta["telegram_chat_id"] = strings.TrimSpace(*req.TelegramChatID)
		}
		if req.NtfyURL != nil {
			meta["ntfy_url"] = redactURLCredentials(*req.NtfyURL)
		}
		if req.NtfyTopic != nil {
			meta["ntfy_topic"] = strings.TrimSpace(*req.NtfyTopic)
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

func (s *AdminService) deleteZKKeysBestEffort(ctx context.Context, zkKeys []string) {
	if s.storageBackend == nil || len(zkKeys) == 0 {
		return
	}
	cleanupCtx := context.Background()
	if ctx != nil {
		cleanupCtx = context.WithoutCancel(ctx)
	}
	for _, k := range zkKeys {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if err := s.storageBackend.Delete(cleanupCtx, k); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("Warning: failed to delete ZK object %s during admin share revocation: %v", k, err)
		}
	}
}

func (s *AdminService) ListUserPublicLinks(_ context.Context, targetUserID uint) (*AdminUserPublicLinks, error) {
	user, err := s.userRepo.FindByID(targetUserID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, ErrUserNotFound
	}

	out := &AdminUserPublicLinks{
		Shares:    []models.ShareListItem{},
		DropBoxes: []AdminUserDropBoxItem{},
	}
	if s.shareRepo != nil {
		shares, err := s.shareRepo.GetByUserID(targetUserID)
		if err != nil {
			return nil, fmt.Errorf("failed to list user shares: %w", err)
		}
		for i := range shares {
			out.Shares = append(out.Shares, shares[i].ToListItem())
		}
	}
	if s.dropBoxRepo != nil {
		boxes, err := s.dropBoxRepo.GetByUserID(targetUserID)
		if err != nil {
			return nil, fmt.Errorf("failed to list user drop-boxes: %w", err)
		}
		for i := range boxes {
			enrichDropBoxPQFields(&boxes[i])
			out.DropBoxes = append(out.DropBoxes, AdminUserDropBoxItem{
				ID:                 boxes[i].ID,
				Token:              boxes[i].Token,
				Title:              boxes[i].Title,
				FolderPath:         boxes[i].FolderPath,
				HasPassword:        boxes[i].HasPassword,
				IsActive:           boxes[i].IsActive,
				IsPQEncrypted:      boxes[i].IsPQEncrypted,
				UploadCount:        boxes[i].UploadCount,
				MaxFiles:           boxes[i].MaxFiles,
				TotalUploadedBytes: boxes[i].TotalUploadedBytes,
				MaxTotalSize:       boxes[i].MaxTotalSize,
				ExpiresAt:          boxes[i].ExpiresAt,
				CreatedAt:          boxes[i].CreatedAt,
			})
		}
	}
	return out, nil
}

func (s *AdminService) RevokeUserShare(ctx context.Context, adminID, targetUserID, shareID uint) error {
	user, err := s.userRepo.FindByID(targetUserID)
	if err != nil {
		return err
	}
	if user == nil {
		return ErrUserNotFound
	}
	if s.shareRepo == nil {
		return errors.New("share repository is not configured")
	}

	zkKey, deleted, err := s.shareRepo.DeleteByIDForUser(shareID, targetUserID)
	if err != nil {
		return fmt.Errorf("failed to revoke user share: %w", err)
	}
	if !deleted {
		return ErrShareNotFound
	}
	if zkKey != "" {
		s.deleteZKKeysBestEffort(ctx, []string{zkKey})
	}

	s.recordAudit(ctx, adminID, "admin.share.revoke", fmt.Sprintf("user:%d:share:%d", targetUserID, shareID), map[string]any{
		"target_user_id":  targetUserID,
		"target_username": user.Username,
		"share_id":        shareID,
		"had_zk_object":   zkKey != "",
	})
	return nil
}

func (s *AdminService) RevokeUserDropBox(ctx context.Context, adminID, targetUserID, dropBoxID uint) error {
	user, err := s.userRepo.FindByID(targetUserID)
	if err != nil {
		return err
	}
	if user == nil {
		return ErrUserNotFound
	}
	if s.dropBoxRepo == nil {
		return errors.New("drop-box repository is not configured")
	}

	deleted, err := s.dropBoxRepo.DeleteByIDForUser(dropBoxID, targetUserID)
	if err != nil {
		return fmt.Errorf("failed to revoke user drop-box: %w", err)
	}
	if !deleted {
		return ErrDropBoxNotFound
	}

	s.recordAudit(ctx, adminID, "admin.dropbox.revoke", fmt.Sprintf("user:%d:dropbox:%d", targetUserID, dropBoxID), map[string]any{
		"target_user_id":  targetUserID,
		"target_username": user.Username,
		"dropbox_id":      dropBoxID,
	})
	return nil
}

func (s *AdminService) RevokeAllUserPublicLinks(ctx context.Context, adminID, targetUserID uint) (int64, int64, error) {
	user, err := s.userRepo.FindByID(targetUserID)
	if err != nil {
		return 0, 0, err
	}
	if user == nil {
		return 0, 0, ErrUserNotFound
	}

	var sharesRevoked, dropBoxesRevoked int64
	if s.shareRepo != nil {
		zkKeys, n, shareErr := s.shareRepo.DeleteAllByUserID(targetUserID)
		if shareErr != nil {
			return 0, 0, fmt.Errorf("failed to revoke user shares: %w", shareErr)
		}
		sharesRevoked = n
		s.deleteZKKeysBestEffort(ctx, zkKeys)
	}
	if s.dropBoxRepo != nil {
		n, boxErr := s.dropBoxRepo.DeleteAllByUserID(targetUserID)
		if boxErr != nil {
			return sharesRevoked, 0, fmt.Errorf("failed to revoke user drop-boxes: %w", boxErr)
		}
		dropBoxesRevoked = n
	}

	s.recordAudit(ctx, adminID, "admin.user.revoke_public_links", fmt.Sprintf("user:%d", targetUserID), map[string]any{
		"target_user_id":     targetUserID,
		"target_username":    user.Username,
		"shares_revoked":     sharesRevoked,
		"drop_boxes_revoked": dropBoxesRevoked,
	})
	return sharesRevoked, dropBoxesRevoked, nil
}

// GrantStepUpUnlock grants a short temporary step-up unlock window (default 15m, max 60m)
// for an active user (e.g. a stale passwordless ForwardAuth account needing to set a local
// password or enroll a passkey without access to interactive SSO step-up).
func (s *AdminService) GrantStepUpUnlock(ctx context.Context, adminID, targetUserID uint, duration time.Duration) (time.Time, error) {
	if s.userRepo == nil {
		return time.Time{}, errors.New("admin service: user repository is not configured")
	}
	if targetUserID == adminID {
		return time.Time{}, ErrCannotUnlockSelf
	}
	if duration <= 0 {
		duration = 15 * time.Minute
	}
	if duration > 60*time.Minute {
		duration = 60 * time.Minute
	}

	user, err := s.userRepo.FindByID(targetUserID)
	if err != nil {
		return time.Time{}, fmt.Errorf("failed to find user: %w", err)
	}
	if user == nil {
		return time.Time{}, ErrUserNotFound
	}
	if !user.IsActive {
		return time.Time{}, ErrAccountDeactivated
	}
	if user.HasLocalPassword {
		return time.Time{}, fmt.Errorf("%w: user already has a local password", ErrInvalidInput)
	}

	unlockUntil := time.Now().UTC().Add(duration)
	if err := s.userRepo.UpdateColumns(targetUserID, map[string]any{
		"step_up_unlock_until": unlockUntil,
	}); err != nil {
		return time.Time{}, fmt.Errorf("failed to grant temporary step-up unlock: %w", err)
	}

	s.recordAudit(ctx, adminID, "admin.grant_step_up_unlock", fmt.Sprintf("user:%d", targetUserID), map[string]any{
		"target_user_id":        targetUserID,
		"target_username":       user.Username,
		"step_up_unlock_until":  unlockUntil.Format(time.RFC3339),
		"duration_minutes":      int(duration.Minutes()),
	})
	return unlockUntil, nil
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
	var activeUnlock *time.Time
	if user.StepUpUnlockUntil != nil && user.StepUpUnlockUntil.After(time.Now().UTC()) {
		t := user.StepUpUnlockUntil.UTC()
		activeUnlock = &t
	}
	return AdminUserInfo{
		ID:                user.ID,
		Username:          user.Username,
		Email:             user.Email,
		Role:              role,
		IsActive:          user.IsActive,
		HasLocalPassword:  user.HasLocalPassword,
		TOTPEnabled:       user.TOTPEnabled,
		StepUpUnlockUntil: activeUnlock,
		StorageLimit:      user.StorageLimit,
		EffectiveLimit:    effectiveLimit,
		UsedBytes:         usage.UsedBytes,
		FileCount:         usage.FileCount,
		CreatedAt:         user.CreatedAt,
	}
}
