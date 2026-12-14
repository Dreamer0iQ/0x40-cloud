package handlers

import (
	"errors"
	"net/http"
	"strings"
	"sync"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	appcrypto "github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/gin-gonic/gin"
)

const AppVersion = "2.12.0"

type SetupInitRequest struct {
	Username            string `json:"username" binding:"required,min=3,max=50"`
	Email               string `json:"email" binding:"required,email"`
	Password            string `json:"password" binding:"required,min=8,max=128"`
	ConfirmPassword     string `json:"confirm_password"`
	DisableRegistration *bool  `json:"disable_registration"`
	DefaultStorageLimit *int64 `json:"default_storage_limit"`
}

type SetupHandler struct {
	userRepo        *repositories.UserRepository
	settingsService *services.SettingsService
	authService     *services.AuthService
	auditService    *services.AuditService
	cfg             *config.Config
	mu              sync.Mutex
}

func NewSetupHandler(
	userRepo *repositories.UserRepository,
	settingsService *services.SettingsService,
	authService *services.AuthService,
	auditService *services.AuditService,
	cfg *config.Config,
) *SetupHandler {
	return &SetupHandler{
		userRepo:        userRepo,
		settingsService: settingsService,
		authService:     authService,
		auditService:    auditService,
		cfg:             cfg,
	}
}

func (h *SetupHandler) isSetupLocked() (bool, error) {
	completed, err := h.userRepo.IsSetupCompleted()
	if err != nil {
		return false, err
	}
	if completed {
		return true, nil
	}
	count, err := h.userRepo.Count()
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

// Status handles GET /api/setup/status and reports whether initial admin onboarding is required.
// Internal driver details (db_driver, storage_backend) are exposed only during pre-setup onboarding
// and omitted once initial setup is locked so unauthenticated probes cannot fingerprint the stack.
func (h *SetupHandler) Status(c *gin.Context) {
	locked, err := h.isSetupLocked()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to check setup status"})
		return
	}

	resp := gin.H{
		"needs_setup": !locked,
		"version":     AppVersion,
	}
	if !locked {
		resp["storage_backend"] = h.storageBackendName()
		resp["db_driver"] = h.dbDriverName()
	}
	c.JSON(http.StatusOK, resp)
}

// Init handles POST /api/setup/init for first-run administrator creation and initial instance configuration.
// Rejects with 409 Conflict once any user exists or setup has ever been completed.
func (h *SetupHandler) Init(c *gin.Context) {
	h.mu.Lock()
	defer h.mu.Unlock()

	// Fast-fail before password hashing so completed instances cannot be DoS'd via Argon2id.
	locked, err := h.isSetupLocked()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to check setup status"})
		return
	}
	if locked {
		c.JSON(http.StatusConflict, gin.H{"error": "initial setup has already been completed"})
		return
	}

	var req SetupInitRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": getValidationError(err)})
		return
	}

	username := strings.TrimSpace(req.Username)
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if len(username) < 3 || len(username) > 50 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Username must be between 3 and 50 characters"})
		return
	}
	if req.ConfirmPassword != "" && req.ConfirmPassword != req.Password {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Passwords do not match"})
		return
	}
	if req.DefaultStorageLimit != nil && *req.DefaultStorageLimit <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "default_storage_limit must be greater than 0"})
		return
	}

	hashedPassword, err := appcrypto.HashPassword(req.Password)
	if err != nil {
		if errors.Is(err, appcrypto.ErrPasswordTooLong) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "password is too long"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to hash password"})
		return
	}

	user := &models.User{
		Username:         username,
		Email:            email,
		Password:         hashedPassword,
		HasLocalPassword: true,
		Role:             models.RoleAdmin,
		IsActive:         true,
		StorageLimit:     0,
	}

	if err := h.userRepo.CreateFirstAdminIfEmpty(user); err != nil {
		if errors.Is(err, repositories.ErrUsersAlreadyExist) {
			c.JSON(http.StatusConflict, gin.H{"error": "initial setup has already been completed"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create initial administrator"})
		return
	}

	disableReg := true
	if req.DisableRegistration != nil {
		disableReg = *req.DisableRegistration
	}
	if h.settingsService != nil {
		settingsReq := &models.UpdateSystemSettingsRequest{
			DisableRegistration: &disableReg,
			DefaultStorageLimit: req.DefaultStorageLimit,
		}
		if _, err := h.settingsService.UpdateSettings(settingsReq); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "admin created but failed to save initial settings"})
			return
		}
	}

	if h.auditService != nil {
		meta := map[string]any{
			"disable_registration": disableReg,
			"db_driver":            h.dbDriverName(),
			"storage_backend":      h.storageBackendName(),
		}
		if req.DefaultStorageLimit != nil {
			meta["default_storage_limit"] = *req.DefaultStorageLimit
		}
		h.auditService.Record(user.ID, user.Username, "setup.init", user.Email, c.ClientIP(), meta)
	}

	authResp, token, err := h.authService.IssueSessionForUser(user, c.Request.UserAgent(), c.ClientIP())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "admin created but failed to issue session"})
		return
	}

	h.setAuthCookie(c, token)
	c.JSON(http.StatusCreated, gin.H{
		"user":           authResp.User,
		"setup_complete": true,
		"message":        "initial setup completed",
	})
}

func (h *SetupHandler) setAuthCookie(c *gin.Context, token string) {
	maxAge := 24 * 60 * 60
	if h.authService != nil {
		if sec := int(h.authService.TokenDuration().Seconds()); sec > 0 {
			maxAge = sec
		}
	}
	cookieSecureMode := "auto"
	if h.cfg != nil && h.cfg.Server.CookieSecure != "" {
		cookieSecureMode = h.cfg.Server.CookieSecure
	} else if h.authService != nil && h.authService.Config != nil {
		cookieSecureMode = h.authService.Config.Server.CookieSecure
	}
	secure := utils.ShouldUseSecureCookie(c, cookieSecureMode)
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(
		"auth_token",
		token,
		maxAge,
		"/",
		"",
		secure,
		true,
	)
}

func (h *SetupHandler) storageBackendName() string {
	if h.cfg != nil && strings.TrimSpace(h.cfg.Storage.Backend) != "" {
		return h.cfg.Storage.Backend
	}
	return "local"
}

func (h *SetupHandler) dbDriverName() string {
	if h.cfg != nil && strings.TrimSpace(h.cfg.Database.Driver) != "" {
		return h.cfg.Database.Driver
	}
	return "postgres"
}
