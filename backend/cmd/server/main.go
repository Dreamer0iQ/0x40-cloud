package main

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/handlers"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/metrics"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/middleware"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/spa"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/webdav"
	"github.com/gin-gonic/gin"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfg := config.Load()
	log.Println("✓ Configuration loaded")

	db, err := config.InitDatabase(cfg)
	if err != nil {
		log.Fatalf("Failed to initialize database: %v", err)
	}

	redisClient, err := config.InitRedis(cfg)
	if err != nil {
		log.Fatalf("Failed to initialize Redis: %v", err)
	}
	if redisClient != nil {
		defer func() {
			if err := redisClient.Close(); err != nil {
				log.Printf("Warning: failed to close Redis client: %v", err)
			}
		}()
	}

	storageCtx, storageCancel := context.WithTimeout(ctx, 15*time.Second)
	storageBackend, err := storage.NewFromConfig(storageCtx, cfg.Storage)
	if err != nil {
		storageCancel()
		log.Fatalf("Failed to initialize storage backend (%s): %v", cfg.Storage.Backend, err)
	}
	if err := storageBackend.HealthCheck(storageCtx); err != nil {
		storageCancel()
		log.Fatalf("Storage backend health check failed (%s): %v", storageBackend.Name(), err)
	}
	storageCancel()
	log.Printf("✓ Storage backend ready (%s)", storageBackend.Name())

	if cfg.Server.Env == "production" {
		gin.SetMode(gin.ReleaseMode)
	}

	r := gin.New()
	r.Use(gin.Logger(), metrics.Middleware(), gin.Recovery())
	r.MaxMultipartMemory = 32 << 20 // 32 MiB before spilling to disk

	// Configure Gin trusted proxies strictly from GIN_TRUSTED_PROXIES (loopback-only by default; SEC-08)
	if err := r.SetTrustedProxies(cfg.Server.TrustedProxies); err != nil {
		log.Fatalf("Failed to configure trusted proxies: %v", err)
	}
	utils.SetTrustedProxyCIDRs(cfg.Server.TrustedProxies)

	r.Use(middleware.SecurityHeadersMiddleware())
	r.Use(middleware.CORSMiddleware(cfg))
	r.Use(middleware.CSRFMiddleware(cfg.CORS.AllowedOrigins))

	// Repositories
	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	tokenRepo := repositories.NewAPITokenRepository(db)
	passkeyRepo := repositories.NewPasskeyRepository(db)
	auditRepo := repositories.NewAuditRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)
	fileRepo := repositories.NewFileRepository(db)
	fileVersionRepo := repositories.NewFileVersionRepository(db)
	encryptionKeyRepo := repositories.NewEncryptionKeyRepository(db)
	starredRepo := repositories.NewStarredFileRepository(db)
	starredFolderRepo := repositories.NewStarredFolderRepository(db)
	sharedFileRepo := repositories.NewSharedFileRepository(db)
	dropBoxRepo := repositories.NewDropBoxRepository(db)

	// Wire database stats into Prometheus /metrics collector
	metrics.SetDBStatsFunc(func() (metrics.DBStats, error) {
		var stats metrics.DBStats
		if err := db.Model(&models.User{}).Count(&stats.UsersTotal).Error; err != nil {
			return stats, err
		}
		filesTotal, storageUsed, err := fileRepo.GetGlobalFileStats()
		if err != nil {
			return stats, err
		}
		stats.FilesTotal = filesTotal
		stats.StorageUsedBytes = storageUsed
		return stats, nil
	})

	// Services
	auditService := services.NewAuditService(auditRepo)
	auditService.SetChainKey(cfg.Storage.EncryptionKeyBytes)
	auditService.SetErrorHook(metrics.IncAuditWriteError)
	auditService.SetDB(db)
	auditService.SetInitializedChecker(func() (bool, error) {
		if completed, err := userRepo.IsSetupCompleted(); err != nil {
			return false, err
		} else if completed {
			return true, nil
		}
		count, err := userRepo.Count()
		return count > 0, err
	})
	settingsService := services.NewSettingsService(settingsRepo, userRepo, cfg)
	authService := services.NewAuthService(userRepo, sessionRepo, settingsService, redisClient, cfg)
	authService.SetAuditRecorder(auditService)
	authService.SetAPITokenRevoker(tokenRepo)

	tokenService, err := services.NewTokenService(tokenRepo, userRepo, cfg.Storage.EncryptionKeyBytes)
	if err != nil {
		log.Fatalf("Failed to initialize API token service: %v", err)
	}
	tokenService.SetAuditRecorder(auditService)

	cryptoService := services.NewCryptoService(
		encryptionKeyRepo,
		settingsRepo,
		userRepo,
		fileRepo,
		fileVersionRepo,
		storageBackend,
	)
	cryptoService.SetAuditRecorder(auditService)
	cryptoService.SetDB(db)
	if redisClient != nil {
		cryptoService.SetRedisClient(redisClient)
	}
	keyRing, rewrapped, err := cryptoService.BootstrapKeyRing(
		ctx,
		cfg.Storage.EncryptionKeyBytes,
		cfg.Storage.PreviousEncryptionKeyBytes,
	)
	if err != nil {
		log.Fatalf("Failed to bootstrap encryption key ring: %v", err)
	}
	activeKEKID, activeKEK := keyRing.Active()
	if rewrapped {
		log.Println("✓ O(1) Master Key rotation completed — all KEK versions & TOTP secrets re-wrapped (you may now remove ENCRYPTION_KEY_PREVIOUS from .env)")
		syncCtx, syncCancel := context.WithTimeout(ctx, 2*time.Minute)
		if syncRes, syncErr := cryptoService.SyncManifest(syncCtx); syncErr != nil && !errors.Is(syncErr, services.ErrPQRecoveryNotConfigured) && !errors.Is(syncErr, services.ErrManifestSyncInProgress) {
			log.Printf("Warning: post-rotation PQ recovery manifest sync failed (new KEK #%d will sync on next cycle or via Admin -> Crypto -> Sync Manifest): %v", activeKEKID, syncErr)
		} else if syncErr == nil {
			log.Printf("✓ Post-rotation PQ recovery manifest synced %s (%d files, %d versions, %d bytes)",
				syncRes.ObjectKey, syncRes.FilesCount, syncRes.VersionsCount, syncRes.Size)
		}
		syncCancel()
	}
	if len(cfg.Storage.PreviousEncryptionKeyBytes) == 32 {
		if err := tokenService.SetPreviousMasterKey(cfg.Storage.PreviousEncryptionKeyBytes); err != nil {
			log.Printf("Warning: failed to register ENCRYPTION_KEY_PREVIOUS PAT fallback pepper: %v", err)
		}
		if err := auditService.SetPreviousMasterKey(cfg.Storage.PreviousEncryptionKeyBytes); err != nil {
			log.Printf("Warning: failed to register ENCRYPTION_KEY_PREVIOUS audit chain fallback key: %v", err)
		}
	}
	auditService.SetFallbackChainKeys(cryptoService.FallbackAuditChainKeys())
	tokenService.SetFallbackPeppers(cryptoService.FallbackPATPeppers())
	authService.SetFallbackBackupPeppers(cryptoService.FallbackBackupPeppers())
	log.Printf("✓ Encryption KeyRing ready (active KEK ID=%d, total versions=%d)", activeKEKID, len(keyRing.IDs()))

	thumbnailService, err := services.NewThumbnailServiceWithKeyRing(storageBackend, keyRing)
	if err != nil {
		clear(activeKEK)
		log.Fatalf("Failed to initialize thumbnail service: %v", err)
	}

	fileService, err := services.NewFileService(
		fileRepo,
		starredRepo,
		starredFolderRepo,
		storageBackend,
		activeKEK,
		settingsService,
		thumbnailService,
	)
	clear(activeKEK)
	if err != nil {
		log.Fatalf("Failed to initialize file service: %v", err)
	}
	fileService.SetKeyRing(keyRing)
	fileService.SetVersionRepository(fileVersionRepo)
	if redisClient != nil {
		fileService.SetRedisClient(redisClient)
	}
	// Decouple request-triggered background work (notifications, async file tasks) from the
	// SIGTERM signal context so draining HTTP requests during srv.Shutdown can still enqueue
	// and complete notifications/tasks cleanly before worker shutdown completes.
	workerCtx, workerCancel := context.WithCancel(context.Background())
	defer workerCancel()

	fileService.SetBaseContext(workerCtx)

	uploadService, err := services.NewUploadService(redisClient, fileService, settingsService, cfg.Storage.TempUploadDir)
	if err != nil {
		log.Fatalf("Failed to initialize upload service: %v", err)
	}
	if redisClient != nil && storageBackend.Name() == "s3" {
		uploadService.SetChunkStorage(storageBackend)
		if err := uploadService.SetChunkEncryptionMasterKey(cfg.Storage.EncryptionKeyBytes); err != nil {
			log.Fatalf("Failed to configure S3 chunk staging encryption key: %v", err)
		}
	}

	notificationService := services.NewNotificationServiceWithContext(workerCtx, settingsService)

	activityService := services.NewActivityService(redisClient, fileRepo)
	shareService := services.NewShareService(sharedFileRepo, fileRepo, fileService, cfg.JWT.Secret)
	shareService.SetUserRepository(userRepo)
	shareService.SetBrandingProvider(settingsService)
	shareService.SetNotifier(notificationService)
	shareService.SetAuditRecorder(auditService)
	shareService.SetDB(db)
	if redisClient != nil {
		shareService.SetRedisClient(redisClient)
	}
	dropBoxService := services.NewDropBoxService(dropBoxRepo, fileService, settingsService, cfg.JWT.Secret)
	dropBoxService.SetUserRepository(userRepo)
	dropBoxService.SetDB(db)
	dropBoxService.SetNotifier(notificationService)
	dropBoxService.SetAuditRecorder(auditService)
	dropBoxService.SetReceiptMasterKey(cfg.Storage.EncryptionKeyBytes)
	if len(cfg.Storage.PreviousEncryptionKeyBytes) == 32 {
		dropBoxService.SetPreviousReceiptMasterKey(cfg.Storage.PreviousEncryptionKeyBytes)
	}
	dropBoxService.AddFallbackReceiptKeys(cryptoService.FallbackDropBoxReceiptKeys())
	dropBoxService.SetAllowLegacyV1ReceiptVerify(cfg.DropBox.AllowLegacyV1Receipts)
	if redisClient != nil {
		dropBoxService.SetRedisClient(redisClient)
	}
	adminService := services.NewAdminService(userRepo, sessionRepo, settingsService, fileService, storageBackend, redisClient)
	adminService.SetShareRepository(sharedFileRepo)
	adminService.SetDropBoxRepository(dropBoxRepo)
	adminService.SetAuditRecorder(auditService)
	janitorService := services.NewJanitorService(
		storageBackend,
		fileRepo,
		fileVersionRepo,
		sessionRepo,
		tokenRepo,
		settingsService.GetTrashRetentionDays,
		24*time.Hour,
	)
	janitorService.SetTempUploadDir(cfg.Storage.TempUploadDir)
	janitorService.SetShareStore(sharedFileRepo)
	janitorService.SetAuditRecorder(auditService)
	if redisClient != nil {
		janitorService.SetRedisClient(redisClient)
	}
	if swept, bytes := janitorService.SweepOrphanedMultipartSpills(0); swept > 0 {
		log.Printf("✓ Startup swept %d orphaned temp upload spill files (%d bytes)", swept, bytes)
	}

	passkeyService := services.NewPasskeyService(
		passkeyRepo,
		userRepo,
		authService,
		redisClient,
		services.PasskeyConfig{
			RPDisplayName:  cfg.WebAuthn.RPDisplayName,
			RPID:           cfg.WebAuthn.RPID,
			RPOrigins:      cfg.WebAuthn.RPOrigins,
			AllowedOrigins: cfg.CORS.AllowedOrigins,
			DummyIDSecret:  cfg.Storage.EncryptionKeyBytes,
		},
	)
	passkeyService.SetAuditRecorder(auditService)
	passkeyService.SetStepUpMarker(authService.MarkSessionStepUpVerified)

	oidcService := services.NewOIDCService(
		userRepo,
		authService,
		redisClient,
		cfg.JWT.Secret,
		services.OIDCConfig{
			DisplayName:       cfg.OIDC.DisplayName,
			IssuerURL:         cfg.OIDC.IssuerURL,
			ClientID:          cfg.OIDC.ClientID,
			ClientSecret:      cfg.OIDC.ClientSecret,
			RedirectURL:       cfg.OIDC.RedirectURL,
			AutoRegister:      cfg.OIDC.AutoRegister,
			AutoLinkByEmail:   cfg.OIDC.AutoLinkByEmail,
			AllowInsecureHTTP: cfg.Server.Env == "development",
		},
		services.ForwardAuthConfig{
			Header:       cfg.ForwardAuth.Header,
			EmailHeader:  cfg.ForwardAuth.EmailHeader,
			TrustedCIDRs: cfg.ForwardAuth.TrustedCIDRs,
			AutoRegister: cfg.ForwardAuth.AutoRegister,
		},
	)
	oidcService.SetPasskeyChecker(func(userID uint) (bool, error) {
		creds, err := passkeyRepo.ListByUserID(userID)
		return len(creds) > 0, err
	})
	oidcService.SetAuditRecorder(auditService)

	// Handlers
	healthHandler := handlers.NewHealthHandler(db, redisClient, storageBackend, cfg)
	setupHandler := handlers.NewSetupHandler(userRepo, settingsService, authService, auditService, cfg)
	auditHandler := handlers.NewAuditHandler(auditService)
	authHandler := handlers.NewAuthHandler(authService)
	passkeyHandler := handlers.NewPasskeyHandler(passkeyService, cfg.Server.CookieSecure, authService.TokenDuration())
	passkeyHandler.SetStepUpVerifier(authService.VerifyStepUpSessionContext)
	passkeyHandler.SetEnrollmentStepUpVerifier(authService.VerifyFactorEnrollmentStepUpSessionContext)
	oidcHandler := handlers.NewOIDCHandler(
		oidcService,
		passkeyService.IsEnabled(),
		authService.IsRegistrationDisabled,
		cfg.Server.CookieSecure,
		authService.TokenDuration(),
	)
	oidcHandler.SetAllowedOrigins(cfg.CORS.AllowedOrigins)
	tokenHandler := handlers.NewTokenHandler(tokenService)
	tokenHandler.SetStepUpVerifier(authService.VerifyStepUpSessionContext)
	adminHandler := handlers.NewAdminHandler(adminService)
	adminHandler.SetNotificationService(notificationService)
	adminHandler.SetStepUpVerifier(authService.VerifyStepUpSessionContext)
	cryptoAdminHandler := handlers.NewCryptoAdminHandler(cryptoService, janitorService)
	cryptoAdminHandler.SetStepUpVerifier(authService.VerifyStepUpSessionContext)
	fileHandler := handlers.NewFileHandler(fileService, activityService)
	uploadHandler := handlers.NewUploadHandler(uploadService)
	shareHandler := handlers.NewShareHandler(shareService, cfg.Server.CookieSecure)
	dropBoxHandler := handlers.NewDropBoxHandler(dropBoxService, cfg.Server.CookieSecure)

	// Embedded WebDAV Gateway (/dav & /dav/*path) — PAT-only Basic Auth
	davHandler := webdav.NewHandler(
		fileService,
		func(ctx context.Context, username, password string) (uint, bool, error) {
			claims, err := tokenService.AuthenticateBasic(ctx, username, password)
			if err != nil {
				return 0, false, err
			}
			if !claims.HasScope(models.ScopeDAVRead) {
				return 0, false, services.ErrAccessDenied
			}
			return claims.UserID, claims.HasScope(models.ScopeDAVWrite), nil
		},
		settingsService,
		redisClient,
		filepath.Join(cfg.Storage.TempUploadDir, "webdav"),
	)
	davHandler.RegisterRoutes(r)

	// Rate limiters (automatically fall back to in-memory when Redis is disabled)
	authLimiter := middleware.RateLimitMiddleware(redisClient, "auth", 15, time.Minute)
	shareUnlockLimiter := middleware.RateLimitMiddleware(redisClient, "share_unlock", 8, time.Minute)
	publicShareLimiter := middleware.RateLimitMiddleware(redisClient, "public_share", 60, time.Minute)
	apiLimiter := middleware.RateLimitMiddleware(redisClient, "api", 300, time.Minute)
	uploadChunkLimiter := middleware.RateLimitMiddleware(redisClient, "upload_chunks", 2000, time.Minute)

	// Scope & session guards
	sessionOnly := middleware.SessionOnlyMiddleware()
	filesRead := middleware.RequireScope(models.ScopeFilesRead)
	filesWrite := middleware.RequireScope(models.ScopeFilesWrite)
	sharesWrite := middleware.RequireScope(models.ScopeSharesWrite)

	// Operational probes & Prometheus metrics
	r.GET("/health", healthHandler.Health)
	r.HEAD("/health", healthHandler.Health)
	r.GET("/readyz", healthHandler.Readyz)
	r.HEAD("/readyz", healthHandler.Readyz)
	r.GET("/metrics", metrics.Handler(cfg.Server.MetricsToken))

	api := r.Group("/api")
	// SEC-35: Cap non-upload API request bodies (all 27 JSON endpoints) to 1 MiB.
	// File upload, chunked upload, ZK share upload, Drop-Box upload, and text editor routes enforce their own dedicated limits.
	api.Use(func(c *gin.Context) {
		p := c.Request.URL.Path
		isDedicatedUpload := p == "/api/files/upload" ||
			p == "/api/shares/zk" ||
			(strings.HasPrefix(p, "/api/files/uploads/") && strings.Contains(p, "/chunks/")) ||
			(strings.HasPrefix(p, "/api/public/drop/") && strings.HasSuffix(p, "/upload")) ||
			(strings.HasPrefix(p, "/api/files/") && strings.HasSuffix(p, "/content"))
		if !isDedicatedUpload && c.Request.Body != nil {
			c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1<<20)
		}
		c.Next()
	})
	{
		// First-Run Setup Wizard (locks automatically with 409 once admin exists)
		setup := api.Group("/setup")
		{
			setup.GET("/status", setupHandler.Status)
			setup.POST("/init", authLimiter, setupHandler.Init)
		}

		// Public Auth endpoints (Password, 2FA, OIDC/SSO, ForwardAuth, Passkeys)
		auth := api.Group("/auth")
		{
			auth.POST("/register", authLimiter, authHandler.Register)
			auth.POST("/login", authLimiter, authHandler.Login)
			auth.POST("/login/2fa", authLimiter, authHandler.Login2FA)
			auth.POST("/logout", authLimiter, authHandler.Logout)
			auth.GET("/registration-status", authHandler.GetRegistrationStatus)
			auth.GET("/providers", oidcHandler.GetProviders)
			auth.GET("/oidc/login", authLimiter, oidcHandler.BeginOIDCLogin)
			auth.GET("/oidc/callback", authLimiter, oidcHandler.OIDCCallback)
			auth.POST("/forward-login", authLimiter, oidcHandler.ForwardAuthLogin)
			auth.POST("/passkeys/login/begin", authLimiter, passkeyHandler.BeginLogin)
			auth.POST("/passkeys/login/finish", authLimiter, passkeyHandler.FinishLogin)
		}

		// Public Share, Branding & Drop-Box endpoints
		public := api.Group("/public")
		{
			public.GET("/branding", publicShareLimiter, adminHandler.GetPublicBranding)

			public.GET("/share/:token", publicShareLimiter, shareHandler.GetSharedFile)
			public.POST("/share/:token/unlock", shareUnlockLimiter, shareHandler.UnlockShare)
			public.GET("/share/:token/preview", publicShareLimiter, shareHandler.PreviewSharedFile)
			public.GET("/share/:token/download", publicShareLimiter, shareHandler.DownloadSharedFile)
			public.GET("/share/:token/thumbnail/:file_id", publicShareLimiter, shareHandler.ThumbnailSharedFile)

			public.GET("/drop/:token", publicShareLimiter, dropBoxHandler.GetPublicDropBox)
			public.POST("/drop/:token/unlock", shareUnlockLimiter, dropBoxHandler.UnlockDropBox)
			public.POST("/drop/:token/init", publicShareLimiter, dropBoxHandler.InitDropBoxUpload)
			public.POST("/drop/:token/upload", publicShareLimiter, dropBoxHandler.UploadToDropBox)
		}

		// High-throughput chunked upload transfer endpoints: exempt from the 300/min general API
		// bucket and governed by a dedicated 2000 req/min per-IP limiter for multi-GB transfers.
		uploadTransfers := api.Group("")
		uploadTransfers.Use(uploadChunkLimiter, middleware.AuthMiddleware(authService, tokenService))
		{
			uploadTransfers.PUT("/files/uploads/:upload_id/chunks/:index", filesWrite, uploadHandler.UploadChunk)
			uploadTransfers.GET("/files/uploads/:upload_id/status", filesWrite, uploadHandler.GetUploadStatus)
		}

		// Protected endpoints (authenticated via session cookie/JWT or Scoped PAT)
		protected := api.Group("")
		protected.Use(apiLimiter, middleware.AuthMiddleware(authService, tokenService))
		{
			// Profile (accessible to both sessions and PATs for `0x40 whoami`)
			protected.GET("/auth/me", authHandler.GetMe)

			// Security-sensitive account controls (session-only — PATs strictly forbidden)
			protected.POST("/auth/change-password", authLimiter, sessionOnly, authHandler.ChangePassword)
			protected.GET("/auth/sessions", sessionOnly, authHandler.ListSessions)
			protected.DELETE("/auth/sessions/:id", sessionOnly, authHandler.RevokeSession)
			protected.DELETE("/auth/sessions", sessionOnly, authHandler.RevokeOtherSessions)
			protected.POST("/auth/2fa/setup", authLimiter, sessionOnly, authHandler.Setup2FA)
			protected.POST("/auth/2fa/verify", authLimiter, sessionOnly, authHandler.Verify2FA)
			protected.POST("/auth/2fa/disable", authLimiter, sessionOnly, authHandler.Disable2FA)

			// Passkeys / WebAuthn management (session-only)
			protected.POST("/auth/passkeys/register/begin", authLimiter, sessionOnly, passkeyHandler.BeginRegistration)
			protected.POST("/auth/passkeys/register/finish", sessionOnly, passkeyHandler.FinishRegistration)
			protected.POST("/auth/passkeys/step-up/begin", authLimiter, sessionOnly, passkeyHandler.BeginStepUp)
			protected.POST("/auth/passkeys/step-up/finish", authLimiter, sessionOnly, passkeyHandler.FinishStepUp)
			protected.GET("/auth/passkeys", sessionOnly, passkeyHandler.ListPasskeys)
			protected.DELETE("/auth/passkeys/:id", authLimiter, sessionOnly, passkeyHandler.DeletePasskey)
			protected.POST("/auth/passkeys/:id/revoke", authLimiter, sessionOnly, passkeyHandler.DeletePasskey)

			// User's own security audit log (session-only)
			protected.GET("/auth/audit", sessionOnly, auditHandler.ListUserAudit)

			// Scoped Personal Access Tokens (session-only)
			protected.POST("/auth/tokens", authLimiter, sessionOnly, tokenHandler.CreateToken)
			protected.GET("/auth/tokens", sessionOnly, tokenHandler.ListTokens)
			protected.DELETE("/auth/tokens/:id", sessionOnly, tokenHandler.RevokeToken)

			// Share management & Drop-Boxes: creating file/folder shares requires files:read + shares:write;
			// creating ZK shares or creating/toggling Drop-Boxes requires files:write + shares:write so a
			// shares:write-only PAT cannot read or write user files.
			registerShareAndDropBoxRoutes(protected, filesRead, filesWrite, sharesWrite, shareDropBoxHandlers{
				CreateShare:       shareHandler.CreateShare,
				CreateFolderShare: shareHandler.CreateFolderShare,
				CreateZKShare:     shareHandler.CreateZKShare,
				ListShares:        shareHandler.ListShares,
				RevokeShare:       shareHandler.RevokeShare,
				CreateDropBox:     dropBoxHandler.CreateDropBox,
				ListDropBoxes:     dropBoxHandler.ListDropBoxes,
				ToggleDropBox:     dropBoxHandler.ToggleDropBox,
				DeleteDropBox:     dropBoxHandler.DeleteDropBox,
			})

			// Chunked Resumable Upload lifecycle (must precede /files/:id)
			protected.POST("/files/uploads/init", filesWrite, uploadHandler.InitUpload)
			protected.POST("/files/uploads/:upload_id/complete", filesWrite, uploadHandler.CompleteUpload)
			protected.DELETE("/files/uploads/:upload_id", filesWrite, uploadHandler.CancelUpload)

			// File & Folder routes (static routes before :id)
			protected.POST("/files/upload", filesWrite, fileHandler.Upload)
			protected.GET("/files/storage", filesRead, fileHandler.GetStorageStats)
			protected.GET("/files", filesRead, fileHandler.GetUserFiles)
			protected.GET("/files/by-path", filesRead, fileHandler.GetFilesByPath)
			protected.GET("/files/recent", filesRead, fileHandler.GetRecentFiles)
			protected.GET("/files/suggested", filesRead, fileHandler.GetSuggestedFiles)
			protected.GET("/files/images", filesRead, fileHandler.GetImages)
			protected.GET("/files/media", filesRead, fileHandler.GetMediaTimeline)
			protected.GET("/files/starred", filesRead, fileHandler.GetStarredFiles)
			protected.GET("/files/search", filesRead, fileHandler.SearchFiles)
			protected.GET("/files/duplicates", filesRead, fileHandler.GetDuplicates)
			protected.GET("/files/trash", filesRead, fileHandler.GetDeletedFiles)
			protected.DELETE("/files/trash", filesWrite, fileHandler.EmptyTrash)
			protected.GET("/files/download-folder", filesRead, fileHandler.DownloadFolder)
			protected.POST("/files/folder", filesWrite, fileHandler.CreateFolder)
			protected.PATCH("/files/folder/rename", filesWrite, fileHandler.RenameFolder)
			protected.DELETE("/files/folder", filesWrite, fileHandler.DeleteFolder)
			protected.POST("/files/folder/star", filesWrite, fileHandler.ToggleStarredFolder)
			protected.POST("/files/copy", filesWrite, fileHandler.CopyFiles)
			protected.POST("/files/batch", filesWrite, fileHandler.BatchAction)
			protected.POST("/files/batch/download", filesRead, fileHandler.BatchDownload)

			// Per-file routes
			protected.POST("/files/:id/star", filesWrite, fileHandler.ToggleStarred)
			protected.GET("/files/:id/download", filesRead, fileHandler.DownloadFile)
			protected.PUT("/files/:id/content", filesWrite, fileHandler.UpdateFileContent)
			protected.GET("/files/:id/thumbnail", filesRead, fileHandler.GetThumbnail)
			protected.PATCH("/files/:id/rename", filesWrite, fileHandler.RenameFile)
			protected.PATCH("/files/:id/move", filesWrite, fileHandler.MoveFile)
			protected.DELETE("/files/:id", filesWrite, fileHandler.DeleteFile)
			protected.POST("/files/:id/restore", filesWrite, fileHandler.RestoreFile)
			protected.DELETE("/files/:id/permanent", filesWrite, fileHandler.DeleteFilePermanently)

			// CoW File Version History routes
			protected.GET("/files/:id/versions", filesRead, fileHandler.ListVersions)
			protected.GET("/files/:id/versions/:version_id/download", filesRead, fileHandler.DownloadVersion)
			protected.POST("/files/:id/versions/:version_id/restore", filesWrite, fileHandler.RestoreVersion)
			protected.DELETE("/files/:id/versions/:version_id", filesWrite, fileHandler.DeleteVersion)

			// Admin routes (session-only + admin role; control-plane mutations also enforce authLimiter + step-up)
			admin := protected.Group("/admin")
			admin.Use(sessionOnly, middleware.AdminMiddleware())
			{
				admin.GET("/stats", adminHandler.GetStats)
				admin.GET("/users", adminHandler.ListUsers)
				admin.PATCH("/users/:id", authLimiter, adminHandler.UpdateUser)
				admin.DELETE("/users/:id", authLimiter, adminHandler.DeleteUser)
				admin.POST("/users/:id/delete", authLimiter, adminHandler.DeleteUser)
				admin.GET("/users/:id/public-links", adminHandler.ListUserPublicLinks)
				admin.POST("/users/:id/shares/:shareId/revoke", authLimiter, adminHandler.RevokeUserShare)
				admin.POST("/users/:id/dropboxes/:dropBoxId/revoke", authLimiter, adminHandler.RevokeUserDropBox)
				admin.POST("/users/:id/public-links/revoke-all", authLimiter, adminHandler.RevokeAllUserPublicLinks)
				admin.POST("/users/:id/grant-step-up", authLimiter, adminHandler.GrantStepUpUnlock)
				admin.GET("/settings", adminHandler.GetSettings)
				admin.PATCH("/settings", authLimiter, adminHandler.UpdateSettings)
				admin.POST("/notifications/test", authLimiter, adminHandler.SendTestNotification)

				// Tamper-evident hash-chained Audit Log
				admin.GET("/audit", auditHandler.ListAdminAudit)
				admin.GET("/audit/verify", auditHandler.VerifyAuditChain)

				// Cryptography, O(1) KEK rotation, PQ Disaster Recovery & Storage Janitor
				admin.GET("/crypto/status", cryptoAdminHandler.GetCryptoStatus)
				admin.POST("/crypto/rotate-kek", authLimiter, cryptoAdminHandler.RotateKEK)
				admin.PUT("/crypto/pq-recovery/public-key", authLimiter, cryptoAdminHandler.SetPQRecoveryPublicKey)
				admin.POST("/crypto/manifest/sync", authLimiter, cryptoAdminHandler.SyncManifest)
				admin.POST("/maintenance/janitor", authLimiter, cryptoAdminHandler.RunJanitor)
			}
		}
	}

	// Dynamic OpenGraph metadata for public /share/:token and /drop/:token links (never leaks locked shares)
	spa.SetAllowedOrigins(cfg.CORS.AllowedOrigins)
	spa.SetOGResolver(func(reqPath string) (string, string, bool) {
		switch {
		case strings.HasPrefix(reqPath, "/share/"):
			token := strings.Trim(strings.TrimPrefix(reqPath, "/share/"), "/")
			if token != "" && !strings.Contains(token, "/") {
				return shareService.ResolveOGMetadata(token)
			}
		case strings.HasPrefix(reqPath, "/drop/"):
			token := strings.Trim(strings.TrimPrefix(reqPath, "/drop/"), "/")
			if token != "" && !strings.Contains(token, "/") {
				return dropBoxService.ResolveOGMetadata(token)
			}
		}
		return "", "", false
	})

	// Single-container All-in-One embedded/directory SPA serving (mounted last).
	// In multi-container deployments (no embedded/directory SPA), mount lightweight
	// rate-limited OpenGraph crawler fallback routes for /share/:token and /drop/:token (SEC-46).
	if !spa.RegisterRoutes(r, cfg.Server.SPADir) {
		spa.RegisterOGCrawlerFallback(r, publicShareLimiter)
	}

	var bgWG sync.WaitGroup

	// Periodic cleanup of expired sessions and expired API tokens
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		ticker := time.NewTicker(1 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if deleted, err := sessionRepo.DeleteExpiredContext(ctx); err != nil && !errors.Is(err, context.Canceled) {
					log.Printf("Warning: expired session cleanup failed: %v", err)
				} else if deleted > 0 {
					log.Printf("Cleaned up %d expired sessions", deleted)
				}
				if deleted, err := tokenRepo.DeleteExpiredContext(ctx); err != nil && !errors.Is(err, context.Canceled) {
					log.Printf("Warning: expired API token cleanup failed: %v", err)
				} else if deleted > 0 {
					log.Printf("Cleaned up %d expired API tokens", deleted)
				}
			}
		}
	}()

	// Periodic storage janitor (trash auto-purge + orphan GC + stale upload sweep) & PQ recovery manifest sync
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		ticker := time.NewTicker(6 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				bgCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
				if report, err := janitorService.Run(bgCtx, false); err != nil && !errors.Is(err, services.ErrJanitorAlreadyRunning) {
					log.Printf("Warning: background janitor failed: %v", err)
				} else if err == nil && (report.TrashedPurged > 0 || report.OrphansDeleted > 0 || report.StaleUploadsDeleted > 0) {
					log.Printf("Janitor completed: purged %d trashed files, deleted %d orphaned objects, swept %d stale upload sessions (%d bytes reclaimed)",
						report.TrashedPurged, report.OrphansDeleted, report.StaleUploadsDeleted, report.BytesReclaimed)
				}
				if syncRes, err := cryptoService.SyncManifest(bgCtx); err != nil && !errors.Is(err, services.ErrPQRecoveryNotConfigured) && !errors.Is(err, services.ErrManifestSyncInProgress) {
					log.Printf("Warning: background PQ manifest sync failed: %v", err)
				} else if err == nil {
					log.Printf("✓ Synced PQ recovery manifest %s (%d files, %d versions, %d bytes)",
						syncRes.ObjectKey, syncRes.FilesCount, syncRes.VersionsCount, syncRes.Size)
				}
				cancel()
			}
		}
	}()

	// Decouple HTTP request contexts from the SIGTERM signal context so in-flight requests
	// genuinely drain during srv.Shutdown before cancellation fires.
	httpReqCtx, httpReqCancel := context.WithCancel(context.Background())
	defer httpReqCancel()

	srv := &http.Server{
		Addr:              ":" + cfg.Server.Port,
		Handler:           r,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
		BaseContext: func(net.Listener) context.Context {
			return httpReqCtx
		},
	}

	go func() {
		cacheMode := "memory"
		if redisClient != nil {
			cacheMode = "redis"
		}
		log.Printf("🚀 0x40 Cloud v%s starting on :%s (env=%s, db=%s, cache=%s, storage=%s, webdav=/dav/, active_kek=%d)",
			handlers.AppVersion, cfg.Server.Port, cfg.Server.Env, cfg.Database.Driver, cacheMode, storageBackend.Name(), activeKEKID)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("Server failed: %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("Shutting down server gracefully...")
	httpShutdownCtx, httpShutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	if err := srv.Shutdown(httpShutdownCtx); err != nil {
		log.Printf("Forced server shutdown: %v", err)
		if closeErr := srv.Close(); closeErr != nil {
			log.Printf("Warning: forced server close failed: %v", closeErr)
		}
	}
	httpShutdownCancel()
	httpReqCancel()

	workerShutdownCtx, workerShutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer workerShutdownCancel()
	var drainWG sync.WaitGroup
	drain := func(name string, fn func(context.Context) error) {
		drainWG.Add(1)
		go func() {
			defer drainWG.Done()
			if err := fn(workerShutdownCtx); err != nil {
				log.Printf("Warning: %s did not finish before shutdown timeout: %v", name, err)
			}
		}()
	}
	drain("background thumbnail tasks", thumbnailService.Close)
	drain("background file tasks", fileService.WaitBackgroundTasks)
	drain("background activity worker", activityService.Close)
	drain("notification worker", notificationService.DrainAndCloseWithContext)
	drain("background maintenance workers", func(dCtx context.Context) error {
		bgDone := make(chan struct{})
		go func() {
			bgWG.Wait()
			close(bgDone)
		}()
		select {
		case <-bgDone:
			return nil
		case <-dCtx.Done():
			return dCtx.Err()
		}
	})
	drainWG.Wait()
	workerCancel()
	if closer, ok := storageBackend.(io.Closer); ok {
		if closeErr := closer.Close(); closeErr != nil {
			log.Printf("Warning: failed to close storage backend cleanly: %v", closeErr)
		}
	}
	if sqlDB, err := db.DB(); err == nil && sqlDB != nil {
		if closeErr := sqlDB.Close(); closeErr != nil {
			log.Printf("Warning: failed to close database cleanly: %v", closeErr)
		}
	}
	log.Println("✓ Server stopped")
}

type shareDropBoxHandlers struct {
	CreateShare       gin.HandlerFunc
	CreateFolderShare gin.HandlerFunc
	CreateZKShare     gin.HandlerFunc
	ListShares        gin.HandlerFunc
	RevokeShare       gin.HandlerFunc
	CreateDropBox     gin.HandlerFunc
	ListDropBoxes     gin.HandlerFunc
	ToggleDropBox     gin.HandlerFunc
	DeleteDropBox     gin.HandlerFunc
}

// registerShareAndDropBoxRoutes mounts share and Drop-Box routes with least-privilege PAT scope
// enforcement: sharing or listing file/folder shares (which returns live public bearer tokens)
// requires files:read + shares:write; creating ZK shares or creating/listing/toggling Drop-Boxes
// (which expose write-capable public upload tokens) requires files:write + shares:write; revoking
// known share/Drop-Box tokens requires shares:write.
func registerShareAndDropBoxRoutes(
	protected *gin.RouterGroup,
	filesRead, filesWrite, sharesWrite gin.HandlerFunc,
	h shareDropBoxHandlers,
) {
	// Share management (including Zero-Knowledge #key= shares)
	protected.POST("/files/:id/share", filesRead, sharesWrite, h.CreateShare)
	protected.POST("/files/folder/share", filesRead, sharesWrite, h.CreateFolderShare)
	protected.POST("/shares/zk", filesWrite, sharesWrite, h.CreateZKShare)
	protected.GET("/shares", filesRead, sharesWrite, h.ListShares)
	protected.DELETE("/shares/:token", sharesWrite, h.RevokeShare)

	// Encrypted Write-Only Drop-Boxes
	protected.POST("/dropboxes", filesWrite, sharesWrite, h.CreateDropBox)
	protected.GET("/dropboxes", filesWrite, sharesWrite, h.ListDropBoxes)
	protected.PATCH("/dropboxes/:token/toggle", filesWrite, sharesWrite, h.ToggleDropBox)
	protected.DELETE("/dropboxes/:token", sharesWrite, h.DeleteDropBox)
}
