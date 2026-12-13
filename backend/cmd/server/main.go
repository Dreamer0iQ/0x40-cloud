package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/handlers"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/middleware"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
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
	defer func() {
		if err := redisClient.Close(); err != nil {
			log.Printf("Warning: failed to close Redis client: %v", err)
		}
	}()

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
	r.Use(gin.Logger(), gin.Recovery())
	r.MaxMultipartMemory = 32 << 20 // 32 MiB before spilling to disk

	// Trust RFC1918 / loopback reverse proxies (e.g. Caddy in Docker network)
	if err := r.SetTrustedProxies([]string{
		"127.0.0.1/8",
		"::1/128",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
	}); err != nil {
		log.Printf("Warning: failed to set trusted proxies: %v", err)
	}

	r.Use(middleware.SecurityHeadersMiddleware())
	r.Use(middleware.CORSMiddleware(cfg))
	r.Use(middleware.CSRFMiddleware(cfg.CORS.AllowedOrigins))

	// Repositories
	userRepo := repositories.NewUserRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)
	fileRepo := repositories.NewFileRepository(db)
	starredRepo := repositories.NewStarredFileRepository(db)
	starredFolderRepo := repositories.NewStarredFolderRepository(db)
	sharedFileRepo := repositories.NewSharedFileRepository(db)
	dropBoxRepo := repositories.NewDropBoxRepository(db)

	// Services
	settingsService := services.NewSettingsService(settingsRepo, userRepo, cfg)
	authService := services.NewAuthService(userRepo, sessionRepo, settingsService, redisClient, cfg)

	fileKEK, err := crypto.DeriveSubkey(cfg.Storage.EncryptionKeyBytes, crypto.PurposeFileKEK)
	if err != nil {
		log.Fatalf("Failed to derive file encryption subkey: %v", err)
	}
	defer clear(fileKEK)

	thumbnailService, err := services.NewThumbnailService(storageBackend, fileKEK)
	if err != nil {
		log.Fatalf("Failed to initialize thumbnail service: %v", err)
	}

	fileService, err := services.NewFileService(
		fileRepo,
		starredRepo,
		starredFolderRepo,
		storageBackend,
		fileKEK,
		settingsService,
		thumbnailService,
	)
	if err != nil {
		log.Fatalf("Failed to initialize file service: %v", err)
	}

	uploadService, err := services.NewUploadService(redisClient, fileService, settingsService, cfg.Storage.TempUploadDir)
	if err != nil {
		log.Fatalf("Failed to initialize upload service: %v", err)
	}

	activityService := services.NewActivityService(redisClient, fileRepo)
	shareService := services.NewShareService(sharedFileRepo, fileRepo, fileService, cfg.JWT.Secret)
	dropBoxService := services.NewDropBoxService(dropBoxRepo, fileService, settingsService, cfg.JWT.Secret)
	adminService := services.NewAdminService(userRepo, sessionRepo, settingsService, fileService, storageBackend, redisClient)

	// Handlers
	authHandler := handlers.NewAuthHandler(authService)
	adminHandler := handlers.NewAdminHandler(adminService)
	fileHandler := handlers.NewFileHandler(fileService, activityService)
	uploadHandler := handlers.NewUploadHandler(uploadService)
	shareHandler := handlers.NewShareHandler(shareService, cfg.Server.CookieSecure)
	dropBoxHandler := handlers.NewDropBoxHandler(dropBoxService, cfg.Server.CookieSecure)

	// Rate limiters
	authLimiter := middleware.RateLimitMiddleware(redisClient, "auth", 15, time.Minute)
	shareUnlockLimiter := middleware.RateLimitMiddleware(redisClient, "share_unlock", 8, time.Minute)
	publicShareLimiter := middleware.RateLimitMiddleware(redisClient, "public_share", 60, time.Minute)
	apiLimiter := middleware.RateLimitMiddleware(redisClient, "api", 300, time.Minute)

	healthHandler := func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"status":          "ok",
			"version":         "2.1.0",
			"storage_backend": storageBackend.Name(),
			"pqc_ready":       true,
			"message":         "0x40 cloud API is running",
		})
	}
	r.GET("/health", healthHandler)
	r.HEAD("/health", healthHandler)

	api := r.Group("/api")
	{
		// Public Auth endpoints
		auth := api.Group("/auth")
		{
			auth.POST("/register", authLimiter, authHandler.Register)
			auth.POST("/login", authLimiter, authHandler.Login)
			auth.POST("/login/2fa", authLimiter, authHandler.Login2FA)
			auth.POST("/logout", authHandler.Logout)
			auth.GET("/registration-status", authHandler.GetRegistrationStatus)
		}

		// Public Share & Drop-Box endpoints
		public := api.Group("/public")
		{
			public.GET("/share/:token", publicShareLimiter, shareHandler.GetSharedFile)
			public.POST("/share/:token/unlock", shareUnlockLimiter, shareHandler.UnlockShare)
			public.GET("/share/:token/preview", publicShareLimiter, shareHandler.PreviewSharedFile)
			public.GET("/share/:token/download", publicShareLimiter, shareHandler.DownloadSharedFile)

			public.GET("/drop/:token", publicShareLimiter, dropBoxHandler.GetPublicDropBox)
			public.POST("/drop/:token/unlock", shareUnlockLimiter, dropBoxHandler.UnlockDropBox)
			public.POST("/drop/:token/upload", publicShareLimiter, dropBoxHandler.UploadToDropBox)
		}

		// Protected endpoints (authenticated users)
		protected := api.Group("")
		protected.Use(apiLimiter, middleware.AuthMiddleware(authService))
		{
			// Account, Sessions & 2FA
			protected.GET("/auth/me", authHandler.GetMe)
			protected.POST("/auth/change-password", authHandler.ChangePassword)
			protected.GET("/auth/sessions", authHandler.ListSessions)
			protected.DELETE("/auth/sessions/:id", authHandler.RevokeSession)
			protected.DELETE("/auth/sessions", authHandler.RevokeOtherSessions)
			protected.POST("/auth/2fa/setup", authHandler.Setup2FA)
			protected.POST("/auth/2fa/verify", authHandler.Verify2FA)
			protected.POST("/auth/2fa/disable", authHandler.Disable2FA)

			// Share management
			protected.POST("/files/:id/share", shareHandler.CreateShare)
			protected.POST("/files/folder/share", shareHandler.CreateFolderShare)
			protected.GET("/shares", shareHandler.ListShares)
			protected.DELETE("/shares/:token", shareHandler.RevokeShare)

			// Encrypted Write-Only Drop-Boxes
			protected.POST("/dropboxes", dropBoxHandler.CreateDropBox)
			protected.GET("/dropboxes", dropBoxHandler.ListDropBoxes)
			protected.PATCH("/dropboxes/:token/toggle", dropBoxHandler.ToggleDropBox)
			protected.DELETE("/dropboxes/:token", dropBoxHandler.DeleteDropBox)

			// Chunked Resumable Uploads (must precede /files/:id)
			protected.POST("/files/uploads/init", uploadHandler.InitUpload)
			protected.PUT("/files/uploads/:upload_id/chunks/:index", uploadHandler.UploadChunk)
			protected.GET("/files/uploads/:upload_id/status", uploadHandler.GetUploadStatus)
			protected.POST("/files/uploads/:upload_id/complete", uploadHandler.CompleteUpload)
			protected.DELETE("/files/uploads/:upload_id", uploadHandler.CancelUpload)

			// File & Folder routes (static routes before :id)
			protected.POST("/files/upload", fileHandler.Upload)
			protected.GET("/files/storage", fileHandler.GetStorageStats)
			protected.GET("/files", fileHandler.GetUserFiles)
			protected.GET("/files/by-path", fileHandler.GetFilesByPath)
			protected.GET("/files/recent", fileHandler.GetRecentFiles)
			protected.GET("/files/suggested", fileHandler.GetSuggestedFiles)
			protected.GET("/files/images", fileHandler.GetImages)
			protected.GET("/files/starred", fileHandler.GetStarredFiles)
			protected.GET("/files/search", fileHandler.SearchFiles)
			protected.GET("/files/trash", fileHandler.GetDeletedFiles)
			protected.DELETE("/files/trash", fileHandler.EmptyTrash)
			protected.GET("/files/download-folder", fileHandler.DownloadFolder)
			protected.POST("/files/folder", fileHandler.CreateFolder)
			protected.PATCH("/files/folder/rename", fileHandler.RenameFolder)
			protected.DELETE("/files/folder", fileHandler.DeleteFolder)
			protected.POST("/files/folder/star", fileHandler.ToggleStarredFolder)
			protected.POST("/files/batch", fileHandler.BatchAction)
			protected.POST("/files/batch/download", fileHandler.BatchDownload)

			// Per-file routes
			protected.POST("/files/:id/star", fileHandler.ToggleStarred)
			protected.GET("/files/:id/download", fileHandler.DownloadFile)
			protected.GET("/files/:id/thumbnail", fileHandler.GetThumbnail)
			protected.PATCH("/files/:id/rename", fileHandler.RenameFile)
			protected.PATCH("/files/:id/move", fileHandler.MoveFile)
			protected.DELETE("/files/:id", fileHandler.DeleteFile)
			protected.POST("/files/:id/restore", fileHandler.RestoreFile)
			protected.DELETE("/files/:id/permanent", fileHandler.DeleteFilePermanently)

			// Admin routes
			admin := protected.Group("/admin")
			admin.Use(middleware.AdminMiddleware())
			{
				admin.GET("/stats", adminHandler.GetStats)
				admin.GET("/users", adminHandler.ListUsers)
				admin.PATCH("/users/:id", adminHandler.UpdateUser)
				admin.DELETE("/users/:id", adminHandler.DeleteUser)
				admin.GET("/settings", adminHandler.GetSettings)
				admin.PATCH("/settings", adminHandler.UpdateSettings)
			}
		}
	}

	// Periodic cleanup of expired sessions
	go func() {
		ticker := time.NewTicker(1 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if deleted, err := sessionRepo.DeleteExpired(); err != nil {
					log.Printf("Warning: expired session cleanup failed: %v", err)
				} else if deleted > 0 {
					log.Printf("Cleaned up %d expired sessions", deleted)
				}
			}
		}
	}()

	srv := &http.Server{
		Addr:              ":" + cfg.Server.Port,
		Handler:           r,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		log.Printf("🚀 0x40 Cloud v2 starting on :%s (env=%s, storage=%s)", cfg.Server.Port, cfg.Server.Env, storageBackend.Name())
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("Server failed: %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("Shutting down server gracefully...")
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer shutdownCancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("Forced server shutdown: %v", err)
	}
	log.Println("✓ Server stopped")
}
