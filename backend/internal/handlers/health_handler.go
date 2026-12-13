package handlers

import (
	"context"
	"net/http"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

type HealthHandler struct {
	db             *gorm.DB
	redisClient    *redis.Client
	storageBackend storage.Backend
	cfg            *config.Config
}

func NewHealthHandler(
	db *gorm.DB,
	redisClient *redis.Client,
	storageBackend storage.Backend,
	cfg *config.Config,
) *HealthHandler {
	return &HealthHandler{
		db:             db,
		redisClient:    redisClient,
		storageBackend: storageBackend,
		cfg:            cfg,
	}
}

// Health handles GET/HEAD /health as a lightweight liveness probe.
func (h *HealthHandler) Health(c *gin.Context) {
	storageName := "local"
	if h.storageBackend != nil {
		storageName = h.storageBackend.Name()
	} else if h.cfg != nil && h.cfg.Storage.Backend != "" {
		storageName = h.cfg.Storage.Backend
	}

	dbDriver := "postgres"
	if h.cfg != nil && h.cfg.Database.Driver != "" {
		dbDriver = h.cfg.Database.Driver
	}

	cacheMode := "memory"
	if h.redisClient != nil {
		cacheMode = "redis"
	}

	c.JSON(http.StatusOK, gin.H{
		"status":          "ok",
		"version":         AppVersion,
		"db_driver":       dbDriver,
		"cache_mode":      cacheMode,
		"storage_backend": storageName,
		"pqc_ready":       true,
		"pqc_hybrid_kem":  "X25519+ML-KEM-768",
		"argon2id":        true,
		"webdav":          true,
		"message":         "0x40 cloud API is running",
	})
}

// Readyz handles GET/HEAD /readyz as a deep readiness probe verifying database,
// storage backend, and Redis (when configured) connectivity.
func (h *HealthHandler) Readyz(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 3*time.Second)
	defer cancel()

	checks := make(map[string]string, 3)
	ready := true

	// 1. Database check
	if h.db == nil {
		checks["database"] = "unavailable"
		ready = false
	} else if sqlDB, err := h.db.DB(); err != nil {
		checks["database"] = "error"
		ready = false
	} else if err := sqlDB.PingContext(ctx); err != nil {
		checks["database"] = "unreachable"
		ready = false
	} else {
		checks["database"] = "ok"
	}

	// 2. Storage backend check
	if h.storageBackend == nil {
		checks["storage"] = "unavailable"
		ready = false
	} else if err := h.storageBackend.HealthCheck(ctx); err != nil {
		checks["storage"] = "unhealthy"
		ready = false
	} else {
		checks["storage"] = "ok"
	}

	// 3. Cache / Redis check
	if h.redisClient == nil {
		checks["cache"] = "memory"
	} else if err := h.redisClient.Ping(ctx).Err(); err != nil {
		checks["cache"] = "unreachable"
		ready = false
	} else {
		checks["cache"] = "redis"
	}

	if !ready {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"status":  "not_ready",
			"version": AppVersion,
			"checks":  checks,
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"status":  "ready",
		"version": AppVersion,
		"checks":  checks,
	})
}
