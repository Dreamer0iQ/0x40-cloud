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

// Health handles GET/HEAD /health as a lightweight liveness probe without leaking
// internal database, cache, or storage backend implementation details.
func (h *HealthHandler) Health(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"status":  "ok",
		"version": AppVersion,
	})
}

// Readyz handles GET/HEAD /readyz as a deep readiness probe verifying database,
// storage backend, and Redis (when configured) connectivity while returning only
// minimal readiness status to unauthenticated callers.
func (h *HealthHandler) Readyz(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 3*time.Second)
	defer cancel()

	ready := true

	// 1. Database check
	if h.db == nil {
		ready = false
	} else if sqlDB, err := h.db.DB(); err != nil {
		ready = false
	} else if err := sqlDB.PingContext(ctx); err != nil {
		ready = false
	}

	// 2. Storage backend check
	if h.storageBackend == nil {
		ready = false
	} else if err := h.storageBackend.HealthCheck(ctx); err != nil {
		ready = false
	}

	// 3. Cache / Redis check (only when Redis is configured)
	if h.redisClient != nil {
		if err := h.redisClient.Ping(ctx).Err(); err != nil {
			ready = false
		}
	}

	if !ready {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"status": "not_ready",
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"status": "ready",
	})
}
