package handlers

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"golang.org/x/sync/singleflight"
	"gorm.io/gorm"
)

const defaultStorageHealthCacheTTL = 5 * time.Second

type HealthHandler struct {
	db             *gorm.DB
	redisClient    *redis.Client
	storageBackend storage.Backend
	cfg            *config.Config

	storageHealthTTL       time.Duration
	storageHealthMu        sync.Mutex
	storageHealthCheckedAt time.Time
	storageHealthErr       error
	storageHealthSF        singleflight.Group
}

func NewHealthHandler(
	db *gorm.DB,
	redisClient *redis.Client,
	storageBackend storage.Backend,
	cfg *config.Config,
) *HealthHandler {
	return &HealthHandler{
		db:               db,
		redisClient:      redisClient,
		storageBackend:   storageBackend,
		cfg:              cfg,
		storageHealthTTL: defaultStorageHealthCacheTTL,
	}
}

func (h *HealthHandler) storageHealthCacheTTL() time.Duration {
	if h.storageHealthTTL > 0 {
		return h.storageHealthTTL
	}
	return defaultStorageHealthCacheTTL
}

// checkStorageHealth caches storageBackend.HealthCheck results for 5 seconds (with
// singleflight deduplication) so high-frequency kubelet /readyz probes do not hammer
// local disk .health-* writes or S3 HeadBucket APIs.
func (h *HealthHandler) checkStorageHealth(ctx context.Context) error {
	ttl := h.storageHealthCacheTTL()

	h.storageHealthMu.Lock()
	if !h.storageHealthCheckedAt.IsZero() && time.Since(h.storageHealthCheckedAt) < ttl {
		err := h.storageHealthErr
		h.storageHealthMu.Unlock()
		return err
	}
	h.storageHealthMu.Unlock()

	ch := h.storageHealthSF.DoChan("storage_health", func() (any, error) {
		probeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		err := h.storageBackend.HealthCheck(probeCtx)

		h.storageHealthMu.Lock()
		h.storageHealthCheckedAt = time.Now()
		h.storageHealthErr = err
		h.storageHealthMu.Unlock()
		return nil, err
	})

	select {
	case res := <-ch:
		return res.Err
	case <-ctx.Done():
		return ctx.Err()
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

	// 2. Storage backend check (cached 5s to avoid hammering disk/S3 probes)
	if h.storageBackend == nil {
		ready = false
	} else if err := h.checkStorageHealth(ctx); err != nil {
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
