package middleware

import (
	"strings"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
)

func CORSMiddleware(cfg *config.Config) gin.HandlerFunc {
	origins := make([]string, 0, len(cfg.CORS.AllowedOrigins))
	for _, o := range cfg.CORS.AllowedOrigins {
		o = strings.TrimSpace(o)
		if o != "" && o != "*" {
			origins = append(origins, o)
		}
	}
	if len(origins) == 0 {
		origins = []string{"http://localhost:5173", "http://localhost:3000", "http://localhost"}
	}

	corsConfig := cors.Config{
		AllowOrigins:     origins,
		AllowCredentials: true,
		AllowMethods:     []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"},
		AllowHeaders: []string{
			"Origin",
			"Content-Type",
			"Accept",
			"Authorization",
			"Range",
			"X-0x40-PreEncrypted",
			"X-WebAuthn-Ceremony-ID",
		},
		ExposeHeaders: []string{
			"Content-Length",
			"Content-Disposition",
			"Content-Range",
			"Accept-Ranges",
			"X-RateLimit-Limit",
			"X-RateLimit-Remaining",
			"Retry-After",
			"X-0x40-E2EE",
			"X-0x40-ZK",
			"X-0x40-PQ-Fingerprint",
			"X-0x40-Object-Key",
			"X-WebAuthn-Ceremony-ID",
		},
		MaxAge: 12 * time.Hour,
	}

	return cors.New(corsConfig)
}
