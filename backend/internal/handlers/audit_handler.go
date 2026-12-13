package handlers

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/services"
	"github.com/gin-gonic/gin"
)

type AuditHandler struct {
	auditService *services.AuditService
}

func NewAuditHandler(auditService *services.AuditService) *AuditHandler {
	return &AuditHandler{
		auditService: auditService,
	}
}

// ListAdminAudit handles GET /api/admin/audit with optional limit, offset, action, and actor_id filters.
func (h *AuditHandler) ListAdminAudit(c *gin.Context) {
	limit, offset := parseAuditPagination(c)
	action := strings.TrimSpace(c.Query("action"))

	var actorID *uint
	if rawActor := strings.TrimSpace(c.Query("actor_id")); rawActor != "" {
		parsed, err := strconv.ParseUint(rawActor, 10, 64)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid actor_id"})
			return
		}
		v := uint(parsed)
		actorID = &v
	}

	entries, total, err := h.auditService.List(limit, offset, action, actorID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load audit logs"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"entries": entries,
		"total":   total,
		"limit":   limit,
		"offset":  offset,
	})
}

// VerifyAuditChain handles GET /api/admin/audit/verify and checks cryptographic hash-chain integrity.
func (h *AuditHandler) VerifyAuditChain(c *gin.Context) {
	res, err := h.auditService.VerifyChain()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to verify audit chain"})
		return
	}

	c.JSON(http.StatusOK, res)
}

// ListUserAudit handles GET /api/auth/audit and returns audit entries belonging to the authenticated user.
func (h *AuditHandler) ListUserAudit(c *gin.Context) {
	userID, ok := getContextUserID(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}

	limit, offset := parseAuditPagination(c)
	action := strings.TrimSpace(c.Query("action"))

	entries, total, err := h.auditService.List(limit, offset, action, &userID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load audit logs"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"entries": entries,
		"total":   total,
		"limit":   limit,
		"offset":  offset,
	})
}

func parseAuditPagination(c *gin.Context) (limit int, offset int) {
	limit = repositories.DefaultAuditLimit
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			limit = v
		}
	}
	if limit > repositories.MaxAuditLimit {
		limit = repositories.MaxAuditLimit
	}

	if raw := strings.TrimSpace(c.Query("offset")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= 0 {
			offset = v
		}
	}
	return limit, offset
}
