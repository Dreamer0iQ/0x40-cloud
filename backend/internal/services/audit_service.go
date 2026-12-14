package services

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
)

// AuditGenesisHash is the fixed 64-hex-zero PrevHash anchor for the very first audit entry.
const (
	AuditGenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

	auditChainHKDFSalt = "0x40-cloud-v2-hkdf-salt"
	auditChainHKDFInfo = "audit-chain-v1"
)

// AuditActor carries optional actor/IP attribution via context for audit logging.
type AuditActor struct {
	UserID   uint
	Username string
	IP       string
}

type auditActorCtxKey struct{}

// WithAuditActor attaches actor attribution to ctx for downstream service audit events.
func WithAuditActor(ctx context.Context, actor AuditActor) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, auditActorCtxKey{}, actor)
}

func auditActorFromContext(ctx context.Context) AuditActor {
	if ctx == nil {
		return AuditActor{}
	}
	if a, ok := ctx.Value(auditActorCtxKey{}).(AuditActor); ok {
		return a
	}
	return AuditActor{}
}

type AuditVerifyResult struct {
	Valid            bool    `json:"valid"`
	VerifiedCount    int     `json:"verified_count"`
	CheckedEntries   int     `json:"checked_entries"`
	BrokenAtID       *uint64 `json:"broken_at_id,omitempty"`
	FirstBrokenID    uint64  `json:"first_broken_id,omitempty"`
	FirstBrokenIndex int     `json:"first_broken_index,omitempty"`
	Reason           string  `json:"reason,omitempty"`
	Error            string  `json:"error,omitempty"`
	HeadHash         string  `json:"head_hash,omitempty"`
}

type AuditService struct {
	repo     *repositories.AuditRepository
	mu       sync.Mutex
	chainKey []byte
}

var _ AuditRecorder = (*AuditService)(nil)

func NewAuditService(repo *repositories.AuditRepository) *AuditService {
	return &AuditService{repo: repo}
}

// SetChainKey installs an optional secret key used to derive an HKDF-SHA256 HMAC key
// ("audit-chain-v1") for authenticating the audit log hash chain. Passing an empty slice
// reverts to unkeyed SHA-256 chain digests.
func (s *AuditService) SetChainKey(secret []byte) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.chainKey) > 0 {
		clear(s.chainKey)
		s.chainKey = nil
	}
	if len(secret) == 0 {
		return
	}
	derived, err := hkdf.Key(sha256.New, secret, []byte(auditChainHKDFSalt), auditChainHKDFInfo, 32)
	if err != nil {
		sum := sha256.Sum256(append([]byte(auditChainHKDFInfo+":"), secret...))
		derived = sum[:]
	}
	s.chainKey = make([]byte, len(derived))
	copy(s.chainKey, derived)
	clear(derived)
}

type canonicalAuditEntry struct {
	ID            uint64 `json:"id"`
	PrevHash      string `json:"prev_hash"`
	CreatedAt     string `json:"created_at"`
	ActorID       uint   `json:"actor_id"`
	ActorUsername string `json:"actor_username"`
	Action        string `json:"action"`
	Target        string `json:"target"`
	IPAddress     string `json:"ip_address"`
	MetadataJSON  string `json:"metadata_json"`
}

// ComputeAuditEntryHash computes the canonical-JSON SHA-256 chain link digest covering
// all tamper-sensitive fields including ID, ActorUsername, and IPAddress.
func ComputeAuditEntryHash(
	id uint64,
	prevHash string,
	createdAt time.Time,
	actorID uint,
	actorUsername string,
	action string,
	target string,
	ipAddress string,
	metadataJSON string,
) string {
	return ComputeAuditEntryHashWithKey(nil, id, prevHash, createdAt, actorID, actorUsername, action, target, ipAddress, metadataJSON)
}

// ComputeAuditEntryHashWithKey computes the canonical-JSON audit chain link digest using
// HMAC-SHA256 when chainKey is non-empty, or plain SHA-256 when chainKey is empty.
func ComputeAuditEntryHashWithKey(
	chainKey []byte,
	id uint64,
	prevHash string,
	createdAt time.Time,
	actorID uint,
	actorUsername string,
	action string,
	target string,
	ipAddress string,
	metadataJSON string,
) string {
	payload, _ := json.Marshal(canonicalAuditEntry{
		ID:            id,
		PrevHash:      prevHash,
		CreatedAt:     createdAt.UTC().Format(time.RFC3339Nano),
		ActorID:       actorID,
		ActorUsername: actorUsername,
		Action:        action,
		Target:        target,
		IPAddress:     ipAddress,
		MetadataJSON:  metadataJSON,
	})
	if len(chainKey) > 0 {
		mac := hmac.New(sha256.New, chainKey)
		mac.Write(payload)
		return hex.EncodeToString(mac.Sum(nil))
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// Record implements AuditRecorder, appending a hash-chained audit entry and logging any persistence error.
func (s *AuditService) Record(actorID uint, actorUsername, action, target, ip string, metadata map[string]any) {
	if err := s.RecordWithError(actorID, actorUsername, action, target, ip, metadata); err != nil {
		log.Printf("Warning: failed to record audit entry (%s): %v", action, err)
	}
}

// RecordWithError appends a tamper-evident hash-chained audit entry and returns any error.
// Writes are mutex-serialized and executed transactionally so concurrent events form a strict linear chain.
func (s *AuditService) RecordWithError(actorID uint, actorUsername, action, target, ip string, metadata map[string]any) error {
	if s == nil || s.repo == nil {
		return nil
	}

	action = truncateString(strings.TrimSpace(action), 100)
	if action == "" {
		return fmt.Errorf("%w: audit action is required", ErrInvalidInput)
	}
	actorUsername = truncateString(strings.TrimSpace(actorUsername), 100)
	target = truncateString(strings.TrimSpace(target), 512)
	ip = truncateString(strings.TrimSpace(ip), 64)

	metadataJSON := "{}"
	if len(metadata) > 0 {
		raw, err := json.Marshal(metadata)
		if err != nil {
			return fmt.Errorf("failed to serialize audit metadata: %w", err)
		}
		metadataJSON = string(raw)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// Truncate to microsecond precision in UTC so timestamps round-trip identically
	// across both PostgreSQL (6-digit timestamptz) and SQLite.
	now := time.Now().UTC().Truncate(time.Microsecond)

	entry := &models.AuditLog{
		CreatedAt:     now,
		ActorID:       actorID,
		ActorUsername: actorUsername,
		Action:        action,
		Target:        target,
		IPAddress:     ip,
		MetadataJSON:  metadataJSON,
	}

	err := s.repo.AppendChained(entry, AuditGenesisHash, func(id uint64, prevHash string) string {
		return ComputeAuditEntryHashWithKey(
			s.chainKey,
			id,
			prevHash,
			now,
			actorID,
			actorUsername,
			action,
			target,
			ip,
			metadataJSON,
		)
	})
	if err != nil {
		return fmt.Errorf("failed to append audit log entry: %w", err)
	}
	return nil
}

// List returns paginated audit log entries matching optional action and actor filters.
func (s *AuditService) List(limit, offset int, action string, actorID *uint) ([]models.AuditLog, int64, error) {
	if s == nil || s.repo == nil {
		return []models.AuditLog{}, 0, nil
	}
	return s.repo.List(limit, offset, action, actorID)
}

// VerifyChain walks every audit log row in ascending ID order, verifying both
// chain linkage (PrevHash == previous EntryHash) and each recomputed EntryHash.
func (s *AuditService) VerifyChain() (*AuditVerifyResult, error) {
	if s == nil || s.repo == nil {
		return &AuditVerifyResult{Valid: true, VerifiedCount: 0, CheckedEntries: 0}, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	entries, err := s.repo.ListAllOrdered()
	if err != nil {
		return nil, fmt.Errorf("failed to list audit logs for verification: %w", err)
	}

	if len(entries) == 0 {
		return &AuditVerifyResult{
			Valid:          true,
			VerifiedCount:  0,
			CheckedEntries: 0,
			HeadHash:       AuditGenesisHash,
		}, nil
	}

	expectedPrev := AuditGenesisHash
	for i, entry := range entries {
		if entry.PrevHash != expectedPrev {
			brokenID := entry.ID
			reason := fmt.Sprintf("entry %d prev_hash mismatch: chain broken or prior row deleted", entry.ID)
			return &AuditVerifyResult{
				Valid:            false,
				VerifiedCount:    i,
				CheckedEntries:   i + 1,
				BrokenAtID:       &brokenID,
				FirstBrokenID:    entry.ID,
				FirstBrokenIndex: i,
				Reason:           reason,
				Error:            reason,
			}, nil
		}

		recomputed := ComputeAuditEntryHashWithKey(
			s.chainKey,
			entry.ID,
			entry.PrevHash,
			entry.CreatedAt,
			entry.ActorID,
			entry.ActorUsername,
			entry.Action,
			entry.Target,
			entry.IPAddress,
			entry.MetadataJSON,
		)
		if !hmac.Equal([]byte(entry.EntryHash), []byte(recomputed)) {
			brokenID := entry.ID
			reason := fmt.Sprintf("entry %d hash mismatch: record contents were tampered", entry.ID)
			return &AuditVerifyResult{
				Valid:            false,
				VerifiedCount:    i,
				CheckedEntries:   i + 1,
				BrokenAtID:       &brokenID,
				FirstBrokenID:    entry.ID,
				FirstBrokenIndex: i,
				Reason:           reason,
				Error:            reason,
			}, nil
		}

		expectedPrev = entry.EntryHash
	}

	return &AuditVerifyResult{
		Valid:          true,
		VerifiedCount:  len(entries),
		CheckedEntries: len(entries),
		HeadHash:       expectedPrev,
	}, nil
}
