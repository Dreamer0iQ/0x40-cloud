package services

import (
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
const AuditGenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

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
	repo *repositories.AuditRepository
	mu   sync.Mutex
}

var _ AuditRecorder = (*AuditService)(nil)

func NewAuditService(repo *repositories.AuditRepository) *AuditService {
	return &AuditService{repo: repo}
}

// ComputeAuditEntryHash computes the SHA-256 chain link digest:
// SHA-256(prevHash + "|" + tsRFC3339Nano + "|" + actorID + "|" + action + "|" + target + "|" + metadataJSON).
func ComputeAuditEntryHash(prevHash string, createdAt time.Time, actorID uint, action, target, metadataJSON string) string {
	payload := fmt.Sprintf("%s|%s|%d|%s|%s|%s",
		prevHash,
		createdAt.UTC().Format(time.RFC3339Nano),
		actorID,
		action,
		target,
		metadataJSON,
	)
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

// Record implements AuditRecorder, appending a hash-chained audit entry and logging any persistence error.
func (s *AuditService) Record(actorID uint, actorUsername, action, target, ip string, metadata map[string]any) {
	if err := s.RecordWithError(actorID, actorUsername, action, target, ip, metadata); err != nil {
		log.Printf("Warning: failed to record audit entry (%s): %v", action, err)
	}
}

// RecordWithError appends a tamper-evident hash-chained audit entry and returns any error.
// Writes are mutex-serialized so concurrent events form a strict linear chain.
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

	prevHash, err := s.repo.LastHash()
	if err != nil {
		return fmt.Errorf("failed to read last audit hash: %w", err)
	}
	if prevHash == "" {
		prevHash = AuditGenesisHash
	}

	// Truncate to microsecond precision in UTC so timestamps round-trip identically
	// across both PostgreSQL (6-digit timestamptz) and SQLite.
	now := time.Now().UTC().Truncate(time.Microsecond)
	entryHash := ComputeAuditEntryHash(prevHash, now, actorID, action, target, metadataJSON)

	entry := &models.AuditLog{
		CreatedAt:     now,
		ActorID:       actorID,
		ActorUsername: actorUsername,
		Action:        action,
		Target:        target,
		IPAddress:     ip,
		MetadataJSON:  metadataJSON,
		PrevHash:      prevHash,
		EntryHash:     entryHash,
	}

	if err := s.repo.Append(entry); err != nil {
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
// chain linkage (PrevHash == previous EntryHash) and each recomputed SHA-256 EntryHash.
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

		recomputed := ComputeAuditEntryHash(
			entry.PrevHash,
			entry.CreatedAt,
			entry.ActorID,
			entry.Action,
			entry.Target,
			entry.MetadataJSON,
		)
		if entry.EntryHash != recomputed {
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
