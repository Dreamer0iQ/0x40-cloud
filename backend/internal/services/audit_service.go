package services

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	appcrypto "github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"gorm.io/gorm"
)

// AuditGenesisHash is the fixed 64-hex-zero PrevHash anchor for the very first audit entry.
const (
	AuditGenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"
)

// auditVerifyBatchSize controls how many rows VerifyChain fetches per SQL query.
var auditVerifyBatchSize = 1000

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
	Empty            bool    `json:"empty,omitempty"`
	EmptyWarning     string  `json:"empty_warning,omitempty"`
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
	mu   sync.Mutex // serializes local writes only (never held by VerifyChain)

	keyMu                sync.RWMutex
	db                   *gorm.DB
	chainKey             []byte
	fallbackChainKeys    [][]byte // historical audit-chain-v1 keys in oldest -> newest order
	errorHook            func()
	initializedChecker   func() (bool, error)
	initializedTxChecker func(tx *gorm.DB) (bool, error)
	verifyTxObserver     func(tx *gorm.DB)
}

var _ AuditRecorder = (*AuditService)(nil)

func NewAuditService(repo *repositories.AuditRepository) *AuditService {
	return &AuditService{repo: repo}
}

// SetDB attaches the underlying *gorm.DB so VerifyChain executes inside a snapshot-isolated
// read transaction (REPEATABLE READ READ ONLY on Postgres; read transaction on SQLite).
func (s *AuditService) SetDB(db *gorm.DB) {
	if s == nil {
		return
	}
	s.keyMu.Lock()
	s.db = db
	s.keyMu.Unlock()
}

// SetInitializedChecker registers an optional callback returning whether the instance has
// already been initialized (e.g., setup completed or users exist). When initialized == true
// and audit_logs is empty, VerifyChain reports Valid=false to detect log truncation/tampering.
func (s *AuditService) SetInitializedChecker(fn func() (bool, error)) {
	if s == nil {
		return
	}
	s.keyMu.Lock()
	s.initializedChecker = fn
	s.keyMu.Unlock()
}

// SetInitializedTxChecker registers an optional snapshot-aware callback invoked inside
// VerifyChain's REPEATABLE READ READ ONLY transaction when audit_logs is empty.
func (s *AuditService) SetInitializedTxChecker(fn func(tx *gorm.DB) (bool, error)) {
	if s == nil {
		return
	}
	s.keyMu.Lock()
	s.initializedTxChecker = fn
	s.keyMu.Unlock()
}

// SetErrorHook registers an optional telemetry callback (e.g. metrics.IncAuditWriteError)
// invoked whenever persisting an audit log entry to the database fails (P2).
func (s *AuditService) SetErrorHook(fn func()) {
	if s == nil {
		return
	}
	s.keyMu.Lock()
	s.errorHook = fn
	s.keyMu.Unlock()
}

func (s *AuditService) notifyWriteError() {
	if s == nil {
		return
	}
	s.keyMu.RLock()
	fn := s.errorHook
	s.keyMu.RUnlock()
	if fn != nil {
		fn()
	}
}

func deriveAuditChainKey(secret []byte) []byte {
	if len(secret) == 0 {
		return nil
	}
	derived, err := appcrypto.DeriveSubkeyFromSecret(secret, appcrypto.PurposeAuditChain)
	if err != nil {
		sum := sha256.Sum256(append([]byte(appcrypto.PurposeAuditChain+":"), secret...))
		out := make([]byte, len(sum))
		copy(out, sum[:])
		return out
	}
	return derived
}

// SetChainKey installs an optional secret key used to derive an HKDF-SHA256 HMAC key
// ("audit-chain-v1") for authenticating the audit log hash chain. Passing an empty slice
// reverts to unkeyed SHA-256 chain digests.
func (s *AuditService) SetChainKey(secret []byte) {
	if s == nil {
		return
	}
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	if len(s.chainKey) > 0 {
		clear(s.chainKey)
		s.chainKey = nil
	}
	if len(secret) == 0 {
		return
	}
	s.chainKey = deriveAuditChainKey(secret)
	// Ensure the active chain key is not duplicated inside fallbackChainKeys.
	if len(s.fallbackChainKeys) > 0 {
		filtered := make([][]byte, 0, len(s.fallbackChainKeys))
		for _, k := range s.fallbackChainKeys {
			if bytes.Equal(k, s.chainKey) {
				clear(k)
				continue
			}
			filtered = append(filtered, k)
		}
		s.fallbackChainKeys = filtered
	}
}

// SetFallbackChainKeys registers derived 32-byte historical audit-chain-v1 HMAC keys
// (oldest to newest, e.g. from CryptoService.FallbackAuditChainKeys) so rotating
// ENCRYPTION_KEY preserves chain verification across key epochs (SEC-27).
func (s *AuditService) SetFallbackChainKeys(keys [][]byte) {
	if s == nil {
		return
	}
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	clearKeySlice(s.fallbackChainKeys)
	s.fallbackChainKeys = nil
	for _, k := range keys {
		s.fallbackChainKeys = appendUniqueKey(s.fallbackChainKeys, s.chainKey, k)
	}
}

// AddFallbackChainKeys appends additional derived 32-byte historical audit-chain-v1 keys
// while preserving chronological order and avoiding duplicates.
func (s *AuditService) AddFallbackChainKeys(keys [][]byte) {
	if s == nil || len(keys) == 0 {
		return
	}
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	for _, k := range keys {
		s.fallbackChainKeys = appendUniqueKey(s.fallbackChainKeys, s.chainKey, k)
	}
}

// SetPreviousMasterKey derives and registers the historical audit-chain-v1 HMAC key
// from ENCRYPTION_KEY_PREVIOUS so entries written before key rotation remain verifiable.
func (s *AuditService) SetPreviousMasterKey(prevMasterKey []byte) error {
	if s == nil || len(prevMasterKey) == 0 {
		return nil
	}
	prevKey := deriveAuditChainKey(prevMasterKey)
	defer clear(prevKey)
	s.AddFallbackChainKeys([][]byte{prevKey})
	return nil
}

func (s *AuditService) snapshotKeys() (active []byte, fallbacks [][]byte) {
	s.keyMu.RLock()
	defer s.keyMu.RUnlock()
	if len(s.chainKey) > 0 {
		active = make([]byte, len(s.chainKey))
		copy(active, s.chainKey)
	}
	if len(s.fallbackChainKeys) > 0 {
		fallbacks = cloneKeySlice(s.fallbackChainKeys)
	}
	return active, fallbacks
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

	activeKey, _ := s.snapshotKeys()
	defer clear(activeKey)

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
			activeKey,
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
		s.notifyWriteError()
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

const (
	auditEmptyChainWarning          = "audit log is empty; no entries were verified"
	auditEmptyInitializedTamperText = "audit log is empty on an initialized instance (possible tampering or truncation)"
)

func (s *AuditService) snapshotVerifyDeps() (*gorm.DB, func() (bool, error), func(*gorm.DB) (bool, error), func(*gorm.DB)) {
	s.keyMu.RLock()
	defer s.keyMu.RUnlock()
	return s.db, s.initializedChecker, s.initializedTxChecker, s.verifyTxObserver
}

// checkInstanceInitializedInTx inspects setup_completed and users inside the active
// VerifyChain transaction snapshot so empty audit_logs checks never race with concurrent
// first-boot initialization committed after the REPEATABLE READ snapshot was taken.
func checkInstanceInitializedInTx(tx *gorm.DB) (initialized bool, hasSchema bool, err error) {
	if tx == nil {
		return false, false, nil
	}
	if tx.Migrator().HasTable(&models.SystemSetting{}) {
		hasSchema = true
		var flag models.SystemSetting
		qErr := tx.Where("key = ?", models.SettingSetupCompleted).First(&flag).Error
		if qErr == nil && strings.EqualFold(strings.TrimSpace(flag.Value), "true") {
			return true, true, nil
		}
		if qErr != nil && !errors.Is(qErr, gorm.ErrRecordNotFound) {
			return false, true, qErr
		}
	}
	if tx.Migrator().HasTable(&models.User{}) {
		hasSchema = true
		var one int
		qErr := tx.Model(&models.User{}).Select("1").Limit(1).Scan(&one).Error
		if qErr != nil {
			return false, true, qErr
		}
		if one == 1 {
			return true, true, nil
		}
	}
	return false, hasSchema, nil
}

// VerifyChain streams every audit log row in ascending ID order in 1000-row batches without
// holding the write mutex, verifying chain linkage (PrevHash == previous EntryHash),
// each recomputed EntryHash, and monotonic key-epoch progression across rotated keys (SEC-27).
// When a *gorm.DB is attached via SetDB, verification runs inside a read-only REPEATABLE READ
// transaction on PostgreSQL (and a consistent read transaction on SQLite) so concurrent writes
// or prunes cannot produce torn snapshots.
func (s *AuditService) VerifyChain() (*AuditVerifyResult, error) {
	if s == nil {
		return &AuditVerifyResult{
			Valid:          true,
			Empty:          true,
			EmptyWarning:   auditEmptyChainWarning,
			VerifiedCount:  0,
			CheckedEntries: 0,
		}, nil
	}

	db, initChecker, initTxChecker, txObserver := s.snapshotVerifyDeps()
	if s.repo == nil && db == nil {
		return &AuditVerifyResult{
			Valid:          true,
			Empty:          true,
			EmptyWarning:   auditEmptyChainWarning,
			VerifiedCount:  0,
			CheckedEntries: 0,
		}, nil
	}

	activeKey, fallbackKeys := s.snapshotKeys()
	defer clear(activeKey)
	defer clearKeySlice(fallbackKeys)

	var (
		res             *AuditVerifyResult
		err             error
		initializedInTx bool
		initCheckedInTx bool
		txHasInitSchema bool
	)

	if db != nil {
		runVerifyInTx := func(tx *gorm.DB) error {
			if txObserver != nil {
				txObserver(tx)
			}
			var txErr error
			res, txErr = s.verifyChainBatches(activeKey, fallbackKeys, func(afterID uint64, limit int) ([]models.AuditLog, error) {
				var entries []models.AuditLog
				if qErr := tx.Where("id > ?", afterID).Order("id ASC").Limit(limit).Find(&entries).Error; qErr != nil {
					return nil, qErr
				}
				return entries, nil
			})
			if txErr != nil {
				return txErr
			}
			if res != nil && res.Valid && res.CheckedEntries == 0 {
				if initTxChecker != nil {
					initFlag, checkErr := initTxChecker(tx)
					if checkErr != nil {
						return fmt.Errorf("failed to check instance initialization status: %w", checkErr)
					}
					initializedInTx = initFlag
					initCheckedInTx = true
				} else {
					dbInit, hasSchema, checkErr := checkInstanceInitializedInTx(tx)
					if checkErr != nil {
						return fmt.Errorf("failed to check instance initialization status: %w", checkErr)
					}
					txHasInitSchema = hasSchema
					if dbInit {
						initializedInTx = true
						initCheckedInTx = true
					}
				}
			}
			return nil
		}

		if db.Dialector != nil && db.Dialector.Name() == "postgres" {
			err = db.Transaction(runVerifyInTx, &sql.TxOptions{
				Isolation: sql.LevelRepeatableRead,
				ReadOnly:  true,
			})
		} else {
			err = db.Transaction(runVerifyInTx)
		}
	} else {
		res, err = s.verifyChainBatches(activeKey, fallbackKeys, s.repo.ListAfterID)
	}
	if err != nil {
		return nil, err
	}

	if res != nil && res.Valid && res.CheckedEntries == 0 {
		initialized := initializedInTx
		if !initCheckedInTx && initChecker != nil {
			hookInit, checkErr := initChecker()
			if checkErr != nil {
				return nil, fmt.Errorf("failed to check instance initialization status: %w", checkErr)
			}
			if hookInit {
				if db != nil && txHasInitSchema {
					// Distinguish a first-boot snapshot race (DB transitioned to initialized after our
					// REPEATABLE READ snapshot) from an external/test hook returning true on an empty DB.
					dbInitNow, _, nowErr := checkInstanceInitializedInTx(db)
					if nowErr != nil {
						return nil, fmt.Errorf("failed to check instance initialization status: %w", nowErr)
					}
					if !dbInitNow {
						initialized = true
					}
				} else {
					initialized = true
				}
			}
		}
		if initialized {
			res.Valid = false
			res.Empty = true
			res.EmptyWarning = auditEmptyInitializedTamperText
			res.Reason = auditEmptyInitializedTamperText
			res.Error = auditEmptyInitializedTamperText
		}
	}

	return res, nil
}

func (s *AuditService) verifyChainBatches(
	activeKey []byte,
	fallbackKeys [][]byte,
	listAfter func(afterID uint64, limit int) ([]models.AuditLog, error),
) (*AuditVerifyResult, error) {
	var epochs [][]byte
	if len(activeKey) > 0 {
		epochs = make([][]byte, 0, len(fallbackKeys)+1)
		epochs = append(epochs, fallbackKeys...)
		epochs = append(epochs, activeKey)
	} else {
		epochs = [][]byte{nil}
	}

	batchSize := auditVerifyBatchSize
	if batchSize <= 0 {
		batchSize = 1000
	}

	var (
		lastID       uint64
		checked      int
		epochIdx     int
		expectedPrev = AuditGenesisHash
	)

	for {
		batch, err := listAfter(lastID, batchSize)
		if err != nil {
			return nil, fmt.Errorf("failed to list audit logs for verification: %w", err)
		}
		if len(batch) == 0 {
			break
		}

		for _, entry := range batch {
			if entry.PrevHash != expectedPrev {
				brokenID := entry.ID
				reason := fmt.Sprintf("entry %d prev_hash mismatch: chain broken or prior row deleted", entry.ID)
				return &AuditVerifyResult{
					Valid:            false,
					VerifiedCount:    checked,
					CheckedEntries:   checked + 1,
					BrokenAtID:       &brokenID,
					FirstBrokenID:    entry.ID,
					FirstBrokenIndex: checked,
					Reason:           reason,
					Error:            reason,
				}, nil
			}

			// Enforce monotonic epoch progression: an entry may authenticate under the
			// current epoch or advance forward to a newer rotated key epoch, never regress.
			matched := false
			for candidateEpoch := epochIdx; candidateEpoch < len(epochs); candidateEpoch++ {
				recomputed := ComputeAuditEntryHashWithKey(
					epochs[candidateEpoch],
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
				if hmac.Equal([]byte(entry.EntryHash), []byte(recomputed)) {
					epochIdx = candidateEpoch
					matched = true
					break
				}
			}
			if !matched {
				brokenID := entry.ID
				reason := fmt.Sprintf("entry %d hash mismatch: record contents were tampered", entry.ID)
				return &AuditVerifyResult{
					Valid:            false,
					VerifiedCount:    checked,
					CheckedEntries:   checked + 1,
					BrokenAtID:       &brokenID,
					FirstBrokenID:    entry.ID,
					FirstBrokenIndex: checked,
					Reason:           reason,
					Error:            reason,
				}, nil
			}

			expectedPrev = entry.EntryHash
			lastID = entry.ID
			checked++
		}

		if len(batch) < batchSize {
			break
		}
	}

	res := &AuditVerifyResult{
		Valid:          true,
		VerifiedCount:  checked,
		CheckedEntries: checked,
		HeadHash:       expectedPrev,
	}
	if checked == 0 {
		res.Empty = true
		res.EmptyWarning = auditEmptyChainWarning
	}
	return res, nil
}
