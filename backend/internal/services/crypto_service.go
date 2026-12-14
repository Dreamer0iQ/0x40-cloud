package services

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	appcrypto "github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

const (
	// ManifestObjectKey is the reserved storage key for the post-quantum sealed disaster-recovery manifest.
	ManifestObjectKey = "_0x40/manifest.enc"

	manifestFormatVersion           = "0x40-manifest-v1"
	manifestPrefix                  = "_0x40/"
	cryptoInstanceVersion           = "2.12.0"
	cryptoTLSPQCGroup               = "TLS 1.3 X25519MLKEM768 (when terminated via compatible reverse proxy)"
	cryptoAtRestCipher              = "AES-256-GCM (0X40V2)"
	cryptoHybridKEMName             = "X25519 + ML-KEM-768"
	statusFallbackTimeout           = 10 * time.Second
	legacyHMACPeppersAAD            = "0x40-legacy-hmac-peppers-v1"
	kekRotationAdvisoryLockID       = int64(40400003)
	defaultKEKActiveRefreshInterval = 30 * time.Second
	manifestSyncLeaseKey            = "crypto:manifest:sync:lock"
	manifestSyncLeaseTTL            = 5 * time.Minute
)

var (
	ErrPQRecoveryNotConfigured = errors.New("post-quantum recovery public key is not configured")
	ErrKeyRingNotInitialized   = errors.New("encryption keyring is not initialized")
	ErrManifestSyncInProgress  = errors.New("recovery manifest sync is already in progress on another replica")
	ErrManifestSyncUnavailable = errors.New("distributed recovery manifest sync coordination is temporarily unavailable")
	ErrManifestSyncLeaseLost   = fmt.Errorf("%w: distributed lease lost", ErrManifestSyncUnavailable)

	manifestSyncLeaseReleaseScript = redis.NewScript(`
if redis.call("GET", KEYS[1]) == ARGV[1] then
	return redis.call("DEL", KEYS[1])
end
return 0
`)

	manifestSyncLeaseRenewScript = redis.NewScript(`
if redis.call("GET", KEYS[1]) == ARGV[1] then
	return redis.call("PEXPIRE", KEYS[1], tonumber(ARGV[2]))
end
return 0
`)
)

// EncryptionKeyStore defines persistence operations for wrapped KEKs.
type EncryptionKeyStore interface {
	FindAll() ([]models.EncryptionKey, error)
	FindActive() (*models.EncryptionKey, error)
	Create(k *models.EncryptionKey) error
	RotateActivate(newKey *models.EncryptionKey) error
	UpdateWrappedBulk(updates map[uint32]string) error
}

// CryptoSettingsStore defines key/value setting persistence needed by CryptoService.
type CryptoSettingsStore interface {
	Get(key string) (*models.SystemSetting, error)
	Set(key, value string) error
}

// ManifestDataStore supplies user, file, and file-version metadata for manifest snapshots
// and TOTP secret re-encryption during O(1) master key rotation.
type ManifestDataStore interface {
	FindAllUsers() ([]models.User, error)
	UpdateUser(user *models.User) error
	FindAllActiveFilesForManifest() ([]models.File, error)
	FindAllFileVersions() ([]models.FileVersion, error)
}

// Compile-time interface satisfaction checks.
var (
	_ EncryptionKeyStore  = (*repositories.EncryptionKeyRepository)(nil)
	_ CryptoSettingsStore = (*repositories.SettingsRepository)(nil)
)

type repoManifestDataStore struct {
	userRepo    *repositories.UserRepository
	fileRepo    *repositories.FileRepository
	versionRepo *repositories.FileVersionRepository
}

func (s *repoManifestDataStore) FindAllUsers() ([]models.User, error) {
	if s.userRepo == nil {
		return []models.User{}, nil
	}
	return s.userRepo.FindAll()
}

func (s *repoManifestDataStore) UpdateUser(user *models.User) error {
	if s.userRepo == nil {
		return errors.New("crypto service: user repository is nil")
	}
	return s.userRepo.Update(user)
}

func (s *repoManifestDataStore) FindAllActiveFilesForManifest() ([]models.File, error) {
	if s.fileRepo == nil {
		return []models.File{}, nil
	}
	return s.fileRepo.FindAllActiveForManifest()
}

func (s *repoManifestDataStore) FindAllFileVersions() ([]models.FileVersion, error) {
	if s.versionRepo == nil {
		return []models.FileVersion{}, nil
	}
	return s.versionRepo.FindAll()
}

// RescueManifest is the plaintext JSON schema gzip-compressed and sealed into _0x40/manifest.enc.
type RescueManifest struct {
	Format          string                  `json:"format"`
	GeneratedAt     time.Time               `json:"generated_at"`
	InstanceVersion string                  `json:"instance_version"`
	StorageBackend  string                  `json:"storage_backend"`
	KEKs            []RescueManifestKEK     `json:"keks"`
	Users           []RescueManifestUser    `json:"users"`
	Files           []RescueManifestFile    `json:"files"`
	Versions        []RescueManifestVersion `json:"versions"`
}

type RescueManifestKEK struct {
	KEKID  uint32 `json:"kek_id"`
	KeyB64 string `json:"key_b64"`
}

type RescueManifestUser struct {
	ID       uint   `json:"id"`
	Username string `json:"username"`
	Email    string `json:"email"`
}

type RescueManifestFile struct {
	ID               string    `json:"id"`
	UserID           uint      `json:"user_id"`
	Username         string    `json:"username"`
	VirtualPath      string    `json:"virtual_path"`
	OriginalName     string    `json:"original_name"`
	ObjectKey        string    `json:"object_key"`
	SHA256           string    `json:"sha256"`
	Size             int64     `json:"size"`
	MimeType         string    `json:"mime_type"`
	IsE2EE           bool      `json:"is_e2ee"`
	PQKeyFingerprint string    `json:"pq_key_fingerprint"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

type RescueManifestVersion struct {
	ID            string    `json:"id"`
	FileID        string    `json:"file_id"`
	UserID        uint      `json:"user_id"`
	Username      string    `json:"username"`
	VersionNumber int       `json:"version_number"`
	VirtualPath   string    `json:"virtual_path"`
	OriginalName  string    `json:"original_name"`
	ObjectKey     string    `json:"object_key"`
	SHA256        string    `json:"sha256"`
	Size          int64     `json:"size"`
	CreatedAt     time.Time `json:"created_at"`
}

type CryptoStatusResponse struct {
	TLSPQCGroup           string                     `json:"tls_pqc_group"`
	AtRestCipher          string                     `json:"at_rest_cipher"`
	HybridKEM             string                     `json:"hybrid_kem"`
	ActiveKEKID           uint32                     `json:"active_kek_id"`
	TotalKEKVersions      int                        `json:"total_kek_versions"`
	KEKVersions           []models.EncryptionKeyInfo `json:"kek_versions"`
	PQRecoveryConfigured  bool                       `json:"pq_recovery_configured"`
	PQRecoveryFingerprint string                     `json:"pq_recovery_fingerprint,omitempty"`
	PQRecoveryPublicKey   string                     `json:"pq_recovery_public_key,omitempty"`
	ManifestExists        bool                       `json:"manifest_exists"`
	ManifestSize          int64                      `json:"manifest_size"`
	ManifestUpdatedAt     *time.Time                 `json:"manifest_updated_at,omitempty"`
}

type RotateKEKResponse struct {
	ActiveKEKID uint32    `json:"active_kek_id"`
	CreatedAt   time.Time `json:"created_at"`
}

type PQKeypairGenerateResponse struct {
	PublicKey   string `json:"public_key"`
	PrivateKey  string `json:"private_key"`
	Fingerprint string `json:"fingerprint"`
}

type ManifestSyncResponse struct {
	ObjectKey     string    `json:"object_key"`
	Size          int64     `json:"size"`
	FilesCount    int       `json:"files_count"`
	VersionsCount int       `json:"versions_count"`
	KEKsCount     int       `json:"keks_count"`
	SyncedAt      time.Time `json:"synced_at"`
	Fingerprint   string    `json:"fingerprint"`
}

// CryptoService manages the versioned KEK KeyRing, O(1) master key re-wrapping,
// live O(1) KEK rotation, and post-quantum recovery manifest snapshots.
type CryptoService struct {
	keyStore       EncryptionKeyStore
	settingsStore  CryptoSettingsStore
	dataStore      ManifestDataStore
	storageBackend storage.Backend
	nowFunc        func() time.Time
	audit          AuditRecorder

	syncManifestMu sync.Mutex

	mu                     sync.Mutex
	db                     *gorm.DB
	redisClient            *redis.Client
	syncManifestLeaseTTL   time.Duration
	activeRefreshInterval  time.Duration
	keyRing                *appcrypto.KeyRing
	wrapKey                []byte
	fallbackPATPeppers     [][]byte
	fallbackBackupPeppers  [][]byte
	fallbackAuditChainKeys [][]byte
	fallbackReceiptKeys    [][]byte
	lastManifestSync       *time.Time
}

// SetDB attaches the underlying *gorm.DB so BootstrapKeyRing and RotateActiveKEK
// execute inside a DB transaction guarded by pg_advisory_xact_lock(40400003) on
// PostgreSQL to prevent primary-key collisions or duplicate re-wraps across replicas.
func (s *CryptoService) SetDB(db *gorm.DB) {
	s.mu.Lock()
	s.db = db
	s.mu.Unlock()
}

// SetRedisClient attaches an optional Redis client used to coordinate distributed
// SyncManifest leases across replicas so concurrent 6h tickers do not overwrite
// _0x40/manifest.enc simultaneously.
func (s *CryptoService) SetRedisClient(client *redis.Client) {
	s.mu.Lock()
	s.redisClient = client
	s.mu.Unlock()
}

// SetManifestSyncLeaseTTL overrides the Redis distributed lease TTL used by SyncManifest
// (defaults to 5 minutes). Primarily useful for testing lease renewal and loss handling.
func (s *CryptoService) SetManifestSyncLeaseTTL(ttl time.Duration) {
	if ttl <= 0 {
		return
	}
	s.mu.Lock()
	s.syncManifestLeaseTTL = ttl
	s.mu.Unlock()
}

func (s *CryptoService) effectiveManifestSyncLeaseTTL() time.Duration {
	s.mu.Lock()
	ttl := s.syncManifestLeaseTTL
	s.mu.Unlock()
	if ttl > 0 {
		return ttl
	}
	return manifestSyncLeaseTTL
}

// SetActiveRefreshInterval configures the periodic refresh interval used by the
// live KeyRing's Active()/Snapshot() refresh callback (defaults to 30s).
func (s *CryptoService) SetActiveRefreshInterval(interval time.Duration) {
	if interval <= 0 {
		return
	}
	s.mu.Lock()
	s.activeRefreshInterval = interval
	kr := s.keyRing
	s.mu.Unlock()
	if kr != nil {
		kr.SetActiveRefreshFunc(func() error {
			return s.reloadKeyRingFromStore(context.Background(), kr)
		}, interval)
		kr.MarkActiveRefreshed()
	}
}

// SetAuditRecorder attaches an optional AuditRecorder for cryptographic lifecycle events.
func (s *CryptoService) SetAuditRecorder(recorder AuditRecorder) {
	s.audit = recorder
}

func NewCryptoService(
	keyRepo *repositories.EncryptionKeyRepository,
	settingsRepo *repositories.SettingsRepository,
	userRepo *repositories.UserRepository,
	fileRepo *repositories.FileRepository,
	versionRepo *repositories.FileVersionRepository,
	storageBackend storage.Backend,
) *CryptoService {
	var kStore EncryptionKeyStore
	if keyRepo != nil {
		kStore = keyRepo
	}
	var sStore CryptoSettingsStore
	if settingsRepo != nil {
		sStore = settingsRepo
	}
	var dStore ManifestDataStore
	if userRepo != nil || fileRepo != nil || versionRepo != nil {
		dStore = &repoManifestDataStore{
			userRepo:    userRepo,
			fileRepo:    fileRepo,
			versionRepo: versionRepo,
		}
	}
	return NewCryptoServiceWithStores(kStore, sStore, dStore, storageBackend)
}

// NewCryptoServiceWithStores constructs a CryptoService backed by custom store interfaces.
func NewCryptoServiceWithStores(
	keyStore EncryptionKeyStore,
	settingsStore CryptoSettingsStore,
	dataStore ManifestDataStore,
	storageBackend storage.Backend,
) *CryptoService {
	return &CryptoService{
		keyStore:       keyStore,
		settingsStore:  settingsStore,
		dataStore:      dataStore,
		storageBackend: storageBackend,
		nowFunc:        time.Now,
	}
}

func (s *CryptoService) now() time.Time {
	if s.nowFunc != nil {
		return s.nowFunc()
	}
	return time.Now()
}

// KeyRing returns the initialized live KeyRing, or nil if BootstrapKeyRing has not run yet.
func (s *CryptoService) KeyRing() *appcrypto.KeyRing {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.keyRing
}

// FallbackPATPeppers returns deep copies of all legacy PAT HMAC peppers preserved across
// ENCRYPTION_KEY rotations (including any ENCRYPTION_KEY_PREVIOUS supplied at bootstrap).
func (s *CryptoService) FallbackPATPeppers() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneKeySlice(s.fallbackPATPeppers)
}

// FallbackBackupPeppers returns deep copies of all legacy 2FA backup-code HMAC peppers
// preserved across ENCRYPTION_KEY rotations.
func (s *CryptoService) FallbackBackupPeppers() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneKeySlice(s.fallbackBackupPeppers)
}

// FallbackAuditChainKeys returns deep copies of all legacy audit-chain HMAC keys preserved
// in chronological order (oldest first) across ENCRYPTION_KEY rotations.
func (s *CryptoService) FallbackAuditChainKeys() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneKeySlice(s.fallbackAuditChainKeys)
}

// FallbackDropBoxReceiptKeys returns deep copies of all legacy Drop-Box receipt HMAC keys
// ("dropbox-receipt-v2") preserved across ENCRYPTION_KEY rotations.
func (s *CryptoService) FallbackDropBoxReceiptKeys() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneKeySlice(s.fallbackReceiptKeys)
}

func cloneKeySlice(keys [][]byte) [][]byte {
	if len(keys) == 0 {
		return nil
	}
	out := make([][]byte, 0, len(keys))
	for _, k := range keys {
		cp := make([]byte, len(k))
		copy(cp, k)
		out = append(out, cp)
	}
	return out
}

func clearKeySlice(keys [][]byte) {
	for i := range keys {
		clear(keys[i])
	}
}

// BootstrapKeyRing initializes the versioned KEK KeyRing from the encryption_keys table.
// On fresh v2.3.0+ boot (or upgrade from v2.0-v2.2), it seeds KEKID 0 from the deterministic
// HKDF(masterKey, "file-kek") subkey. When previousMasterKey is supplied and the stored KEKs
// are wrapped under it, BootstrapKeyRing performs O(1) master key rotation by re-wrapping all
// KEK rows and re-encrypting all users' TOTP secrets without touching any stored file blobs.
// When a *gorm.DB is attached via SetDB, bootstrap executes inside a DB transaction guarded by
// pg_advisory_xact_lock(40400003) on PostgreSQL so concurrent multi-replica startup never hits
// PK collisions on KEKID 0 or runs duplicate ENCRYPTION_KEY_PREVIOUS re-wraps.
func (s *CryptoService) BootstrapKeyRing(ctx context.Context, masterKey, previousMasterKey []byte) (*appcrypto.KeyRing, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if s.keyStore == nil && s.db == nil {
		return nil, false, errors.New("crypto service: encryption key store is nil")
	}
	if len(masterKey) != 32 {
		return nil, false, appcrypto.ErrInvalidKey
	}
	if len(previousMasterKey) > 0 && len(previousMasterKey) != 32 {
		return nil, false, fmt.Errorf("%w: previous master key must be 32 bytes", appcrypto.ErrInvalidKey)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	wrapKey, err := appcrypto.DeriveSubkey(masterKey, appcrypto.PurposeKEKWrap)
	if err != nil {
		return nil, false, fmt.Errorf("crypto service: derive KEK wrap key: %w", err)
	}
	defer clear(wrapKey)

	var (
		kr                  *appcrypto.KeyRing
		rewrapped           bool
		patFallbacks        [][]byte
		backupFallbacks     [][]byte
		auditChainFallbacks [][]byte
		receiptFallbacks    [][]byte
	)

	if s.db != nil {
		if err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			if tx.Dialector != nil && tx.Dialector.Name() == "postgres" {
				if err := tx.Exec("SELECT pg_advisory_xact_lock(?)", kekRotationAdvisoryLockID).Error; err != nil {
					return fmt.Errorf("crypto service: acquire KEK bootstrap advisory lock: %w", err)
				}
			}

			txKeyStore := s.keyStore
			if txKeyStore == nil {
				txKeyStore = repositories.NewEncryptionKeyRepository(tx)
			} else if _, isRepo := txKeyStore.(*repositories.EncryptionKeyRepository); isRepo {
				txKeyStore = repositories.NewEncryptionKeyRepository(tx)
			}

			txSettingsStore := s.settingsStore
			if _, isRepo := txSettingsStore.(*repositories.SettingsRepository); isRepo {
				txSettingsStore = repositories.NewSettingsRepository(tx)
			}

			txDataStore := s.dataStore
			if repoDS, isRepo := txDataStore.(*repoManifestDataStore); isRepo && repoDS != nil {
				cloned := &repoManifestDataStore{}
				if repoDS.userRepo != nil {
					cloned.userRepo = repositories.NewUserRepository(tx)
				}
				if repoDS.fileRepo != nil {
					cloned.fileRepo = repositories.NewFileRepository(tx)
				}
				if repoDS.versionRepo != nil {
					cloned.versionRepo = repositories.NewFileVersionRepository(tx)
				}
				txDataStore = cloned
			}

			var txErr error
			kr, rewrapped, patFallbacks, backupFallbacks, auditChainFallbacks, receiptFallbacks, txErr = s.bootstrapKeyRingCore(
				txKeyStore,
				txSettingsStore,
				txDataStore,
				wrapKey,
				masterKey,
				previousMasterKey,
			)
			return txErr
		}); err != nil {
			return nil, false, err
		}
	} else {
		var coreErr error
		kr, rewrapped, patFallbacks, backupFallbacks, auditChainFallbacks, receiptFallbacks, coreErr = s.bootstrapKeyRingCore(
			s.keyStore,
			s.settingsStore,
			s.dataStore,
			wrapKey,
			masterKey,
			previousMasterKey,
		)
		if coreErr != nil {
			return nil, false, coreErr
		}
	}

	if len(s.wrapKey) > 0 {
		clear(s.wrapKey)
	}
	s.wrapKey = make([]byte, len(wrapKey))
	copy(s.wrapKey, wrapKey)
	clearKeySlice(s.fallbackPATPeppers)
	clearKeySlice(s.fallbackBackupPeppers)
	clearKeySlice(s.fallbackAuditChainKeys)
	clearKeySlice(s.fallbackReceiptKeys)
	s.fallbackPATPeppers = patFallbacks
	s.fallbackBackupPeppers = backupFallbacks
	s.fallbackAuditChainKeys = auditChainFallbacks
	s.fallbackReceiptKeys = receiptFallbacks
	s.keyRing = kr

	refreshInterval := s.activeRefreshInterval
	if refreshInterval <= 0 {
		refreshInterval = defaultKEKActiveRefreshInterval
	}

	// Wire on-demand KeyRing reload (on unknown KEKID miss) and periodic active KEK refresh
	// so multi-replica deployments transparently pick up KEKs rotated on peer replicas.
	kr.SetReloadFunc(func(_ uint32) error {
		return s.reloadKeyRingFromStore(context.Background(), kr)
	})
	kr.SetActiveRefreshFunc(func() error {
		return s.reloadKeyRingFromStore(context.Background(), kr)
	}, refreshInterval)
	kr.MarkActiveRefreshed()

	return kr, rewrapped, nil
}

func (s *CryptoService) bootstrapKeyRingCore(
	keyStore EncryptionKeyStore,
	settingsStore CryptoSettingsStore,
	dataStore ManifestDataStore,
	wrapKey, masterKey, previousMasterKey []byte,
) (
	kr *appcrypto.KeyRing,
	rewrapped bool,
	patFallbacks [][]byte,
	backupFallbacks [][]byte,
	auditChainFallbacks [][]byte,
	receiptFallbacks [][]byte,
	err error,
) {
	rows, err := keyStore.FindAll()
	if err != nil {
		return nil, false, nil, nil, nil, nil, fmt.Errorf("crypto service: load encryption keys: %w", err)
	}

	hasDistinctPrev := len(previousMasterKey) == 32 && !bytes.Equal(previousMasterKey, masterKey)

	if len(rows) == 0 {
		// Case A: fresh v2.3.0 boot or first upgrade from v2.0-v2.2.
		legacySourceMaster := masterKey
		if hasDistinctPrev {
			legacySourceMaster = previousMasterKey
		}

		legacyFileKEK, err := appcrypto.DeriveSubkey(legacySourceMaster, appcrypto.PurposeFileKEK)
		if err != nil {
			return nil, false, nil, nil, nil, nil, fmt.Errorf("crypto service: derive legacy file KEK: %w", err)
		}
		defer clear(legacyFileKEK)

		wrapped, err := appcrypto.WrapKEK(wrapKey, 0, legacyFileKEK)
		if err != nil {
			return nil, false, nil, nil, nil, nil, fmt.Errorf("crypto service: wrap initial KEK 0: %w", err)
		}

		if hasDistinctPrev {
			if err := s.reencryptUserTOTPSecretsWithStore(dataStore, previousMasterKey, masterKey); err != nil {
				return nil, false, nil, nil, nil, nil, fmt.Errorf("crypto service: re-encrypt user TOTP secrets: %w", err)
			}
			if err := s.reencryptNotificationSecretsWithStore(settingsStore, previousMasterKey, masterKey); err != nil {
				return nil, false, nil, nil, nil, nil, fmt.Errorf("crypto service: re-encrypt notification secrets: %w", err)
			}
			rewrapped = true
		}

		now := s.now().UTC()
		initialRow := &models.EncryptionKey{
			KEKID:      0,
			WrappedKEK: wrapped,
			IsActive:   true,
			CreatedAt:  now,
		}
		if err := keyStore.Create(initialRow); err != nil {
			return nil, false, nil, nil, nil, nil, fmt.Errorf("crypto service: persist initial KEK 0: %w", err)
		}

		kr, err = appcrypto.NewKeyRing(0, legacyFileKEK)
		if err != nil {
			return nil, false, nil, nil, nil, nil, fmt.Errorf("crypto service: initialize keyring: %w", err)
		}
	} else {
		// Case B: existing versioned KEK rows.
		unwrapped, unwrapErr := unwrapAllKEKs(wrapKey, rows)
		defer func() {
			clearKEKMap(unwrapped)
		}()

		if unwrapErr != nil {
			clearKEKMap(unwrapped)
			if !hasDistinctPrev {
				return nil, false, nil, nil, nil, nil, fmt.Errorf("crypto service: unwrap encryption keys with current ENCRYPTION_KEY: %w", unwrapErr)
			}

			prevWrapKey, err := appcrypto.DeriveSubkey(previousMasterKey, appcrypto.PurposeKEKWrap)
			if err != nil {
				return nil, false, nil, nil, nil, nil, fmt.Errorf("crypto service: derive previous KEK wrap key: %w", err)
			}
			defer clear(prevWrapKey)

			unwrapped, err = unwrapAllKEKs(prevWrapKey, rows)
			if err != nil {
				return nil, false, nil, nil, nil, nil, fmt.Errorf("crypto service: unwrap encryption keys with ENCRYPTION_KEY_PREVIOUS: %w", err)
			}

			updates := make(map[uint32]string, len(rows))
			for _, row := range rows {
				reWrapped, err := appcrypto.WrapKEK(wrapKey, row.KEKID, unwrapped[row.KEKID])
				if err != nil {
					return nil, false, nil, nil, nil, nil, fmt.Errorf("crypto service: re-wrap KEK %d: %w", row.KEKID, err)
				}
				updates[row.KEKID] = reWrapped
			}

			// Re-encrypt user TOTP secrets and notification secrets before committing KEK re-wrap
			// so a partial failure remains cleanly retryable on the next startup.
			if err := s.reencryptUserTOTPSecretsWithStore(dataStore, previousMasterKey, masterKey); err != nil {
				return nil, false, nil, nil, nil, nil, fmt.Errorf("crypto service: re-encrypt user TOTP secrets: %w", err)
			}
			if err := s.reencryptNotificationSecretsWithStore(settingsStore, previousMasterKey, masterKey); err != nil {
				return nil, false, nil, nil, nil, nil, fmt.Errorf("crypto service: re-encrypt notification secrets: %w", err)
			}

			if err := keyStore.UpdateWrappedBulk(updates); err != nil {
				return nil, false, nil, nil, nil, nil, fmt.Errorf("crypto service: persist re-wrapped KEKs: %w", err)
			}
			rewrapped = true
		} else if hasDistinctPrev {
			// Ensure any notification secrets still encrypted under previousMasterKey (or legacy plaintext)
			// are migrated even if KEKs were already re-wrapped.
			if err := s.reencryptNotificationSecretsWithStore(settingsStore, previousMasterKey, masterKey); err != nil {
				return nil, false, nil, nil, nil, nil, fmt.Errorf("crypto service: re-encrypt notification secrets: %w", err)
			}
		}

		activeID := selectActiveKEKID(rows)
		kr, err = appcrypto.NewKeyRing(activeID, unwrapped[activeID])
		if err != nil {
			return nil, false, nil, nil, nil, nil, fmt.Errorf("crypto service: initialize keyring with active KEK %d: %w", activeID, err)
		}
		for _, row := range rows {
			if row.KEKID == activeID {
				continue
			}
			if err := kr.Add(row.KEKID, unwrapped[row.KEKID], false); err != nil {
				return nil, false, nil, nil, nil, nil, fmt.Errorf("crypto service: add KEK %d to keyring: %w", row.KEKID, err)
			}
		}
	}

	patFallbacks, backupFallbacks, auditChainFallbacks, receiptFallbacks, err = s.syncLegacyHMACPeppersWithStore(
		settingsStore,
		wrapKey,
		masterKey,
		previousMasterKey,
		rewrapped,
	)
	if err != nil {
		return nil, false, nil, nil, nil, nil, fmt.Errorf("crypto service: sync legacy HMAC peppers: %w", err)
	}

	return kr, rewrapped, patFallbacks, backupFallbacks, auditChainFallbacks, receiptFallbacks, nil
}

// reloadKeyRingFromStore reloads encryption_keys from the backing store, unwraps any
// KEK versions missing from targetRing using the stored master wrap key, and updates
// targetRing in-place (activating the latest active KEKID if rotated by another replica).
func (s *CryptoService) reloadKeyRingFromStore(ctx context.Context, targetRing *appcrypto.KeyRing) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if s == nil || targetRing == nil || (s.keyStore == nil && s.db == nil) {
		return ErrKeyRingNotInitialized
	}

	s.mu.Lock()
	if len(s.wrapKey) != 32 {
		s.mu.Unlock()
		return ErrKeyRingNotInitialized
	}
	wrapKeyCopy := make([]byte, len(s.wrapKey))
	copy(wrapKeyCopy, s.wrapKey)
	db := s.db
	s.mu.Unlock()
	defer clear(wrapKeyCopy)

	var (
		rows []models.EncryptionKey
		err  error
	)
	if db != nil && (s.keyStore == nil || isEncryptionKeyRepo(s.keyStore)) {
		qDB := db
		if ctx != nil {
			qDB = db.WithContext(ctx)
		}
		err = qDB.Order("kek_id ASC").Find(&rows).Error
	} else {
		rows, err = s.keyStore.FindAll()
	}
	if err != nil {
		return fmt.Errorf("crypto service: reload encryption keys: %w", err)
	}
	if len(rows) == 0 {
		targetRing.MarkActiveRefreshed()
		return nil
	}

	activeID := selectActiveKEKID(rows)
	curActiveID := targetRing.ActiveID()

	existingSet := make(map[uint32]struct{})
	for _, id := range targetRing.IDs() {
		existingSet[id] = struct{}{}
	}

	for _, row := range rows {
		_, exists := existingSet[row.KEKID]
		needActivate := row.KEKID == activeID && curActiveID != activeID
		if exists && !needActivate {
			continue
		}
		rawKEK, err := appcrypto.UnwrapKEK(wrapKeyCopy, row.KEKID, row.WrappedKEK)
		if err != nil {
			return fmt.Errorf("crypto service: unwrap reloaded KEK %d: %w", row.KEKID, err)
		}
		addErr := targetRing.Add(row.KEKID, rawKEK, row.KEKID == activeID)
		clear(rawKEK)
		if addErr != nil {
			return fmt.Errorf("crypto service: add reloaded KEK %d: %w", row.KEKID, addErr)
		}
		existingSet[row.KEKID] = struct{}{}
		if row.KEKID == activeID {
			curActiveID = activeID
		}
	}
	targetRing.MarkActiveRefreshed()
	return nil
}

func isEncryptionKeyRepo(store EncryptionKeyStore) bool {
	_, ok := store.(*repositories.EncryptionKeyRepository)
	return ok
}

func computeNextKEKID(rows []models.EncryptionKey, ringIDs []uint32) (uint32, error) {
	var (
		maxID  uint32
		hasAny bool
	)
	for _, row := range rows {
		if !hasAny || row.KEKID > maxID {
			maxID = row.KEKID
			hasAny = true
		}
	}
	for _, id := range ringIDs {
		if !hasAny || id > maxID {
			maxID = id
			hasAny = true
		}
	}

	var nextID uint32 = 1
	if hasAny {
		if maxID == math.MaxUint32 {
			return 0, errors.New("crypto service: KEK ID space exhausted")
		}
		nextID = maxID + 1
		if nextID < 1 {
			nextID = 1
		}
	}
	return nextID, nil
}

// RotateActiveKEK generates a new random 32-byte KEK with KEKID = max(existing) + 1 (at least 1),
// wraps it under the current master wrap key, persists it atomically as active, and activates it
// in the live KeyRing in O(1) without touching any existing files.
// When a *gorm.DB is attached via SetDB, maxID calculation and insert execute inside a single
// DB transaction guarded by pg_advisory_xact_lock(40400003) on PostgreSQL so concurrent replicas
// cannot collide on the primary key.
func (s *CryptoService) RotateActiveKEK(ctx context.Context) (*RotateKEKResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.keyStore == nil && s.db == nil {
		return nil, errors.New("crypto service: encryption key store is nil")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.keyRing == nil || len(s.wrapKey) != 32 {
		return nil, ErrKeyRingNotInitialized
	}

	rawKEK, err := appcrypto.GenerateRandomKEK()
	if err != nil {
		return nil, fmt.Errorf("crypto service: generate random KEK: %w", err)
	}
	defer clear(rawKEK)

	var (
		nextID     uint32
		newRow     *models.EncryptionKey
		remoteRows []models.EncryptionKey
		now        = s.now().UTC()
	)

	if s.db != nil {
		if err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			if tx.Dialector != nil && tx.Dialector.Name() == "postgres" {
				if err := tx.Exec("SELECT pg_advisory_xact_lock(?)", kekRotationAdvisoryLockID).Error; err != nil {
					return fmt.Errorf("crypto service: acquire KEK rotation advisory lock: %w", err)
				}
			}

			var rows []models.EncryptionKey
			if err := tx.Order("kek_id ASC").Find(&rows).Error; err != nil {
				return fmt.Errorf("crypto service: list encryption keys: %w", err)
			}

			computedID, idErr := computeNextKEKID(rows, s.keyRing.IDs())
			if idErr != nil {
				return idErr
			}
			wrapped, wrapErr := appcrypto.WrapKEK(s.wrapKey, computedID, rawKEK)
			if wrapErr != nil {
				return fmt.Errorf("crypto service: wrap new KEK %d: %w", computedID, wrapErr)
			}

			if err := tx.Model(&models.EncryptionKey{}).
				Where("is_active = ?", true).
				Updates(map[string]any{
					"is_active":  false,
					"rotated_at": now,
				}).Error; err != nil {
				return fmt.Errorf("crypto service: deactivate active KEKs: %w", err)
			}

			candidate := &models.EncryptionKey{
				KEKID:      computedID,
				WrappedKEK: wrapped,
				IsActive:   true,
				CreatedAt:  now,
			}
			if err := tx.Create(candidate).Error; err != nil {
				return fmt.Errorf("crypto service: persist rotated KEK %d: %w", computedID, err)
			}

			nextID = computedID
			newRow = candidate
			remoteRows = rows
			return nil
		}); err != nil {
			return nil, err
		}
	} else {
		rows, err := s.keyStore.FindAll()
		if err != nil {
			return nil, fmt.Errorf("crypto service: list encryption keys: %w", err)
		}
		computedID, err := computeNextKEKID(rows, s.keyRing.IDs())
		if err != nil {
			return nil, err
		}
		wrapped, err := appcrypto.WrapKEK(s.wrapKey, computedID, rawKEK)
		if err != nil {
			return nil, fmt.Errorf("crypto service: wrap new KEK %d: %w", computedID, err)
		}

		candidate := &models.EncryptionKey{
			KEKID:      computedID,
			WrappedKEK: wrapped,
			IsActive:   true,
			CreatedAt:  now,
		}
		if err := s.keyStore.RotateActivate(candidate); err != nil {
			return nil, fmt.Errorf("crypto service: persist rotated KEK %d: %w", computedID, err)
		}
		nextID = computedID
		newRow = candidate
		remoteRows = rows
	}

	// Hydrate any intermediate KEKs created by other replicas before activating nextID locally.
	existingSet := make(map[uint32]struct{})
	for _, id := range s.keyRing.IDs() {
		existingSet[id] = struct{}{}
	}
	for _, row := range remoteRows {
		if _, exists := existingSet[row.KEKID]; exists {
			continue
		}
		if otherRaw, unwrapErr := appcrypto.UnwrapKEK(s.wrapKey, row.KEKID, row.WrappedKEK); unwrapErr == nil {
			_ = s.keyRing.Add(row.KEKID, otherRaw, false)
			clear(otherRaw)
		}
	}

	if err := s.keyRing.Add(nextID, rawKEK, true); err != nil {
		return nil, fmt.Errorf("crypto service: activate rotated KEK %d in keyring: %w", nextID, err)
	}

	createdAt := newRow.CreatedAt
	if createdAt.IsZero() {
		createdAt = now
	}

	if s.audit != nil {
		actor := auditActorFromContext(ctx)
		s.audit.Record(actor.UserID, actor.Username, "admin.kek.rotate", fmt.Sprintf("kek:%d", nextID), actor.IP, map[string]any{
			"active_kek_id": nextID,
		})
	}

	return &RotateKEKResponse{
		ActiveKEKID: nextID,
		CreatedAt:   createdAt,
	}, nil
}

// GeneratePQRecoveryKeypair creates a fresh X25519 + ML-KEM-768 keypair, saves ONLY the
// public key to system_settings, and returns the private key once to the caller.
func (s *CryptoService) GeneratePQRecoveryKeypair() (*PQKeypairGenerateResponse, error) {
	if s.settingsStore == nil {
		return nil, errors.New("crypto service: settings store is nil")
	}

	priv, pub, err := appcrypto.GenerateHybridKeypair()
	if err != nil {
		return nil, fmt.Errorf("crypto service: generate PQ recovery keypair: %w", err)
	}
	defer priv.Zeroize()

	pubStr := pub.String()
	privStr := priv.String()
	fp := pub.Fingerprint()

	if err := s.settingsStore.Set(models.SettingPQRecoveryPublicKey, pubStr); err != nil {
		return nil, fmt.Errorf("crypto service: persist PQ recovery public key: %w", err)
	}

	if s.audit != nil {
		s.audit.Record(0, "system", "admin.pq_recovery.generate", "pq_recovery", "", map[string]any{
			"fingerprint": fp,
		})
	}

	return &PQKeypairGenerateResponse{
		PublicKey:   pubStr,
		PrivateKey:  privStr,
		Fingerprint: fp,
	}, nil
}

// SetPQRecoveryPublicKey validates and persists an offline-generated hybrid PQ public key
// (or clears it when publicKey is empty), returning the updated cryptographic status.
func (s *CryptoService) SetPQRecoveryPublicKey(publicKey string) (*CryptoStatusResponse, error) {
	return s.SetPQRecoveryPublicKeyWithContext(context.Background(), publicKey)
}

// SetPQRecoveryPublicKeyWithContext validates and persists an offline-generated hybrid PQ public key
// (or clears it when publicKey is empty), emitting an audit log with actor metadata from ctx.
func (s *CryptoService) SetPQRecoveryPublicKeyWithContext(ctx context.Context, publicKey string) (*CryptoStatusResponse, error) {
	if s.settingsStore == nil {
		return nil, errors.New("crypto service: settings store is nil")
	}

	trimmed := strings.TrimSpace(publicKey)
	if trimmed == "" {
		if err := s.settingsStore.Set(models.SettingPQRecoveryPublicKey, ""); err != nil {
			return nil, fmt.Errorf("crypto service: clear PQ recovery public key: %w", err)
		}
		if s.audit != nil {
			actor := auditActorFromContext(ctx)
			s.audit.Record(actor.UserID, actor.Username, "admin.pq_recovery.clear", "pq_recovery", actor.IP, nil)
		}
	} else {
		pub, err := appcrypto.ParseHybridPublicKey(trimmed)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid post-quantum recovery public key: %v", ErrInvalidInput, err)
		}
		if err := s.settingsStore.Set(models.SettingPQRecoveryPublicKey, pub.String()); err != nil {
			return nil, fmt.Errorf("crypto service: save PQ recovery public key: %w", err)
		}
		if s.audit != nil {
			actor := auditActorFromContext(ctx)
			s.audit.Record(actor.UserID, actor.Username, "admin.pq_recovery.set", "pq_recovery", actor.IP, map[string]any{
				"fingerprint": pub.Fingerprint(),
			})
		}
	}

	statusCtx, cancel := context.WithTimeout(context.Background(), statusFallbackTimeout)
	defer cancel()
	return s.GetCryptoStatus(statusCtx)
}

// SyncManifest serializes all KEKs, users, active files, and file versions into a gzip-compressed
// JSON RescueManifest, seals it with the configured X25519 + ML-KEM-768 recovery public key, and
// writes the ciphertext to _0x40/manifest.enc in object storage.
func (s *CryptoService) SyncManifest(ctx context.Context) (*ManifestSyncResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.settingsStore == nil {
		return nil, errors.New("crypto service: settings store is nil")
	}
	if s.storageBackend == nil {
		return nil, errors.New("crypto service: storage backend is nil")
	}
	if s.dataStore == nil {
		return nil, errors.New("crypto service: manifest data store is nil")
	}

	s.syncManifestMu.Lock()
	defer s.syncManifestMu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	workCtx, workCancel := context.WithCancelCause(ctx)
	defer workCancel(nil)

	var (
		leaseLost     atomic.Bool
		stopHBOnce    sync.Once
		stopHeartbeat = func() {}
	)
	checkLeaseErr := func(err error) error {
		if leaseLost.Load() || errors.Is(context.Cause(workCtx), ErrManifestSyncLeaseLost) {
			return ErrManifestSyncLeaseLost
		}
		return err
	}

	s.mu.Lock()
	rdb := s.redisClient
	s.mu.Unlock()
	if rdb != nil {
		leaseToken := uuid.NewString()
		leaseTTL := s.effectiveManifestSyncLeaseTTL()
		acquireStart := time.Now()
		acquired, leaseErr := rdb.SetNX(workCtx, manifestSyncLeaseKey, leaseToken, leaseTTL).Result()
		if leaseErr != nil {
			return nil, fmt.Errorf("%w: %v", ErrManifestSyncUnavailable, leaseErr)
		}
		if !acquired {
			return nil, ErrManifestSyncInProgress
		}

		hbCtx, hbCancel := context.WithCancel(context.Background())
		hbDone := make(chan struct{})
		hbInterval := leaseTTL / 3
		if hbInterval < 10*time.Millisecond {
			hbInterval = 10 * time.Millisecond
		}
		preExpiryMargin := hbInterval / 2
		if preExpiryMargin < time.Millisecond {
			preExpiryMargin = time.Millisecond
		}
		ttlMs := leaseTTL.Milliseconds()
		if ttlMs < 1 {
			ttlMs = 1
		}
		ttlMsArg := strconv.FormatInt(ttlMs, 10)
		leaseExpiresAt := acquireStart.Add(leaseTTL)
		go func(expiresAt time.Time) {
			defer close(hbDone)
			cancelOnLoss := func(msg string) {
				if hbCtx.Err() != nil {
					return
				}
				log.Printf("%s", msg)
				leaseLost.Store(true)
				workCancel(ErrManifestSyncLeaseLost)
			}
			deadlineWait := time.Until(expiresAt) - preExpiryMargin
			if deadlineWait <= 0 {
				cancelOnLoss("Warning: manifest sync distributed lease expired before heartbeat start; cancelling sync")
				return
			}
			deadlineTimer := time.NewTimer(deadlineWait)
			defer deadlineTimer.Stop()
			ticker := time.NewTicker(hbInterval)
			defer ticker.Stop()
			for {
				select {
				case <-hbCtx.Done():
					return
				case <-workCtx.Done():
					return
				case <-deadlineTimer.C:
					cancelOnLoss("Warning: manifest sync distributed lease approaching expiry; cancelling sync")
					return
				case <-ticker.C:
					if hbCtx.Err() != nil {
						return
					}
					rem := time.Until(expiresAt)
					if rem <= preExpiryMargin {
						cancelOnLoss("Warning: manifest sync distributed lease approaching expiry; cancelling sync")
						return
					}
					callTimeout := 5 * time.Second
					if budget := rem - preExpiryMargin; budget < callTimeout {
						callTimeout = budget
					}
					if callTimeout < time.Millisecond {
						callTimeout = time.Millisecond
					}
					reqStart := time.Now()
					rCtx, rCancel := context.WithTimeout(hbCtx, callTimeout)
					renewed, renewErr := manifestSyncLeaseRenewScript.Run(rCtx, rdb, []string{manifestSyncLeaseKey}, leaseToken, ttlMsArg).Int64()
					rCancel()
					if hbCtx.Err() != nil {
						return
					}
					if renewErr != nil {
						log.Printf("Warning: failed to renew manifest sync distributed lease: %v", renewErr)
						if time.Until(expiresAt) <= preExpiryMargin {
							cancelOnLoss("Warning: manifest sync distributed lease approaching expiry during Redis outage; cancelling sync")
							return
						}
						continue
					}
					if renewed == 0 {
						cancelOnLoss("Warning: manifest sync distributed lease lost; cancelling sync")
						return
					}
					expiresAt = reqStart.Add(leaseTTL)
					nextWait := time.Until(expiresAt) - preExpiryMargin
					if nextWait <= 0 {
						cancelOnLoss("Warning: manifest sync distributed lease renewal exceeded lease lifetime; cancelling sync")
						return
					}
					deadlineTimer.Reset(nextWait)
				}
			}
		}(leaseExpiresAt)
		stopHeartbeat = func() {
			stopHBOnce.Do(func() {
				hbCancel()
				<-hbDone
			})
		}
		defer func() {
			stopHeartbeat()
			relCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = manifestSyncLeaseReleaseScript.Run(relCtx, rdb, []string{manifestSyncLeaseKey}, leaseToken).Err()
		}()
	}

	setting, err := s.settingsStore.Get(models.SettingPQRecoveryPublicKey)
	if err != nil {
		return nil, checkLeaseErr(fmt.Errorf("crypto service: read PQ recovery public key setting: %w", err))
	}
	if setting == nil || strings.TrimSpace(setting.Value) == "" {
		return nil, ErrPQRecoveryNotConfigured
	}

	pub, err := appcrypto.ParseHybridPublicKey(setting.Value)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid stored PQ recovery public key: %v", ErrInvalidInput, err)
	}

	kr := s.KeyRing()
	if kr == nil {
		return nil, ErrKeyRingNotInitialized
	}

	// Reload KEKs from the backing store BEFORE snapshotting so _0x40/manifest.enc
	// never omits a KEK rotated on another replica (P0-1).
	if err := s.reloadKeyRingFromStore(workCtx, kr); err != nil {
		return nil, checkLeaseErr(err)
	}

	kekSnap := kr.Snapshot()
	defer clearKEKMap(kekSnap)

	kekIDs := make([]uint32, 0, len(kekSnap))
	for id := range kekSnap {
		kekIDs = append(kekIDs, id)
	}
	slices.Sort(kekIDs)

	manifestKEKs := make([]RescueManifestKEK, 0, len(kekIDs))
	for _, id := range kekIDs {
		manifestKEKs = append(manifestKEKs, RescueManifestKEK{
			KEKID:  id,
			KeyB64: base64.StdEncoding.EncodeToString(kekSnap[id]),
		})
	}

	if err := workCtx.Err(); err != nil {
		return nil, checkLeaseErr(err)
	}
	users, err := s.dataStore.FindAllUsers()
	if err != nil {
		return nil, checkLeaseErr(fmt.Errorf("crypto service: load users for manifest: %w", err))
	}
	files, err := s.dataStore.FindAllActiveFilesForManifest()
	if err != nil {
		return nil, checkLeaseErr(fmt.Errorf("crypto service: load files for manifest: %w", err))
	}
	versions, err := s.dataStore.FindAllFileVersions()
	if err != nil {
		return nil, checkLeaseErr(fmt.Errorf("crypto service: load file versions for manifest: %w", err))
	}

	userByID := make(map[uint]models.User, len(users))
	manifestUsers := make([]RescueManifestUser, 0, len(users))
	for _, u := range users {
		userByID[u.ID] = u
		manifestUsers = append(manifestUsers, RescueManifestUser{
			ID:       u.ID,
			Username: u.Username,
			Email:    u.Email,
		})
	}

	fileByID := make(map[uuid.UUID]models.File, len(files))
	manifestFiles := make([]RescueManifestFile, 0, len(files))
	for _, f := range files {
		if f.MimeType == "inode/directory" {
			continue
		}
		fileByID[f.ID] = f
		username := ""
		if u, ok := userByID[f.UserID]; ok {
			username = u.Username
		}
		manifestFiles = append(manifestFiles, RescueManifestFile{
			ID:               f.ID.String(),
			UserID:           f.UserID,
			Username:         username,
			VirtualPath:      f.VirtualPath,
			OriginalName:     f.OriginalName,
			ObjectKey:        f.ObjectKey,
			SHA256:           f.SHA256,
			Size:             f.Size,
			MimeType:         f.MimeType,
			IsE2EE:           f.IsE2EE,
			PQKeyFingerprint: f.PQKeyFingerprint,
			CreatedAt:        f.CreatedAt.UTC(),
			UpdatedAt:        f.UpdatedAt.UTC(),
		})
	}

	manifestVersions := make([]RescueManifestVersion, 0, len(versions))
	for _, v := range versions {
		username := ""
		if u, ok := userByID[v.UserID]; ok {
			username = u.Username
		}
		virtualPath := "/"
		originalName := ""
		if parent, ok := fileByID[v.FileID]; ok {
			virtualPath = parent.VirtualPath
			originalName = parent.OriginalName
		}
		manifestVersions = append(manifestVersions, RescueManifestVersion{
			ID:            v.ID.String(),
			FileID:        v.FileID.String(),
			UserID:        v.UserID,
			Username:      username,
			VersionNumber: v.VersionNumber,
			VirtualPath:   virtualPath,
			OriginalName:  originalName,
			ObjectKey:     v.ObjectKey,
			SHA256:        v.SHA256,
			Size:          v.Size,
			CreatedAt:     v.CreatedAt.UTC(),
		})
	}

	now := s.now().UTC()
	manifest := RescueManifest{
		Format:          manifestFormatVersion,
		GeneratedAt:     now,
		InstanceVersion: cryptoInstanceVersion,
		StorageBackend:  s.storageBackend.Name(),
		KEKs:            manifestKEKs,
		Users:           manifestUsers,
		Files:           manifestFiles,
		Versions:        manifestVersions,
	}

	// Stream JSON encoding directly into gzip via io.Pipe so we never retain an
	// uncompressed plaintext JSON copy alongside the compressed payload in RAM.
	pr, pw := io.Pipe()
	encodeErrCh := make(chan error, 1)
	go func() {
		gzWriter := gzip.NewWriter(pw)
		enc := json.NewEncoder(gzWriter)
		enc.SetEscapeHTML(false)
		encErr := enc.Encode(&manifest)
		closeErr := gzWriter.Close()
		if encErr == nil {
			encErr = closeErr
		}
		_ = pw.CloseWithError(encErr)
		encodeErrCh <- encErr
	}()

	var gzBuf bytes.Buffer
	_, readErr := io.Copy(&gzBuf, pr)
	_ = pr.Close()
	encodeErr := <-encodeErrCh
	if encodeErr != nil {
		clear(gzBuf.Bytes())
		return nil, fmt.Errorf("crypto service: encode and compress rescue manifest: %w", encodeErr)
	}
	if readErr != nil {
		clear(gzBuf.Bytes())
		return nil, fmt.Errorf("crypto service: read compressed rescue manifest: %w", readErr)
	}
	gzBytes := gzBuf.Bytes()
	defer clear(gzBytes)

	sealed, err := appcrypto.SealHybrid(pub, appcrypto.PQManifestKEMContext, []byte(ManifestObjectKey), gzBytes)
	if err != nil {
		return nil, fmt.Errorf("crypto service: seal rescue manifest: %w", err)
	}

	if err := workCtx.Err(); err != nil {
		return nil, checkLeaseErr(err)
	}
	if err := s.storageBackend.Put(workCtx, ManifestObjectKey, bytes.NewReader(sealed), int64(len(sealed))); err != nil {
		return nil, checkLeaseErr(fmt.Errorf("crypto service: write %s: %w", ManifestObjectKey, err))
	}

	stopHeartbeat()
	if err := checkLeaseErr(nil); err != nil {
		return nil, err
	}

	syncedAt := now
	s.mu.Lock()
	s.lastManifestSync = &syncedAt
	s.mu.Unlock()

	if s.audit != nil {
		actor := auditActorFromContext(ctx)
		s.audit.Record(actor.UserID, actor.Username, "admin.manifest.sync", ManifestObjectKey, actor.IP, map[string]any{
			"size":           int64(len(sealed)),
			"files_count":    len(manifestFiles),
			"versions_count": len(manifestVersions),
			"keks_count":     len(manifestKEKs),
			"fingerprint":    pub.Fingerprint(),
		})
	}

	return &ManifestSyncResponse{
		ObjectKey:     ManifestObjectKey,
		Size:          int64(len(sealed)),
		FilesCount:    len(manifestFiles),
		VersionsCount: len(manifestVersions),
		KEKsCount:     len(manifestKEKs),
		SyncedAt:      syncedAt,
		Fingerprint:   pub.Fingerprint(),
	}, nil
}

// GetCryptoStatus returns sanitized cryptographic posture metadata, KEK version metadata
// (never wrapped or raw key material), PQ recovery key status, and _0x40/manifest.enc metadata.
func (s *CryptoService) GetCryptoStatus(ctx context.Context) (*CryptoStatusResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.mu.Lock()
	kr := s.keyRing
	var cachedSync *time.Time
	if s.lastManifestSync != nil {
		cp := *s.lastManifestSync
		cachedSync = &cp
	}
	s.mu.Unlock()

	kekInfos := make([]models.EncryptionKeyInfo, 0)
	var activeKEKID uint32

	if kr != nil && (s.keyStore != nil || s.db != nil) {
		if err := s.reloadKeyRingFromStore(ctx, kr); err != nil {
			return nil, err
		}
	}

	if s.keyStore != nil {
		rows, err := s.keyStore.FindAll()
		if err != nil {
			return nil, fmt.Errorf("crypto service: load encryption keys: %w", err)
		}
		kekInfos = make([]models.EncryptionKeyInfo, 0, len(rows))
		for _, row := range rows {
			kekInfos = append(kekInfos, row.ToInfo())
		}
		if len(rows) > 0 {
			activeKEKID = selectActiveKEKID(rows)
		}
	}
	if kr != nil {
		id, k := kr.Active()
		if len(k) > 0 {
			clear(k)
			activeKEKID = id
		}
	}

	var (
		pqConfigured  bool
		pqFingerprint string
		pqPubKey      string
	)
	if s.settingsStore != nil {
		setting, err := s.settingsStore.Get(models.SettingPQRecoveryPublicKey)
		if err != nil {
			return nil, fmt.Errorf("crypto service: load PQ recovery public key setting: %w", err)
		}
		if setting != nil && strings.TrimSpace(setting.Value) != "" {
			if pub, err := appcrypto.ParseHybridPublicKey(setting.Value); err == nil {
				pqConfigured = true
				pqFingerprint = pub.Fingerprint()
				pqPubKey = pub.String()
			}
		}
	}

	var (
		manifestExists    bool
		manifestSize      int64
		manifestUpdatedAt *time.Time
	)
	if s.storageBackend != nil {
		size, err := s.storageBackend.Stat(ctx, ManifestObjectKey)
		if err == nil {
			manifestExists = true
			manifestSize = size
			_ = s.storageBackend.List(ctx, manifestPrefix, func(obj storage.ObjectInfo) error {
				if obj.Key == ManifestObjectKey && !obj.LastModified.IsZero() {
					t := obj.LastModified.UTC()
					manifestUpdatedAt = &t
				}
				return nil
			})
			if manifestUpdatedAt == nil && cachedSync != nil {
				manifestUpdatedAt = cachedSync
			}
		} else if !errors.Is(err, storage.ErrNotFound) {
			return nil, fmt.Errorf("crypto service: stat %s: %w", ManifestObjectKey, err)
		}
	}

	return &CryptoStatusResponse{
		TLSPQCGroup:           cryptoTLSPQCGroup,
		AtRestCipher:          cryptoAtRestCipher,
		HybridKEM:             cryptoHybridKEMName,
		ActiveKEKID:           activeKEKID,
		TotalKEKVersions:      len(kekInfos),
		KEKVersions:           kekInfos,
		PQRecoveryConfigured:  pqConfigured,
		PQRecoveryFingerprint: pqFingerprint,
		PQRecoveryPublicKey:   pqPubKey,
		ManifestExists:        manifestExists,
		ManifestSize:          manifestSize,
		ManifestUpdatedAt:     manifestUpdatedAt,
	}, nil
}

// reencryptUserTOTPSecretsWithStore migrates all non-empty user TOTP secrets from
// HKDF(previousMasterKey, "totp-secret") to HKDF(newMasterKey, "totp-secret")
// using the exact AAD format ("totp:<user.ID>") used by AuthService.
// Already-migrated entries decryptable under newMasterKey are skipped for crash-safe retries.
func (s *CryptoService) reencryptUserTOTPSecretsWithStore(dataStore ManifestDataStore, previousMasterKey, newMasterKey []byte) error {
	if dataStore == nil {
		return nil
	}

	oldTOTPKey, err := appcrypto.DeriveSubkey(previousMasterKey, appcrypto.PurposeTOTPSecret)
	if err != nil {
		return fmt.Errorf("derive previous TOTP key: %w", err)
	}
	defer clear(oldTOTPKey)

	newTOTPKey, err := appcrypto.DeriveSubkey(newMasterKey, appcrypto.PurposeTOTPSecret)
	if err != nil {
		return fmt.Errorf("derive new TOTP key: %w", err)
	}
	defer clear(newTOTPKey)

	users, err := dataStore.FindAllUsers()
	if err != nil {
		return fmt.Errorf("load users: %w", err)
	}

	for i := range users {
		u := &users[i]
		if strings.TrimSpace(u.TOTPSecret) == "" {
			continue
		}

		aad := totpAAD(u.ID)
		plain, err := appcrypto.DecryptBytes(oldTOTPKey, aad, u.TOTPSecret)
		if err != nil {
			// Check if this user's TOTP secret was already re-encrypted on an earlier attempt.
			if already, checkErr := appcrypto.DecryptBytes(newTOTPKey, aad, u.TOTPSecret); checkErr == nil {
				clear(already)
				continue
			}
			return fmt.Errorf("decrypt TOTP secret for user %d: %w", u.ID, err)
		}

		reencrypted, encErr := appcrypto.EncryptBytes(newTOTPKey, aad, plain)
		clear(plain)
		if encErr != nil {
			return fmt.Errorf("encrypt TOTP secret for user %d: %w", u.ID, encErr)
		}

		u.TOTPSecret = reencrypted
		if err := dataStore.UpdateUser(u); err != nil {
			return fmt.Errorf("persist re-encrypted TOTP secret for user %d: %w", u.ID, err)
		}
	}

	return nil
}

// reencryptNotificationSecretsWithStore migrates encrypted (and legacy plaintext) notification secrets
// in system_settings from HKDF(previousMasterKey, "settings-secret-v1") to
// HKDF(newMasterKey, "settings-secret-v1") using AAD "setting:<key>".
// Already-migrated entries decryptable under newMasterKey are skipped for crash-safe retries.
func (s *CryptoService) reencryptNotificationSecretsWithStore(settingsStore CryptoSettingsStore, previousMasterKey, newMasterKey []byte) error {
	if settingsStore == nil {
		return nil
	}

	oldKey, err := appcrypto.DeriveSubkey(previousMasterKey, appcrypto.PurposeSettingsSecret)
	if err != nil {
		return fmt.Errorf("derive previous settings secret key: %w", err)
	}
	defer clear(oldKey)

	newKey, err := appcrypto.DeriveSubkey(newMasterKey, appcrypto.PurposeSettingsSecret)
	if err != nil {
		return fmt.Errorf("derive new settings secret key: %w", err)
	}
	defer clear(newKey)

	secretKeys := []string{
		models.SettingWebhookSecret,
		models.SettingTelegramBotToken,
	}

	for _, settingKey := range secretKeys {
		row, err := settingsStore.Get(settingKey)
		if err != nil {
			return fmt.Errorf("load setting %s: %w", settingKey, err)
		}
		if row == nil || strings.TrimSpace(row.Value) == "" {
			continue
		}

		trimmed := strings.TrimSpace(row.Value)
		aad := settingSecretAAD(settingKey)

		var plain []byte
		if strings.HasPrefix(trimmed, encryptedSettingPrefix) {
			encoded := strings.TrimPrefix(trimmed, encryptedSettingPrefix)
			plain, err = appcrypto.DecryptBytes(oldKey, aad, encoded)
			if err != nil {
				// Crash-safe retry: skip if already encrypted under newKey.
				if already, checkErr := appcrypto.DecryptBytes(newKey, aad, encoded); checkErr == nil {
					clear(already)
					continue
				}
				return fmt.Errorf("decrypt setting %s: %w", settingKey, err)
			}
		} else {
			// Legacy plaintext value stored prior to v2.6.2: encrypt under newKey.
			plain = []byte(trimmed)
		}

		reencrypted, encErr := appcrypto.EncryptBytes(newKey, aad, plain)
		clear(plain)
		if encErr != nil {
			return fmt.Errorf("encrypt setting %s: %w", settingKey, encErr)
		}
		if err := settingsStore.Set(settingKey, encryptedSettingPrefix+reencrypted); err != nil {
			return fmt.Errorf("persist re-encrypted setting %s: %w", settingKey, err)
		}
	}

	return nil
}

func unwrapAllKEKs(wrapKey []byte, rows []models.EncryptionKey) (map[uint32][]byte, error) {
	unwrapped := make(map[uint32][]byte, len(rows))
	for _, row := range rows {
		raw, err := appcrypto.UnwrapKEK(wrapKey, row.KEKID, row.WrappedKEK)
		if err != nil {
			clearKEKMap(unwrapped)
			return nil, fmt.Errorf("unwrap KEK %d: %w", row.KEKID, err)
		}
		unwrapped[row.KEKID] = raw
	}
	return unwrapped, nil
}

func selectActiveKEKID(rows []models.EncryptionKey) uint32 {
	var (
		activeID  uint32
		hasActive bool
		maxID     uint32
		hasAny    bool
	)
	for _, row := range rows {
		if !hasAny || row.KEKID > maxID {
			maxID = row.KEKID
			hasAny = true
		}
		if row.IsActive && (!hasActive || row.KEKID > activeID) {
			activeID = row.KEKID
			hasActive = true
		}
	}
	if hasActive {
		return activeID
	}
	return maxID
}

func clearKEKMap(m map[uint32][]byte) {
	for id, k := range m {
		clear(k)
		delete(m, id)
	}
}

type legacyHMACPeppersPayload struct {
	PATPeppers     []string `json:"pat_peppers,omitempty"`
	BackupPeppers  []string `json:"backup_peppers,omitempty"`
	AuditChainKeys []string `json:"audit_chain_keys,omitempty"`
	ReceiptKeys    []string `json:"receipt_keys,omitempty"`
}

// syncLegacyHMACPeppersWithStore preserves previous ENCRYPTION_KEY HMAC peppers (for PATs, 2FA
// backup codes, audit-chain-v1, and dropbox-receipt-v2) across O(1) master key rotations by storing
// them encrypted under wrapKey in system_settings. This guarantees existing PATs, backup codes,
// Drop-Box receipts, and historical audit chain entries continue verifying even after
// ENCRYPTION_KEY_PREVIOUS is removed from .env.
func (s *CryptoService) syncLegacyHMACPeppersWithStore(
	settingsStore CryptoSettingsStore,
	wrapKey, masterKey, previousMasterKey []byte,
	rewrapped bool,
) (patPeppers [][]byte, backupPeppers [][]byte, auditChainKeys [][]byte, receiptKeys [][]byte, err error) {
	curPAT, err := appcrypto.DeriveSubkey(masterKey, appcrypto.PurposePATPepper)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	defer clear(curPAT)

	curBackup, err := appcrypto.DeriveSubkey(masterKey, appcrypto.PurposeBackupPepper)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	defer clear(curBackup)

	curAuditChain, err := appcrypto.DeriveSubkey(masterKey, appcrypto.PurposeAuditChain)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	defer clear(curAuditChain)

	curReceiptKey, err := appcrypto.DeriveDropBoxReceiptKey(masterKey)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	defer clear(curReceiptKey)

	hasDistinctPrev := len(previousMasterKey) == 32 && !bytes.Equal(previousMasterKey, masterKey)

	var (
		storedExists      bool
		needRewrap        bool
		initialPATLen     int
		initialBakLen     int
		initialAuditLen   int
		initialReceiptLen int
	)

	if settingsStore != nil {
		setting, getErr := settingsStore.Get(models.SettingLegacyHMACPeppers)
		if getErr != nil {
			return nil, nil, nil, nil, fmt.Errorf("read legacy HMAC peppers setting: %w", getErr)
		}
		if setting != nil && strings.TrimSpace(setting.Value) != "" {
			storedExists = true
			var plain []byte
			if rewrapped && hasDistinctPrev {
				prevWrapKey, deriveErr := appcrypto.DeriveSubkey(previousMasterKey, appcrypto.PurposeKEKWrap)
				if deriveErr != nil {
					return nil, nil, nil, nil, fmt.Errorf("derive previous wrap key: %w", deriveErr)
				}
				plain, err = appcrypto.DecryptBytes(prevWrapKey, legacyHMACPeppersAAD, setting.Value)
				clear(prevWrapKey)
				if err != nil {
					// Support crash-safe retry if peppers were already re-wrapped under new wrapKey.
					plain, err = appcrypto.DecryptBytes(wrapKey, legacyHMACPeppersAAD, setting.Value)
				} else {
					needRewrap = true
				}
			} else {
				plain, err = appcrypto.DecryptBytes(wrapKey, legacyHMACPeppersAAD, setting.Value)
				if err != nil && hasDistinctPrev {
					prevWrapKey, deriveErr := appcrypto.DeriveSubkey(previousMasterKey, appcrypto.PurposeKEKWrap)
					if deriveErr == nil {
						if retryPlain, retryErr := appcrypto.DecryptBytes(prevWrapKey, legacyHMACPeppersAAD, setting.Value); retryErr == nil {
							plain = retryPlain
							err = nil
							needRewrap = true
						}
						clear(prevWrapKey)
					}
				}
			}
			if err != nil {
				return nil, nil, nil, nil, fmt.Errorf("decrypt legacy HMAC peppers: %w", err)
			}

			var decoded legacyHMACPeppersPayload
			unmarshalErr := json.Unmarshal(plain, &decoded)
			clear(plain)
			if unmarshalErr != nil {
				return nil, nil, nil, nil, fmt.Errorf("decode legacy HMAC peppers: %w", unmarshalErr)
			}

			for _, b64 := range decoded.PATPeppers {
				if raw, decErr := base64.StdEncoding.DecodeString(b64); decErr == nil && len(raw) == 32 {
					patPeppers = appendUniqueKey(patPeppers, curPAT, raw)
					clear(raw)
				}
			}
			for _, b64 := range decoded.BackupPeppers {
				if raw, decErr := base64.StdEncoding.DecodeString(b64); decErr == nil && len(raw) == 32 {
					backupPeppers = appendUniqueKey(backupPeppers, curBackup, raw)
					clear(raw)
				}
			}
			for _, b64 := range decoded.AuditChainKeys {
				if raw, decErr := base64.StdEncoding.DecodeString(b64); decErr == nil && len(raw) == 32 {
					auditChainKeys = appendUniqueKey(auditChainKeys, curAuditChain, raw)
					clear(raw)
				}
			}
			for _, b64 := range decoded.ReceiptKeys {
				if raw, decErr := base64.StdEncoding.DecodeString(b64); decErr == nil && len(raw) == 32 {
					receiptKeys = appendUniqueKey(receiptKeys, curReceiptKey, raw)
					clear(raw)
				}
			}
			initialPATLen = len(patPeppers)
			initialBakLen = len(backupPeppers)
			initialAuditLen = len(auditChainKeys)
			initialReceiptLen = len(receiptKeys)
		}
	}

	if hasDistinctPrev {
		prevPAT, deriveErr := appcrypto.DeriveSubkey(previousMasterKey, appcrypto.PurposePATPepper)
		if deriveErr != nil {
			clearKeySlice(patPeppers)
			clearKeySlice(backupPeppers)
			clearKeySlice(auditChainKeys)
			clearKeySlice(receiptKeys)
			return nil, nil, nil, nil, deriveErr
		}
		patPeppers = appendUniqueKey(patPeppers, curPAT, prevPAT)
		clear(prevPAT)

		prevBackup, deriveErr := appcrypto.DeriveSubkey(previousMasterKey, appcrypto.PurposeBackupPepper)
		if deriveErr != nil {
			clearKeySlice(patPeppers)
			clearKeySlice(backupPeppers)
			clearKeySlice(auditChainKeys)
			clearKeySlice(receiptKeys)
			return nil, nil, nil, nil, deriveErr
		}
		backupPeppers = appendUniqueKey(backupPeppers, curBackup, prevBackup)
		clear(prevBackup)

		prevAuditChain, deriveErr := appcrypto.DeriveSubkey(previousMasterKey, appcrypto.PurposeAuditChain)
		if deriveErr != nil {
			clearKeySlice(patPeppers)
			clearKeySlice(backupPeppers)
			clearKeySlice(auditChainKeys)
			clearKeySlice(receiptKeys)
			return nil, nil, nil, nil, deriveErr
		}
		auditChainKeys = appendUniqueKey(auditChainKeys, curAuditChain, prevAuditChain)
		clear(prevAuditChain)

		prevReceiptKey, deriveErr := appcrypto.DeriveDropBoxReceiptKey(previousMasterKey)
		if deriveErr != nil {
			clearKeySlice(patPeppers)
			clearKeySlice(backupPeppers)
			clearKeySlice(auditChainKeys)
			clearKeySlice(receiptKeys)
			return nil, nil, nil, nil, deriveErr
		}
		receiptKeys = appendUniqueKey(receiptKeys, curReceiptKey, prevReceiptKey)
		clear(prevReceiptKey)
	}

	shouldPersist := settingsStore != nil &&
		(len(patPeppers) > 0 || len(backupPeppers) > 0 || len(auditChainKeys) > 0 || len(receiptKeys) > 0) &&
		(rewrapped || needRewrap || !storedExists ||
			len(patPeppers) != initialPATLen ||
			len(backupPeppers) != initialBakLen ||
			len(auditChainKeys) != initialAuditLen ||
			len(receiptKeys) != initialReceiptLen)

	if shouldPersist {
		payload := legacyHMACPeppersPayload{
			PATPeppers:     make([]string, 0, len(patPeppers)),
			BackupPeppers:  make([]string, 0, len(backupPeppers)),
			AuditChainKeys: make([]string, 0, len(auditChainKeys)),
			ReceiptKeys:    make([]string, 0, len(receiptKeys)),
		}
		for _, p := range patPeppers {
			payload.PATPeppers = append(payload.PATPeppers, base64.StdEncoding.EncodeToString(p))
		}
		for _, p := range backupPeppers {
			payload.BackupPeppers = append(payload.BackupPeppers, base64.StdEncoding.EncodeToString(p))
		}
		for _, k := range auditChainKeys {
			payload.AuditChainKeys = append(payload.AuditChainKeys, base64.StdEncoding.EncodeToString(k))
		}
		for _, k := range receiptKeys {
			payload.ReceiptKeys = append(payload.ReceiptKeys, base64.StdEncoding.EncodeToString(k))
		}
		rawJSON, marshalErr := json.Marshal(payload)
		if marshalErr != nil {
			clearKeySlice(patPeppers)
			clearKeySlice(backupPeppers)
			clearKeySlice(auditChainKeys)
			clearKeySlice(receiptKeys)
			return nil, nil, nil, nil, fmt.Errorf("marshal legacy HMAC peppers: %w", marshalErr)
		}
		encrypted, encErr := appcrypto.EncryptBytes(wrapKey, legacyHMACPeppersAAD, rawJSON)
		clear(rawJSON)
		if encErr != nil {
			clearKeySlice(patPeppers)
			clearKeySlice(backupPeppers)
			clearKeySlice(auditChainKeys)
			clearKeySlice(receiptKeys)
			return nil, nil, nil, nil, fmt.Errorf("encrypt legacy HMAC peppers: %w", encErr)
		}
		if setErr := settingsStore.Set(models.SettingLegacyHMACPeppers, encrypted); setErr != nil {
			clearKeySlice(patPeppers)
			clearKeySlice(backupPeppers)
			clearKeySlice(auditChainKeys)
			clearKeySlice(receiptKeys)
			return nil, nil, nil, nil, fmt.Errorf("persist legacy HMAC peppers: %w", setErr)
		}
	}

	return patPeppers, backupPeppers, auditChainKeys, receiptKeys, nil
}
