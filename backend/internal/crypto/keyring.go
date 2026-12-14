package crypto

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const (
	kekWrapAADPrefix             = "0x40-kek-v1:"
	defaultReloadCooldown        = 2 * time.Second
	defaultActiveRefreshInterval = 30 * time.Second
)

// KeyRing manages multiple versioned 32-byte KEKs indexed by KEKID together with
// an active KEKID for O(1) key rotation without re-encrypting existing streams.
type KeyRing struct {
	mu       sync.RWMutex
	activeID uint32
	keys     map[uint32][]byte

	reloadMu         sync.Mutex
	reloadFn         func(kekID uint32) error
	reloadCooldown   time.Duration
	lastMissReloadAt time.Time

	activeRefreshEnabled  atomic.Bool
	activeRefreshMu       sync.Mutex
	activeRefreshFn       func() error
	activeRefreshInterval time.Duration
	lastActiveRefreshAt   time.Time
	activeRefreshing      bool
}

// NewKeyRing creates a new KeyRing initialized with activeID and a deep copy of activeKey.
func NewKeyRing(activeID uint32, activeKey []byte) (*KeyRing, error) {
	if len(activeKey) != keySize {
		return nil, ErrInvalidKey
	}
	copied := make([]byte, keySize)
	copy(copied, activeKey)
	return &KeyRing{
		activeID: activeID,
		keys: map[uint32][]byte{
			activeID: copied,
		},
		reloadCooldown:        defaultReloadCooldown,
		activeRefreshInterval: defaultActiveRefreshInterval,
	}, nil
}

// SetReloadFunc registers an optional on-demand reload callback invoked when Key(kekID)
// misses the local map (for example, after another replica rotates the active KEK).
// Miss reloads are serialized with a mutex and throttled with a short negative cooldown
// (default 2s) so bogus or corrupted KEKIDs cannot hammer the database.
func (kr *KeyRing) SetReloadFunc(fn func(kekID uint32) error) {
	if kr == nil {
		return
	}
	kr.reloadMu.Lock()
	kr.reloadFn = fn
	kr.lastMissReloadAt = time.Time{}
	if kr.reloadCooldown <= 0 {
		kr.reloadCooldown = defaultReloadCooldown
	}
	kr.reloadMu.Unlock()
}

// SetActiveRefreshFunc registers an optional periodic refresh callback invoked by Active()
// and Snapshot() when at least interval has elapsed since the previous refresh (default 30s).
// Refreshes are non-reentrant and single-flight: while one goroutine refreshes from the store,
// concurrent readers immediately use the current in-memory ring without blocking or stampeding.
func (kr *KeyRing) SetActiveRefreshFunc(fn func() error, interval time.Duration) {
	if kr == nil {
		return
	}
	if interval <= 0 {
		interval = defaultActiveRefreshInterval
	}
	kr.activeRefreshMu.Lock()
	kr.activeRefreshFn = fn
	kr.activeRefreshInterval = interval
	kr.lastActiveRefreshAt = time.Time{}
	kr.activeRefreshEnabled.Store(fn != nil)
	kr.activeRefreshMu.Unlock()
}

// MarkActiveRefreshed resets the periodic refresh cooldown window to now (e.g., immediately
// after bootstrap or an explicit full keyring reload from the database).
func (kr *KeyRing) MarkActiveRefreshed() {
	if kr == nil {
		return
	}
	kr.activeRefreshMu.Lock()
	kr.lastActiveRefreshAt = time.Now()
	kr.activeRefreshMu.Unlock()
}

func (kr *KeyRing) maybeRefreshActive() {
	if kr == nil || !kr.activeRefreshEnabled.Load() {
		return
	}

	kr.activeRefreshMu.Lock()
	fn := kr.activeRefreshFn
	if fn == nil || kr.activeRefreshing {
		kr.activeRefreshMu.Unlock()
		return
	}
	interval := kr.activeRefreshInterval
	if interval <= 0 {
		interval = defaultActiveRefreshInterval
	}
	if !kr.lastActiveRefreshAt.IsZero() && time.Since(kr.lastActiveRefreshAt) < interval {
		kr.activeRefreshMu.Unlock()
		return
	}
	kr.activeRefreshing = true
	kr.activeRefreshMu.Unlock()

	defer func() {
		kr.activeRefreshMu.Lock()
		kr.lastActiveRefreshAt = time.Now()
		kr.activeRefreshing = false
		kr.activeRefreshMu.Unlock()
	}()

	_ = fn()
}

// ActiveID returns the currently active KEKID in memory without triggering a store refresh.
func (kr *KeyRing) ActiveID() uint32 {
	if kr == nil {
		return 0
	}
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	return kr.activeID
}

// Active returns the currently active KEKID and a fresh copy of its 32-byte key.
// When SetActiveRefreshFunc is configured and the refresh cooldown has elapsed, Active
// performs a single-flight refresh before reading the active KEK.
func (kr *KeyRing) Active() (kekID uint32, key []byte) {
	if kr == nil {
		return 0, nil
	}
	kr.maybeRefreshActive()

	kr.mu.RLock()
	defer kr.mu.RUnlock()

	k, ok := kr.keys[kr.activeID]
	if !ok {
		return kr.activeID, nil
	}
	out := make([]byte, len(k))
	copy(out, k)
	return kr.activeID, out
}

func (kr *KeyRing) lookupKey(kekID uint32) ([]byte, bool) {
	kr.mu.RLock()
	defer kr.mu.RUnlock()

	k, ok := kr.keys[kekID]
	if !ok {
		return nil, false
	}
	out := make([]byte, len(k))
	copy(out, k)
	return out, true
}

// Key returns a fresh copy of the 32-byte KEK for kekID, if present.
// When kekID is missing locally and a reload function is registered via SetReloadFunc,
// Key attempts a serialized, cooldown-throttled reload before returning false.
func (kr *KeyRing) Key(kekID uint32) ([]byte, bool) {
	if kr == nil {
		return nil, false
	}
	if out, ok := kr.lookupKey(kekID); ok {
		return out, true
	}

	kr.reloadMu.Lock()
	defer kr.reloadMu.Unlock()

	// Double-check after acquiring reloadMu in case another goroutine just loaded kekID.
	if out, ok := kr.lookupKey(kekID); ok {
		return out, true
	}
	if kr.reloadFn == nil {
		return nil, false
	}

	cooldown := kr.reloadCooldown
	if cooldown <= 0 {
		cooldown = defaultReloadCooldown
	}
	if !kr.lastMissReloadAt.IsZero() && time.Since(kr.lastMissReloadAt) < cooldown {
		return nil, false
	}

	_ = kr.reloadFn(kekID)

	if out, ok := kr.lookupKey(kekID); ok {
		kr.lastMissReloadAt = time.Time{}
		return out, true
	}
	kr.lastMissReloadAt = time.Now()
	return nil, false
}

// Add inserts or updates a 32-byte KEK version in the ring. When setActive is true,
// kekID becomes the active KEK for subsequent encryptions.
func (kr *KeyRing) Add(kekID uint32, key []byte, setActive bool) error {
	if kr == nil {
		return errors.New("crypto: keyring is nil")
	}
	if len(key) != keySize {
		return ErrInvalidKey
	}
	copied := make([]byte, keySize)
	copy(copied, key)

	kr.mu.Lock()
	defer kr.mu.Unlock()

	if kr.keys == nil {
		kr.keys = make(map[uint32][]byte)
	}
	if prev, exists := kr.keys[kekID]; exists {
		clear(prev)
	}
	kr.keys[kekID] = copied
	if setActive {
		kr.activeID = kekID
	}
	return nil
}

// IDs returns a sorted slice of all KEKIDs currently stored in the ring.
func (kr *KeyRing) IDs() []uint32 {
	if kr == nil {
		return nil
	}
	kr.mu.RLock()
	defer kr.mu.RUnlock()

	ids := make([]uint32, 0, len(kr.keys))
	for id := range kr.keys {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// Snapshot returns deep copies of all KEKs in the ring (e.g., for encrypted manifest export).
// When SetActiveRefreshFunc is configured and the refresh cooldown has elapsed, Snapshot
// performs a single-flight refresh before copying the key map.
func (kr *KeyRing) Snapshot() map[uint32][]byte {
	if kr == nil {
		return nil
	}
	kr.maybeRefreshActive()

	kr.mu.RLock()
	defer kr.mu.RUnlock()

	snap := make(map[uint32][]byte, len(kr.keys))
	for id, k := range kr.keys {
		cp := make([]byte, len(k))
		copy(cp, k)
		snap[id] = cp
	}
	return snap
}

// WrapKEK encrypts a 32-byte rawKEK using AES-256-GCM with masterWrapKey, a random 12-byte
// nonce, and AAD "0x40-kek-v1:<kekID>", returning standard base64 of nonce || gcmCT.
func WrapKEK(masterWrapKey []byte, kekID uint32, rawKEK []byte) (string, error) {
	if len(masterWrapKey) != keySize || len(rawKEK) != keySize {
		return "", ErrInvalidKey
	}
	aad := fmt.Sprintf("%s%d", kekWrapAADPrefix, kekID)
	return EncryptBytes(masterWrapKey, aad, rawKEK)
}

// UnwrapKEK decodes and decrypts a base64-encoded wrapped KEK produced by WrapKEK,
// verifying the KEKID AAD binding and 32-byte key length.
func UnwrapKEK(masterWrapKey []byte, kekID uint32, wrappedB64 string) ([]byte, error) {
	if len(masterWrapKey) != keySize {
		return nil, ErrInvalidKey
	}
	aad := fmt.Sprintf("%s%d", kekWrapAADPrefix, kekID)
	rawKEK, err := DecryptBytes(masterWrapKey, aad, wrappedB64)
	if err != nil {
		return nil, err
	}
	if len(rawKEK) != keySize {
		clear(rawKEK)
		return nil, ErrInvalidKey
	}
	return rawKEK, nil
}

// GenerateRandomKEK generates a cryptographically random 32-byte KEK.
func GenerateRandomKEK() ([]byte, error) {
	key := make([]byte, keySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		clear(key)
		return nil, fmt.Errorf("crypto: generate random KEK: %w", err)
	}
	if isAllZero(key) {
		return nil, errors.New("crypto: generated all-zero KEK")
	}
	return key, nil
}
