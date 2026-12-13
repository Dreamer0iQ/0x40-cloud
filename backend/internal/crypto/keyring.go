package crypto

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
)

const kekWrapAADPrefix = "0x40-kek-v1:"

// KeyRing manages multiple versioned 32-byte KEKs indexed by KEKID together with
// an active KEKID for O(1) key rotation without re-encrypting existing streams.
type KeyRing struct {
	mu       sync.RWMutex
	activeID uint32
	keys     map[uint32][]byte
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
	}, nil
}

// Active returns the currently active KEKID and a fresh copy of its 32-byte key.
func (kr *KeyRing) Active() (kekID uint32, key []byte) {
	if kr == nil {
		return 0, nil
	}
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

// Key returns a fresh copy of the 32-byte KEK for kekID, if present.
func (kr *KeyRing) Key(kekID uint32) ([]byte, bool) {
	if kr == nil {
		return nil, false
	}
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
func (kr *KeyRing) Snapshot() map[uint32][]byte {
	if kr == nil {
		return nil
	}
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
