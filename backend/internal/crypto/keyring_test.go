package crypto

import (
	"bytes"
	"encoding/base64"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestKeyRingBasicAndIsolation(t *testing.T) {
	k0 := mustRandomBytes(t, 32)
	k0Orig := append([]byte(nil), k0...)

	if _, err := NewKeyRing(0, make([]byte, 16)); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey for 16-byte key, got %v", err)
	}

	kr, err := NewKeyRing(0, k0)
	if err != nil {
		t.Fatalf("NewKeyRing failed: %v", err)
	}

	// Mutating caller's slice must not affect ring.
	k0[0] ^= 0xFF
	activeID, activeKey := kr.Active()
	if activeID != 0 || !bytes.Equal(activeKey, k0Orig) {
		t.Fatalf("Active() affected by caller mutation")
	}

	// Mutating slice returned by Active() or Key() or Snapshot() must not affect ring.
	activeKey[0] ^= 0xAA
	got0, ok := kr.Key(0)
	if !ok || !bytes.Equal(got0, k0Orig) {
		t.Fatal("Key(0) affected by mutation of Active() return value")
	}
	got0[1] ^= 0x55
	got0Again, ok := kr.Key(0)
	if !ok || !bytes.Equal(got0Again, k0Orig) {
		t.Fatal("Key(0) affected by mutation of previous Key() return value")
	}

	if _, ok := kr.Key(99); ok {
		t.Fatal("expected unknown KEKID 99 to return false")
	}

	// Add non-active and active keys in unsorted order.
	k5 := mustRandomBytes(t, 32)
	k2 := mustRandomBytes(t, 32)
	if err := kr.Add(5, k5, false); err != nil {
		t.Fatalf("Add(5, false) failed: %v", err)
	}
	if id, _ := kr.Active(); id != 0 {
		t.Fatalf("activeID=%d, want 0 after setActive=false", id)
	}
	if err := kr.Add(2, k2, true); err != nil {
		t.Fatalf("Add(2, true) failed: %v", err)
	}
	if id, key := kr.Active(); id != 2 || !bytes.Equal(key, k2) {
		t.Fatalf("activeID=%d mismatch after setActive=true", id)
	}
	if err := kr.Add(3, make([]byte, 31), true); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey for 31-byte key, got %v", err)
	}

	// IDs must be sorted ascending.
	wantIDs := []uint32{0, 2, 5}
	if gotIDs := kr.IDs(); !slices.Equal(gotIDs, wantIDs) {
		t.Fatalf("IDs()=%v, want %v", gotIDs, wantIDs)
	}

	// Snapshot deep-copy isolation.
	snap := kr.Snapshot()
	if len(snap) != 3 {
		t.Fatalf("Snapshot len=%d, want 3", len(snap))
	}
	if !bytes.Equal(snap[0], k0Orig) || !bytes.Equal(snap[2], k2) || !bytes.Equal(snap[5], k5) {
		t.Fatal("Snapshot key contents mismatch")
	}
	snap[2][0] ^= 0xFF
	if cur2, _ := kr.Key(2); !bytes.Equal(cur2, k2) {
		t.Fatal("Snapshot mutation leaked into KeyRing")
	}
}

func TestKeyRingConcurrentReadsAndLiveRotation(t *testing.T) {
	k0, err := GenerateRandomKEK()
	if err != nil {
		t.Fatalf("GenerateRandomKEK: %v", err)
	}
	kr, err := NewKeyRing(0, k0)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	const (
		numRotations = 50
		numReaders   = 8
	)

	var wg sync.WaitGroup
	stop := make(chan struct{})

	// Concurrent readers calling Active, Key, IDs, Snapshot continuously.
	for r := 0; r < numReaders; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					id, key := kr.Active()
					if len(key) != 32 {
						t.Errorf("Active() returned invalid key length %d for id %d", len(key), id)
						return
					}
					if k, ok := kr.Key(id); !ok || len(k) != 32 {
						t.Errorf("Key(%d) failed right after Active()", id)
						return
					}
					if k, ok := kr.Key(0); !ok || !bytes.Equal(k, k0) {
						t.Errorf("Key(0) missing or corrupted during live rotation")
						return
					}
					ids := kr.IDs()
					if !slices.IsSorted(ids) || len(ids) == 0 {
						t.Errorf("IDs() not sorted or empty: %v", ids)
						return
					}
					snap := kr.Snapshot()
					if len(snap) < len(ids) {
						t.Errorf("Snapshot shrunk unexpectedly")
						return
					}
				}
			}
		}()
	}

	// Concurrent writer rotating active KEK live.
	expectedKeys := map[uint32][]byte{0: k0}
	for id := uint32(1); id <= numRotations; id++ {
		nextKey, err := GenerateRandomKEK()
		if err != nil {
			t.Fatalf("GenerateRandomKEK(%d): %v", id, err)
		}
		expectedKeys[id] = nextKey
		if err := kr.Add(id, nextKey, true); err != nil {
			t.Fatalf("Add(%d): %v", id, err)
		}
	}

	close(stop)
	wg.Wait()

	activeID, activeKey := kr.Active()
	if activeID != numRotations || !bytes.Equal(activeKey, expectedKeys[numRotations]) {
		t.Fatalf("final activeID=%d, want %d", activeID, numRotations)
	}
	if len(kr.IDs()) != numRotations+1 {
		t.Fatalf("final IDs count=%d, want %d", len(kr.IDs()), numRotations+1)
	}
}

func TestWrapUnwrapKEK(t *testing.T) {
	masterKey := mustRandomBytes(t, 32)
	wrapKey, err := DeriveSubkey(masterKey, PurposeKEKWrap)
	if err != nil {
		t.Fatalf("DeriveSubkey(PurposeKEKWrap): %v", err)
	}
	wrongWrapKey := mustRandomBytes(t, 32)

	rawKEK, err := GenerateRandomKEK()
	if err != nil {
		t.Fatalf("GenerateRandomKEK: %v", err)
	}

	wrapped1, err := WrapKEK(wrapKey, 7, rawKEK)
	if err != nil {
		t.Fatalf("WrapKEK failed: %v", err)
	}
	wrapped2, err := WrapKEK(wrapKey, 7, rawKEK)
	if err != nil {
		t.Fatalf("WrapKEK second call failed: %v", err)
	}
	if wrapped1 == wrapped2 {
		t.Fatal("expected distinct wrapped KEKs due to random 12-byte nonce")
	}

	rawDecoded, err := base64.StdEncoding.DecodeString(wrapped1)
	if err != nil {
		t.Fatalf("wrapped KEK is not valid standard base64: %v", err)
	}
	if len(rawDecoded) != nonceSize+keySize+GCMTagSize {
		t.Fatalf("decoded wrapped KEK len=%d, want %d", len(rawDecoded), nonceSize+keySize+GCMTagSize)
	}

	got, err := UnwrapKEK(wrapKey, 7, wrapped1)
	if err != nil {
		t.Fatalf("UnwrapKEK failed: %v", err)
	}
	if !bytes.Equal(got, rawKEK) {
		t.Fatal("unwrapped KEK mismatch")
	}

	// Wrong KEKID (AAD binding must reject!).
	if _, err := UnwrapKEK(wrapKey, 8, wrapped1); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("wrong kekID: expected ErrAuthFailed, got %v", err)
	}

	// Wrong masterWrapKey must reject.
	if _, err := UnwrapKEK(wrongWrapKey, 7, wrapped1); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("wrong masterWrapKey: expected ErrAuthFailed, got %v", err)
	}

	// Tampered ciphertext must reject.
	tamperedBytes := append([]byte(nil), rawDecoded...)
	tamperedBytes[len(tamperedBytes)-1] ^= 0x01
	if _, err := UnwrapKEK(wrapKey, 7, base64.StdEncoding.EncodeToString(tamperedBytes)); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("tampered wrapped KEK: expected ErrAuthFailed, got %v", err)
	}

	// Wrapped payload of non-32B length must be rejected by UnwrapKEK.
	shortWrapped, err := EncryptBytes(wrapKey, "0x40-kek-v1:9", make([]byte, 16))
	if err != nil {
		t.Fatalf("EncryptBytes: %v", err)
	}
	if _, err := UnwrapKEK(wrapKey, 9, shortWrapped); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey for 16-byte unwrapped KEK, got %v", err)
	}

	// Invalid key lengths.
	if _, err := WrapKEK(make([]byte, 16), 1, rawKEK); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey for short wrapKey, got %v", err)
	}
	if _, err := WrapKEK(wrapKey, 1, make([]byte, 16)); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey for short rawKEK, got %v", err)
	}
	if _, err := UnwrapKEK(make([]byte, 16), 1, wrapped1); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey for short wrapKey in UnwrapKEK, got %v", err)
	}
}

func TestKeyRingOnDemandReloadAndNegativeCooldown(t *testing.T) {
	k0, err := GenerateRandomKEK()
	if err != nil {
		t.Fatalf("GenerateRandomKEK(0): %v", err)
	}
	k1, err := GenerateRandomKEK()
	if err != nil {
		t.Fatalf("GenerateRandomKEK(1): %v", err)
	}

	// Replica A has KEK 0 and KEK 1 (active=1); Replica B starts with only KEK 0.
	ringA, err := NewKeyRing(0, k0)
	if err != nil {
		t.Fatalf("NewKeyRing(A): %v", err)
	}
	if err := ringA.Add(1, k1, true); err != nil {
		t.Fatalf("ringA.Add(1): %v", err)
	}

	ringB, err := NewKeyRing(0, k0)
	if err != nil {
		t.Fatalf("NewKeyRing(B): %v", err)
	}
	ringB.reloadCooldown = 60 * time.Millisecond

	var reloadCalls atomic.Int32
	ringB.SetReloadFunc(func(kekID uint32) error {
		reloadCalls.Add(1)
		if kekID == 1 {
			return ringB.Add(1, k1, true)
		}
		return nil
	})

	// Replica A encrypts a stream under KEK 1; Replica B transparently reloads KEK 1 on first decrypt!
	plain := []byte("cross-replica rotated KEK payload")
	var ct bytes.Buffer
	if _, _, err := EncryptStreamWithKeyRing(ringA, "users/1/rotated.enc", int64(len(plain)), bytes.NewReader(plain), &ct); err != nil {
		t.Fatalf("EncryptStreamWithKeyRing(A): %v", err)
	}

	var dec bytes.Buffer
	if err := DecryptStreamWithKeyRing(ringB, "users/1/rotated.enc", bytes.NewReader(ct.Bytes()), &dec); err != nil {
		t.Fatalf("DecryptStreamWithKeyRing(B) failed to reload KEK 1: %v", err)
	}
	if !bytes.Equal(dec.Bytes(), plain) {
		t.Fatalf("decrypted payload mismatch after on-demand reload")
	}
	if got := reloadCalls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 reload call for KEK 1, got %d", got)
	}

	// Second read of KEK 1 hits local cache without invoking reload again.
	if got1, ok := ringB.Key(1); !ok || !bytes.Equal(got1, k1) {
		t.Fatalf("expected KEK 1 to be cached in ringB")
	}
	if got := reloadCalls.Load(); got != 1 {
		t.Fatalf("expected cached KEK 1 read not to reload, got %d calls", got)
	}

	// Flood of bogus KEKIDs is throttled by the negative cooldown so DB is only queried once per window.
	beforeBogus := reloadCalls.Load()
	for id := uint32(9000); id < 9050; id++ {
		if _, ok := ringB.Key(id); ok {
			t.Fatalf("unexpected hit for bogus KEKID %d", id)
		}
	}
	if got := reloadCalls.Load() - beforeBogus; got != 1 {
		t.Fatalf("expected bogus KEKID flood to trigger at most 1 reload during cooldown, got %d", got)
	}

	// After cooldown expires, a subsequent miss triggers reload again.
	time.Sleep(80 * time.Millisecond)
	if _, ok := ringB.Key(9999); ok {
		t.Fatalf("unexpected hit for bogus KEKID 9999")
	}
	if got := reloadCalls.Load() - beforeBogus; got != 2 {
		t.Fatalf("expected 1 more reload after cooldown expiry, got %d", got)
	}
}
