package services

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	appcrypto "github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/alicebob/miniredis/v2"
	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

type memEncryptionKeyStore struct {
	mu   sync.Mutex
	keys map[uint32]models.EncryptionKey
}

func newMemEncryptionKeyStore() *memEncryptionKeyStore {
	return &memEncryptionKeyStore{
		keys: make(map[uint32]models.EncryptionKey),
	}
}

func (m *memEncryptionKeyStore) FindAll() ([]models.EncryptionKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	ids := make([]uint32, 0, len(m.keys))
	for id := range m.keys {
		ids = append(ids, id)
	}
	slices.Sort(ids)

	out := make([]models.EncryptionKey, 0, len(ids))
	for _, id := range ids {
		out = append(out, m.keys[id])
	}
	return out, nil
}

func (m *memEncryptionKeyStore) FindActive() (*models.EncryptionKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var found *models.EncryptionKey
	for _, k := range m.keys {
		if k.IsActive && (found == nil || k.KEKID > found.KEKID) {
			cp := k
			found = &cp
		}
	}
	if found == nil {
		return nil, gorm.ErrRecordNotFound
	}
	return found, nil
}

func (m *memEncryptionKeyStore) Create(k *models.EncryptionKey) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.keys[k.KEKID]; exists {
		return errors.New("duplicate kek_id")
	}
	m.keys[k.KEKID] = *k
	return nil
}

func (m *memEncryptionKeyStore) RotateActivate(newKey *models.EncryptionKey) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now().UTC()
	for id, k := range m.keys {
		if k.IsActive {
			k.IsActive = false
			t := now
			k.RotatedAt = &t
			m.keys[id] = k
		}
	}
	newKey.IsActive = true
	newKey.RotatedAt = nil
	if newKey.CreatedAt.IsZero() {
		newKey.CreatedAt = now
	}
	m.keys[newKey.KEKID] = *newKey
	return nil
}

func (m *memEncryptionKeyStore) UpdateWrappedBulk(updates map[uint32]string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	for id := range updates {
		if _, exists := m.keys[id]; !exists {
			return gorm.ErrRecordNotFound
		}
	}
	for id, wrapped := range updates {
		k := m.keys[id]
		k.WrappedKEK = wrapped
		m.keys[id] = k
	}
	return nil
}

type memCryptoSettingsStore struct {
	mu   sync.Mutex
	vals map[string]models.SystemSetting
}

func newMemCryptoSettingsStore() *memCryptoSettingsStore {
	return &memCryptoSettingsStore{
		vals: make(map[string]models.SystemSetting),
	}
}

func (m *memCryptoSettingsStore) Get(key string) (*models.SystemSetting, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	v, ok := m.vals[key]
	if !ok {
		return nil, nil
	}
	cp := v
	return &cp, nil
}

func (m *memCryptoSettingsStore) Set(key, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.vals[key] = models.SystemSetting{
		Key:       key,
		Value:     value,
		UpdatedAt: time.Now().UTC(),
	}
	return nil
}

type memManifestDataStore struct {
	mu       sync.Mutex
	users    map[uint]models.User
	files    []models.File
	versions []models.FileVersion
}

func newMemManifestDataStore() *memManifestDataStore {
	return &memManifestDataStore{
		users: make(map[uint]models.User),
	}
}

func (m *memManifestDataStore) FindAllUsers() ([]models.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	ids := make([]uint, 0, len(m.users))
	for id := range m.users {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	out := make([]models.User, 0, len(ids))
	for _, id := range ids {
		out = append(out, m.users[id])
	}
	return out, nil
}

func (m *memManifestDataStore) UpdateUser(user *models.User) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.users[user.ID] = *user
	return nil
}

func (m *memManifestDataStore) FindAllActiveFilesForManifest() ([]models.File, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	out := make([]models.File, len(m.files))
	copy(out, m.files)
	return out, nil
}

func (m *memManifestDataStore) FindAllFileVersions() ([]models.FileVersion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	out := make([]models.FileVersion, len(m.versions))
	copy(out, m.versions)
	return out, nil
}

func makeTestMasterKey(seed byte) []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = seed + byte(i)
	}
	return key
}

func encryptToLocalBackend(t *testing.T, backend *storage.LocalBackend, kr *appcrypto.KeyRing, objectKey string, plaintext []byte) (int64, string) {
	t.Helper()
	var buf bytes.Buffer
	encSize, shaHex, err := appcrypto.EncryptStreamWithKeyRing(kr, objectKey, int64(len(plaintext)), bytes.NewReader(plaintext), &buf)
	if err != nil {
		t.Fatalf("EncryptStreamWithKeyRing(%s): %v", objectKey, err)
	}
	if err := backend.Put(context.Background(), objectKey, bytes.NewReader(buf.Bytes()), encSize); err != nil {
		t.Fatalf("backend.Put(%s): %v", objectKey, err)
	}
	return encSize, shaHex
}

func decryptFromLocalBackend(t *testing.T, backend *storage.LocalBackend, kr *appcrypto.KeyRing, objectKey string) []byte {
	t.Helper()
	rc, _, err := backend.Get(context.Background(), objectKey)
	if err != nil {
		t.Fatalf("backend.Get(%s): %v", objectKey, err)
	}
	defer rc.Close()

	var out bytes.Buffer
	if err := appcrypto.DecryptStreamWithKeyRing(kr, objectKey, rc, &out); err != nil {
		t.Fatalf("DecryptStreamWithKeyRing(%s): %v", objectKey, err)
	}
	return out.Bytes()
}

func TestCryptoService_BootstrapRotateAndO1MasterKeyRewrap(t *testing.T) {
	ctx := context.Background()
	backend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}

	masterKey1 := makeTestMasterKey(0x11)
	masterKey2 := makeTestMasterKey(0x99)

	keyStore := newMemEncryptionKeyStore()
	settingsStore := newMemCryptoSettingsStore()
	dataStore := newMemManifestDataStore()

	// Seed Alice with an encrypted TOTP secret using the exact AuthService format, plus Bob without 2FA.
	oldTOTPKey, err := appcrypto.DeriveSubkey(masterKey1, appcrypto.PurposeTOTPSecret)
	if err != nil {
		t.Fatalf("DeriveSubkey(old TOTP): %v", err)
	}
	const alicePlainTOTP = "JBSWY3DPEHPK3PXP"
	aliceEncTOTP, err := appcrypto.EncryptBytes(oldTOTPKey, totpAAD(1), []byte(alicePlainTOTP))
	if err != nil {
		t.Fatalf("EncryptBytes(TOTP): %v", err)
	}
	dataStore.users[1] = models.User{
		ID:          1,
		Username:    "alice",
		Email:       "alice@example.com",
		TOTPSecret:  aliceEncTOTP,
		TOTPEnabled: true,
	}
	dataStore.users[2] = models.User{
		ID:       2,
		Username: "bob",
		Email:    "bob@example.com",
	}

	svc := NewCryptoServiceWithStores(keyStore, settingsStore, dataStore, backend)

	// 1. Fresh bootstrap creates KEK 0 from HKDF(masterKey1, "file-kek").
	kr, rewrapped, err := svc.BootstrapKeyRing(ctx, masterKey1, nil)
	if err != nil {
		t.Fatalf("BootstrapKeyRing(fresh): %v", err)
	}
	if rewrapped {
		t.Fatalf("expected rewrapped=false on fresh bootstrap")
	}
	activeID, kek0 := kr.Active()
	if activeID != 0 {
		t.Fatalf("expected active KEKID 0, got %d", activeID)
	}
	expectedLegacyKEK0, _ := appcrypto.DeriveSubkey(masterKey1, appcrypto.PurposeFileKEK)
	if !bytes.Equal(kek0, expectedLegacyKEK0) {
		t.Fatalf("KEK 0 does not match legacy HKDF(masterKey1, file-kek)")
	}

	// Encrypt file 0 under KEK 0.
	plain0 := []byte("file zero encrypted under KEK 0 — legacy compatibility payload")
	encryptToLocalBackend(t, backend, kr, "users/1/f0.enc", plain0)

	// 2. Live O(1) rotate to KEK 1 and encrypt file 1.
	rot1, err := svc.RotateActiveKEK(ctx)
	if err != nil {
		t.Fatalf("RotateActiveKEK #1: %v", err)
	}
	if rot1.ActiveKEKID != 1 {
		t.Fatalf("expected active KEKID 1 after first rotation, got %d", rot1.ActiveKEKID)
	}
	plain1 := bytes.Repeat([]byte("chunked-kek1-data-"), 5000)
	encryptToLocalBackend(t, backend, kr, "users/1/f1.enc", plain1)

	// 3. Live O(1) rotate to KEK 2 and encrypt file 2.
	rot2, err := svc.RotateActiveKEK(ctx)
	if err != nil {
		t.Fatalf("RotateActiveKEK #2: %v", err)
	}
	if rot2.ActiveKEKID != 2 {
		t.Fatalf("expected active KEKID 2 after second rotation, got %d", rot2.ActiveKEKID)
	}
	plain2 := []byte("file two encrypted under KEK 2")
	encryptToLocalBackend(t, backend, kr, "users/1/f2.enc", plain2)

	// Verify DB state before master rotation: 3 rows, only KEK 2 active.
	rowsBefore, _ := keyStore.FindAll()
	if len(rowsBefore) != 3 {
		t.Fatalf("expected 3 KEK rows, got %d", len(rowsBefore))
	}
	if rowsBefore[0].IsActive || rowsBefore[0].RotatedAt == nil {
		t.Fatalf("expected KEK 0 deactivated with RotatedAt set")
	}
	if rowsBefore[1].IsActive || rowsBefore[1].RotatedAt == nil {
		t.Fatalf("expected KEK 1 deactivated with RotatedAt set")
	}
	if !rowsBefore[2].IsActive || rowsBefore[2].RotatedAt != nil {
		t.Fatalf("expected KEK 2 active with nil RotatedAt")
	}

	// 4. Restart with NEW masterKey2 WITHOUT ENCRYPTION_KEY_PREVIOUS must fail closed.
	svcFail := NewCryptoServiceWithStores(keyStore, settingsStore, dataStore, backend)
	if _, _, err := svcFail.BootstrapKeyRing(ctx, masterKey2, nil); err == nil {
		t.Fatalf("expected BootstrapKeyRing to fail when masterKey changed without previousMasterKey")
	}

	// 5. O(1) Master Key Rotation: ENCRYPTION_KEY=masterKey2, ENCRYPTION_KEY_PREVIOUS=masterKey1.
	// v2.13.0: Re-wrapping existing KEKs under a new master key MUST also immediately mint and
	// activate a brand-new random KEKID++ (KEK 3) so newly uploaded files use fresh key material.
	_, kek2Before := kr.Active()
	svcRotated := NewCryptoServiceWithStores(keyStore, settingsStore, dataStore, backend)
	kr2, rewrapped, err := svcRotated.BootstrapKeyRing(ctx, masterKey2, masterKey1)
	if err != nil {
		t.Fatalf("BootstrapKeyRing(master rotation): %v", err)
	}
	if !rewrapped {
		t.Fatalf("expected rewrapped=true after master key rotation")
	}
	activeAfter, kek3Raw := kr2.Active()
	if activeAfter != 3 {
		t.Fatalf("expected fresh auto-rotated active KEKID 3 after master rotation, got %d", activeAfter)
	}
	if bytes.Equal(kek3Raw, kek2Before) {
		t.Fatalf("expected auto-rotated KEK 3 to contain fresh random key material distinct from KEK 2")
	}
	if ids := kr2.IDs(); !slices.Equal(ids, []uint32{0, 1, 2, 3}) {
		t.Fatalf("expected keyring IDs [0 1 2 3], got %v", ids)
	}

	// Verify Alice's TOTP secret was re-encrypted under masterKey2 and no longer decrypts under masterKey1.
	newTOTPKey, err := appcrypto.DeriveSubkey(masterKey2, appcrypto.PurposeTOTPSecret)
	if err != nil {
		t.Fatalf("DeriveSubkey(new TOTP): %v", err)
	}
	aliceUpdated := dataStore.users[1]
	if _, err := appcrypto.DecryptBytes(oldTOTPKey, totpAAD(1), aliceUpdated.TOTPSecret); err == nil {
		t.Fatalf("expected old TOTP key to fail after master key rotation")
	}
	decryptedTOTP, err := appcrypto.DecryptBytes(newTOTPKey, totpAAD(1), aliceUpdated.TOTPSecret)
	if err != nil {
		t.Fatalf("DecryptBytes(new TOTP): %v", err)
	}
	if string(decryptedTOTP) != alicePlainTOTP {
		t.Fatalf("TOTP secret mismatch: got %q, want %q", string(decryptedTOTP), alicePlainTOTP)
	}
	if dataStore.users[2].TOTPSecret != "" {
		t.Fatalf("expected bob's empty TOTP secret to remain empty")
	}

	// Verify EVERY encrypted file in storage decrypts cleanly under NEW masterKey2 without touching storage,
	// AND newly encrypted files use fresh KEK 3!
	if got := decryptFromLocalBackend(t, backend, kr2, "users/1/f0.enc"); !bytes.Equal(got, plain0) {
		t.Fatalf("file 0 plaintext mismatch after master key rotation")
	}
	if got := decryptFromLocalBackend(t, backend, kr2, "users/1/f1.enc"); !bytes.Equal(got, plain1) {
		t.Fatalf("file 1 plaintext mismatch after master key rotation")
	}
	if got := decryptFromLocalBackend(t, backend, kr2, "users/1/f2.enc"); !bytes.Equal(got, plain2) {
		t.Fatalf("file 2 plaintext mismatch after master key rotation")
	}
	plain3 := []byte("file three encrypted under fresh auto-rotated KEK 3")
	encryptToLocalBackend(t, backend, kr2, "users/1/f3.enc", plain3)

	// 6. Subsequent restarts with masterKey2 (with or without previousMasterKey still set) are idempotent
	// and MUST NOT mint extra KEKs once already wrapped under masterKey2.
	svcRestart1 := NewCryptoServiceWithStores(keyStore, settingsStore, dataStore, backend)
	krRestart, rewrapped, err := svcRestart1.BootstrapKeyRing(ctx, masterKey2, masterKey1)
	if err != nil {
		t.Fatalf("BootstrapKeyRing(idempotent restart with prev): %v", err)
	}
	if rewrapped {
		t.Fatalf("expected rewrapped=false when already wrapped under masterKey2")
	}
	if idRestart, _ := krRestart.Active(); idRestart != 3 {
		t.Fatalf("expected idempotent restart to preserve active KEKID 3, got %d", idRestart)
	}
	if ids := krRestart.IDs(); !slices.Equal(ids, []uint32{0, 1, 2, 3}) {
		t.Fatalf("expected idempotent restart keyring IDs [0 1 2 3], got %v", ids)
	}
	if got := decryptFromLocalBackend(t, backend, krRestart, "users/1/f2.enc"); !bytes.Equal(got, plain2) {
		t.Fatalf("file 2 decrypt failed on restart")
	}
	if got := decryptFromLocalBackend(t, backend, krRestart, "users/1/f3.enc"); !bytes.Equal(got, plain3) {
		t.Fatalf("file 3 decrypt failed on restart")
	}

	svcRestart2 := NewCryptoServiceWithStores(keyStore, settingsStore, dataStore, backend)
	if _, rewrapped, err := svcRestart2.BootstrapKeyRing(ctx, masterKey2, nil); err != nil || rewrapped {
		t.Fatalf("BootstrapKeyRing(normal restart after removing prev): err=%v rewrapped=%v", err, rewrapped)
	}
}

func TestCryptoService_UpgradeFromLegacyWithSimultaneousMasterRotation(t *testing.T) {
	ctx := context.Background()
	backend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}

	oldMaster := makeTestMasterKey(0x21)
	newMaster := makeTestMasterKey(0x77)

	// Simulate an existing v2.2 file encrypted with HKDF(oldMaster, "file-kek") and KEKID=0.
	oldFileKEK, err := appcrypto.DeriveSubkey(oldMaster, appcrypto.PurposeFileKEK)
	if err != nil {
		t.Fatalf("DeriveSubkey: %v", err)
	}
	legacyPlain := []byte("legacy v2.2 document before upgrading to v2.3.0")
	var legacyBuf bytes.Buffer
	encSize, _, err := appcrypto.EncryptStream(oldFileKEK, "users/1/legacy.enc", int64(len(legacyPlain)), bytes.NewReader(legacyPlain), &legacyBuf)
	if err != nil {
		t.Fatalf("EncryptStream: %v", err)
	}
	if err := backend.Put(ctx, "users/1/legacy.enc", bytes.NewReader(legacyBuf.Bytes()), encSize); err != nil {
		t.Fatalf("backend.Put: %v", err)
	}

	// Simulate an existing v2.2 user TOTP secret under oldMaster.
	oldTOTPKey, _ := appcrypto.DeriveSubkey(oldMaster, appcrypto.PurposeTOTPSecret)
	encTOTP, err := appcrypto.EncryptBytes(oldTOTPKey, totpAAD(1), []byte("LEGACY2FASECRET"))
	if err != nil {
		t.Fatalf("EncryptBytes: %v", err)
	}

	keyStore := newMemEncryptionKeyStore() // empty table = first v2.3.0 boot
	settingsStore := newMemCryptoSettingsStore()
	dataStore := newMemManifestDataStore()
	dataStore.users[1] = models.User{ID: 1, Username: "alice", Email: "alice@example.com", TOTPSecret: encTOTP, TOTPEnabled: true}

	svc := NewCryptoServiceWithStores(keyStore, settingsStore, dataStore, backend)
	kr, rewrapped, err := svc.BootstrapKeyRing(ctx, newMaster, oldMaster)
	if err != nil {
		t.Fatalf("BootstrapKeyRing(upgrade+rotate): %v", err)
	}
	if !rewrapped {
		t.Fatalf("expected rewrapped=true on upgrade with previousMasterKey")
	}
	if activeID, activeKEK := kr.Active(); activeID != 1 || bytes.Equal(activeKEK, oldFileKEK) {
		t.Fatalf("expected fresh auto-rotated active KEKID 1 distinct from oldFileKEK, got id=%d", activeID)
	}
	if ids := kr.IDs(); !slices.Equal(ids, []uint32{0, 1}) {
		t.Fatalf("expected keyring IDs [0 1], got %v", ids)
	}

	// Legacy file must decrypt under the bootstrapped KeyRing.
	if got := decryptFromLocalBackend(t, backend, kr, "users/1/legacy.enc"); !bytes.Equal(got, legacyPlain) {
		t.Fatalf("legacy file mismatch: got %q, want %q", got, legacyPlain)
	}

	// TOTP secret must now decrypt under newMaster.
	newTOTPKey, _ := appcrypto.DeriveSubkey(newMaster, appcrypto.PurposeTOTPSecret)
	gotTOTP, err := appcrypto.DecryptBytes(newTOTPKey, totpAAD(1), dataStore.users[1].TOTPSecret)
	if err != nil {
		t.Fatalf("DecryptBytes(new TOTP): %v", err)
	}
	if string(gotTOTP) != "LEGACY2FASECRET" {
		t.Fatalf("unexpected TOTP secret: %q", string(gotTOTP))
	}

	// Next boot with ONLY newMaster succeeds cleanly.
	svcNext := NewCryptoServiceWithStores(keyStore, settingsStore, dataStore, backend)
	krNext, rewrappedNext, err := svcNext.BootstrapKeyRing(ctx, newMaster, nil)
	if err != nil || rewrappedNext {
		t.Fatalf("subsequent boot failed: err=%v rewrapped=%v", err, rewrappedNext)
	}
	if got := decryptFromLocalBackend(t, backend, krNext, "users/1/legacy.enc"); !bytes.Equal(got, legacyPlain) {
		t.Fatalf("legacy file mismatch on subsequent boot")
	}
}

func TestCryptoService_PQRecoveryAndOfflineManifestRescue(t *testing.T) {
	ctx := context.Background()
	backend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}

	masterKey := makeTestMasterKey(0x42)
	keyStore := newMemEncryptionKeyStore()
	settingsStore := newMemCryptoSettingsStore()
	dataStore := newMemManifestDataStore()

	svc := NewCryptoServiceWithStores(keyStore, settingsStore, dataStore, backend)
	kr, _, err := svc.BootstrapKeyRing(ctx, masterKey, nil)
	if err != nil {
		t.Fatalf("BootstrapKeyRing: %v", err)
	}

	// Create version 1 under KEK 0.
	fileID := uuid.New()
	verID := uuid.New()
	v1Plain := []byte("report v1 content encrypted under KEK 0")
	v1Key := "users/1/report-v1.enc"
	v1EncSize, v1SHA := encryptToLocalBackend(t, backend, kr, v1Key, v1Plain)

	// Rotate to KEK 1 and create current file under KEK 1.
	if _, err := svc.RotateActiveKEK(ctx); err != nil {
		t.Fatalf("RotateActiveKEK: %v", err)
	}
	curPlain := []byte("report v2 latest content encrypted under KEK 1")
	curKey := "users/1/report-cur.enc"
	curEncSize, curSHA := encryptToLocalBackend(t, backend, kr, curKey, curPlain)

	// Also add an E2EE PQ file record.
	e2eePriv, e2eePub, err := appcrypto.GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair(e2ee): %v", err)
	}
	defer e2eePriv.Zeroize()
	e2eePlain := []byte("zero-knowledge dropbox payload")
	e2eeKey := "users/1/e2ee-drop.enc"
	var e2eeBuf bytes.Buffer
	e2eeEncSize, e2eeSHA, err := appcrypto.EncryptStreamPQ(e2eePub, e2eeKey, int64(len(e2eePlain)), bytes.NewReader(e2eePlain), &e2eeBuf)
	if err != nil {
		t.Fatalf("EncryptStreamPQ: %v", err)
	}
	if err := backend.Put(ctx, e2eeKey, bytes.NewReader(e2eeBuf.Bytes()), e2eeEncSize); err != nil {
		t.Fatalf("backend.Put(e2ee): %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	dataStore.users[1] = models.User{ID: 1, Username: "alice", Email: "alice@example.com"}
	dataStore.files = []models.File{
		{
			ID:            fileID,
			UserID:        1,
			VirtualPath:   "/Docs/",
			OriginalName:  "report.pdf",
			ObjectKey:     curKey,
			SHA256:        curSHA,
			Size:          int64(len(curPlain)),
			EncryptedSize: curEncSize,
			MimeType:      "application/pdf",
			CreatedAt:     now.Add(-time.Hour),
			UpdatedAt:     now,
		},
		{
			ID:               uuid.New(),
			UserID:           1,
			VirtualPath:      "/Inbox/",
			OriginalName:     "secret.txt",
			ObjectKey:        e2eeKey,
			SHA256:           e2eeSHA,
			Size:             int64(len(e2eePlain)),
			EncryptedSize:    e2eeEncSize,
			MimeType:         "text/plain",
			IsE2EE:           true,
			PQKeyFingerprint: e2eePub.Fingerprint(),
			CreatedAt:        now,
			UpdatedAt:        now,
		},
	}
	dataStore.versions = []models.FileVersion{
		{
			ID:            verID,
			FileID:        fileID,
			UserID:        1,
			VersionNumber: 1,
			ObjectKey:     v1Key,
			SHA256:        v1SHA,
			Size:          int64(len(v1Plain)),
			EncryptedSize: v1EncSize,
			CreatedAt:     now.Add(-time.Hour),
		},
	}

	// SyncManifest must fail when no PQ recovery public key is configured.
	if _, err := svc.SyncManifest(ctx); !errors.Is(err, ErrPQRecoveryNotConfigured) {
		t.Fatalf("expected ErrPQRecoveryNotConfigured, got %v", err)
	}

	// SetPQRecoveryPublicKey rejects malformed keys.
	if _, err := svc.SetPQRecoveryPublicKey("invalid-key-string"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid PQ public key, got %v", err)
	}

	// Generate PQ recovery keypair and ensure ONLY the public key is persisted.
	gen, err := svc.GeneratePQRecoveryKeypair()
	if err != nil {
		t.Fatalf("GeneratePQRecoveryKeypair: %v", err)
	}
	if !strings.HasPrefix(gen.PublicKey, appcrypto.HybridPubPrefix) {
		t.Fatalf("unexpected public key prefix: %q", gen.PublicKey)
	}
	if !strings.HasPrefix(gen.PrivateKey, appcrypto.HybridPrivPrefix) {
		t.Fatalf("unexpected private key prefix: %q", gen.PrivateKey)
	}
	if len(gen.Fingerprint) != 16 {
		t.Fatalf("expected 16-char fingerprint, got %q", gen.Fingerprint)
	}
	storedSetting, err := settingsStore.Get(models.SettingPQRecoveryPublicKey)
	if err != nil || storedSetting == nil || storedSetting.Value != gen.PublicKey {
		t.Fatalf("expected stored setting to equal public key, got %+v (err=%v)", storedSetting, err)
	}
	for k, v := range settingsStore.vals {
		if strings.Contains(v.Value, appcrypto.HybridPrivPrefix) || v.Value == gen.PrivateKey {
			t.Fatalf("private key leaked into settingsStore[%q]", k)
		}
	}

	// SyncManifest writes sealed _0x40/manifest.enc.
	syncRes, err := svc.SyncManifest(ctx)
	if err != nil {
		t.Fatalf("SyncManifest: %v", err)
	}
	if syncRes.ObjectKey != ManifestObjectKey {
		t.Fatalf("expected ObjectKey %q, got %q", ManifestObjectKey, syncRes.ObjectKey)
	}
	if syncRes.KEKsCount != 2 || syncRes.FilesCount != 2 || syncRes.VersionsCount != 1 {
		t.Fatalf("unexpected manifest counts: %+v", syncRes)
	}
	if syncRes.Fingerprint != gen.Fingerprint {
		t.Fatalf("fingerprint mismatch: got %q, want %q", syncRes.Fingerprint, gen.Fingerprint)
	}

	// Verify GetCryptoStatus reflects all state and never leaks key material.
	status, err := svc.GetCryptoStatus(ctx)
	if err != nil {
		t.Fatalf("GetCryptoStatus: %v", err)
	}
	if status.ActiveKEKID != 1 || status.TotalKEKVersions != 2 || len(status.KEKVersions) != 2 {
		t.Fatalf("unexpected KEK status: %+v", status)
	}
	if !status.PQRecoveryConfigured || status.PQRecoveryFingerprint != gen.Fingerprint || status.PQRecoveryPublicKey != gen.PublicKey {
		t.Fatalf("unexpected PQ status: %+v", status)
	}
	if !status.ManifestExists || status.ManifestSize != syncRes.Size || status.ManifestUpdatedAt == nil {
		t.Fatalf("unexpected manifest status: %+v", status)
	}
	statusJSON, err := json.Marshal(status)
	if err != nil {
		t.Fatalf("json.Marshal(status): %v", err)
	}
	if strings.Contains(string(statusJSON), "wrapped_kek") || strings.Contains(string(statusJSON), gen.PrivateKey) {
		t.Fatalf("status JSON leaked secret material: %s", string(statusJSON))
	}

	// OFFLINE RESCUE: open _0x40/manifest.enc with OpenHybrid, gunzip, parse, and decrypt 0X40V2 files!
	rc, sealedLen, err := backend.Get(ctx, ManifestObjectKey)
	if err != nil {
		t.Fatalf("backend.Get(%s): %v", ManifestObjectKey, err)
	}
	sealedBytes, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	if sealedLen != syncRes.Size || int64(len(sealedBytes)) != syncRes.Size {
		t.Fatalf("manifest size mismatch: stat=%d bytes=%d sync=%d", sealedLen, len(sealedBytes), syncRes.Size)
	}

	offlinePriv, err := appcrypto.ParseHybridPrivateKey(gen.PrivateKey)
	if err != nil {
		t.Fatalf("ParseHybridPrivateKey: %v", err)
	}
	defer offlinePriv.Zeroize()

	rawPayload, err := appcrypto.OpenHybrid(offlinePriv, appcrypto.PQManifestKEMContext, []byte(ManifestObjectKey), sealedBytes)
	if err != nil {
		t.Fatalf("OpenHybrid(manifest): %v", err)
	}
	if len(rawPayload) < 12 || string(rawPayload[:8]) != ManifestV2Magic {
		t.Fatalf("expected v2 manifest magic %q, got %q", ManifestV2Magic, string(rawPayload[:min(8, len(rawPayload))]))
	}
	hdrLen := binary.BigEndian.Uint32(rawPayload[8:12])
	if hdrLen == 0 || int(12+hdrLen) >= len(rawPayload) {
		t.Fatalf("invalid v2 manifest header length %d (payload=%d)", hdrLen, len(rawPayload))
	}
	var rawHeader RescueManifestHeader
	if err := json.Unmarshal(rawPayload[12:12+hdrLen], &rawHeader); err != nil {
		t.Fatalf("expected uncompressed v2 manifest header JSON: %v", err)
	}
	if len(rawHeader.KEKs) != 2 {
		t.Fatalf("expected 2 KEKs in uncompressed header, got %d", len(rawHeader.KEKs))
	}

	parsedManifest, err := ParseRescueManifestPayload(rawPayload)
	if err != nil {
		t.Fatalf("ParseRescueManifestPayload: %v", err)
	}
	manifest := *parsedManifest
	if manifest.Format != ManifestFormatVersionV2 || manifest.InstanceVersion != cryptoInstanceVersion || manifest.StorageBackend != "local" {
		t.Fatalf("unexpected manifest header: %+v", manifest)
	}
	if len(manifest.KEKs) != 2 || len(manifest.Users) != 1 || len(manifest.Files) != 2 || len(manifest.Versions) != 1 {
		t.Fatalf("unexpected manifest entries: keks=%d users=%d files=%d versions=%d",
			len(manifest.KEKs), len(manifest.Users), len(manifest.Files), len(manifest.Versions))
	}
	if manifest.Versions[0].VirtualPath != "/Docs/" || manifest.Versions[0].OriginalName != "report.pdf" || manifest.Versions[0].Username != "alice" {
		t.Fatalf("unexpected version metadata in manifest: %+v", manifest.Versions[0])
	}

	// Reconstruct KeyRing purely from manifest KEKs and decrypt both current (KEK 1) & version 1 (KEK 0).
	var rescueKR *appcrypto.KeyRing
	for i, mk := range manifest.KEKs {
		rawKEK, err := base64.StdEncoding.DecodeString(mk.KeyB64)
		if err != nil {
			t.Fatalf("decode manifest KEK %d: %v", mk.KEKID, err)
		}
		if i == 0 {
			rescueKR, err = appcrypto.NewKeyRing(mk.KEKID, rawKEK)
		} else {
			err = rescueKR.Add(mk.KEKID, rawKEK, false)
		}
		if err != nil {
			t.Fatalf("add manifest KEK %d to rescue keyring: %v", mk.KEKID, err)
		}
	}

	if gotCur := decryptFromLocalBackend(t, backend, rescueKR, manifest.Files[0].ObjectKey); !bytes.Equal(gotCur, curPlain) {
		t.Fatalf("rescued current file mismatch: got %q, want %q", gotCur, curPlain)
	}
	if gotV1 := decryptFromLocalBackend(t, backend, rescueKR, manifest.Versions[0].ObjectKey); !bytes.Equal(gotV1, v1Plain) {
		t.Fatalf("rescued version 1 file mismatch: got %q, want %q", gotV1, v1Plain)
	}

	// Clearing and setting an offline-generated public key via SetPQRecoveryPublicKey.
	clearedStatus, err := svc.SetPQRecoveryPublicKey("   ")
	if err != nil {
		t.Fatalf("SetPQRecoveryPublicKey(clear): %v", err)
	}
	if clearedStatus.PQRecoveryConfigured || clearedStatus.PQRecoveryPublicKey != "" || clearedStatus.PQRecoveryFingerprint != "" {
		t.Fatalf("expected cleared PQ recovery status, got %+v", clearedStatus)
	}

	offlineGenPriv, offlineGenPub, err := appcrypto.GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair(offline): %v", err)
	}
	defer offlineGenPriv.Zeroize()

	updatedStatus, err := svc.SetPQRecoveryPublicKey("  " + offlineGenPub.String() + "\n")
	if err != nil {
		t.Fatalf("SetPQRecoveryPublicKey(valid): %v", err)
	}
	if !updatedStatus.PQRecoveryConfigured || updatedStatus.PQRecoveryFingerprint != offlineGenPub.Fingerprint() {
		t.Fatalf("expected updated PQ recovery status, got %+v", updatedStatus)
	}
}

func TestCryptoService_ConcurrentRotateActiveKEK(t *testing.T) {
	ctx := context.Background()
	backend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	keyStore := newMemEncryptionKeyStore()
	settingsStore := newMemCryptoSettingsStore()
	dataStore := newMemManifestDataStore()

	svc := NewCryptoServiceWithStores(keyStore, settingsStore, dataStore, backend)
	if _, _, err := svc.BootstrapKeyRing(ctx, makeTestMasterKey(0x33), nil); err != nil {
		t.Fatalf("BootstrapKeyRing: %v", err)
	}

	const goroutines = 6
	var wg sync.WaitGroup
	idsCh := make(chan uint32, goroutines)
	errCh := make(chan error, goroutines)

	for range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := svc.RotateActiveKEK(ctx)
			if err != nil {
				errCh <- err
				return
			}
			idsCh <- res.ActiveKEKID
		}()
	}
	wg.Wait()
	close(idsCh)
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent RotateActiveKEK failed: %v", err)
	}

	seen := make(map[uint32]bool)
	for id := range idsCh {
		if seen[id] {
			t.Fatalf("duplicate KEKID %d allocated during concurrent rotation", id)
		}
		seen[id] = true
	}
	if len(seen) != goroutines {
		t.Fatalf("expected %d distinct rotated KEKIDs, got %d", goroutines, len(seen))
	}
	if len(svc.KeyRing().IDs()) != goroutines+1 {
		t.Fatalf("expected %d total KEKs in ring, got %d", goroutines+1, len(svc.KeyRing().IDs()))
	}
}

func TestCryptoService_HonestTLSPQCGroupLabel(t *testing.T) {
	ctx := context.Background()
	keyStore := newMemEncryptionKeyStore()
	settingsStore := newMemCryptoSettingsStore()
	svc := NewCryptoServiceWithStores(keyStore, settingsStore, nil, nil)
	if _, _, err := svc.BootstrapKeyRing(ctx, makeTestMasterKey(0x91), nil); err != nil {
		t.Fatalf("BootstrapKeyRing: %v", err)
	}

	status, err := svc.GetCryptoStatus(ctx)
	if err != nil {
		t.Fatalf("GetCryptoStatus: %v", err)
	}
	if status.TLSPQCGroup != "TLS 1.3 X25519MLKEM768 (when terminated via compatible reverse proxy)" {
		t.Fatalf("expected honest reverse-proxy TLS PQC label, got %q", status.TLSPQCGroup)
	}
}

func TestCryptoService_MultiReplicaOnDemandReloadAndDBRotation(t *testing.T) {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	if err := db.AutoMigrate(&models.EncryptionKey{}, &models.SystemSetting{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}

	backend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	masterKey := makeTestMasterKey(0x55)

	keyRepo := repositories.NewEncryptionKeyRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)

	// Replica A and Replica B boot with the same shared database and masterKey.
	replicaA := NewCryptoService(keyRepo, settingsRepo, nil, nil, nil, backend)
	replicaA.SetDB(db)
	ringA, _, err := replicaA.BootstrapKeyRing(ctx, masterKey, nil)
	if err != nil {
		t.Fatalf("Replica A BootstrapKeyRing: %v", err)
	}

	replicaB := NewCryptoService(keyRepo, settingsRepo, nil, nil, nil, backend)
	replicaB.SetDB(db)
	ringB, _, err := replicaB.BootstrapKeyRing(ctx, masterKey, nil)
	if err != nil {
		t.Fatalf("Replica B BootstrapKeyRing: %v", err)
	}

	// Replica A rotates active KEK to ID 1 and encrypts a new file under KEK 1.
	rot1, err := replicaA.RotateActiveKEK(ctx)
	if err != nil || rot1.ActiveKEKID != 1 {
		t.Fatalf("Replica A RotateActiveKEK: res=%+v err=%v", rot1, err)
	}
	plain1 := []byte("replica-A encrypted file under newly rotated KEK 1")
	encryptToLocalBackend(t, backend, ringA, "users/1/from-replica-a.enc", plain1)

	// Replica B has NOT been restarted or notified — its KeyRing only had KEK 0.
	// On first read, ringB transparently reloads KEK 1 from DB and decrypts cleanly!
	got := decryptFromLocalBackend(t, backend, ringB, "users/1/from-replica-a.enc")
	if !bytes.Equal(got, plain1) {
		t.Fatalf("Replica B decrypted mismatch: got %q, want %q", string(got), string(plain1))
	}
	if activeB, _ := ringB.Active(); activeB != 1 {
		t.Fatalf("expected Replica B active KEKID to advance to 1 after reload, got %d", activeB)
	}

	// Concurrent rotations across BOTH Replica A and Replica B sharing the DB allocate distinct sequential KEKIDs without PK collision!
	const perReplica = 4
	var wg sync.WaitGroup
	idsCh := make(chan uint32, perReplica*2)
	errCh := make(chan error, perReplica*2)
	for _, rep := range []*CryptoService{replicaA, replicaB} {
		for range perReplica {
			wg.Add(1)
			go func(svc *CryptoService) {
				defer wg.Done()
				res, rErr := svc.RotateActiveKEK(ctx)
				if rErr != nil {
					errCh <- rErr
					return
				}
				idsCh <- res.ActiveKEKID
			}(rep)
		}
	}
	wg.Wait()
	close(idsCh)
	close(errCh)

	for rErr := range errCh {
		t.Fatalf("multi-replica RotateActiveKEK failed: %v", rErr)
	}
	seen := make(map[uint32]bool)
	for id := range idsCh {
		if seen[id] {
			t.Fatalf("duplicate KEKID %d across replicas", id)
		}
		seen[id] = true
	}
	if len(seen) != perReplica*2 {
		t.Fatalf("expected %d distinct KEKIDs across replicas, got %d", perReplica*2, len(seen))
	}
}

func TestCryptoService_MultiReplicaSyncManifestGetStatusActiveAndRedisLease(t *testing.T) {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	if err := db.AutoMigrate(
		&models.EncryptionKey{},
		&models.SystemSetting{},
		&models.User{},
		&models.File{},
		&models.FileVersion{},
	); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}

	backend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	masterKey := makeTestMasterKey(0x66)

	keyRepo := repositories.NewEncryptionKeyRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)
	userRepo := repositories.NewUserRepository(db)
	fileRepo := repositories.NewFileRepository(db)
	versionRepo := repositories.NewFileVersionRepository(db)

	// 1. Concurrent multi-replica BootstrapKeyRing on empty DB must never hit PK collision on KEK 0.
	replicaA := NewCryptoService(keyRepo, settingsRepo, userRepo, fileRepo, versionRepo, backend)
	replicaA.SetDB(db)
	replicaB := NewCryptoService(keyRepo, settingsRepo, userRepo, fileRepo, versionRepo, backend)
	replicaB.SetDB(db)
	replicaB.SetActiveRefreshInterval(30 * time.Millisecond)

	var (
		bootWG  sync.WaitGroup
		ringA   *appcrypto.KeyRing
		ringB   *appcrypto.KeyRing
		errA    error
		errB    error
		startCh = make(chan struct{})
	)
	bootWG.Add(2)
	go func() {
		defer bootWG.Done()
		<-startCh
		ringA, _, errA = replicaA.BootstrapKeyRing(ctx, masterKey, nil)
	}()
	go func() {
		defer bootWG.Done()
		<-startCh
		ringB, _, errB = replicaB.BootstrapKeyRing(ctx, masterKey, nil)
	}()
	close(startCh)
	bootWG.Wait()
	if errA != nil || errB != nil || ringA == nil || ringB == nil {
		t.Fatalf("concurrent BootstrapKeyRing failed: errA=%v errB=%v", errA, errB)
	}

	// Configure PQ recovery public key on shared DB.
	pqPriv, pqPub, err := appcrypto.GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	defer pqPriv.Zeroize()
	if _, err := replicaA.SetPQRecoveryPublicKey(pqPub.String()); err != nil {
		t.Fatalf("SetPQRecoveryPublicKey: %v", err)
	}

	// 2. Replica A rotates active KEK to ID 1. Replica B has NOT decrypted any KEK 1 file.
	// Replica B's GetCryptoStatus MUST explicitly reload and immediately report ActiveKEKID == 1!
	if rot1, err := replicaA.RotateActiveKEK(ctx); err != nil || rot1.ActiveKEKID != 1 || !rot1.ManifestSynced {
		t.Fatalf("Replica A RotateActiveKEK #1: res=%+v err=%v", rot1, err)
	}
	statusB, err := replicaB.GetCryptoStatus(ctx)
	if err != nil {
		t.Fatalf("Replica B GetCryptoStatus: %v", err)
	}
	if statusB.ActiveKEKID != 1 || statusB.TotalKEKVersions != 2 {
		t.Fatalf("Replica B GetCryptoStatus stale after Replica A rotation: active=%d total=%d", statusB.ActiveKEKID, statusB.TotalKEKVersions)
	}

	// 3. Replica A rotates again to KEK 2. Replica B calls SyncManifest WITHOUT touching KEK 2 first.
	// Replica B's SyncManifest MUST explicitly reload and include KEKs [0, 1, 2] in _0x40/manifest.enc!
	if rot2, err := replicaA.RotateActiveKEK(ctx); err != nil || rot2.ActiveKEKID != 2 || !rot2.ManifestSynced {
		t.Fatalf("Replica A RotateActiveKEK #2: res=%+v err=%v", rot2, err)
	}
	syncRes, err := replicaB.SyncManifest(ctx)
	if err != nil {
		t.Fatalf("Replica B SyncManifest: %v", err)
	}
	if syncRes.KEKsCount != 3 {
		t.Fatalf("Replica B SyncManifest omitted rotated KEKs: got KEKsCount=%d, want 3", syncRes.KEKsCount)
	}

	// Decrypt _0x40/manifest.enc offline and confirm KEK 0, 1, and 2 are all present.
	rc, _, err := backend.Get(ctx, ManifestObjectKey)
	if err != nil {
		t.Fatalf("backend.Get(manifest): %v", err)
	}
	sealed, _ := io.ReadAll(rc)
	_ = rc.Close()
	rawPayload, err := appcrypto.OpenHybrid(pqPriv, appcrypto.PQManifestKEMContext, []byte(ManifestObjectKey), sealed)
	if err != nil {
		t.Fatalf("OpenHybrid(manifest): %v", err)
	}
	parsed, err := ParseRescueManifestPayload(rawPayload)
	if err != nil {
		t.Fatalf("ParseRescueManifestPayload: %v", err)
	}
	if parsed.Format != ManifestFormatVersionV2 {
		t.Fatalf("manifest Format = %q, want %q", parsed.Format, ManifestFormatVersionV2)
	}
	if parsed.InstanceVersion != "2.13.1" {
		t.Fatalf("manifest InstanceVersion = %q, want 2.13.1", parsed.InstanceVersion)
	}
	if len(parsed.KEKs) != 3 || parsed.KEKs[0].KEKID != 0 || parsed.KEKs[1].KEKID != 1 || parsed.KEKs[2].KEKID != 2 {
		t.Fatalf("manifest missing peer-rotated KEKs: %+v", parsed.KEKs)
	}

	// 4. Replica A rotates again to KEK 3. After Replica B's periodic refresh interval (30ms) elapses,
	// Replica B's KeyRing.Active() MUST automatically pick up KEK 3 without calling SyncManifest or GetCryptoStatus!
	if rot3, err := replicaA.RotateActiveKEK(ctx); err != nil || rot3.ActiveKEKID != 3 {
		t.Fatalf("Replica A RotateActiveKEK #3: res=%+v err=%v", rot3, err)
	}
	time.Sleep(45 * time.Millisecond)
	if activeID, key := ringB.Active(); activeID != 3 || len(key) != 32 {
		t.Fatalf("Replica B ringB.Active() after periodic refresh = %d (len=%d), want 3", activeID, len(key))
	}

	// 5. Distributed Redis lease on SyncManifest prevents concurrent peer overwrites, releases cleanly,
	// and fails closed with ErrManifestSyncUnavailable on Redis outage instead of falling back to local memory.
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	replicaA.SetRedisClient(rdb)
	replicaB.SetRedisClient(rdb)

	// Hold foreign lease token in Redis -> SyncManifest returns ErrManifestSyncInProgress and preserves foreign token.
	if err := mr.Set(manifestSyncLeaseKey, "foreign-replica-lease"); err != nil {
		t.Fatalf("mr.Set: %v", err)
	}
	if _, err := replicaB.SyncManifest(ctx); !errors.Is(err, ErrManifestSyncInProgress) {
		t.Fatalf("SyncManifest while Redis lease held: got %v, want ErrManifestSyncInProgress", err)
	}
	if got, err := mr.Get(manifestSyncLeaseKey); err != nil || got != "foreign-replica-lease" {
		t.Fatalf("foreign manifest lease was modified: got=%q err=%v", got, err)
	}

	// Release foreign lease -> SyncManifest acquires, writes manifest, and releases its lease via Lua script.
	mr.Del(manifestSyncLeaseKey)
	if _, err := replicaB.SyncManifest(ctx); err != nil {
		t.Fatalf("SyncManifest after lease release: %v", err)
	}
	if mr.Exists(manifestSyncLeaseKey) {
		t.Fatalf("expected SyncManifest to release Redis lease key %s on completion", manifestSyncLeaseKey)
	}

	// Redis outage MUST fail closed with ErrManifestSyncUnavailable (never fall back to local memory!).
	mr.Close()
	if _, err := replicaB.SyncManifest(ctx); !errors.Is(err, ErrManifestSyncUnavailable) {
		t.Fatalf("SyncManifest during Redis outage: got %v, want ErrManifestSyncUnavailable", err)
	}
}

type manifestRenewTestHook struct {
	failRenew       atomic.Bool
	hangRenew       atomic.Bool
	observedTimeout atomic.Int64
}

func (h *manifestRenewTestHook) DialHook(next redis.DialHook) redis.DialHook {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return next(ctx, network, addr)
	}
}

func (h *manifestRenewTestHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		name := strings.ToLower(cmd.Name())
		if name == "evalsha" || name == "eval" {
			args := cmd.Args()
			if len(args) >= 2 {
				arg1, _ := args[1].(string)
				if arg1 == manifestSyncLeaseRenewScript.Hash() || strings.Contains(arg1, "PEXPIRE") {
					if dl, ok := ctx.Deadline(); ok {
						h.observedTimeout.Store(int64(time.Until(dl)))
					}
					if h.hangRenew.Load() {
						<-ctx.Done()
						cmd.SetErr(ctx.Err())
						return ctx.Err()
					}
					if h.failRenew.Load() {
						err := errors.New("simulated redis manifest lease renewal error")
						cmd.SetErr(err)
						return err
					}
				}
			}
		}
		return next(ctx, cmd)
	}
}

func (h *manifestRenewTestHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		return next(ctx, cmds)
	}
}

type blockingManifestPutBackend struct {
	storage.Backend
	mu        sync.Mutex
	enteredCh chan struct{}
	releaseCh chan struct{}
	cancelAt  atomic.Int64
	cause     error
}

func (b *blockingManifestPutBackend) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	b.mu.Lock()
	entered := b.enteredCh
	release := b.releaseCh
	b.mu.Unlock()

	select {
	case entered <- struct{}{}:
	default:
	}
	select {
	case <-release:
		return b.Backend.Put(ctx, key, r, size)
	case <-ctx.Done():
		b.cancelAt.Store(time.Now().UnixNano())
		b.mu.Lock()
		b.cause = context.Cause(ctx)
		b.mu.Unlock()
		return ctx.Err()
	}
}

func TestCryptoService_SyncManifest_LeaseHeartbeatRenewalAndPreExpiryCancellation(t *testing.T) {
	ctx := context.Background()

	newFixture := func(t *testing.T, ttl time.Duration) (*CryptoService, *CryptoService, *miniredis.Miniredis, *redis.Client, *manifestRenewTestHook, *blockingManifestPutBackend) {
		t.Helper()
		db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
		if err != nil {
			t.Fatalf("gorm.Open: %v", err)
		}
		sqlDB, _ := db.DB()
		sqlDB.SetMaxOpenConns(1)
		t.Cleanup(func() { _ = sqlDB.Close() })
		if err := db.AutoMigrate(&models.EncryptionKey{}, &models.SystemSetting{}, &models.User{}, &models.File{}, &models.FileVersion{}); err != nil {
			t.Fatalf("AutoMigrate: %v", err)
		}

		local, err := storage.NewLocalBackend(t.TempDir())
		if err != nil {
			t.Fatalf("NewLocalBackend: %v", err)
		}
		t.Cleanup(func() { _ = local.Close() })
		blk := &blockingManifestPutBackend{
			Backend:   local,
			enteredCh: make(chan struct{}, 1),
			releaseCh: make(chan struct{}),
		}

		mr := miniredis.RunT(t)
		rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
		t.Cleanup(func() { _ = rdb.Close() })
		hook := &manifestRenewTestHook{}
		rdb.AddHook(hook)

		keyRepo := repositories.NewEncryptionKeyRepository(db)
		settingsRepo := repositories.NewSettingsRepository(db)
		userRepo := repositories.NewUserRepository(db)
		fileRepo := repositories.NewFileRepository(db)
		versionRepo := repositories.NewFileVersionRepository(db)

		masterKey := makeTestMasterKey(0x77)
		svcA := NewCryptoService(keyRepo, settingsRepo, userRepo, fileRepo, versionRepo, blk)
		svcA.SetDB(db)
		svcA.SetRedisClient(rdb)
		svcA.SetManifestSyncLeaseTTL(ttl)
		if _, _, err := svcA.BootstrapKeyRing(ctx, masterKey, nil); err != nil {
			t.Fatalf("BootstrapKeyRing A: %v", err)
		}
		svcB := NewCryptoService(keyRepo, settingsRepo, userRepo, fileRepo, versionRepo, local)
		svcB.SetDB(db)
		svcB.SetRedisClient(rdb)
		svcB.SetManifestSyncLeaseTTL(ttl)
		if _, _, err := svcB.BootstrapKeyRing(ctx, masterKey, nil); err != nil {
			t.Fatalf("BootstrapKeyRing B: %v", err)
		}

		pqPriv, pqPub, err := appcrypto.GenerateHybridKeypair()
		if err != nil {
			t.Fatalf("GenerateHybridKeypair: %v", err)
		}
		defer pqPriv.Zeroize()
		if _, err := svcA.SetPQRecoveryPublicKey(pqPub.String()); err != nil {
			t.Fatalf("SetPQRecoveryPublicKey: %v", err)
		}
		return svcA, svcB, mr, rdb, hook, blk
	}

	// 1. Slow S3 manifest upload exceeding 2x leaseTTL stays fenced via heartbeat renewal and completes cleanly.
	t.Run("heartbeat_renews_past_ttl", func(t *testing.T) {
		const ttl = 150 * time.Millisecond
		svcA, svcB, _, rdb, _, blk := newFixture(t, ttl)

		errCh := make(chan error, 1)
		go func() {
			_, err := svcA.SyncManifest(ctx)
			errCh <- err
		}()
		select {
		case <-blk.enteredCh:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for SyncManifest to reach storage Put")
		}

		// Wait > 2x TTL while Put is in flight; heartbeat must keep lease alive and block peer replica.
		time.Sleep(330 * time.Millisecond)
		if exists, err := rdb.Exists(ctx, manifestSyncLeaseKey).Result(); err != nil || exists == 0 {
			t.Fatalf("manifest sync lease expired despite heartbeat renewal (exists=%d err=%v)", exists, err)
		}
		if _, err := svcB.SyncManifest(ctx); !errors.Is(err, ErrManifestSyncInProgress) {
			t.Fatalf("peer SyncManifest while renewed lease held = %v, want ErrManifestSyncInProgress", err)
		}

		close(blk.releaseCh)
		if err := <-errCh; err != nil {
			t.Fatalf("SyncManifest failed after heartbeat renewal: %v", err)
		}
		if exists, _ := rdb.Exists(ctx, manifestSyncLeaseKey).Result(); exists != 0 {
			t.Fatalf("expected manifest sync lease released after completion")
		}
	})

	// 2. Foreign replica lease theft (renewed == 0) immediately cancels Put and preserves foreign token.
	t.Run("lease_theft_cancels_put", func(t *testing.T) {
		const ttl = 180 * time.Millisecond
		svcA, _, _, rdb, _, blk := newFixture(t, ttl)

		errCh := make(chan error, 1)
		go func() {
			_, err := svcA.SyncManifest(ctx)
			errCh <- err
		}()
		select {
		case <-blk.enteredCh:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for SyncManifest to reach storage Put")
		}

		const foreignToken = "foreign-manifest-replica"
		if err := rdb.Set(ctx, manifestSyncLeaseKey, foreignToken, 5*time.Second).Err(); err != nil {
			t.Fatalf("Set foreign manifest lease: %v", err)
		}

		select {
		case err := <-errCh:
			if !errors.Is(err, ErrManifestSyncLeaseLost) || !errors.Is(err, ErrManifestSyncUnavailable) {
				t.Fatalf("SyncManifest after lease theft = %v, want ErrManifestSyncLeaseLost/ErrManifestSyncUnavailable", err)
			}
		case <-time.After(2 * time.Second):
			close(blk.releaseCh)
			t.Fatalf("SyncManifest did not abort promptly on lease theft")
		}
		if got, err := rdb.Get(ctx, manifestSyncLeaseKey).Result(); err != nil || got != foreignToken {
			t.Fatalf("foreign manifest lease token clobbered: got=%q err=%v", got, err)
		}
	})

	// 3. Renewal failure and hanging renewal RPC both cancel Put strictly before lease expiry.
	for _, tc := range []struct {
		name      string
		hangRenew bool
	}{
		{name: "pre_expiry_on_renewal_error", hangRenew: false},
		{name: "pre_expiry_on_hanging_renewal_rpc", hangRenew: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const ttl = 360 * time.Millisecond
			svcA, _, _, _, hook, blk := newFixture(t, ttl)

			if tc.hangRenew {
				hook.hangRenew.Store(true)
			} else {
				hook.failRenew.Store(true)
			}

			start := time.Now()
			errCh := make(chan error, 1)
			go func() {
				_, err := svcA.SyncManifest(ctx)
				errCh <- err
			}()
			select {
			case <-blk.enteredCh:
			case <-time.After(2 * time.Second):
				t.Fatalf("timed out waiting for SyncManifest to reach storage Put")
			}

			select {
			case err := <-errCh:
				if !errors.Is(err, ErrManifestSyncLeaseLost) || !errors.Is(err, ErrManifestSyncUnavailable) {
					t.Fatalf("SyncManifest on renewal failure = %v, want ErrManifestSyncLeaseLost", err)
				}
			case <-time.After(2 * time.Second):
				close(blk.releaseCh)
				t.Fatalf("SyncManifest did not cancel before lease expiry")
			}

			cancelNano := blk.cancelAt.Load()
			if cancelNano == 0 {
				t.Fatalf("expected blocking Put workCtx to be canceled")
			}
			cancelElapsed := time.Unix(0, cancelNano).Sub(start)
			if cancelElapsed >= ttl {
				t.Fatalf("expected strict pre-expiry cancellation (< %v), got %v", ttl, cancelElapsed)
			}
			blk.mu.Lock()
			gotCause := blk.cause
			blk.mu.Unlock()
			if !errors.Is(gotCause, ErrManifestSyncLeaseLost) {
				t.Fatalf("context.Cause(workCtx) = %v, want ErrManifestSyncLeaseLost", gotCause)
			}
			if tc.hangRenew {
				obs := time.Duration(hook.observedTimeout.Load())
				if obs <= 0 || obs >= ttl {
					t.Fatalf("expected renewal RPC timeout clamped below leaseTTL (%v), got %v", ttl, obs)
				}
			}
		})
	}
}

type failingPutStorageBackend struct {
	storage.Backend
	failErr error
}

func (f *failingPutStorageBackend) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	if f.failErr != nil {
		return f.failErr
	}
	return f.Backend.Put(ctx, key, r, size)
}

func TestCryptoService_RotateActiveKEK_AutoSyncsManifestAndToleratesSyncFailure(t *testing.T) {
	ctx := context.Background()
	local, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	t.Cleanup(func() { _ = local.Close() })

	keyStore := newMemEncryptionKeyStore()
	settingsStore := newMemCryptoSettingsStore()
	dataStore := newMemManifestDataStore()

	svc := NewCryptoServiceWithStores(keyStore, settingsStore, dataStore, local)
	if _, _, err := svc.BootstrapKeyRing(ctx, makeTestMasterKey(0xA1), nil); err != nil {
		t.Fatalf("BootstrapKeyRing: %v", err)
	}

	// 1. Without PQ recovery public key configured: rotation succeeds with ManifestSynced=false.
	rotNoPQ, err := svc.RotateActiveKEK(ctx)
	if err != nil {
		t.Fatalf("RotateActiveKEK(no PQ): %v", err)
	}
	if rotNoPQ.ActiveKEKID != 1 || rotNoPQ.ManifestSynced {
		t.Fatalf("expected ActiveKEKID=1 ManifestSynced=false without PQ key, got %+v", rotNoPQ)
	}

	// 2. With PQ recovery public key configured: rotation immediately auto-syncs _0x40/manifest.enc!
	pqPriv, pqPub, err := appcrypto.GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	defer pqPriv.Zeroize()
	if _, err := svc.SetPQRecoveryPublicKey(pqPub.String()); err != nil {
		t.Fatalf("SetPQRecoveryPublicKey: %v", err)
	}

	rotWithPQ, err := svc.RotateActiveKEK(ctx)
	if err != nil {
		t.Fatalf("RotateActiveKEK(with PQ): %v", err)
	}
	if rotWithPQ.ActiveKEKID != 2 || !rotWithPQ.ManifestSynced {
		t.Fatalf("expected ActiveKEKID=2 ManifestSynced=true with PQ key, got %+v", rotWithPQ)
	}

	rc, _, err := local.Get(ctx, ManifestObjectKey)
	if err != nil {
		t.Fatalf("expected _0x40/manifest.enc to exist immediately after RotateActiveKEK: %v", err)
	}
	sealed, _ := io.ReadAll(rc)
	_ = rc.Close()
	payload, err := appcrypto.OpenHybrid(pqPriv, appcrypto.PQManifestKEMContext, []byte(ManifestObjectKey), sealed)
	if err != nil {
		t.Fatalf("OpenHybrid: %v", err)
	}
	parsed, err := ParseRescueManifestPayload(payload)
	if err != nil {
		t.Fatalf("ParseRescueManifestPayload: %v", err)
	}
	if len(parsed.KEKs) != 3 || parsed.KEKs[2].KEKID != 2 {
		t.Fatalf("auto-synced manifest missing newly rotated KEK 2: %+v", parsed.KEKs)
	}

	// 3. When object storage Put fails during auto-sync, KEK rotation MUST still succeed
	// (never rolled back!) and report ManifestSynced=false.
	failBackend := &failingPutStorageBackend{
		Backend: local,
		failErr: errors.New("simulated S3 outage"),
	}
	svcFailing := NewCryptoServiceWithStores(keyStore, settingsStore, dataStore, failBackend)
	if _, _, err := svcFailing.BootstrapKeyRing(ctx, makeTestMasterKey(0xA1), nil); err != nil {
		t.Fatalf("BootstrapKeyRing(failing): %v", err)
	}
	rotFailSync, err := svcFailing.RotateActiveKEK(ctx)
	if err != nil {
		t.Fatalf("RotateActiveKEK must not fail when auto-sync fails: %v", err)
	}
	if rotFailSync.ActiveKEKID != 3 || rotFailSync.ManifestSynced {
		t.Fatalf("expected ActiveKEKID=3 ManifestSynced=false on sync failure, got %+v", rotFailSync)
	}
	if activeID, _ := svcFailing.KeyRing().Active(); activeID != 3 {
		t.Fatalf("expected KEK 3 to remain active after failed auto-sync, got %d", activeID)
	}
}

func TestCryptoService_SyncManifest_TrashedParentVersionCollisionFix(t *testing.T) {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := db.AutoMigrate(&models.EncryptionKey{}, &models.SystemSetting{}, &models.User{}, &models.File{}, &models.FileVersion{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}

	backend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	t.Cleanup(func() { _ = backend.Close() })

	user := models.User{Username: "alice", Email: "alice@example.com", Password: "x"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	// Two soft-deleted (trashed) files with the EXACT SAME OriginalName ("budget.xlsx"),
	// plus one version whose parent file was hard-deleted (missing from DB), plus one active file.
	trashedID1 := uuid.MustParse("11111111-aaaa-4bbb-8ccc-000000000001")
	trashedID2 := uuid.MustParse("22222222-aaaa-4bbb-8ccc-000000000002")
	missingID3 := uuid.MustParse("33333333-aaaa-4bbb-8ccc-000000000003")
	activeID := uuid.MustParse("44444444-aaaa-4bbb-8ccc-000000000004")

	now := time.Now().UTC()
	for _, f := range []models.File{
		{ID: trashedID1, UserID: user.ID, Filename: "f1", OriginalName: "budget.xlsx", ObjectKey: "u/1/t1", VirtualPath: "/Finance/", SHA256: strings.Repeat("a", 64), MimeType: "application/octet-stream", Size: 10, EncryptedSize: 20},
		{ID: trashedID2, UserID: user.ID, Filename: "f2", OriginalName: "budget.xlsx", ObjectKey: "u/1/t2", VirtualPath: "/Finance/", SHA256: strings.Repeat("b", 64), MimeType: "application/octet-stream", Size: 10, EncryptedSize: 20},
		{ID: activeID, UserID: user.ID, Filename: "f4", OriginalName: "live.txt", ObjectKey: "u/1/live", VirtualPath: "/Docs/", SHA256: strings.Repeat("c", 64), MimeType: "text/plain", Size: 10, EncryptedSize: 20},
	} {
		if err := db.Create(&f).Error; err != nil {
			t.Fatalf("create file %s: %v", f.ID, err)
		}
	}
	if err := db.Delete(&models.File{}, "id IN ?", []uuid.UUID{trashedID1, trashedID2}).Error; err != nil {
		t.Fatalf("soft-delete trashed files: %v", err)
	}

	for _, v := range []models.FileVersion{
		{ID: uuid.New(), FileID: trashedID1, UserID: user.ID, VersionNumber: 1, ObjectKey: "u/1/t1_v1", SHA256: strings.Repeat("1", 64), Size: 10, EncryptedSize: 20, CreatedAt: now},
		{ID: uuid.New(), FileID: trashedID2, UserID: user.ID, VersionNumber: 1, ObjectKey: "u/1/t2_v1", SHA256: strings.Repeat("2", 64), Size: 10, EncryptedSize: 20, CreatedAt: now},
		{ID: uuid.New(), FileID: missingID3, UserID: user.ID, VersionNumber: 1, ObjectKey: "u/1/m3_v1", SHA256: strings.Repeat("3", 64), Size: 10, EncryptedSize: 20, CreatedAt: now},
		{ID: uuid.New(), FileID: activeID, UserID: user.ID, VersionNumber: 1, ObjectKey: "u/1/live_v1", SHA256: strings.Repeat("4", 64), Size: 10, EncryptedSize: 20, CreatedAt: now},
	} {
		if err := db.Create(&v).Error; err != nil {
			t.Fatalf("create version: %v", err)
		}
	}

	svc := NewCryptoService(
		repositories.NewEncryptionKeyRepository(db),
		repositories.NewSettingsRepository(db),
		repositories.NewUserRepository(db),
		repositories.NewFileRepository(db),
		repositories.NewFileVersionRepository(db),
		backend,
	)
	svc.SetDB(db)
	if _, _, err := svc.BootstrapKeyRing(ctx, makeTestMasterKey(0xB2), nil); err != nil {
		t.Fatalf("BootstrapKeyRing: %v", err)
	}
	pqPriv, pqPub, err := appcrypto.GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	defer pqPriv.Zeroize()
	if _, err := svc.SetPQRecoveryPublicKey(pqPub.String()); err != nil {
		t.Fatalf("SetPQRecoveryPublicKey: %v", err)
	}

	if _, err := svc.SyncManifest(ctx); err != nil {
		t.Fatalf("SyncManifest: %v", err)
	}
	rc, _, err := backend.Get(ctx, ManifestObjectKey)
	if err != nil {
		t.Fatalf("backend.Get: %v", err)
	}
	sealed, _ := io.ReadAll(rc)
	_ = rc.Close()

	payload, err := appcrypto.OpenHybrid(pqPriv, appcrypto.PQManifestKEMContext, []byte(ManifestObjectKey), sealed)
	if err != nil {
		t.Fatalf("OpenHybrid: %v", err)
	}
	parsed, err := ParseRescueManifestPayload(payload)
	if err != nil {
		t.Fatalf("ParseRescueManifestPayload: %v", err)
	}
	if len(parsed.Versions) != 4 {
		t.Fatalf("expected 4 versions in manifest, got %d", len(parsed.Versions))
	}

	gotByFileID := make(map[string]RescueManifestVersion, len(parsed.Versions))
	seenDest := make(map[string]bool, len(parsed.Versions))
	for _, v := range parsed.Versions {
		gotByFileID[v.FileID] = v
		if v.OriginalName == "" {
			t.Fatalf("version %s has empty OriginalName (would collide on rescue!)", v.FileID)
		}
		destKey := v.VirtualPath + "|" + v.OriginalName
		if seenDest[destKey] {
			t.Fatalf("duplicate rescue destination %q detected!", destKey)
		}
		seenDest[destKey] = true
	}

	if v := gotByFileID[trashedID1.String()]; v.VirtualPath != "/_Trash" || v.OriginalName != "11111111_budget.xlsx" {
		t.Fatalf("trashedID1 version mismatch: got path=%q name=%q", v.VirtualPath, v.OriginalName)
	}
	if v := gotByFileID[trashedID2.String()]; v.VirtualPath != "/_Trash" || v.OriginalName != "22222222_budget.xlsx" {
		t.Fatalf("trashedID2 version mismatch: got path=%q name=%q", v.VirtualPath, v.OriginalName)
	}
	if v := gotByFileID[missingID3.String()]; v.VirtualPath != "/_Trash" || v.OriginalName != "33333333_file" {
		t.Fatalf("missingID3 version mismatch: got path=%q name=%q", v.VirtualPath, v.OriginalName)
	}
	if v := gotByFileID[activeID.String()]; v.VirtualPath != "/Docs/" || v.OriginalName != "live.txt" {
		t.Fatalf("activeID version mismatch: got path=%q name=%q", v.VirtualPath, v.OriginalName)
	}
}

func TestCryptoService_SyncManifest_PaginatedDBReadsAndCRIMEBREACHFraming(t *testing.T) {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := db.AutoMigrate(&models.EncryptionKey{}, &models.SystemSetting{}, &models.User{}, &models.File{}, &models.FileVersion{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}

	backend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	t.Cleanup(func() { _ = backend.Close() })

	user := models.User{Username: "bob", Email: "bob@example.com", Password: "x"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	// Seed 5 active files + 1 directory (excluded) + 5 file versions, and force pageSize=2
	// so SyncManifest executes multiple keyset pagination batches for both tables.
	dir := models.File{ID: uuid.New(), UserID: user.ID, Filename: "dir", OriginalName: "dir", ObjectKey: "u/1/dir", VirtualPath: "/", SHA256: strings.Repeat("0", 64), MimeType: "inode/directory"}
	if err := db.Create(&dir).Error; err != nil {
		t.Fatalf("create dir: %v", err)
	}
	var dropFileID uuid.UUID
	for i := range 5 {
		fid := uuid.New()
		if i == 0 {
			dropFileID = fid
		}
		f := models.File{
			ID:            fid,
			UserID:        user.ID,
			Filename:      fmt.Sprintf("obj-%d", i),
			OriginalName:  fmt.Sprintf("doc-%d.txt", i),
			ObjectKey:     fmt.Sprintf("users/1/obj-%d", i),
			VirtualPath:   "/Batch/",
			SHA256:        strings.Repeat(fmt.Sprintf("%x", i+1), 64),
			MimeType:      "text/plain",
			Size:          int64(100 + i),
			EncryptedSize: int64(150 + i),
		}
		if err := db.Create(&f).Error; err != nil {
			t.Fatalf("create file %d: %v", i, err)
		}
		v := models.FileVersion{
			ID:            uuid.New(),
			FileID:        fid,
			UserID:        user.ID,
			VersionNumber: 1,
			ObjectKey:     fmt.Sprintf("users/1/obj-%d-v1", i),
			SHA256:        strings.Repeat(fmt.Sprintf("%x", i+6), 64),
			Size:          int64(50 + i),
			EncryptedSize: int64(80 + i),
		}
		if err := db.Create(&v).Error; err != nil {
			t.Fatalf("create version %d: %v", i, err)
		}
	}

	origPageSize := manifestPageSize
	manifestPageSize = 2
	t.Cleanup(func() { manifestPageSize = origPageSize })

	fixedNow := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	svc := NewCryptoService(
		repositories.NewEncryptionKeyRepository(db),
		repositories.NewSettingsRepository(db),
		repositories.NewUserRepository(db),
		repositories.NewFileRepository(db),
		repositories.NewFileVersionRepository(db),
		backend,
	)
	svc.SetDB(db)
	svc.nowFunc = func() time.Time { return fixedNow }

	if _, _, err := svc.BootstrapKeyRing(ctx, makeTestMasterKey(0xC3), nil); err != nil {
		t.Fatalf("BootstrapKeyRing: %v", err)
	}
	pqPriv, pqPub, err := appcrypto.GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	defer pqPriv.Zeroize()
	if _, err := svc.SetPQRecoveryPublicKey(pqPub.String()); err != nil {
		t.Fatalf("SetPQRecoveryPublicKey: %v", err)
	}

	res1, err := svc.SyncManifest(ctx)
	if err != nil {
		t.Fatalf("SyncManifest #1: %v", err)
	}
	if res1.FilesCount != 5 || res1.VersionsCount != 5 {
		t.Fatalf("paginated SyncManifest counts mismatch: files=%d versions=%d, want 5/5", res1.FilesCount, res1.VersionsCount)
	}

	readOpenedPayload := func() []byte {
		rc, _, gErr := backend.Get(ctx, ManifestObjectKey)
		if gErr != nil {
			t.Fatalf("backend.Get: %v", gErr)
		}
		sealed, _ := io.ReadAll(rc)
		_ = rc.Close()
		p, oErr := appcrypto.OpenHybrid(pqPriv, appcrypto.PQManifestKEMContext, []byte(ManifestObjectKey), sealed)
		if oErr != nil {
			t.Fatalf("OpenHybrid: %v", oErr)
		}
		return p
	}

	payload1 := readOpenedPayload()
	hdrLen1 := binary.BigEndian.Uint32(payload1[8:12])
	hdrBytes1 := append([]byte(nil), payload1[12:12+hdrLen1]...)
	gzCatalog1 := payload1[12+hdrLen1:]

	// CRIME/BREACH invariant:
	// 1. KEK material lives ONLY in uncompressed hdrBytes1 and NEVER inside gzipped catalog.
	parsed1, err := ParseRescueManifestPayload(payload1)
	if err != nil {
		t.Fatalf("ParseRescueManifestPayload: %v", err)
	}
	kek0B64 := parsed1.KEKs[0].KeyB64
	if !bytes.Contains(hdrBytes1, []byte(kek0B64)) {
		t.Fatalf("expected uncompressed v2 header to contain KEK base64")
	}
	catRaw1, err := gunzipBounded(gzCatalog1, maxDecompressedCatalogBytes)
	if err != nil {
		t.Fatalf("gunzip catalog: %v", err)
	}
	if bytes.Contains(catRaw1, []byte(kek0B64)) {
		t.Fatalf("CRIME/BREACH violation: KEK bytes appeared inside gzipped catalog section")
	}

	// 2. An attacker choosing a Drop-Box filename that guesses the exact KEK base64 prefix
	// MUST produce identical uncompressed header bytes AND cannot compress against the KEK!
	attackerGuessName := "dropbox_" + kek0B64 + "_probe.bin"
	if err := db.Model(&models.File{}).Where("id = ?", dropFileID).Update("original_name", attackerGuessName).Error; err != nil {
		t.Fatalf("update attacker filename: %v", err)
	}
	if _, err := svc.SyncManifest(ctx); err != nil {
		t.Fatalf("SyncManifest #2: %v", err)
	}
	payload2 := readOpenedPayload()
	hdrLen2 := binary.BigEndian.Uint32(payload2[8:12])
	hdrBytes2 := payload2[12 : 12+hdrLen2]
	if !bytes.Equal(hdrBytes1, hdrBytes2) {
		t.Fatalf("uncompressed KEK header changed when untrusted filename changed")
	}

	// 3. Backward compatibility: ParseRescueManifestPayload still decodes legacy v1 gzip JSON payloads.
	legacyManifest := RescueManifest{
		Format:          manifestFormatVersion,
		GeneratedAt:     fixedNow,
		InstanceVersion: "2.12.0",
		StorageBackend:  "local",
		KEKs:            parsed1.KEKs,
		Users:           parsed1.Users,
		Files:           parsed1.Files,
		Versions:        parsed1.Versions,
	}
	var legacyGZ bytes.Buffer
	gzw := gzip.NewWriter(&legacyGZ)
	if err := json.NewEncoder(gzw).Encode(&legacyManifest); err != nil {
		t.Fatalf("encode legacy v1: %v", err)
	}
	_ = gzw.Close()
	decodedLegacy, err := ParseRescueManifestPayload(legacyGZ.Bytes())
	if err != nil {
		t.Fatalf("ParseRescueManifestPayload(legacy v1): %v", err)
	}
	if decodedLegacy.Format != manifestFormatVersion || len(decodedLegacy.Files) != 5 {
		t.Fatalf("unexpected decoded legacy v1 manifest: format=%q files=%d", decodedLegacy.Format, len(decodedLegacy.Files))
	}
}

func TestCryptoService_SyncManifest_StreamingSchemaAndHdrLenOverflowGuard(t *testing.T) {
	ctx := context.Background()

	// 1. ParseRescueManifestPayload MUST reject zero, oversized (> maxDecompressedCatalogBytes),
	//    and uint32-wrapping hdrLen values (zero panic, zero wrap).
	for _, tc := range []struct {
		name   string
		hdrLen uint32
	}{
		{"zero", 0},
		{"uint32_wrap_exact_zero", 0xFFFFFFF4}, // uint32(12) + 0xFFFFFFF4 == 0
		{"uint32_max", 0xFFFFFFFF},
		{"exceeds_512MiB_cap", uint32(maxDecompressedCatalogBytes) + 1},
		{"exceeds_payload_len", 1024},
	} {
		t.Run("reject_hdrLen_"+tc.name, func(t *testing.T) {
			bad := make([]byte, 32)
			copy(bad[:8], manifestV2MagicBytes[:])
			binary.BigEndian.PutUint32(bad[8:12], tc.hdrLen)
			if _, err := ParseRescueManifestPayload(bad); err == nil {
				t.Fatalf("expected ParseRescueManifestPayload to reject hdrLen=%d (%s)", tc.hdrLen, tc.name)
			}
		})
	}

	// 2. Streaming SyncManifest across multiple paginated batches of users, files, and versions
	//    (active, trashed, and missing parents) MUST match ParseRescueManifestPayload AND the
	//    exact cli/rescue.go RescueManifestCatalog/RescueManifest JSON schema identically.
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := db.AutoMigrate(&models.EncryptionKey{}, &models.SystemSetting{}, &models.User{}, &models.File{}, &models.FileVersion{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}

	backend, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	t.Cleanup(func() { _ = backend.Close() })

	// Create 3 users (> pageSize=2) so user keyset pagination exercises multiple pages.
	users := []models.User{
		{Username: "u_alpha", Email: "alpha@example.com", Password: "x"},
		{Username: "u_beta", Email: "beta@example.com", Password: "x"},
		{Username: "u_gamma", Email: "gamma@example.com", Password: "x"},
	}
	for i := range users {
		if err := db.Create(&users[i]).Error; err != nil {
			t.Fatalf("create user %d: %v", i, err)
		}
	}

	// Seed 4 active files (1 E2EE, 3 regular), 1 trashed file, and 5 versions across pages.
	activeIDs := make([]uuid.UUID, 4)
	for i := range 4 {
		fid := uuid.New()
		activeIDs[i] = fid
		owner := users[i%len(users)]
		f := models.File{
			ID:               fid,
			UserID:           owner.ID,
			Filename:         fmt.Sprintf("stream-%d", i),
			OriginalName:     fmt.Sprintf("item-%d&<>.txt", i),
			ObjectKey:        fmt.Sprintf("users/%d/stream-%d.enc", owner.ID, i),
			VirtualPath:      "/Stream/",
			SHA256:           strings.Repeat(fmt.Sprintf("%x", i+1), 64),
			MimeType:         "text/plain",
			Size:             int64(200 + i),
			EncryptedSize:    int64(260 + i),
			IsE2EE:           i == 3,
			PQKeyFingerprint: func() string { if i == 3 { return "0123456789abcdef" }; return "" }(),
		}
		if err := db.Create(&f).Error; err != nil {
			t.Fatalf("create file %d: %v", i, err)
		}
		v := models.FileVersion{
			ID:            uuid.New(),
			FileID:        fid,
			UserID:        owner.ID,
			VersionNumber: 1,
			ObjectKey:     fmt.Sprintf("users/%d/stream-%d-v1.enc", owner.ID, i),
			SHA256:        strings.Repeat(fmt.Sprintf("%x", i+5), 64),
			Size:          int64(100 + i),
			EncryptedSize: int64(140 + i),
		}
		if err := db.Create(&v).Error; err != nil {
			t.Fatalf("create version %d: %v", i, err)
		}
	}

	trashedID := uuid.MustParse("aaaaaaaa-bbbb-4ccc-8ddd-000000000099")
	trashedFile := models.File{
		ID:            trashedID,
		UserID:        users[1].ID,
		Filename:      "trashed-obj",
		OriginalName:  "old_notes.md",
		ObjectKey:     "users/2/trashed.enc",
		VirtualPath:   "/Archive/",
		SHA256:        strings.Repeat("e", 64),
		MimeType:      "text/markdown",
		Size:          42,
		EncryptedSize: 90,
	}
	if err := db.Create(&trashedFile).Error; err != nil {
		t.Fatalf("create trashed file: %v", err)
	}
	if err := db.Delete(&models.File{}, "id = ?", trashedID).Error; err != nil {
		t.Fatalf("soft-delete trashed file: %v", err)
	}
	trashedVer := models.FileVersion{
		ID:            uuid.New(),
		FileID:        trashedID,
		UserID:        users[1].ID,
		VersionNumber: 2,
		ObjectKey:     "users/2/trashed-v2.enc",
		SHA256:        strings.Repeat("f", 64),
		Size:          40,
		EncryptedSize: 88,
	}
	if err := db.Create(&trashedVer).Error; err != nil {
		t.Fatalf("create trashed version: %v", err)
	}

	origPageSize := manifestPageSize
	manifestPageSize = 2
	t.Cleanup(func() { manifestPageSize = origPageSize })

	svc := NewCryptoService(
		repositories.NewEncryptionKeyRepository(db),
		repositories.NewSettingsRepository(db),
		repositories.NewUserRepository(db),
		repositories.NewFileRepository(db),
		repositories.NewFileVersionRepository(db),
		backend,
	)
	svc.SetDB(db)

	if _, _, err := svc.BootstrapKeyRing(ctx, makeTestMasterKey(0xD4), nil); err != nil {
		t.Fatalf("BootstrapKeyRing: %v", err)
	}
	pqPriv, pqPub, err := appcrypto.GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	defer pqPriv.Zeroize()
	if _, err := svc.SetPQRecoveryPublicKey(pqPub.String()); err != nil {
		t.Fatalf("SetPQRecoveryPublicKey: %v", err)
	}

	res, err := svc.SyncManifest(ctx)
	if err != nil {
		t.Fatalf("SyncManifest: %v", err)
	}
	if res.FilesCount != 4 || res.VersionsCount != 5 {
		t.Fatalf("SyncManifest counts = %d/%d, want 4/5", res.FilesCount, res.VersionsCount)
	}

	rc, _, err := backend.Get(ctx, ManifestObjectKey)
	if err != nil {
		t.Fatalf("backend.Get: %v", err)
	}
	sealed, _ := io.ReadAll(rc)
	_ = rc.Close()

	payload, err := appcrypto.OpenHybrid(pqPriv, appcrypto.PQManifestKEMContext, []byte(ManifestObjectKey), sealed)
	if err != nil {
		t.Fatalf("OpenHybrid: %v", err)
	}
	parsed, err := ParseRescueManifestPayload(payload)
	if err != nil {
		t.Fatalf("ParseRescueManifestPayload: %v", err)
	}
	if len(parsed.Users) != 3 || len(parsed.Files) != 4 || len(parsed.Versions) != 5 {
		t.Fatalf("parsed counts users=%d files=%d versions=%d, want 3/4/5", len(parsed.Users), len(parsed.Files), len(parsed.Versions))
	}

	// Verify exact top-level JSON keys in compressed catalog match cli/rescue.go RescueManifestCatalog
	// and unmarshaling with DisallowUnknownFields succeeds identically!
	hdrLen := binary.BigEndian.Uint32(payload[8:12])
	hdrEnd := 12 + int(hdrLen)
	catRaw, err := gunzipBounded(payload[hdrEnd:], maxDecompressedCatalogBytes)
	if err != nil {
		t.Fatalf("gunzipBounded: %v", err)
	}
	var strictCatalog RescueManifestCatalog
	dec := json.NewDecoder(bytes.NewReader(catRaw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&strictCatalog); err != nil {
		t.Fatalf("strict catalog decode failed (schema drift): %v (raw=%s)", err, string(catRaw))
	}
	if len(strictCatalog.Users) != 3 || len(strictCatalog.Files) != 4 || len(strictCatalog.Versions) != 5 {
		t.Fatalf("strictCatalog counts mismatch: %d/%d/%d", len(strictCatalog.Users), len(strictCatalog.Files), len(strictCatalog.Versions))
	}
	// Verify HTML characters were not escaped in streamed filenames, and trashed version resolved cleanly.
	foundUnescaped := false
	for _, f := range strictCatalog.Files {
		if strings.Contains(f.OriginalName, "&<>") {
			foundUnescaped = true
		}
		if f.Username == "" {
			t.Fatalf("streamed file %s missing username", f.ID)
		}
	}
	if !foundUnescaped {
		t.Fatalf("expected unescaped filename with &<> in streamed manifest catalog")
	}
	foundTrashedVer := false
	for _, v := range strictCatalog.Versions {
		if v.FileID == trashedID.String() {
			foundTrashedVer = true
			if v.VirtualPath != "/_Trash" || v.OriginalName != "aaaaaaaa_old_notes.md" || v.Username != "u_beta" {
				t.Fatalf("unexpected trashed version entry: %+v", v)
			}
		}
	}
	if !foundTrashedVer {
		t.Fatalf("missing trashed file version in streamed manifest")
	}
}

type statInfoSpyBackend struct {
	storage.Backend
	provider      storage.StatInfoProvider
	statInfoCalls atomic.Int32
	statCalls     atomic.Int32
	listCalls     atomic.Int32
}

var _ storage.StatInfoProvider = (*statInfoSpyBackend)(nil)

func (b *statInfoSpyBackend) Stat(ctx context.Context, key string) (int64, error) {
	b.statCalls.Add(1)
	return b.Backend.Stat(ctx, key)
}

func (b *statInfoSpyBackend) StatInfo(ctx context.Context, key string) (storage.ObjectInfo, error) {
	b.statInfoCalls.Add(1)
	return b.provider.StatInfo(ctx, key)
}

func (b *statInfoSpyBackend) List(ctx context.Context, prefix string, fn func(storage.ObjectInfo) error) error {
	b.listCalls.Add(1)
	return b.Backend.List(ctx, prefix, fn)
}

// legacyNoStatInfoBackend intentionally implements ONLY storage.Backend (not storage.StatInfoProvider)
// so we can verify GetCryptoStatus's exact-key List fallback.
type legacyNoStatInfoBackend struct {
	inner        storage.Backend
	mu           sync.Mutex
	listPrefixes []string
}

func (b *legacyNoStatInfoBackend) Name() string        { return b.inner.Name() }
func (b *legacyNoStatInfoBackend) Info() map[string]any { return b.inner.Info() }
func (b *legacyNoStatInfoBackend) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	return b.inner.Put(ctx, key, r, size)
}
func (b *legacyNoStatInfoBackend) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	return b.inner.Get(ctx, key)
}
func (b *legacyNoStatInfoBackend) GetRange(ctx context.Context, key string, offset, length int64) (io.ReadCloser, error) {
	return b.inner.GetRange(ctx, key, offset, length)
}
func (b *legacyNoStatInfoBackend) Stat(ctx context.Context, key string) (int64, error) {
	return b.inner.Stat(ctx, key)
}
func (b *legacyNoStatInfoBackend) Delete(ctx context.Context, key string) error {
	return b.inner.Delete(ctx, key)
}
func (b *legacyNoStatInfoBackend) List(ctx context.Context, prefix string, fn func(storage.ObjectInfo) error) error {
	b.mu.Lock()
	b.listPrefixes = append(b.listPrefixes, prefix)
	b.mu.Unlock()
	return b.inner.List(ctx, prefix, fn)
}
func (b *legacyNoStatInfoBackend) DiskUsage(ctx context.Context) (int64, int64, bool) {
	return b.inner.DiskUsage(ctx)
}
func (b *legacyNoStatInfoBackend) HealthCheck(ctx context.Context) error {
	return b.inner.HealthCheck(ctx)
}

func TestCryptoService_GetCryptoStatus_UsesO1StatInfoWithoutListingPrefix(t *testing.T) {
	ctx := context.Background()
	local, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	t.Cleanup(func() { _ = local.Close() })

	// Seed dummy upload-chunk objects under _0x40/upload-chunks/ alongside the manifest.
	for i := range 5 {
		chunkKey := fmt.Sprintf("_0x40/upload-chunks/sess-%d/chunk-0001", i)
		if err := local.Put(ctx, chunkKey, bytes.NewReader([]byte("chunk-data")), 10); err != nil {
			t.Fatalf("Put(%s): %v", chunkKey, err)
		}
	}

	keyStore := newMemEncryptionKeyStore()
	settingsStore := newMemCryptoSettingsStore()
	dataStore := newMemManifestDataStore()

	spy := &statInfoSpyBackend{Backend: local, provider: local}
	svc := NewCryptoServiceWithStores(keyStore, settingsStore, dataStore, spy)
	if _, _, err := svc.BootstrapKeyRing(ctx, makeTestMasterKey(0xE1), nil); err != nil {
		t.Fatalf("BootstrapKeyRing: %v", err)
	}
	pqPriv, pqPub, err := appcrypto.GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	defer pqPriv.Zeroize()
	if _, err := svc.SetPQRecoveryPublicKey(pqPub.String()); err != nil {
		t.Fatalf("SetPQRecoveryPublicKey: %v", err)
	}
	syncRes, err := svc.SyncManifest(ctx)
	if err != nil {
		t.Fatalf("SyncManifest: %v", err)
	}

	// Reset counters after setup.
	spy.statInfoCalls.Store(0)
	spy.statCalls.Store(0)
	spy.listCalls.Store(0)

	status, err := svc.GetCryptoStatus(ctx)
	if err != nil {
		t.Fatalf("GetCryptoStatus(StatInfoProvider): %v", err)
	}
	if !status.ManifestExists || status.ManifestSize != syncRes.Size || status.ManifestUpdatedAt == nil || status.ManifestUpdatedAt.IsZero() {
		t.Fatalf("unexpected manifest status via StatInfo: exists=%v size=%d updatedAt=%v (want size=%d)",
			status.ManifestExists, status.ManifestSize, status.ManifestUpdatedAt, syncRes.Size)
	}
	if spy.statInfoCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 O(1) StatInfo call, got %d", spy.statInfoCalls.Load())
	}
	if spy.listCalls.Load() != 0 {
		t.Fatalf("GetCryptoStatus MUST NOT call List when StatInfoProvider is implemented (listCalls=%d)", spy.listCalls.Load())
	}
	if spy.statCalls.Load() != 0 {
		t.Fatalf("expected 0 redundant Stat calls when StatInfoProvider is implemented, got %d", spy.statCalls.Load())
	}

	// Fallback path: custom backend without StatInfoProvider scopes List strictly to ManifestObjectKey (NOT "_0x40/").
	legacyBackend := &legacyNoStatInfoBackend{inner: local}
	fallbackSvc := NewCryptoServiceWithStores(keyStore, settingsStore, dataStore, legacyBackend)
	if _, _, err := fallbackSvc.BootstrapKeyRing(ctx, makeTestMasterKey(0xE1), nil); err != nil {
		t.Fatalf("BootstrapKeyRing(fallback): %v", err)
	}
	fallbackStatus, err := fallbackSvc.GetCryptoStatus(ctx)
	if err != nil {
		t.Fatalf("GetCryptoStatus(fallback): %v", err)
	}
	if !fallbackStatus.ManifestExists || fallbackStatus.ManifestSize != syncRes.Size || fallbackStatus.ManifestUpdatedAt == nil {
		t.Fatalf("unexpected fallback manifest status: exists=%v size=%d updatedAt=%v",
			fallbackStatus.ManifestExists, fallbackStatus.ManifestSize, fallbackStatus.ManifestUpdatedAt)
	}
	legacyBackend.mu.Lock()
	prefixes := append([]string(nil), legacyBackend.listPrefixes...)
	legacyBackend.mu.Unlock()
	if len(prefixes) != 1 || prefixes[0] != ManifestObjectKey {
		t.Fatalf("fallback List prefixes = %v, want [%q] (must never list _0x40/)", prefixes, ManifestObjectKey)
	}
}
