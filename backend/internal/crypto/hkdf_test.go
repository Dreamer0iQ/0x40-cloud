package crypto

import (
	"bytes"
	"errors"
	"testing"
)

func TestDeriveSubkey_UploadChunkStagingDomainSeparation(t *testing.T) {
	masterKey := bytes.Repeat([]byte{0x42}, keySize)

	stagingKey, err := DeriveSubkey(masterKey, PurposeUploadChunkStaging)
	if err != nil {
		t.Fatalf("DeriveSubkey(PurposeUploadChunkStaging): %v", err)
	}
	if len(stagingKey) != keySize {
		t.Fatalf("len(stagingKey) = %d, want %d", len(stagingKey), keySize)
	}

	// Deterministic across repeated derivations.
	stagingKey2, err := DeriveSubkey(masterKey, PurposeUploadChunkStaging)
	if err != nil {
		t.Fatalf("second DeriveSubkey(PurposeUploadChunkStaging): %v", err)
	}
	if !bytes.Equal(stagingKey, stagingKey2) {
		t.Fatal("DeriveSubkey(PurposeUploadChunkStaging) is not deterministic")
	}

	// Strictly domain-separated from master key and every other HKDF purpose.
	if bytes.Equal(stagingKey, masterKey) {
		t.Fatal("staging subkey must not equal raw master key")
	}
	otherPurposes := []string{
		PurposeFileKEK,
		PurposeTOTPSecret,
		PurposeBackupPepper,
		PurposePATPepper,
		PurposeKEKWrap,
		PurposeAuditChain,
		PurposeSettingsSecret,
		PurposeOIDCState,
		PurposePasskeyDummyID,
		PurposeDropBoxReceipt,
	}
	for _, p := range otherPurposes {
		other, err := DeriveSubkey(masterKey, p)
		if err != nil {
			t.Fatalf("DeriveSubkey(%q): %v", p, err)
		}
		if bytes.Equal(stagingKey, other) {
			t.Fatalf("PurposeUploadChunkStaging collided with %q", p)
		}
	}

	// Invalid master key length fails closed.
	if _, err := DeriveSubkey([]byte("short"), PurposeUploadChunkStaging); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("DeriveSubkey(short) = %v, want ErrInvalidKey", err)
	}
}
