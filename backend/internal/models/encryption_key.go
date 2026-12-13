package models

import "time"

// EncryptionKey persists a wrapped Data-Key-Encryption-Key (KEK) for envelope key rotation.
// WrappedKEK holds base64(nonce(12) || gcmCT(48)) wrapped with HKDF(masterKey, "kek-wrap")
// and AAD "0x40-kek-v1:<kek_id>".
type EncryptionKey struct {
	KEKID      uint32     `gorm:"column:kek_id;primaryKey;autoIncrement:false" json:"kek_id"`
	WrappedKEK string     `gorm:"column:wrapped_kek;type:text;not null" json:"-"`
	IsActive   bool       `gorm:"not null;default:false;index" json:"is_active"`
	CreatedAt  time.Time  `json:"created_at"`
	RotatedAt  *time.Time `json:"rotated_at,omitempty"`
}

func (EncryptionKey) TableName() string {
	return "encryption_keys"
}

// EncryptionKeyInfo is the sanitized public DTO for an EncryptionKey.
// It never exposes WrappedKEK.
type EncryptionKeyInfo struct {
	KEKID     uint32     `json:"kek_id"`
	IsActive  bool       `json:"is_active"`
	CreatedAt time.Time  `json:"created_at"`
	RotatedAt *time.Time `json:"rotated_at,omitempty"`
}

func (k EncryptionKey) ToInfo() EncryptionKeyInfo {
	return EncryptionKeyInfo{
		KEKID:     k.KEKID,
		IsActive:  k.IsActive,
		CreatedAt: k.CreatedAt,
		RotatedAt: k.RotatedAt,
	}
}
