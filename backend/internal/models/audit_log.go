package models

import "time"

// AuditLog represents an immutable, hash-chained security audit entry.
// Each row links cryptographically to the previous row via PrevHash and EntryHash
// so retroactive modification or deletion of any historical record is detectable.
type AuditLog struct {
	ID            uint64    `gorm:"primaryKey;autoIncrement" json:"id"`
	CreatedAt     time.Time `gorm:"not null;index" json:"created_at"`
	ActorID       uint      `gorm:"not null;index" json:"actor_id"`
	ActorUsername string    `gorm:"size:100;default:''" json:"actor_username"`
	Action        string    `gorm:"size:100;not null;index" json:"action"`
	Target        string    `gorm:"size:512;default:''" json:"target"`
	IPAddress     string    `gorm:"size:64;default:''" json:"ip_address"`
	MetadataJSON  string    `gorm:"column:metadata_json;type:text;not null;default:'{}'" json:"metadata_json"`
	PrevHash      string    `gorm:"column:prev_hash;size:64;not null" json:"prev_hash"`
	EntryHash     string    `gorm:"column:entry_hash;size:64;not null;index" json:"entry_hash"`
}

func (AuditLog) TableName() string {
	return "audit_logs"
}
