package services

import (
	"fmt"
	"sync"
	"testing"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func openAuditTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open(sqlite): %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("db.DB(): %v", err)
	}
	sqlDB.SetMaxOpenConns(1)
	if err := db.AutoMigrate(&models.AuditLog{}); err != nil {
		t.Fatalf("AutoMigrate(AuditLog): %v", err)
	}
	return db
}

func TestAuditService_HashChainAndTamperDetection(t *testing.T) {
	db := openAuditTestDB(t)
	repo := repositories.NewAuditRepository(db)
	svc := NewAuditService(repo)

	// Empty chain verifies cleanly.
	emptyRes, err := svc.VerifyChain()
	if err != nil || !emptyRes.Valid || emptyRes.CheckedEntries != 0 {
		t.Fatalf("empty VerifyChain: res=%+v err=%v", emptyRes, err)
	}

	// Append several entries sequentially.
	events := []struct {
		actorID uint
		user    string
		action  string
		target  string
		meta    map[string]any
	}{
		{1, "admin", "setup.init", "admin@example.com", map[string]any{"disable_registration": true}},
		{1, "admin", "auth.login", "session-1", map[string]any{"method": "password"}},
		{2, "alice", "file.upload", "/docs/report.pdf", map[string]any{"size": 1024}},
		{1, "admin", "crypto.rotate_kek", "kek-v2", map[string]any{"active_kek_id": 2}},
	}
	for _, ev := range events {
		if err := svc.RecordWithError(ev.actorID, ev.user, ev.action, ev.target, "127.0.0.1", ev.meta); err != nil {
			t.Fatalf("RecordWithError(%s): %v", ev.action, err)
		}
	}

	// Verify chain is valid and links start from genesis hash.
	res, err := svc.VerifyChain()
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	if !res.Valid || res.CheckedEntries != len(events) || res.VerifiedCount != len(events) || res.HeadHash == "" {
		t.Fatalf("expected valid chain of %d entries, got %+v", len(events), res)
	}

	all, err := repo.ListAllOrdered()
	if err != nil || len(all) != len(events) {
		t.Fatalf("ListAllOrdered: len=%d err=%v", len(all), err)
	}
	if all[0].PrevHash != AuditGenesisHash {
		t.Fatalf("first entry prev_hash = %q, want genesis hash", all[0].PrevHash)
	}
	for i := 1; i < len(all); i++ {
		if all[i].PrevHash != all[i-1].EntryHash {
			t.Fatalf("entry %d prev_hash %q != previous entry_hash %q", all[i].ID, all[i].PrevHash, all[i-1].EntryHash)
		}
	}

	// List filtering by actorID and action.
	aliceID := uint(2)
	aliceEntries, total, err := svc.List(10, 0, "", &aliceID)
	if err != nil || total != 1 || len(aliceEntries) != 1 || aliceEntries[0].Action != "file.upload" {
		t.Fatalf("filtered List(alice): total=%d entries=%+v err=%v", total, aliceEntries, err)
	}

	// Tamper with row #2's target directly in the DB!
	tamperedID := all[1].ID
	if err := db.Model(&models.AuditLog{}).Where("id = ?", tamperedID).Update("target", "tampered-target").Error; err != nil {
		t.Fatalf("tamper update: %v", err)
	}

	tamperRes, err := svc.VerifyChain()
	if err != nil {
		t.Fatalf("VerifyChain after tamper: %v", err)
	}
	if tamperRes.Valid {
		t.Fatalf("expected VerifyChain to detect row tampering, but reported Valid=true")
	}
	if tamperRes.FirstBrokenID != tamperedID || tamperRes.BrokenAtID == nil || *tamperRes.BrokenAtID != tamperedID {
		t.Fatalf("expected FirstBrokenID=%d, got %d (%+v)", tamperedID, tamperRes.FirstBrokenID, tamperRes)
	}
}

func TestAuditService_DetectsDeletedRowAndConcurrentAppends(t *testing.T) {
	db := openAuditTestDB(t)
	repo := repositories.NewAuditRepository(db)
	svc := NewAuditService(repo)

	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			svc.Record(uint(n%3+1), fmt.Sprintf("user%d", n%3+1), "file.download", fmt.Sprintf("file-%d", n), "10.0.0.5", map[string]any{"n": n})
		}(i)
	}
	wg.Wait()

	res, err := svc.VerifyChain()
	if err != nil || !res.Valid || res.CheckedEntries != 12 {
		t.Fatalf("expected valid chain after 12 concurrent appends, got %+v (err=%v)", res, err)
	}

	// Delete a middle row directly from DB and verify chain detects the broken prev_hash link.
	all, _ := repo.ListAllOrdered()
	middleID := all[5].ID
	nextID := all[6].ID
	if err := db.Where("id = ?", middleID).Delete(&models.AuditLog{}).Error; err != nil {
		t.Fatalf("delete middle row: %v", err)
	}

	brokenRes, err := svc.VerifyChain()
	if err != nil {
		t.Fatalf("VerifyChain after deletion: %v", err)
	}
	if brokenRes.Valid || brokenRes.FirstBrokenID != nextID {
		t.Fatalf("expected broken chain at ID %d after deleting %d, got %+v", nextID, middleID, brokenRes)
	}
}

func TestAuditService_DetectsIPAndActorUsernameTamperingAndChainKey(t *testing.T) {
	t.Run("detects IPAddress tampering", func(t *testing.T) {
		db := openAuditTestDB(t)
		repo := repositories.NewAuditRepository(db)
		svc := NewAuditService(repo)

		if err := svc.RecordWithError(1, "admin", "auth.login", "session-1", "203.0.113.10", map[string]any{"method": "password"}); err != nil {
			t.Fatalf("RecordWithError: %v", err)
		}
		all, _ := repo.ListAllOrdered()
		if err := db.Model(&models.AuditLog{}).Where("id = ?", all[0].ID).Update("ip_address", "198.51.100.99").Error; err != nil {
			t.Fatalf("tamper ip_address: %v", err)
		}
		res, err := svc.VerifyChain()
		if err != nil {
			t.Fatalf("VerifyChain: %v", err)
		}
		if res.Valid || res.FirstBrokenID != all[0].ID {
			t.Fatalf("expected IPAddress tampering to fail VerifyChain at ID %d, got %+v", all[0].ID, res)
		}
	})

	t.Run("detects ActorUsername tampering", func(t *testing.T) {
		db := openAuditTestDB(t)
		repo := repositories.NewAuditRepository(db)
		svc := NewAuditService(repo)

		if err := svc.RecordWithError(1, "admin", "admin.settings.update", "system_settings", "10.0.0.1", nil); err != nil {
			t.Fatalf("RecordWithError: %v", err)
		}
		all, _ := repo.ListAllOrdered()
		if err := db.Model(&models.AuditLog{}).Where("id = ?", all[0].ID).Update("actor_username", "innocent_user").Error; err != nil {
			t.Fatalf("tamper actor_username: %v", err)
		}
		res, err := svc.VerifyChain()
		if err != nil {
			t.Fatalf("VerifyChain: %v", err)
		}
		if res.Valid || res.FirstBrokenID != all[0].ID {
			t.Fatalf("expected ActorUsername tampering to fail VerifyChain at ID %d, got %+v", all[0].ID, res)
		}
	})

	t.Run("canonical JSON prevents pipe-delimiter collisions and HKDF chain key authenticates chain", func(t *testing.T) {
		db := openAuditTestDB(t)
		repo := repositories.NewAuditRepository(db)
		svc := NewAuditService(repo)
		svc.SetChainKey([]byte("super-secret-master-key-material"))

		if err := svc.RecordWithError(1, "admin", "file.upload", "a|b", "127.0.0.1", map[string]any{"k": "c"}); err != nil {
			t.Fatalf("RecordWithError: %v", err)
		}
		res, err := svc.VerifyChain()
		if err != nil || !res.Valid {
			t.Fatalf("expected valid keyed chain, got %+v err=%v", res, err)
		}

		// Verifying with wrong chain key must fail.
		wrongSvc := NewAuditService(repo)
		wrongSvc.SetChainKey([]byte("different-secret"))
		wrongRes, err := wrongSvc.VerifyChain()
		if err != nil || wrongRes.Valid {
			t.Fatalf("expected keyed chain verification to fail with wrong key, got %+v err=%v", wrongRes, err)
		}

		// Pipe-shifted fields must NOT collide under canonical JSON hashing.
		all, _ := repo.ListAllOrdered()
		ts := all[0].CreatedAt
		h1 := ComputeAuditEntryHash(1, AuditGenesisHash, ts, 1, "u", "a|b", "c", "1.1.1.1", "{}")
		h2 := ComputeAuditEntryHash(1, AuditGenesisHash, ts, 1, "u", "a", "b|c", "1.1.1.1", "{}")
		if h1 == h2 {
			t.Fatalf("expected canonical JSON hashes to differ for pipe-shifted fields")
		}
	})
}
