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

func TestAuditService_KeyRotationEpochVerificationAndBatchedStreaming(t *testing.T) {
	ctx := t.Context()
	db := openAuditTestDB(t)
	if err := db.AutoMigrate(&models.EncryptionKey{}, &models.SystemSetting{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}

	auditRepo := repositories.NewAuditRepository(db)
	keyRepo := repositories.NewEncryptionKeyRepository(db)
	settingsRepo := repositories.NewSettingsRepository(db)

	k1 := makeTestMasterKey(0x11)
	k2 := makeTestMasterKey(0x22)
	k3 := makeTestMasterKey(0x33)

	// Epoch 1 (k1): bootstrap keyring and write audit entries.
	crypto1 := NewCryptoService(keyRepo, settingsRepo, nil, nil, nil, nil)
	if _, _, err := crypto1.BootstrapKeyRing(ctx, k1, nil); err != nil {
		t.Fatalf("BootstrapKeyRing(k1): %v", err)
	}
	audit1 := NewAuditService(auditRepo)
	audit1.SetChainKey(k1)
	for i := 0; i < 6; i++ {
		if err := audit1.RecordWithError(1, "admin", "epoch1.event", fmt.Sprintf("e1-%d", i), "10.0.0.1", nil); err != nil {
			t.Fatalf("RecordWithError(k1 #%d): %v", i, err)
		}
	}

	// Epoch 2 (k1 -> k2): rotate master key, pass persisted fallbacks, write more entries.
	crypto2 := NewCryptoService(keyRepo, settingsRepo, nil, nil, nil, nil)
	if _, rewrapped, err := crypto2.BootstrapKeyRing(ctx, k2, k1); err != nil || !rewrapped {
		t.Fatalf("BootstrapKeyRing(k1->k2): rewrapped=%v err=%v", rewrapped, err)
	}
	audit2 := NewAuditService(auditRepo)
	audit2.SetChainKey(k2)
	audit2.SetFallbackChainKeys(crypto2.FallbackAuditChainKeys())
	for i := 0; i < 6; i++ {
		if err := audit2.RecordWithError(1, "admin", "epoch2.event", fmt.Sprintf("e2-%d", i), "10.0.0.2", nil); err != nil {
			t.Fatalf("RecordWithError(k2 #%d): %v", i, err)
		}
	}

	// Epoch 3 (k2 -> k3), then restart WITHOUT ENCRYPTION_KEY_PREVIOUS:
	// all 3 epochs (k1, k2, k3) MUST verify cleanly via persisted fallback audit keys!
	crypto3 := NewCryptoService(keyRepo, settingsRepo, nil, nil, nil, nil)
	if _, rewrapped, err := crypto3.BootstrapKeyRing(ctx, k3, k2); err != nil || !rewrapped {
		t.Fatalf("BootstrapKeyRing(k2->k3): rewrapped=%v err=%v", rewrapped, err)
	}
	crypto3Restart := NewCryptoService(keyRepo, settingsRepo, nil, nil, nil, nil)
	if _, rewrapped, err := crypto3Restart.BootstrapKeyRing(ctx, k3, nil); err != nil || rewrapped {
		t.Fatalf("BootstrapKeyRing(k3 restart): rewrapped=%v err=%v", rewrapped, err)
	}

	audit3 := NewAuditService(auditRepo)
	audit3.SetChainKey(k3)
	audit3.SetFallbackChainKeys(crypto3Restart.FallbackAuditChainKeys())
	for i := 0; i < 13; i++ {
		if err := audit3.RecordWithError(1, "admin", "epoch3.event", fmt.Sprintf("e3-%d", i), "10.0.0.3", nil); err != nil {
			t.Fatalf("RecordWithError(k3 #%d): %v", i, err)
		}
	}

	// Force small batch size to exercise multi-page batched streaming (25 entries / batch 5 = 5+ queries).
	origBatch := auditVerifyBatchSize
	auditVerifyBatchSize = 5
	defer func() { auditVerifyBatchSize = origBatch }()

	res, err := audit3.VerifyChain()
	if err != nil {
		t.Fatalf("VerifyChain(k1->k2->k3): %v", err)
	}
	if !res.Valid || res.CheckedEntries != 25 || res.VerifiedCount != 25 {
		t.Fatalf("expected valid 25-entry multi-epoch chain, got %+v", res)
	}

	// Monotonic epoch check: appending a stale k1-signed entry AFTER k3 MUST fail VerifyChain!
	if err := audit1.RecordWithError(1, "admin", "epoch.regression", "bad-old-key", "10.0.0.9", nil); err != nil {
		t.Fatalf("RecordWithError(regressed k1): %v", err)
	}
	regressed, err := audit3.VerifyChain()
	if err != nil {
		t.Fatalf("VerifyChain(regression): %v", err)
	}
	if regressed.Valid || regressed.FirstBrokenID == 0 {
		t.Fatalf("expected epoch regression to fail VerifyChain, got %+v", regressed)
	}
}

func TestAuditService_ErrorHookAndEmptyWarning(t *testing.T) {
	db := openAuditTestDB(t)
	repo := repositories.NewAuditRepository(db)
	svc := NewAuditService(repo)

	// 1. Empty audit log explicitly reports Empty=true and EmptyWarning while CheckedEntries=0.
	emptyRes, err := svc.VerifyChain()
	if err != nil {
		t.Fatalf("VerifyChain(empty): %v", err)
	}
	if !emptyRes.Valid || !emptyRes.Empty || emptyRes.EmptyWarning == "" || emptyRes.CheckedEntries != 0 {
		t.Fatalf("expected Empty=true and non-empty EmptyWarning on empty audit chain, got %+v", emptyRes)
	}

	// Non-empty audit log clears Empty and EmptyWarning.
	if err := svc.RecordWithError(1, "admin", "auth.login", "session", "127.0.0.1", nil); err != nil {
		t.Fatalf("RecordWithError: %v", err)
	}
	nonEmptyRes, err := svc.VerifyChain()
	if err != nil || !nonEmptyRes.Valid || nonEmptyRes.Empty || nonEmptyRes.EmptyWarning != "" || nonEmptyRes.CheckedEntries != 1 {
		t.Fatalf("expected non-empty chain without EmptyWarning, got %+v err=%v", nonEmptyRes, err)
	}

	// 2. DB write failure invokes SetErrorHook callback (e.g. metrics.IncAuditWriteError).
	var hookCalls int
	var hookMu sync.Mutex
	svc.SetErrorHook(func() {
		hookMu.Lock()
		hookCalls++
		hookMu.Unlock()
	})

	// Drop the audit_logs table to force a DB write error.
	if err := db.Exec("DROP TABLE audit_logs").Error; err != nil {
		t.Fatalf("drop audit_logs: %v", err)
	}

	if err := svc.RecordWithError(1, "admin", "auth.login", "fail1", "127.0.0.1", nil); err == nil {
		t.Fatalf("expected RecordWithError to fail after dropping audit_logs table")
	}
	svc.Record(1, "admin", "auth.login", "fail2", "127.0.0.1", nil)

	hookMu.Lock()
	gotCalls := hookCalls
	hookMu.Unlock()
	if gotCalls != 2 {
		t.Fatalf("expected SetErrorHook to be invoked twice (RecordWithError + Record), got %d", gotCalls)
	}
}

func TestAuditService_SnapshotIsolationAndInitializedEmptyTableDetection(t *testing.T) {
	db := openAuditTestDB(t)
	if err := db.AutoMigrate(&models.User{}, &models.SystemSetting{}); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}
	repo := repositories.NewAuditRepository(db)
	userRepo := repositories.NewUserRepository(db)
	svc := NewAuditService(repo)
	svc.SetDB(db)
	svc.SetInitializedChecker(func() (bool, error) {
		if completed, err := userRepo.IsSetupCompleted(); err != nil {
			return false, err
		} else if completed {
			return true, nil
		}
		count, err := userRepo.Count()
		return count > 0, err
	})

	// 1. Brand-new uninitialized instance (no users, setup not completed): empty audit table is Valid=true, Empty=true with warning.
	resUninit, err := svc.VerifyChain()
	if err != nil {
		t.Fatalf("VerifyChain(uninitialized empty): %v", err)
	}
	if !resUninit.Valid || !resUninit.Empty || resUninit.EmptyWarning == "" || resUninit.CheckedEntries != 0 {
		t.Fatalf("expected Valid=true, Empty=true with warning on uninitialized instance, got %+v", resUninit)
	}

	// 2. Initialize instance (create admin user) and record an audit entry, then wipe audit_logs!
	admin := &models.User{
		Username: "rootadmin",
		Email:    "root@example.com",
		Password: "hash",
		Role:     models.RoleAdmin,
		IsActive: true,
	}
	if err := userRepo.CreateFirstAdminIfEmpty(admin); err != nil {
		t.Fatalf("CreateFirstAdminIfEmpty: %v", err)
	}
	if err := svc.RecordWithError(admin.ID, admin.Username, "setup.init", admin.Email, "127.0.0.1", nil); err != nil {
		t.Fatalf("RecordWithError: %v", err)
	}

	// Valid while populated (also exercising snapshot read tx on SQLite).
	resPopulated, err := svc.VerifyChain()
	if err != nil || !resPopulated.Valid || resPopulated.Empty || resPopulated.CheckedEntries != 1 {
		t.Fatalf("expected Valid=true with 1 entry, got %+v err=%v", resPopulated, err)
	}

	// Attacker wipes audit_logs table completely!
	if err := db.Exec("DELETE FROM audit_logs").Error; err != nil {
		t.Fatalf("DELETE FROM audit_logs: %v", err)
	}
	resWiped, err := svc.VerifyChain()
	if err != nil {
		t.Fatalf("VerifyChain(wiped): %v", err)
	}
	if resWiped.Valid || !resWiped.Empty || resWiped.CheckedEntries != 0 {
		t.Fatalf("expected Valid=false, Empty=true when audit_logs is wiped on initialized instance, got %+v", resWiped)
	}
	wantErr := "audit log is empty on an initialized instance (possible tampering or truncation)"
	if resWiped.Error != wantErr {
		t.Fatalf("Error = %q, want %q", resWiped.Error, wantErr)
	}

	// Even if attacker also deletes all users, setup_completed keeps initialized==true so wipe is STILL detected!
	if err := db.Unscoped().Where("1 = 1").Delete(&models.User{}).Error; err != nil {
		t.Fatalf("delete users: %v", err)
	}
	resWipedNoUsers, err := svc.VerifyChain()
	if err != nil {
		t.Fatalf("VerifyChain(wiped + no users): %v", err)
	}
	if resWipedNoUsers.Valid || !resWipedNoUsers.Empty || resWipedNoUsers.Error != wantErr {
		t.Fatalf("expected Valid=false even after user deletion once setup_completed is set, got %+v", resWipedNoUsers)
	}

	// 3. Concurrent appends during batched VerifyChain inside read tx produce consistent valid snapshots.
	origBatch := auditVerifyBatchSize
	auditVerifyBatchSize = 2
	defer func() { auditVerifyBatchSize = origBatch }()

	for i := 0; i < 6; i++ {
		if err := svc.RecordWithError(1, "admin", "seed.event", fmt.Sprintf("seed-%d", i), "127.0.0.1", nil); err != nil {
			t.Fatalf("seed RecordWithError: %v", err)
		}
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 16)
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			if err := svc.RecordWithError(1, "admin", "concurrent.write", fmt.Sprintf("w-%d", i), "127.0.0.1", nil); err != nil {
				errCh <- err
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 6; i++ {
			r, err := svc.VerifyChain()
			if err != nil {
				errCh <- err
				return
			}
			if !r.Valid || r.CheckedEntries < 6 {
				errCh <- fmt.Errorf("torn snapshot during concurrent verify: %+v", r)
				return
			}
		}
	}()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent snapshot verify failed: %v", err)
	}
}

