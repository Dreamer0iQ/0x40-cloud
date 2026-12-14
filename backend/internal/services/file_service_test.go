package services

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/storage"
	"github.com/alicebob/miniredis/v2"
	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

// failQuotaEvalHook selectively fails go-redis EVAL/EVALSHA calls targeting a specific
// quota Lua script while allowing SET NX (quota lock) and other Redis commands to succeed.
type failQuotaEvalHook struct {
	failSHA    string
	failSubstr string
	active     atomic.Bool
}

func (h *failQuotaEvalHook) DialHook(next redis.DialHook) redis.DialHook {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return next(ctx, network, addr)
	}
}

func (h *failQuotaEvalHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if h.active.Load() {
			name := strings.ToLower(cmd.Name())
			args := cmd.Args()
			if (name == "evalsha" || name == "eval") && len(args) >= 2 {
				arg1, _ := args[1].(string)
				if (h.failSHA != "" && arg1 == h.failSHA) || (h.failSubstr != "" && strings.Contains(arg1, h.failSubstr)) {
					err := errors.New("injected redis quota script error")
					cmd.SetErr(err)
					return err
				}
			}
		}
		return next(ctx, cmd)
	}
}

func (h *failQuotaEvalHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		return next(ctx, cmds)
	}
}

func TestFileService_FailClosedQuotaReservationsOnRedisError(t *testing.T) {
	svc, _, _, _, _, qp := newTestFileServiceWithVersioning(t, 5)
	qp.userLimit = 10 << 20
	qp.maxUploadSize = 10 << 20

	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	readFailHook := &failQuotaEvalHook{
		failSHA:    quotaSumActiveScript.Hash(),
		failSubstr: "HGETALL",
	}
	writeFailHook := &failQuotaEvalHook{
		failSHA:    quotaReserveEntryScript.Hash(),
		failSubstr: "HSET",
	}
	rdb.AddHook(readFailHook)
	rdb.AddHook(writeFailHook)
	svc.SetRedisClient(rdb)

	const userID uint = 1

	// 1. Redis read failure inside getReservedQuota (after distributed lock succeeds) MUST fail closed with ErrQuotaBusy.
	readFailHook.active.Store(true)
	if _, err := svc.getReservedQuota(userID); !errors.Is(err, ErrQuotaBusy) {
		t.Fatalf("getReservedQuota on Redis error = %v, want ErrQuotaBusy", err)
	}
	if err := svc.CheckUploadQuotaWithPending(userID, 1024, 0); !errors.Is(err, ErrQuotaBusy) {
		t.Fatalf("CheckUploadQuotaWithPending on Redis read error = %v, want ErrQuotaBusy", err)
	}
	if _, err := svc.ReserveUploadQuotaWithPending(userID, 1024, 0); !errors.Is(err, ErrQuotaBusy) {
		t.Fatalf("ReserveUploadQuotaWithPending on Redis read error = %v, want ErrQuotaBusy", err)
	}
	if _, err := svc.reserveUserQuotaBytes(userID, 1024, 0, true); !errors.Is(err, ErrQuotaBusy) {
		t.Fatalf("reserveUserQuotaBytes on Redis read error = %v, want ErrQuotaBusy", err)
	}
	readFailHook.active.Store(false)

	// 2. Redis write failure inside trackQuotaReservation (after lock + read succeed) MUST fail closed
	//    with ErrQuotaBusy and MUST NOT silently fall back to the local quotaReserved map.
	writeFailHook.active.Store(true)
	if _, err := svc.trackQuotaReservation(userID, 2048); !errors.Is(err, ErrQuotaBusy) {
		t.Fatalf("trackQuotaReservation on Redis write error = %v, want ErrQuotaBusy", err)
	}
	if got := svc.getLocalReservedQuota(userID); got != 0 {
		t.Fatalf("expected 0 local quota reservation fallback on Redis write error, got %d", got)
	}
	if _, err := svc.ReserveUploadQuotaWithPending(userID, 1024, 0); !errors.Is(err, ErrQuotaBusy) {
		t.Fatalf("ReserveUploadQuotaWithPending on Redis write error = %v, want ErrQuotaBusy", err)
	}
	if _, err := svc.reserveUserQuotaBytes(userID, 1024, 0, true); !errors.Is(err, ErrQuotaBusy) {
		t.Fatalf("reserveUserQuotaBytes on Redis write error = %v, want ErrQuotaBusy", err)
	}
	if got := svc.getLocalReservedQuota(userID); got != 0 {
		t.Fatalf("expected 0 local quota reservation after ReserveUploadQuotaWithPending/reserveUserQuotaBytes Redis write failure, got %d", got)
	}
	writeFailHook.active.Store(false)

	// 3. Healthy Redis succeeds and cleanly releases reservation.
	release, err := svc.ReserveUploadQuotaWithPending(userID, 1024, 0)
	if err != nil {
		t.Fatalf("ReserveUploadQuotaWithPending on healthy Redis: %v", err)
	}
	release()

	// 4. Full Redis outage fails closed on both direct helpers without touching local fallback.
	mr.Close()
	if _, err := svc.getReservedQuota(userID); !errors.Is(err, ErrQuotaBusy) {
		t.Fatalf("getReservedQuota on closed Redis = %v, want ErrQuotaBusy", err)
	}
	if _, err := svc.trackQuotaReservation(userID, 512); !errors.Is(err, ErrQuotaBusy) {
		t.Fatalf("trackQuotaReservation on closed Redis = %v, want ErrQuotaBusy", err)
	}
	if got := svc.getLocalReservedQuota(userID); got != 0 {
		t.Fatalf("expected 0 local fallback reservation after closed Redis, got %d", got)
	}
}

func TestFileService_BatchActionMoveConflictMapsToErrFolderExists(t *testing.T) {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("db.DB(): %v", err)
	}
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := config.RunMigrations(db); err != nil {
		t.Fatalf("config.RunMigrations: %v", err)
	}

	user := &models.User{
		Username: "batch_move_u",
		Email:    "batch_move_u@example.com",
		Password: "hash",
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	local, err := storage.NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	t.Cleanup(func() { _ = local.Close() })

	quota := &mockVersionQuotaProvider{userLimit: 10 << 20, maxUploadSize: 10 << 20}
	svc, err := NewFileService(repositories.NewFileRepository(db), nil, nil, local, makeTestMasterKey(0x69), quota, nil)
	if err != nil {
		t.Fatalf("NewFileService: %v", err)
	}

	srcFile, err := svc.StoreFromReader(ctx, user.ID, "conflict.txt", "/Src/", "", 5, "text/plain", bytes.NewReader([]byte("src-1")))
	if err != nil {
		t.Fatalf("StoreFromReader(src): %v", err)
	}
	if _, err := svc.StoreFromReader(ctx, user.ID, "conflict.txt", "/Dst/", "", 5, "text/plain", bytes.NewReader([]byte("dst-1"))); err != nil {
		t.Fatalf("StoreFromReader(dst): %v", err)
	}

	_, err = svc.BatchAction(ctx, user.ID, "move", []uuid.UUID{srcFile.ID}, "/Dst/")
	if !errors.Is(err, ErrFolderExists) {
		t.Fatalf("BatchAction(move) with destination collision = %v, want ErrFolderExists (HTTP 409)", err)
	}
}
