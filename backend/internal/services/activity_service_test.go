package services

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func TestActivityService_InMemoryFallback(t *testing.T) {
	ctx := context.Background()

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open(sqlite): %v", err)
	}
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	if err := config.RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}

	user := &models.User{
		Username: "act_user",
		Email:    "act@example.com",
		Password: "hash",
		Role:     models.RoleUser,
		IsActive: true,
	}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	fileRepo := repositories.NewFileRepository(db)
	created := make([]*models.File, 0, 25)
	for i := 0; i < 25; i++ {
		f := &models.File{
			UserID:        user.ID,
			Filename:      fmt.Sprintf("f%d.txt", i),
			OriginalName:  fmt.Sprintf("file_%02d.txt", i),
			ObjectKey:     fmt.Sprintf("users/1/f%d", i),
			VirtualPath:   "/",
			MimeType:      "text/plain",
			Size:          100,
			EncryptedSize: 164,
		}
		if err := fileRepo.Create(f); err != nil {
			t.Fatalf("create file %d: %v", i, err)
		}
		created = append(created, f)
	}

	// nil redis -> AIO in-memory bounded activity store!
	svc := NewActivityService(nil, fileRepo)

	// Record 25 views — store must keep only the 20 most recent.
	for i := 0; i < 25; i++ {
		if err := svc.RecordActivity(ctx, user.ID, created[i].ID, ActivityView); err != nil {
			t.Fatalf("RecordActivity(view %d): %v", i, err)
		}
		time.Sleep(time.Millisecond)
	}

	// Record 1 download on file #5 so it outranks view-only files in GetSuggestedFiles.
	if err := svc.RecordActivity(ctx, user.ID, created[5].ID, ActivityDownload); err != nil {
		t.Fatalf("RecordActivity(download): %v", err)
	}

	stats, err := svc.GetActivityStats(ctx, user.ID)
	if err != nil {
		t.Fatalf("GetActivityStats: %v", err)
	}
	if stats["views"] != maxActivityPerKey || stats["downloads"] != 1 {
		t.Fatalf("unexpected stats: %+v (want views=%d downloads=1)", stats, maxActivityPerKey)
	}

	recent, err := svc.GetRecentActivity(ctx, user.ID, ActivityView, 5)
	if err != nil {
		t.Fatalf("GetRecentActivity: %v", err)
	}
	if len(recent) != 5 || recent[0].ID != created[24].ID || recent[4].ID != created[20].ID {
		t.Fatalf("expected most recent 5 files (24..20), got %d starting with %s", len(recent), recent[0].OriginalName)
	}

	suggested, err := svc.GetSuggestedFiles(ctx, user.ID, 5)
	if err != nil {
		t.Fatalf("GetSuggestedFiles: %v", err)
	}
	if len(suggested) != 5 || suggested[0].ID != created[5].ID {
		t.Fatalf("expected downloaded file #5 ranked first in suggested, got %+v", suggested[0].OriginalName)
	}

	// CleanOldActivity with 0 duration removes entries at or before now.
	if err := svc.CleanOldActivity(ctx, user.ID, -time.Second); err != nil {
		t.Fatalf("CleanOldActivity: %v", err)
	}
	statsAfter, _ := svc.GetActivityStats(ctx, user.ID)
	if statsAfter["views"] != 0 || statsAfter["downloads"] != 0 {
		t.Fatalf("expected 0 entries after CleanOldActivity, got %+v", statsAfter)
	}
}
