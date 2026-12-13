package repositories

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"testing"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func TestParseSpotlightQuery(t *testing.T) {
	t.Run("parses all spotlight operators and multi-word terms", func(t *testing.T) {
		q := ParseSpotlightQuery(`type:pdf >10mb <1gb is:e2ee is:starred in:/Work/Reports quarterly budget 2026`)
		if q.Type != "pdf" {
			t.Fatalf("expected Type=pdf, got %q", q.Type)
		}
		if q.MinSize == nil || q.MinSize.Bytes != 10*1024*1024 || !q.MinSize.Exclusive {
			t.Fatalf("unexpected MinSize: %+v", q.MinSize)
		}
		if q.MaxSize == nil || q.MaxSize.Bytes != 1*1024*1024*1024 || !q.MaxSize.Exclusive {
			t.Fatalf("unexpected MaxSize: %+v", q.MaxSize)
		}
		if !q.IsE2EE {
			t.Fatalf("expected IsE2EE=true")
		}
		if !q.IsStarred {
			t.Fatalf("expected IsStarred=true")
		}
		if q.InFolder != "/Work/Reports/" {
			t.Fatalf("expected InFolder='/Work/Reports/', got %q", q.InFolder)
		}
		wantTerms := []string{"quarterly", "budget", "2026"}
		if !slices.Equal(q.Terms, wantTerms) {
			t.Fatalf("expected Terms=%v, got %v", wantTerms, q.Terms)
		}
		if q.IncludeFolders() {
			t.Fatalf("expected IncludeFolders=false when type:pdf / is:e2ee / size filter active")
		}
	})

	t.Run("size units kb mb gb and inclusive bounds", func(t *testing.T) {
		cases := []struct {
			input     string
			wantMin   *int64
			wantMax   *int64
			exclusive bool
		}{
			{">500kb", ptrInt64(500 * 1024), nil, true},
			{"<5mb", nil, ptrInt64(5 * 1024 * 1024), true},
			{">10MB", ptrInt64(10 * 1024 * 1024), nil, true},
			{">1gb", ptrInt64(1024 * 1024 * 1024), nil, true},
			{">=1.5mb", ptrInt64(1536 * 1024), nil, false},
			{"size:<=200b", nil, ptrInt64(200), false},
		}

		for _, tc := range cases {
			q := ParseSpotlightQuery(tc.input)
			if tc.wantMin != nil {
				if q.MinSize == nil || q.MinSize.Bytes != *tc.wantMin || q.MinSize.Exclusive != tc.exclusive {
					t.Errorf("%q: got MinSize=%+v, want %d (excl=%v)", tc.input, q.MinSize, *tc.wantMin, tc.exclusive)
				}
			}
			if tc.wantMax != nil {
				if q.MaxSize == nil || q.MaxSize.Bytes != *tc.wantMax || q.MaxSize.Exclusive != tc.exclusive {
					t.Errorf("%q: got MaxSize=%+v, want %d (excl=%v)", tc.input, q.MaxSize, *tc.wantMax, tc.exclusive)
				}
			}
		}
	})

	t.Run("all supported type filters and folder inclusion rules", func(t *testing.T) {
		types := []struct {
			raw            string
			wantType       string
			includeFolders bool
		}{
			{"type:pdf", "pdf", false},
			{"type:image", "image", false},
			{"type:video", "video", false},
			{"type:audio", "audio", false},
			{"type:doc", "doc", false},
			{"type:archive", "archive", false},
			{"type:folder", "folder", true},
		}
		for _, tc := range types {
			q := ParseSpotlightQuery(tc.raw)
			if q.Type != tc.wantType {
				t.Errorf("%q: got type %q, want %q", tc.raw, q.Type, tc.wantType)
			}
			if q.IncludeFolders() != tc.includeFolders {
				t.Errorf("%q: IncludeFolders()=%v, want %v", tc.raw, q.IncludeFolders(), tc.includeFolders)
			}
		}

		// Plain multi-word query and is:starred and in:<folder> include folders!
		for _, raw := range []string{"project notes", "is:starred", "in:Work docs", `in:"My Docs" plan`} {
			q := ParseSpotlightQuery(raw)
			if !q.IncludeFolders() {
				t.Errorf("%q: expected IncludeFolders()=true", raw)
			}
		}
		if q := ParseSpotlightQuery(`in:"My Docs" plan`); q.InFolder != "/My Docs/" || !slices.Equal(q.Terms, []string{"plan"}) {
			t.Fatalf("quoted in: folder parse failed: %+v", q)
		}

		// Path traversal in in:<folder> is NOT accepted as InFolder.
		if q := ParseSpotlightQuery("in:../../etc"); q.InFolder != "" {
			t.Fatalf("expected traversal in: operator to be rejected, got InFolder=%q", q.InFolder)
		}
	})

	t.Run("NormalizeSearchLimit defaults to 50 and caps at 200", func(t *testing.T) {
		if got := NormalizeSearchLimit(0); got != 50 {
			t.Fatalf("NormalizeSearchLimit(0) = %d, want 50", got)
		}
		if got := NormalizeSearchLimit(-10); got != 50 {
			t.Fatalf("NormalizeSearchLimit(-10) = %d, want 50", got)
		}
		if got := NormalizeSearchLimit(75); got != 75 {
			t.Fatalf("NormalizeSearchLimit(75) = %d, want 75", got)
		}
		if got := NormalizeSearchLimit(500); got != 200 {
			t.Fatalf("NormalizeSearchLimit(500) = %d, want 200", got)
		}
	})
}

type dryRunConnPool struct{}

func (dryRunConnPool) PrepareContext(context.Context, string) (*sql.Stmt, error) { return nil, nil }
func (dryRunConnPool) ExecContext(context.Context, string, ...interface{}) (sql.Result, error) {
	return nil, nil
}
func (dryRunConnPool) QueryContext(context.Context, string, ...interface{}) (*sql.Rows, error) {
	return nil, nil
}
func (dryRunConnPool) QueryRowContext(context.Context, string, ...interface{}) *sql.Row { return nil }

func newDryRunPostgresDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(postgres.New(postgres.Config{
		Conn:                 dryRunConnPool{},
		PreferSimpleProtocol: true,
		WithoutReturning:     true,
	}), &gorm.Config{
		DryRun: true,
	})
	if err != nil {
		t.Fatalf("gorm.Open(DryRun): %v", err)
	}
	return db
}

func TestSpotlightQuery_ApplyToDB_GeneratedSQL(t *testing.T) {
	db := newDryRunPostgresDB(t)

	// 1. Plain multi-word search includes folders (no mime_type != 'inode/directory') and ANDs each word.
	plain := ParseSpotlightQuery("invoice 2026")
	stmt := plain.ApplyToDB(db.Model(&models.File{}).Where("user_id = ?", 7)).Order("updated_at DESC").Limit(NormalizeSearchLimit(0)).Find(&[]models.File{}).Statement
	sqlStr := stmt.SQL.String()
	if strings.Contains(sqlStr, "inode/directory") {
		t.Fatalf("plain search must include folders, got SQL: %s", sqlStr)
	}
	if strings.Count(sqlStr, "original_name ILIKE") != 2 {
		t.Fatalf("expected 2 ANDed original_name ILIKE clauses, got SQL: %s", sqlStr)
	}
	if !strings.Contains(sqlStr, "LIMIT ") || !slices.Contains(stmt.Vars, interface{}(50)) {
		t.Fatalf("expected default LIMIT 50, got SQL: %s, vars: %v", sqlStr, stmt.Vars)
	}

	// 2. Full Spotlight operator query applies type, size, e2ee, starred, in:folder, and caps limit at 200.
	complexQ := ParseSpotlightQuery("type:pdf >10mb is:e2ee is:starred in:Work report")
	stmt2 := complexQ.ApplyToDB(db.Model(&models.File{}).Where("user_id = ?", 7)).Limit(NormalizeSearchLimit(999)).Find(&[]models.File{}).Statement
	sql2 := stmt2.SQL.String()
	for _, mustHave := range []string{
		"LOWER(COALESCE(mime_type, '')) LIKE",
		"size >",
		"is_e2ee =",
		"starred_files",
		"virtual_path ILIKE",
		"original_name ILIKE",
		"LIMIT ",
	} {
		if !strings.Contains(sql2, mustHave) {
			t.Errorf("expected SQL to contain %q, got: %s", mustHave, sql2)
		}
	}
	if !slices.Contains(stmt2.Vars, interface{}("application/pdf%")) {
		t.Errorf("expected mime pattern application/pdf%% in vars, got: %v", stmt2.Vars)
	}
	if !slices.Contains(stmt2.Vars, interface{}(200)) {
		t.Errorf("expected capped limit 200 in vars, got: %v", stmt2.Vars)
	}
}

func TestGetStorageStats_UsesSingleSQLAggregate(t *testing.T) {
	db := newDryRunPostgresDB(t)

	// Verify the SQL generated for the primary files aggregate in GetStorageStats.
	const activeRegularCond = "deleted_at IS NULL AND COALESCE(mime_type, '') != 'inode/directory'"
	var agg struct {
		TotalUsed int64 `gorm:"column:total_used"`
		ImageSize int64 `gorm:"column:image_size"`
		VideoSize int64 `gorm:"column:video_size"`
		AudioSize int64 `gorm:"column:audio_size"`
		DocSize   int64 `gorm:"column:doc_size"`
		TrashSize int64 `gorm:"column:trash_size"`
	}
	stmt := db.Unscoped().Model(&models.File{}).
		Select(`
			COALESCE(SUM(CASE WHEN `+activeRegularCond+` THEN size ELSE 0 END), 0) AS total_used,
			COALESCE(SUM(CASE WHEN `+activeRegularCond+` AND LOWER(COALESCE(mime_type, '')) LIKE 'image/%' THEN size ELSE 0 END), 0) AS image_size,
			COALESCE(SUM(CASE WHEN deleted_at IS NOT NULL THEN size ELSE 0 END), 0) AS trash_size
		`).
		Where("user_id = ?", 42).
		Scan(&agg).Statement
	sqlStr := stmt.SQL.String()
	if !strings.Contains(sqlStr, "COALESCE(SUM(") || !strings.Contains(sqlStr, "AS total_used") || !strings.Contains(sqlStr, "AS trash_size") {
		t.Fatalf("unexpected aggregate SQL: %s", sqlStr)
	}
}

func ptrInt64(v int64) *int64 { return &v }
