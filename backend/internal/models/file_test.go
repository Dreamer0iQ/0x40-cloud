package models

import (
	"encoding/json"
	"slices"
	"sync"
	"testing"

	"github.com/google/uuid"
	"gorm.io/gorm/schema"
)

func TestFileModelCompositeIndexes(t *testing.T) {
	parsed, err := schema.Parse(&File{}, &sync.Map{}, schema.NamingStrategy{})
	if err != nil {
		t.Fatalf("schema.Parse(&File{}): %v", err)
	}

	indexList := parsed.ParseIndexes()
	indexes := make(map[string]*schema.Index, len(indexList))
	for _, idx := range indexList {
		indexes[idx.Name] = idx
	}

	wantCols := map[string][]string{
		"idx_files_user_deleted_path": {"user_id", "deleted_at", "virtual_path"},
		"idx_files_user_sha256":       {"user_id", "sha256"},
	}

	for name, expected := range wantCols {
		idx, ok := indexes[name]
		if !ok {
			t.Fatalf("missing expected composite index %q on models.File", name)
		}
		got := make([]string, 0, len(idx.Fields))
		for _, f := range idx.Fields {
			got = append(got, f.DBName)
		}
		if !slices.Equal(got, expected) {
			t.Fatalf("index %q columns mismatch: got %v, want %v", name, got, expected)
		}
	}
}

func TestFileMarshalJSON_ObjectKeyOnlyForE2EE(t *testing.T) {
	regular := File{
		ID:           uuid.New(),
		UserID:       1,
		OriginalName: "secret-plan.pdf",
		ObjectKey:    "users/1/internal-secret-key.enc",
		IsE2EE:       false,
	}

	regularBytes, err := json.Marshal(regular)
	if err != nil {
		t.Fatalf("json.Marshal(regular): %v", err)
	}
	var regularMap map[string]any
	if err := json.Unmarshal(regularBytes, &regularMap); err != nil {
		t.Fatalf("json.Unmarshal(regular): %v", err)
	}
	if _, leaked := regularMap["object_key"]; leaked {
		t.Fatalf("non-E2EE file must NOT expose object_key in JSON, got: %s", string(regularBytes))
	}

	e2ee := File{
		ID:               uuid.New(),
		UserID:           1,
		OriginalName:     "vault.tar.gz",
		ObjectKey:        "users/1/pq-object-key.enc",
		IsE2EE:           true,
		PQKeyFingerprint: "abcd1234ef567890",
	}

	e2eeBytes, err := json.Marshal(&e2ee)
	if err != nil {
		t.Fatalf("json.Marshal(&e2ee): %v", err)
	}
	var e2eeMap map[string]any
	if err := json.Unmarshal(e2eeBytes, &e2eeMap); err != nil {
		t.Fatalf("json.Unmarshal(&e2ee): %v", err)
	}
	if got, _ := e2eeMap["object_key"].(string); got != e2ee.ObjectKey {
		t.Fatalf("E2EE file must expose object_key=%q, got %q (json=%s)", e2ee.ObjectKey, got, string(e2eeBytes))
	}
}
