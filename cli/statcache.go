package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const StatCacheFilename = ".0x40-statcache.json"

// StatCacheEntry stores file stat metadata and its cached SHA-256 hex digest.
type StatCacheEntry struct {
	Size            int64  `json:"size"`
	ModTimeUnixNano int64  `json:"mod_time_unix_nano"`
	SHA256          string `json:"sha256"`
}

// StatCache maps normalized relative paths (or absolute paths for standalone put)
// to cached (size, mod_time_unix_nano, sha256) entries so unchanged multi-gigabyte
// files do not need to be re-hashed on every sync/bisync/put run.
type StatCache struct {
	path    string
	entries map[string]StatCacheEntry
	dirty   bool
	Hits    int
	Misses  int
}

// LoadStatCache reads the JSON stat-cache from path. Missing or unreadable/corrupt
// cache files gracefully initialize an empty cache.
func LoadStatCache(cachePath string) (*StatCache, error) {
	sc := &StatCache{
		path:    cachePath,
		entries: make(map[string]StatCacheEntry),
	}
	if strings.TrimSpace(cachePath) == "" {
		return sc, nil
	}

	raw, err := os.ReadFile(cachePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return sc, nil
		}
		return sc, fmt.Errorf("failed to read stat cache %s: %w", cachePath, err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return sc, nil
	}

	var decoded map[string]StatCacheEntry
	if err := json.Unmarshal(raw, &decoded); err != nil {
		// Recover cleanly from corrupt cache file instead of blocking sync.
		sc.dirty = true
		return sc, nil
	}
	if decoded != nil {
		sc.entries = decoded
	}
	return sc, nil
}

// Lookup returns the cached SHA-256 digest if key matches size and modTimeUnixNano.
func (sc *StatCache) Lookup(key string, size, modTimeUnixNano int64) (string, bool) {
	if sc == nil {
		return "", false
	}
	entry, ok := sc.entries[key]
	if !ok || entry.SHA256 == "" {
		return "", false
	}
	if entry.Size == size && entry.ModTimeUnixNano == modTimeUnixNano {
		return entry.SHA256, true
	}
	return "", false
}

// Put records a file's stat signature and SHA-256 digest in the cache.
func (sc *StatCache) Put(key string, size, modTimeUnixNano int64, sha256Hex string) {
	if sc == nil || key == "" || sha256Hex == "" {
		return
	}
	prev, ok := sc.entries[key]
	if ok && prev.Size == size && prev.ModTimeUnixNano == modTimeUnixNano && prev.SHA256 == sha256Hex {
		return
	}
	sc.entries[key] = StatCacheEntry{
		Size:            size,
		ModTimeUnixNano: modTimeUnixNano,
		SHA256:          sha256Hex,
	}
	sc.dirty = true
}

// Delete removes a key from the stat cache.
func (sc *StatCache) Delete(key string) {
	if sc == nil {
		return
	}
	if _, ok := sc.entries[key]; ok {
		delete(sc.entries, key)
		sc.dirty = true
	}
}

// Prune removes entries not present in keepKeys.
func (sc *StatCache) Prune(keepKeys map[string]bool) {
	if sc == nil {
		return
	}
	for k := range sc.entries {
		if !keepKeys[k] {
			delete(sc.entries, k)
			sc.dirty = true
		}
	}
}

// HashFile returns the cached SHA-256 when (size, mtime) match, or hashes absPath
// and updates the cache on a miss.
func (sc *StatCache) HashFile(key, absPath string, info os.FileInfo) (string, error) {
	if info == nil {
		var err error
		info, err = os.Stat(absPath)
		if err != nil {
			return "", err
		}
	}
	size := info.Size()
	mtimeNS := info.ModTime().UnixNano()

	if cached, ok := sc.Lookup(key, size, mtimeNS); ok {
		sc.Hits++
		return cached, nil
	}

	sum, err := hashFileSHA256(absPath)
	if err != nil {
		return "", err
	}
	if sc != nil {
		sc.Misses++
		sc.Put(key, size, mtimeNS, sum)
	}
	return sum, nil
}

// Save atomically persists the stat cache to disk if it has been modified.
func (sc *StatCache) Save() error {
	if sc == nil || strings.TrimSpace(sc.path) == "" || !sc.dirty {
		return nil
	}
	if err := writeJSONFileAtomic(sc.path, ".0x40-statcache-*.tmp", 0o600, sc.entries); err != nil {
		return fmt.Errorf("failed to save stat cache %s: %w", sc.path, err)
	}
	sc.dirty = false
	return nil
}

// writeJSONFileAtomic atomically serializes v as indented JSON to targetPath.
func writeJSONFileAtomic(targetPath, tmpPattern string, perm os.FileMode, v any) error {
	dir := filepath.Dir(targetPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create directory %s: %w", dir, err)
		}
	}

	payload, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal JSON: %w", err)
	}
	payload = append(payload, '\n')

	tmp, err := os.CreateTemp(dir, tmpPattern)
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = os.Remove(tmpPath)
	}

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		cleanup()
		return fmt.Errorf("rename temp file to %s: %w", targetPath, err)
	}
	_ = os.Chmod(targetPath, perm)
	return nil
}
