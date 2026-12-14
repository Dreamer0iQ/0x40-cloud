package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	StatCacheFilename       = ".0x40-statcache.json"
	maxStatCacheBytes int64 = 16 << 20 // 16 MiB cap on stat-cache reads
)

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
	path     string
	root     *os.Root
	filename string
	entries  map[string]StatCacheEntry
	dirty    bool
	Hits     int
	Misses   int
}

// LoadStatCacheFromRoot reads the JSON stat-cache strictly inside root via root.Open
// with a 16 MiB cap, rejecting symlinks and non-regular files. Missing or corrupt
// cache files gracefully initialize an empty cache.
func LoadStatCacheFromRoot(root *os.Root, filename string) (*StatCache, error) {
	sc := &StatCache{
		root:     root,
		filename: filename,
		entries:  make(map[string]StatCacheEntry),
	}
	if root == nil || strings.TrimSpace(filename) == "" {
		return sc, nil
	}

	st, err := root.Lstat(filename)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return sc, nil
		}
		return sc, fmt.Errorf("failed to stat cache %s: %w", filename, err)
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing to read symlink stat cache %s", filename)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing to read non-regular stat cache %s", filename)
	}

	f, err := root.Open(filename)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return sc, nil
		}
		return sc, fmt.Errorf("failed to open stat cache %s: %w", filename, err)
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxStatCacheBytes+1))
	if err != nil {
		return sc, fmt.Errorf("failed to read stat cache %s: %w", filename, err)
	}
	if int64(len(raw)) > maxStatCacheBytes {
		return nil, fmt.Errorf("stat cache %s exceeds safety limit of %d bytes", filename, maxStatCacheBytes)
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

// LoadStatCache reads the JSON stat-cache from path (bounded to 16 MiB, rejecting symlinks).
// Missing or corrupt cache files gracefully initialize an empty cache.
func LoadStatCache(cachePath string) (*StatCache, error) {
	sc := &StatCache{
		path:    cachePath,
		entries: make(map[string]StatCacheEntry),
	}
	if strings.TrimSpace(cachePath) == "" {
		return sc, nil
	}

	st, err := os.Lstat(cachePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return sc, nil
		}
		return sc, fmt.Errorf("failed to stat cache %s: %w", cachePath, err)
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing to read symlink stat cache %s", cachePath)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing to read non-regular stat cache %s", cachePath)
	}

	f, err := os.Open(cachePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return sc, nil
		}
		return sc, fmt.Errorf("failed to read stat cache %s: %w", cachePath, err)
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxStatCacheBytes+1))
	if err != nil {
		return sc, fmt.Errorf("failed to read stat cache %s: %w", cachePath, err)
	}
	if int64(len(raw)) > maxStatCacheBytes {
		return nil, fmt.Errorf("stat cache %s exceeds safety limit of %d bytes", cachePath, maxStatCacheBytes)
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

// Save atomically persists the stat cache to disk (confined inside sc.root when
// loaded via LoadStatCacheFromRoot) if it has been modified.
func (sc *StatCache) Save() error {
	if sc == nil || !sc.dirty {
		return nil
	}
	if sc.root != nil && strings.TrimSpace(sc.filename) != "" {
		if st, err := sc.root.Lstat(sc.filename); err == nil {
			if st.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing to overwrite symlink stat cache %s", sc.filename)
			}
			if !st.Mode().IsRegular() {
				return fmt.Errorf("refusing to overwrite non-regular stat cache %s", sc.filename)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("failed to stat cache %s before save: %w", sc.filename, err)
		}

		payload, err := json.MarshalIndent(sc.entries, "", "  ")
		if err != nil {
			return fmt.Errorf("failed to encode stat cache %s: %w", sc.filename, err)
		}
		payload = append(payload, '\n')

		tmp, tmpRel, err := rootCreateTemp(sc.root, ".", ".0x40-statcache-", ".tmp", 0o600)
		if err != nil {
			return fmt.Errorf("failed to create temp stat cache: %w", err)
		}
		cleanup := func() {
			if tmp != nil {
				_ = tmp.Close()
				tmp = nil
			}
			if tmpRel != "" {
				_ = sc.root.Remove(tmpRel)
				tmpRel = ""
			}
		}
		if err := tmp.Chmod(0o600); err != nil {
			cleanup()
			return fmt.Errorf("failed to chmod temp stat cache: %w", err)
		}
		if _, err := tmp.Write(payload); err != nil {
			cleanup()
			return fmt.Errorf("failed to write temp stat cache: %w", err)
		}
		if err := tmp.Sync(); err != nil {
			cleanup()
			return fmt.Errorf("failed to sync temp stat cache: %w", err)
		}
		if err := tmp.Close(); err != nil {
			tmp = nil
			cleanup()
			return fmt.Errorf("failed to close temp stat cache: %w", err)
		}
		tmp = nil
		if err := sc.root.Rename(tmpRel, sc.filename); err != nil {
			cleanup()
			return fmt.Errorf("failed to save stat cache %s: %w", sc.filename, err)
		}
		tmpRel = ""
		sc.dirty = false
		return nil
	}

	if strings.TrimSpace(sc.path) == "" {
		return nil
	}
	if err := writeJSONFileAtomic(sc.path, ".0x40-statcache-*.tmp", 0o600, sc.entries); err != nil {
		return fmt.Errorf("failed to save stat cache %s: %w", sc.path, err)
	}
	sc.dirty = false
	return nil
}

// writeJSONFileAtomic atomically serializes v as indented JSON to targetPath,
// refusing to overwrite symlinks.
func writeJSONFileAtomic(targetPath, tmpPattern string, perm os.FileMode, v any) error {
	if st, err := os.Lstat(targetPath); err == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite symlink %s", targetPath)
		}
		if !st.Mode().IsRegular() {
			return fmt.Errorf("refusing to overwrite non-regular file %s", targetPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat %s: %w", targetPath, err)
	}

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
