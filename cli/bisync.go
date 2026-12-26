package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	BisyncStateFilename = ".0x40-bisync-state.json"
	BisyncLockFilename  = ".0x40-bisync.lock"
	bisyncStateVersion  = 1
	maxConflictAttempts = 1000
)

var errLocalModifiedConcurrently = errors.New("local file modified concurrently during bisync")

type bisyncLockRecord struct {
	PID       int       `json:"pid"`
	CreatedAt time.Time `json:"created_at"`
}

// acquireBisyncLock acquires an OS kernel exclusive non-blocking advisory lock
// (flock(2) on Unix, LockFileEx on Windows) on <localAbs>/.0x40-bisync.lock and
// holds the open descriptor for the process lifetime. Because the OS kernel
// automatically releases the lock on process termination or crash, stale lockfiles
// and PID-reuse lockouts cannot occur (SEC-53).
func acquireBisyncLock(localAbs string, now time.Time) (func(), error) {
	root, err := os.OpenRoot(localAbs)
	if err != nil {
		return nil, fmt.Errorf("failed to open bisync directory %s for lock: %w", localAbs, err)
	}
	lockPath := filepath.Join(localAbs, BisyncLockFilename)
	f, err := root.OpenFile(BisyncLockFilename, os.O_CREATE|os.O_RDWR, 0o600)
	_ = root.Close()
	if err != nil {
		return nil, fmt.Errorf("failed to open bisync lock %s: %w", lockPath, err)
	}

	if err := lockFileNonBlocking(f); err != nil {
		var existing bisyncLockRecord
		if raw, readErr := io.ReadAll(io.LimitReader(f, 4096)); readErr == nil && len(strings.TrimSpace(string(raw))) > 0 {
			_ = json.Unmarshal(raw, &existing)
		}
		_ = f.Close()
		if errors.Is(err, errLockBusy) {
			if existing.PID > 0 {
				return nil, fmt.Errorf("another bisync process (pid %d) holds %s — wait for it to finish", existing.PID, lockPath)
			}
			return nil, fmt.Errorf("another bisync process holds %s — wait for it to finish", lockPath)
		}
		return nil, fmt.Errorf("failed to acquire kernel lock on %s: %w", lockPath, err)
	}

	_ = f.Chmod(0o600)
	payload, _ := json.Marshal(bisyncLockRecord{
		PID:       os.Getpid(),
		CreatedAt: now.UTC(),
	})
	_ = f.Truncate(0)
	_, _ = f.Seek(0, io.SeekStart)
	_, _ = f.Write(append(payload, '\n'))
	_ = f.Sync()

	var releaseOnce sync.Once
	return func() {
		releaseOnce.Do(func() {
			_ = unlockFile(f)
			_ = f.Close()
		})
	}, nil
}

// BisyncStateEntry records the last-known synchronized state for one relative file path.
type BisyncStateEntry struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// BisyncState is persisted atomically to <local-dir>/.0x40-bisync-state.json.
type BisyncState struct {
	Version   int                         `json:"version"`
	ServerURL string                      `json:"server_url,omitempty"`
	RemoteDir string                      `json:"remote_dir"`
	UpdatedAt time.Time                   `json:"updated_at"`
	Files     map[string]BisyncStateEntry `json:"files"`
}

type bisyncActionRecord struct {
	Action       string `json:"action"`
	Path         string `json:"path"`
	ConflictPath string `json:"conflict_path,omitempty"`
	Size         int64  `json:"size,omitempty"`
	FileID       string `json:"file_id,omitempty"`
}

type bisyncSummary struct {
	LocalDir         string               `json:"local_dir"`
	RemoteDir        string               `json:"remote_dir"`
	DryRun           bool                 `json:"dry_run"`
	ConflictStrategy string               `json:"conflict_strategy"`
	Uploaded         int                  `json:"uploaded"`
	Downloaded       int                  `json:"downloaded"`
	DeletedLocal     int                  `json:"deleted_local"`
	DeletedRemote    int                  `json:"deleted_remote"`
	Skipped          int                  `json:"skipped"`
	Conflicts        int                  `json:"conflicts"`
	StatCacheHits    int                  `json:"stat_cache_hits"`
	StatCacheMisses  int                  `json:"stat_cache_misses"`
	Actions          []bisyncActionRecord `json:"actions"`
}

func loadBisyncState(statePath string) (*BisyncState, error) {
	root, err := os.OpenRoot(filepath.Dir(statePath))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &BisyncState{
				Version: bisyncStateVersion,
				Files:   make(map[string]BisyncStateEntry),
			}, nil
		}
		return nil, fmt.Errorf("failed to open bisync state directory: %w", err)
	}
	defer root.Close()
	return loadBisyncStateFromRoot(root, filepath.Base(statePath))
}

func loadBisyncStateFromRoot(root *os.Root, filename string) (*BisyncState, error) {
	st := &BisyncState{
		Version: bisyncStateVersion,
		Files:   make(map[string]BisyncStateEntry),
	}
	f, err := root.Open(filename)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return st, nil
		}
		return nil, fmt.Errorf("failed to read bisync state %s: %w", filename, err)
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxJSONResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read bisync state %s: %w", filename, err)
	}
	if int64(len(raw)) > maxJSONResponseBytes {
		return nil, fmt.Errorf("bisync state %s exceeds safety limit of %d bytes", filename, maxJSONResponseBytes)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return st, nil
	}
	if err := json.Unmarshal(raw, st); err != nil {
		return nil, fmt.Errorf("failed to parse bisync state %s: %w", filename, err)
	}
	if st.Files == nil {
		st.Files = make(map[string]BisyncStateEntry)
	}
	return st, nil
}

func saveBisyncStateInRoot(root *os.Root, filename string, st *BisyncState) error {
	if st.Files == nil {
		st.Files = make(map[string]BisyncStateEntry)
	}
	st.Version = bisyncStateVersion
	payload, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to encode bisync state: %w", err)
	}
	payload = append(payload, '\n')

	tmp, tmpRel, err := rootCreateTemp(root, ".", ".0x40-bisync-state-", ".tmp", 0o600)
	if err != nil {
		return fmt.Errorf("failed to create temp bisync state: %w", err)
	}
	cleanup := func() {
		if tmp != nil {
			_ = tmp.Close()
			tmp = nil
		}
		if tmpRel != "" {
			_ = root.Remove(tmpRel)
			tmpRel = ""
		}
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("failed to chmod temp bisync state: %w", err)
	}
	if _, err := tmp.Write(payload); err != nil {
		cleanup()
		return fmt.Errorf("failed to write temp bisync state: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("failed to sync temp bisync state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		tmp = nil
		cleanup()
		return fmt.Errorf("failed to close temp bisync state: %w", err)
	}
	tmp = nil
	if err := root.Rename(tmpRel, filename); err != nil {
		cleanup()
		return fmt.Errorf("failed to save bisync state %s: %w", filename, err)
	}
	tmpRel = ""
	return nil
}

func (a *App) cmdBisync(args []string) error {
	fsFlags := flag.NewFlagSet("bisync", flag.ContinueOnError)
	fsFlags.SetOutput(a.Stderr)
	watchFlag := fsFlags.Bool("watch", false, "Continuously poll and re-sync on an interval")
	intervalFlag := fsFlags.String("interval", "5s", "Polling interval when --watch is enabled (e.g. 5s, 30s, 1m)")
	dryRunFlag := fsFlags.Bool("dry-run", false, "Preview two-way sync actions without modifying files")
	conflictFlag := fsFlags.String("conflict", "keep-both", "Conflict resolution strategy: keep-both, local, or remote")
	resetStateFlag := fsFlags.Bool("reset-state", false, "Reset saved bisync state when switching to a different remote-dir or server")
	jsonFlag := a.registerJSONFlag(fsFlags)

	if err := parseFlagsInterspersed(fsFlags, args); err != nil {
		return err
	}
	if fsFlags.NArg() != 2 {
		return errors.New("usage: 0x40 bisync <local-dir> <remote-dir> [--watch] [--interval 5s] [--dry-run] [--conflict keep-both|local|remote] [--reset-state] [--json]")
	}

	conflictStrategy := strings.ToLower(strings.TrimSpace(*conflictFlag))
	switch conflictStrategy {
	case "keep-both", "local", "remote":
	default:
		return fmt.Errorf("invalid --conflict value %q (must be keep-both, local, or remote)", *conflictFlag)
	}

	interval, err := parseDuration(*intervalFlag)
	if err != nil {
		return fmt.Errorf("invalid --interval %q: %w", *intervalFlag, err)
	}

	localDir := fsFlags.Arg(0)
	remoteDirArg := fsFlags.Arg(1)

	info, err := os.Stat(localDir)
	if err != nil {
		return fmt.Errorf("local directory error: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", localDir)
	}
	localAbs, err := filepath.Abs(localDir)
	if err != nil {
		return fmt.Errorf("failed to resolve local directory %s: %w", localDir, err)
	}
	// Resolve symlinks on localDir itself so filepath.WalkDir never sees 0 local files
	// and deletes every remote file (SEC-17).
	localAbs, err = filepath.EvalSymlinks(localAbs)
	if err != nil {
		return fmt.Errorf("failed to resolve symlinks for local directory %s: %w", localDir, err)
	}

	cleanRemote, err := sanitizeVirtualPath(remoteDirArg)
	if err != nil {
		return err
	}
	remotePrefix := normalizeDirPath(cleanRemote)

	client, _, err := a.newClientFromConfig()
	if err != nil {
		return err
	}

	baseCtx := a.WatchCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	// Register SIGINT/SIGTERM handling for BOTH single-run and --watch modes so
	// deferred lock release and temp-file cleanups always execute cleanly (SEC-53).
	ctx, stop := signal.NotifyContext(baseCtx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	if !*dryRunFlag {
		releaseLock, lockErr := acquireBisyncLock(localAbs, a.now())
		if lockErr != nil {
			return lockErr
		}
		defer releaseLock()
	}

	resetState := *resetStateFlag
	runOnce := func() error {
		summary, err := a.runBisyncPass(ctx, client, localDir, localAbs, remotePrefix, *dryRunFlag, conflictStrategy, resetState, *jsonFlag)
		if err != nil {
			return err
		}
		if !*dryRunFlag {
			resetState = false
		}
		if *jsonFlag {
			if *watchFlag {
				return writeCompactJSONOutput(a.Stdout, summary)
			}
			return writeJSONOutput(a.Stdout, summary)
		}
		if *dryRunFlag {
			fmt.Fprintf(a.Stdout, "Bisync dry-run complete: %d uploaded, %d downloaded, %d deleted local, %d deleted remote, %d skipped, %d conflicts\n",
				summary.Uploaded, summary.Downloaded, summary.DeletedLocal, summary.DeletedRemote, summary.Skipped, summary.Conflicts)
		} else {
			fmt.Fprintf(a.Stdout, "Bisync complete: %d uploaded, %d downloaded, %d deleted local, %d deleted remote, %d skipped, %d conflicts\n",
				summary.Uploaded, summary.Downloaded, summary.DeletedLocal, summary.DeletedRemote, summary.Skipped, summary.Conflicts)
		}
		return nil
	}

	if !*watchFlag {
		return runOnce()
	}

	if !*jsonFlag {
		fmt.Fprintf(a.Stderr, "Watching %s <-> %s every %s (Ctrl+C to stop)...\n", sanitizeTerminalString(localDir), sanitizeTerminalString(remotePrefix), interval)
	}

	if err := runOnce(); err != nil {
		return err
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			if !*jsonFlag {
				fmt.Fprintln(a.Stderr, "Bisync watch stopped cleanly.")
			}
			return nil
		case <-ticker.C:
			if err := runOnce(); err != nil {
				if ctx.Err() != nil {
					if !*jsonFlag {
						fmt.Fprintln(a.Stderr, "Bisync watch stopped cleanly.")
					}
					return nil
				}
				fmt.Fprintf(a.Stderr, "Warning: bisync watch cycle failed: %v\n", err)
			}
		}
	}
}

func normalizeStateServerURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if norm, err := normalizeServerURL(trimmed, nil); err == nil {
		return norm
	}
	return strings.TrimRight(trimmed, "/")
}

func (a *App) runBisyncPass(
	ctx context.Context,
	client *Client,
	localDir string,
	localAbs string,
	remotePrefix string,
	dryRun bool,
	conflictStrategy string,
	resetState bool,
	jsonOut bool,
) (*bisyncSummary, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("bisync interrupted: %w", err)
	}

	localRoot, err := os.OpenRoot(localAbs)
	if err != nil {
		return nil, fmt.Errorf("failed to open bisync root %s: %w", localDir, err)
	}
	defer localRoot.Close()

	ignorer, err := LoadIgnoreFileFromRoot(localRoot)
	if err != nil {
		return nil, fmt.Errorf("failed to load %s: %w", IgnoreFilename, err)
	}

	statCache, err := LoadStatCacheFromRoot(localRoot, StatCacheFilename)
	if err != nil {
		return nil, err
	}

	prevState, err := loadBisyncStateFromRoot(localRoot, BisyncStateFilename)
	if err != nil {
		return nil, err
	}

	currentServerURL := normalizeStateServerURL(client.BaseURL)
	prevRemoteDir := strings.TrimSpace(prevState.RemoteDir)
	prevServerURL := normalizeStateServerURL(prevState.ServerURL)

	// Safety guard (SEC-17): refuse to reconcile against a different RemoteDir or ServerURL,
	// or against a non-empty state missing RemoteDir/ServerURL bindings, unless --reset-state is passed.
	remoteMismatch := prevRemoteDir != "" && normalizeDirPath(prevRemoteDir) != remotePrefix
	serverMismatch := prevServerURL != "" && !strings.EqualFold(prevServerURL, currentServerURL)
	missingBinding := len(prevState.Files) > 0 && (prevRemoteDir == "" || prevServerURL == "")

	if remoteMismatch || serverMismatch || missingBinding {
		if !resetState {
			switch {
			case serverMismatch:
				return nil, fmt.Errorf(
					"bisync safety abort: %s is bound to server %q, but current server is %q (continuing could treat missing remote files as deletions and remove local files). Switch back to %q or pass --reset-state to start a fresh baseline without deleting local files",
					BisyncStateFilename, prevServerURL, currentServerURL, prevServerURL,
				)
			case remoteMismatch:
				return nil, fmt.Errorf(
					"bisync safety abort: %s is bound to remote directory %q, but target is %q (continuing could treat missing remote files as deletions and remove local files). Re-run with %q or pass --reset-state to start a fresh baseline without deleting local files",
					BisyncStateFilename, prevRemoteDir, remotePrefix, prevRemoteDir,
				)
			default:
				return nil, fmt.Errorf(
					"bisync safety abort: %s has %d tracked file(s) but is missing server_url or remote_dir binding (continuing could cause unintended deletions). Pass --reset-state to start a fresh baseline without deleting local files",
					BisyncStateFilename, len(prevState.Files),
				)
			}
		}
		prevState = &BisyncState{
			Version:   bisyncStateVersion,
			ServerURL: currentServerURL,
			RemoteDir: remotePrefix,
			Files:     make(map[string]BisyncStateEntry),
		}
	}

	allRemote, err := client.GetAllFilesContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list remote files: %w", err)
	}

	existingDirs, remoteFiles := buildRemoteSyncIndex(allRemote, remotePrefix, ignorer)
	localFiles, localMap, err := walkLocalSyncFilesInRoot(ctx, localAbs, localRoot, ignorer, statCache)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("bisync interrupted: %w", ctx.Err())
		}
		return nil, fmt.Errorf("failed to walk %s: %w", localDir, err)
	}

	// Build sorted union of all relative paths across prev, local, and remote.
	pathSet := make(map[string]struct{}, len(prevState.Files)+len(localFiles)+len(remoteFiles))
	for rel := range prevState.Files {
		if !ignorer.Match(rel, false) {
			pathSet[rel] = struct{}{}
		}
	}
	for _, lf := range localFiles {
		pathSet[lf.relPath] = struct{}{}
	}
	for rel := range remoteFiles {
		pathSet[rel] = struct{}{}
	}

	allPaths := make([]string, 0, len(pathSet))
	for rel := range pathSet {
		allPaths = append(allPaths, rel)
	}
	sort.Strings(allPaths)

	ensureRemoteDir := makeRemoteDirEnsurerContext(ctx, client, existingDirs)

	prefixTag := ""
	if dryRun {
		prefixTag = "[dry-run] "
	}

	summary := &bisyncSummary{
		LocalDir:         localDir,
		RemoteDir:        remotePrefix,
		DryRun:           dryRun,
		ConflictStrategy: conflictStrategy,
		Actions:          []bisyncActionRecord{},
	}

	const stateBatchFlushThreshold = 50

	stateFiles := make(map[string]BisyncStateEntry, len(prevState.Files)+len(allPaths))
	for k, v := range prevState.Files {
		stateFiles[k] = v
	}
	keepStatKeys := make(map[string]bool, len(allPaths))
	stateDirty := false
	pendingBatchUpdates := 0

	flushBisyncState := func(force bool) error {
		if dryRun {
			return nil
		}
		if !force && !stateDirty {
			return nil
		}
		if err := saveBisyncStateInRoot(localRoot, BisyncStateFilename, &BisyncState{
			Version:   bisyncStateVersion,
			ServerURL: currentServerURL,
			RemoteDir: remotePrefix,
			UpdatedAt: a.now().UTC(),
			Files:     stateFiles,
		}); err != nil {
			return err
		}
		stateDirty = false
		pendingBatchUpdates = 0
		return nil
	}

	// Persist any completed progress + stat cache on mid-sync error or SIGINT/SIGTERM cancellation.
	defer func() {
		if dryRun {
			return
		}
		if stateDirty {
			_ = flushBisyncState(true)
		}
		_ = statCache.Save()
	}()

	refreshRemoteFiles := func(relPath string) ([]FileItem, error) {
		relDir, baseName := path.Split(relPath)
		targetVirtualDir := normalizeDirPath(remotePrefix + relDir)
		items, err := client.ListByPathContext(ctx, targetVirtualDir)
		if err != nil {
			if isAPIStatus(err, http.StatusNotFound) {
				return nil, nil
			}
			return nil, err
		}
		var matched []FileItem
		for _, item := range items {
			if item.IsDir() {
				continue
			}
			if item.OriginalName == baseName {
				matched = append(matched, item)
			}
		}
		sort.Slice(matched, func(i, j int) bool {
			if !matched[i].CreatedAt.Equal(matched[j].CreatedAt) {
				return matched[i].CreatedAt.After(matched[j].CreatedAt)
			}
			return matched[i].UpdatedAt.After(matched[j].UpdatedAt)
		})
		return matched, nil
	}

	uploadLocal := func(lf localSyncFile, existingRemotes []FileItem, prevEntry BisyncStateEntry, inPrev bool) (bool, error) {
		relDir, baseName := path.Split(lf.relPath)
		targetVirtualDir := normalizeDirPath(remotePrefix + relDir)

		if dryRun {
			summary.Uploaded++
			summary.Actions = append(summary.Actions, bisyncActionRecord{
				Action: "upload",
				Path:   lf.relPath,
				Size:   lf.size,
			})
			if !jsonOut {
				fmt.Fprintf(a.Stdout, "%sUPLOAD  %s -> %s%s (%s)\n", prefixTag, sanitizeTerminalString(lf.relPath), sanitizeTerminalString(targetVirtualDir), sanitizeTerminalString(baseName), humanBytes(lf.size))
			}
			return false, nil
		}

		relOS, err := safeLocalRelPath(lf.relPath)
		if err != nil {
			return false, fmt.Errorf("unsafe local path %q: %w", lf.relPath, err)
		}
		f, err := localRoot.Open(relOS)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				fmt.Fprintf(a.Stderr, "Warning: skipping upload of %s (local file disappeared concurrently during bisync)\n", sanitizeTerminalString(lf.relPath))
				if inPrev {
					stateFiles[lf.relPath] = prevEntry
				}
				summary.Skipped++
				return true, nil
			}
			return false, fmt.Errorf("failed to open %s: %w", lf.absPath, err)
		}
		st, stErr := f.Stat()
		if stErr != nil || !st.Mode().IsRegular() {
			_ = f.Close()
			if stErr != nil {
				return false, fmt.Errorf("failed to stat %s: %w", lf.absPath, stErr)
			}
			return false, fmt.Errorf("refusing to upload non-regular file %s", lf.relPath)
		}
		// Pre-upload TOCTOU check: verify (size, mtime) still match the snapshot hashed during walk.
		if st.Size() != lf.size || st.ModTime().UnixNano() != lf.modTimeUnixNano {
			_ = f.Close()
			fmt.Fprintf(a.Stderr, "Warning: skipping upload of %s (local file modified concurrently during bisync)\n", sanitizeTerminalString(lf.relPath))
			statCache.Delete(lf.relPath)
			if inPrev {
				stateFiles[lf.relPath] = prevEntry
			}
			summary.Skipped++
			return true, nil
		}

		if err := ensureRemoteDir(targetVirtualDir); err != nil {
			_ = f.Close()
			return false, err
		}

		var pb *progressBar
		var progressFn ProgressFunc
		if !jsonOut && isTerminal(a.Stderr) && lf.size > 0 {
			pb = newProgressBar(a.Stderr, "Uploading", lf.relPath, lf.size)
			progressFn = pb.Update
		}

		uploadOpts := UploadOptions{
			LocalPath:       lf.absPath,
			ModTimeUnixNano: lf.modTimeUnixNano,
			SHA256:          lf.sha256,
		}
		if len(existingRemotes) > 0 && strings.TrimSpace(existingRemotes[0].SHA256) != "" {
			uploadOpts.ExpectedRemoteSHA256 = strings.TrimSpace(existingRemotes[0].SHA256)
		} else if len(existingRemotes) == 0 {
			uploadOpts.RequireNotExists = true
		}

		res, upErr := client.UploadFileWithOptionsContext(ctx, f, baseName, targetVirtualDir, lf.size, uploadOpts, progressFn)
		_ = f.Close()
		if pb != nil {
			pb.Finish()
		}
		if upErr != nil {
			return false, fmt.Errorf("failed to upload %s: %w", lf.relPath, upErr)
		}

		for _, old := range existingRemotes {
			if old.ID != "" && old.ID != res.File.ID {
				if delErr := client.DeleteFileIfMatchContext(ctx, old.ID, old.SHA256); delErr != nil && !isAPIStatus(delErr, http.StatusNotFound) {
					fmt.Fprintf(a.Stderr, "Warning: failed to remove superseded version %s of %s: %v\n", sanitizeTerminalString(old.ID), sanitizeTerminalString(lf.relPath), delErr)
				}
			}
		}

		savedSHA := lf.sha256
		savedSize := lf.size
		if res != nil && res.File != nil {
			if s := strings.TrimSpace(res.File.SHA256); s != "" {
				savedSHA = s
			}
			if res.File.Size > 0 || savedSize == 0 {
				savedSize = res.File.Size
			}
		}
		// Post-upload TOCTOU check: if the local file changed while streaming, invalidate statCache
		// so the next bisync cycle re-hashes and uploads the newer local edits.
		if afterSt, afterErr := localRoot.Lstat(relOS); afterErr != nil || !afterSt.Mode().IsRegular() || afterSt.Size() != lf.size || afterSt.ModTime().UnixNano() != lf.modTimeUnixNano {
			statCache.Delete(lf.relPath)
		} else {
			keepStatKeys[lf.relPath] = true
		}

		stateFiles[lf.relPath] = BisyncStateEntry{SHA256: savedSHA, Size: savedSize}
		stateDirty = true
		summary.Uploaded++
		summary.Actions = append(summary.Actions, bisyncActionRecord{
			Action: "upload",
			Path:   lf.relPath,
			Size:   savedSize,
			FileID: res.File.ID,
		})
		if !jsonOut {
			fmt.Fprintf(a.Stdout, "UPLOAD  %s -> %s%s (%s)\n", sanitizeTerminalString(lf.relPath), sanitizeTerminalString(targetVirtualDir), sanitizeTerminalString(baseName), humanBytes(savedSize))
		}
		if err := flushBisyncState(false); err != nil {
			return false, err
		}
		return false, nil
	}

	downloadRemote := func(relPath string, rf FileItem, recordState bool, expectedLocal *localSyncFile, prevEntry BisyncStateEntry, inPrev bool) (string, bool, error) {
		relOS, err := safeLocalRelPath(relPath)
		if err != nil {
			return "", false, fmt.Errorf("unsafe remote path %q: %w", relPath, err)
		}

		if dryRun {
			summary.Downloaded++
			summary.Actions = append(summary.Actions, bisyncActionRecord{
				Action: "download",
				Path:   relPath,
				Size:   rf.Size,
				FileID: rf.ID,
			})
			if !jsonOut {
				fmt.Fprintf(a.Stdout, "%sDOWNLOAD %s (%s)\n", prefixTag, sanitizeTerminalString(relPath), humanBytes(rf.Size))
			}
			return rf.SHA256, false, nil
		}

		var (
			hasExistingMode bool
			existingMode    os.FileMode
		)
		verifyDestUnchanged := func() error {
			st, stErr := localRoot.Lstat(relOS)
			if stErr == nil && st.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing to overwrite symlink at %s", relPath)
			}
			if expectedLocal != nil {
				if errors.Is(stErr, os.ErrNotExist) {
					return errLocalModifiedConcurrently
				}
				if stErr != nil {
					return stErr
				}
				if !st.Mode().IsRegular() {
					return fmt.Errorf("refusing to overwrite non-regular file at %s", relPath)
				}
				if st.Size() != expectedLocal.size || st.ModTime().UnixNano() != expectedLocal.modTimeUnixNano {
					return errLocalModifiedConcurrently
				}
				hasExistingMode = true
				existingMode = st.Mode().Perm()
				return nil
			}
			if stErr == nil {
				return errLocalModifiedConcurrently
			}
			if !errors.Is(stErr, os.ErrNotExist) {
				return stErr
			}
			return nil
		}

		// Pre-download TOCTOU check before transferring bytes.
		if err := verifyDestUnchanged(); err != nil {
			if errors.Is(err, errLocalModifiedConcurrently) {
				fmt.Fprintf(a.Stderr, "Warning: skipping overwrite of %s (local file changed concurrently during bisync)\n", sanitizeTerminalString(relPath))
				if inPrev {
					stateFiles[relPath] = prevEntry
				}
				if expectedLocal != nil {
					keepStatKeys[relPath] = true
				}
				summary.Skipped++
				return "", true, nil
			}
			return "", false, fmt.Errorf("failed to stat %s before download: %w", relPath, err)
		}

		expectedSHA := ""
		if !rf.IsE2EE {
			expectedSHA = strings.TrimSpace(rf.SHA256)
		}
		written, actualSHA, err := downloadFileAtomicInRootContext(ctx, client, rf.ID, expectedSHA, localRoot, relOS, hasExistingMode, existingMode, verifyDestUnchanged)
		if err != nil {
			if errors.Is(err, errLocalModifiedConcurrently) {
				fmt.Fprintf(a.Stderr, "Warning: skipping overwrite of %s (local file changed concurrently during bisync)\n", sanitizeTerminalString(relPath))
				if inPrev {
					stateFiles[relPath] = prevEntry
				}
				if expectedLocal != nil {
					keepStatKeys[relPath] = true
				}
				summary.Skipped++
				return "", true, nil
			}
			return "", false, fmt.Errorf("failed to download %s: %w", relPath, err)
		}
		if st, stErr := localRoot.Lstat(relOS); stErr == nil {
			statCache.Put(relPath, st.Size(), st.ModTime().UnixNano(), actualSHA)
		}
		keepStatKeys[relPath] = true
		if recordState {
			stateSHA := actualSHA
			if stateSHA == "" {
				stateSHA = rf.SHA256
			}
			stateFiles[relPath] = BisyncStateEntry{SHA256: stateSHA, Size: written}
			stateDirty = true
		}
		summary.Downloaded++
		summary.Actions = append(summary.Actions, bisyncActionRecord{
			Action: "download",
			Path:   relPath,
			Size:   written,
			FileID: rf.ID,
		})
		if !jsonOut {
			fmt.Fprintf(a.Stdout, "DOWNLOAD %s (%s)\n", sanitizeTerminalString(relPath), humanBytes(written))
		}
		if recordState {
			if err := flushBisyncState(false); err != nil {
				return "", false, err
			}
		}
		return actualSHA, false, nil
	}

	deleteLocal := func(lf localSyncFile, prevEntry BisyncStateEntry, inPrev bool) error {
		relOS, err := safeLocalRelPath(lf.relPath)
		if err != nil {
			return fmt.Errorf("unsafe local path %q: %w", lf.relPath, err)
		}
		if dryRun {
			summary.DeletedLocal++
			summary.Actions = append(summary.Actions, bisyncActionRecord{
				Action: "delete_local",
				Path:   lf.relPath,
				Size:   lf.size,
			})
			if !jsonOut {
				fmt.Fprintf(a.Stdout, "%sDEL-LOC %s\n", prefixTag, sanitizeTerminalString(lf.relPath))
			}
			return nil
		}

		// TOCTOU guard: re-verify regular file + (size, mtime) strictly within localRoot.
		curSt, stErr := localRoot.Lstat(relOS)
		if stErr != nil {
			if errors.Is(stErr, os.ErrNotExist) {
				statCache.Delete(lf.relPath)
				delete(stateFiles, lf.relPath)
				stateDirty = true
				return flushBisyncState(false)
			}
			return fmt.Errorf("failed to stat local file %s before delete: %w", lf.relPath, stErr)
		}
		if !curSt.Mode().IsRegular() || curSt.Size() != lf.size || curSt.ModTime().UnixNano() != lf.modTimeUnixNano {
			fmt.Fprintf(a.Stderr, "Warning: skipping local delete of %s (file modified concurrently during bisync)\n", sanitizeTerminalString(lf.relPath))
			if inPrev {
				stateFiles[lf.relPath] = prevEntry
			}
			keepStatKeys[lf.relPath] = true
			summary.Skipped++
			return nil
		}

		if err := localRoot.Remove(relOS); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("failed to delete local file %s: %w", lf.relPath, err)
		}
		statCache.Delete(lf.relPath)
		delete(stateFiles, lf.relPath)
		stateDirty = true
		summary.DeletedLocal++
		summary.Actions = append(summary.Actions, bisyncActionRecord{
			Action: "delete_local",
			Path:   lf.relPath,
			Size:   lf.size,
		})
		if !jsonOut {
			fmt.Fprintf(a.Stdout, "DEL-LOC %s\n", sanitizeTerminalString(lf.relPath))
		}
		return flushBisyncState(false)
	}

	uploadLocalWithConflict := func(lf localSyncFile, existingRemotes []FileItem, prevEntry BisyncStateEntry, inPrev bool, alreadyConflict bool) (bool, error) {
		skipped, err := uploadLocal(lf, existingRemotes, prevEntry, inPrev)
		if err == nil || !errors.Is(err, ErrPreconditionFailed) {
			return skipped, err
		}

		// HTTP 412 Precondition Failed: remote changed concurrently after snapshot.
		if !alreadyConflict {
			summary.Conflicts++
		}
		fmt.Fprintf(a.Stderr, "Warning: concurrent remote modification detected while uploading %s (HTTP 412); resolving with --conflict=%s\n", sanitizeTerminalString(lf.relPath), conflictStrategy)

		freshRemotes, refErr := refreshRemoteFiles(lf.relPath)
		if refErr != nil {
			return false, fmt.Errorf("concurrent remote modification on %s (HTTP 412), failed to refresh remote state: %w", lf.relPath, refErr)
		}
		if len(freshRemotes) == 0 {
			switch conflictStrategy {
			case "remote":
				if err := deleteLocal(lf, prevEntry, inPrev); err != nil {
					return false, err
				}
				return false, nil
			default:
				retrySkipped, retryErr := uploadLocal(lf, nil, prevEntry, inPrev)
				if retryErr != nil && errors.Is(retryErr, ErrPreconditionFailed) {
					fmt.Fprintf(a.Stderr, "Warning: %s changed concurrently again during conflict retry; deferring to next bisync cycle without clobbering\n", sanitizeTerminalString(lf.relPath))
					if inPrev {
						stateFiles[lf.relPath] = prevEntry
					}
					keepStatKeys[lf.relPath] = true
					return true, nil
				}
				return retrySkipped, retryErr
			}
		}

		if hasE2EEItem(freshRemotes) {
			if inPrev {
				stateFiles[lf.relPath] = prevEntry
			}
			keepStatKeys[lf.relPath] = true
			summary.Skipped++
			fmt.Fprintf(a.Stderr, "Warning: skipping E2EE file %s discovered during conflict resolution\n", sanitizeTerminalString(lf.relPath))
			return true, nil
		}

		freshRF := freshRemotes[0]
		if equalSHA256(lf.sha256, freshRF.SHA256) {
			stateFiles[lf.relPath] = BisyncStateEntry{SHA256: lf.sha256, Size: lf.size}
			stateDirty = true
			keepStatKeys[lf.relPath] = true
			summary.Skipped++
			if err := flushBisyncState(false); err != nil {
				return false, err
			}
			return true, nil
		}

		switch conflictStrategy {
		case "remote":
			if !jsonOut {
				fmt.Fprintf(a.Stdout, "CONFLICT %s (concurrent remote edit, strategy=remote: keeping remote)\n", sanitizeTerminalString(lf.relPath))
			}
			lfCopy := lf
			_, dlSkipped, dlErr := downloadRemote(lf.relPath, freshRF, true, &lfCopy, prevEntry, inPrev)
			return dlSkipped, dlErr

		case "local":
			if !jsonOut {
				fmt.Fprintf(a.Stdout, "CONFLICT %s (concurrent remote edit, strategy=local: keeping local)\n", sanitizeTerminalString(lf.relPath))
			}
			retrySkipped, retryErr := uploadLocal(lf, freshRemotes, prevEntry, inPrev)
			if retryErr != nil && errors.Is(retryErr, ErrPreconditionFailed) {
				fmt.Fprintf(a.Stderr, "Warning: %s changed concurrently again during strategy=local retry; deferring to next bisync cycle without clobbering\n", sanitizeTerminalString(lf.relPath))
				if inPrev {
					stateFiles[lf.relPath] = prevEntry
				}
				keepStatKeys[lf.relPath] = true
				return true, nil
			}
			return retrySkipped, retryErr

		default: // "keep-both"
			conflictRel, conflictErr := makeConflictRelPathInRoot(localRoot, lf.relPath, a.now())
			if conflictErr != nil {
				return false, fmt.Errorf("failed to allocate conflict path for %s: %w", lf.relPath, conflictErr)
			}
			_, skippedConflict, dlErr := downloadRemote(conflictRel, freshRF, false, nil, prevEntry, false)
			if dlErr != nil {
				return false, fmt.Errorf("failed to preserve concurrent remote conflict copy %s: %w", conflictRel, dlErr)
			}
			if skippedConflict {
				if inPrev {
					stateFiles[lf.relPath] = prevEntry
				}
				keepStatKeys[lf.relPath] = true
				return true, nil
			}
			retrySkipped, retryErr := uploadLocal(lf, freshRemotes, prevEntry, inPrev)
			if retryErr != nil && errors.Is(retryErr, ErrPreconditionFailed) {
				// Concurrent remote copy is already safely preserved at conflictRel and local file is intact.
				fmt.Fprintf(a.Stderr, "Warning: %s changed concurrently again during keep-both upload; preserved remote at %s and deferring upload to next bisync cycle\n", sanitizeTerminalString(lf.relPath), sanitizeTerminalString(conflictRel))
				if inPrev {
					stateFiles[lf.relPath] = prevEntry
				}
				keepStatKeys[lf.relPath] = true
				summary.Actions = append(summary.Actions, bisyncActionRecord{
					Action:       "conflict_keep_both",
					Path:         lf.relPath,
					ConflictPath: conflictRel,
					Size:         lf.size,
					FileID:       freshRF.ID,
				})
				return true, nil
			}
			if retryErr != nil {
				return false, retryErr
			}
			if !retrySkipped {
				summary.Actions = append(summary.Actions, bisyncActionRecord{
					Action:       "conflict_keep_both",
					Path:         lf.relPath,
					ConflictPath: conflictRel,
					Size:         lf.size,
					FileID:       freshRF.ID,
				})
				if !jsonOut {
					fmt.Fprintf(a.Stdout, "CONFLICT %s -> preserved concurrent remote edit at %s and uploaded local\n", sanitizeTerminalString(lf.relPath), sanitizeTerminalString(conflictRel))
				}
			}
			return retrySkipped, nil
		}
	}

	deleteRemote := func(relPath string, remotes []FileItem, prevEntry BisyncStateEntry, inPrev bool) error {
		for _, rf := range remotes {
			if dryRun {
				summary.DeletedRemote++
				summary.Actions = append(summary.Actions, bisyncActionRecord{
					Action: "delete_remote",
					Path:   relPath,
					FileID: rf.ID,
				})
				if !jsonOut {
					fmt.Fprintf(a.Stdout, "%sDEL-REM %s (id=%s)\n", prefixTag, sanitizeTerminalString(relPath), sanitizeTerminalString(rf.ID))
				}
				continue
			}

			delErr := client.DeleteFileIfMatchContext(ctx, rf.ID, rf.SHA256)
			if delErr != nil && errors.Is(delErr, ErrPreconditionFailed) {
				summary.Conflicts++
				fmt.Fprintf(a.Stderr, "Warning: concurrent remote modification detected while deleting %s (HTTP 412); resolving with --conflict=%s\n", sanitizeTerminalString(relPath), conflictStrategy)

				freshRemotes, refErr := refreshRemoteFiles(relPath)
				if refErr != nil {
					return fmt.Errorf("concurrent remote modification on delete %s (HTTP 412), failed to refresh remote state: %w", relPath, refErr)
				}
				if len(freshRemotes) == 0 {
					delete(stateFiles, relPath)
					stateDirty = true
					return flushBisyncState(false)
				}
				if hasE2EEItem(freshRemotes) {
					if inPrev {
						stateFiles[relPath] = prevEntry
					}
					summary.Skipped++
					fmt.Fprintf(a.Stderr, "Warning: skipping E2EE file %s discovered during delete conflict\n", sanitizeTerminalString(relPath))
					return nil
				}
				freshRF := freshRemotes[0]
				if conflictStrategy == "local" {
					retryErr := client.DeleteFileIfMatchContext(ctx, freshRF.ID, freshRF.SHA256)
					if retryErr != nil && !isAPIStatus(retryErr, http.StatusNotFound) {
						if errors.Is(retryErr, ErrPreconditionFailed) {
							fmt.Fprintf(a.Stderr, "Warning: %s changed concurrently again during strategy=local delete retry; deferring to next bisync cycle without clobbering\n", sanitizeTerminalString(relPath))
							if inPrev {
								stateFiles[relPath] = prevEntry
							}
							return nil
						}
						return fmt.Errorf("failed to delete remote file %s (id=%s): %w", relPath, freshRF.ID, retryErr)
					}
					summary.DeletedRemote++
					summary.Actions = append(summary.Actions, bisyncActionRecord{
						Action: "delete_remote",
						Path:   relPath,
						FileID: freshRF.ID,
					})
					if !jsonOut {
						fmt.Fprintf(a.Stdout, "CONFLICT %s (concurrent remote edit, strategy=local: deleted remote id=%s)\n", sanitizeTerminalString(relPath), sanitizeTerminalString(freshRF.ID))
					}
					delete(stateFiles, relPath)
					stateDirty = true
					return flushBisyncState(false)
				}

				// keep-both / remote: preserve concurrent remote edit by downloading it locally (zero data loss).
				if !jsonOut {
					fmt.Fprintf(a.Stdout, "CONFLICT %s (remote modified concurrently after local delete, strategy=%s: preserving remote)\n", sanitizeTerminalString(relPath), conflictStrategy)
				}
				_, _, dlErr := downloadRemote(relPath, freshRF, true, nil, prevEntry, inPrev)
				return dlErr
			}

			if delErr != nil && !isAPIStatus(delErr, http.StatusNotFound) {
				return fmt.Errorf("failed to delete remote file %s (id=%s): %w", relPath, rf.ID, delErr)
			}
			summary.DeletedRemote++
			summary.Actions = append(summary.Actions, bisyncActionRecord{
				Action: "delete_remote",
				Path:   relPath,
				FileID: rf.ID,
			})
			if !jsonOut {
				fmt.Fprintf(a.Stdout, "DEL-REM %s (id=%s)\n", sanitizeTerminalString(relPath), sanitizeTerminalString(rf.ID))
			}
		}
		if !dryRun {
			delete(stateFiles, relPath)
			stateDirty = true
			return flushBisyncState(false)
		}
		return nil
	}

	for _, relPath := range allPaths {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("bisync interrupted: %w", err)
		}
		prevEntry, inPrev := prevState.Files[relPath]
		lf, inLocal := localMap[relPath]
		remotes, inRemote := remoteFiles[relPath]
		var rf FileItem
		if inRemote && len(remotes) > 0 {
			rf = remotes[0]
		} else {
			inRemote = false
		}

		// Skip client-side E2EE remote files: server stores ciphertext rather than plaintext,
		// so comparing plaintext vs ciphertext SHA-256 would cause an endless re-download loop.
		if inRemote && hasE2EEItem(remotes) {
			if inPrev {
				stateFiles[relPath] = prevEntry
			}
			if inLocal {
				keepStatKeys[relPath] = true
			}
			summary.Skipped++
			summary.Actions = append(summary.Actions, bisyncActionRecord{
				Action: "skip_e2ee",
				Path:   relPath,
				Size:   rf.Size,
				FileID: rf.ID,
			})
			fmt.Fprintf(a.Stderr, "Warning: skipping E2EE file %s (bisync skips client-side encrypted files; use '0x40 get --pq-key')\n", sanitizeTerminalString(relPath))
			continue
		}

		switch {
		case inLocal && inRemote:
			if equalSHA256(lf.sha256, rf.SHA256) {
				if !inPrev || !equalSHA256(prevEntry.SHA256, lf.sha256) || prevEntry.Size != lf.size {
					stateFiles[relPath] = BisyncStateEntry{SHA256: lf.sha256, Size: lf.size}
					stateDirty = true
					pendingBatchUpdates++
					if pendingBatchUpdates >= stateBatchFlushThreshold {
						if err := flushBisyncState(false); err != nil {
							return nil, err
						}
					}
				}
				keepStatKeys[relPath] = true
				summary.Skipped++
				if !jsonOut {
					fmt.Fprintf(a.Stdout, "%sSKIP    %s\n", prefixTag, sanitizeTerminalString(relPath))
				}
				continue
			}

			// Local modified only (remote unchanged since prev).
			if inPrev && equalSHA256(prevEntry.SHA256, rf.SHA256) {
				if _, err := uploadLocalWithConflict(lf, remotes, prevEntry, inPrev, false); err != nil {
					return nil, err
				}
				continue
			}

			// Remote modified only (local unchanged since prev).
			if inPrev && equalSHA256(prevEntry.SHA256, lf.sha256) {
				lfCopy := lf
				if _, _, err := downloadRemote(relPath, rf, true, &lfCopy, prevEntry, inPrev); err != nil {
					return nil, err
				}
				continue
			}

			// Both sides modified differently (or both created independently with different content).
			summary.Conflicts++
			switch conflictStrategy {
			case "local":
				if !jsonOut {
					fmt.Fprintf(a.Stdout, "%sCONFLICT %s (strategy=local: keeping local)\n", prefixTag, sanitizeTerminalString(relPath))
				}
				if _, err := uploadLocalWithConflict(lf, remotes, prevEntry, inPrev, true); err != nil {
					return nil, err
				}
			case "remote":
				if !jsonOut {
					fmt.Fprintf(a.Stdout, "%sCONFLICT %s (strategy=remote: keeping remote)\n", prefixTag, sanitizeTerminalString(relPath))
				}
				lfCopy := lf
				if _, _, err := downloadRemote(relPath, rf, true, &lfCopy, prevEntry, inPrev); err != nil {
					return nil, err
				}
			case "keep-both":
				conflictRel, conflictErr := makeConflictRelPathInRoot(localRoot, relPath, a.now())
				if conflictErr != nil {
					return nil, fmt.Errorf("failed to allocate conflict path for %s: %w", relPath, conflictErr)
				}
				if dryRun {
					summary.Downloaded++
					summary.Uploaded++
					summary.Actions = append(summary.Actions, bisyncActionRecord{
						Action:       "conflict_keep_both",
						Path:         relPath,
						ConflictPath: conflictRel,
						Size:         lf.size,
						FileID:       rf.ID,
					})
					if !jsonOut {
						fmt.Fprintf(a.Stdout, "%sCONFLICT %s -> save remote as %s and upload local\n", prefixTag, sanitizeTerminalString(relPath), sanitizeTerminalString(conflictRel))
					}
					continue
				}

				// Download remote copy to <name>.conflict-<timestamp><ext> first (zero data loss!).
				_, skippedConflict, err := downloadRemote(conflictRel, rf, false, nil, prevEntry, false)
				if err != nil {
					return nil, fmt.Errorf("failed to preserve remote conflict copy %s: %w", conflictRel, err)
				}
				if skippedConflict {
					if inPrev {
						stateFiles[relPath] = prevEntry
					}
					keepStatKeys[relPath] = true
					continue
				}
				// Upload local copy as canonical relPath (optimistic concurrency guarded by rf.SHA256).
				skippedUpload, err := uploadLocalWithConflict(lf, remotes, prevEntry, inPrev, true)
				if err != nil {
					return nil, err
				}
				if skippedUpload {
					continue
				}
				summary.Actions = append(summary.Actions, bisyncActionRecord{
					Action:       "conflict_keep_both",
					Path:         relPath,
					ConflictPath: conflictRel,
					Size:         lf.size,
					FileID:       rf.ID,
				})
				if !jsonOut {
					fmt.Fprintf(a.Stdout, "CONFLICT %s -> preserved remote at %s and uploaded local\n", sanitizeTerminalString(relPath), sanitizeTerminalString(conflictRel))
				}
			}

		case inLocal && !inRemote:
			if inPrev && equalSHA256(prevEntry.SHA256, lf.sha256) {
				// Deleted remotely only while local remained unchanged.
				if err := deleteLocal(lf, prevEntry, inPrev); err != nil {
					return nil, err
				}
			} else {
				// New locally, or modified locally after remote deletion -> upload with If-None-Match: * (no data loss).
				if _, err := uploadLocalWithConflict(lf, nil, prevEntry, inPrev, false); err != nil {
					return nil, err
				}
			}

		case !inLocal && inRemote:
			if inPrev && equalSHA256(prevEntry.SHA256, rf.SHA256) {
				// Deleted locally only while remote remained unchanged -> conditional delete with If-Match.
				if err := deleteRemote(relPath, remotes, prevEntry, inPrev); err != nil {
					return nil, err
				}
			} else {
				// New remotely, or modified remotely after local deletion -> download (no data loss).
				if _, _, err := downloadRemote(relPath, rf, true, nil, prevEntry, inPrev); err != nil {
					return nil, err
				}
			}

		default:
			// Deleted on both sides; remove from stateFiles.
			if _, exists := stateFiles[relPath]; exists {
				delete(stateFiles, relPath)
				stateDirty = true
				pendingBatchUpdates++
				if pendingBatchUpdates >= stateBatchFlushThreshold {
					if err := flushBisyncState(false); err != nil {
						return nil, err
					}
				}
			}
		}
	}

	summary.StatCacheHits = statCache.Hits
	summary.StatCacheMisses = statCache.Misses

	if !dryRun {
		// On a complete pass, prune any newly ignored paths from stateFiles and prune stale statCache keys.
		for rel := range stateFiles {
			if ignorer.Match(rel, false) {
				delete(stateFiles, rel)
			}
		}
		statCache.Prune(keepStatKeys)
		if err := statCache.Save(); err != nil {
			return nil, err
		}
		if err := flushBisyncState(true); err != nil {
			return nil, err
		}
	}

	return summary, nil
}

func equalSHA256(a, b string) bool {
	return a != "" && b != "" && strings.EqualFold(a, b)
}

func makeConflictRelPath(localAbs, relPath string, now time.Time) (string, error) {
	root, err := os.OpenRoot(localAbs)
	if err != nil {
		return "", err
	}
	defer root.Close()
	return makeConflictRelPathInRoot(root, relPath, now)
}

func makeConflictRelPathInRoot(root *os.Root, relPath string, now time.Time) (string, error) {
	if _, err := safeLocalRelPath(relPath); err != nil {
		return "", err
	}
	dir, base := path.Split(relPath)
	ext := path.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	if stem == "" {
		// Hidden dotfiles without an additional extension (e.g. ".env")
		stem = base
		ext = ""
	}
	ts := now.UTC().Format("20060102-150405")
	for attempt := 0; attempt < maxConflictAttempts; attempt++ {
		conflictSuffix := ".conflict-" + ts
		if attempt > 0 {
			conflictSuffix = fmt.Sprintf(".conflict-%s-%d", ts, attempt+1)
		}
		candidateBase := clampFilenameWithSuffix(stem, conflictSuffix, ext, maxFilenameBytes)
		candidate := dir + candidateBase
		candOS, err := safeLocalRelPath(candidate)
		if err != nil {
			return "", err
		}
		_, err = root.Lstat(candOS)
		if errors.Is(err, os.ErrNotExist) {
			return candidate, nil
		}
		if err != nil {
			return "", fmt.Errorf("stat conflict candidate %s: %w", candidate, err)
		}
	}
	return "", fmt.Errorf("exceeded %d conflict filename attempts for %s", maxConflictAttempts, relPath)
}

// safeLocalRelPath validates a slash-separated relative path (rejecting traversal,
// Windows forbidden chars, and Windows reserved device names) and returns the OS-native
// relative path suitable for use with os.Root.
func safeLocalRelPath(relPath string) (string, error) {
	if strings.TrimSpace(relPath) == "" || strings.ContainsRune(relPath, '\\') {
		return "", fmt.Errorf("invalid relative path %q", relPath)
	}
	parts := strings.Split(relPath, "/")
	for _, seg := range parts {
		if err := validateSafePathSegment(seg); err != nil {
			return "", fmt.Errorf("unsafe path segment %q: %w", seg, err)
		}
	}
	relOS := filepath.Join(parts...)
	if relOS == "" || relOS == "." || relOS == ".." || filepath.IsAbs(relOS) {
		return "", fmt.Errorf("invalid relative path %q", relPath)
	}
	return relOS, nil
}

func safeJoinLocalRel(localAbs, relPath string) (string, error) {
	relOS, err := safeLocalRelPath(relPath)
	if err != nil {
		return "", err
	}
	full := filepath.Join(localAbs, relOS)
	rel, err := filepath.Rel(localAbs, full)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("path %q escapes sync root", relPath)
	}
	return full, nil
}

func downloadFileAtomic(client *Client, fileID, dstPath string) (int64, string, error) {
	return downloadFileAtomicChecked(client, fileID, dstPath, nil)
}

func downloadFileAtomicChecked(client *Client, fileID, dstPath string, beforeRename func() error) (int64, string, error) {
	parentDir := filepath.Dir(dstPath)
	if err := ensureHostDirNoFileConflict(parentDir); err != nil {
		return 0, "", err
	}
	if err := os.MkdirAll(parentDir, 0o777); err != nil {
		return 0, "", fmt.Errorf("create directory %s: %w", parentDir, err)
	}
	root, err := os.OpenRoot(parentDir)
	if err != nil {
		return 0, "", fmt.Errorf("open directory %s: %w", parentDir, err)
	}
	defer root.Close()

	baseName := filepath.Base(dstPath)
	if st, stErr := root.Lstat(baseName); stErr == nil && st.IsDir() {
		return 0, "", fmt.Errorf("path conflict: local %q is a directory (cannot overwrite with regular file)", dstPath)
	}
	var (
		hasExisting bool
		existing    os.FileMode
	)
	if st, stErr := root.Lstat(baseName); stErr == nil && st.Mode().IsRegular() {
		hasExisting = true
		existing = st.Mode().Perm()
	}
	return downloadFileAtomicInRoot(client, fileID, root, baseName, hasExisting, existing, beforeRename)
}

func ensureHostDirNoFileConflict(dirPath string) error {
	clean := filepath.Clean(dirPath)
	vol := filepath.VolumeName(clean)
	rest := strings.TrimPrefix(clean, vol)
	cur := vol
	if strings.HasPrefix(rest, string(filepath.Separator)) {
		cur += string(filepath.Separator)
		rest = strings.TrimLeft(rest, string(filepath.Separator))
	}
	if rest == "" {
		return nil
	}
	for _, seg := range strings.Split(rest, string(filepath.Separator)) {
		if seg == "" || seg == "." {
			continue
		}
		if cur == "" || cur == string(filepath.Separator) || cur == vol+string(filepath.Separator) {
			cur += seg
		} else {
			cur = filepath.Join(cur, seg)
		}
		st, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if st.Mode()&os.ModeSymlink != 0 {
			targetSt, statErr := os.Stat(cur)
			if statErr == nil && targetSt.IsDir() {
				continue
			}
			return fmt.Errorf("path conflict: local ancestor %q is not a directory (cannot create directory %q)", cur, dirPath)
		}
		if !st.IsDir() {
			return fmt.Errorf("path conflict: local ancestor %q is a regular file (cannot create directory %q)", cur, dirPath)
		}
	}
	return nil
}

func ensureRootDirNoFileConflict(root *os.Root, parentRel string) error {
	slashRel := strings.Trim(filepath.ToSlash(parentRel), "/")
	if slashRel == "" || slashRel == "." {
		return nil
	}
	var cur string
	for _, seg := range strings.Split(slashRel, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if cur == "" {
			cur = seg
		} else {
			cur = cur + "/" + seg
		}
		st, err := root.Lstat(filepath.FromSlash(cur))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if !st.IsDir() {
			return fmt.Errorf("path conflict: local ancestor %q is a regular file (cannot create directory %q)", cur, filepath.ToSlash(parentRel))
		}
	}
	return nil
}

// downloadFileAtomicInRoot downloads fileID strictly inside root to relOS atomically,
// preserving existingMode when overwriting an existing file or respecting the process
// umask (0o666 &^ umask) for newly created files instead of forcing 0o644 (SEC-18, SEC-49).
func downloadFileAtomicInRoot(
	client *Client,
	fileID string,
	root *os.Root,
	relOS string,
	hasExistingMode bool,
	existingMode os.FileMode,
	beforeRename func() error,
) (int64, string, error) {
	return downloadFileAtomicInRootContext(context.Background(), client, fileID, "", root, relOS, hasExistingMode, existingMode, beforeRename)
}

// downloadFileAtomicInRootContext downloads fileID strictly inside root to relOS atomically
// with context cancellation and optional SHA-256 verification before renaming into place.
func downloadFileAtomicInRootContext(
	ctx context.Context,
	client *Client,
	fileID string,
	expectedSHA256 string,
	root *os.Root,
	relOS string,
	hasExistingMode bool,
	existingMode os.FileMode,
	beforeRename func() error,
) (int64, string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	parentRel := filepath.Dir(relOS)
	if parentRel != "" && parentRel != "." {
		if err := ensureRootDirNoFileConflict(root, parentRel); err != nil {
			return 0, "", err
		}
		if err := root.MkdirAll(parentRel, 0o777); err != nil {
			return 0, "", fmt.Errorf("create directory %s: %w", parentRel, err)
		}
	}
	if st, stErr := root.Lstat(relOS); stErr == nil && st.IsDir() {
		return 0, "", fmt.Errorf("path conflict: local %q is a directory (cannot overwrite with regular file)", filepath.ToSlash(relOS))
	}

	createPerm := os.FileMode(0o666)
	if hasExistingMode {
		// Create privately first when preserving an existing file's mode so permissions
		// are never momentarily looser than the existing file.
		createPerm = 0o600
	}

	tmp, tmpRel, err := rootCreateTemp(root, parentRel, ".0x40-dl-", ".tmp", createPerm)
	if err != nil {
		return 0, "", fmt.Errorf("create temp file: %w", err)
	}
	cleanup := func() {
		if tmp != nil {
			_ = tmp.Close()
			tmp = nil
		}
		if tmpRel != "" {
			_ = root.Remove(tmpRel)
			tmpRel = ""
		}
	}

	hasher := sha256.New()
	cw := &countingWriter{w: io.MultiWriter(tmp, hasher)}
	if err := client.DownloadFileContext(ctx, fileID, cw); err != nil {
		cleanup()
		return 0, "", err
	}
	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if exp := strings.TrimSpace(expectedSHA256); exp != "" && !strings.EqualFold(actualSHA, exp) {
		cleanup()
		return 0, "", fmt.Errorf("SHA-256 integrity mismatch (expected %s, got %s)", exp, actualSHA)
	}
	if hasExistingMode {
		if err := tmp.Chmod(existingMode); err != nil {
			cleanup()
			return 0, "", fmt.Errorf("preserve file permissions: %w", err)
		}
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return 0, "", fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		tmp = nil
		cleanup()
		return 0, "", fmt.Errorf("close temp file: %w", err)
	}
	tmp = nil
	if beforeRename != nil {
		if err := beforeRename(); err != nil {
			cleanup()
			return 0, "", err
		}
	}
	if err := root.Rename(tmpRel, relOS); err != nil {
		cleanup()
		return 0, "", fmt.Errorf("finalize downloaded file %s: %w", relOS, err)
	}
	tmpRel = ""
	return cw.n, actualSHA, nil
}
