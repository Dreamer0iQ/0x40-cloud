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
	"syscall"
	"time"
)

const (
	BisyncStateFilename = ".0x40-bisync-state.json"
	BisyncLockFilename  = ".0x40-bisync.lock"
	bisyncStateVersion  = 1
	maxConflictAttempts = 1000
	staleLockGraceAge   = 5 * time.Minute
)

var errLocalModifiedConcurrently = errors.New("local file modified concurrently during bisync")

type bisyncLockRecord struct {
	PID       int       `json:"pid"`
	CreatedAt time.Time `json:"created_at"`
}

// acquireBisyncLock creates an exclusive .0x40-bisync.lock file using O_CREATE|O_EXCL,
// cleaning up stale lockfiles left by terminated processes.
func acquireBisyncLock(localAbs string, now time.Time) (func(), error) {
	lockPath := filepath.Join(localAbs, BisyncLockFilename)
	for attempt := 0; attempt < 2; attempt++ {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			payload, _ := json.Marshal(bisyncLockRecord{
				PID:       os.Getpid(),
				CreatedAt: now.UTC(),
			})
			_, _ = f.Write(append(payload, '\n'))
			_ = f.Close()
			return func() {
				_ = os.Remove(lockPath)
			}, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("failed to acquire bisync lock %s: %w", lockPath, err)
		}

		// Inspect existing lockfile to determine whether the holder is still alive.
		var existing bisyncLockRecord
		raw, readErr := os.ReadFile(lockPath)
		if readErr == nil && len(strings.TrimSpace(string(raw))) > 0 {
			_ = json.Unmarshal(raw, &existing)
		}

		stale := false
		if existing.PID > 0 && existing.PID != os.Getpid() && !isProcessAlive(existing.PID) {
			stale = true
		} else if existing.PID <= 0 {
			if st, stErr := os.Stat(lockPath); stErr == nil && now.Sub(st.ModTime()) > staleLockGraceAge {
				stale = true
			}
		}

		if stale && attempt == 0 {
			_ = os.Remove(lockPath)
			continue
		}

		if existing.PID > 0 {
			return nil, fmt.Errorf("another bisync process (pid %d) holds %s — wait for it to finish or remove the stale lockfile", existing.PID, lockPath)
		}
		return nil, fmt.Errorf("bisync lockfile %s already exists — wait for the other process to finish or remove the stale lockfile", lockPath)
	}
	return nil, fmt.Errorf("failed to acquire bisync lock %s", lockPath)
}

// BisyncStateEntry records the last-known synchronized state for one relative file path.
type BisyncStateEntry struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// BisyncState is persisted atomically to <local-dir>/.0x40-bisync-state.json.
type BisyncState struct {
	Version   int                         `json:"version"`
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
	st := &BisyncState{
		Version: bisyncStateVersion,
		Files:   make(map[string]BisyncStateEntry),
	}
	raw, err := os.ReadFile(statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return st, nil
		}
		return nil, fmt.Errorf("failed to read bisync state %s: %w", statePath, err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return st, nil
	}
	if err := json.Unmarshal(raw, st); err != nil {
		return nil, fmt.Errorf("failed to parse bisync state %s: %w", statePath, err)
	}
	if st.Files == nil {
		st.Files = make(map[string]BisyncStateEntry)
	}
	return st, nil
}

func saveBisyncState(statePath string, st *BisyncState) error {
	if st.Files == nil {
		st.Files = make(map[string]BisyncStateEntry)
	}
	st.Version = bisyncStateVersion
	if err := writeJSONFileAtomic(statePath, ".0x40-bisync-state-*.tmp", 0o600, st); err != nil {
		return fmt.Errorf("failed to save bisync state %s: %w", statePath, err)
	}
	return nil
}

func (a *App) cmdBisync(args []string) error {
	fsFlags := flag.NewFlagSet("bisync", flag.ContinueOnError)
	fsFlags.SetOutput(a.Stderr)
	watchFlag := fsFlags.Bool("watch", false, "Continuously poll and re-sync on an interval")
	intervalFlag := fsFlags.String("interval", "5s", "Polling interval when --watch is enabled (e.g. 5s, 30s, 1m)")
	dryRunFlag := fsFlags.Bool("dry-run", false, "Preview two-way sync actions without modifying files")
	conflictFlag := fsFlags.String("conflict", "keep-both", "Conflict resolution strategy: keep-both, local, or remote")
	resetStateFlag := fsFlags.Bool("reset-state", false, "Reset saved bisync state when switching to a different remote-dir")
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

	cleanRemote, err := sanitizeVirtualPath(remoteDirArg)
	if err != nil {
		return err
	}
	remotePrefix := normalizeDirPath(cleanRemote)

	client, _, err := a.newClientFromConfig()
	if err != nil {
		return err
	}

	if !*dryRunFlag {
		releaseLock, lockErr := acquireBisyncLock(localAbs, a.now())
		if lockErr != nil {
			return lockErr
		}
		defer releaseLock()
	}

	resetState := *resetStateFlag
	runOnce := func() error {
		summary, err := a.runBisyncPass(client, localDir, localAbs, remotePrefix, *dryRunFlag, conflictStrategy, resetState, *jsonFlag)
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

	baseCtx := a.WatchCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, stop := signal.NotifyContext(baseCtx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	if !*jsonFlag {
		fmt.Fprintf(a.Stderr, "Watching %s <-> %s every %s (Ctrl+C to stop)...\n", localDir, remotePrefix, interval)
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

func (a *App) runBisyncPass(
	client *Client,
	localDir string,
	localAbs string,
	remotePrefix string,
	dryRun bool,
	conflictStrategy string,
	resetState bool,
	jsonOut bool,
) (*bisyncSummary, error) {
	ignorer, err := LoadIgnoreFile(localAbs)
	if err != nil {
		return nil, fmt.Errorf("failed to load %s: %w", IgnoreFilename, err)
	}

	statCachePath := filepath.Join(localAbs, StatCacheFilename)
	statCache, err := LoadStatCache(statCachePath)
	if err != nil {
		return nil, err
	}

	statePath := filepath.Join(localAbs, BisyncStateFilename)
	prevState, err := loadBisyncState(statePath)
	if err != nil {
		return nil, err
	}

	// Safety guard: refuse to reconcile against a different remote directory unless --reset-state is passed,
	// preventing previously synced local files from being misinterpreted as remote deletions.
	if prevState.RemoteDir != "" && normalizeDirPath(prevState.RemoteDir) != remotePrefix {
		if !resetState {
			return nil, fmt.Errorf(
				"bisync safety abort: %s is bound to remote directory %q, but target is %q (continuing could treat missing remote files as deletions and remove local files). Re-run with %q or pass --reset-state to start a fresh baseline without deleting local files",
				BisyncStateFilename, prevState.RemoteDir, remotePrefix, prevState.RemoteDir,
			)
		}
		prevState = &BisyncState{
			Version: bisyncStateVersion,
			Files:   make(map[string]BisyncStateEntry),
		}
	}

	allRemote, err := client.GetAllFiles()
	if err != nil {
		return nil, fmt.Errorf("failed to list remote files: %w", err)
	}

	existingDirs, remoteFiles := buildRemoteSyncIndex(allRemote, remotePrefix, ignorer)
	localFiles, localMap, err := walkLocalSyncFiles(localAbs, ignorer, statCache)
	if err != nil {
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

	ensureRemoteDir := makeRemoteDirEnsurer(client, existingDirs)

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

	nextFiles := make(map[string]BisyncStateEntry, len(allPaths))
	keepStatKeys := make(map[string]bool, len(allPaths))

	uploadLocal := func(lf localSyncFile, existingRemotes []FileItem) error {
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
				fmt.Fprintf(a.Stdout, "%sUPLOAD  %s -> %s%s (%s)\n", prefixTag, lf.relPath, targetVirtualDir, baseName, humanBytes(lf.size))
			}
			return nil
		}

		if err := ensureRemoteDir(targetVirtualDir); err != nil {
			return err
		}

		f, err := os.Open(lf.absPath)
		if err != nil {
			return fmt.Errorf("failed to open %s: %w", lf.absPath, err)
		}

		var pb *progressBar
		var progressFn ProgressFunc
		if !jsonOut && isTerminal(a.Stderr) && lf.size > 0 {
			pb = newProgressBar(a.Stderr, "Uploading", lf.relPath, lf.size)
			progressFn = pb.Update
		}

		res, upErr := client.UploadFileWithOptions(f, baseName, targetVirtualDir, lf.size, UploadOptions{
			LocalPath:       lf.absPath,
			ModTimeUnixNano: lf.modTimeUnixNano,
			SHA256:          lf.sha256,
		}, progressFn)
		_ = f.Close()
		if pb != nil {
			pb.Finish()
		}
		if upErr != nil {
			return fmt.Errorf("failed to upload %s: %w", lf.relPath, upErr)
		}

		for _, old := range existingRemotes {
			if old.ID != "" && old.ID != res.File.ID {
				if delErr := client.DeleteFile(old.ID); delErr != nil && !isAPIStatus(delErr, http.StatusNotFound) {
					fmt.Fprintf(a.Stderr, "Warning: failed to remove superseded version %s of %s: %v\n", old.ID, lf.relPath, delErr)
				}
			}
		}

		nextFiles[lf.relPath] = BisyncStateEntry{SHA256: lf.sha256, Size: lf.size}
		keepStatKeys[lf.relPath] = true
		summary.Uploaded++
		summary.Actions = append(summary.Actions, bisyncActionRecord{
			Action: "upload",
			Path:   lf.relPath,
			Size:   lf.size,
			FileID: res.File.ID,
		})
		if !jsonOut {
			fmt.Fprintf(a.Stdout, "UPLOAD  %s -> %s%s (%s)\n", lf.relPath, targetVirtualDir, baseName, humanBytes(lf.size))
		}
		return nil
	}

	downloadRemote := func(relPath string, rf FileItem, recordState bool, expectedLocal *localSyncFile, prevEntry BisyncStateEntry, inPrev bool) (string, bool, error) {
		absDest, err := safeJoinLocalRel(localAbs, relPath)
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
				fmt.Fprintf(a.Stdout, "%sDOWNLOAD %s (%s)\n", prefixTag, relPath, humanBytes(rf.Size))
			}
			return rf.SHA256, false, nil
		}

		verifyDestUnchanged := func() error {
			st, stErr := os.Stat(absDest)
			if expectedLocal != nil {
				if errors.Is(stErr, os.ErrNotExist) {
					return errLocalModifiedConcurrently
				}
				if stErr != nil {
					return stErr
				}
				if st.Size() != expectedLocal.size || st.ModTime().UnixNano() != expectedLocal.modTimeUnixNano {
					return errLocalModifiedConcurrently
				}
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
				fmt.Fprintf(a.Stderr, "Warning: skipping overwrite of %s (local file changed concurrently during bisync)\n", relPath)
				if inPrev {
					nextFiles[relPath] = prevEntry
				}
				if expectedLocal != nil {
					keepStatKeys[relPath] = true
				}
				summary.Skipped++
				return "", true, nil
			}
			return "", false, fmt.Errorf("failed to stat %s before download: %w", relPath, err)
		}

		written, actualSHA, err := downloadFileAtomicChecked(client, rf.ID, absDest, verifyDestUnchanged)
		if err != nil {
			if errors.Is(err, errLocalModifiedConcurrently) {
				fmt.Fprintf(a.Stderr, "Warning: skipping overwrite of %s (local file changed concurrently during bisync)\n", relPath)
				if inPrev {
					nextFiles[relPath] = prevEntry
				}
				if expectedLocal != nil {
					keepStatKeys[relPath] = true
				}
				summary.Skipped++
				return "", true, nil
			}
			return "", false, fmt.Errorf("failed to download %s: %w", relPath, err)
		}
		if st, stErr := os.Stat(absDest); stErr == nil {
			statCache.Put(relPath, st.Size(), st.ModTime().UnixNano(), actualSHA)
		}
		keepStatKeys[relPath] = true
		if recordState {
			stateSHA := actualSHA
			if stateSHA == "" {
				stateSHA = rf.SHA256
			}
			nextFiles[relPath] = BisyncStateEntry{SHA256: stateSHA, Size: written}
		}
		summary.Downloaded++
		summary.Actions = append(summary.Actions, bisyncActionRecord{
			Action: "download",
			Path:   relPath,
			Size:   written,
			FileID: rf.ID,
		})
		if !jsonOut {
			fmt.Fprintf(a.Stdout, "DOWNLOAD %s (%s)\n", relPath, humanBytes(written))
		}
		return actualSHA, false, nil
	}

	deleteRemote := func(relPath string, remotes []FileItem) error {
		for _, rf := range remotes {
			if dryRun {
				summary.DeletedRemote++
				summary.Actions = append(summary.Actions, bisyncActionRecord{
					Action: "delete_remote",
					Path:   relPath,
					FileID: rf.ID,
				})
				if !jsonOut {
					fmt.Fprintf(a.Stdout, "%sDEL-REM %s (id=%s)\n", prefixTag, relPath, rf.ID)
				}
				continue
			}
			if err := client.DeleteFile(rf.ID); err != nil && !isAPIStatus(err, http.StatusNotFound) {
				return fmt.Errorf("failed to delete remote file %s (id=%s): %w", relPath, rf.ID, err)
			}
			summary.DeletedRemote++
			summary.Actions = append(summary.Actions, bisyncActionRecord{
				Action: "delete_remote",
				Path:   relPath,
				FileID: rf.ID,
			})
			if !jsonOut {
				fmt.Fprintf(a.Stdout, "DEL-REM %s (id=%s)\n", relPath, rf.ID)
			}
		}
		return nil
	}

	deleteLocal := func(lf localSyncFile, prevEntry BisyncStateEntry, inPrev bool) error {
		if dryRun {
			summary.DeletedLocal++
			summary.Actions = append(summary.Actions, bisyncActionRecord{
				Action: "delete_local",
				Path:   lf.relPath,
				Size:   lf.size,
			})
			if !jsonOut {
				fmt.Fprintf(a.Stdout, "%sDEL-LOC %s\n", prefixTag, lf.relPath)
			}
			return nil
		}

		// TOCTOU guard: re-verify (size, mtime) immediately before removing local file.
		curSt, stErr := os.Stat(lf.absPath)
		if stErr != nil {
			if errors.Is(stErr, os.ErrNotExist) {
				statCache.Delete(lf.relPath)
				return nil
			}
			return fmt.Errorf("failed to stat local file %s before delete: %w", lf.relPath, stErr)
		}
		if curSt.Size() != lf.size || curSt.ModTime().UnixNano() != lf.modTimeUnixNano {
			fmt.Fprintf(a.Stderr, "Warning: skipping local delete of %s (file modified concurrently during bisync)\n", lf.relPath)
			if inPrev {
				nextFiles[lf.relPath] = prevEntry
			}
			keepStatKeys[lf.relPath] = true
			summary.Skipped++
			return nil
		}

		if err := os.Remove(lf.absPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("failed to delete local file %s: %w", lf.relPath, err)
		}
		statCache.Delete(lf.relPath)
		summary.DeletedLocal++
		summary.Actions = append(summary.Actions, bisyncActionRecord{
			Action: "delete_local",
			Path:   lf.relPath,
			Size:   lf.size,
		})
		if !jsonOut {
			fmt.Fprintf(a.Stdout, "DEL-LOC %s\n", lf.relPath)
		}
		return nil
	}

	for _, relPath := range allPaths {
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
		if inRemote {
			isE2EE := rf.IsE2EE
			for _, item := range remotes {
				if item.IsE2EE {
					isE2EE = true
					break
				}
			}
			if isE2EE {
				if inPrev {
					nextFiles[relPath] = prevEntry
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
				fmt.Fprintf(a.Stderr, "Warning: skipping E2EE file %s (bisync skips client-side encrypted files; use '0x40 get --pq-key')\n", relPath)
				continue
			}
		}

		switch {
		case inLocal && inRemote:
			if equalSHA256(lf.sha256, rf.SHA256) {
				nextFiles[relPath] = BisyncStateEntry{SHA256: lf.sha256, Size: lf.size}
				keepStatKeys[relPath] = true
				summary.Skipped++
				if !jsonOut {
					fmt.Fprintf(a.Stdout, "%sSKIP    %s\n", prefixTag, relPath)
				}
				continue
			}

			// Local modified only (remote unchanged since prev).
			if inPrev && equalSHA256(prevEntry.SHA256, rf.SHA256) {
				if err := uploadLocal(lf, remotes); err != nil {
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
					fmt.Fprintf(a.Stdout, "%sCONFLICT %s (strategy=local: keeping local)\n", prefixTag, relPath)
				}
				if err := uploadLocal(lf, remotes); err != nil {
					return nil, err
				}
			case "remote":
				if !jsonOut {
					fmt.Fprintf(a.Stdout, "%sCONFLICT %s (strategy=remote: keeping remote)\n", prefixTag, relPath)
				}
				lfCopy := lf
				if _, _, err := downloadRemote(relPath, rf, true, &lfCopy, prevEntry, inPrev); err != nil {
					return nil, err
				}
			case "keep-both":
				conflictRel, conflictErr := makeConflictRelPath(localAbs, relPath, a.now())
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
						fmt.Fprintf(a.Stdout, "%sCONFLICT %s -> save remote as %s and upload local\n", prefixTag, relPath, conflictRel)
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
						nextFiles[relPath] = prevEntry
					}
					keepStatKeys[relPath] = true
					continue
				}
				// Upload local copy as canonical relPath.
				if err := uploadLocal(lf, remotes); err != nil {
					return nil, err
				}
				summary.Actions = append(summary.Actions, bisyncActionRecord{
					Action:       "conflict_keep_both",
					Path:         relPath,
					ConflictPath: conflictRel,
					Size:         lf.size,
					FileID:       rf.ID,
				})
				if !jsonOut {
					fmt.Fprintf(a.Stdout, "CONFLICT %s -> preserved remote at %s and uploaded local\n", relPath, conflictRel)
				}
			}

		case inLocal && !inRemote:
			if inPrev && equalSHA256(prevEntry.SHA256, lf.sha256) {
				// Deleted remotely only while local remained unchanged.
				if err := deleteLocal(lf, prevEntry, inPrev); err != nil {
					return nil, err
				}
			} else {
				// New locally, or modified locally after remote deletion -> upload (no data loss).
				if err := uploadLocal(lf, nil); err != nil {
					return nil, err
				}
			}

		case !inLocal && inRemote:
			if inPrev && equalSHA256(prevEntry.SHA256, rf.SHA256) {
				// Deleted locally only while remote remained unchanged.
				if err := deleteRemote(relPath, remotes); err != nil {
					return nil, err
				}
			} else {
				// New remotely, or modified remotely after local deletion -> download (no data loss).
				if _, _, err := downloadRemote(relPath, rf, true, nil, prevEntry, inPrev); err != nil {
					return nil, err
				}
			}

		default:
			// Deleted on both sides; simply omit from nextFiles.
		}
	}

	summary.StatCacheHits = statCache.Hits
	summary.StatCacheMisses = statCache.Misses

	if !dryRun {
		statCache.Prune(keepStatKeys)
		if err := statCache.Save(); err != nil {
			return nil, err
		}
		if err := saveBisyncState(statePath, &BisyncState{
			Version:   bisyncStateVersion,
			RemoteDir: remotePrefix,
			UpdatedAt: a.now().UTC(),
			Files:     nextFiles,
		}); err != nil {
			return nil, err
		}
	}

	return summary, nil
}

func equalSHA256(a, b string) bool {
	return a != "" && b != "" && strings.EqualFold(a, b)
}

func makeConflictRelPath(localAbs, relPath string, now time.Time) (string, error) {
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
		var candidate string
		if attempt == 0 {
			candidate = dir + stem + ".conflict-" + ts + ext
		} else {
			candidate = fmt.Sprintf("%s%s.conflict-%s-%d%s", dir, stem, ts, attempt+1, ext)
		}
		absCandidate := filepath.Join(localAbs, filepath.FromSlash(candidate))
		_, err := os.Stat(absCandidate)
		if errors.Is(err, os.ErrNotExist) {
			return candidate, nil
		}
		if err != nil {
			return "", fmt.Errorf("stat conflict candidate %s: %w", candidate, err)
		}
	}
	return "", fmt.Errorf("exceeded %d conflict filename attempts for %s", maxConflictAttempts, relPath)
}

func safeJoinLocalRel(localAbs, relPath string) (string, error) {
	if strings.TrimSpace(relPath) == "" || strings.ContainsRune(relPath, '\\') {
		return "", fmt.Errorf("invalid relative path %q", relPath)
	}
	parts := strings.Split(relPath, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("unsafe path segment %q", seg)
		}
	}
	full := filepath.Join(append([]string{localAbs}, parts...)...)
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
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		return 0, "", fmt.Errorf("create directory %s: %w", parentDir, err)
	}

	tmp, err := os.CreateTemp(parentDir, ".0x40-dl-*.tmp")
	if err != nil {
		return 0, "", fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		if tmp != nil {
			_ = tmp.Close()
			tmp = nil
		}
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
			tmpPath = ""
		}
	}

	hasher := sha256.New()
	cw := &countingWriter{w: io.MultiWriter(tmp, hasher)}
	if err := client.DownloadFile(fileID, cw); err != nil {
		cleanup()
		return 0, "", err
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
	_ = os.Chmod(tmpPath, 0o644)
	if beforeRename != nil {
		if err := beforeRename(); err != nil {
			cleanup()
			return 0, "", err
		}
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		cleanup()
		return 0, "", fmt.Errorf("finalize downloaded file %s: %w", dstPath, err)
	}
	tmpPath = ""
	return cw.n, hex.EncodeToString(hasher.Sum(nil)), nil
}
