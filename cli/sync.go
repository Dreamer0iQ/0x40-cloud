package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

type syncActionRecord struct {
	Action string `json:"action"`
	Path   string `json:"path"`
	Size   int64  `json:"size,omitempty"`
	FileID string `json:"file_id,omitempty"`
}

type syncSummary struct {
	LocalDir        string             `json:"local_dir"`
	RemoteDir       string             `json:"remote_dir"`
	DryRun          bool               `json:"dry_run"`
	Delete          bool               `json:"delete"`
	Uploaded        int                `json:"uploaded"`
	Skipped         int                `json:"skipped"`
	Deleted         int                `json:"deleted"`
	StatCacheHits   int                `json:"stat_cache_hits"`
	StatCacheMisses int                `json:"stat_cache_misses"`
	Actions         []syncActionRecord `json:"actions"`
}

type localSyncFile struct {
	absPath         string
	relPath         string // slash-separated relative path (e.g. "sub/file.txt")
	size            int64
	modTimeUnixNano int64
	sha256          string
}

func buildRemoteSyncIndex(allRemote []FileItem, remotePrefix string, ignorer *IgnoreMatcher) (map[string]bool, map[string][]FileItem) {
	existingDirs := map[string]bool{"/": true}
	remoteFiles := make(map[string][]FileItem)

	for _, item := range allRemote {
		vpath := normalizeDirPath(item.VirtualPath)
		if item.IsDir() {
			dirPath := normalizeDirPath(path.Join(vpath, item.OriginalName))
			existingDirs[dirPath] = true
			continue
		}
		if !strings.HasPrefix(vpath, remotePrefix) {
			continue
		}
		relDir := strings.TrimPrefix(vpath, remotePrefix)
		relPath := relDir + item.OriginalName
		if ignorer != nil && ignorer.Match(relPath, false) {
			continue
		}
		remoteFiles[relPath] = append(remoteFiles[relPath], item)
	}

	// Ensure newest remote copy is first if duplicates exist for the same path.
	for rel, list := range remoteFiles {
		sort.Slice(list, func(i, j int) bool {
			if !list[i].CreatedAt.Equal(list[j].CreatedAt) {
				return list[i].CreatedAt.After(list[j].CreatedAt)
			}
			return list[i].UpdatedAt.After(list[j].UpdatedAt)
		})
		remoteFiles[rel] = list
	}

	return existingDirs, remoteFiles
}

func walkLocalSyncFiles(localDir string, ignorer *IgnoreMatcher, statCache *StatCache) ([]localSyncFile, map[string]localSyncFile, error) {
	root, err := os.OpenRoot(localDir)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	return walkLocalSyncFilesInRoot(context.Background(), localDir, root, ignorer, statCache)
}

func walkLocalSyncFilesInRoot(ctx context.Context, localDir string, root *os.Root, ignorer *IgnoreMatcher, statCache *StatCache) ([]localSyncFile, map[string]localSyncFile, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	var localFiles []localSyncFile
	localMap := make(map[string]localSyncFile)

	err := filepath.WalkDir(localDir, func(p string, d fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			return walkErr
		}

		relOS, err := filepath.Rel(localDir, p)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(relOS)
		if relSlash == "." || relSlash == "" {
			return nil
		}

		// Skip symlinks (both directory and file symlinks) by default to prevent
		// exfiltrating arbitrary files outside the sync root (SEC-18).
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}

		if d.IsDir() {
			if ignorer != nil && ignorer.Match(relSlash, true) {
				return fs.SkipDir
			}
			return nil
		}

		if ignorer != nil && ignorer.Match(relSlash, false) {
			return nil
		}

		// Skip non-regular files (pipes, sockets, devices, symlinks).
		if !d.Type().IsRegular() {
			return nil
		}

		st, err := root.Lstat(relOS)
		if err != nil {
			return err
		}
		if !st.Mode().IsRegular() {
			return nil
		}

		var sum string
		if statCache != nil {
			if cached, ok := statCache.Lookup(relSlash, st.Size(), st.ModTime().UnixNano()); ok {
				statCache.Hits++
				sum = cached
			} else {
				sum, err = hashFileSHA256InRoot(ctx, root, relOS)
				if err != nil {
					if ctx.Err() != nil {
						return ctx.Err()
					}
					return fmt.Errorf("failed to hash %s: %w", p, err)
				}
				statCache.Misses++
				statCache.Put(relSlash, st.Size(), st.ModTime().UnixNano(), sum)
			}
		} else {
			sum, err = hashFileSHA256InRoot(ctx, root, relOS)
			if err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return fmt.Errorf("failed to hash %s: %w", p, err)
			}
		}

		lf := localSyncFile{
			absPath:         p,
			relPath:         relSlash,
			size:            st.Size(),
			modTimeUnixNano: st.ModTime().UnixNano(),
			sha256:          sum,
		}
		localFiles = append(localFiles, lf)
		localMap[relSlash] = lf
		return nil
	})
	if err != nil {
		return nil, nil, err
	}

	sort.Slice(localFiles, func(i, j int) bool {
		return localFiles[i].relPath < localFiles[j].relPath
	})
	return localFiles, localMap, nil
}

func makeRemoteDirEnsurer(client *Client, existingDirs map[string]bool) func(string) error {
	return makeRemoteDirEnsurerContext(context.Background(), client, existingDirs)
}

func makeRemoteDirEnsurerContext(ctx context.Context, client *Client, existingDirs map[string]bool) func(string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	return func(targetDir string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		targetDir = normalizeDirPath(targetDir)
		if existingDirs[targetDir] {
			return nil
		}
		trimmed := strings.Trim(targetDir, "/")
		if trimmed == "" {
			return nil
		}
		segments := strings.Split(trimmed, "/")
		cur := "/"
		for _, seg := range segments {
			if err := ctx.Err(); err != nil {
				return err
			}
			next := cur + seg + "/"
			if !existingDirs[next] {
				if _, err := client.CreateFolderContext(ctx, cur, seg); err != nil && !isAPIStatus(err, http.StatusConflict) {
					return fmt.Errorf("failed to create remote folder %s: %w", next, err)
				}
				existingDirs[next] = true
			}
			cur = next
		}
		return nil
	}
}

func hasE2EEItem(items []FileItem) bool {
	for _, item := range items {
		if item.IsE2EE {
			return true
		}
	}
	return false
}

func (a *App) cmdSync(args []string) error {
	fsFlags := flag.NewFlagSet("sync", flag.ContinueOnError)
	fsFlags.SetOutput(a.Stderr)
	deleteFlag := fsFlags.Bool("delete", false, "Delete remote files missing locally")
	dryRunFlag := fsFlags.Bool("dry-run", false, "Preview sync actions without uploading or deleting")
	jsonFlag := a.registerJSONFlag(fsFlags)

	if err := parseFlagsInterspersed(fsFlags, args); err != nil {
		return err
	}
	if fsFlags.NArg() != 2 {
		return errors.New("usage: 0x40 sync <local-dir> <remote-dir> [--delete] [--dry-run] [--json]")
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
	// Resolve symlinks on localDir itself so filepath.WalkDir never returns 0 files
	// when localDir is a symlink to a real directory (SEC-17).
	localAbs, err = filepath.EvalSymlinks(localAbs)
	if err != nil {
		return fmt.Errorf("failed to resolve symlinks for local directory %s: %w", localDir, err)
	}

	localRoot, err := os.OpenRoot(localAbs)
	if err != nil {
		return fmt.Errorf("failed to open sync root %s: %w", localDir, err)
	}
	defer localRoot.Close()

	cleanRemote, err := sanitizeVirtualPath(remoteDirArg)
	if err != nil {
		return err
	}
	remotePrefix := normalizeDirPath(cleanRemote)

	ignorer, err := LoadIgnoreFileFromRoot(localRoot)
	if err != nil {
		return fmt.Errorf("failed to load %s: %w", IgnoreFilename, err)
	}

	statCache, err := LoadStatCacheFromRoot(localRoot, StatCacheFilename)
	if err != nil {
		return err
	}

	client, _, err := a.newClientFromConfig()
	if err != nil {
		return err
	}

	baseCtx := a.WatchCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, stopSignals := signal.NotifyContext(baseCtx, os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	allRemote, err := client.GetAllFilesContext(ctx)
	if err != nil {
		return fmt.Errorf("failed to list remote files: %w", err)
	}

	existingDirs, remoteFiles := buildRemoteSyncIndex(allRemote, remotePrefix, ignorer)

	localFiles, localMap, err := walkLocalSyncFilesInRoot(ctx, localAbs, localRoot, ignorer, statCache)
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("sync interrupted: %w", ctx.Err())
		}
		return fmt.Errorf("failed to walk %s: %w", localDir, err)
	}

	localSet := make(map[string]bool, len(localMap))
	for rel := range localMap {
		localSet[rel] = true
	}

	ensureRemoteDir := makeRemoteDirEnsurerContext(ctx, client, existingDirs)

	prefixTag := ""
	if *dryRunFlag {
		prefixTag = "[dry-run] "
	}

	summary := syncSummary{
		LocalDir:  localDir,
		RemoteDir: remotePrefix,
		DryRun:    *dryRunFlag,
		Delete:    *deleteFlag,
		Actions:   []syncActionRecord{},
	}

	for _, lf := range localFiles {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("sync interrupted: %w", err)
		}
		remotes, exists := remoteFiles[lf.relPath]
		if exists && hasE2EEItem(remotes) {
			summary.Skipped++
			summary.Actions = append(summary.Actions, syncActionRecord{
				Action: "skip_e2ee",
				Path:   lf.relPath,
				Size:   lf.size,
				FileID: remotes[0].ID,
			})
			fmt.Fprintf(a.Stderr, "Warning: skipping remote E2EE file %s (sync protects client-side encrypted files)\n", sanitizeTerminalString(lf.relPath))
			continue
		}
		if exists && len(remotes) > 0 && strings.EqualFold(remotes[0].SHA256, lf.sha256) {
			summary.Skipped++
			summary.Actions = append(summary.Actions, syncActionRecord{
				Action: "skip",
				Path:   lf.relPath,
				Size:   lf.size,
			})
			if !*jsonFlag {
				fmt.Fprintf(a.Stdout, "%sSKIP    %s\n", prefixTag, sanitizeTerminalString(lf.relPath))
			}
			continue
		}

		relDir, baseName := path.Split(lf.relPath)
		targetVirtualDir := normalizeDirPath(remotePrefix + relDir)

		if *dryRunFlag {
			summary.Uploaded++
			summary.Actions = append(summary.Actions, syncActionRecord{
				Action: "upload",
				Path:   lf.relPath,
				Size:   lf.size,
			})
			if !*jsonFlag {
				fmt.Fprintf(a.Stdout, "%sUPLOAD  %s -> %s%s (%s)\n", prefixTag, sanitizeTerminalString(lf.relPath), sanitizeTerminalString(targetVirtualDir), sanitizeTerminalString(baseName), humanBytes(lf.size))
			}
			continue
		}

		if err := ensureRemoteDir(targetVirtualDir); err != nil {
			return err
		}

		relOS := filepath.FromSlash(lf.relPath)
		f, err := localRoot.Open(relOS)
		if err != nil {
			return fmt.Errorf("failed to open %s: %w", lf.absPath, err)
		}
		if st, stErr := f.Stat(); stErr != nil || !st.Mode().IsRegular() {
			_ = f.Close()
			if stErr != nil {
				return fmt.Errorf("failed to stat %s: %w", lf.absPath, stErr)
			}
			return fmt.Errorf("refusing to upload non-regular file %s", lf.relPath)
		}

		var pb *progressBar
		var progressFn ProgressFunc
		if !*jsonFlag && isTerminal(a.Stderr) && lf.size > 0 {
			pb = newProgressBar(a.Stderr, "Uploading", lf.relPath, lf.size)
			progressFn = pb.Update
		}

		res, upErr := client.UploadFileWithOptionsContext(ctx, f, baseName, targetVirtualDir, lf.size, UploadOptions{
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
		uploaded := res.File

		// If replacing an existing remote file whose hash changed, remove superseded remote copy.
		if exists {
			for _, old := range remotes {
				if old.ID != "" && old.ID != uploaded.ID {
					if delErr := client.DeleteFileIfMatchContext(ctx, old.ID, old.SHA256); delErr != nil && !isAPIStatus(delErr, http.StatusNotFound) {
						if errors.Is(delErr, ErrPreconditionFailed) {
							fmt.Fprintf(a.Stderr, "Warning: skipping deletion of concurrently modified superseded version %s of %s (HTTP 412)\n", sanitizeTerminalString(old.ID), sanitizeTerminalString(lf.relPath))
						} else {
							fmt.Fprintf(a.Stderr, "Warning: failed to remove superseded version %s of %s: %v\n", sanitizeTerminalString(old.ID), sanitizeTerminalString(lf.relPath), delErr)
						}
					}
				}
			}
		}

		summary.Uploaded++
		summary.Actions = append(summary.Actions, syncActionRecord{
			Action: "upload",
			Path:   lf.relPath,
			Size:   lf.size,
			FileID: uploaded.ID,
		})
		if !*jsonFlag {
			fmt.Fprintf(a.Stdout, "UPLOAD  %s -> %s%s (%s)\n", sanitizeTerminalString(lf.relPath), sanitizeTerminalString(targetVirtualDir), sanitizeTerminalString(baseName), humanBytes(lf.size))
		}
	}

	if *deleteFlag {
		var toDelete []string
		for relPath := range remoteFiles {
			if !localSet[relPath] {
				toDelete = append(toDelete, relPath)
			}
		}
		sort.Strings(toDelete)

		for _, relPath := range toDelete {
			for _, rf := range remoteFiles[relPath] {
				if err := ctx.Err(); err != nil {
					return fmt.Errorf("sync interrupted: %w", err)
				}
				// Protect client-side E2EE files from deletion by one-way sync --delete (SEC-72).
				if rf.IsE2EE {
					summary.Skipped++
					summary.Actions = append(summary.Actions, syncActionRecord{
						Action: "skip_e2ee",
						Path:   relPath,
						Size:   rf.Size,
						FileID: rf.ID,
					})
					fmt.Fprintf(a.Stderr, "Warning: skipping deletion of E2EE file %s (sync --delete protects client-side encrypted files)\n", sanitizeTerminalString(relPath))
					continue
				}
				if *dryRunFlag {
					summary.Deleted++
					summary.Actions = append(summary.Actions, syncActionRecord{
						Action: "delete",
						Path:   relPath,
						FileID: rf.ID,
					})
					if !*jsonFlag {
						fmt.Fprintf(a.Stdout, "%sDELETE  %s (id=%s)\n", prefixTag, sanitizeTerminalString(relPath), sanitizeTerminalString(rf.ID))
					}
					continue
				}
				if err := client.DeleteFileIfMatchContext(ctx, rf.ID, rf.SHA256); err != nil {
					if errors.Is(err, ErrPreconditionFailed) {
						summary.Skipped++
						summary.Actions = append(summary.Actions, syncActionRecord{
							Action: "skip_conflict",
							Path:   relPath,
							Size:   rf.Size,
							FileID: rf.ID,
						})
						fmt.Fprintf(a.Stderr, "Warning: skipping deletion of concurrently modified remote file %s (id=%s, HTTP 412)\n", sanitizeTerminalString(relPath), sanitizeTerminalString(rf.ID))
						continue
					}
					return fmt.Errorf("failed to delete remote file %s (id=%s): %w", relPath, rf.ID, err)
				}
				summary.Deleted++
				summary.Actions = append(summary.Actions, syncActionRecord{
					Action: "delete",
					Path:   relPath,
					FileID: rf.ID,
				})
				if !*jsonFlag {
					fmt.Fprintf(a.Stdout, "DELETE  %s (id=%s)\n", sanitizeTerminalString(relPath), sanitizeTerminalString(rf.ID))
				}
			}
		}
	}

	summary.StatCacheHits = statCache.Hits
	summary.StatCacheMisses = statCache.Misses

	if !*dryRunFlag {
		statCache.Prune(localSet)
		if err := statCache.Save(); err != nil {
			return err
		}
	}

	if *jsonFlag {
		return writeJSONOutput(a.Stdout, summary)
	}

	if *dryRunFlag {
		fmt.Fprintf(a.Stdout, "Sync dry-run complete: %d uploaded, %d skipped, %d deleted\n",
			summary.Uploaded, summary.Skipped, summary.Deleted)
	} else {
		fmt.Fprintf(a.Stdout, "Sync complete: %d uploaded, %d skipped, %d deleted\n",
			summary.Uploaded, summary.Skipped, summary.Deleted)
	}
	return nil
}

func hashFileSHA256InRoot(ctx context.Context, root *os.Root, relOS string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	f, err := root.Open(relOS)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	buf := make([]byte, 32*1024)
	if _, err := io.CopyBuffer(h, &ctxReader{ctx: ctx, r: f}, buf); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func hashFileSHA256(filePath string) (string, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
