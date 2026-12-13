package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

type syncSummary struct {
	Uploaded int
	Skipped  int
	Deleted  int
}

type localSyncFile struct {
	absPath string
	relPath string // slash-separated relative path (e.g. "sub/file.txt")
	size    int64
	sha256  string
}

func (a *App) cmdSync(args []string) error {
	fsFlags := flag.NewFlagSet("sync", flag.ContinueOnError)
	fsFlags.SetOutput(a.Stderr)
	deleteFlag := fsFlags.Bool("delete", false, "Delete remote files missing locally")
	dryRunFlag := fsFlags.Bool("dry-run", false, "Preview sync actions without uploading or deleting")

	if err := parseFlagsInterspersed(fsFlags, args); err != nil {
		return err
	}
	if fsFlags.NArg() != 2 {
		return errors.New("usage: 0x40 sync <local-dir> <remote-dir> [--delete] [--dry-run]")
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

	cleanRemote, err := sanitizeVirtualPath(remoteDirArg)
	if err != nil {
		return err
	}
	remotePrefix := normalizeDirPath(cleanRemote)

	client, _, err := a.newClientFromConfig()
	if err != nil {
		return err
	}

	allRemote, err := client.GetAllFiles()
	if err != nil {
		return fmt.Errorf("failed to list remote files: %w", err)
	}

	// Build remote index under remotePrefix.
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

	// Walk localDir recursively and hash all regular files.
	var localFiles []localSyncFile
	localSet := make(map[string]bool)
	err = filepath.WalkDir(localDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			// Follow symlinks only if they resolve to regular files; skip pipes/sockets/devices.
			st, statErr := os.Stat(p)
			if statErr != nil || !st.Mode().IsRegular() {
				return nil
			}
		}

		relOS, err := filepath.Rel(localDir, p)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(relOS)
		if relSlash == "." || relSlash == "" {
			return nil
		}

		st, err := os.Stat(p)
		if err != nil {
			return err
		}

		sum, err := hashFileSHA256(p)
		if err != nil {
			return fmt.Errorf("failed to hash %s: %w", p, err)
		}

		localFiles = append(localFiles, localSyncFile{
			absPath: p,
			relPath: relSlash,
			size:    st.Size(),
			sha256:  sum,
		})
		localSet[relSlash] = true
		return nil
	})
	if err != nil {
		return fmt.Errorf("failed to walk %s: %w", localDir, err)
	}

	sort.Slice(localFiles, func(i, j int) bool {
		return localFiles[i].relPath < localFiles[j].relPath
	})

	ensureRemoteDir := func(targetDir string) error {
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
			next := cur + seg + "/"
			if !existingDirs[next] {
				if _, err := client.CreateFolder(cur, seg); err != nil && !isAPIStatus(err, http.StatusConflict) {
					return fmt.Errorf("failed to create remote folder %s: %w", next, err)
				}
				existingDirs[next] = true
			}
			cur = next
		}
		return nil
	}

	prefixTag := ""
	if *dryRunFlag {
		prefixTag = "[dry-run] "
	}

	var summary syncSummary
	for _, lf := range localFiles {
		remotes, exists := remoteFiles[lf.relPath]
		if exists && len(remotes) > 0 && strings.EqualFold(remotes[0].SHA256, lf.sha256) {
			summary.Skipped++
			fmt.Fprintf(a.Stdout, "%sSKIP    %s\n", prefixTag, lf.relPath)
			continue
		}

		relDir, baseName := path.Split(lf.relPath)
		targetVirtualDir := normalizeDirPath(remotePrefix + relDir)

		if *dryRunFlag {
			summary.Uploaded++
			fmt.Fprintf(a.Stdout, "%sUPLOAD  %s -> %s%s (%s)\n", prefixTag, lf.relPath, targetVirtualDir, baseName, humanBytes(lf.size))
			continue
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
		if isTerminal(a.Stderr) && lf.size > 0 {
			pb = newProgressBar(a.Stderr, "Uploading", lf.relPath, lf.size)
			progressFn = pb.Update
		}

		uploaded, upErr := client.UploadFile(f, baseName, targetVirtualDir, lf.size, progressFn)
		_ = f.Close()
		if pb != nil {
			pb.Finish()
		}
		if upErr != nil {
			return fmt.Errorf("failed to upload %s: %w", lf.relPath, upErr)
		}

		// If replacing an existing remote file whose hash changed, remove superseded remote copy.
		if exists {
			for _, old := range remotes {
				if old.ID != "" && old.ID != uploaded.ID {
					if delErr := client.DeleteFile(old.ID); delErr != nil && !isAPIStatus(delErr, http.StatusNotFound) {
						fmt.Fprintf(a.Stderr, "Warning: failed to remove superseded version %s of %s: %v\n", old.ID, lf.relPath, delErr)
					}
				}
			}
		}

		summary.Uploaded++
		fmt.Fprintf(a.Stdout, "UPLOAD  %s -> %s%s (%s)\n", lf.relPath, targetVirtualDir, baseName, humanBytes(lf.size))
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
				if *dryRunFlag {
					summary.Deleted++
					fmt.Fprintf(a.Stdout, "%sDELETE  %s (id=%s)\n", prefixTag, relPath, rf.ID)
					continue
				}
				if err := client.DeleteFile(rf.ID); err != nil {
					return fmt.Errorf("failed to delete remote file %s (id=%s): %w", relPath, rf.ID, err)
				}
				summary.Deleted++
				fmt.Fprintf(a.Stdout, "DELETE  %s (id=%s)\n", relPath, rf.ID)
			}
		}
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
