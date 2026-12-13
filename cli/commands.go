package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"
)

// --- Flag reordering helper (allows flags before or after positional arguments) ---

type boolFlag interface {
	IsBoolFlag() bool
}

func parseFlagsInterspersed(fs *flag.FlagSet, args []string) error {
	boolFlags := make(map[string]bool)
	knownFlags := make(map[string]bool)
	fs.VisitAll(func(f *flag.Flag) {
		knownFlags[f.Name] = true
		if bf, ok := f.Value.(boolFlag); ok && bf.IsBoolFlag() {
			boolFlags[f.Name] = true
		}
	})

	var flags []string
	var positionals []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positionals = append(positionals, args[i:]...)
			break
		}
		if arg == "-" || !strings.HasPrefix(arg, "-") {
			positionals = append(positionals, arg)
			continue
		}

		// Strip leading '-' or '--'
		trimmed := strings.TrimPrefix(arg, "--")
		if trimmed == arg {
			trimmed = strings.TrimPrefix(arg, "-")
		}

		name := trimmed
		hasValue := false
		if eqIdx := strings.IndexByte(trimmed, '='); eqIdx >= 0 {
			name = trimmed[:eqIdx]
			hasValue = true
		}

		flags = append(flags, arg)
		if !hasValue && knownFlags[name] && !boolFlags[name] && i+1 < len(args) {
			i++
			flags = append(flags, args[i])
		}
	}

	return fs.Parse(append(flags, positionals...))
}

// --- Commands ---

func (a *App) cmdLogin(args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	urlFlag := fs.String("url", "", "Server URL (e.g. https://cloud.example.com)")
	tokenFlag := fs.String("token", "", "Personal Access Token (0x40_pat_...)")

	if err := parseFlagsInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}

	serverURL := strings.TrimSpace(*urlFlag)
	token := strings.TrimSpace(*tokenFlag)

	reader := bufio.NewReader(a.Stdin)
	if serverURL == "" {
		fmt.Fprint(a.Stderr, "Server URL (e.g. https://cloud.example.com): ")
		line, err := reader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("failed to read server URL: %w", err)
		}
		serverURL = strings.TrimSpace(line)
	}
	if token == "" {
		fmt.Fprint(a.Stderr, "Personal Access Token (0x40_pat_...): ")
		line, err := reader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("failed to read token: %w", err)
		}
		token = strings.TrimSpace(line)
	}

	normURL, err := NormalizeServerURL(serverURL)
	if err != nil {
		return err
	}
	if token == "" {
		return errors.New("token is required")
	}

	client, err := NewClient(normURL, token, a.HTTPClient)
	if err != nil {
		return err
	}

	user, err := client.GetMe()
	if err != nil {
		return fmt.Errorf("authentication failed: %w", err)
	}

	cfgPath, err := a.configPath()
	if err != nil {
		return err
	}
	if err := SaveConfig(cfgPath, Config{URL: normURL, Token: token}); err != nil {
		return err
	}

	fmt.Fprintf(a.Stdout, "Logged in as %s (%s) [role: %s]\n", user.Username, user.Email, user.Role)
	fmt.Fprintf(a.Stdout, "Config saved to %s\n", cfgPath)
	return nil
}

func (a *App) cmdWhoami(args []string) error {
	fs := flag.NewFlagSet("whoami", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	if err := parseFlagsInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}

	client, cfg, err := a.newClientFromConfig()
	if err != nil {
		return err
	}

	user, err := client.GetMe()
	if err != nil {
		return err
	}

	stats, statsErr := client.GetStorageStats()

	tw := tabwriter.NewWriter(a.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "Server:\t%s\n", cfg.URL)
	fmt.Fprintf(tw, "User:\t%s\n", user.Username)
	fmt.Fprintf(tw, "Email:\t%s\n", user.Email)
	fmt.Fprintf(tw, "Role:\t%s\n", user.Role)

	if statsErr == nil && stats != nil {
		used := stats.TotalUsed + stats.TrashSize + stats.VersionsSize
		if stats.Limit > 0 {
			pct := float64(used) / float64(stats.Limit) * 100
			fmt.Fprintf(tw, "Storage:\t%s / %s (%.1f%%)\n", humanBytes(used), humanBytes(stats.Limit), pct)
		} else {
			fmt.Fprintf(tw, "Storage:\t%s / unlimited\n", humanBytes(used))
		}
		if stats.TrashSize > 0 {
			fmt.Fprintf(tw, "Trash:\t%s\n", humanBytes(stats.TrashSize))
		}
		if stats.VersionsSize > 0 {
			fmt.Fprintf(tw, "Versions:\t%s\n", humanBytes(stats.VersionsSize))
		}
		backend := stats.StorageBackend
		if backend == "" {
			backend = "unknown"
		}
		fmt.Fprintf(tw, "Backend:\t%s\n", backend)
	} else if statsErr != nil {
		fmt.Fprintf(tw, "Storage:\tunavailable (%v)\n", statsErr)
	}

	return tw.Flush()
}

func (a *App) cmdLs(args []string) error {
	fs := flag.NewFlagSet("ls", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	if err := parseFlagsInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 1 {
		return errors.New("usage: 0x40 ls [remote-path]")
	}

	remotePath := "/"
	if fs.NArg() == 1 {
		remotePath = fs.Arg(0)
	}

	client, _, err := a.newClientFromConfig()
	if err != nil {
		return err
	}

	items, err := client.ListByPath(remotePath)
	if err != nil {
		return err
	}

	if len(items) == 0 {
		fmt.Fprintln(a.Stdout, "(empty)")
		return nil
	}

	sort.Slice(items, func(i, j int) bool {
		if items[i].IsDir() != items[j].IsDir() {
			return items[i].IsDir()
		}
		return strings.ToLower(items[i].OriginalName) < strings.ToLower(items[j].OriginalName)
	})

	tw := tabwriter.NewWriter(a.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "TYPE\tSIZE\tMODIFIED\tNAME\tID")
	for _, item := range items {
		kind := "FILE"
		sizeStr := humanBytes(item.Size)
		name := item.OriginalName
		if item.IsDir() {
			kind = "DIR"
			sizeStr = "-"
			if !strings.HasSuffix(name, "/") {
				name += "/"
			}
		}

		modTime := item.UpdatedAt
		if modTime.IsZero() {
			modTime = item.CreatedAt
		}
		modStr := "-"
		if !modTime.IsZero() {
			modStr = modTime.UTC().Format("2006-01-02 15:04")
		}

		idStr := item.ID
		if idStr == "" || idStr == ZeroUUID {
			idStr = "-"
		}

		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", kind, sizeStr, modStr, name, idStr)
	}
	return tw.Flush()
}

func (a *App) cmdMkdir(args []string) error {
	fs := flag.NewFlagSet("mkdir", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	if err := parseFlagsInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: 0x40 mkdir <remote-path>")
	}

	clean, err := sanitizeVirtualPath(fs.Arg(0))
	if err != nil {
		return err
	}
	if clean == "/" {
		return errors.New("cannot create root directory '/'")
	}

	client, _, err := a.newClientFromConfig()
	if err != nil {
		return err
	}

	created, err := client.EnsureFolderPath(clean)
	if err != nil {
		return err
	}

	if created {
		fmt.Fprintf(a.Stdout, "Created folder %s\n", clean)
	} else {
		fmt.Fprintf(a.Stdout, "Folder already exists: %s\n", clean)
	}
	return nil
}

func (a *App) cmdPut(args []string) error {
	fs := flag.NewFlagSet("put", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	nameOverride := fs.String("name", "", "Override remote filename")
	shareFlag := fs.Bool("share", false, "Create a public share link after upload")
	ttlFlag := fs.String("ttl", "", "Share link TTL (e.g. 30m, 1h, 24h, 7d)")
	burnFlag := fs.Bool("burn", false, "Burn share link after first download")
	limitFlag := fs.Int("limit", 0, "Share download limit")
	passwordFlag := fs.String("password", "", "Share link password")

	if err := parseFlagsInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() < 1 || fs.NArg() > 2 {
		return errors.New("usage: 0x40 put <local-file | -> [remote-path] [--name <filename>] [--share] [--ttl 24h] [--burn] [--limit N] [--password <pw>]")
	}

	if !*shareFlag && (*ttlFlag != "" || *burnFlag || *limitFlag != 0 || *passwordFlag != "") {
		return errors.New("--ttl, --burn, --limit, and --password require --share")
	}

	var shareReq CreateShareRequest
	if *shareFlag {
		var err error
		shareReq, err = buildShareRequest(*ttlFlag, *limitFlag, *burnFlag, *passwordFlag, a.now())
		if err != nil {
			return err
		}
	}

	localSource := fs.Arg(0)
	remoteArg := ""
	if fs.NArg() == 2 {
		remoteArg = fs.Arg(1)
	}

	virtualDir, filename, err := splitPutDestination(localSource, remoteArg, *nameOverride, a.now())
	if err != nil {
		return err
	}

	client, _, err := a.newClientFromConfig()
	if err != nil {
		return err
	}

	var file *os.File
	var size int64
	if localSource == "-" {
		tmp, err := os.CreateTemp("", "0x40-stdin-*")
		if err != nil {
			return fmt.Errorf("failed to create temp file for stdin: %w", err)
		}
		tmpPath := tmp.Name()
		defer func() {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}()

		written, err := io.Copy(tmp, a.Stdin)
		if err != nil {
			return fmt.Errorf("failed to read stdin: %w", err)
		}
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			return fmt.Errorf("failed to rewind stdin buffer: %w", err)
		}
		file = tmp
		size = written
	} else {
		info, err := os.Stat(localSource)
		if err != nil {
			return fmt.Errorf("failed to open %s: %w", localSource, err)
		}
		if info.IsDir() {
			return fmt.Errorf("%s is a directory; use '0x40 sync' to upload directories", localSource)
		}
		f, err := os.Open(localSource)
		if err != nil {
			return fmt.Errorf("failed to open %s: %w", localSource, err)
		}
		defer f.Close()
		file = f
		size = info.Size()
	}

	var pb *progressBar
	var progressFn ProgressFunc
	if isTerminal(a.Stderr) && size > 0 {
		pb = newProgressBar(a.Stderr, "Uploading", filename, size)
		progressFn = pb.Update
	}

	uploaded, err := client.UploadFile(file, filename, virtualDir, size, progressFn)
	if pb != nil {
		pb.Finish()
	}
	if err != nil {
		return err
	}

	if *shareFlag {
		share, err := client.CreateShare(uploaded.ID, shareReq)
		if err != nil {
			return fmt.Errorf("file uploaded (id=%s), but failed to create share link: %w", uploaded.ID, err)
		}
		fmt.Fprintf(a.Stdout, "%s/share/%s\n", client.BaseURL, share.Token)
		return nil
	}

	fmt.Fprintf(a.Stdout, "Uploaded %s%s (%s, id=%s)\n", virtualDir, filename, humanBytes(size), uploaded.ID)
	return nil
}

func (a *App) cmdGet(args []string) error {
	fs := flag.NewFlagSet("get", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	pqKeyFlag := fs.String("pq-key", "", "Post-Quantum private key (0x40_pqsec_... or key/recovery-kit file) for on-the-fly E2EE decryption")
	if err := parseFlagsInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() < 1 || fs.NArg() > 2 {
		return errors.New("usage: 0x40 get [--pq-key <0x40_pqsec_...|file>] <remote-path-or-uuid> [local-file | -]")
	}

	var pqPriv *HybridPrivateKey
	if strings.TrimSpace(*pqKeyFlag) != "" {
		var err error
		pqPriv, err = LoadPrivateKeyArg(*pqKeyFlag)
		if err != nil {
			return err
		}
	}

	target := fs.Arg(0)
	localDest := ""
	if fs.NArg() == 2 {
		localDest = fs.Arg(1)
	}

	client, _, err := a.newClientFromConfig()
	if err != nil {
		return err
	}

	item, err := client.ResolveRemoteTarget(target)
	if err != nil {
		return err
	}
	if item.IsDir() {
		return fmt.Errorf("cannot download directory %q directly", target)
	}

	dl, err := client.OpenDownloadStream(item.ID)
	if err != nil {
		return err
	}
	defer dl.Body.Close()

	decryptOnFly := dl.IsE2EE && pqPriv != nil
	if decryptOnFly && dl.ObjectKey == "" {
		return errors.New("server returned X-0x40-E2EE: true without X-0x40-Object-Key header")
	}

	if localDest == "-" {
		if decryptOnFly {
			if _, err := DecryptV2Stream(nil, pqPriv, dl.ObjectKey, dl.Body, a.Stdout); err != nil {
				return fmt.Errorf("failed to decrypt E2EE stream to stdout: %w", err)
			}
			return nil
		}
		if _, err := io.Copy(a.Stdout, dl.Body); err != nil {
			return fmt.Errorf("failed to stream file to stdout: %w", err)
		}
		if dl.IsE2EE {
			fmt.Fprintf(a.Stderr, "Note: streamed raw Post-Quantum E2EE ciphertext (X-0x40-Object-Key: %s). Re-run with --pq-key or decrypt via '0x40 decrypt'.\n", dl.ObjectKey)
		}
		return nil
	}

	var fallbackName string
	if dl.IsE2EE && !decryptOnFly {
		fallbackName = dl.Filename
		if fallbackName == "" {
			if item.OriginalName != "" {
				fallbackName = item.OriginalName
				if !strings.HasSuffix(fallbackName, ".0x40enc") {
					fallbackName += ".0x40enc"
				}
			} else {
				fallbackName = item.ID + ".0x40enc"
			}
		}
	} else {
		fallbackName = item.OriginalName
		if fallbackName == "" {
			fallbackName = dl.Filename
			if decryptOnFly {
				fallbackName = strings.TrimSuffix(fallbackName, ".0x40enc")
			}
		}
		if fallbackName == "" {
			fallbackName = item.ID
		}
	}

	safeName := filepath.Base(strings.ReplaceAll(fallbackName, "\\", "/"))
	if safeName == "" || safeName == "." || safeName == "/" {
		safeName = item.ID
	}

	outPath := localDest
	if outPath == "" {
		outPath = safeName
	} else if info, statErr := os.Stat(outPath); statErr == nil && info.IsDir() {
		outPath = filepath.Join(outPath, safeName)
	} else if strings.HasSuffix(outPath, "/") || strings.HasSuffix(outPath, string(os.PathSeparator)) {
		outPath = filepath.Join(outPath, safeName)
	}

	outFile, err := os.Create(outPath)
	if err != nil {
		return fmt.Errorf("failed to create %s: %w", outPath, err)
	}

	var pb *progressBar
	var reader io.Reader = dl.Body
	if isTerminal(a.Stderr) && dl.ContentLength > 0 {
		label := "Downloading"
		if decryptOnFly {
			label = "Decrypting"
		}
		pb = newProgressBar(a.Stderr, label, filepath.Base(outPath), dl.ContentLength)
		reader = &progressReader{r: dl.Body, total: dl.ContentLength, notify: pb.Update}
	}

	if decryptOnFly {
		cw := &countingWriter{w: outFile}
		shaHex, decErr := DecryptV2Stream(nil, pqPriv, dl.ObjectKey, reader, cw)
		if pb != nil {
			if decErr == nil {
				pb.Update(dl.ContentLength, dl.ContentLength)
			}
			pb.Finish()
		}
		closeErr := outFile.Close()
		if decErr != nil {
			_ = os.Remove(outPath)
			return fmt.Errorf("failed to decrypt %s: %w", outPath, decErr)
		}
		if closeErr != nil {
			return fmt.Errorf("failed to close %s: %w", outPath, closeErr)
		}
		fmt.Fprintf(a.Stdout, "Downloaded & decrypted %s (%s, sha256=%s)\n", outPath, humanBytes(cw.n), shaHex)
		return nil
	}

	written, copyErr := io.Copy(outFile, reader)
	if pb != nil {
		if copyErr == nil {
			pb.Update(written, dl.ContentLength)
		}
		pb.Finish()
	}
	closeErr := outFile.Close()
	if copyErr != nil {
		_ = os.Remove(outPath)
		return fmt.Errorf("failed to write %s: %w", outPath, copyErr)
	}
	if closeErr != nil {
		return fmt.Errorf("failed to close %s: %w", outPath, closeErr)
	}

	fmt.Fprintf(a.Stdout, "Downloaded %s (%s)\n", outPath, humanBytes(written))
	if dl.IsE2EE {
		plainOut := strings.TrimSuffix(outPath, ".0x40enc")
		if plainOut == outPath {
			plainOut = outPath + ".decrypted"
		}
		if dl.PQFingerprint != "" {
			fmt.Fprintf(a.Stdout, "Note: file is Post-Quantum E2EE encrypted (fingerprint: %s). Decrypt locally with:\n", dl.PQFingerprint)
		} else {
			fmt.Fprintf(a.Stdout, "Note: file is Post-Quantum E2EE encrypted. Decrypt locally with:\n")
		}
		fmt.Fprintf(a.Stdout, "  0x40 decrypt --key <0x40_pqsec_...|keyfile> --object-key %s %s %s\n", dl.ObjectKey, outPath, plainOut)
	}
	return nil
}

func (a *App) cmdRm(args []string) error {
	fs := flag.NewFlagSet("rm", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	folderFlag := fs.Bool("folder", false, "Delete a remote folder recursively")

	if err := parseFlagsInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: 0x40 rm <remote-path-or-uuid> [--folder]")
	}

	target := strings.TrimSpace(fs.Arg(0))
	client, _, err := a.newClientFromConfig()
	if err != nil {
		return err
	}

	if *folderFlag {
		if isUUID(target) {
			if err := client.DeleteFile(strings.ToLower(target)); err != nil {
				return err
			}
			fmt.Fprintf(a.Stdout, "Deleted folder (id=%s)\n", strings.ToLower(target))
			return nil
		}
		clean, err := sanitizeVirtualPath(target)
		if err != nil {
			return err
		}
		if err := client.DeleteFolder(clean); err != nil {
			return err
		}
		fmt.Fprintf(a.Stdout, "Deleted folder %s\n", clean)
		return nil
	}

	item, err := client.ResolveRemoteTarget(target)
	if err != nil {
		return err
	}
	if item.IsDir() {
		return fmt.Errorf("%s is a directory; pass --folder to delete it", target)
	}

	if err := client.DeleteFile(item.ID); err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "Deleted %s (id=%s)\n", target, item.ID)
	return nil
}

func (a *App) cmdShare(args []string) error {
	fs := flag.NewFlagSet("share", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	ttlFlag := fs.String("ttl", "", "Share link TTL (e.g. 30m, 1h, 24h, 7d)")
	limitFlag := fs.Int("limit", 0, "Maximum download count")
	burnFlag := fs.Bool("burn", false, "Burn share link after first download")
	passwordFlag := fs.String("password", "", "Protect share link with a password")

	if err := parseFlagsInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: 0x40 share <remote-path-or-uuid> [--ttl 24h] [--limit N] [--burn] [--password <pw>]")
	}

	shareReq, err := buildShareRequest(*ttlFlag, *limitFlag, *burnFlag, *passwordFlag, a.now())
	if err != nil {
		return err
	}

	client, _, err := a.newClientFromConfig()
	if err != nil {
		return err
	}

	target := fs.Arg(0)
	item, err := client.ResolveRemoteTarget(target)
	if err != nil {
		return err
	}

	var share *SharedFile
	if item.IsDir() && (item.ID == "" || item.ID == ZeroUUID) {
		share, err = client.CreateFolderShare(CreateFolderShareRequest{
			Path:          item.FullPath(),
			Password:      shareReq.Password,
			Limit:         shareReq.Limit,
			ExpiresAt:     shareReq.ExpiresAt,
			AllowPreview:  shareReq.AllowPreview,
			BurnAfterRead: shareReq.BurnAfterRead,
		})
	} else {
		share, err = client.CreateShare(item.ID, shareReq)
	}
	if err != nil {
		return err
	}

	fmt.Fprintf(a.Stdout, "%s/share/%s\n", client.BaseURL, share.Token)
	return nil
}

func (a *App) cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	outFlag := fs.String("out", "", "Write full Recovery Kit (including private key) to file with 0600 permissions")

	if err := parseFlagsInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %s\nusage: 0x40 keygen [--out <file>]", strings.Join(fs.Args(), " "))
	}

	pub, priv, err := GenerateHybridKeypair()
	if err != nil {
		return err
	}

	pubStr := pub.Encode()
	privStr := priv.Encode()
	fp := pub.Fingerprint()
	generatedAt := a.now().UTC().Format(time.RFC3339)

	outPath := strings.TrimSpace(*outFlag)
	if outPath != "" {
		kit := fmt.Sprintf(`=== 0x40 Cloud Post-Quantum Recovery Kit ===
Algorithm:   X25519 + ML-KEM-768 (FIPS 203)
Generated:   %s
Fingerprint: %s

Public Key (safe to paste into Admin Settings or Drop-Box):
%s

Private Key (KEEP SECRET & OFFLINE — NEVER upload to server):
%s
`, generatedAt, fp, pubStr, privStr)

		if err := writeSecretFileAtomic(outPath, []byte(kit)); err != nil {
			return err
		}

		fmt.Fprintf(a.Stdout, "Algorithm:    X25519 + ML-KEM-768 (FIPS 203)\n")
		fmt.Fprintf(a.Stdout, "Fingerprint:  %s\n", fp)
		fmt.Fprintf(a.Stdout, "Public Key:   %s\n", pubStr)
		fmt.Fprintf(a.Stdout, "Recovery kit saved to %s (mode 0600)\n", outPath)
		return nil
	}

	fmt.Fprintf(a.Stdout, "Algorithm:    X25519 + ML-KEM-768 (FIPS 203)\n")
	fmt.Fprintf(a.Stdout, "Fingerprint:  %s\n", fp)
	fmt.Fprintf(a.Stdout, "Public Key:   %s\n", pubStr)
	fmt.Fprintf(a.Stdout, "Private Key:  %s\n", privStr)
	return nil
}

func writeSecretFileAtomic(targetPath string, content []byte) error {
	dir := filepath.Dir(targetPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("failed to create directory %s: %w", dir, err)
		}
	}

	tmp, err := os.CreateTemp(dir, ".0x40-key-*.tmp")
	if err != nil {
		return fmt.Errorf("failed to create temp key file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = os.Remove(tmpPath)
	}

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("failed to set 0600 permissions on key file: %w", err)
	}
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("failed to write key file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("failed to sync key file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("failed to close key file: %w", err)
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		cleanup()
		return fmt.Errorf("failed to save key file %s: %w", targetPath, err)
	}
	_ = os.Chmod(targetPath, 0o600)
	return nil
}

func (a *App) cmdDecrypt(args []string) error {
	fs := flag.NewFlagSet("decrypt", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	keyFlag := fs.String("key", "", "Post-Quantum private key (0x40_pqsec_..., @/path/to/file, or key/recovery-kit file path)")
	objectKeyFlag := fs.String("object-key", "", "Storage object key (from X-0x40-Object-Key header or manifest)")

	if err := parseFlagsInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		return errors.New("usage: 0x40 decrypt --key <0x40_pqsec_...|file> --object-key <key> <input> <output>")
	}
	if strings.TrimSpace(*keyFlag) == "" {
		return errors.New("--key is required\nusage: 0x40 decrypt --key <0x40_pqsec_...|file> --object-key <key> <input> <output>")
	}
	objectKey := strings.TrimSpace(*objectKeyFlag)
	if objectKey == "" {
		return errors.New("--object-key is required\nusage: 0x40 decrypt --key <0x40_pqsec_...|file> --object-key <key> <input> <output>")
	}

	priv, err := LoadPrivateKeyArg(*keyFlag)
	if err != nil {
		return err
	}

	inputPath := fs.Arg(0)
	outputPath := fs.Arg(1)

	if inputPath != "-" && outputPath != "-" {
		absIn, errIn := filepath.Abs(inputPath)
		absOut, errOut := filepath.Abs(outputPath)
		if errIn == nil && errOut == nil && absIn == absOut {
			return errors.New("input and output paths must be different")
		}
	}

	var src io.Reader
	if inputPath == "-" {
		src = a.Stdin
	} else {
		f, err := os.Open(inputPath)
		if err != nil {
			return fmt.Errorf("failed to open input %s: %w", inputPath, err)
		}
		defer f.Close()
		src = f
	}

	if outputPath == "-" {
		if _, err := DecryptV2Stream(nil, priv, objectKey, src, a.Stdout); err != nil {
			return fmt.Errorf("decryption failed: %w", err)
		}
		return nil
	}

	outDir := filepath.Dir(outputPath)
	if outDir != "" && outDir != "." {
		if err := os.MkdirAll(outDir, 0o755); err != nil {
			return fmt.Errorf("failed to create output directory %s: %w", outDir, err)
		}
	}

	tmpFile, err := os.CreateTemp(outDir, ".0x40-dec-*.tmp")
	if err != nil {
		return fmt.Errorf("failed to create temp output file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup := func() {
		if tmpFile != nil {
			_ = tmpFile.Close()
			tmpFile = nil
		}
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
			tmpPath = ""
		}
	}

	cw := &countingWriter{w: tmpFile}
	shaHex, decErr := DecryptV2Stream(nil, priv, objectKey, src, cw)
	if decErr != nil {
		cleanup()
		return fmt.Errorf("decryption failed: %w", decErr)
	}

	if err := tmpFile.Close(); err != nil {
		tmpFile = nil
		cleanup()
		return fmt.Errorf("failed to close output file: %w", err)
	}
	tmpFile = nil
	_ = os.Chmod(tmpPath, 0o644)
	if err := os.Rename(tmpPath, outputPath); err != nil {
		cleanup()
		return fmt.Errorf("failed to finalize output file %s: %w", outputPath, err)
	}
	tmpPath = ""

	fmt.Fprintf(a.Stdout, "Decrypted %s (%s, sha256=%s)\n", outputPath, humanBytes(cw.n), shaHex)
	return nil
}

func (a *App) cmdVersions(args []string) error {
	fs := flag.NewFlagSet("versions", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	if err := parseFlagsInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: 0x40 versions <remote-path-or-uuid>")
	}

	client, _, err := a.newClientFromConfig()
	if err != nil {
		return err
	}

	target := fs.Arg(0)
	item, err := client.ResolveRemoteTarget(target)
	if err != nil {
		return err
	}
	if item.IsDir() {
		return fmt.Errorf("cannot list versions of directory %q", target)
	}

	resp, err := client.ListFileVersions(item.ID)
	if err != nil {
		return err
	}

	if len(resp.Versions) == 0 {
		fmt.Fprintln(a.Stdout, "(no historical versions)")
		return nil
	}

	versions := append([]FileVersion(nil), resp.Versions...)
	sort.Slice(versions, func(i, j int) bool {
		if versions[i].VersionNumber != versions[j].VersionNumber {
			return versions[i].VersionNumber > versions[j].VersionNumber
		}
		return versions[i].CreatedAt.After(versions[j].CreatedAt)
	})

	tw := tabwriter.NewWriter(a.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tVERSION\tSIZE\tSHA-256\tCREATED")
	for _, v := range versions {
		createdStr := "-"
		if !v.CreatedAt.IsZero() {
			createdStr = v.CreatedAt.UTC().Format("2006-01-02 15:04")
		}
		shaStr := v.SHA256
		if shaStr == "" {
			shaStr = "-"
		}
		fmt.Fprintf(tw, "%s\tv%d\t%s\t%s\t%s\n", v.ID, v.VersionNumber, humanBytes(v.Size), shaStr, createdStr)
	}
	return tw.Flush()
}

func (a *App) cmdRestore(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	if err := parseFlagsInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		return errors.New("usage: 0x40 restore <remote-path-or-uuid> <version-id>")
	}

	target := fs.Arg(0)
	versionID := strings.TrimSpace(fs.Arg(1))
	if versionID == "" {
		return errors.New("version ID is required")
	}

	client, _, err := a.newClientFromConfig()
	if err != nil {
		return err
	}

	item, err := client.ResolveRemoteTarget(target)
	if err != nil {
		return err
	}
	if item.IsDir() {
		return fmt.Errorf("cannot restore version of directory %q", target)
	}

	restored, err := client.RestoreFileVersion(item.ID, versionID)
	if err != nil {
		return err
	}

	displayPath := target
	if restored.OriginalName != "" {
		displayPath = restored.FullPath()
	}
	fmt.Fprintf(a.Stdout, "Restored %s from version %s (id=%s, size=%s, sha256=%s)\n",
		displayPath, versionID, restored.ID, humanBytes(restored.Size), restored.SHA256)
	return nil
}

// --- Pure helpers ---

func buildShareRequest(ttlStr string, limit int, burn bool, password string, now time.Time) (CreateShareRequest, error) {
	if limit < 0 {
		return CreateShareRequest{}, errors.New("--limit must be a positive integer")
	}

	req := CreateShareRequest{
		Password:      password,
		BurnAfterRead: burn,
	}
	if limit > 0 {
		l := limit
		req.Limit = &l
	}
	if strings.TrimSpace(ttlStr) != "" {
		d, err := parseDuration(ttlStr)
		if err != nil {
			return CreateShareRequest{}, err
		}
		exp := now.UTC().Add(d)
		req.ExpiresAt = &exp
	}
	return req, nil
}

// parseDuration parses Go durations ("30m", "1h", "24h") as well as day ("7d", "1.5d", "2d12h")
// and week ("2w") suffixes. Duration must be strictly positive.
func parseDuration(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("duration cannot be empty")
	}
	if strings.HasPrefix(s, "-") {
		return 0, fmt.Errorf("invalid duration %q: must be positive", raw)
	}
	if !strings.ContainsAny(s, "dwDW") {
		d, err := time.ParseDuration(s)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q: %w", raw, err)
		}
		if d <= 0 {
			return 0, fmt.Errorf("invalid duration %q: must be positive", raw)
		}
		return d, nil
	}

	var total time.Duration
	rest := s
	for len(rest) > 0 {
		i := 0
		dotSeen := false
		digitSeen := false
		for i < len(rest) {
			c := rest[i]
			if c >= '0' && c <= '9' {
				digitSeen = true
				i++
			} else if c == '.' && !dotSeen {
				dotSeen = true
				i++
			} else {
				break
			}
		}
		if !digitSeen || i == len(rest) {
			return 0, fmt.Errorf("invalid duration %q", raw)
		}
		numStr := rest[:i]
		rest = rest[i:]

		j := 0
		for j < len(rest) && !(rest[j] >= '0' && rest[j] <= '9') && rest[j] != '.' {
			j++
		}
		if j == 0 {
			return 0, fmt.Errorf("invalid duration %q: missing unit", raw)
		}
		unit := rest[:j]
		rest = rest[j:]

		switch unit {
		case "d", "D":
			v, err := strconv.ParseFloat(numStr, 64)
			if err != nil || v < 0 || v > 36500 {
				return 0, fmt.Errorf("invalid duration %q", raw)
			}
			total += time.Duration(v * float64(24*time.Hour))
		case "w", "W":
			v, err := strconv.ParseFloat(numStr, 64)
			if err != nil || v < 0 || v > 5200 {
				return 0, fmt.Errorf("invalid duration %q", raw)
			}
			total += time.Duration(v * float64(7*24*time.Hour))
		default:
			seg, err := time.ParseDuration(numStr + unit)
			if err != nil {
				return 0, fmt.Errorf("invalid duration %q: %w", raw, err)
			}
			total += seg
		}
	}

	if total <= 0 {
		return 0, fmt.Errorf("invalid duration %q: must be positive", raw)
	}
	return total, nil
}

// splitPutDestination resolves a `put` source, remote destination, and optional --name override
// into a normalized remote virtual directory (always starting and ending with '/') and filename.
//
// Rules:
//   - If remoteArg is empty or ends with '/', remoteArg is the target directory and filename comes
//     from nameOverride, localSource basename, or "stdin-<YYYYMMDD-HHMMSS>.bin" for stdin ("-").
//   - If remoteArg does not end with '/' and nameOverride is provided, remoteArg is treated as the
//     target directory and nameOverride as the filename.
//   - If remoteArg does not end with '/' and nameOverride is empty (e.g. "/backups/db.sql"),
//     remoteArg is split into virtual directory ("/backups/") and filename ("db.sql").
func splitPutDestination(localSource, remoteArg, nameOverride string, now time.Time) (virtualDir string, filename string, err error) {
	isStdin := localSource == "-"
	nameOverride = strings.TrimSpace(nameOverride)
	if nameOverride != "" {
		nameOverride, err = sanitizeFilename(nameOverride)
		if err != nil {
			return "", "", err
		}
	}

	defaultFilename := func() (string, error) {
		if nameOverride != "" {
			return nameOverride, nil
		}
		if isStdin {
			return fmt.Sprintf("stdin-%s.bin", now.UTC().Format("20060102-150405")), nil
		}
		base := filepath.Base(localSource)
		return sanitizeFilename(base)
	}

	rawRemote := strings.TrimSpace(remoteArg)
	if rawRemote == "" {
		fn, fnErr := defaultFilename()
		if fnErr != nil {
			return "", "", fnErr
		}
		return "/", fn, nil
	}

	if strings.HasSuffix(rawRemote, "/") {
		cleanDir, dirErr := sanitizeVirtualPath(rawRemote)
		if dirErr != nil {
			return "", "", dirErr
		}
		fn, fnErr := defaultFilename()
		if fnErr != nil {
			return "", "", fnErr
		}
		return normalizeDirPath(cleanDir), fn, nil
	}

	cleanRemote, pathErr := sanitizeVirtualPath(rawRemote)
	if pathErr != nil {
		return "", "", pathErr
	}

	if nameOverride != "" {
		return normalizeDirPath(cleanRemote), nameOverride, nil
	}

	if cleanRemote == "/" {
		fn, fnErr := defaultFilename()
		if fnErr != nil {
			return "", "", fnErr
		}
		return "/", fn, nil
	}

	dirPart, basePart := path.Split(cleanRemote)
	fn, fnErr := sanitizeFilename(basePart)
	if fnErr != nil {
		return "", "", fnErr
	}
	return normalizeDirPath(dirPart), fn, nil
}

func humanBytes(b int64) string {
	if b < 0 {
		return "0 B"
	}
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit && exp < 5; n /= unit {
		div *= unit
		exp++
	}
	units := []string{"KiB", "MiB", "GiB", "TiB", "PiB", "EiB"}
	return fmt.Sprintf("%.1f %s", float64(b)/float64(div), units[exp])
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}

type progressBar struct {
	mu       sync.Mutex
	w        io.Writer
	label    string
	filename string
	total    int64
	started  time.Time
	lastDraw time.Time
	drawn    bool
}

func newProgressBar(w io.Writer, label, filename string, total int64) *progressBar {
	return &progressBar{
		w:        w,
		label:    label,
		filename: filename,
		total:    total,
		started:  time.Now(),
	}
}

func (p *progressBar) Update(done, total int64) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if total <= 0 {
		total = p.total
	}
	if total <= 0 {
		return
	}
	if done > total {
		done = total
	}

	now := time.Now()
	if p.drawn && done < total && now.Sub(p.lastDraw) < 100*time.Millisecond {
		return
	}
	p.lastDraw = now
	p.drawn = true

	pct := float64(done) / float64(total) * 100
	const barWidth = 20
	filled := int(pct / 100 * barWidth)
	if filled > barWidth {
		filled = barWidth
	}
	bar := strings.Repeat("=", filled)
	if filled < barWidth {
		bar += ">" + strings.Repeat(" ", barWidth-filled-1)
	}

	elapsed := now.Sub(p.started).Seconds()
	speed := ""
	if elapsed > 0.05 {
		speed = fmt.Sprintf(" %s/s", humanBytes(int64(float64(done)/elapsed)))
	}

	fmt.Fprintf(p.w, "\r%s %s [%s] %5.1f%% (%s / %s)%s   ",
		p.label, p.filename, bar, pct, humanBytes(done), humanBytes(total), speed)
}

func (p *progressBar) Finish() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.drawn {
		fmt.Fprintln(p.w)
		p.drawn = false
	}
}
