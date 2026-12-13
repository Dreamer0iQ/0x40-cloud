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
		used := stats.TotalUsed + stats.TrashSize
		if stats.Limit > 0 {
			pct := float64(used) / float64(stats.Limit) * 100
			fmt.Fprintf(tw, "Storage:\t%s / %s (%.1f%%)\n", humanBytes(used), humanBytes(stats.Limit), pct)
		} else {
			fmt.Fprintf(tw, "Storage:\t%s / unlimited\n", humanBytes(used))
		}
		if stats.TrashSize > 0 {
			fmt.Fprintf(tw, "Trash:\t%s\n", humanBytes(stats.TrashSize))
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
	if err := parseFlagsInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() < 1 || fs.NArg() > 2 {
		return errors.New("usage: 0x40 get <remote-path-or-uuid> [local-file | -]")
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

	rc, serverFilename, size, err := client.OpenDownload(item.ID)
	if err != nil {
		return err
	}
	defer rc.Close()

	if localDest == "-" {
		if _, err := io.Copy(a.Stdout, rc); err != nil {
			return fmt.Errorf("failed to stream file to stdout: %w", err)
		}
		return nil
	}

	fallbackName := item.OriginalName
	if fallbackName == "" {
		fallbackName = serverFilename
	}
	if fallbackName == "" {
		fallbackName = item.ID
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
	var reader io.Reader = rc
	if isTerminal(a.Stderr) && size > 0 {
		pb = newProgressBar(a.Stderr, "Downloading", filepath.Base(outPath), size)
		reader = &progressReader{r: rc, total: size, notify: pb.Update}
	}

	written, copyErr := io.Copy(outFile, reader)
	if pb != nil {
		if copyErr == nil {
			pb.Update(written, size)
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
