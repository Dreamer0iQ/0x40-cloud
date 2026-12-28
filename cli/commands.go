package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/term"
)

func readSecretFromInput(r io.Reader, br *bufio.Reader, promptOut io.Writer, prompt string) (string, error) {
	if f, ok := r.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		if prompt != "" && promptOut != nil {
			fmt.Fprint(promptOut, prompt)
		}
		raw, err := term.ReadPassword(int(f.Fd()))
		if promptOut != nil {
			fmt.Fprintln(promptOut)
		}
		defer clear(raw)
		if err != nil {
			return "", err
		}
		return strings.TrimRight(string(raw), "\r\n"), nil
	}
	if prompt != "" && promptOut != nil {
		fmt.Fprint(promptOut, prompt)
	}
	if br == nil {
		br = bufio.NewReader(r)
	}
	line, err := br.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func readPasswordStdin(r io.Reader, promptOut io.Writer) (string, error) {
	prompt := ""
	if f, ok := r.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		prompt = "Share password: "
	}
	pw, err := readSecretFromInput(r, nil, promptOut, prompt)
	if err != nil {
		return "", fmt.Errorf("failed to read password from stdin: %w", err)
	}
	if pw == "" {
		return "", errors.New("password read from stdin is empty")
	}
	return pw, nil
}

func readPQKeyFromStdin(r io.Reader, promptOut io.Writer) (*HybridPrivateKey, error) {
	if f, ok := r.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		raw, err := readSecretFromInput(r, nil, promptOut, "Post-Quantum Private Key (0x40_pqsec_...): ")
		if err != nil {
			return nil, fmt.Errorf("failed to read pq private key from stdin: %w", err)
		}
		if strings.TrimSpace(raw) == "" {
			return nil, errors.New("pq private key read from stdin is empty")
		}
		return extractPrivateKeyFromText(raw)
	}
	data, err := io.ReadAll(io.LimitReader(r, maxPrivateKeyFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read pq private key from stdin: %w", err)
	}
	defer clear(data)
	if int64(len(data)) > maxPrivateKeyFileBytes {
		return nil, fmt.Errorf("pq private key from stdin exceeds safety limit of %d bytes", maxPrivateKeyFileBytes)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, errors.New("pq private key read from stdin is empty")
	}
	return extractPrivateKeyFromText(string(data))
}

// resolvePQPrivateKey loads a Post-Quantum private key from --key/--pq-key, --key-stdin,
// or the OX40_PQ_KEY environment variable fallback.
func (a *App) resolvePQPrivateKey(flagName, flagVal string, keyStdin, stdinUsedForData, required bool) (*HybridPrivateKey, error) {
	trimmedFlag := strings.TrimSpace(flagVal)
	if trimmedFlag != "" && keyStdin {
		return nil, fmt.Errorf("--%s and --key-stdin cannot be used together", flagName)
	}
	if keyStdin && stdinUsedForData {
		return nil, errors.New("--key-stdin cannot be used when reading input data from stdin ('-')")
	}
	if keyStdin {
		return readPQKeyFromStdin(a.Stdin, a.Stderr)
	}
	if trimmedFlag != "" {
		return LoadPrivateKeyArgWithWarn(trimmedFlag, a.Stderr)
	}
	if envKey := strings.TrimSpace(a.getenv(EnvPQKey)); envKey != "" {
		return LoadPrivateKeyArgWithWarn(envKey, a.Stderr)
	}
	if required {
		return nil, fmt.Errorf("--%s, --key-stdin, or %s is required", flagName, EnvPQKey)
	}
	return nil, nil
}

func decodeZKSymmetricKey(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("zero-knowledge share key is empty")
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(trimmed)
	if err != nil {
		key, err = base64.URLEncoding.Strict().DecodeString(trimmed)
		if err != nil {
			return nil, fmt.Errorf("invalid zero-knowledge share key (expected base64url): %w", err)
		}
	}
	if len(key) != streamKeySize {
		clear(key)
		return nil, fmt.Errorf("invalid zero-knowledge share key length (%d bytes, expected %d)", len(key), streamKeySize)
	}
	return key, nil
}

func (a *App) resolveZKSymmetricKey(flagVal string, zkStdin, stdinUsedForData bool) ([]byte, error) {
	trimmedFlag := strings.TrimSpace(flagVal)
	if trimmedFlag != "" && zkStdin {
		return nil, errors.New("--zk-key and --zk-key-stdin cannot be used together")
	}
	if zkStdin && stdinUsedForData {
		return nil, errors.New("--zk-key-stdin cannot be used when reading input data from stdin ('-')")
	}
	if zkStdin {
		if f, ok := a.Stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
			raw, err := readSecretFromInput(a.Stdin, nil, a.Stderr, "Zero-Knowledge Share Key (#key=): ")
			if err != nil {
				return nil, fmt.Errorf("failed to read zk key from stdin: %w", err)
			}
			return decodeZKSymmetricKey(raw)
		}
		const maxZKKeyBytes = 4096
		data, err := io.ReadAll(io.LimitReader(a.Stdin, maxZKKeyBytes+1))
		if err != nil {
			return nil, fmt.Errorf("failed to read zk key from stdin: %w", err)
		}
		defer clear(data)
		if len(data) > maxZKKeyBytes {
			return nil, fmt.Errorf("zk key from stdin exceeds safety limit of %d bytes", maxZKKeyBytes)
		}
		return decodeZKSymmetricKey(string(data))
	}

	raw := trimmedFlag
	if raw == "" {
		raw = strings.TrimSpace(a.getenv(EnvZKKey))
	}
	if raw == "" {
		return nil, nil
	}
	if strings.HasPrefix(raw, "@") {
		keyPath := strings.TrimSpace(raw[1:])
		if keyPath == "" {
			return nil, errors.New("empty @file path for --zk-key")
		}
		info, err := os.Stat(keyPath)
		if err != nil {
			return nil, fmt.Errorf("failed to access zk key file %s: %w", keyPath, err)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("zk key path %s is not a regular file", keyPath)
		}
		const maxZKKeyFileBytes = 4096
		if info.Size() > maxZKKeyFileBytes {
			return nil, fmt.Errorf("zk key file %s exceeds safety limit of %d bytes", keyPath, maxZKKeyFileBytes)
		}
		f, err := os.Open(keyPath)
		if err != nil {
			return nil, fmt.Errorf("failed to open zk key file %s: %w", keyPath, err)
		}
		defer f.Close()
		openedInfo, err := f.Stat()
		if err != nil {
			return nil, fmt.Errorf("failed to stat zk key file %s: %w", keyPath, err)
		}
		if !openedInfo.Mode().IsRegular() {
			return nil, fmt.Errorf("zk key path %s is not a regular file", keyPath)
		}
		data, err := io.ReadAll(io.LimitReader(f, maxZKKeyFileBytes+1))
		if err != nil {
			return nil, fmt.Errorf("failed to read zk key file %s: %w", keyPath, err)
		}
		defer clear(data)
		if len(data) > maxZKKeyFileBytes {
			return nil, fmt.Errorf("zk key file %s exceeds safety limit of %d bytes", keyPath, maxZKKeyFileBytes)
		}
		return decodeZKSymmetricKey(string(data))
	}
	return decodeZKSymmetricKey(raw)
}

var errNoClipboardTool = errors.New("no clipboard utility found")

// copyToClipboard copies text to the system clipboard using the first available
// platform utility (pbcopy on macOS, wl-copy/xclip/xsel on Linux, clip on Windows).
func copyToClipboard(text string, getenv func(string) string) (string, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	type clipCmd struct {
		name    string
		args    []string
		forking bool
	}

	var candidates []clipCmd
	switch runtime.GOOS {
	case "darwin":
		candidates = []clipCmd{{name: "pbcopy"}}
	case "windows":
		candidates = []clipCmd{{name: "clip"}}
	default:
		// Linux X11/Wayland clipboard tools fork a background process to own the
		// selection; attaching stdout/stderr pipes via CombinedOutput() causes
		// Wait() to block on the inherited pipe FD until timeout SIGKILL.
		if strings.TrimSpace(getenv("WAYLAND_DISPLAY")) != "" {
			candidates = []clipCmd{
				{name: "wl-copy", forking: true},
				{name: "xclip", args: []string{"-selection", "clipboard"}, forking: true},
				{name: "xsel", args: []string{"--clipboard", "--input"}, forking: true},
			}
		} else {
			candidates = []clipCmd{
				{name: "xclip", args: []string{"-selection", "clipboard"}, forking: true},
				{name: "xsel", args: []string{"--clipboard", "--input"}, forking: true},
				{name: "wl-copy", forking: true},
			}
		}
	}

	var lastErr error
	var triedTool string
	for _, cand := range candidates {
		binPath, err := exec.LookPath(cand.name)
		if err != nil {
			continue
		}
		triedTool = cand.name
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cmd := exec.CommandContext(ctx, binPath, cand.args...)
		cmd.Stdin = strings.NewReader(text)
		var (
			out    []byte
			runErr error
		)
		if cand.forking {
			// Leave Stdout/Stderr nil so os/exec maps them directly to os.DevNull
			// with zero pipe FDs inherited by the forked clipboard daemon.
			cmd.Stdout = nil
			cmd.Stderr = nil
			runErr = cmd.Run()
		} else {
			out, runErr = cmd.CombinedOutput()
		}
		cancel()
		if runErr == nil {
			return cand.name, nil
		}
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			lastErr = fmt.Errorf("%s failed: %w (%s)", cand.name, runErr, msg)
		} else {
			lastErr = fmt.Errorf("%s failed: %w", cand.name, runErr)
		}
	}

	if triedTool == "" {
		return "", errNoClipboardTool
	}
	return triedTool, lastErr
}

func (a *App) copyShareURL(shareURL string, jsonOut bool) bool {
	fn := a.ClipboardFunc
	if fn == nil {
		fn = func(text string) (string, error) {
			return copyToClipboard(text, a.getenv)
		}
	}
	tool, err := fn(shareURL)
	if err != nil {
		if errors.Is(err, errNoClipboardTool) {
			fmt.Fprintln(a.Stderr, "Note: could not copy URL to clipboard (no clipboard utility found; install pbcopy, wl-copy, xclip, xsel, or clip).")
		} else {
			fmt.Fprintf(a.Stderr, "Note: could not copy URL to clipboard (%v).\n", err)
		}
		return false
	}
	if !jsonOut {
		if tool != "" {
			fmt.Fprintf(a.Stderr, "Copied share URL to clipboard via %s.\n", tool)
		} else {
			fmt.Fprintln(a.Stderr, "Copied share URL to clipboard.")
		}
	}
	return true
}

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
	tokenStdinFlag := fs.Bool("token-stdin", false, "Read Personal Access Token from stdin (avoids shell history/argv)")
	jsonFlag := a.registerJSONFlag(fs)

	if err := parseFlagsInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	if strings.TrimSpace(*tokenFlag) != "" && *tokenStdinFlag {
		return errors.New("--token and --token-stdin cannot be used together")
	}

	serverURL := strings.TrimSpace(*urlFlag)
	if serverURL == "" {
		serverURL = strings.TrimSpace(a.getenv(EnvURL))
	}
	token := strings.TrimSpace(*tokenFlag)
	if token == "" && !*tokenStdinFlag {
		token = strings.TrimSpace(a.getenv(EnvToken))
	}

	reader := bufio.NewReader(a.Stdin)
	if serverURL == "" {
		fmt.Fprint(a.Stderr, "Server URL (e.g. https://cloud.example.com): ")
		line, err := reader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("failed to read server URL: %w", err)
		}
		serverURL = strings.TrimSpace(line)
	}
	if *tokenStdinFlag {
		prompt := ""
		if f, ok := a.Stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
			prompt = "Personal Access Token (0x40_pat_...): "
		}
		secret, err := readSecretFromInput(a.Stdin, reader, a.Stderr, prompt)
		if err != nil {
			return fmt.Errorf("failed to read token from stdin: %w", err)
		}
		token = strings.TrimSpace(secret)
		if token == "" {
			return errors.New("token read from stdin is empty")
		}
	} else if token == "" {
		secret, err := readSecretFromInput(a.Stdin, reader, a.Stderr, "Personal Access Token (0x40_pat_...): ")
		if err != nil {
			return fmt.Errorf("failed to read token: %w", err)
		}
		token = strings.TrimSpace(secret)
	}

	normURL, err := normalizeServerURL(serverURL, a.Stderr)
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
	if a.Now != nil {
		client.Now = a.Now
	}
	if a.Sleep != nil {
		client.Sleep = a.Sleep
	}
	if a.RetryBaseDelay > 0 {
		client.RetryBaseDelay = a.RetryBaseDelay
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

	if *jsonFlag {
		return writeJSONOutput(a.Stdout, map[string]any{
			"server":      normURL,
			"config_path": cfgPath,
			"user":        user,
		})
	}

	fmt.Fprintf(a.Stdout, "Logged in as %s (%s) [role: %s]\n",
		sanitizeTerminalString(user.Username), sanitizeTerminalString(user.Email), sanitizeTerminalString(user.Role))
	fmt.Fprintf(a.Stdout, "Config saved to %s\n", sanitizeTerminalString(cfgPath))
	return nil
}

func (a *App) cmdWhoami(args []string) error {
	fs := flag.NewFlagSet("whoami", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	jsonFlag := a.registerJSONFlag(fs)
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

	if *jsonFlag {
		out := map[string]any{
			"server": cfg.URL,
			"user":   user,
		}
		if statsErr == nil && stats != nil {
			out["storage"] = stats
		} else if statsErr != nil {
			out["storage_error"] = statsErr.Error()
		}
		return writeJSONOutput(a.Stdout, out)
	}

	tw := tabwriter.NewWriter(a.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "Server:\t%s\n", sanitizeTerminalString(cfg.URL))
	fmt.Fprintf(tw, "User:\t%s\n", sanitizeTerminalString(user.Username))
	fmt.Fprintf(tw, "Email:\t%s\n", sanitizeTerminalString(user.Email))
	fmt.Fprintf(tw, "Role:\t%s\n", sanitizeTerminalString(user.Role))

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
		fmt.Fprintf(tw, "Backend:\t%s\n", sanitizeTerminalString(backend))
	} else if statsErr != nil {
		fmt.Fprintf(tw, "Storage:\tunavailable (%v)\n", statsErr)
	}

	return tw.Flush()
}

func (a *App) cmdLs(args []string) error {
	fs := flag.NewFlagSet("ls", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	jsonFlag := a.registerJSONFlag(fs)
	if err := parseFlagsInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 1 {
		return errors.New("usage: 0x40 ls [remote-path] [--json]")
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

	sort.Slice(items, func(i, j int) bool {
		if items[i].IsDir() != items[j].IsDir() {
			return items[i].IsDir()
		}
		return strings.ToLower(items[i].OriginalName) < strings.ToLower(items[j].OriginalName)
	})

	if *jsonFlag {
		cleanPath, _ := sanitizeVirtualPath(remotePath)
		if items == nil {
			items = []FileItem{}
		}
		return writeJSONOutput(a.Stdout, map[string]any{
			"path":  normalizeDirPath(cleanPath),
			"items": items,
		})
	}

	if len(items) == 0 {
		fmt.Fprintln(a.Stdout, "(empty)")
		return nil
	}

	tw := tabwriter.NewWriter(a.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "TYPE\tSIZE\tMODIFIED\tNAME\tID")
	for _, item := range items {
		kind := "FILE"
		sizeStr := humanBytes(item.Size)
		name := sanitizeTerminalString(item.OriginalName)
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

		idStr := sanitizeTerminalString(item.ID)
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
	jsonFlag := a.registerJSONFlag(fs)
	if err := parseFlagsInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: 0x40 mkdir <remote-path> [--json]")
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

	if *jsonFlag {
		return writeJSONOutput(a.Stdout, map[string]any{
			"path":    clean,
			"created": created,
		})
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
	copyFlag := fs.Bool("copy", false, "Copy share link URL to clipboard (requires --share)")
	ttlFlag := fs.String("ttl", "", "Share link TTL (e.g. 30m, 1h, 24h, 7d)")
	burnFlag := fs.Bool("burn", false, "Burn share link after first download")
	limitFlag := fs.Int("limit", 0, "Share download limit")
	passwordFlag := fs.String("password", "", "Share link password")
	passwordStdinFlag := fs.Bool("password-stdin", false, "Read share link password from stdin (requires --share)")
	jsonFlag := a.registerJSONFlag(fs)

	if err := parseFlagsInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() < 1 || fs.NArg() > 2 {
		return errors.New("usage: 0x40 put <local-file | -> [remote-path] [--name <filename>] [--share] [--copy] [--ttl 24h] [--burn] [--limit N] [--password <pw> | --password-stdin] [--json]")
	}

	if !*shareFlag && (*ttlFlag != "" || *burnFlag || *limitFlag != 0 || *passwordFlag != "" || *passwordStdinFlag || *copyFlag) {
		return errors.New("--ttl, --burn, --limit, --password, --password-stdin, and --copy require --share")
	}
	if *passwordFlag != "" && *passwordStdinFlag {
		return errors.New("--password and --password-stdin cannot be used together")
	}

	localSource := fs.Arg(0)
	if localSource == "-" && *passwordStdinFlag {
		return errors.New("--password-stdin cannot be used when uploading file content from stdin ('-')")
	}

	sharePassword := *passwordFlag
	if *passwordStdinFlag {
		pw, err := readPasswordStdin(a.Stdin, a.Stderr)
		if err != nil {
			return err
		}
		sharePassword = pw
	}

	var shareReq CreateShareRequest
	if *shareFlag {
		var err error
		shareReq, err = buildShareRequest(*ttlFlag, *limitFlag, *burnFlag, sharePassword, a.now())
		if err != nil {
			return err
		}
	}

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

	baseCtx := a.WatchCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, stopSignals := signal.NotifyContext(baseCtx, os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	var res *UploadResult
	if localSource == "-" {
		// Streams <= 5 MiB stay in memory; larger streams spool via a 0600 temp file to maintain O(1) RAM.
		res, err = client.UploadStreamContext(ctx, filename, virtualDir, a.Stdin, nil)
		if err != nil {
			return err
		}
	} else {
		info, statErr := os.Stat(localSource)
		if statErr != nil {
			return fmt.Errorf("failed to open %s: %w", localSource, statErr)
		}
		if info.IsDir() {
			return fmt.Errorf("%s is a directory; use '0x40 sync' to upload directories", localSource)
		}
		f, openErr := os.Open(localSource)
		if openErr != nil {
			return fmt.Errorf("failed to open %s: %w", localSource, openErr)
		}
		defer f.Close()

		size := info.Size()
		var pb *progressBar
		var progressFn ProgressFunc
		if !*jsonFlag && isTerminal(a.Stderr) && size > 0 {
			pb = newProgressBar(a.Stderr, "Uploading", filename, size)
			progressFn = pb.Update
		}

		res, err = client.UploadFileWithOptionsContext(ctx, f, filename, virtualDir, size, UploadOptions{
			LocalPath:       localSource,
			ModTimeUnixNano: info.ModTime().UnixNano(),
		}, progressFn)
		if pb != nil {
			pb.Finish()
		}
		if err != nil {
			return err
		}
	}

	uploaded := res.File

	if *shareFlag {
		share, shareErr := client.CreateShareContext(ctx, uploaded.ID, shareReq)
		if shareErr != nil {
			return fmt.Errorf("file uploaded (id=%s), but failed to create share link: %w", sanitizeTerminalString(uploaded.ID), shareErr)
		}
		shareURL := fmt.Sprintf("%s/share/%s", client.BaseURL, share.Token)
		copied := false
		if *copyFlag {
			copied = a.copyShareURL(shareURL, *jsonFlag)
		}
		if *jsonFlag {
			return writeJSONOutput(a.Stdout, map[string]any{
				"file":           uploaded,
				"path":           virtualDir + filename,
				"size":           res.Size,
				"deduplicated":   res.Deduplicated,
				"resumed_chunks": res.ResumedChunks,
				"share":          share,
				"share_url":      shareURL,
				"copied":         copied,
			})
		}
		fmt.Fprintf(a.Stdout, "%s\n", sanitizeTerminalString(shareURL))
		return nil
	}

	if *jsonFlag {
		return writeJSONOutput(a.Stdout, map[string]any{
			"file":           uploaded,
			"path":           virtualDir + filename,
			"size":           res.Size,
			"deduplicated":   res.Deduplicated,
			"resumed_chunks": res.ResumedChunks,
		})
	}

	safeDisplayPath := sanitizeTerminalString(virtualDir + filename)
	safeID := sanitizeTerminalString(uploaded.ID)
	switch {
	case res.Deduplicated:
		fmt.Fprintf(a.Stdout, "Uploaded %s (%s, id=%s, deduplicated — instant match)\n", safeDisplayPath, humanBytes(res.Size), safeID)
	case res.ResumedChunks > 0:
		fmt.Fprintf(a.Stdout, "Uploaded %s (%s, id=%s, resumed %d chunk(s))\n", safeDisplayPath, humanBytes(res.Size), safeID, res.ResumedChunks)
	default:
		fmt.Fprintf(a.Stdout, "Uploaded %s (%s, id=%s)\n", safeDisplayPath, humanBytes(res.Size), safeID)
	}
	return nil
}

func (a *App) cmdGet(args []string) error {
	fs := flag.NewFlagSet("get", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	pqKeyFlag := fs.String("pq-key", "", "Post-Quantum private key (0x40_pqsec_... or key/recovery-kit file) for on-the-fly E2EE decryption")
	keyStdinFlag := fs.Bool("key-stdin", false, "Read Post-Quantum private key from stdin (avoids shell history/argv)")
	jsonFlag := a.registerJSONFlag(fs)
	if err := parseFlagsInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() < 1 || fs.NArg() > 2 {
		return errors.New("usage: 0x40 get [--pq-key <0x40_pqsec_...|file> | --key-stdin] <remote-path-or-uuid> [local-file | -] [--json]")
	}

	pqPriv, err := a.resolvePQPrivateKey("pq-key", *pqKeyFlag, *keyStdinFlag, false, false)
	if err != nil {
		return err
	}
	if pqPriv != nil {
		defer pqPriv.Zeroize()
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

	baseCtx := a.WatchCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, stopSignals := signal.NotifyContext(baseCtx, os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	item, err := client.ResolveRemoteTargetContext(ctx, target)
	if err != nil {
		return err
	}
	if item.IsDir() {
		return fmt.Errorf("cannot download directory %q directly", target)
	}

	dl, err := client.OpenDownloadStreamContext(ctx, item.ID)
	if err != nil {
		return err
	}
	defer dl.Body.Close()

	decryptOnFly := dl.IsE2EE && pqPriv != nil
	if decryptOnFly && dl.ObjectKey == "" {
		return errors.New("server returned X-0x40-E2EE: true without X-0x40-Object-Key header")
	}

	expectedSHA := strings.TrimSpace(item.SHA256)
	if expectedSHA == "" {
		expectedSHA = strings.TrimSpace(dl.SHA256)
	}

	bodyReader := &ctxReader{ctx: ctx, r: dl.Body}

	if localDest == "-" {
		if decryptOnFly {
			if _, err := DecryptV2Stream(nil, pqPriv, dl.ObjectKey, bodyReader, a.Stdout); err != nil {
				return fmt.Errorf("failed to decrypt E2EE stream to stdout: %w", err)
			}
			return nil
		}
		var dst io.Writer = a.Stdout
		var hasher = sha256.New()
		if !dl.IsE2EE && expectedSHA != "" {
			dst = io.MultiWriter(a.Stdout, hasher)
		}
		if _, err := io.Copy(dst, bodyReader); err != nil {
			return fmt.Errorf("failed to stream file to stdout: %w", err)
		}
		if !dl.IsE2EE && expectedSHA != "" {
			actualSHA := hex.EncodeToString(hasher.Sum(nil))
			if !strings.EqualFold(actualSHA, expectedSHA) {
				return fmt.Errorf("SHA-256 verification failed for %s (got %s, expected %s)", target, actualSHA, sanitizeTerminalString(expectedSHA))
			}
		}
		if dl.IsE2EE {
			fmt.Fprintf(a.Stderr, "Note: streamed raw Post-Quantum E2EE ciphertext (X-0x40-Object-Key: %s). Re-run with --pq-key or decrypt via '0x40 decrypt'.\n", sanitizeTerminalString(dl.ObjectKey))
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
	if safeName == "" || safeName == "." || safeName == ".." || safeName == "/" || validateSafePathSegment(safeName) != nil {
		if dl.IsE2EE && !decryptOnFly {
			safeName = item.ID + ".0x40enc"
		} else {
			safeName = item.ID
		}
		if validateSafePathSegment(safeName) != nil {
			return fmt.Errorf("server returned unsafe filename %q and invalid file ID %q", fallbackName, item.ID)
		}
	}

	outPath := localDest
	if outPath == "" {
		outPath = safeName
	} else if info, statErr := os.Stat(outPath); statErr == nil && info.IsDir() {
		outPath = filepath.Join(outPath, safeName)
	} else if strings.HasSuffix(outPath, "/") || strings.HasSuffix(outPath, string(os.PathSeparator)) {
		outPath = filepath.Join(outPath, safeName)
	}

	outDir := filepath.Dir(outPath)
	if outDir == "" {
		outDir = "."
	}
	if outDir != "." {
		if err := os.MkdirAll(outDir, 0o755); err != nil {
			return fmt.Errorf("failed to create output directory %s: %w", outDir, err)
		}
	}
	tmpFile, err := os.CreateTemp(outDir, ".0x40-get-*")
	if err != nil {
		return fmt.Errorf("failed to create temp file in %s: %w", outDir, err)
	}
	tmpPath := tmpFile.Name()
	cleanupTemp := func() {
		if tmpFile != nil {
			_ = tmpFile.Close()
			tmpFile = nil
		}
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
			tmpPath = ""
		}
	}
	defer cleanupTemp()

	if err := tmpFile.Chmod(0o600); err != nil {
		return fmt.Errorf("failed to secure temp file for %s: %w", outPath, err)
	}

	var pb *progressBar
	var reader io.Reader = bodyReader
	if !*jsonFlag && isTerminal(a.Stderr) && dl.ContentLength > 0 {
		label := "Downloading"
		if decryptOnFly {
			label = "Decrypting"
		}
		pb = newProgressBar(a.Stderr, label, filepath.Base(outPath), dl.ContentLength)
		reader = &progressReader{r: bodyReader, total: dl.ContentLength, notify: pb.Update}
	}

	if decryptOnFly {
		cw := &countingWriter{w: tmpFile}
		shaHex, decErr := DecryptV2Stream(nil, pqPriv, dl.ObjectKey, reader, cw)
		if pb != nil {
			if decErr == nil {
				pb.Update(dl.ContentLength, dl.ContentLength)
			}
			pb.Finish()
		}
		if decErr != nil {
			cleanupTemp()
			return fmt.Errorf("failed to decrypt %s: %w", outPath, decErr)
		}
		if err := tmpFile.Sync(); err != nil {
			cleanupTemp()
			return fmt.Errorf("failed to sync %s: %w", outPath, err)
		}
		if err := tmpFile.Close(); err != nil {
			tmpFile = nil
			cleanupTemp()
			return fmt.Errorf("failed to close %s: %w", outPath, err)
		}
		tmpFile = nil
		if err := os.Rename(tmpPath, outPath); err != nil {
			cleanupTemp()
			return fmt.Errorf("failed to finalize %s: %w", outPath, err)
		}
		tmpPath = ""

		if *jsonFlag {
			return writeJSONOutput(a.Stdout, map[string]any{
				"file_id":        item.ID,
				"path":           outPath,
				"bytes":          cw.n,
				"is_e2ee":        true,
				"decrypted":      true,
				"sha256":         shaHex,
				"object_key":     dl.ObjectKey,
				"pq_fingerprint": dl.PQFingerprint,
			})
		}
		fmt.Fprintf(a.Stdout, "Downloaded & decrypted %s (%s, sha256=%s)\n", sanitizeTerminalString(outPath), humanBytes(cw.n), shaHex)
		return nil
	}

	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(tmpFile, hasher), reader)
	if pb != nil {
		if copyErr == nil {
			pb.Update(written, dl.ContentLength)
		}
		pb.Finish()
	}
	if copyErr != nil {
		cleanupTemp()
		return fmt.Errorf("failed to write %s: %w", outPath, copyErr)
	}
	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if !dl.IsE2EE && expectedSHA != "" && !strings.EqualFold(actualSHA, expectedSHA) {
		cleanupTemp()
		return fmt.Errorf("SHA-256 verification failed for %s (got %s, expected %s)", outPath, actualSHA, sanitizeTerminalString(expectedSHA))
	}
	if err := tmpFile.Sync(); err != nil {
		cleanupTemp()
		return fmt.Errorf("failed to sync %s: %w", outPath, err)
	}
	if err := tmpFile.Close(); err != nil {
		tmpFile = nil
		cleanupTemp()
		return fmt.Errorf("failed to close %s: %w", outPath, err)
	}
	tmpFile = nil
	if err := os.Rename(tmpPath, outPath); err != nil {
		cleanupTemp()
		return fmt.Errorf("failed to finalize %s: %w", outPath, err)
	}
	tmpPath = ""

	if *jsonFlag {
		out := map[string]any{
			"file_id":   item.ID,
			"path":      outPath,
			"bytes":     written,
			"is_e2ee":   dl.IsE2EE,
			"decrypted": false,
			"sha256":    actualSHA,
		}
		if dl.ObjectKey != "" {
			out["object_key"] = dl.ObjectKey
		}
		if dl.PQFingerprint != "" {
			out["pq_fingerprint"] = dl.PQFingerprint
		}
		return writeJSONOutput(a.Stdout, out)
	}

	fmt.Fprintf(a.Stdout, "Downloaded %s (%s)\n", sanitizeTerminalString(outPath), humanBytes(written))
	if dl.IsE2EE {
		plainOut := strings.TrimSuffix(outPath, ".0x40enc")
		if plainOut == outPath {
			plainOut = outPath + ".decrypted"
		}
		if dl.PQFingerprint != "" {
			fmt.Fprintf(a.Stdout, "Note: file is Post-Quantum E2EE encrypted (fingerprint: %s). Decrypt locally with:\n", sanitizeTerminalString(dl.PQFingerprint))
		} else {
			fmt.Fprintf(a.Stdout, "Note: file is Post-Quantum E2EE encrypted. Decrypt locally with:\n")
		}
		fmt.Fprintf(a.Stdout, "  0x40 decrypt --key <0x40_pqsec_...|keyfile> --object-key %s %s %s\n",
			posixShellQuote(dl.ObjectKey), posixShellQuote(outPath), posixShellQuote(plainOut))
	}
	return nil
}

func (a *App) cmdRm(args []string) error {
	fs := flag.NewFlagSet("rm", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	folderFlag := fs.Bool("folder", false, "Delete a remote folder recursively")
	jsonFlag := a.registerJSONFlag(fs)

	if err := parseFlagsInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: 0x40 rm <remote-path-or-uuid> [--folder] [--json]")
	}

	target := strings.TrimSpace(fs.Arg(0))
	client, _, err := a.newClientFromConfig()
	if err != nil {
		return err
	}

	if *folderFlag {
		if isUUID(target) {
			id := strings.ToLower(target)
			if err := client.DeleteFile(id); err != nil {
				return err
			}
			if *jsonFlag {
				return writeJSONOutput(a.Stdout, map[string]any{
					"deleted": true,
					"target":  target,
					"id":      id,
					"folder":  true,
				})
			}
			fmt.Fprintf(a.Stdout, "Deleted folder (id=%s)\n", sanitizeTerminalString(id))
			return nil
		}
		clean, err := sanitizeVirtualPath(target)
		if err != nil {
			return err
		}
		if err := client.DeleteFolder(clean); err != nil {
			return err
		}
		if *jsonFlag {
			return writeJSONOutput(a.Stdout, map[string]any{
				"deleted": true,
				"target":  clean,
				"folder":  true,
			})
		}
		fmt.Fprintf(a.Stdout, "Deleted folder %s\n", sanitizeTerminalString(clean))
		return nil
	}

	item, err := client.ResolveRemoteTarget(target)
	if err != nil {
		return err
	}
	if item.IsDir() {
		return fmt.Errorf("%s is a directory; pass --folder to delete it", sanitizeTerminalString(target))
	}

	if err := client.DeleteFile(item.ID); err != nil {
		return err
	}
	if *jsonFlag {
		return writeJSONOutput(a.Stdout, map[string]any{
			"deleted": true,
			"target":  target,
			"id":      item.ID,
			"folder":  false,
		})
	}
	fmt.Fprintf(a.Stdout, "Deleted %s (id=%s)\n", sanitizeTerminalString(target), sanitizeTerminalString(item.ID))
	return nil
}

func (a *App) cmdShare(args []string) error {
	fs := flag.NewFlagSet("share", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	ttlFlag := fs.String("ttl", "", "Share link TTL (e.g. 30m, 1h, 24h, 7d)")
	limitFlag := fs.Int("limit", 0, "Maximum download count")
	burnFlag := fs.Bool("burn", false, "Burn share link after first download")
	passwordFlag := fs.String("password", "", "Protect share link with a password")
	passwordStdinFlag := fs.Bool("password-stdin", false, "Read share link password from stdin")
	copyFlag := fs.Bool("copy", false, "Copy share URL to system clipboard")
	jsonFlag := a.registerJSONFlag(fs)

	if err := parseFlagsInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: 0x40 share <remote-path-or-uuid> [--ttl 24h] [--limit N] [--burn] [--password <pw> | --password-stdin] [--copy] [--json]")
	}
	if *passwordFlag != "" && *passwordStdinFlag {
		return errors.New("--password and --password-stdin cannot be used together")
	}

	sharePassword := *passwordFlag
	if *passwordStdinFlag {
		pw, err := readPasswordStdin(a.Stdin, a.Stderr)
		if err != nil {
			return err
		}
		sharePassword = pw
	}

	shareReq, err := buildShareRequest(*ttlFlag, *limitFlag, *burnFlag, sharePassword, a.now())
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

	shareURL := fmt.Sprintf("%s/share/%s", client.BaseURL, share.Token)
	copied := false
	if *copyFlag {
		copied = a.copyShareURL(shareURL, *jsonFlag)
	}

	if *jsonFlag {
		return writeJSONOutput(a.Stdout, map[string]any{
			"url":    shareURL,
			"share":  share,
			"copied": copied,
		})
	}

	fmt.Fprintf(a.Stdout, "%s\n", sanitizeTerminalString(shareURL))
	return nil
}

func (a *App) cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	outFlag := fs.String("out", "", "Write full Recovery Kit (including private key) to file with 0600 permissions")
	forceFlag := fs.Bool("force", false, "Overwrite an existing Recovery Kit file when used with --out")
	jsonFlag := a.registerJSONFlag(fs)

	if err := parseFlagsInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %s\nusage: 0x40 keygen [--out <file>] [--force] [--json]", strings.Join(fs.Args(), " "))
	}

	outPath := strings.TrimSpace(*outFlag)
	if outPath != "" {
		if st, err := os.Lstat(outPath); err == nil {
			if st.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing to overwrite symlink %s", outPath)
			}
			if st.IsDir() {
				return fmt.Errorf("refusing to overwrite directory %s", outPath)
			}
			if !*forceFlag {
				return fmt.Errorf("output file %s already exists; refusing to overwrite existing Recovery Kit (pass --force to overwrite)", outPath)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("failed to stat output file %s: %w", outPath, err)
		}
	}

	pub, priv, err := GenerateHybridKeypair()
	if err != nil {
		return err
	}
	defer priv.Zeroize()

	pubStr := pub.Encode()
	privStr := priv.Encode()
	fp := pub.Fingerprint()
	generatedAt := a.now().UTC().Format(time.RFC3339)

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

		if err := writeSecretFileAtomic(outPath, []byte(kit), *forceFlag); err != nil {
			return err
		}

		if *jsonFlag {
			return writeJSONOutput(a.Stdout, map[string]any{
				"algorithm":   "X25519 + ML-KEM-768 (FIPS 203)",
				"generated":   generatedAt,
				"fingerprint": fp,
				"public_key":  pubStr,
				"out_file":    outPath,
			})
		}

		fmt.Fprintf(a.Stdout, "Algorithm:    X25519 + ML-KEM-768 (FIPS 203)\n")
		fmt.Fprintf(a.Stdout, "Fingerprint:  %s\n", fp)
		fmt.Fprintf(a.Stdout, "Public Key:   %s\n", pubStr)
		fmt.Fprintf(a.Stdout, "Recovery kit saved to %s (mode 0600)\n", sanitizeTerminalString(outPath))
		return nil
	}

	if *jsonFlag {
		return writeJSONOutput(a.Stdout, map[string]any{
			"algorithm":   "X25519 + ML-KEM-768 (FIPS 203)",
			"generated":   generatedAt,
			"fingerprint": fp,
			"public_key":  pubStr,
			"private_key": privStr,
		})
	}

	fmt.Fprintf(a.Stdout, "Algorithm:    X25519 + ML-KEM-768 (FIPS 203)\n")
	fmt.Fprintf(a.Stdout, "Fingerprint:  %s\n", fp)
	fmt.Fprintf(a.Stdout, "Public Key:   %s\n", pubStr)
	fmt.Fprintf(a.Stdout, "Private Key:  %s\n", privStr)
	return nil
}

func writeSecretFileAtomic(targetPath string, content []byte, force bool) error {
	if st, err := os.Lstat(targetPath); err == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite symlink %s", targetPath)
		}
		if st.IsDir() {
			return fmt.Errorf("refusing to overwrite directory %s", targetPath)
		}
		if !force {
			return fmt.Errorf("output file %s already exists; refusing to overwrite existing Recovery Kit (pass --force to overwrite)", targetPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("failed to stat key file %s: %w", targetPath, err)
	}

	dir := filepath.Dir(targetPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("failed to create directory %s: %w", dir, err)
		}
	}

	if !force {
		f, err := os.OpenFile(targetPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				return fmt.Errorf("output file %s already exists; refusing to overwrite existing Recovery Kit (pass --force to overwrite)", targetPath)
			}
			return fmt.Errorf("failed to create key file %s: %w", targetPath, err)
		}
		cleanupExclusive := func() {
			_ = f.Close()
			_ = os.Remove(targetPath)
		}
		if err := f.Chmod(0o600); err != nil {
			cleanupExclusive()
			return fmt.Errorf("failed to set 0600 permissions on key file: %w", err)
		}
		if _, err := f.Write(content); err != nil {
			cleanupExclusive()
			return fmt.Errorf("failed to write key file: %w", err)
		}
		if err := f.Sync(); err != nil {
			cleanupExclusive()
			return fmt.Errorf("failed to sync key file: %w", err)
		}
		if err := f.Close(); err != nil {
			_ = os.Remove(targetPath)
			return fmt.Errorf("failed to close key file: %w", err)
		}
		return nil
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

type ctxWriter struct {
	ctx context.Context
	w   io.Writer
}

func (c *ctxWriter) Write(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.w.Write(p)
}

func (a *App) cmdDecrypt(args []string) error {
	const decryptUsage = "usage: 0x40 decrypt (--key <0x40_pqsec_...|file> | --key-stdin | --zk-key <b64url|@file> | --zk-key-stdin) --object-key <key> <input> <output> [--json]"
	fs := flag.NewFlagSet("decrypt", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	keyFlag := fs.String("key", "", "Post-Quantum private key (0x40_pqsec_..., @/path/to/file, or key/recovery-kit file path; fallback: OX40_PQ_KEY)")
	keyStdinFlag := fs.Bool("key-stdin", false, "Read Post-Quantum private key from stdin")
	zkKeyFlag := fs.String("zk-key", "", "Zero-Knowledge symmetric share key (base64url from URL #key= fragment or @/path/to/file; fallback: OX40_ZK_KEY)")
	zkKeyStdinFlag := fs.Bool("zk-key-stdin", false, "Read Zero-Knowledge symmetric share key from stdin")
	objectKeyFlag := fs.String("object-key", "", "Storage object key (from X-0x40-Object-Key header or manifest)")
	jsonFlag := a.registerJSONFlag(fs)

	if err := parseFlagsInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		return errors.New(decryptUsage)
	}
	objectKey := strings.TrimSpace(*objectKeyFlag)
	if objectKey == "" {
		return errors.New("--object-key is required\n" + decryptUsage)
	}

	inputPath := fs.Arg(0)
	outputPath := fs.Arg(1)

	hasPQExplicit := strings.TrimSpace(*keyFlag) != "" || *keyStdinFlag
	hasZKExplicit := strings.TrimSpace(*zkKeyFlag) != "" || *zkKeyStdinFlag
	if hasPQExplicit && hasZKExplicit {
		return errors.New("--key/--key-stdin and --zk-key/--zk-key-stdin cannot be used together")
	}

	var (
		priv  *HybridPrivateKey
		zkKey []byte
		err   error
	)
	useZK := hasZKExplicit || (!hasPQExplicit && strings.TrimSpace(a.getenv(EnvPQKey)) == "" && strings.TrimSpace(a.getenv(EnvZKKey)) != "")
	if useZK {
		zkKey, err = a.resolveZKSymmetricKey(*zkKeyFlag, *zkKeyStdinFlag, inputPath == "-")
		if err != nil {
			return err
		}
		defer clear(zkKey)
	} else {
		priv, err = a.resolvePQPrivateKey("key", *keyFlag, *keyStdinFlag, inputPath == "-", true)
		if err != nil {
			if !hasPQExplicit && strings.TrimSpace(a.getenv(EnvPQKey)) == "" {
				return fmt.Errorf("--key, --key-stdin, --zk-key, --zk-key-stdin, %s, or %s is required\n%s", EnvPQKey, EnvZKKey, decryptUsage)
			}
			return err
		}
		defer priv.Zeroize()
	}

	decryptStream := func(src io.Reader, dst io.Writer) (string, error) {
		if len(zkKey) > 0 {
			return DecryptV2Stream(map[uint32][]byte{0: zkKey}, nil, objectKey, src, dst)
		}
		return DecryptV2Stream(nil, priv, objectKey, src, dst)
	}

	if inputPath != "-" && outputPath != "-" {
		absIn, errIn := filepath.Abs(inputPath)
		absOut, errOut := filepath.Abs(outputPath)
		if errIn == nil && errOut == nil && absIn == absOut {
			return errors.New("input and output paths must be different")
		}
	}

	baseCtx := a.WatchCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, stopSignals := signal.NotifyContext(baseCtx, os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	if err := ctx.Err(); err != nil {
		return fmt.Errorf("decryption interrupted: %w", err)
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
	ctxSrc := &ctxReader{ctx: ctx, r: src}

	if outputPath == "-" {
		if _, err := decryptStream(ctxSrc, &ctxWriter{ctx: ctx, w: a.Stdout}); err != nil {
			if ctx.Err() != nil {
				return fmt.Errorf("decryption interrupted: %w", ctx.Err())
			}
			return fmt.Errorf("decryption failed: %w", err)
		}
		return nil
	}

	outDir := filepath.Dir(outputPath)
	if outDir != "" && outDir != "." {
		if err := os.MkdirAll(outDir, 0o700); err != nil {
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
	defer cleanup()

	if err := tmpFile.Chmod(0o600); err != nil {
		return fmt.Errorf("failed to secure temp output file: %w", err)
	}

	cw := &countingWriter{w: &ctxWriter{ctx: ctx, w: tmpFile}}
	shaHex, decErr := decryptStream(ctxSrc, cw)
	if decErr != nil {
		cleanup()
		if ctx.Err() != nil {
			return fmt.Errorf("decryption interrupted: %w", ctx.Err())
		}
		return fmt.Errorf("decryption failed: %w", decErr)
	}
	if err := ctx.Err(); err != nil {
		cleanup()
		return fmt.Errorf("decryption interrupted: %w", err)
	}

	if err := tmpFile.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("failed to sync output file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		tmpFile = nil
		cleanup()
		return fmt.Errorf("failed to close output file: %w", err)
	}
	tmpFile = nil
	if err := os.Rename(tmpPath, outputPath); err != nil {
		cleanup()
		return fmt.Errorf("failed to finalize output file %s: %w", outputPath, err)
	}
	tmpPath = ""

	if *jsonFlag {
		return writeJSONOutput(a.Stdout, map[string]any{
			"output":     outputPath,
			"bytes":      cw.n,
			"sha256":     shaHex,
			"object_key": objectKey,
		})
	}

	fmt.Fprintf(a.Stdout, "Decrypted %s (%s, sha256=%s)\n", sanitizeTerminalString(outputPath), humanBytes(cw.n), shaHex)
	return nil
}

func (a *App) cmdVersions(args []string) error {
	fs := flag.NewFlagSet("versions", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	jsonFlag := a.registerJSONFlag(fs)
	if err := parseFlagsInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: 0x40 versions <remote-path-or-uuid> [--json]")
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

	versions := append([]FileVersion(nil), resp.Versions...)
	sort.Slice(versions, func(i, j int) bool {
		if versions[i].VersionNumber != versions[j].VersionNumber {
			return versions[i].VersionNumber > versions[j].VersionNumber
		}
		return versions[i].CreatedAt.After(versions[j].CreatedAt)
	})

	if *jsonFlag {
		if versions == nil {
			versions = []FileVersion{}
		}
		return writeJSONOutput(a.Stdout, FileVersionsResponse{
			FileID:   resp.FileID,
			Current:  resp.Current,
			Versions: versions,
		})
	}

	if len(versions) == 0 {
		fmt.Fprintln(a.Stdout, "(no historical versions)")
		return nil
	}

	tw := tabwriter.NewWriter(a.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tVERSION\tSIZE\tSHA-256\tCREATED")
	for _, v := range versions {
		createdStr := "-"
		if !v.CreatedAt.IsZero() {
			createdStr = v.CreatedAt.UTC().Format("2006-01-02 15:04")
		}
		shaStr := sanitizeTerminalString(v.SHA256)
		if shaStr == "" {
			shaStr = "-"
		}
		fmt.Fprintf(tw, "%s\tv%d\t%s\t%s\t%s\n", sanitizeTerminalString(v.ID), v.VersionNumber, humanBytes(v.Size), shaStr, createdStr)
	}
	return tw.Flush()
}

func (a *App) cmdRestore(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	jsonFlag := a.registerJSONFlag(fs)
	if err := parseFlagsInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		return errors.New("usage: 0x40 restore <remote-path-or-uuid> <version-id> [--json]")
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

	if *jsonFlag {
		return writeJSONOutput(a.Stdout, map[string]any{
			"restored":   true,
			"version_id": versionID,
			"file":       restored,
		})
	}

	displayPath := target
	if restored.OriginalName != "" {
		displayPath = restored.FullPath()
	}
	fmt.Fprintf(a.Stdout, "Restored %s from version %s (id=%s, size=%s, sha256=%s)\n",
		sanitizeTerminalString(displayPath), sanitizeTerminalString(versionID), sanitizeTerminalString(restored.ID), humanBytes(restored.Size), sanitizeTerminalString(restored.SHA256))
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
		filename: sanitizeTerminalString(filename),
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
