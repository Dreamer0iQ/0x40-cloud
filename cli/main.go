package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Version is injected at build time via:
// go build -ldflags "-X main.Version=2.13.1" .
var Version = "2.13.1"

// App encapsulates CLI dependencies for clean execution and race-free testing.
type App struct {
	Stdin            io.Reader
	Stdout           io.Writer
	Stderr           io.Writer
	Getenv           func(string) string
	ConfigPath       string
	UploadsStatePath string
	StatCachePath    string
	HTTPClient       *http.Client
	Now              func() time.Time
	Sleep            func(time.Duration)
	WatchCtx         context.Context
	ClipboardFunc    func(string) (string, error)
	ChunkThreshold   int64
	ChunkSize        int64
	RetryBaseDelay   time.Duration

	jsonOutput bool
}

func newDefaultApp() *App {
	return &App{
		Stdin:  os.Stdin,
		Stdout: os.Stdout,
		Stderr: os.Stderr,
		Getenv: os.Getenv,
		Now:    time.Now,
	}
}

func (a *App) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *App) getenv(key string) string {
	if a.Getenv != nil {
		return a.Getenv(key)
	}
	return os.Getenv(key)
}

func (a *App) configPath() (string, error) {
	if a.ConfigPath != "" {
		return a.ConfigPath, nil
	}
	return DefaultConfigPath(a.getenv)
}

func (a *App) uploadsStatePath() string {
	if strings.TrimSpace(a.UploadsStatePath) != "" {
		return a.UploadsStatePath
	}
	cfgPath, err := a.configPath()
	if err != nil || cfgPath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(cfgPath), "uploads.json")
}

func (a *App) statCachePath() string {
	if strings.TrimSpace(a.StatCachePath) != "" {
		return a.StatCachePath
	}
	cfgPath, err := a.configPath()
	if err != nil || cfgPath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(cfgPath), "statcache.json")
}

func (a *App) registerJSONFlag(fs *flag.FlagSet) *bool {
	return fs.Bool("json", a.jsonOutput, "Output structured JSON")
}

func writeJSONOutput(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func writeCompactJSONOutput(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

func (a *App) newClientFromConfig() (*Client, Config, error) {
	cfgPath, err := a.configPath()
	if err != nil {
		return nil, Config{}, err
	}
	cfg, err := LoadConfigWithWarn(cfgPath, a.getenv, a.Stderr)
	if err != nil {
		return nil, Config{}, err
	}
	if cfg.URL == "" || cfg.Token == "" {
		return nil, cfg, errors.New("not authenticated: run '0x40 login' or set OX40_URL and OX40_TOKEN")
	}

	client, err := NewClient(cfg.URL, cfg.Token, a.HTTPClient)
	if err != nil {
		return nil, cfg, err
	}
	warnInsecureHTTP(a.Stderr, client.BaseURL)
	if a.ChunkThreshold > 0 {
		client.ChunkThreshold = a.ChunkThreshold
	}
	if a.ChunkSize > 0 {
		client.ChunkSize = a.ChunkSize
	}
	if a.RetryBaseDelay > 0 {
		client.RetryBaseDelay = a.RetryBaseDelay
	}
	if a.Now != nil {
		client.Now = a.Now
	}
	if a.Sleep != nil {
		client.Sleep = a.Sleep
	}
	client.UploadsStatePath = a.uploadsStatePath()
	client.StatCachePath = a.statCachePath()
	return client, cfg, nil
}

// Run dispatches a CLI invocation and returns any error encountered.
func (a *App) Run(args []string) error {
	a.jsonOutput = false

	// Parse global flags that may appear before the subcommand (e.g. `0x40 --json ls /`).
	for len(args) > 0 {
		switch args[0] {
		case "--json", "-json":
			a.jsonOutput = true
			args = args[1:]
		case "--json=true", "-json=true":
			a.jsonOutput = true
			args = args[1:]
		case "--json=false", "-json=false":
			a.jsonOutput = false
			args = args[1:]
		default:
			goto dispatch
		}
	}

dispatch:
	if len(args) == 0 {
		a.printHelp()
		return nil
	}

	switch args[0] {
	case "login":
		return a.cmdLogin(args[1:])
	case "whoami":
		return a.cmdWhoami(args[1:])
	case "ls":
		return a.cmdLs(args[1:])
	case "mkdir":
		return a.cmdMkdir(args[1:])
	case "put":
		return a.cmdPut(args[1:])
	case "get":
		return a.cmdGet(args[1:])
	case "rm":
		return a.cmdRm(args[1:])
	case "share":
		return a.cmdShare(args[1:])
	case "sync":
		return a.cmdSync(args[1:])
	case "bisync":
		return a.cmdBisync(args[1:])
	case "versions":
		return a.cmdVersions(args[1:])
	case "restore":
		return a.cmdRestore(args[1:])
	case "keygen":
		return a.cmdKeygen(args[1:])
	case "decrypt":
		return a.cmdDecrypt(args[1:])
	case "rescue":
		return a.cmdRescue(args[1:])
	case "completion":
		return a.cmdCompletion(args[1:])
	case "version", "-v", "--version":
		fs := flag.NewFlagSet("version", flag.ContinueOnError)
		fs.SetOutput(a.Stderr)
		jsonFlag := a.registerJSONFlag(fs)
		if err := parseFlagsInterspersed(fs, args[1:]); err != nil {
			return err
		}
		if *jsonFlag {
			return writeJSONOutput(a.Stdout, map[string]string{
				"version": Version,
				"os":      runtime.GOOS,
				"arch":    runtime.GOARCH,
			})
		}
		fmt.Fprintf(a.Stdout, "0x40 %s (%s/%s)\n", Version, runtime.GOOS, runtime.GOARCH)
		return nil
	case "help", "-h", "--help":
		a.printHelp()
		return nil
	default:
		return fmt.Errorf("unknown command %q (run '0x40 help' for usage)", args[0])
	}
}

func (a *App) printHelp() {
	fmt.Fprintf(a.Stdout, `0x40 Cloud CLI (%s) — client, two-way sync & offline PQ/S3 rescue tool for 0x40 Cloud

Usage:
  0x40 [--json] <command> [arguments] [flags]

Global Flags:
  --json   Output clean structured JSON on stdout (accepted before or after subcommand)

Commands:
  login      [--url <url>] [--token <0x40_pat_...> | --token-stdin]
             Validate and save server URL and Personal Access Token (falls back to OX40_URL / OX40_TOKEN)

  whoami     Show authenticated user, server URL, storage quota, and backend

  ls         [remote-path]
             List files and folders at remote-path (default: "/")

  mkdir      <remote-path>
             Create a remote folder (supports nested paths like /a/b/c)

  put        <local-file | -> [remote-path] [flags]
             Upload a local file or stdin stream ("-") with pre-upload SHA-256
             deduplication and persistent chunked resume (> 5 MiB).
             Stdin streams <= 5 MiB stay in memory; streams > 5 MiB spool via a
             0600 temp file to maintain O(1) RAM.
             Flags:
               --name <filename>   Override remote filename (useful with stdin)
               --share             Create a public share link and print its URL to stdout
               --copy              Copy share URL to system clipboard (requires --share)
               --ttl <duration>    Share expiration (e.g. 30m, 1h, 24h, 7d)
               --burn              Burn share link after first download
               --limit <N>         Maximum download count for share link
               --password <pw>     Protect share link with a password
               --password-stdin    Read share link password from stdin (avoids shell history/argv)

  get        [--pq-key <0x40_pqsec_...|file> | --key-stdin] <remote-path-or-uuid> [local-file | -]
             Download a file to local-file, current directory, or stdout ("-").
             When --pq-key, --key-stdin, or OX40_PQ_KEY is supplied for a Post-Quantum E2EE file,
             decrypts (and Zstd-decompresses) on-the-fly.

  rm         <remote-path-or-uuid> [--folder]
             Delete a file (or folder when --folder is specified)

  share      <remote-path-or-uuid> [--ttl 24h] [--limit N] [--burn] [--password <pw> | --password-stdin] [--copy]
             Create a public share link, print its URL, and optionally copy to clipboard

  sync       <local-dir> <remote-dir> [--delete] [--dry-run]
             One-way recursive sync local-dir -> remote-dir with .0x40ignore & local stat-cache

  bisync     <local-dir> <remote-dir> [--watch] [--interval 5s] [--dry-run] [--conflict keep-both|local|remote] [--reset-state]
             Two-way SHA-256 sync with .0x40ignore, local stat-cache, conflict handling, lockfile, and watch mode

  versions   <remote-path-or-uuid>
             List historical CoW versions of a file

  restore    <remote-path-or-uuid> <version-id>
             Restore a historical CoW file version as the current version

  completion <bash|zsh|fish>
             Print shell autocompletion script covering all commands and flags

Offline Post-Quantum Cryptography & Disaster Recovery (no server or DB required):
  keygen     [--out <file>] [--force]
             Generate a hybrid X25519 + ML-KEM-768 keypair locally (writes 0600 Recovery Kit with --out; refuses overwrite unless --force)

  decrypt    (--key <0x40_pqsec_...|file> | --key-stdin | --zk-key <b64url|@file> | --zk-key-stdin) --object-key <key> <input> <output>
             Decrypt (and auto-decompress Zstd) a PQ E2EE (.0x40enc) or Zero-Knowledge (#key=, .0x40) file locally (also reads OX40_PQ_KEY / OX40_ZK_KEY)

  rescue     (--source <dir> | --s3 [s3-flags]) (--key <0x40_pqsec_...|file> | --key-stdin) [--out <dir>] [--verify-only] [--user <name>] [--versions]
             Offline disaster recovery from local storage dump OR directly from S3 (AWS S3, R2, MinIO, B2, Yandex):
               --s3                      Rescue directly from an S3-compatible bucket
               --s3-bucket <name>        S3 bucket (fallback: S3_BUCKET)
               --s3-endpoint <url>       Custom S3 endpoint (fallback: S3_ENDPOINT)
               --s3-region <region>      S3 region (fallback: S3_REGION, AWS_REGION, default: us-east-1)
               --s3-access-key <key>     S3 access key (fallback: S3_ACCESS_KEY, AWS_ACCESS_KEY_ID)
               --s3-secret-key <secret>  S3 secret key (fallback: S3_SECRET_KEY, AWS_SECRET_ACCESS_KEY)
               --s3-prefix <prefix>      S3 key prefix (fallback: S3_PREFIX)
               --s3-path-style           Use path-style addressing (fallback: S3_USE_PATH_STYLE)

  version    Print CLI version
  help       Show this help message

Environment Variables (override config file):
  OX40_URL          Server base URL (e.g. https://cloud.example.com)
  OX40_TOKEN        Personal Access Token (0x40_pat_...)
  OX40_PQ_KEY       Post-Quantum private key or Recovery Kit file path (fallback for get/decrypt/rescue)
  OX40_ZK_KEY       Zero-Knowledge symmetric share key (#key= fragment, fallback for decrypt)
  XDG_CONFIG_HOME   Config directory override (default: ~/.config)
  S3_BUCKET, S3_ENDPOINT, S3_REGION (AWS_REGION), S3_ACCESS_KEY (AWS_ACCESS_KEY_ID),
  S3_SECRET_KEY (AWS_SECRET_ACCESS_KEY), S3_PREFIX, S3_USE_PATH_STYLE

Examples:
  0x40 login --url https://cloud.example.com --token-stdin < ./pat.txt
  pg_dump mydb | 0x40 put - /backups/db.sql --share --copy --ttl 1h --burn
  0x40 --json ls /backups
  0x40 sync ./photos /photos --delete
  0x40 bisync ./notes /notes --watch --interval 5s --conflict keep-both
  0x40 get --pq-key ./0x40-recovery-kit.txt /dropbox/secret.pdf ./secret.pdf
  0x40 rescue --s3 --s3-bucket my-cloud --s3-endpoint https://s3.example.com --s3-path-style --key ./0x40-recovery-kit.txt --out ./restored
  source <(0x40 completion bash)
`, Version)
}

func main() {
	app := newDefaultApp()
	if err := app.Run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}
