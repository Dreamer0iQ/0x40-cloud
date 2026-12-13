package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"time"
)

// Version is injected at build time via:
// go build -ldflags "-X main.Version=v2.2.0" .
var Version = "dev"

// App encapsulates CLI dependencies for clean execution and race-free testing.
type App struct {
	Stdin          io.Reader
	Stdout         io.Writer
	Stderr         io.Writer
	Getenv         func(string) string
	ConfigPath     string
	HTTPClient     *http.Client
	Now            func() time.Time
	ChunkThreshold int64
	ChunkSize      int64
	RetryBaseDelay time.Duration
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

func (a *App) newClientFromConfig() (*Client, Config, error) {
	cfgPath, err := a.configPath()
	if err != nil {
		return nil, Config{}, err
	}
	cfg, err := LoadConfig(cfgPath, a.getenv)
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
	if a.ChunkThreshold > 0 {
		client.ChunkThreshold = a.ChunkThreshold
	}
	if a.ChunkSize > 0 {
		client.ChunkSize = a.ChunkSize
	}
	if a.RetryBaseDelay > 0 {
		client.RetryBaseDelay = a.RetryBaseDelay
	}
	return client, cfg, nil
}

// Run dispatches a CLI invocation and returns any error encountered.
func (a *App) Run(args []string) error {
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
	case "version", "-v", "--version":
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
	fmt.Fprintf(a.Stdout, `0x40 Cloud CLI (%s) — zero-dependency client for self-hosted 0x40 Cloud

Usage:
  0x40 <command> [arguments] [flags]

Commands:
  login    [--url <url>] [--token <0x40_pat_...>]
           Validate and save server URL and Personal Access Token

  whoami   Show authenticated user, server URL, storage quota, and backend

  ls       [remote-path]
           List files and folders at remote-path (default: "/")

  mkdir    <remote-path>
           Create a remote folder (supports nested paths like /a/b/c)

  put      <local-file | -> [remote-path] [flags]
           Upload a local file or stdin stream ("-"). Files > 5 MiB use chunked resumable upload.
           Flags:
             --name <filename>   Override remote filename (useful with stdin)
             --share             Create a public share link and print its URL to stdout
             --ttl <duration>    Share expiration (e.g. 30m, 1h, 24h, 7d)
             --burn              Burn share link after first download
             --limit <N>         Maximum download count for share link
             --password <pw>     Protect share link with a password

  get      <remote-path-or-uuid> [local-file | -]
           Download a file to local-file, current directory, or stdout ("-")

  rm       <remote-path-or-uuid> [--folder]
           Delete a file (or folder when --folder is specified)

  share    <remote-path-or-uuid> [--ttl 24h] [--limit N] [--burn] [--password <pw>]
           Create a public share link and print its full URL

  sync     <local-dir> <remote-dir> [--delete] [--dry-run]
           Recursively sync local-dir to remote-dir using SHA-256 comparison

  version  Print CLI version
  help     Show this help message

Environment Variables (override config file):
  OX40_URL          Server base URL (e.g. https://cloud.example.com)
  OX40_TOKEN        Personal Access Token (0x40_pat_...)
  XDG_CONFIG_HOME   Config directory override (default: ~/.config)

Examples:
  0x40 login --url https://cloud.example.com --token 0x40_pat_...
  pg_dump mydb | 0x40 put - /backups/db.sql --share --ttl 1h --burn
  0x40 sync ./photos /photos --delete
`, Version)
}

func main() {
	app := newDefaultApp()
	if err := app.Run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}
