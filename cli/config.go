package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	EnvURL             = "OX40_URL"
	EnvToken           = "OX40_TOKEN"
	EnvPQKey           = "OX40_PQ_KEY"
	EnvZKKey           = "OX40_ZK_KEY"
	maxConfigFileBytes = int64(1 << 20) // 1 MiB safety cap for config.json reads
)

// insecureHTTPWarnWriter controls where NormalizeServerURL and LoadConfig print warnings (overridable in tests).
var insecureHTTPWarnWriter io.Writer = os.Stderr

// Config holds the persisted CLI authentication settings.
type Config struct {
	URL   string `json:"url"`
	Token string `json:"token"`
}

// DefaultConfigPath returns $XDG_CONFIG_HOME/0x40/config.json, falling back to
// ~/.config/0x40/config.json when XDG_CONFIG_HOME is unset.
func DefaultConfigPath(getenv func(string) string) (string, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if xdg := strings.TrimSpace(getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "0x40", "config.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("failed to resolve home directory: %w", err)
	}
	return filepath.Join(home, ".config", "0x40", "config.json"), nil
}

func isLoopbackHost(hostname string) bool {
	h := strings.TrimSpace(hostname)
	if h == "" {
		return false
	}
	lower := strings.ToLower(h)
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return true
	}
	addr, err := netip.ParseAddr(h)
	return err == nil && addr.IsLoopback()
}

func isInsecureHTTPURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Scheme, "http") && !isLoopbackHost(u.Hostname())
}

func warnInsecureHTTP(w io.Writer, serverURL string) {
	if w == nil || !isInsecureHTTPURL(serverURL) {
		return
	}
	fmt.Fprintf(w, "Warning: using plaintext HTTP for non-loopback server %s — your Personal Access Token will be sent unencrypted. Prefer https://.\n", sanitizeTerminalString(serverURL))
}

func warnInsecureS3HTTP(w io.Writer, endpointURL string) {
	if w == nil || !isInsecureHTTPURL(endpointURL) {
		return
	}
	fmt.Fprintf(w, "Warning: using plaintext HTTP for non-loopback S3 endpoint %s — S3 SigV4 requests and object traffic will traverse plaintext HTTP without TLS. Prefer https://.\n", sanitizeTerminalString(endpointURL))
}

func normalizeServerURL(raw string, warnOut io.Writer) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("server URL is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid server URL %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("server URL must start with http:// or https:// (got %q)", raw)
	}
	if u.User != nil {
		return "", fmt.Errorf("server URL must not contain userinfo: %q", raw)
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", fmt.Errorf("server URL is missing host: %q", raw)
	}
	if u.RawQuery != "" || u.ForceQuery {
		return "", fmt.Errorf("server URL must not contain query parameters: %q", raw)
	}
	if u.Fragment != "" || strings.Contains(trimmed, "#") {
		return "", fmt.Errorf("server URL must not contain a fragment: %q", raw)
	}
	u.Scheme = scheme
	norm := strings.TrimRight(u.String(), "/")
	if warnOut != nil && scheme == "http" && !isLoopbackHost(u.Hostname()) {
		warnInsecureHTTP(warnOut, norm)
	}
	return norm, nil
}

// NormalizeServerURL trims whitespace and trailing slashes, validates http/https scheme,
// rejects userinfo/query/fragment, and warns on stderr for plaintext HTTP to non-loopback hosts.
func NormalizeServerURL(raw string) (string, error) {
	return normalizeServerURL(raw, insecureHTTPWarnWriter)
}

// LoadConfig reads the config file (if present) and applies OX40_URL / OX40_TOKEN
// environment variable overrides with higher precedence.
func LoadConfig(path string, getenv func(string) string) (Config, error) {
	return LoadConfigWithWarn(path, getenv, insecureHTTPWarnWriter)
}

// LoadConfigWithWarn reads the config file (bounded to 1 MiB, warning if permissions
// expose group/other bits on Unix) and applies OX40_URL / OX40_TOKEN overrides.
func LoadConfigWithWarn(path string, getenv func(string) string, warnOut io.Writer) (Config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}

	var cfg Config
	if path != "" {
		f, err := os.Open(path)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return Config{}, fmt.Errorf("failed to read config %s: %w", path, err)
			}
		} else {
			info, stErr := f.Stat()
			if stErr != nil {
				_ = f.Close()
				return Config{}, fmt.Errorf("failed to stat config %s: %w", path, stErr)
			}
			if info.IsDir() {
				_ = f.Close()
				return Config{}, fmt.Errorf("config path %s is a directory", path)
			}
			if runtime.GOOS != "windows" && warnOut != nil && info.Mode().Perm()&0o077 != 0 {
				fmt.Fprintf(warnOut, "Warning: config file %s has overly permissive permissions (%04o); recommend chmod 600\n", sanitizeTerminalString(path), info.Mode().Perm())
			}
			data, readErr := io.ReadAll(io.LimitReader(f, maxConfigFileBytes+1))
			_ = f.Close()
			if readErr != nil {
				return Config{}, fmt.Errorf("failed to read config %s: %w", path, readErr)
			}
			if int64(len(data)) > maxConfigFileBytes {
				return Config{}, fmt.Errorf("config file %s exceeds safety limit of %d bytes", path, maxConfigFileBytes)
			}
			if len(strings.TrimSpace(string(data))) > 0 {
				if err := json.Unmarshal(data, &cfg); err != nil {
					return Config{}, fmt.Errorf("failed to parse config %s: %w", path, err)
				}
			}
		}
	}

	if envURL := strings.TrimSpace(getenv(EnvURL)); envURL != "" {
		cfg.URL = envURL
	}
	if envToken := strings.TrimSpace(getenv(EnvToken)); envToken != "" {
		cfg.Token = envToken
	}

	cfg.URL = strings.TrimRight(strings.TrimSpace(cfg.URL), "/")
	cfg.Token = strings.TrimSpace(cfg.Token)
	return cfg, nil
}

// SaveConfig atomically writes cfg to path with 0700 directory and 0600 file permissions.
func SaveConfig(path string, cfg Config) error {
	normURL, err := normalizeServerURL(cfg.URL, nil)
	if err != nil {
		return err
	}
	token := strings.TrimSpace(cfg.Token)
	if token == "" {
		return errors.New("token cannot be empty")
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("failed to create config directory %s: %w", dir, err)
	}
	_ = os.Chmod(dir, 0o700)

	payload, err := json.MarshalIndent(Config{
		URL:   normURL,
		Token: token,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to encode config: %w", err)
	}
	payload = append(payload, '\n')

	tmp, err := os.CreateTemp(dir, ".config-*.tmp")
	if err != nil {
		return fmt.Errorf("failed to create temp config file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = os.Remove(tmpPath)
	}

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("failed to set permissions on temp config file: %w", err)
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("failed to write config file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("failed to sync config file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("failed to close temp config file: %w", err)
	}

	if err := os.Rename(tmpPath, path); err != nil {
		cleanup()
		return fmt.Errorf("failed to save config file %s: %w", path, err)
	}
	_ = os.Chmod(path, 0o600)
	return nil
}
