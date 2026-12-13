package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

const (
	EnvURL   = "OX40_URL"
	EnvToken = "OX40_TOKEN"
)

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

// NormalizeServerURL trims whitespace and trailing slashes and validates http/https scheme.
func NormalizeServerURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.TrimRight(trimmed, "/")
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
	if u.Host == "" {
		return "", fmt.Errorf("server URL is missing host: %q", raw)
	}
	u.Scheme = scheme
	return strings.TrimRight(u.String(), "/"), nil
}

// LoadConfig reads the config file (if present) and applies OX40_URL / OX40_TOKEN
// environment variable overrides with higher precedence.
func LoadConfig(path string, getenv func(string) string) (Config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}

	var cfg Config
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return Config{}, fmt.Errorf("failed to read config %s: %w", path, err)
			}
		} else if len(strings.TrimSpace(string(data))) > 0 {
			if err := json.Unmarshal(data, &cfg); err != nil {
				return Config{}, fmt.Errorf("failed to parse config %s: %w", path, err)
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
	normURL, err := NormalizeServerURL(cfg.URL)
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
