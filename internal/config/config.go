// Package config loads and validates winupdate2hook configuration and Discord webhook URLs.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// DefaultDataDir is the default ProgramData folder on Windows.
	DefaultDataDir = `C:\ProgramData\winupdate2hook`

	maxConfigBytes  = 1 << 20 // 1 MiB
	maxWebhookBytes = 4096
)

var (
	officialDiscordHosts = map[string]struct{}{
		"discord.com":        {},
		"discordapp.com":     {},
		"ptb.discord.com":    {},
		"canary.discord.com": {},
	}
	webhookPathRe = regexp.MustCompile(`^/api/(?:v\d+/)?webhooks/\d+/[A-Za-z0-9._-]{16,}$`)
	utf8BOM       = []byte{0xEF, 0xBB, 0xBF}
)

// Duration encodes and decodes a time.Duration as a JSON string (e.g. "10m", "24h").
type Duration struct {
	time.Duration
}

// MarshalJSON encodes the duration as a Go duration string.
func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(d.Duration.String())
}

// UnmarshalJSON parses a JSON string duration via time.ParseDuration.
func (d *Duration) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return errors.New("duration must be a non-empty string")
	}
	var raw string
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return fmt.Errorf("duration must be a string: %w", err)
	}
	parsed, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", raw, err)
	}
	d.Duration = parsed
	return nil
}

// Config holds non-secret operational settings loaded from config.json.
type Config struct {
	QuietPeriod            Duration `json:"quiet_period"`
	IncludeDefenderUpdates bool     `json:"include_defender_updates"`
	RebootReminderAfter    Duration `json:"reboot_reminder_after"`
	MaxInstallWait         Duration `json:"max_install_wait"`
	DiscordUsername        string   `json:"discord_username"`
	HTTPTimeout            Duration `json:"http_timeout"`
	DisplayName            string   `json:"display_name,omitempty"`
	LogChannels            []string `json:"log_channels,omitempty"`
}

// Default returns the default configuration values.
func Default() Config {
	return Config{
		QuietPeriod:            Duration{10 * time.Minute},
		IncludeDefenderUpdates: false,
		RebootReminderAfter:    Duration{24 * time.Hour},
		MaxInstallWait:         Duration{60 * time.Minute},
		DiscordUsername:        "winupdate2hook",
		HTTPTimeout:            Duration{15 * time.Second},
	}
}

// ConfigPath returns the path to config.json inside dataDir.
func ConfigPath(dataDir string) string {
	return filepath.Join(dataDir, "config.json")
}

// WebhookPath returns the path to webhook.url inside dataDir.
func WebhookPath(dataDir string) string {
	return filepath.Join(dataDir, "webhook.url")
}

// StateDir returns the path to the state subdirectory inside dataDir.
func StateDir(dataDir string) string {
	return filepath.Join(dataDir, "state")
}

// StatePath returns the path to state.json inside dataDir.
func StatePath(dataDir string) string {
	return filepath.Join(StateDir(dataDir), "state.json")
}

// LockPath returns the path to run.lock inside dataDir.
func LockPath(dataDir string) string {
	return filepath.Join(StateDir(dataDir), "run.lock")
}

// Load reads config.json from dataDir, returning Default() if config.json does not exist.
func Load(dataDir string) (Config, error) {
	if strings.TrimSpace(dataDir) == "" {
		return Config{}, errors.New("data directory path must not be empty")
	}

	cfg := Default()
	path := ConfigPath(dataDir)

	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, nil
		}
		return Config{}, fmt.Errorf("open config file: %w", err)
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return Config{}, fmt.Errorf("read config file: %w", err)
	}
	if len(raw) > maxConfigBytes {
		return Config{}, fmt.Errorf("config file exceeds maximum size of %d bytes", maxConfigBytes)
	}

	raw = bytes.TrimPrefix(raw, utf8BOM)
	if len(bytes.TrimSpace(raw)) == 0 {
		return Config{}, errors.New("config file is empty")
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("decode config.json: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return Config{}, errors.New("decode config.json: unexpected trailing content")
	}

	if err := validateConfig(&cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func validateConfig(cfg *Config) error {
	if cfg.QuietPeriod.Duration < 0 {
		return errors.New("quiet_period must be >= 0")
	}
	if cfg.RebootReminderAfter.Duration <= 0 {
		return errors.New("reboot_reminder_after must be > 0")
	}
	if cfg.MaxInstallWait.Duration <= 0 {
		return errors.New("max_install_wait must be > 0")
	}
	if cfg.HTTPTimeout.Duration <= 0 {
		return errors.New("http_timeout must be > 0")
	}

	cfg.DiscordUsername = strings.TrimSpace(cfg.DiscordUsername)
	if cfg.DiscordUsername == "" {
		return errors.New("discord_username must not be empty")
	}
	if utf8.RuneCountInString(cfg.DiscordUsername) > 80 {
		return errors.New("discord_username must be at most 80 characters")
	}

	cfg.DisplayName = strings.TrimSpace(cfg.DisplayName)

	for i, ch := range cfg.LogChannels {
		trimmed := strings.TrimSpace(ch)
		if trimmed == "" {
			return fmt.Errorf("log_channels[%d] must not be empty", i)
		}
		cfg.LogChannels[i] = trimmed
	}

	return nil
}

// LoadWebhook reads and validates webhook.url inside dataDir.
// Error messages never contain the webhook URL or secret token.
func LoadWebhook(dataDir string) (string, error) {
	if strings.TrimSpace(dataDir) == "" {
		return "", errors.New("data directory path must not be empty")
	}

	path := WebhookPath(dataDir)
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open webhook file: %w", err)
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxWebhookBytes+1))
	if err != nil {
		return "", fmt.Errorf("read webhook file: %w", err)
	}
	if len(raw) > maxWebhookBytes {
		return "", fmt.Errorf("webhook file exceeds maximum size of %d bytes", maxWebhookBytes)
	}

	raw = bytes.TrimPrefix(raw, utf8BOM)
	webhookURL := strings.TrimSpace(string(raw))
	if err := ValidateWebhookURL(webhookURL); err != nil {
		return "", err
	}
	return webhookURL, nil
}

// ValidateWebhookURL enforces official Discord hosts over HTTPS and valid webhook path structure.
// Returned errors never expose the raw URL or token.
func ValidateWebhookURL(rawURL string) error {
	if rawURL == "" {
		return errors.New("webhook URL is empty")
	}
	for _, r := range rawURL {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return errors.New("webhook URL must not contain whitespace or control characters")
		}
	}

	parsed, err := url.Parse(rawURL)
	if err != nil {
		return errors.New("invalid webhook URL syntax")
	}
	if strings.ToLower(parsed.Scheme) != "https" {
		return errors.New("webhook URL must use https")
	}
	if parsed.User != nil {
		return errors.New("webhook URL must not contain credentials")
	}
	if parsed.Fragment != "" {
		return errors.New("webhook URL must not contain a fragment")
	}

	port := parsed.Port()
	if port != "" && port != "443" {
		return errors.New("webhook URL must not specify a non-443 port")
	}

	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if _, ok := officialDiscordHosts[host]; !ok {
		return errors.New("webhook URL host must be an official Discord host (discord.com, discordapp.com, ptb.discord.com, or canary.discord.com)")
	}

	if !webhookPathRe.MatchString(parsed.Path) {
		return errors.New("webhook URL path must match /api/[vN/]webhooks/<id>/<token>")
	}
	return nil
}
