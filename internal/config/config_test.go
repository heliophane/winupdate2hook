package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadMissingConfigReturnsDefaults(t *testing.T) {
	dir := t.TempDir()
	cfg, err := Load(dir)
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if cfg.QuietPeriod.Duration != 10*time.Minute {
		t.Fatalf("QuietPeriod = %v, want 10m", cfg.QuietPeriod.Duration)
	}
	if cfg.IncludeDefenderUpdates {
		t.Fatal("IncludeDefenderUpdates = true, want false")
	}
	if cfg.RebootReminderAfter.Duration != 24*time.Hour {
		t.Fatalf("RebootReminderAfter = %v, want 24h", cfg.RebootReminderAfter.Duration)
	}
	if cfg.MaxInstallWait.Duration != 60*time.Minute {
		t.Fatalf("MaxInstallWait = %v, want 60m", cfg.MaxInstallWait.Duration)
	}
	if cfg.DiscordUsername != "winupdate2hook" {
		t.Fatalf("DiscordUsername = %q, want winupdate2hook", cfg.DiscordUsername)
	}
	if cfg.HTTPTimeout.Duration != 15*time.Second {
		t.Fatalf("HTTPTimeout = %v, want 15s", cfg.HTTPTimeout.Duration)
	}
}

func TestLoadCustomConfigWithBOM(t *testing.T) {
	dir := t.TempDir()
	content := "\xef\xbb\xbf" + `{
  "quiet_period": "5m",
  "include_defender_updates": true,
  "reboot_reminder_after": "12h",
  "max_install_wait": "45m",
  "discord_username": " PatchBot ",
  "http_timeout": "20s",
  "display_name": " prod-win01 ",
  "log_channels": [" System "]
}`
	if err := os.WriteFile(ConfigPath(dir), []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	cfg, err := Load(dir)
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if cfg.QuietPeriod.Duration != 5*time.Minute {
		t.Fatalf("QuietPeriod = %v, want 5m", cfg.QuietPeriod.Duration)
	}
	if !cfg.IncludeDefenderUpdates {
		t.Fatal("IncludeDefenderUpdates = false, want true")
	}
	if cfg.RebootReminderAfter.Duration != 12*time.Hour {
		t.Fatalf("RebootReminderAfter = %v, want 12h", cfg.RebootReminderAfter.Duration)
	}
	if cfg.MaxInstallWait.Duration != 45*time.Minute {
		t.Fatalf("MaxInstallWait = %v, want 45m", cfg.MaxInstallWait.Duration)
	}
	if cfg.DiscordUsername != "PatchBot" {
		t.Fatalf("DiscordUsername = %q, want PatchBot", cfg.DiscordUsername)
	}
	if cfg.DisplayName != "prod-win01" {
		t.Fatalf("DisplayName = %q, want prod-win01", cfg.DisplayName)
	}
	if len(cfg.LogChannels) != 1 || cfg.LogChannels[0] != "System" {
		t.Fatalf("LogChannels = %v, want [System]", cfg.LogChannels)
	}
}

func TestLoadInvalidConfigs(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"empty file", "   \n"},
		{"unknown field", `{"unknown_setting": true}`},
		{"trailing json", `{"quiet_period": "5m"} {"quiet_period": "1m"}`},
		{"non-string duration", `{"quiet_period": 600}`},
		{"bad duration", `{"quiet_period": "ten minutes"}`},
		{"negative quiet period", `{"quiet_period": "-1m"}`},
		{"zero reminder", `{"reboot_reminder_after": "0s"}`},
		{"zero max install wait", `{"max_install_wait": "0s"}`},
		{"zero http timeout", `{"http_timeout": "0s"}`},
		{"empty username", `{"discord_username": "   "}`},
		{"username too long", `{"discord_username": "` + strings.Repeat("a", 81) + `"}`},
		{"empty log channel", `{"log_channels": [""]}`},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(ConfigPath(dir), []byte(tc.body), 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
			if _, err := Load(dir); err == nil {
				t.Fatalf("Load() succeeded for invalid config %s, want error", tc.name)
			}
		})
	}
}

func TestLoadWebhookAndValidation(t *testing.T) {
	validToken := "SecretTokenValue_0123456789ABCDEF"
	validHosts := []string{
		"discord.com",
		"discordapp.com",
		"ptb.discord.com",
		"canary.discord.com",
		"DISCORD.COM",
	}

	for _, host := range validHosts {
		t.Run("valid_"+host, func(t *testing.T) {
			dir := t.TempDir()
			raw := "\xef\xbb\xbf  https://" + host + "/api/webhooks/123456789012345678/" + validToken + "\r\n"
			if err := os.WriteFile(WebhookPath(dir), []byte(raw), 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
			got, err := LoadWebhook(dir)
			if err != nil {
				t.Fatalf("LoadWebhook() error = %v", err)
			}
			want := "https://" + host + "/api/webhooks/123456789012345678/" + validToken
			if got != want {
				t.Fatalf("LoadWebhook() = %q, want %q", got, want)
			}
		})
	}

	t.Run("valid versioned path with port 443", func(t *testing.T) {
		u := "https://discord.com:443/api/v10/webhooks/1234567890/AbCdEfGhIjKlMnOpQrSt"
		if err := ValidateWebhookURL(u); err != nil {
			t.Fatalf("ValidateWebhookURL(%q) unexpected error: %v", u, err)
		}
	})

	invalidURLs := []struct {
		name string
		url  string
	}{
		{"empty", ""},
		{"http scheme", "http://discord.com/api/webhooks/1234567890/" + validToken},
		{"non-official host", "https://evil.example.com/api/webhooks/1234567890/" + validToken},
		{"subdomain spoof", "https://discord.com.evil.com/api/webhooks/1234567890/" + validToken},
		{"userinfo", "https://user:pass@discord.com/api/webhooks/1234567890/" + validToken},
		{"non-443 port", "https://discord.com:8443/api/webhooks/1234567890/" + validToken},
		{"fragment", "https://discord.com/api/webhooks/1234567890/" + validToken + "#frag"},
		{"short token", "https://discord.com/api/webhooks/1234567890/short"},
		{"non-numeric id", "https://discord.com/api/webhooks/notdigits/" + validToken},
		{"wrong path", "https://discord.com/webhooks/1234567890/" + validToken},
		{"internal whitespace", "https://discord.com/api/webhooks/1234567890/abc\ndef1234567890123"},
	}

	for _, tc := range invalidURLs {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			err := ValidateWebhookURL(tc.url)
			if err == nil {
				t.Fatalf("ValidateWebhookURL(%s) returned nil, want error", tc.name)
			}
			if strings.Contains(err.Error(), validToken) {
				t.Fatalf("ValidateWebhookURL error leaked token: %v", err)
			}
		})
	}
}

func TestPathHelpers(t *testing.T) {
	base := filepath.Join("tmp", "winupdate2hook")
	if got := ConfigPath(base); got != filepath.Join(base, "config.json") {
		t.Fatalf("ConfigPath = %q", got)
	}
	if got := WebhookPath(base); got != filepath.Join(base, "webhook.url") {
		t.Fatalf("WebhookPath = %q", got)
	}
	if got := StatePath(base); got != filepath.Join(base, "state", "state.json") {
		t.Fatalf("StatePath = %q", got)
	}
	if got := LockPath(base); got != filepath.Join(base, "state", "run.lock") {
		t.Fatalf("LockPath = %q", got)
	}
}
