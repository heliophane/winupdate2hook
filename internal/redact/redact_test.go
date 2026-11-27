package redact

import (
	"strings"
	"testing"
)

func TestWebhookURL(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "standard webhook",
			in:   "https://discord.com/api/webhooks/123456789012345678/supersecret_token_abcdef123456",
			want: "https://discord.com/api/webhooks/123456789012345678/[REDACTED]",
		},
		{
			name: "versioned webhook with query and userinfo",
			in:   "https://user:pass@ptb.discord.com/api/v10/webhooks/9876543210/token_xyz_1234567890?wait=true#frag",
			want: "https://[REDACTED]@ptb.discord.com/api/v10/webhooks/9876543210/[REDACTED]",
		},
		{
			name: "non webhook path",
			in:   "https://discord.com/channels/123/456",
			want: "[REDACTED_WEBHOOK_URL]",
		},
		{
			name: "invalid url",
			in:   "://bad url",
			want: "[REDACTED_WEBHOOK_URL]",
		},
		{
			name: "empty",
			in:   "   ",
			want: "[REDACTED_WEBHOOK_URL]",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := WebhookURL(tc.in); got != tc.want {
				t.Fatalf("WebhookURL(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestExtractWebhookID(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"https://discord.com/api/webhooks/112233445566778899/tokenvalue1234567890", "112233445566778899"},
		{"https://discordapp.com/api/v9/webhooks/555666777/tokenvalue1234567890?wait=true", "555666777"},
		{"https://discord.com/api/users/@me", ""},
		{"", ""},
	}

	for _, tc := range tests {
		if got := ExtractWebhookID(tc.in); got != tc.want {
			t.Fatalf("ExtractWebhookID(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSecrets(t *testing.T) {
	hook := "https://discord.com/api/webhooks/123456789012345678/AbCdEfGhIjKlMnOpQrStUvWxYz_012345"
	errMsg := "Post " + hook + "?wait=true failed; token=AbCdEfGhIjKlMnOpQrStUvWxYz_012345; proxy=https://alice:s3cr3t@proxy.local:8443; other=https://canary.discord.com/api/webhooks/999/AnotherSecretTokenValue1234"

	got := Secrets(errMsg, hook)
	forbidden := []string{
		"AbCdEfGhIjKlMnOpQrStUvWxYz_012345",
		"alice:s3cr3t",
		"AnotherSecretTokenValue1234",
	}
	for _, secret := range forbidden {
		if strings.Contains(got, secret) {
			t.Fatalf("Secrets() leaked %q in %q", secret, got)
		}
	}

	expected := []string{
		"https://discord.com/api/webhooks/123456789012345678/[REDACTED]",
		"https://[REDACTED]@proxy.local:8443",
		"https://canary.discord.com/api/webhooks/999/[REDACTED]",
	}
	for _, want := range expected {
		if !strings.Contains(got, want) {
			t.Fatalf("Secrets() missing %q in %q", want, got)
		}
	}

	if got := Secrets("", hook); got != "" {
		t.Fatalf("Secrets empty input = %q, want empty", got)
	}
}
