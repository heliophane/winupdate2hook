package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/heliophane/winupdate2hook/internal/config"
)

func TestRunCLI(t *testing.T) {
	dir := t.TempDir()
	secretToken := "CliTestSecretToken_1234567890ABCDEF"
	hook := "https://discord.com/api/webhooks/123456789012345678/" + secretToken
	if err := os.WriteFile(config.WebhookPath(dir), []byte(hook), 0o600); err != nil {
		t.Fatalf("WriteFile webhook: %v", err)
	}

	tests := []struct {
		name          string
		args          []string
		wantCode      int
		wantStdoutSub string
		wantStderrSub string
	}{
		{
			name:          "version subcommand",
			args:          []string{"version"},
			wantCode:      0,
			wantStdoutSub: "winupdate2hook ",
		},
		{
			name:          "version flag",
			args:          []string{"--version"},
			wantCode:      0,
			wantStdoutSub: "winupdate2hook ",
		},
		{
			name:          "short version flag",
			args:          []string{"-v"},
			wantCode:      0,
			wantStdoutSub: "winupdate2hook ",
		},
		{
			name:          "help subcommand",
			args:          []string{"help"},
			wantCode:      0,
			wantStdoutSub: "winupdate2hook run [--dry-run]",
		},
		{
			name:          "no args shows usage",
			args:          nil,
			wantCode:      2,
			wantStderrSub: "Usage:",
		},
		{
			name:          "unknown command",
			args:          []string{"bogus"},
			wantCode:      2,
			wantStderrSub: "unknown command",
		},
		{
			name:          "unknown run flag rejected",
			args:          []string{"run", "--webhook", "https://example.com"},
			wantCode:      2,
			wantStderrSub: "flag provided but not defined",
		},
		{
			name:          "run missing webhook fails config",
			args:          []string{"run", "--data-dir", filepath.Join(t.TempDir(), "empty")},
			wantCode:      2,
			wantStderrSub: "open webhook file",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var outBuf, errBuf bytes.Buffer
			got := run(tc.args, &outBuf, &errBuf)
			if got != tc.wantCode {
				t.Fatalf("run(%v) = %d, want %d (stdout=%q stderr=%q)", tc.args, got, tc.wantCode, outBuf.String(), errBuf.String())
			}
			if tc.wantStdoutSub != "" && !strings.Contains(outBuf.String(), tc.wantStdoutSub) {
				t.Fatalf("stdout = %q, want substring %q", outBuf.String(), tc.wantStdoutSub)
			}
			if tc.wantStderrSub != "" && !strings.Contains(errBuf.String(), tc.wantStderrSub) {
				t.Fatalf("stderr = %q, want substring %q", errBuf.String(), tc.wantStderrSub)
			}
		})
	}

	t.Run("doctor runs without leaking secret token", func(t *testing.T) {
		var outBuf, errBuf bytes.Buffer
		got := run([]string{"doctor", "--data-dir", dir}, &outBuf, &errBuf)
		if got != 0 {
			t.Fatalf("doctor exit = %d, want 0 (stdout=%s stderr=%s)", got, outBuf.String(), errBuf.String())
		}
		combined := outBuf.String() + errBuf.String()
		if strings.Contains(combined, secretToken) {
			t.Fatalf("doctor output leaked secret token: %s", combined)
		}
		if !strings.Contains(combined, "Webhook status     : OK (ID: 123456789012345678, token redacted)") {
			t.Fatalf("doctor missing redacted webhook ID: %s", combined)
		}
	})

	if runtime.GOOS == "windows" {
		t.Run("run dry-run works on windows", func(t *testing.T) {
			var outBuf, errBuf bytes.Buffer
			got := run([]string{"run", "--dry-run", "--data-dir", dir}, &outBuf, &errBuf)
			if got != 0 {
				t.Fatalf("run --dry-run exit = %d, want 0 (stdout=%s stderr=%s)", got, outBuf.String(), errBuf.String())
			}
			if strings.Contains(outBuf.String()+errBuf.String(), secretToken) {
				t.Fatalf("dry-run leaked secret token")
			}
		})
	}
}
