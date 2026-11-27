package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunCLI(t *testing.T) {
	tests := []struct {
		name           string
		args           []string
		wantCode       int
		wantStdoutSub  string
		wantStderrSub  string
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
			name:          "run pending schema verification",
			args:          []string{"run", "--dry-run"},
			wantCode:      2,
			wantStderrSub: "collect.ps1",
		},
		{
			name:          "doctor pending schema verification",
			args:          []string{"doctor"},
			wantCode:      2,
			wantStderrSub: "collect.ps1",
		},
		{
			name:          "unknown command",
			args:          []string{"bogus"},
			wantCode:      2,
			wantStderrSub: "unknown command",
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
}
