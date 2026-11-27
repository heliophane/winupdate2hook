package version

import (
	"runtime"
	"strings"
	"testing"
)

func TestFormat(t *testing.T) {
	tests := []struct {
		name    string
		version string
		commit  string
		date    string
		goos    string
		goarch  string
		want    string
	}{
		{
			name:    "defaults when empty",
			version: "",
			commit:  "",
			date:    "",
			goos:    "windows",
			goarch:  "amd64",
			want:    "winupdate2hook dev (commit none, built unknown, windows/amd64)",
		},
		{
			name:    "custom release metadata",
			version: "v0.1.0",
			commit:  "abc1234",
			date:    "2026-11-27T12:00:00Z",
			goos:    "windows",
			goarch:  "arm64",
			want:    "winupdate2hook v0.1.0 (commit abc1234, built 2026-11-27T12:00:00Z, windows/arm64)",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Format(tc.version, tc.commit, tc.date, tc.goos, tc.goarch)
			if got != tc.want {
				t.Fatalf("Format() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestString(t *testing.T) {
	got := String()
	wantPlatform := runtime.GOOS + "/" + runtime.GOARCH
	if !strings.HasPrefix(got, "winupdate2hook ") {
		t.Fatalf("String() = %q, expected winupdate2hook prefix", got)
	}
	if !strings.Contains(got, wantPlatform) {
		t.Fatalf("String() = %q, expected platform %q", got, wantPlatform)
	}
}
