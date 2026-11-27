// Package version exposes build and runtime version metadata for winupdate2hook.
package version

import (
	"fmt"
	"runtime"
)

// Build-time variables overridden via -ldflags -X.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// Format builds a human-readable version string for the given metadata and target platform.
func Format(version, commit, date, goos, goarch string) string {
	if version == "" {
		version = "dev"
	}
	if commit == "" {
		commit = "none"
	}
	if date == "" {
		date = "unknown"
	}
	return fmt.Sprintf("winupdate2hook %s (commit %s, built %s, %s/%s)", version, commit, date, goos, goarch)
}

// String returns the formatted version string for the current binary.
func String() string {
	return Format(Version, Commit, Date, runtime.GOOS, runtime.GOARCH)
}
