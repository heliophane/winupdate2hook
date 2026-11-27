// Package sysinfo inspects OS metadata, system boot time, Windows pending-reboot registry keys,
// file DACLs, and registered scheduled tasks behind a portable interface.
package sysinfo

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// ErrUnsupportedPlatform is returned when Windows-only queries are called on non-Windows OSes.
var ErrUnsupportedPlatform = errors.New("Windows system inspection is only supported on Windows")

// RebootStatus reports whether any Windows pending-reboot registry flags exist.
type RebootStatus struct {
	Pending               bool
	WindowsUpdateRequired bool
	CBSRebootPending      bool
	Sources               []string
}

// OSInfo describes Windows OS edition, display version, and build number.
type OSInfo struct {
	ProductName    string
	DisplayVersion string
	Build          string
	UBR            string
	Arch           string
}

// Summary formats OSInfo for Discord embeds and diagnostics, normalizing Windows 10 -> 11
// when CurrentBuild >= 22000 (since Windows 11 26H2 reports ProductName="Windows 10 Pro").
func (o OSInfo) Summary() string {
	name := strings.TrimSpace(o.ProductName)
	buildNum, err := strconv.Atoi(strings.TrimSpace(o.Build))
	if err == nil && buildNum >= 22000 && strings.HasPrefix(name, "Windows 10") {
		name = "Windows 11" + strings.TrimPrefix(name, "Windows 10")
	}

	parts := make([]string, 0, 4)
	if name != "" {
		parts = append(parts, name)
	}
	if dv := strings.TrimSpace(o.DisplayVersion); dv != "" {
		parts = append(parts, dv)
	}

	build := strings.TrimSpace(o.Build)
	ubr := strings.TrimSpace(o.UBR)
	if build != "" {
		if ubr != "" {
			parts = append(parts, fmt.Sprintf("(%s.%s)", build, ubr))
		} else {
			parts = append(parts, fmt.Sprintf("(%s)", build))
		}
	}

	if len(parts) == 0 {
		arch := strings.TrimSpace(o.Arch)
		if arch == "" {
			arch = runtime.GOARCH
		}
		return runtime.GOOS + "/" + arch
	}
	return strings.Join(parts, " ")
}

// ACLReport summarizes DACL permissions on an installed binary, config, secret, or state directory.
type ACLReport struct {
	Path            string
	Exists          bool
	Readable        bool
	WritableByUsers bool
	ReadableByUsers bool
	Summary         string
	Warnings        []string
}

// TaskStatus describes a registered Task Scheduler task in the winupdate2hook folder.
type TaskStatus struct {
	Name       string
	Exists     bool
	State      string
	Account    string
	LastRun    string
	LastResult string
}

// Inspector provides read-only host inspection used by the engine and doctor command.
type Inspector interface {
	Hostname() (string, error)
	OSVersion() (OSInfo, error)
	CurrentUser() (string, error)
	BootTime(now time.Time) (time.Time, error)
	RebootStatus() (RebootStatus, error)
	InspectACL(path string, expectPrivate bool) (ACLReport, error)
	InspectTasks(ctx context.Context, folder string) ([]TaskStatus, error)
}

// SystemInspector implements Inspector using host OS APIs.
type SystemInspector struct{}

// Hostname returns the machine's hostname.
func (SystemInspector) Hostname() (string, error) {
	return hostName()
}

// OSVersion returns the host OS version metadata.
func (SystemInspector) OSVersion() (OSInfo, error) {
	return osVersion()
}

// CurrentUser returns the current process account name.
func (SystemInspector) CurrentUser() (string, error) {
	return currentUser()
}

// BootTime returns the estimated UTC system boot timestamp relative to now.
func (SystemInspector) BootTime(now time.Time) (time.Time, error) {
	return bootTime(now)
}

// RebootStatus reads Windows pending-reboot registry keys.
func (SystemInspector) RebootStatus() (RebootStatus, error) {
	return rebootStatus()
}

// InspectACL evaluates read/write permissions and non-admin exposure on path.
func (SystemInspector) InspectACL(path string, expectPrivate bool) (ACLReport, error) {
	return inspectACL(path, expectPrivate)
}

// InspectTasks queries registered scheduled tasks under folder.
func (SystemInspector) InspectTasks(ctx context.Context, folder string) ([]TaskStatus, error) {
	return inspectTasks(ctx, folder)
}
