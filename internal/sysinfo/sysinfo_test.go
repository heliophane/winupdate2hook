package sysinfo

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestOSInfoSummary(t *testing.T) {
	tests := []struct {
		name string
		info OSInfo
		want string
	}{
		{
			name: "windows 11 26H2 disguised as windows 10 pro in registry",
			info: OSInfo{
				ProductName:    "Windows 10 Pro",
				DisplayVersion: "26H2",
				Build:          "26300",
				UBR:            "9711",
			},
			want: "Windows 11 Pro 26H2 (26300.9711)",
		},
		{
			name: "windows 10 build stays windows 10",
			info: OSInfo{
				ProductName:    "Windows 10 Enterprise",
				DisplayVersion: "22H2",
				Build:          "19045",
				UBR:            "5131",
			},
			want: "Windows 10 Enterprise 22H2 (19045.5131)",
		},
		{
			name: "empty metadata falls back to goos/goarch",
			info: OSInfo{Arch: "amd64"},
			want: runtime.GOOS + "/amd64",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.info.Summary(); got != tc.want {
				t.Fatalf("Summary() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSystemInspectorPortableAndWindowsRuntime(t *testing.T) {
	var insp SystemInspector

	if host, err := insp.Hostname(); err != nil || strings.TrimSpace(host) == "" {
		t.Fatalf("Hostname() = (%q, %v)", host, err)
	}
	if user, err := insp.CurrentUser(); err != nil || strings.TrimSpace(user) == "" {
		t.Fatalf("CurrentUser() = (%q, %v)", user, err)
	}
	if osInfo, err := insp.OSVersion(); err != nil || strings.TrimSpace(osInfo.Summary()) == "" {
		t.Fatalf("OSVersion() = (%#v, %v)", osInfo, err)
	}

	tmpFile := filepath.Join(t.TempDir(), "aclcheck.txt")
	if err := os.WriteFile(tmpFile, []byte("ok"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	acl, err := insp.InspectACL(tmpFile, true)
	if err != nil {
		t.Fatalf("InspectACL() error: %v", err)
	}
	if !acl.Exists || !acl.Readable {
		t.Fatalf("InspectACL() = %#v, want Exists=true Readable=true", acl)
	}

	missingACL, err := insp.InspectACL(filepath.Join(t.TempDir(), "missing.txt"), true)
	if err != nil {
		t.Fatalf("InspectACL(missing) error: %v", err)
	}
	if missingACL.Exists {
		t.Fatalf("missingACL.Exists = true, want false")
	}

	if runtime.GOOS == "windows" {
		now := time.Now().UTC()
		boot, err := insp.BootTime(now)
		if err != nil || boot.IsZero() || boot.After(now) {
			t.Fatalf("BootTime() = (%v, %v)", boot, err)
		}
		if _, err := insp.RebootStatus(); err != nil {
			t.Fatalf("RebootStatus() error: %v", err)
		}
	} else {
		if _, err := insp.BootTime(time.Now()); err != ErrUnsupportedPlatform {
			t.Fatalf("non-Windows BootTime() err = %v, want ErrUnsupportedPlatform", err)
		}
		if _, err := insp.RebootStatus(); err != ErrUnsupportedPlatform {
			t.Fatalf("non-Windows RebootStatus() err = %v, want ErrUnsupportedPlatform", err)
		}
	}
}

func TestParseSchtasksListHandlesQuotesAndFiltersFolder(t *testing.T) {
	raw := []byte("\xef\xbb\xbf" + `
Folder: \Microsoft\Windows\SomeTask
HostName:                             TESTHOST
TaskName:                             \Microsoft\Windows\SomeTask\QuotedTask
Status:                               Ready
Task To Run:                          "C:\Program Files\App\app.exe" --arg="brokenquote
Comment:                              Multi-line "unbalanced" quote
  continued line with Status: Fake
Run As User:                          SYSTEM

Folder: \winupdate2hook
HostName:                             TESTHOST
TaskName:                             \winupdate2hook\OnUpdateEvent
Status:                               Ready
Last Run Time:                        N/A
Last Result:                          0
Run As User:                          LOCAL SERVICE

HostName:                             TESTHOST
TaskName:                             \winupdate2hook\PeriodicRetry
Status:                               Ready
Last Run Time:                        11/27/2026 4:05:00 PM
Last Result:                          0
Run As User:                          LOCAL SERVICE
`)
	tasks := ParseSchtasksList(raw, `\winupdate2hook\`)
	if len(tasks) != 2 {
		t.Fatalf("len(tasks) = %d, want 2: %#v", len(tasks), tasks)
	}
	if tasks[0].Name != `\winupdate2hook\OnUpdateEvent` || tasks[0].Account != "LOCAL SERVICE" || tasks[0].State != "Ready" {
		t.Fatalf("unexpected task[0]: %#v", tasks[0])
	}
	if tasks[1].Name != `\winupdate2hook\PeriodicRetry` || tasks[1].LastResult != "0" {
		t.Fatalf("unexpected task[1]: %#v", tasks[1])
	}
}
