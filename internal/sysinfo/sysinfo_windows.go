//go:build windows

package sysinfo

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	wuRebootKeyPath  = `SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`
	cbsRebootKeyPath = `SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`
	currentVerPath   = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	fileDeleteChild  = 0x00000040
)

func hostName() (string, error) {
	return os.Hostname()
}

func currentUser() (string, error) {
	u, err := user.Current()
	if err != nil {
		return "", err
	}
	return u.Username, nil
}

func bootTime(now time.Time) (time.Time, error) {
	return now.UTC().Add(-windows.DurationSinceBoot()), nil
}

func osVersion() (OSInfo, error) {
	info := OSInfo{Arch: runtime.GOARCH}

	k, err := registry.OpenKey(registry.LOCAL_MACHINE, currentVerPath, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return info, fmt.Errorf("open CurrentVersion registry key: %w", err)
	}
	defer k.Close()

	if v, _, err := k.GetStringValue("ProductName"); err == nil {
		info.ProductName = strings.TrimSpace(v)
	}
	if v, _, err := k.GetStringValue("DisplayVersion"); err == nil && strings.TrimSpace(v) != "" {
		info.DisplayVersion = strings.TrimSpace(v)
	} else if v, _, err := k.GetStringValue("ReleaseId"); err == nil {
		info.DisplayVersion = strings.TrimSpace(v)
	}
	if v, _, err := k.GetStringValue("CurrentBuild"); err == nil && strings.TrimSpace(v) != "" {
		info.Build = strings.TrimSpace(v)
	} else if v, _, err := k.GetStringValue("CurrentBuildNumber"); err == nil {
		info.Build = strings.TrimSpace(v)
	}
	if v, _, err := k.GetIntegerValue("UBR"); err == nil {
		info.UBR = strconv.FormatUint(v, 10)
	}

	return info, nil
}

func rebootStatus() (RebootStatus, error) {
	var st RebootStatus

	wuExists, err := registryKeyExists(wuRebootKeyPath)
	if err != nil {
		return st, fmt.Errorf("check Windows Update RebootRequired key: %w", err)
	}
	if wuExists {
		st.WindowsUpdateRequired = true
		st.Pending = true
		st.Sources = append(st.Sources, `WindowsUpdate\Auto Update\RebootRequired`)
	}

	cbsExists, err := registryKeyExists(cbsRebootKeyPath)
	if err != nil {
		return st, fmt.Errorf("check CBS RebootPending key: %w", err)
	}
	if cbsExists {
		st.CBSRebootPending = true
		st.Pending = true
		st.Sources = append(st.Sources, `Component Based Servicing\RebootPending`)
	}

	return st, nil
}

func registryKeyExists(subKey string) (bool, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, subKey, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	_ = k.Close()
	return true, nil
}

func inspectACL(path string, expectPrivate bool) (ACLReport, error) {
	rep := ACLReport{Path: path}

	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			rep.Summary = "does not exist"
			return rep, nil
		}
		rep.Summary = err.Error()
		return rep, err
	}
	rep.Exists = true

	if !info.IsDir() {
		if f, openErr := os.Open(path); openErr == nil {
			_ = f.Close()
			rep.Readable = true
		}
	} else {
		if entries, readErr := os.ReadDir(path); readErr == nil {
			_ = entries
			rep.Readable = true
		}
	}

	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		rep.Summary = fmt.Sprintf("unable to read DACL (%v)", err)
		return rep, nil
	}
	if sd == nil {
		rep.Summary = "no security descriptor"
		return rep, nil
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		rep.Summary = fmt.Sprintf("unable to inspect DACL (%v)", err)
		return rep, nil
	}
	if dacl == nil {
		rep.WritableByUsers = true
		rep.ReadableByUsers = true
		rep.Summary = "empty DACL (unrestricted access)"
		rep.Warnings = append(rep.Warnings, "empty DACL grants full access to all users")
		return rep, nil
	}

	const writeMask = windows.ACCESS_MASK(
		windows.FILE_WRITE_DATA |
			windows.FILE_APPEND_DATA |
			windows.FILE_WRITE_EA |
			windows.FILE_WRITE_ATTRIBUTES |
			windows.WRITE_DAC |
			windows.WRITE_OWNER |
			windows.DELETE |
			windows.GENERIC_WRITE |
			windows.GENERIC_ALL |
			fileDeleteChild,
	)
	const readMask = windows.ACCESS_MASK(
		windows.FILE_READ_DATA |
			windows.GENERIC_READ |
			windows.GENERIC_ALL,
	)

	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil || ace == nil {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		sidStr := sid.String()
		switch sidStr {
		case "S-1-5-32-545", "S-1-1-0", "S-1-5-11":
			if (ace.Mask & writeMask) != 0 {
				rep.WritableByUsers = true
			}
			if (ace.Mask & readMask) != 0 {
				rep.ReadableByUsers = true
			}
		}
	}

	if rep.WritableByUsers {
		rep.Warnings = append(rep.Warnings, "non-admin users have write/modify access")
	}
	if expectPrivate && rep.ReadableByUsers {
		rep.Warnings = append(rep.Warnings, "non-admin users have read access to private path")
	}

	switch {
	case len(rep.Warnings) > 0:
		rep.Summary = "WARN: " + strings.Join(rep.Warnings, "; ")
	case expectPrivate:
		rep.Summary = "OK (restricted; no non-admin user read/write ACEs)"
	default:
		rep.Summary = "OK (no non-admin user write ACEs)"
	}
	return rep, nil
}

func inspectTasks(ctx context.Context, folder string) ([]TaskStatus, error) {
	schtasks := "schtasks.exe"
	if root := os.Getenv("SystemRoot"); root != "" {
		schtasks = filepath.Join(root, "System32", "schtasks.exe")
	}

	cmd := exec.CommandContext(ctx, schtasks, "/Query", "/FO", "CSV", "/V")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errText := strings.TrimSpace(stderr.String())
		if errText != "" {
			return nil, fmt.Errorf("schtasks query failed: %w (%s)", err, errText)
		}
		return nil, fmt.Errorf("schtasks query failed: %w", err)
	}

	r := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(stdout.Bytes(), []byte{0xEF, 0xBB, 0xBF})))
	header, err := r.Read()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		return nil, fmt.Errorf("parse schtasks CSV header: %w", err)
	}

	idx := make(map[string]int, len(header))
	for i, col := range header {
		idx[strings.ToLower(strings.TrimSpace(col))] = i
	}

	prefix := strings.ToLower(strings.TrimSpace(folder))
	var tasks []TaskStatus
	seen := make(map[string]struct{})

	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parse schtasks CSV row: %w", err)
		}

		name := csvField(rec, idx, "taskname")
		if name == "" || strings.EqualFold(name, "TaskName") {
			continue
		}
		if prefix != "" && !strings.HasPrefix(strings.ToLower(name), prefix) {
			continue
		}
		key := strings.ToLower(name)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}

		tasks = append(tasks, TaskStatus{
			Name:       name,
			Exists:     true,
			State:      csvField(rec, idx, "status"),
			Account:    csvField(rec, idx, "run as user"),
			LastRun:    csvField(rec, idx, "last run time"),
			LastResult: csvField(rec, idx, "last result"),
		})
	}

	return tasks, nil
}

func csvField(rec []string, idx map[string]int, col string) string {
	pos, ok := idx[col]
	if !ok || pos < 0 || pos >= len(rec) {
		return ""
	}
	return strings.TrimSpace(rec[pos])
}
