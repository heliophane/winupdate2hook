//go:build !windows

package sysinfo

import (
	"context"
	"os"
	"os/user"
	"runtime"
	"time"
)

func hostName() (string, error) {
	return os.Hostname()
}

func osVersion() (OSInfo, error) {
	return OSInfo{
		ProductName: runtime.GOOS,
		Arch:        runtime.GOARCH,
	}, nil
}

func currentUser() (string, error) {
	u, err := user.Current()
	if err != nil {
		return "", err
	}
	return u.Username, nil
}

func bootTime(time.Time) (time.Time, error) {
	return time.Time{}, ErrUnsupportedPlatform
}

func rebootStatus() (RebootStatus, error) {
	return RebootStatus{}, ErrUnsupportedPlatform
}

func inspectACL(path string, _ bool) (ACLReport, error) {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return ACLReport{Path: path, Exists: false, Summary: "does not exist"}, nil
		}
		return ACLReport{Path: path, Summary: err.Error()}, err
	}
	mode := info.Mode().Perm()
	return ACLReport{
		Path:            path,
		Exists:          true,
		Readable:        true,
		WritableByUsers: mode&0o002 != 0,
		ReadableByUsers: mode&0o004 != 0,
		Summary:         "POSIX mode " + mode.String(),
	}, nil
}

func inspectTasks(context.Context, string) ([]TaskStatus, error) {
	return nil, ErrUnsupportedPlatform
}
