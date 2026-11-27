//go:build windows

package lock

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/windows"
)

type windowsLockHandle struct {
	mu     sync.Mutex
	file   *os.File
	closed bool
}

func acquireFileLock(path string) (io.Closer, error) {
	if path == "" {
		return nil, errors.New("lock file path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create lock directory: %w", err)
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file: %w", err)
	}

	var ol windows.Overlapped
	err = windows.LockFileEx(
		windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0,
		1,
		0,
		&ol,
	)
	if err != nil {
		_ = f.Close()
		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return nil, ErrLocked
		}
		return nil, fmt.Errorf("lock file: %w", err)
	}

	return &windowsLockHandle{file: f}, nil
}

func (h *windowsLockHandle) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || h.file == nil {
		return nil
	}
	h.closed = true

	var ol windows.Overlapped
	unlockErr := windows.UnlockFileEx(windows.Handle(h.file.Fd()), 0, 1, 0, &ol)
	closeErr := h.file.Close()
	if unlockErr != nil && !errors.Is(unlockErr, windows.ERROR_NOT_LOCKED) {
		return unlockErr
	}
	return closeErr
}
