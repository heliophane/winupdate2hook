// Package lock provides non-blocking exclusive file locks to prevent overlapping runs.
package lock

import (
	"errors"
	"io"
)

// ErrLocked indicates another winupdate2hook process currently holds the run lock.
var ErrLocked = errors.New("winupdate2hook is already running")

// Locker acquires a non-blocking exclusive lock at path.
type Locker interface {
	Acquire(path string) (io.Closer, error)
}

// FileLock implements Locker using OS file locking primitives.
type FileLock struct{}

// Acquire obtains a non-blocking exclusive lock on path, creating parent directories if needed.
func (FileLock) Acquire(path string) (io.Closer, error) {
	return acquireFileLock(path)
}
