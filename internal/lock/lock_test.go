package lock

import (
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

func TestFileLockAcquireContentionAndRelease(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "nested", "run.lock")
	var locker FileLock

	h1, err := locker.Acquire(lockPath)
	if err != nil {
		t.Fatalf("first Acquire() error: %v", err)
	}

	// Second non-blocking acquire while h1 is held must fail with ErrLocked.
	h2, err := locker.Acquire(lockPath)
	if !errors.Is(err, ErrLocked) {
		if h2 != nil {
			_ = h2.Close()
		}
		_ = h1.Close()
		t.Fatalf("contended Acquire() err = %v, want ErrLocked", err)
	}

	// Double close must be idempotent.
	if err := h1.Close(); err != nil {
		t.Fatalf("first Close() error: %v", err)
	}
	if err := h1.Close(); err != nil {
		t.Fatalf("second Close() error: %v", err)
	}

	// Now re-acquiring must succeed.
	h3, err := locker.Acquire(lockPath)
	if err != nil {
		t.Fatalf("Acquire() after release error: %v", err)
	}
	if err := h3.Close(); err != nil {
		t.Fatalf("h3.Close() error: %v", err)
	}
}

func TestFileLockConcurrentExclusion(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "run.lock")
	var locker FileLock

	const workers = 16
	var acquired atomic.Int32
	var lockedOut atomic.Int32
	var wg sync.WaitGroup

	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			h, err := locker.Acquire(lockPath)
			if errors.Is(err, ErrLocked) {
				lockedOut.Add(1)
				return
			}
			if err != nil {
				t.Errorf("unexpected Acquire error: %v", err)
				return
			}
			acquired.Add(1)
			defer func() { _ = h.Close() }()
		}()
	}

	close(start)
	wg.Wait()

	if acquired.Load() < 1 {
		t.Fatalf("acquired = %d, want >= 1", acquired.Load())
	}
	if acquired.Load()+lockedOut.Load() != workers {
		t.Fatalf("acquired(%d) + lockedOut(%d) != %d", acquired.Load(), lockedOut.Load(), workers)
	}
}
