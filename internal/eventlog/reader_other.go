//go:build !windows

package eventlog

import (
	"context"
	"time"
)

// WevtutilReader is unavailable on non-Windows hosts.
type WevtutilReader struct {
	WevtutilPath string
}

// QueryAfter returns ErrUnsupportedPlatform on non-Windows platforms.
func (WevtutilReader) QueryAfter(context.Context, string, uint64) ([]Event, error) {
	return nil, ErrUnsupportedPlatform
}

// LatestRecordID returns ErrUnsupportedPlatform on non-Windows platforms.
func (WevtutilReader) LatestRecordID(context.Context, string) (uint64, time.Time, error) {
	return 0, time.Time{}, ErrUnsupportedPlatform
}

// CheckChannel returns ErrUnsupportedPlatform on non-Windows platforms.
func (WevtutilReader) CheckChannel(context.Context, string) error {
	return ErrUnsupportedPlatform
}
