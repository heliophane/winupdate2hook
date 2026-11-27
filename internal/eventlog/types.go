// Package eventlog queries and parses Windows Update Event Log XML events.
package eventlog

import (
	"context"
	"errors"
	"time"
)

const (
	// ProviderName is the Windows Update event publisher name.
	ProviderName = "Microsoft-Windows-WindowsUpdateClient"
	// DefaultChannel is the Windows Event Log channel verified to hold Events 19, 20, and 43.
	DefaultChannel = "System"

	EventInstallSucceeded uint32 = 19
	EventInstallFailed    uint32 = 20
	EventInstallStarted   uint32 = 43
)

// ErrUnsupportedPlatform is returned when calling Windows event log queries on non-Windows hosts.
var ErrUnsupportedPlatform = errors.New("Windows event log reader is only supported on Windows")

// Event represents a parsed Windows Update Event Log record extracted from XML.
type Event struct {
	Channel        string
	Provider       string
	EventID        uint32
	Version        uint32
	RecordID       uint64
	TimeCreated    time.Time
	UpdateTitle    string
	UpdateGUID     string
	UpdateRevision string
	ServiceGUID    string
	ErrorCode      string
	KB             string
}

// Reader reads Windows Update events and channel state from the Windows Event Log.
type Reader interface {
	QueryAfter(ctx context.Context, channel string, afterRecordID uint64) ([]Event, error)
	LatestRecordID(ctx context.Context, channel string) (uint64, time.Time, error)
	CheckChannel(ctx context.Context, channel string) error
}
