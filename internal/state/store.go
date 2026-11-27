// Package state manages atomic persistence of winupdate2hook bookmarks, pending reboots, and retry backoffs.
package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// CurrentSchemaVersion identifies the on-disk state.json structure.
const CurrentSchemaVersion = 1

// ChannelBookmark records the highest EventRecordID sent or baselined for a channel.
type ChannelBookmark struct {
	LastRecordID uint64    `json:"last_record_id"`
	LastEventUTC time.Time `json:"last_event_utc,omitempty"`
}

// PendingUpdate stores an observed Windows Update event waiting for quiet-period or post-reboot reporting.
type PendingUpdate struct {
	EventID        uint32    `json:"event_id"`
	Channel        string    `json:"channel,omitempty"`
	RecordID       uint64    `json:"record_id,omitempty"`
	TimeCreatedUTC time.Time `json:"time_created_utc"`
	Title          string    `json:"title"`
	KB             string    `json:"kb,omitempty"`
	UpdateGUID     string    `json:"update_guid,omitempty"`
	Revision       string    `json:"revision,omitempty"`
	ErrorCode      string    `json:"error_code,omitempty"`
}

// State represents the persisted runtime state stored in state.json.
type State struct {
	SchemaVersion       int                        `json:"schema_version"`
	Initialized         bool                       `json:"initialized"`
	InitializedAt       time.Time                  `json:"initialized_at,omitempty"`
	Channels            map[string]ChannelBookmark `json:"channels,omitempty"`
	AwaitingReboot      bool                       `json:"awaiting_reboot"`
	RebootDetectedAt    time.Time                  `json:"reboot_detected_at,omitempty"`
	RebootBootTime      time.Time                  `json:"reboot_boot_time,omitempty"`
	RebootReminderSent  bool                       `json:"reboot_reminder_sent,omitempty"`
	PendingUpdates      []PendingUpdate            `json:"pending_updates,omitempty"`
	ConsecutiveFailures int                        `json:"consecutive_failures,omitempty"`
	NextRetryAt         time.Time                  `json:"next_retry_at,omitempty"`
	LastError           string                     `json:"last_error,omitempty"`
	UpdatedAt           time.Time                  `json:"updated_at,omitempty"`
}

// Store reads and atomically writes State to a JSON file.
type Store struct {
	mu   sync.Mutex
	path string
}

// NewStore returns a Store backed by path.
func NewStore(path string) *Store {
	return &Store{path: path}
}

// Load reads state.json. When the file does not exist, it returns an empty State, exists=false, and nil error.
func (s *Store) Load() (State, bool, error) {
	if s.path == "" {
		return State{}, false, errors.New("state file path is empty")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return State{}, false, nil
		}
		return State{}, false, fmt.Errorf("read state file: %w", err)
	}

	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return State{}, true, errors.New("state file is empty")
	}

	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		return State{}, true, fmt.Errorf("decode state file: %w", err)
	}
	return st, true, nil
}

// Save atomically persists st to disk via a temporary file, fsync, and atomic file replacement.
func (s *Store) Save(st State) error {
	if s.path == "" {
		return errors.New("state file path is empty")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.SchemaVersion == 0 {
		st.SchemaVersion = CurrentSchemaVersion
	}

	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}

	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("encode state: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp state file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp state file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp state file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp state file: %w", err)
	}

	if err := replaceFile(tmpPath, s.path); err != nil {
		return fmt.Errorf("replace state file: %w", err)
	}
	cleanup = false
	return nil
}
