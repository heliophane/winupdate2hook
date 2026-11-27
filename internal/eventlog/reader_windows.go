//go:build windows

package eventlog

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// WevtutilReader queries Windows Event Logs using the native wevtutil.exe CLI.
type WevtutilReader struct {
	WevtutilPath string
}

func (r WevtutilReader) exePath() string {
	if strings.TrimSpace(r.WevtutilPath) != "" {
		return r.WevtutilPath
	}
	if root := os.Getenv("SystemRoot"); root != "" {
		return filepath.Join(root, "System32", "wevtutil.exe")
	}
	return "wevtutil.exe"
}

func (r WevtutilReader) runWevtutil(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, r.exePath(), args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg != "" {
			return nil, fmt.Errorf("wevtutil %s failed: %w (%s)", args[0], err, errMsg)
		}
		return nil, fmt.Errorf("wevtutil %s failed: %w", args[0], err)
	}
	return stdout.Bytes(), nil
}

// QueryAfter returns all Windows Update install events (19, 20, 43) on channel with EventRecordID > afterRecordID.
func (r WevtutilReader) QueryAfter(ctx context.Context, channel string, afterRecordID uint64) ([]Event, error) {
	if err := ValidateChannelName(channel); err != nil {
		return nil, err
	}
	xpath := BuildXPathAfter(afterRecordID)
	raw, err := r.runWevtutil(ctx, "qe", channel, "/q:"+xpath, "/f:xml", "/e:Events")
	if err != nil {
		return nil, fmt.Errorf("query channel %q: %w", channel, err)
	}
	return ParseEventsXML(raw, channel)
}

// LatestRecordID returns the newest EventRecordID and timestamp for events 19, 20, or 43 on channel.
func (r WevtutilReader) LatestRecordID(ctx context.Context, channel string) (uint64, time.Time, error) {
	if err := ValidateChannelName(channel); err != nil {
		return 0, time.Time{}, err
	}
	xpath := BuildXPathAfter(0)
	raw, err := r.runWevtutil(ctx, "qe", channel, "/q:"+xpath, "/c:1", "/rd:true", "/f:xml", "/e:Events")
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("query latest record on %q: %w", channel, err)
	}
	events, err := ParseEventsXML(raw, channel)
	if err != nil {
		return 0, time.Time{}, err
	}
	if len(events) == 0 {
		return 0, time.Time{}, nil
	}
	latest := events[len(events)-1]
	return latest.RecordID, latest.TimeCreated, nil
}

// CheckChannel verifies that channel exists and is readable by the current process account.
func (r WevtutilReader) CheckChannel(ctx context.Context, channel string) error {
	if err := ValidateChannelName(channel); err != nil {
		return err
	}
	if _, err := r.runWevtutil(ctx, "gl", channel); err != nil {
		return fmt.Errorf("inspect channel %q: %w", channel, err)
	}
	xpath := BuildXPathAfter(0)
	if _, err := r.runWevtutil(ctx, "qe", channel, "/q:"+xpath, "/c:1", "/rd:true", "/f:xml", "/e:Events"); err != nil {
		return fmt.Errorf("read channel %q: %w", channel, err)
	}
	return nil
}
