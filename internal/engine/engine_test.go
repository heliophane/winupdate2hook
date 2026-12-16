package engine

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heliophane/winupdate2hook/internal/config"
	"github.com/heliophane/winupdate2hook/internal/discord"
	"github.com/heliophane/winupdate2hook/internal/eventlog"
	"github.com/heliophane/winupdate2hook/internal/lock"
	"github.com/heliophane/winupdate2hook/internal/state"
	"github.com/heliophane/winupdate2hook/internal/sysinfo"
)

const testWebhook = "https://discord.com/api/webhooks/123456789012345678/SecretTestTokenValue_0123456789"

type fakeEvents struct {
	byChannel map[string][]eventlog.Event
}

func (f *fakeEvents) QueryAfter(_ context.Context, channel string, afterRecordID uint64) ([]eventlog.Event, error) {
	var out []eventlog.Event
	for _, ev := range f.byChannel[channel] {
		if ev.RecordID > afterRecordID {
			out = append(out, ev)
		}
	}
	return out, nil
}

func (f *fakeEvents) LatestRecordID(_ context.Context, channel string) (uint64, time.Time, error) {
	var maxID uint64
	var maxT time.Time
	for _, ev := range f.byChannel[channel] {
		if ev.RecordID >= maxID {
			maxID = ev.RecordID
			maxT = ev.TimeCreated
		}
	}
	return maxID, maxT, nil
}

func (f *fakeEvents) CheckChannel(_ context.Context, _ string) error {
	return nil
}

type fakeSysInfo struct {
	host     string
	osInfo   sysinfo.OSInfo
	bootTime time.Time
	reboot   sysinfo.RebootStatus
}

func (f *fakeSysInfo) Hostname() (string, error)    { return f.host, nil }
func (f *fakeSysInfo) OSVersion() (sysinfo.OSInfo, error) { return f.osInfo, nil }
func (f *fakeSysInfo) CurrentUser() (string, error) { return `NT AUTHORITY\LOCAL SERVICE`, nil }
func (f *fakeSysInfo) BootTime(time.Time) (time.Time, error) { return f.bootTime, nil }
func (f *fakeSysInfo) RebootStatus() (sysinfo.RebootStatus, error) { return f.reboot, nil }
func (f *fakeSysInfo) InspectACL(path string, _ bool) (sysinfo.ACLReport, error) {
	return sysinfo.ACLReport{Path: path, Exists: true, Readable: true}, nil
}
func (f *fakeSysInfo) InspectTasks(context.Context, string) ([]sysinfo.TaskStatus, error) {
	return nil, nil
}

type fakePoster struct {
	payloads []discord.Payload
	err      error
}

func (f *fakePoster) Post(_ context.Context, _ string, payload discord.Payload) error {
	if f.err != nil {
		return f.err
	}
	f.payloads = append(f.payloads, payload)
	return nil
}

type fakeLocker struct {
	err error
}

func (f fakeLocker) Acquire(string) (io.Closer, error) {
	if f.err != nil {
		return nil, f.err
	}
	return io.NopCloser(strings.NewReader("")), nil
}

type testHarness struct {
	dir    string
	now    time.Time
	events *fakeEvents
	sys    *fakeSysInfo
	poster *fakePoster
	store  *state.Store
	engine *Engine
}

func newTestHarness(t *testing.T, base time.Time) *testHarness {
	t.Helper()
	dir := t.TempDir()
	ev := &fakeEvents{byChannel: map[string][]eventlog.Event{}}
	sys := &fakeSysInfo{
		host: "WIN-VM-01",
		osInfo: sysinfo.OSInfo{
			ProductName:    "Windows 10 Pro",
			DisplayVersion: "26H2",
			Build:          "26300",
			UBR:            "9711",
		},
		bootTime: base.Add(-2 * time.Hour),
	}
	poster := &fakePoster{}
	store := state.NewStore(config.StatePath(dir))
	h := &testHarness{
		dir:    dir,
		now:    base,
		events: ev,
		sys:    sys,
		poster: poster,
		store:  store,
	}
	h.engine = &Engine{
		Config:     config.Default(),
		WebhookURL: testWebhook,
		Store:      store,
		Locker:     lock.FileLock{},
		Events:     ev,
		SysInfo:    sys,
		Poster:     poster,
		Now:        func() time.Time { return h.now },
	}
	return h
}

func (h *testHarness) run(t *testing.T) Result {
	t.Helper()
	res, err := h.engine.Run(context.Background(), Options{DataDir: h.dir})
	if err != nil {
		t.Fatalf("Engine.Run() unexpected error: %v", err)
	}
	return res
}

func TestEngineFirstRunDoesNotPostHistory(t *testing.T) {
	t0 := time.Date(2026, 11, 20, 15, 0, 0, 0, time.UTC)
	h := newTestHarness(t, t0)

	raw, err := os.ReadFile(filepath.Join("..", "eventlog", "testdata", "real", "windows11_system_events.xml"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	parsed, err := eventlog.ParseEventsXML(raw, eventlog.DefaultChannel)
	if err != nil {
		t.Fatalf("ParseEventsXML: %v", err)
	}
	h.events.byChannel["System"] = parsed

	res := h.run(t)
	if res.Action != "baseline_initialized" {
		t.Fatalf("Action = %q, want baseline_initialized", res.Action)
	}
	if len(h.poster.payloads) != 0 {
		t.Fatalf("posted %d payloads on first run, want 0", len(h.poster.payloads))
	}
	if res.State.Channels["System"].LastRecordID != 8501 {
		t.Fatalf("baseline LastRecordID = %d, want 8501", res.State.Channels["System"].LastRecordID)
	}
}

func TestEngineSuccessQuietPeriodAndInstallWait(t *testing.T) {
	t0 := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	h := newTestHarness(t, t0)
	h.events.byChannel["System"] = []eventlog.Event{{Channel: "System", RecordID: 100, EventID: 19, TimeCreated: t0.Add(-time.Hour)}}
	h.run(t) // baseline at 100

	// Event 43 started, then Event 19 succeeded at t0+1m, another 43 started at t0+2m.
	h.events.byChannel["System"] = append(h.events.byChannel["System"],
		eventlog.Event{Channel: "System", RecordID: 101, EventID: 43, TimeCreated: t0, UpdateTitle: "Update A (KB5046617)", UpdateGUID: "{A}", UpdateRevision: "1"},
		eventlog.Event{Channel: "System", RecordID: 102, EventID: 19, TimeCreated: t0.Add(time.Minute), UpdateTitle: "Update A (KB5046617)", UpdateGUID: "{A}", UpdateRevision: "1", KB: "KB5046617"},
		eventlog.Event{Channel: "System", RecordID: 103, EventID: 43, TimeCreated: t0.Add(2 * time.Minute), UpdateTitle: "Update B (KB5046618)", UpdateGUID: "{B}", UpdateRevision: "1"},
	)

	// At t0+5m, Update B is still in progress (unmatched 43).
	h.now = t0.Add(5 * time.Minute)
	if res := h.run(t); res.Action != "install_in_progress" {
		t.Fatalf("Action = %q, want install_in_progress", res.Action)
	}

	// Update B completes at t0+6m.
	h.events.byChannel["System"] = append(h.events.byChannel["System"],
		eventlog.Event{Channel: "System", RecordID: 104, EventID: 19, TimeCreated: t0.Add(6 * time.Minute), UpdateTitle: "Update B (KB5046618)", UpdateGUID: "{B}", UpdateRevision: "1", KB: "KB5046618"},
	)

	// At t0+10m (only 4m after Update B finished), wait for 10m quiet period.
	h.now = t0.Add(10 * time.Minute)
	if res := h.run(t); res.Action != "waiting_quiet_period" {
		t.Fatalf("Action = %q, want waiting_quiet_period", res.Action)
	}

	// At t0+16m, quiet period elapsed -> posts ONE green summary with both updates.
	h.now = t0.Add(16 * time.Minute)
	res := h.run(t)
	if res.Action != "posted" || len(h.poster.payloads) != 1 {
		t.Fatalf("Action=%q payloads=%d", res.Action, len(h.poster.payloads))
	}
	e := h.poster.payloads[0].Embeds[0]
	if e.Color != discord.ColorSuccess {
		t.Fatalf("Color = 0x%X, want green 0x%X", e.Color, discord.ColorSuccess)
	}
	if !strings.Contains(e.Description, "KB5046617") || !strings.Contains(e.Description, "KB5046618") {
		t.Fatalf("missing updates in description: %q", e.Description)
	}
}

func TestEngineFailureAndMixedRedWins(t *testing.T) {
	t0 := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	h := newTestHarness(t, t0)
	h.events.byChannel["System"] = []eventlog.Event{{Channel: "System", RecordID: 10, EventID: 19, TimeCreated: t0.Add(-time.Hour)}}
	h.run(t)

	h.events.byChannel["System"] = append(h.events.byChannel["System"],
		eventlog.Event{Channel: "System", RecordID: 11, EventID: 19, TimeCreated: t0, UpdateTitle: "Update OK (KB5000001)", KB: "KB5000001"},
		eventlog.Event{Channel: "System", RecordID: 12, EventID: 20, TimeCreated: t0.Add(time.Minute), UpdateTitle: "Update Bad (KB5000002)", KB: "KB5000002", ErrorCode: "0x80073d02"},
	)
	h.sys.reboot = sysinfo.RebootStatus{Pending: true, WindowsUpdateRequired: true}
	h.now = t0.Add(12 * time.Minute)

	res := h.run(t)
	if res.Action != "posted" || len(h.poster.payloads) != 1 {
		t.Fatalf("Action=%q payloads=%d", res.Action, len(h.poster.payloads))
	}
	e := h.poster.payloads[0].Embeds[0]
	if e.Color != discord.ColorFailure {
		t.Fatalf("Color = 0x%X, want red 0x%X", e.Color, discord.ColorFailure)
	}
	if !strings.Contains(e.Description, "0x80073d02") {
		t.Fatalf("missing error code in description: %q", e.Description)
	}
	if !res.State.AwaitingReboot {
		t.Fatal("expected AwaitingReboot=true")
	}
}

func TestEngineRebootPendingAndConfirmedPostRebootCompletion(t *testing.T) {
	t0 := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	h := newTestHarness(t, t0)
	h.events.byChannel["System"] = []eventlog.Event{{Channel: "System", RecordID: 10, EventID: 19, TimeCreated: t0.Add(-time.Hour)}}
	h.run(t)

	h.events.byChannel["System"] = append(h.events.byChannel["System"],
		eventlog.Event{Channel: "System", RecordID: 11, EventID: 19, TimeCreated: t0, UpdateTitle: "Cumulative Update (KB5046617)", KB: "KB5046617"},
	)
	h.sys.reboot = sysinfo.RebootStatus{Pending: true, CBSRebootPending: true}
	h.now = t0.Add(11 * time.Minute)

	res := h.run(t)
	if res.Action != "posted" || h.poster.payloads[0].Embeds[0].Color != discord.ColorReboot {
		t.Fatalf("expected yellow reboot-required post, got %#v", res)
	}

	// Reboot flags clear WITHOUT a real boot-time change (clock drift <= 30s) -> must NOT post update complete!
	h.sys.reboot = sysinfo.RebootStatus{}
	h.sys.bootTime = h.sys.bootTime.Add(15 * time.Second)
	h.now = t0.Add(15 * time.Minute)
	res = h.run(t)
	if res.Action != "awaiting_reboot" || len(h.poster.payloads) != 1 {
		t.Fatalf("unexpected post when boot time did not change: action=%q payloads=%d", res.Action, len(h.poster.payloads))
	}

	// Real reboot occurs + startup failure Event 20 arrives -> must send RED Update Complete with failure!
	h.sys.bootTime = t0.Add(20 * time.Minute)
	h.events.byChannel["System"] = append(h.events.byChannel["System"],
		eventlog.Event{Channel: "System", RecordID: 12, EventID: 20, TimeCreated: t0.Add(21 * time.Minute), UpdateTitle: "Phase 2 Component (KB5046699)", KB: "KB5046699", ErrorCode: "0x800f0922"},
	)
	h.now = t0.Add(35 * time.Minute)
	res = h.run(t)
	if res.Action != "posted" || len(h.poster.payloads) != 2 {
		t.Fatalf("expected Update Complete post, got action=%q payloads=%d", res.Action, len(h.poster.payloads))
	}
	e := h.poster.payloads[1].Embeds[0]
	if e.Color != discord.ColorFailure || !strings.Contains(e.Title, "Update Complete") || !strings.Contains(e.Description, "0x800f0922") {
		t.Fatalf("unexpected post-reboot failure embed: %#v", e)
	}
	if res.State.AwaitingReboot {
		t.Fatal("expected AwaitingReboot cleared after Update Complete")
	}
}

func TestEnginePostRebootCleanSuccessGreen(t *testing.T) {
	t0 := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	h := newTestHarness(t, t0)
	h.events.byChannel["System"] = []eventlog.Event{{Channel: "System", RecordID: 10, EventID: 19, TimeCreated: t0.Add(-time.Hour)}}
	h.run(t)

	h.events.byChannel["System"] = append(h.events.byChannel["System"],
		eventlog.Event{Channel: "System", RecordID: 11, EventID: 19, TimeCreated: t0, UpdateTitle: "Cumulative Update (KB5046617)", KB: "KB5046617"},
	)
	h.sys.reboot = sysinfo.RebootStatus{Pending: true, WindowsUpdateRequired: true}
	h.now = t0.Add(11 * time.Minute)
	h.run(t)

	// Real reboot confirmed + flags clear + no startup failures -> green Update Complete.
	h.sys.reboot = sysinfo.RebootStatus{}
	h.sys.bootTime = t0.Add(20 * time.Minute)
	h.now = t0.Add(22 * time.Minute)
	res := h.run(t)
	if res.Action != "posted" || len(h.poster.payloads) != 2 {
		t.Fatalf("Action=%q payloads=%d", res.Action, len(h.poster.payloads))
	}
	e := h.poster.payloads[1].Embeds[0]
	if e.Color != discord.ColorSuccess || !strings.Contains(e.Title, "Update Complete") {
		t.Fatalf("unexpected clean post-reboot embed: %#v", e)
	}
}

func TestEngineRebootBeforeQuietPeriodEnds(t *testing.T) {
	t0 := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	h := newTestHarness(t, t0)
	h.events.byChannel["System"] = []eventlog.Event{{Channel: "System", RecordID: 10, EventID: 19, TimeCreated: t0.Add(-time.Hour)}}
	h.run(t)

	// Event 19 logged at t0, machine reboots at t0+2m BEFORE the 10m quiet period finishes,
	// OnStartup runs at t0+4m with flags already clear.
	h.events.byChannel["System"] = append(h.events.byChannel["System"],
		eventlog.Event{Channel: "System", RecordID: 11, EventID: 19, TimeCreated: t0, UpdateTitle: "Update X (KB5046617)", KB: "KB5046617"},
	)
	h.sys.bootTime = t0.Add(2 * time.Minute)
	h.sys.reboot = sysinfo.RebootStatus{}
	h.now = t0.Add(4 * time.Minute)

	res := h.run(t)
	if res.Action != "posted" || len(h.poster.payloads) != 1 {
		t.Fatalf("expected immediate Update Complete post, got action=%q payloads=%d", res.Action, len(h.poster.payloads))
	}
	e := h.poster.payloads[0].Embeds[0]
	if e.Color != discord.ColorSuccess || !strings.Contains(e.Title, "Update Complete") || !strings.Contains(e.Description, "KB5046617") {
		t.Fatalf("unexpected pre-quiet reboot embed: %#v", e)
	}
}

func TestEngineRebootFlagAfterEvent43WithNo19Or20(t *testing.T) {
	t0 := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	h := newTestHarness(t, t0)
	h.events.byChannel["System"] = []eventlog.Event{{Channel: "System", RecordID: 10, EventID: 19, TimeCreated: t0.Add(-time.Hour)}}
	h.run(t)

	// Event 43 started and RebootRequired appeared without Event 19 yet.
	h.events.byChannel["System"] = append(h.events.byChannel["System"],
		eventlog.Event{Channel: "System", RecordID: 11, EventID: 43, TimeCreated: t0, UpdateTitle: "Feature Update 26H2"},
	)
	h.sys.reboot = sysinfo.RebootStatus{Pending: true, WindowsUpdateRequired: true}
	h.now = t0.Add(11 * time.Minute)

	res := h.run(t)
	if res.Action != "posted" || len(h.poster.payloads) != 1 {
		t.Fatalf("Action=%q payloads=%d", res.Action, len(h.poster.payloads))
	}
	e := h.poster.payloads[0].Embeds[0]
	if e.Color != discord.ColorReboot || !strings.Contains(e.Title, "Reboot Required") || !strings.Contains(e.Description, "Feature Update 26H2") {
		t.Fatalf("unexpected Event 43 reboot embed: %#v", e)
	}
	if !res.State.AwaitingReboot {
		t.Fatal("expected AwaitingReboot=true")
	}
}

func TestEngineNewUpdatesWhileAwaitingReboot(t *testing.T) {
	t0 := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	h := newTestHarness(t, t0)
	h.events.byChannel["System"] = []eventlog.Event{{Channel: "System", RecordID: 10, EventID: 19, TimeCreated: t0.Add(-time.Hour)}}
	h.run(t)

	// First update sets AwaitingReboot at t0+11m.
	h.events.byChannel["System"] = append(h.events.byChannel["System"],
		eventlog.Event{Channel: "System", RecordID: 11, EventID: 19, TimeCreated: t0, UpdateTitle: "Update 1 (KB5000001)", KB: "KB5000001"},
	)
	h.sys.reboot = sysinfo.RebootStatus{Pending: true, WindowsUpdateRequired: true}
	h.now = t0.Add(11 * time.Minute)
	res1 := h.run(t)
	origRebootDetected := res1.State.RebootDetectedAt

	// Second update arrives 3 hours later before reboot happens.
	t2 := t0.Add(3 * time.Hour)
	h.events.byChannel["System"] = append(h.events.byChannel["System"],
		eventlog.Event{Channel: "System", RecordID: 12, EventID: 19, TimeCreated: t2, UpdateTitle: "Update 2 (KB5000002)", KB: "KB5000002"},
	)
	h.now = t2.Add(11 * time.Minute)
	res2 := h.run(t)
	if res2.Action != "posted" || len(h.poster.payloads) != 2 {
		t.Fatalf("Action=%q payloads=%d", res2.Action, len(h.poster.payloads))
	}
	if !res2.State.RebootDetectedAt.Equal(origRebootDetected) {
		t.Fatalf("RebootDetectedAt changed from %v to %v", origRebootDetected, res2.State.RebootDetectedAt)
	}
}

func TestEngineRebootReminderAfter24HoursSentOnce(t *testing.T) {
	t0 := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	h := newTestHarness(t, t0)
	h.events.byChannel["System"] = []eventlog.Event{{Channel: "System", RecordID: 10, EventID: 19, TimeCreated: t0.Add(-time.Hour)}}
	h.run(t)

	h.events.byChannel["System"] = append(h.events.byChannel["System"],
		eventlog.Event{Channel: "System", RecordID: 11, EventID: 19, TimeCreated: t0, UpdateTitle: "Update 1 (KB5000001)", KB: "KB5000001"},
	)
	h.sys.reboot = sysinfo.RebootStatus{Pending: true, CBSRebootPending: true}
	h.now = t0.Add(11 * time.Minute)
	h.run(t)

	// 23 hours later: no reminder yet.
	h.now = t0.Add(11*time.Minute + 23*time.Hour)
	if res := h.run(t); res.Action != "awaiting_reboot" || len(h.poster.payloads) != 1 {
		t.Fatalf("unexpected reminder before 24h: %#v", res)
	}

	// 24 hours later: sends ONE yellow reminder.
	h.now = t0.Add(11*time.Minute + 24*time.Hour)
	res := h.run(t)
	if res.Action != "posted" || len(h.poster.payloads) != 2 || !res.State.RebootReminderSent {
		t.Fatalf("expected 24h reminder, got action=%q payloads=%d", res.Action, len(h.poster.payloads))
	}
	if !strings.Contains(h.poster.payloads[1].Embeds[0].Title, "24h Reminder") {
		t.Fatalf("unexpected reminder title: %q", h.poster.payloads[1].Embeds[0].Title)
	}

	// 48 hours later: NO repeat reminder.
	h.now = t0.Add(11*time.Minute + 48*time.Hour)
	if res := h.run(t); res.Action != "awaiting_reboot" || len(h.poster.payloads) != 2 {
		t.Fatalf("reminder repeated unexpectedly: action=%q payloads=%d", res.Action, len(h.poster.payloads))
	}
}

func TestEngineRebootFlagWithNoEventsPostsNothing(t *testing.T) {
	t0 := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	h := newTestHarness(t, t0)
	h.events.byChannel["System"] = []eventlog.Event{{Channel: "System", RecordID: 10, EventID: 19, TimeCreated: t0.Add(-time.Hour)}}
	h.run(t)

	h.sys.reboot = sysinfo.RebootStatus{Pending: true, CBSRebootPending: true}
	h.now = t0.Add(15 * time.Minute)
	res := h.run(t)
	if res.Action != "no_events" || len(h.poster.payloads) != 0 || res.State.AwaitingReboot {
		t.Fatalf("unexpected action for orphan reboot flag: %#v", res)
	}
}

func TestEngineDefenderFilteringAndFailureException(t *testing.T) {
	t0 := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	h := newTestHarness(t, t0)
	h.events.byChannel["System"] = []eventlog.Event{{Channel: "System", RecordID: 10, EventID: 19, TimeCreated: t0.Add(-time.Hour)}}
	h.run(t)

	// Defender KB2267602 success skipped silently and advances bookmark.
	h.events.byChannel["System"] = append(h.events.byChannel["System"],
		eventlog.Event{Channel: "System", RecordID: 11, EventID: 43, TimeCreated: t0, UpdateTitle: "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602", KB: "KB2267602"},
		eventlog.Event{Channel: "System", RecordID: 12, EventID: 19, TimeCreated: t0.Add(time.Minute), UpdateTitle: "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602", KB: "KB2267602"},
	)
	h.now = t0.Add(12 * time.Minute)
	res := h.run(t)
	if res.Action != "defender_skipped" || len(h.poster.payloads) != 0 || res.State.Channels["System"].LastRecordID != 12 {
		t.Fatalf("unexpected Defender skip result: %#v", res)
	}

	// Defender KB2267602 FAILURE (Event 20) must ALWAYS be reported!
	h.events.byChannel["System"] = append(h.events.byChannel["System"],
		eventlog.Event{Channel: "System", RecordID: 13, EventID: 20, TimeCreated: t0.Add(15 * time.Minute), UpdateTitle: "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602", KB: "KB2267602", ErrorCode: "0x80070643"},
	)
	h.now = t0.Add(27 * time.Minute)
	res = h.run(t)
	if res.Action != "posted" || len(h.poster.payloads) != 1 || h.poster.payloads[0].Embeds[0].Color != discord.ColorFailure {
		t.Fatalf("Defender failure was not reported as red: %#v", res)
	}

	// IncludeDefenderUpdates=true includes KB2267602 successes too.
	h.engine.Config.IncludeDefenderUpdates = true
	h.events.byChannel["System"] = append(h.events.byChannel["System"],
		eventlog.Event{Channel: "System", RecordID: 14, EventID: 19, TimeCreated: t0.Add(30 * time.Minute), UpdateTitle: "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602", KB: "KB2267602"},
	)
	h.now = t0.Add(42 * time.Minute)
	res = h.run(t)
	if res.Action != "posted" || len(h.poster.payloads) != 2 {
		t.Fatalf("IncludeDefenderUpdates=true failed to report KB2267602: %#v", res)
	}
}

func TestEngineCrossChannelDuplicatesCollapsed(t *testing.T) {
	t0 := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	h := newTestHarness(t, t0)
	h.engine.Config.LogChannels = []string{"System", "Microsoft-Windows-WindowsUpdateClient/Operational"}
	h.events.byChannel["System"] = []eventlog.Event{{Channel: "System", RecordID: 10, EventID: 19, TimeCreated: t0.Add(-time.Hour)}}
	h.events.byChannel["Microsoft-Windows-WindowsUpdateClient/Operational"] = []eventlog.Event{{Channel: "Microsoft-Windows-WindowsUpdateClient/Operational", RecordID: 50, EventID: 19, TimeCreated: t0.Add(-time.Hour)}}
	h.run(t)

	h.events.byChannel["System"] = append(h.events.byChannel["System"],
		eventlog.Event{Channel: "System", RecordID: 11, EventID: 19, TimeCreated: t0, UpdateTitle: "Update Dup (KB5046617)", UpdateGUID: "{1234}", UpdateRevision: "1", KB: "KB5046617"},
	)
	h.events.byChannel["Microsoft-Windows-WindowsUpdateClient/Operational"] = append(h.events.byChannel["Microsoft-Windows-WindowsUpdateClient/Operational"],
		eventlog.Event{Channel: "Microsoft-Windows-WindowsUpdateClient/Operational", RecordID: 51, EventID: 19, TimeCreated: t0.Add(2 * time.Second), UpdateTitle: "Update Dup (KB5046617)", UpdateGUID: "1234", UpdateRevision: "1", KB: "KB5046617"},
	)
	h.now = t0.Add(15 * time.Minute)

	res := h.run(t)
	if res.Action != "posted" || len(h.poster.payloads) != 1 {
		t.Fatalf("Action=%q payloads=%d", res.Action, len(h.poster.payloads))
	}
	if strings.Count(h.poster.payloads[0].Embeds[0].Description, "KB5046617") != 1 {
		t.Fatalf("duplicate event was not collapsed: %q", h.poster.payloads[0].Embeds[0].Description)
	}
}

func TestEngineDiscordFailureDoesNotAdvanceAndRetriesLater(t *testing.T) {
	t0 := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	h := newTestHarness(t, t0)
	h.events.byChannel["System"] = []eventlog.Event{{Channel: "System", RecordID: 10, EventID: 19, TimeCreated: t0.Add(-time.Hour)}}
	h.run(t)

	h.events.byChannel["System"] = append(h.events.byChannel["System"],
		eventlog.Event{Channel: "System", RecordID: 11, EventID: 19, TimeCreated: t0, UpdateTitle: "Update Retry (KB5046617)", KB: "KB5046617"},
	)
	h.now = t0.Add(12 * time.Minute)
	h.poster.err = &discord.DeliveryError{
		StatusCode: 429,
		Temporary:  true,
		RetryAfter: 10 * time.Minute,
		Message:    "rate limited on " + testWebhook,
	}

	res, err := h.engine.Run(context.Background(), Options{DataDir: h.dir})
	if err == nil {
		t.Fatal("expected delivery error")
	}
	if res.State.Channels["System"].LastRecordID != 10 {
		t.Fatalf("LastRecordID advanced on Discord failure: %d", res.State.Channels["System"].LastRecordID)
	}
	if strings.Contains(res.State.LastError, "SecretTestTokenValue") {
		t.Fatalf("LastError leaked secret token: %q", res.State.LastError)
	}

	// Before RetryAfter expires -> defers without calling Poster.
	h.poster.err = nil
	h.now = t0.Add(15 * time.Minute)
	if res := h.run(t); res.Action != "waiting_retry_backoff" {
		t.Fatalf("Action = %q, want waiting_retry_backoff", res.Action)
	}

	// After RetryAfter expires -> succeeds and advances bookmark!
	h.now = t0.Add(25 * time.Minute)
	res = h.run(t)
	if res.Action != "posted" || len(h.poster.payloads) != 1 || res.State.Channels["System"].LastRecordID != 11 {
		t.Fatalf("retry recovery failed: %#v", res)
	}
}

func TestEngineDryRunLockContentionAndLogClearRecovery(t *testing.T) {
	t0 := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	h := newTestHarness(t, t0)
	h.events.byChannel["System"] = []eventlog.Event{{Channel: "System", RecordID: 100, EventID: 19, TimeCreated: t0.Add(-time.Hour)}}
	h.run(t)

	// Simulate event log cleared: RecordID restarts at 5 with new event at t0.
	h.events.byChannel["System"] = []eventlog.Event{
		{Channel: "System", RecordID: 4, EventID: 19, TimeCreated: t0.Add(-2 * time.Hour), UpdateTitle: "Old (KB0000001)"},
		{Channel: "System", RecordID: 5, EventID: 19, TimeCreated: t0, UpdateTitle: "New After Clear (KB5046617)", KB: "KB5046617"},
	}
	h.now = t0.Add(12 * time.Minute)

	// Dry run returns payload without modifying state or posting.
	dryRes, err := h.engine.Run(context.Background(), Options{DataDir: h.dir, DryRun: true})
	if err != nil || dryRes.Action != "dry_run" || dryRes.Payload == nil || len(h.poster.payloads) != 0 {
		t.Fatalf("unexpected dry-run result: (%#v, %v)", dryRes, err)
	}
	stAfterDry, _, _ := h.store.Load()
	if stAfterDry.Channels["System"].LastRecordID != 100 {
		t.Fatalf("dry-run mutated LastRecordID to %d", stAfterDry.Channels["System"].LastRecordID)
	}

	// Lock contention exits cleanly.
	origLocker := h.engine.Locker
	h.engine.Locker = fakeLocker{err: errors.Join(lock.ErrLocked)}
	if res := h.run(t); res.Action != "already_running" {
		t.Fatalf("Action = %q, want already_running", res.Action)
	}
	h.engine.Locker = origLocker

	// Live run recovers from cleared log, posts only the post-bookmark event, and updates bookmark to 5.
	res := h.run(t)
	if res.Action != "posted" || len(h.poster.payloads) != 1 || res.State.Channels["System"].LastRecordID != 5 {
		t.Fatalf("log-clear recovery failed: %#v", res)
	}
	if strings.Contains(h.poster.payloads[0].Embeds[0].Description, "KB0000001") {
		t.Fatalf("posted stale event from before LastEventUTC: %q", h.poster.payloads[0].Embeds[0].Description)
	}
}

func TestEngineRealWin11CumulativeStagedEvent43AlongsideEvent19s(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 14, 19, 30, 0, time.UTC)
	h := newTestHarness(t, t0)
	h.events.byChannel["System"] = []eventlog.Event{
		{Channel: "System", RecordID: 9064, EventID: 19, TimeCreated: t0.Add(-5 * time.Second)},
	}
	h.run(t)

	// Reproduce real Windows 11 26H2 Patch Tuesday batch: 3 completed updates (43->19)
	// plus cumulative update KB5143579 emitting only Event 43 while reboot becomes pending.
	h.events.byChannel["System"] = append(h.events.byChannel["System"],
		eventlog.Event{Channel: "System", RecordID: 9065, EventID: 43, TimeCreated: t0.Add(9 * time.Second), UpdateTitle: "Update for Microsoft Defender Antivirus antimalware platform - KB4052623 (Version 4.18.26110.10) - Current Channel (Broad)", UpdateGUID: "{384c1ff3}", UpdateRevision: "200", KB: "KB4052623"},
		eventlog.Event{Channel: "System", RecordID: 9072, EventID: 19, TimeCreated: t0.Add(23 * time.Second), UpdateTitle: "Update for Microsoft Defender Antivirus antimalware platform - KB4052623 (Version 4.18.26110.10) - Current Channel (Broad)", UpdateGUID: "{384c1ff3}", UpdateRevision: "200", KB: "KB4052623"},
		eventlog.Event{Channel: "System", RecordID: 9073, EventID: 43, TimeCreated: t0.Add(25 * time.Second), UpdateTitle: "Update for Windows Security platform - KB5007651 (Version 10.0.29700.1004) - Current Channel (Broad)", UpdateGUID: "{5007651a}", UpdateRevision: "200", KB: "KB5007651"},
		eventlog.Event{Channel: "System", RecordID: 9074, EventID: 19, TimeCreated: t0.Add(26 * time.Second), UpdateTitle: "Update for Windows Security platform - KB5007651 (Version 10.0.29700.1004) - Current Channel (Broad)", UpdateGUID: "{5007651a}", UpdateRevision: "200", KB: "KB5007651"},
		eventlog.Event{Channel: "System", RecordID: 9077, EventID: 43, TimeCreated: t0.Add(65 * time.Second), UpdateTitle: "2026-12 .NET Framework Security Update (KB5137299)", UpdateGUID: "{5137299a}", UpdateRevision: "1", KB: "KB5137299"},
		eventlog.Event{Channel: "System", RecordID: 9097, EventID: 19, TimeCreated: t0.Add(2 * time.Minute), UpdateTitle: "2026-12 .NET Framework Security Update (KB5137299)", UpdateGUID: "{5137299a}", UpdateRevision: "1", KB: "KB5137299"},
		eventlog.Event{Channel: "System", RecordID: 9125, EventID: 43, TimeCreated: t0.Add(5 * time.Minute), UpdateTitle: "2026-12 Security Update (KB5143579) (26300.10251)", UpdateGUID: "{5143579a}", UpdateRevision: "1", KB: "KB5143579"},
	)
	h.sys.reboot = sysinfo.RebootStatus{Pending: true, WindowsUpdateRequired: true, CBSRebootPending: true}
	h.now = t0.Add(16 * time.Minute)

	res := h.run(t)
	if res.Action != "posted" || len(h.poster.payloads) != 1 {
		t.Fatalf("Action=%q payloads=%d", res.Action, len(h.poster.payloads))
	}
	e := h.poster.payloads[0].Embeds[0]
	if e.Color != discord.ColorReboot {
		t.Fatalf("Color = 0x%X, want yellow 0x%X", e.Color, discord.ColorReboot)
	}
	for _, kb := range []string{"KB4052623", "KB5007651", "KB5137299", "KB5143579"} {
		if !strings.Contains(e.Description, kb) {
			t.Fatalf("yellow reboot embed missing %s: %q", kb, e.Description)
		}
	}
	foundPending5143579 := false
	for _, p := range res.State.PendingUpdates {
		if p.KB == "KB5143579" {
			foundPending5143579 = true
			break
		}
	}
	if !foundPending5143579 {
		t.Fatalf("PendingUpdates missing staged KB5143579: %#v", res.State.PendingUpdates)
	}

	// Also verify merging unmatched Event 43 when additional updates arrive while already awaiting reboot.
	h.events.byChannel["System"] = append(h.events.byChannel["System"],
		eventlog.Event{Channel: "System", RecordID: 9126, EventID: 19, TimeCreated: t0.Add(20 * time.Minute), UpdateTitle: "Extra Runtime Update (KB5009999)", UpdateGUID: "{5009999a}", UpdateRevision: "1", KB: "KB5009999"},
		eventlog.Event{Channel: "System", RecordID: 9127, EventID: 43, TimeCreated: t0.Add(21 * time.Minute), UpdateTitle: "Second Staged Patch (KB5008888)", UpdateGUID: "{5008888a}", UpdateRevision: "1", KB: "KB5008888"},
	)
	h.now = t0.Add(35 * time.Minute)
	resMid := h.run(t)
	if resMid.Action != "posted" || len(h.poster.payloads) != 2 {
		t.Fatalf("expected second yellow summary, got action=%q payloads=%d", resMid.Action, len(h.poster.payloads))
	}
	if !strings.Contains(h.poster.payloads[1].Embeds[0].Description, "KB5009999") || !strings.Contains(h.poster.payloads[1].Embeds[0].Description, "KB5008888") {
		t.Fatalf("second awaiting-reboot embed missing updates: %q", h.poster.payloads[1].Embeds[0].Description)
	}

	// Reboot occurs and post-reboot Event 19 for KB5143579 arrives -> green Update Complete with KB5143579.
	h.sys.reboot = sysinfo.RebootStatus{}
	h.sys.bootTime = t0.Add(40 * time.Minute)
	h.events.byChannel["System"] = append(h.events.byChannel["System"],
		eventlog.Event{Channel: "System", RecordID: 9436, EventID: 19, TimeCreated: t0.Add(40*time.Minute + 21*time.Second), UpdateTitle: "2026-12 Security Update (KB5143579) (26300.10251)", UpdateGUID: "{5143579a}", UpdateRevision: "1", KB: "KB5143579"},
	)
	h.now = t0.Add(52 * time.Minute)
	resFinal := h.run(t)
	if resFinal.Action != "posted" || len(h.poster.payloads) != 3 {
		t.Fatalf("Action=%q payloads=%d", resFinal.Action, len(h.poster.payloads))
	}
	finalEmbed := h.poster.payloads[2].Embeds[0]
	if finalEmbed.Color != discord.ColorSuccess || !strings.Contains(finalEmbed.Title, "Update Complete") || !strings.Contains(finalEmbed.Description, "KB5143579") {
		t.Fatalf("unexpected Update Complete embed: %#v", finalEmbed)
	}
}

func TestEngineBackwardClockStepDoesNotStallQuietPeriod(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC)
	h := newTestHarness(t, t0)
	h.events.byChannel["System"] = []eventlog.Event{
		{Channel: "System", RecordID: 9400, EventID: 19, TimeCreated: t0.Add(-time.Hour)},
	}
	h.run(t)

	// Event logged while RTC was +1h ahead (16:01:43Z), followed by backward NTP step so now is 15:08:48Z.
	h.events.byChannel["System"] = append(h.events.byChannel["System"],
		eventlog.Event{Channel: "System", RecordID: 9436, EventID: 19, TimeCreated: t0.Add(61*time.Minute + 43*time.Second), UpdateTitle: "2026-12 Security Update (KB5143579) (26300.10251)", KB: "KB5143579"},
	)
	h.sys.bootTime = t0.Add(30 * time.Second)
	h.now = t0.Add(8*time.Minute + 48*time.Second)

	res := h.run(t)
	if res.Action != "posted" || len(h.poster.payloads) != 1 {
		t.Fatalf("backward clock step stalled quiet period: action=%q payloads=%d", res.Action, len(h.poster.payloads))
	}
	if !strings.Contains(h.poster.payloads[0].Embeds[0].Description, "KB5143579") {
		t.Fatalf("expected KB5143579 in payload, got %q", h.poster.payloads[0].Embeds[0].Description)
	}
}

func TestEngineCustomRebootReminderDuration(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	h := newTestHarness(t, t0)
	h.engine.Config.RebootReminderAfter = config.Duration{Duration: 12 * time.Hour}
	h.events.byChannel["System"] = []eventlog.Event{{Channel: "System", RecordID: 10, EventID: 19, TimeCreated: t0.Add(-time.Hour)}}
	h.run(t)

	h.events.byChannel["System"] = append(h.events.byChannel["System"],
		eventlog.Event{Channel: "System", RecordID: 11, EventID: 19, TimeCreated: t0, UpdateTitle: "Update 1 (KB5000001)", KB: "KB5000001"},
	)
	h.sys.reboot = sysinfo.RebootStatus{Pending: true, CBSRebootPending: true}
	h.now = t0.Add(11 * time.Minute)
	h.run(t)

	h.now = t0.Add(11*time.Minute + 12*time.Hour)
	res := h.run(t)
	if res.Action != "posted" || len(h.poster.payloads) != 2 {
		t.Fatalf("expected 12h reminder, got action=%q payloads=%d", res.Action, len(h.poster.payloads))
	}
	e := h.poster.payloads[1].Embeds[0]
	if !strings.Contains(e.Title, "12h Reminder") || !strings.Contains(e.Description, "over 12h") {
		t.Fatalf("unexpected custom reminder embed: title=%q desc=%q", e.Title, e.Description)
	}
}
