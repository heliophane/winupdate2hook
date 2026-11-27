package doctor

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/heliophane/winupdate2hook/internal/config"
	"github.com/heliophane/winupdate2hook/internal/discord"
	"github.com/heliophane/winupdate2hook/internal/eventlog"
	"github.com/heliophane/winupdate2hook/internal/state"
	"github.com/heliophane/winupdate2hook/internal/sysinfo"
)

const testSecretToken = "DoctorSecretToken_ABCDEFGHIJKLMNOPQRSTUVWXYZ"
const testWebhook = "https://discord.com/api/webhooks/987654321098765432/" + testSecretToken

type fakeEvents struct {
	err error
}

func (f fakeEvents) QueryAfter(context.Context, string, uint64) ([]eventlog.Event, error) {
	return nil, nil
}
func (f fakeEvents) LatestRecordID(context.Context, string) (uint64, time.Time, error) {
	return 8501, time.Date(2026, 11, 20, 14, 15, 59, 0, time.UTC), f.err
}
func (f fakeEvents) CheckChannel(context.Context, string) error {
	return f.err
}

type fakeSysInfo struct {
	aclWarn bool
}

func (fakeSysInfo) Hostname() (string, error) { return "TEST-WIN11", nil }
func (fakeSysInfo) OSVersion() (sysinfo.OSInfo, error) {
	return sysinfo.OSInfo{ProductName: "Windows 10 Pro", DisplayVersion: "26H2", Build: "26300", UBR: "9711"}, nil
}
func (fakeSysInfo) CurrentUser() (string, error)     { return `NT AUTHORITY\LOCAL SERVICE`, nil }
func (fakeSysInfo) BootTime(t time.Time) (time.Time, error) { return t.Add(-time.Hour), nil }
func (fakeSysInfo) RebootStatus() (sysinfo.RebootStatus, error) {
	return sysinfo.RebootStatus{Pending: false}, nil
}
func (s fakeSysInfo) InspectACL(path string, expectPrivate bool) (sysinfo.ACLReport, error) {
	rep := sysinfo.ACLReport{Path: path, Exists: true, Readable: true, Summary: "OK (restricted)"}
	if s.aclWarn && expectPrivate {
		rep.ReadableByUsers = true
		rep.Summary = "WARN: non-admin users have read access"
	}
	return rep, nil
}
func (fakeSysInfo) InspectTasks(context.Context, string) ([]sysinfo.TaskStatus, error) {
	return []sysinfo.TaskStatus{{Name: `\winupdate2hook\PeriodicRetry`, Exists: true, State: "Ready", Account: "LOCAL SERVICE"}}, nil
}

type fakePoster struct {
	err      error
	payloads []discord.Payload
}

func (p *fakePoster) Post(_ context.Context, _ string, payload discord.Payload) error {
	if p.err != nil {
		return p.err
	}
	p.payloads = append(p.payloads, payload)
	return nil
}

func TestDoctorHealthyAndSendTestRedactsSecrets(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(config.WebhookPath(dir), []byte(testWebhook+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile webhook: %v", err)
	}
	if err := state.NewStore(config.StatePath(dir)).Save(state.State{
		Initialized: true,
		LastError:   "previous post to " + testWebhook + " failed",
	}); err != nil {
		t.Fatalf("Save state: %v", err)
	}

	poster := &fakePoster{}
	var out, errBuf bytes.Buffer
	runner := Runner{
		Events:  fakeEvents{},
		SysInfo: fakeSysInfo{aclWarn: true},
		Poster:  poster,
		Now:     func() time.Time { return time.Date(2026, 11, 27, 16, 0, 0, 0, time.UTC) },
	}

	code := runner.Run(context.Background(), Options{
		DataDir:  dir,
		SendTest: true,
		ExePath:  `C:\Program Files\winupdate2hook\winupdate2hook.exe`,
		Stdout:   &out,
		Stderr:   &errBuf,
	})
	if code != 0 {
		t.Fatalf("Run() = %d, want 0 (stdout=%s stderr=%s)", code, out.String(), errBuf.String())
	}

	combined := out.String() + errBuf.String()
	if strings.Contains(combined, testSecretToken) {
		t.Fatalf("doctor leaked webhook secret token: %s", combined)
	}
	for _, want := range []string{
		"Webhook status     : OK (ID: 987654321098765432, token redacted)",
		"Windows 11 Pro 26H2 (26300.9711)",
		"WARN: non-admin users have read access",
		"Send test          : OK (delivered to Discord webhook ID 987654321098765432)",
	} {
		if !strings.Contains(combined, want) {
			t.Fatalf("output missing %q:\n%s", want, combined)
		}
	}
	if len(poster.payloads) != 1 || poster.payloads[0].Embeds[0].Color != discord.ColorInfo {
		t.Fatalf("unexpected test payload: %#v", poster.payloads)
	}
}

func TestDoctorMissingWebhookAndSendTestFailure(t *testing.T) {
	dir := t.TempDir()
	var out, errBuf bytes.Buffer
	runner := Runner{Events: fakeEvents{}, SysInfo: fakeSysInfo{}}
	if code := runner.Run(context.Background(), Options{DataDir: dir, Stdout: &out, Stderr: &errBuf}); code != 2 {
		t.Fatalf("missing webhook exit code = %d, want 2", code)
	}

	if err := os.WriteFile(config.WebhookPath(dir), []byte(testWebhook), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	runner.Poster = &fakePoster{err: errors.New("failed posting to " + testWebhook)}
	code := runner.Run(context.Background(), Options{DataDir: dir, SendTest: true, Stdout: &out, Stderr: &errBuf})
	if code != 1 {
		t.Fatalf("send-test failure exit code = %d, want 1", code)
	}
	if strings.Contains(errBuf.String(), testSecretToken) || !strings.Contains(errBuf.String(), "[REDACTED]") {
		t.Fatalf("send-test error leaked or missed redaction: %s", errBuf.String())
	}
}
