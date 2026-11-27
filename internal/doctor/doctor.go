// Package doctor implements secret-free diagnostics and optional Discord test delivery.
package doctor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/heliophane/winupdate2hook/internal/config"
	"github.com/heliophane/winupdate2hook/internal/discord"
	"github.com/heliophane/winupdate2hook/internal/eventlog"
	"github.com/heliophane/winupdate2hook/internal/redact"
	"github.com/heliophane/winupdate2hook/internal/state"
	"github.com/heliophane/winupdate2hook/internal/sysinfo"
	"github.com/heliophane/winupdate2hook/internal/version"
)

// Poster delivers a test webhook payload when --send-test is requested.
type Poster interface {
	Post(ctx context.Context, webhookURL string, payload discord.Payload) error
}

// Options configures a doctor diagnostic run.
type Options struct {
	DataDir  string
	SendTest bool
	ExePath  string
	Stdout   io.Writer
	Stderr   io.Writer
}

// Runner executes diagnostic checks using injected host/event/Discord dependencies.
type Runner struct {
	Events  eventlog.Reader
	SysInfo sysinfo.Inspector
	Poster  Poster
	Now     func() time.Time
}

func (r Runner) nowUTC() time.Time {
	if r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

// Run writes a secret-free diagnostic report and optionally delivers one test Discord message.
// Returns exit code 0 when healthy, 1 on test delivery failure or runtime errors, and 2 on invalid config/webhook.
func (r Runner) Run(ctx context.Context, opts Options) int {
	out := opts.Stdout
	if out == nil {
		out = os.Stdout
	}
	errOut := opts.Stderr
	if errOut == nil {
		errOut = os.Stderr
	}

	now := r.nowUTC()
	exePath := strings.TrimSpace(opts.ExePath)
	if exePath == "" {
		if p, err := os.Executable(); err == nil {
			exePath = p
		} else {
			exePath = "(unknown)"
		}
	}

	var host, osSummary, currentUser string
	var reboot sysinfo.RebootStatus
	var rebootErr error
	var tasks []sysinfo.TaskStatus
	var tasksErr error

	if r.SysInfo != nil {
		if h, err := r.SysInfo.Hostname(); err == nil {
			host = h
		} else {
			host = "(unavailable: " + err.Error() + ")"
		}
		if osInfo, err := r.SysInfo.OSVersion(); err == nil {
			osSummary = osInfo.Summary()
		} else {
			osSummary = "(unavailable: " + err.Error() + ")"
		}
		if u, err := r.SysInfo.CurrentUser(); err == nil {
			currentUser = u
		} else {
			currentUser = "(unavailable: " + err.Error() + ")"
		}
		reboot, rebootErr = r.SysInfo.RebootStatus()
		tasks, tasksErr = r.SysInfo.InspectTasks(ctx, `\winupdate2hook\`)
	}

	cfg, cfgErr := config.Load(opts.DataDir)
	webhookURL, webhookErr := config.LoadWebhook(opts.DataDir)

	fmt.Fprintln(out, "winupdate2hook doctor")
	fmt.Fprintln(out, strings.Repeat("=", 60))
	fmt.Fprintf(out, "Version            : %s\n", version.String())
	fmt.Fprintf(out, "Executable         : %s\n", exePath)
	fmt.Fprintf(out, "Data directory     : %s\n", opts.DataDir)
	fmt.Fprintf(out, "Hostname           : %s\n", host)
	fmt.Fprintf(out, "OS                 : %s\n", osSummary)
	fmt.Fprintf(out, "Current user       : %s\n", currentUser)

	channels := []string{eventlog.DefaultChannel}
	if cfgErr != nil {
		fmt.Fprintf(out, "Config status      : ERROR (%s)\n", redact.Secrets(cfgErr.Error(), webhookURL))
	} else {
		if len(cfg.LogChannels) > 0 {
			channels = cfg.LogChannels
		}
		displayHost := cfg.DisplayName
		if displayHost == "" {
			displayHost = "(unset; uses hostname)"
		}
		fmt.Fprintln(out, "Config status      : OK")
		fmt.Fprintf(out, "  Quiet period     : %s\n", cfg.QuietPeriod.Duration)
		fmt.Fprintf(out, "  Include Defender : %v\n", cfg.IncludeDefenderUpdates)
		fmt.Fprintf(out, "  Reboot reminder  : %s\n", cfg.RebootReminderAfter.Duration)
		fmt.Fprintf(out, "  Max install wait : %s\n", cfg.MaxInstallWait.Duration)
		fmt.Fprintf(out, "  HTTP timeout     : %s\n", cfg.HTTPTimeout.Duration)
		fmt.Fprintf(out, "  Discord username : %s\n", cfg.DiscordUsername)
		fmt.Fprintf(out, "  Display name     : %s\n", displayHost)
		fmt.Fprintf(out, "  Log channels     : %s\n", strings.Join(channels, ", "))
	}

	webhookID := redact.ExtractWebhookID(webhookURL)
	if webhookErr != nil {
		fmt.Fprintf(out, "Webhook status     : ERROR (%s)\n", redact.Secrets(webhookErr.Error(), webhookURL))
	} else {
		if webhookID == "" {
			webhookID = "unknown"
		}
		fmt.Fprintf(out, "Webhook status     : OK (ID: %s, token redacted)\n", webhookID)
	}

	// ACL checks.
	if r.SysInfo != nil {
		fmt.Fprintln(out, "Permissions (ACLs) :")
		aclTargets := []struct {
			label         string
			path          string
			expectPrivate bool
		}{
			{"webhook.url", config.WebhookPath(opts.DataDir), true},
			{"config.json", config.ConfigPath(opts.DataDir), true},
			{"state dir", config.StateDir(opts.DataDir), true},
			{"executable", exePath, false},
		}
		for _, target := range aclTargets {
			if target.path == "" || target.path == "(unknown)" {
				continue
			}
			rep, err := r.SysInfo.InspectACL(target.path, target.expectPrivate)
			if err != nil {
				fmt.Fprintf(out, "  %-16s : ERROR (%v)\n", target.label, err)
				continue
			}
			fmt.Fprintf(out, "  %-16s : %s\n", target.label, rep.Summary)
		}
	}

	// Event log channel probes.
	fmt.Fprintln(out, "Event Log channels :")
	channelError := false
	if r.Events == nil {
		fmt.Fprintln(out, "  (unavailable)")
	} else {
		for _, ch := range channels {
			if err := r.Events.CheckChannel(ctx, ch); err != nil {
				if errors.Is(err, eventlog.ErrUnsupportedPlatform) {
					fmt.Fprintf(out, "  %-16s : skipped (not running on Windows)\n", ch)
				} else {
					channelError = true
					fmt.Fprintf(out, "  %-16s : ERROR (%v)\n", ch, err)
				}
				continue
			}
			recID, recTime, err := r.Events.LatestRecordID(ctx, ch)
			if err != nil {
				channelError = true
				fmt.Fprintf(out, "  %-16s : ERROR (%v)\n", ch, err)
				continue
			}
			if recID == 0 {
				fmt.Fprintf(out, "  %-16s : readable (no matching events yet)\n", ch)
			} else {
				fmt.Fprintf(out, "  %-16s : readable (latest RecordID=%d at %s)\n", ch, recID, recTime.UTC().Format(time.RFC3339))
			}
		}
	}

	// Pending reboot check.
	switch {
	case rebootErr == nil && r.SysInfo != nil:
		if reboot.Pending {
			fmt.Fprintf(out, "Pending reboot     : YES (%s)\n", strings.Join(reboot.Sources, ", "))
		} else {
			fmt.Fprintln(out, "Pending reboot     : NO")
		}
	case errors.Is(rebootErr, sysinfo.ErrUnsupportedPlatform):
		fmt.Fprintln(out, "Pending reboot     : skipped (not running on Windows)")
	default:
		fmt.Fprintf(out, "Pending reboot     : ERROR (%v)\n", rebootErr)
	}

	// State summary.
	st, stExists, stErr := state.NewStore(config.StatePath(opts.DataDir)).Load()
	switch {
	case stErr != nil:
		fmt.Fprintf(out, "State file         : ERROR (%s)\n", redact.Secrets(stErr.Error(), webhookURL))
	case !stExists:
		fmt.Fprintln(out, "State file         : not initialized yet (first live run will set baseline)")
	default:
		fmt.Fprintf(out, "State file         : initialized=%v awaiting_reboot=%v failures=%d\n",
			st.Initialized, st.AwaitingReboot, st.ConsecutiveFailures)
		if !st.NextRetryAt.IsZero() {
			fmt.Fprintf(out, "  Next retry at    : %s\n", st.NextRetryAt.UTC().Format(time.RFC3339))
		}
		if st.LastError != "" {
			fmt.Fprintf(out, "  Last error       : %s\n", redact.Secrets(st.LastError, webhookURL))
		}
	}

	// Scheduled tasks summary.
	switch {
	case errors.Is(tasksErr, sysinfo.ErrUnsupportedPlatform):
		fmt.Fprintln(out, "Scheduled tasks    : skipped (not running on Windows)")
	case tasksErr != nil:
		fmt.Fprintf(out, "Scheduled tasks    : unavailable (%v)\n", tasksErr)
	case len(tasks) == 0:
		fmt.Fprintln(out, "Scheduled tasks    : none found under \\winupdate2hook\\")
	default:
		fmt.Fprintf(out, "Scheduled tasks    : %d found\n", len(tasks))
		for _, task := range tasks {
			fmt.Fprintf(out, "  %s : state=%s account=%s lastRun=%s lastResult=%s\n",
				task.Name, task.State, task.Account, task.LastRun, task.LastResult)
		}
	}

	if cfgErr != nil || webhookErr != nil {
		return 2
	}
	if channelError {
		return 1
	}

	if opts.SendTest {
		if r.Poster == nil {
			fmt.Fprintln(errOut, "winupdate2hook doctor --send-test: no Discord poster configured")
			return 1
		}
		effectiveHost := cfg.DisplayName
		if effectiveHost == "" {
			effectiveHost = host
		}
		payload := discord.BuildPayload(discord.Report{
			Kind:          discord.KindTest,
			Host:          effectiveHost,
			OSVersion:     osSummary,
			RebootPending: reboot.Pending,
			Timestamp:     now,
			Username:      cfg.DiscordUsername,
			SummaryNote:   "Test notification sent by winupdate2hook doctor --send-test.",
		})
		if err := r.Poster.Post(ctx, webhookURL, payload); err != nil {
			fmt.Fprintf(errOut, "winupdate2hook doctor --send-test failed: %s\n", redact.Secrets(err.Error(), webhookURL))
			return 1
		}
		fmt.Fprintf(out, "Send test          : OK (delivered to Discord webhook ID %s)\n", webhookID)
	}

	return 0
}
