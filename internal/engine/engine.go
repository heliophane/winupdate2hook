// Package engine implements the winupdate2hook state machine, quiet-period batching,
// Defender filtering, reboot tracking, and Discord delivery orchestration.
package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/heliophane/winupdate2hook/internal/config"
	"github.com/heliophane/winupdate2hook/internal/discord"
	"github.com/heliophane/winupdate2hook/internal/eventlog"
	"github.com/heliophane/winupdate2hook/internal/lock"
	"github.com/heliophane/winupdate2hook/internal/redact"
	"github.com/heliophane/winupdate2hook/internal/state"
	"github.com/heliophane/winupdate2hook/internal/sysinfo"
)

const (
	clockDriftTolerance = 30 * time.Second
	preBootSkew         = 5 * time.Second
	maxRetryBackoff     = 60 * time.Minute
	minRetryBackoff     = 5 * time.Minute
)

// Poster delivers built Discord webhook payloads.
type Poster interface {
	Post(ctx context.Context, webhookURL string, payload discord.Payload) error
}

// Options configures a single Engine.Run invocation.
type Options struct {
	DataDir string
	DryRun  bool
}

// Result describes the action taken by Engine.Run.
type Result struct {
	Action  string
	Payload *discord.Payload
	State   state.State
	Notes   []string
}

// Engine executes one short-lived check-and-report cycle.
type Engine struct {
	Config     config.Config
	WebhookURL string
	Store      *state.Store
	Locker     lock.Locker
	Events     eventlog.Reader
	SysInfo    sysinfo.Inspector
	Poster     Poster
	Now        func() time.Time
}

func (e *Engine) nowUTC() time.Time {
	if e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

func (e *Engine) channels() []string {
	if len(e.Config.LogChannels) > 0 {
		return e.Config.LogChannels
	}
	return []string{eventlog.DefaultChannel}
}

// Run performs one complete non-blocking evaluation and optional Discord post.
func (e *Engine) Run(ctx context.Context, opts Options) (Result, error) {
	if e.Store == nil || e.Events == nil || e.SysInfo == nil {
		return Result{}, errors.New("engine is missing required dependencies")
	}
	if !opts.DryRun {
		if e.Poster == nil {
			return Result{}, errors.New("engine is missing Discord poster")
		}
		if strings.TrimSpace(e.WebhookURL) == "" {
			return Result{}, errors.New("webhook URL is required")
		}
		if e.Locker != nil {
			handle, err := e.Locker.Acquire(config.LockPath(opts.DataDir))
			if err != nil {
				if errors.Is(err, lock.ErrLocked) {
					return Result{Action: "already_running"}, nil
				}
				return Result{}, fmt.Errorf("acquire run lock: %w", err)
			}
			defer func() { _ = handle.Close() }()
		}
	}

	now := e.nowUTC()
	channels := e.channels()

	st, exists, err := e.Store.Load()
	if err != nil {
		return Result{}, fmt.Errorf("load state: %w", err)
	}
	if st.Channels == nil {
		st.Channels = make(map[string]state.ChannelBookmark)
	}

	// First run: baseline current EventRecordIDs so historical updates are never posted.
	if !exists || !st.Initialized {
		return e.initializeBaseline(ctx, now, channels, opts.DryRun)
	}

	// Defer if a previous transient Discord failure set an active retry backoff.
	if !opts.DryRun && !st.NextRetryAt.IsZero() && now.Before(st.NextRetryAt) {
		return Result{
			Action: "waiting_retry_backoff",
			State:  st,
			Notes:  []string{fmt.Sprintf("retry deferred until %s", st.NextRetryAt.UTC().Format(time.RFC3339))},
		}, nil
	}

	queried, nextBookmarks, notes, err := e.queryChannels(ctx, channels, st.Channels)
	if err != nil {
		return Result{}, err
	}

	allEvents := eventlog.Deduplicate(queried)
	relevant, skippedDefender := filterRelevantEvents(allEvents, e.Config.IncludeDefenderUpdates)

	reboot, err := e.SysInfo.RebootStatus()
	if err != nil {
		return Result{}, fmt.Errorf("inspect pending reboot status: %w", err)
	}
	currentBoot, err := e.SysInfo.BootTime(now)
	if err != nil {
		return Result{}, fmt.Errorf("inspect system boot time: %w", err)
	}

	host := strings.TrimSpace(e.Config.DisplayName)
	if host == "" {
		if h, hErr := e.SysInfo.Hostname(); hErr == nil {
			host = h
		}
	}
	osSummary := ""
	if osInfo, osErr := e.SysInfo.OSVersion(); osErr == nil {
		osSummary = osInfo.Summary()
	}

	var completed19, failed20, started43 []eventlog.Event
	for _, ev := range relevant {
		switch ev.EventID {
		case eventlog.EventInstallSucceeded:
			completed19 = append(completed19, ev)
		case eventlog.EventInstallFailed:
			failed20 = append(failed20, ev)
		case eventlog.EventInstallStarted:
			started43 = append(started43, ev)
		}
	}

	unmatched43 := findUnmatchedStarted(started43, completed19, failed20)
	hasResultEvents := len(completed19) > 0 || len(failed20) > 0
	hasAnyRelevant := len(relevant) > 0

	// Branch A: previously reported pending reboot.
	if st.AwaitingReboot {
		return e.handleAwaitingReboot(
			ctx, opts, now, st, nextBookmarks, notes,
			host, osSummary, currentBoot, reboot,
			relevant, completed19, failed20, started43, unmatched43,
			skippedDefender, hasResultEvents, hasAnyRelevant,
		)
	}

	// Branch B: not currently awaiting reboot.
	if !reboot.Pending && hasAnyRelevant && hasPreBootEvents(relevant, currentBoot) {
		// Reboot occurred before the quiet period finished; wait only if fresh current-boot events are still settling.
		postBoot := eventsSinceBoot(relevant, currentBoot)
		if len(postBoot) > 0 {
			if activeInstallWait(findUnmatchedFromSlice(postBoot), now, e.Config.MaxInstallWait.Duration) {
				return Result{Action: "install_in_progress", State: st, Notes: notes}, nil
			}
			if !quietElapsed(latestTime(postBoot), now, e.Config.QuietPeriod.Duration) {
				return Result{Action: "waiting_quiet_period", State: st, Notes: notes}, nil
			}
		}

		installedItems, failedItems := eventsToReportItems(completed19, failed20)
		if len(installedItems) == 0 && len(failedItems) == 0 {
			installedItems = startedToItems(started43)
		}
		report := discord.Report{
			Kind:          discord.KindUpdateComplete,
			Host:          host,
			OSVersion:     osSummary,
			RebootPending: false,
			Timestamp:     now,
			Username:      e.Config.DiscordUsername,
			Installed:     installedItems,
			Failed:        failedItems,
		}
		return e.deliverAndCommit(ctx, opts, now, st, nextBookmarks, report, false, false, nil, notes)
	}

	if reboot.Pending {
		if !hasAnyRelevant {
			// Reboot flag exists with no related Windows Update events: post nothing and do not track reboot.
			return e.skipDefenderOrNoEvents(opts, now, st, nextBookmarks, skippedDefender, notes)
		}

		if !hasResultEvents && len(started43) > 0 {
			// Reboot flag appeared after Event 43 with no 19 or 20 yet.
			if !quietElapsed(latestTime(relevant), now, e.Config.QuietPeriod.Duration) {
				return Result{Action: "waiting_quiet_period", State: st, Notes: notes}, nil
			}
			items := startedToItems(started43)
			report := discord.Report{
				Kind:          discord.KindSummary,
				Host:          host,
				OSVersion:     osSummary,
				RebootPending: true,
				Timestamp:     now,
				Username:      e.Config.DiscordUsername,
				Installed:     items,
				SummaryNote:   "Reboot flag set after installation started; waiting for restart.",
			}
			pending := eventsToPending(started43)
			return e.deliverAndCommit(ctx, opts, now, st, nextBookmarks, report, true, false, pending, append(notes, "reboot flag after event 43"))
		}

		// Normal results with reboot flag pending.
		if !quietElapsed(latestTime(relevant), now, e.Config.QuietPeriod.Duration) {
			return Result{Action: "waiting_quiet_period", State: st, Notes: notes}, nil
		}
		installedItems, failedItems := eventsToReportItems(completed19, failed20)
		installedItems = mergeStartedItems(installedItems, unmatched43)
		pendingEvents := append(append([]eventlog.Event(nil), completed19...), failed20...)
		if len(unmatched43) > 0 {
			pendingEvents = append(pendingEvents, unmatched43...)
			notes = append(notes, "included staged install-started update(s) awaiting reboot")
		}
		report := discord.Report{
			Kind:          discord.KindSummary,
			Host:          host,
			OSVersion:     osSummary,
			RebootPending: true,
			Timestamp:     now,
			Username:      e.Config.DiscordUsername,
			Installed:     installedItems,
			Failed:        failedItems,
		}
		pending := eventsToPending(pendingEvents)
		return e.deliverAndCommit(ctx, opts, now, st, nextBookmarks, report, true, false, pending, notes)
	}

	// RebootPending == false and normal current-boot events.
	if !hasResultEvents {
		if len(started43) > 0 {
			if activeInstallWait(unmatched43, now, e.Config.MaxInstallWait.Duration) {
				return Result{Action: "install_in_progress", State: st, Notes: notes}, nil
			}
			// Stale Event 43 exceeded MaxInstallWait with no 19/20 and no reboot flag: advance past stale 43.
			return e.advanceBookmarksSilently(opts, now, st, nextBookmarks, "no_events", append(notes, "stale install-started event exceeded max_install_wait"))
		}
		return e.skipDefenderOrNoEvents(opts, now, st, nextBookmarks, skippedDefender, notes)
	}

	if activeInstallWait(unmatched43, now, e.Config.MaxInstallWait.Duration) {
		return Result{Action: "install_in_progress", State: st, Notes: notes}, nil
	}
	if !quietElapsed(latestTime(append(append([]eventlog.Event(nil), completed19...), failed20...)), now, e.Config.QuietPeriod.Duration) {
		return Result{Action: "waiting_quiet_period", State: st, Notes: notes}, nil
	}

	installedItems, failedItems := eventsToReportItems(completed19, failed20)
	report := discord.Report{
		Kind:          discord.KindSummary,
		Host:          host,
		OSVersion:     osSummary,
		RebootPending: false,
		Timestamp:     now,
		Username:      e.Config.DiscordUsername,
		Installed:     installedItems,
		Failed:        failedItems,
	}
	return e.deliverAndCommit(ctx, opts, now, st, nextBookmarks, report, false, false, nil, notes)
}

func (e *Engine) handleAwaitingReboot(
	ctx context.Context,
	opts Options,
	now time.Time,
	st state.State,
	nextBookmarks map[string]state.ChannelBookmark,
	notes []string,
	host, osSummary string,
	currentBoot time.Time,
	reboot sysinfo.RebootStatus,
	relevant, completed19, failed20, started43, unmatched43 []eventlog.Event,
	skippedDefender int,
	hasResultEvents, hasAnyRelevant bool,
) (Result, error) {
	rebootConfirmed := !reboot.Pending && isConfirmedReboot(st.RebootDetectedAt, st.RebootBootTime, currentBoot)

	if !reboot.Pending && rebootConfirmed {
		postBoot := eventsSinceBoot(relevant, currentBoot)
		if len(postBoot) > 0 {
			if activeInstallWait(findUnmatchedFromSlice(postBoot), now, e.Config.MaxInstallWait.Duration) {
				return Result{Action: "install_in_progress", State: st, Notes: notes}, nil
			}
			if !quietElapsed(latestTime(postBoot), now, e.Config.QuietPeriod.Duration) {
				return Result{Action: "waiting_quiet_period", State: st, Notes: notes}, nil
			}
		}

		installedItems, failedItems := eventsToReportItems(completed19, failed20)
		var noteText string
		if len(installedItems) == 0 && len(st.PendingUpdates) > 0 {
			installedItems = pendingToInstalledItems(st.PendingUpdates)
			noteText = "System reboot confirmed and pending reboot flags cleared."
		}

		report := discord.Report{
			Kind:          discord.KindUpdateComplete,
			Host:          host,
			OSVersion:     osSummary,
			RebootPending: false,
			Timestamp:     now,
			Username:      e.Config.DiscordUsername,
			Installed:     installedItems,
			Failed:        failedItems,
			SummaryNote:   noteText,
		}
		return e.deliverAndCommit(ctx, opts, now, st, nextBookmarks, report, false, true, nil, notes)
	}

	if reboot.Pending {
		// New updates arrived while awaiting reboot.
		if hasResultEvents {
			if !quietElapsed(latestTime(relevant), now, e.Config.QuietPeriod.Duration) {
				return Result{Action: "waiting_quiet_period", State: st, Notes: notes}, nil
			}
			installedItems, failedItems := eventsToReportItems(completed19, failed20)
			installedItems = mergeStartedItems(installedItems, unmatched43)
			newPending := append(append([]eventlog.Event(nil), completed19...), failed20...)
			if len(unmatched43) > 0 {
				newPending = append(newPending, unmatched43...)
				notes = append(notes, "included staged install-started update(s) awaiting reboot")
			}
			report := discord.Report{
				Kind:          discord.KindSummary,
				Host:          host,
				OSVersion:     osSummary,
				RebootPending: true,
				Timestamp:     now,
				Username:      e.Config.DiscordUsername,
				Installed:     installedItems,
				Failed:        failedItems,
				SummaryNote:   "Additional updates processed while reboot is still pending.",
			}
			mergedPending := append(append([]state.PendingUpdate(nil), st.PendingUpdates...), eventsToPending(newPending)...)
			return e.deliverAndCommit(ctx, opts, now, st, nextBookmarks, report, true, false, mergedPending, notes)
		}

		if len(started43) > 0 {
			if !quietElapsed(latestTime(relevant), now, e.Config.QuietPeriod.Duration) {
				return Result{Action: "waiting_quiet_period", State: st, Notes: notes}, nil
			}
			report := discord.Report{
				Kind:          discord.KindSummary,
				Host:          host,
				OSVersion:     osSummary,
				RebootPending: true,
				Timestamp:     now,
				Username:      e.Config.DiscordUsername,
				Installed:     startedToItems(started43),
				SummaryNote:   "Additional update installation started while reboot is still pending.",
			}
			mergedPending := append(append([]state.PendingUpdate(nil), st.PendingUpdates...), eventsToPending(started43)...)
			return e.deliverAndCommit(ctx, opts, now, st, nextBookmarks, report, true, false, mergedPending, notes)
		}

		// Check reboot reminder (sent once, never repeated).
		if !st.RebootReminderSent && !st.RebootDetectedAt.IsZero() && now.Sub(st.RebootDetectedAt) >= e.Config.RebootReminderAfter.Duration {
			reminderDur := e.Config.RebootReminderAfter.Duration
			note := "Pending reboot flags have remained set for over 24 hours without a confirmed reboot."
			if reminderDur > 0 && reminderDur != 24*time.Hour {
				note = fmt.Sprintf("Pending reboot flags have remained set for over %s without a confirmed reboot.", discord.FormatReminderDuration(reminderDur))
			}
			report := discord.Report{
				Kind:          discord.KindRebootReminder,
				Host:          host,
				OSVersion:     osSummary,
				RebootPending: true,
				Timestamp:     now,
				Username:      e.Config.DiscordUsername,
				Installed:     pendingToInstalledItems(st.PendingUpdates),
				SummaryNote:   note,
				ReminderAfter: reminderDur,
			}
			return e.deliverReminderAndCommit(ctx, opts, now, st, nextBookmarks, report, notes)
		}

		if skippedDefender > 0 {
			return e.advanceBookmarksSilently(opts, now, st, nextBookmarks, "defender_skipped", notes)
		}
		return Result{Action: "awaiting_reboot", State: st, Notes: notes}, nil
	}

	// !reboot.Pending && !rebootConfirmed: flags cleared without a confirmed reboot.
	// Never send "update complete" without confirming a real reboot.
	if hasResultEvents {
		if activeInstallWait(unmatched43, now, e.Config.MaxInstallWait.Duration) {
			return Result{Action: "install_in_progress", State: st, Notes: notes}, nil
		}
		if !quietElapsed(latestTime(relevant), now, e.Config.QuietPeriod.Duration) {
			return Result{Action: "waiting_quiet_period", State: st, Notes: notes}, nil
		}
		installedItems, failedItems := eventsToReportItems(completed19, failed20)
		report := discord.Report{
			Kind:          discord.KindSummary,
			Host:          host,
			OSVersion:     osSummary,
			RebootPending: false,
			Timestamp:     now,
			Username:      e.Config.DiscordUsername,
			Installed:     installedItems,
			Failed:        failedItems,
		}
		return e.deliverAndCommit(ctx, opts, now, st, nextBookmarks, report, false, false, st.PendingUpdates, append(notes, "reboot flags clear without confirmed reboot"))
	}

	if skippedDefender > 0 {
		return e.advanceBookmarksSilently(opts, now, st, nextBookmarks, "defender_skipped", notes)
	}
	return Result{Action: "awaiting_reboot", State: st, Notes: append(notes, "reboot flags cleared without confirmed reboot")}, nil
}

func (e *Engine) initializeBaseline(ctx context.Context, now time.Time, channels []string, dryRun bool) (Result, error) {
	bookmarks := make(map[string]state.ChannelBookmark, len(channels))
	for _, ch := range channels {
		latestID, latestTime, err := e.Events.LatestRecordID(ctx, ch)
		if err != nil {
			return Result{}, fmt.Errorf("baseline channel %q: %w", ch, err)
		}
		bookmarks[ch] = state.ChannelBookmark{
			LastRecordID: latestID,
			LastEventUTC: latestTime,
		}
	}

	next := state.State{
		SchemaVersion: state.CurrentSchemaVersion,
		Initialized:   true,
		InitializedAt: now,
		Channels:      bookmarks,
		UpdatedAt:     now,
	}

	if dryRun {
		return Result{
			Action: "baseline_initialized",
			State:  next,
			Notes:  []string{"dry-run: initial baseline computed without writing state.json"},
		}, nil
	}

	if err := e.Store.Save(next); err != nil {
		return Result{}, fmt.Errorf("save baseline state: %w", err)
	}
	return Result{Action: "baseline_initialized", State: next}, nil
}

func (e *Engine) queryChannels(
	ctx context.Context,
	channels []string,
	prevBookmarks map[string]state.ChannelBookmark,
) ([]eventlog.Event, map[string]state.ChannelBookmark, []string, error) {
	nextBookmarks := make(map[string]state.ChannelBookmark, len(prevBookmarks))
	for k, v := range prevBookmarks {
		nextBookmarks[k] = v
	}

	var all []eventlog.Event
	var notes []string

	for _, ch := range channels {
		bm := prevBookmarks[ch]
		latestID, _, err := e.Events.LatestRecordID(ctx, ch)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("check latest record ID on %q: %w", ch, err)
		}

		afterID := bm.LastRecordID
		logCleared := bm.LastRecordID > 0 && latestID > 0 && latestID < bm.LastRecordID
		if logCleared {
			afterID = 0
			notes = append(notes, fmt.Sprintf("event log %s appears cleared/rotated (latest %d < bookmark %d); recovering from timestamp", ch, latestID, bm.LastRecordID))
		}

		evs, err := e.Events.QueryAfter(ctx, ch, afterID)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("query channel %q: %w", ch, err)
		}

		maxRec := bm.LastRecordID
		maxTime := bm.LastEventUTC
		if logCleared {
			maxRec = 0
		}

		for _, ev := range evs {
			if logCleared && !bm.LastEventUTC.IsZero() && !ev.TimeCreated.After(bm.LastEventUTC) {
				if ev.RecordID > maxRec {
					maxRec = ev.RecordID
				}
				continue
			}
			all = append(all, ev)
			if ev.RecordID > maxRec {
				maxRec = ev.RecordID
			}
			if ev.TimeCreated.After(maxTime) {
				maxTime = ev.TimeCreated
			}
		}

		if logCleared && latestID > maxRec {
			maxRec = latestID
		}
		nextBookmarks[ch] = state.ChannelBookmark{
			LastRecordID: maxRec,
			LastEventUTC: maxTime,
		}
	}

	return all, nextBookmarks, notes, nil
}

func (e *Engine) skipDefenderOrNoEvents(
	opts Options,
	now time.Time,
	st state.State,
	nextBookmarks map[string]state.ChannelBookmark,
	skippedDefender int,
	notes []string,
) (Result, error) {
	if skippedDefender > 0 {
		return e.advanceBookmarksSilently(opts, now, st, nextBookmarks, "defender_skipped", notes)
	}
	return Result{Action: "no_events", State: st, Notes: notes}, nil
}

func (e *Engine) advanceBookmarksSilently(
	opts Options,
	now time.Time,
	st state.State,
	nextBookmarks map[string]state.ChannelBookmark,
	action string,
	notes []string,
) (Result, error) {
	next := st
	next.Channels = nextBookmarks
	next.UpdatedAt = now
	if opts.DryRun {
		return Result{Action: action, State: next, Notes: append(notes, "dry-run: state not persisted")}, nil
	}
	if err := e.Store.Save(next); err != nil {
		return Result{}, fmt.Errorf("save state: %w", err)
	}
	return Result{Action: action, State: next, Notes: notes}, nil
}

func (e *Engine) deliverAndCommit(
	ctx context.Context,
	opts Options,
	now time.Time,
	st state.State,
	nextBookmarks map[string]state.ChannelBookmark,
	report discord.Report,
	enterReboot bool,
	clearReboot bool,
	pendingUpdates []state.PendingUpdate,
	notes []string,
) (Result, error) {
	payload := discord.BuildPayload(report)
	if opts.DryRun {
		return Result{
			Action:  "dry_run",
			Payload: &payload,
			State:   st,
			Notes:   append(notes, "dry-run: message built; Discord POST and state update skipped"),
		}, nil
	}

	if err := e.Poster.Post(ctx, e.WebhookURL, payload); err != nil {
		failedState, saveErr := e.recordFailure(now, st, err)
		if saveErr != nil {
			return Result{State: st}, fmt.Errorf("%w (additionally failed to save retry state: %v)", err, saveErr)
		}
		return Result{State: failedState}, err
	}

	next := st
	next.SchemaVersion = state.CurrentSchemaVersion
	next.Channels = nextBookmarks
	next.ConsecutiveFailures = 0
	next.NextRetryAt = time.Time{}
	next.LastError = ""
	next.UpdatedAt = now

	switch {
	case clearReboot:
		next.AwaitingReboot = false
		next.RebootDetectedAt = time.Time{}
		next.RebootBootTime = time.Time{}
		next.RebootReminderSent = false
		next.PendingUpdates = nil
	case enterReboot:
		if !st.AwaitingReboot {
			next.AwaitingReboot = true
			next.RebootDetectedAt = now
			if boot, bErr := e.SysInfo.BootTime(now); bErr == nil {
				next.RebootBootTime = boot
			}
			next.RebootReminderSent = false
		}
		next.PendingUpdates = pendingUpdates
	default:
		next.PendingUpdates = pendingUpdates
	}

	if err := e.Store.Save(next); err != nil {
		return Result{Payload: &payload, State: st}, fmt.Errorf("discord accepted post, but save state failed: %w", err)
	}
	return Result{
		Action:  "posted",
		Payload: &payload,
		State:   next,
		Notes:   notes,
	}, nil
}

func (e *Engine) deliverReminderAndCommit(
	ctx context.Context,
	opts Options,
	now time.Time,
	st state.State,
	nextBookmarks map[string]state.ChannelBookmark,
	report discord.Report,
	notes []string,
) (Result, error) {
	payload := discord.BuildPayload(report)
	if opts.DryRun {
		return Result{
			Action:  "dry_run",
			Payload: &payload,
			State:   st,
			Notes:   append(notes, "dry-run: 24h reboot reminder built; Discord POST and state update skipped"),
		}, nil
	}

	if err := e.Poster.Post(ctx, e.WebhookURL, payload); err != nil {
		failedState, saveErr := e.recordFailure(now, st, err)
		if saveErr != nil {
			return Result{State: st}, fmt.Errorf("%w (additionally failed to save retry state: %v)", err, saveErr)
		}
		return Result{State: failedState}, err
	}

	next := st
	next.Channels = nextBookmarks
	next.RebootReminderSent = true
	next.ConsecutiveFailures = 0
	next.NextRetryAt = time.Time{}
	next.LastError = ""
	next.UpdatedAt = now

	if err := e.Store.Save(next); err != nil {
		return Result{Payload: &payload, State: st}, fmt.Errorf("discord accepted reminder, but save state failed: %w", err)
	}
	return Result{Action: "posted", Payload: &payload, State: next, Notes: notes}, nil
}

func (e *Engine) recordFailure(now time.Time, st state.State, postErr error) (state.State, error) {
	next := st
	next.ConsecutiveFailures++
	next.LastError = redact.Secrets(postErr.Error(), e.WebhookURL)
	next.UpdatedAt = now

	backoff := minRetryBackoff << uint(minInt(next.ConsecutiveFailures-1, 4))
	if backoff > maxRetryBackoff {
		backoff = maxRetryBackoff
	}
	var de *discord.DeliveryError
	if errors.As(postErr, &de) && de.RetryAfter > backoff {
		backoff = de.RetryAfter
	}
	next.NextRetryAt = now.Add(backoff)

	if err := e.Store.Save(next); err != nil {
		return st, err
	}
	return next, nil
}

func filterRelevantEvents(events []eventlog.Event, includeDefender bool) ([]eventlog.Event, int) {
	var relevant []eventlog.Event
	skipped := 0
	for _, ev := range events {
		if ev.EventID != eventlog.EventInstallSucceeded && ev.EventID != eventlog.EventInstallFailed && ev.EventID != eventlog.EventInstallStarted {
			continue
		}
		// Never skip failures (Event 20), even for KB2267602.
		if ev.EventID != eventlog.EventInstallFailed && !includeDefender && eventlog.IsDefenderDefinition(ev) {
			skipped++
			continue
		}
		relevant = append(relevant, ev)
	}
	return relevant, skipped
}

func findUnmatchedStarted(started43, completed19, failed20 []eventlog.Event) []eventlog.Event {
	var unmatched []eventlog.Event
	for _, s := range started43 {
		matched := false
		for _, c := range completed19 {
			if eventMatchesStart(s, c) {
				matched = true
				break
			}
		}
		if !matched {
			for _, f := range failed20 {
				if eventMatchesStart(s, f) {
					matched = true
					break
				}
			}
		}
		if !matched {
			unmatched = append(unmatched, s)
		}
	}
	return unmatched
}

func findUnmatchedFromSlice(evs []eventlog.Event) []eventlog.Event {
	var s43, c19, f20 []eventlog.Event
	for _, ev := range evs {
		switch ev.EventID {
		case eventlog.EventInstallStarted:
			s43 = append(s43, ev)
		case eventlog.EventInstallSucceeded:
			c19 = append(c19, ev)
		case eventlog.EventInstallFailed:
			f20 = append(f20, ev)
		}
	}
	return findUnmatchedStarted(s43, c19, f20)
}

func eventMatchesStart(start, done eventlog.Event) bool {
	if done.TimeCreated.Before(start.TimeCreated.Add(-preBootSkew)) {
		return false
	}
	sg := strings.Trim(strings.ToLower(strings.TrimSpace(start.UpdateGUID)), "{}")
	dg := strings.Trim(strings.ToLower(strings.TrimSpace(done.UpdateGUID)), "{}")
	if sg != "" && dg != "" {
		return sg == dg && strings.TrimSpace(start.UpdateRevision) == strings.TrimSpace(done.UpdateRevision)
	}
	return strings.EqualFold(strings.TrimSpace(start.UpdateTitle), strings.TrimSpace(done.UpdateTitle))
}

func isConfirmedReboot(rebootDetectedAt, prevBoot, currentBoot time.Time) bool {
	if prevBoot.IsZero() || currentBoot.IsZero() {
		return false
	}
	if currentBoot.Sub(prevBoot) <= clockDriftTolerance {
		return false
	}
	if !rebootDetectedAt.IsZero() && currentBoot.Before(rebootDetectedAt.Add(-clockDriftTolerance)) {
		return false
	}
	return true
}

func hasPreBootEvents(evs []eventlog.Event, currentBoot time.Time) bool {
	if currentBoot.IsZero() {
		return false
	}
	cutoff := currentBoot.Add(-preBootSkew)
	for _, ev := range evs {
		if ev.TimeCreated.Before(cutoff) {
			return true
		}
	}
	return false
}

func eventsSinceBoot(evs []eventlog.Event, currentBoot time.Time) []eventlog.Event {
	if currentBoot.IsZero() {
		return evs
	}
	cutoff := currentBoot.Add(-preBootSkew)
	var out []eventlog.Event
	for _, ev := range evs {
		if !ev.TimeCreated.Before(cutoff) {
			out = append(out, ev)
		}
	}
	return out
}

func activeInstallWait(unmatched43 []eventlog.Event, now time.Time, maxWait time.Duration) bool {
	if len(unmatched43) == 0 {
		return false
	}
	newest := latestTime(unmatched43)
	// Treat timestamps significantly ahead of now (backward RTC/NTP step) as settled rather than stalling.
	if newest.After(now.Add(clockDriftTolerance)) {
		return false
	}
	return now.Sub(newest) < maxWait
}

func quietElapsed(refTime, now time.Time, quiet time.Duration) bool {
	if refTime.IsZero() {
		return true
	}
	// If refTime is well ahead of now (e.g. a backward NTP/RTC clock step after boot), do not stall.
	if refTime.After(now.Add(clockDriftTolerance)) {
		return true
	}
	return now.Sub(refTime) >= quiet
}

func latestTime(evs []eventlog.Event) time.Time {
	var latest time.Time
	for _, ev := range evs {
		if ev.TimeCreated.After(latest) {
			latest = ev.TimeCreated
		}
	}
	return latest
}

func eventsToReportItems(completed19, failed20 []eventlog.Event) (installed, failed []discord.UpdateItem) {
	for _, ev := range completed19 {
		installed = append(installed, discord.UpdateItem{
			Title: ev.UpdateTitle,
			KB:    ev.KB,
		})
	}
	for _, ev := range failed20 {
		failed = append(failed, discord.UpdateItem{
			Title:     ev.UpdateTitle,
			KB:        ev.KB,
			ErrorCode: ev.ErrorCode,
		})
	}
	return installed, failed
}

func startedToItems(started43 []eventlog.Event) []discord.UpdateItem {
	items := make([]discord.UpdateItem, 0, len(started43))
	for _, ev := range started43 {
		items = append(items, discord.UpdateItem{
			Title: ev.UpdateTitle,
			KB:    ev.KB,
		})
	}
	return items
}

func mergeStartedItems(installed []discord.UpdateItem, unmatched43 []eventlog.Event) []discord.UpdateItem {
	if len(unmatched43) == 0 {
		return installed
	}
	seen := make(map[string]struct{}, len(installed)+len(unmatched43))
	for _, item := range installed {
		key := strings.ToLower(strings.TrimSpace(item.Title))
		if key != "" {
			seen[key] = struct{}{}
		}
	}
	for _, ev := range unmatched43 {
		key := strings.ToLower(strings.TrimSpace(ev.UpdateTitle))
		if key != "" {
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
		}
		installed = append(installed, discord.UpdateItem{
			Title: ev.UpdateTitle,
			KB:    ev.KB,
		})
	}
	return installed
}

func eventsToPending(evs []eventlog.Event) []state.PendingUpdate {
	out := make([]state.PendingUpdate, 0, len(evs))
	for _, ev := range evs {
		out = append(out, state.PendingUpdate{
			EventID:        ev.EventID,
			Channel:        ev.Channel,
			RecordID:       ev.RecordID,
			TimeCreatedUTC: ev.TimeCreated,
			Title:          ev.UpdateTitle,
			KB:             ev.KB,
			UpdateGUID:     ev.UpdateGUID,
			Revision:       ev.UpdateRevision,
			ErrorCode:      ev.ErrorCode,
		})
	}
	return out
}

func pendingToInstalledItems(pending []state.PendingUpdate) []discord.UpdateItem {
	seen := make(map[string]struct{}, len(pending))
	var items []discord.UpdateItem
	for _, p := range pending {
		if p.EventID == eventlog.EventInstallFailed {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(p.Title))
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		items = append(items, discord.UpdateItem{
			Title: p.Title,
			KB:    p.KB,
		})
	}
	return items
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
