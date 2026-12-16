package discord

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestBuildPayloadColorsAndAllowedMentions(t *testing.T) {
	ts := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name      string
		report    Report
		wantColor int
		wantTitle string
	}{
		{
			name: "success",
			report: Report{
				Kind:      KindSummary,
				Host:      "SRV01",
				Timestamp: ts,
				Installed: []UpdateItem{{Title: "Cumulative Update (KB5046617)"}},
			},
			wantColor: ColorSuccess,
			wantTitle: "Updates Installed",
		},
		{
			name: "reboot pending",
			report: Report{
				Kind:          KindSummary,
				Host:          "SRV01",
				RebootPending: true,
				Timestamp:     ts,
				Installed:     []UpdateItem{{Title: "Cumulative Update (KB5046617)"}},
			},
			wantColor: ColorReboot,
			wantTitle: "Installed, Reboot Required",
		},
		{
			name: "red wins over reboot and success",
			report: Report{
				Kind:          KindSummary,
				Host:          "SRV01",
				RebootPending: true,
				Timestamp:     ts,
				Installed:     []UpdateItem{{Title: "Update A"}},
				Failed:        []UpdateItem{{Title: "Update B", ErrorCode: "0x80070643"}},
			},
			wantColor: ColorFailure,
			wantTitle: "Failures Detected",
		},
		{
			name: "update complete post-reboot",
			report: Report{
				Kind:      KindUpdateComplete,
				Host:      "SRV01",
				Timestamp: ts,
				Installed: []UpdateItem{{Title: "Cumulative Update (KB5046617)"}},
			},
			wantColor: ColorSuccess,
			wantTitle: "Update Complete",
		},
		{
			name: "update complete with startup failure is red",
			report: Report{
				Kind:      KindUpdateComplete,
				Host:      "SRV01",
				Timestamp: ts,
				Installed: []UpdateItem{{Title: "Update A"}},
				Failed:    []UpdateItem{{Title: "Update C", ErrorCode: "0x800f0922"}},
			},
			wantColor: ColorFailure,
			wantTitle: "With Failures",
		},
		{
			name: "24h reboot reminder",
			report: Report{
				Kind:          KindRebootReminder,
				Host:          "SRV01",
				RebootPending: true,
				Timestamp:     ts,
				SummaryNote:   "Reboot has been pending for over 24h.",
			},
			wantColor: ColorReboot,
			wantTitle: "24h Reminder",
		},
		{
			name: "custom 12h reboot reminder",
			report: Report{
				Kind:          KindRebootReminder,
				Host:          "SRV01",
				RebootPending: true,
				Timestamp:     ts,
				ReminderAfter: 12 * time.Hour,
				SummaryNote:   "Reboot has been pending for over 12h.",
			},
			wantColor: ColorReboot,
			wantTitle: "12h Reminder",
		},
		{
			name: "doctor test",
			report: Report{
				Kind:        KindTest,
				Host:        "SRV01",
				Timestamp:   ts,
				SummaryNote: "Test message from winupdate2hook doctor --send-test.",
			},
			wantColor: ColorInfo,
			wantTitle: "Test Notification",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := BuildPayload(tc.report)
			if len(p.Embeds) != 1 {
				t.Fatalf("len(Embeds) = %d, want 1", len(p.Embeds))
			}
			e := p.Embeds[0]
			if e.Color != tc.wantColor {
				t.Fatalf("Color = 0x%X, want 0x%X", e.Color, tc.wantColor)
			}
			if !strings.Contains(e.Title, tc.wantTitle) {
				t.Fatalf("Title = %q, want substring %q", e.Title, tc.wantTitle)
			}

			raw, err := json.Marshal(p)
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			if !strings.Contains(string(raw), `"allowed_mentions":{"parse":[]}`) {
				t.Fatalf("payload JSON missing disabled allowed_mentions: %s", raw)
			}
		})
	}
}

func TestBuildPayloadLongListRespectsLimitsAndKeepsFailuresFirst(t *testing.T) {
	installed := make([]UpdateItem, 0, 120)
	for i := 0; i < 120; i++ {
		installed = append(installed, UpdateItem{
			Title: fmt.Sprintf("2026-11 Update %03d for Windows Server äöü 日本語 (KB500%04d)", i, i),
		})
	}
	failed := []UpdateItem{
		{Title: "Critical Security Patch", KB: "KB5049999", ErrorCode: "0x80070643"},
	}

	p := BuildPayload(Report{
		Kind:          KindSummary,
		Host:          strings.Repeat("HOST-", 30),
		OSVersion:     "Windows 11 Pro 24H2 (26100.2454)",
		RebootPending: true,
		Username:      strings.Repeat("bot", 40),
		Installed:     installed,
		Failed:        failed,
	})

	e := p.Embeds[0]
	if utf8.RuneCountInString(p.Username) > MaxUsernameRunes {
		t.Fatalf("Username too long: %d", utf8.RuneCountInString(p.Username))
	}
	if utf8.RuneCountInString(e.Title) > MaxTitleRunes {
		t.Fatalf("Title exceeds limit: %d", utf8.RuneCountInString(e.Title))
	}
	if utf8.RuneCountInString(e.Description) > MaxDescriptionRunes {
		t.Fatalf("Description exceeds limit: %d", utf8.RuneCountInString(e.Description))
	}
	if TotalEmbedRunes(e) > MaxEmbedTotalRunes {
		t.Fatalf("TotalEmbedRunes = %d, want <= %d", TotalEmbedRunes(e), MaxEmbedTotalRunes)
	}
	if !strings.Contains(e.Description, "Critical Security Patch") || !strings.Contains(e.Description, "0x80070643") {
		t.Fatalf("Failed update was dropped or missing error code: %q", e.Description)
	}
	if !strings.Contains(e.Description, "more update(s)") {
		t.Fatalf("Expected truncation indicator in description: %q", e.Description)
	}
}

func TestSanitizeUntrustedText(t *testing.T) {
	p := BuildPayload(Report{
		Kind:      KindSummary,
		Host:      "SRV01`\nFAKE",
		Installed: []UpdateItem{{Title: "Update ```\x00\r\nInjected line\t@everyone"}},
	})
	e := p.Embeds[0]
	if strings.Contains(e.Description, "`") || strings.Contains(e.Description, "\r") || strings.Contains(e.Description, "\x00") {
		t.Fatalf("Unsanitized characters in description: %q", e.Description)
	}
	if strings.Contains(e.Description, "\nInjected") {
		t.Fatalf("Newline injection succeeded in description: %q", e.Description)
	}
}
