// Package discord builds Discord webhook embed payloads and handles HTTP delivery with rate limits and secret redaction.
package discord

import (
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Discord embed color constants.
const (
	ColorSuccess = 0x57F287 // Green
	ColorReboot  = 0xFEE75C // Yellow
	ColorFailure = 0xED4245 // Red (always wins when failures are present)
	ColorInfo    = 0x5865F2 // Blurple (test messages)
)

// Discord embed length limits measured in Unicode code points (runes).
const (
	MaxTitleRunes       = 256
	MaxDescriptionRunes = 4096
	MaxFieldNameRunes   = 256
	MaxFieldValueRunes  = 1024
	MaxFooterRunes      = 2048
	MaxAuthorRunes      = 256
	MaxFields           = 25
	MaxEmbedTotalRunes  = 6000
	MaxUsernameRunes    = 80
)

// ReportKind distinguishes the lifecycle notification variants.
type ReportKind string

const (
	KindSummary        ReportKind = "summary"
	KindUpdateComplete ReportKind = "update_complete"
	KindRebootReminder ReportKind = "reboot_reminder"
	KindTest           ReportKind = "test"
)

// UpdateItem represents a single installed or failed update entry for embed rendering.
type UpdateItem struct {
	Title     string
	KB        string
	ErrorCode string
}

// Report contains the logical notification inputs rendered into a Discord payload.
type Report struct {
	Kind          ReportKind
	Host          string
	OSVersion     string
	RebootPending bool
	Timestamp     time.Time
	Username      string
	Installed     []UpdateItem
	Failed        []UpdateItem
	SummaryNote   string
	ReminderAfter time.Duration
}

// AllowedMentions disables Discord @everyone/@here/user/role pings.
type AllowedMentions struct {
	Parse []string `json:"parse"`
}

// EmbedAuthor maps to Discord's embed.author object.
type EmbedAuthor struct {
	Name string `json:"name"`
}

// EmbedField maps to Discord's embed.fields[] entries.
type EmbedField struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline,omitempty"`
}

// EmbedFooter maps to Discord's embed.footer object.
type EmbedFooter struct {
	Text string `json:"text"`
}

// Embed maps to a single Discord embed object.
type Embed struct {
	Title       string       `json:"title,omitempty"`
	Description string       `json:"description,omitempty"`
	Color       int          `json:"color"`
	Fields      []EmbedField `json:"fields,omitempty"`
	Author      *EmbedAuthor `json:"author,omitempty"`
	Footer      *EmbedFooter `json:"footer,omitempty"`
	Timestamp   string       `json:"timestamp,omitempty"`
}

// Payload is the JSON body posted to a Discord webhook endpoint.
type Payload struct {
	Username        string          `json:"username,omitempty"`
	AllowedMentions AllowedMentions `json:"allowed_mentions"`
	Embeds          []Embed         `json:"embeds"`
}

// SanitizeLine strips control characters and newlines from untrusted event text
// so it cannot inject extra lines or break Discord markdown formatting.
func SanitizeLine(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for _, r := range s {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			if !lastSpace && b.Len() > 0 {
				b.WriteByte(' ')
				lastSpace = true
			}
		case r == '`':
			b.WriteByte('\'')
			lastSpace = false
		case unicode.IsControl(r):
			continue
		case r == ' ':
			if !lastSpace && b.Len() > 0 {
				b.WriteByte(' ')
				lastSpace = true
			}
		default:
			b.WriteRune(r)
			lastSpace = false
		}
	}
	return strings.TrimSpace(b.String())
}

// SanitizeInline prepares untrusted values for safe rendering inside single-line inline code spans.
func SanitizeInline(s string) string {
	cleaned := SanitizeLine(s)
	return strings.ReplaceAll(cleaned, "`", "")
}

// TruncateRunes truncates s to at most maxRunes Unicode code points,
// appending "..." when truncation occurs (if maxRunes >= 3).
func TruncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	if maxRunes <= 3 {
		runes := []rune(s)
		return string(runes[:maxRunes])
	}
	runes := []rune(s)
	return string(runes[:maxRunes-3]) + "..."
}

// TotalEmbedRunes computes the total text length across all Discord-counted embed fields.
func TotalEmbedRunes(e Embed) int {
	total := utf8.RuneCountInString(e.Title) + utf8.RuneCountInString(e.Description)
	if e.Author != nil {
		total += utf8.RuneCountInString(e.Author.Name)
	}
	if e.Footer != nil {
		total += utf8.RuneCountInString(e.Footer.Text)
	}
	for _, f := range e.Fields {
		total += utf8.RuneCountInString(f.Name) + utf8.RuneCountInString(f.Value)
	}
	return total
}

// BuildPayload constructs a Discord webhook payload obeying all Discord character limits
// and disabling all mentions.
func BuildPayload(r Report) Payload {
	username := SanitizeLine(r.Username)
	if username == "" {
		username = "winupdate2hook"
	}
	username = TruncateRunes(username, MaxUsernameRunes)

	host := SanitizeInline(r.Host)
	osVer := SanitizeInline(r.OSVersion)

	color := pickColor(r)
	title := TruncateRunes(pickTitle(r), MaxTitleRunes)

	var author *EmbedAuthor
	if host != "" {
		authorText := "Host: " + host
		if osVer != "" {
			authorText += " • " + osVer
		}
		author = &EmbedAuthor{
			Name: TruncateRunes(authorText, MaxAuthorRunes),
		}
	}

	fields := buildFields(r, host, osVer)

	footerText := "winupdate2hook"
	if host != "" {
		footerText += " • " + host
	}
	footer := &EmbedFooter{
		Text: TruncateRunes(footerText, MaxFooterRunes),
	}

	embed := Embed{
		Title:  title,
		Color:  color,
		Fields: fields,
		Author: author,
		Footer: footer,
	}
	if !r.Timestamp.IsZero() {
		embed.Timestamp = r.Timestamp.UTC().Format(time.RFC3339)
	}

	overhead := TotalEmbedRunes(embed)
	descBudget := MaxEmbedTotalRunes - overhead
	if descBudget > MaxDescriptionRunes {
		descBudget = MaxDescriptionRunes
	}
	if descBudget < 1 {
		descBudget = 1
	}

	embed.Description = formatDescription(r, descBudget)

	// Final invariant guard: clamp description if needed to guarantee <= MaxEmbedTotalRunes.
	if over := TotalEmbedRunes(embed) - MaxEmbedTotalRunes; over > 0 {
		keep := utf8.RuneCountInString(embed.Description) - over
		if keep < 0 {
			keep = 0
		}
		embed.Description = TruncateRunes(embed.Description, keep)
	}

	return Payload{
		Username:        username,
		AllowedMentions: AllowedMentions{Parse: []string{}},
		Embeds:          []Embed{embed},
	}
}

func pickColor(r Report) int {
	if len(r.Failed) > 0 {
		return ColorFailure
	}
	switch r.Kind {
	case KindTest:
		return ColorInfo
	case KindRebootReminder:
		return ColorReboot
	default:
		if r.RebootPending {
			return ColorReboot
		}
		return ColorSuccess
	}
}

func pickTitle(r Report) string {
	hasFail := len(r.Failed) > 0
	switch r.Kind {
	case KindTest:
		return "winupdate2hook — Test Notification"
	case KindUpdateComplete:
		if hasFail {
			return "Windows Update — Update Complete (With Failures)"
		}
		return "Windows Update — Update Complete"
	case KindRebootReminder:
		if hasFail {
			return "Windows Update — Reboot Still Required (Failures Logged)"
		}
		label := "24h"
		if r.ReminderAfter > 0 && r.ReminderAfter != 24*time.Hour {
			label = FormatReminderDuration(r.ReminderAfter)
		}
		return fmt.Sprintf("Windows Update — Reboot Still Required (%s Reminder)", label)
	default:
		if hasFail && r.RebootPending {
			return "Windows Update — Failures Detected (Reboot Required)"
		}
		if hasFail {
			return "Windows Update — Update Failures Detected"
		}
		if r.RebootPending {
			return "Windows Update — Installed, Reboot Required"
		}
		return "Windows Update — Updates Installed"
	}
}

func buildFields(r Report, host, osVer string) []EmbedField {
	fields := make([]EmbedField, 0, 4)

	if host != "" {
		fields = append(fields, EmbedField{
			Name:   "Host",
			Value:  TruncateRunes("`"+host+"`", MaxFieldValueRunes),
			Inline: true,
		})
	}
	if osVer != "" {
		fields = append(fields, EmbedField{
			Name:   "OS",
			Value:  TruncateRunes("`"+osVer+"`", MaxFieldValueRunes),
			Inline: true,
		})
	}

	var rebootVal string
	switch {
	case r.Kind == KindTest:
		if r.RebootPending {
			rebootVal = "Pending"
		} else {
			rebootVal = "Not required"
		}
	case r.Kind == KindUpdateComplete && !r.RebootPending:
		rebootVal = "Cleared (reboot confirmed)"
	case r.RebootPending:
		rebootVal = "Required"
	default:
		rebootVal = "Not required"
	}
	fields = append(fields, EmbedField{
		Name:   "Reboot",
		Value:  rebootVal,
		Inline: true,
	})

	if r.Kind != KindTest {
		summaryVal := fmt.Sprintf("%d installed, %d failed", len(r.Installed), len(r.Failed))
		fields = append(fields, EmbedField{
			Name:   "Summary",
			Value:  summaryVal,
			Inline: true,
		})
	}

	if len(fields) > MaxFields {
		fields = fields[:MaxFields]
	}
	return fields
}

func formatDescription(r Report, maxRunes int) string {
	var b strings.Builder

	note := SanitizeLine(r.SummaryNote)
	lines := make([]string, 0, len(r.Failed)+len(r.Installed))

	// List failed updates FIRST so long update lists never truncate failures away.
	for _, item := range r.Failed {
		lines = append(lines, formatFailedLine(item))
	}
	for _, item := range r.Installed {
		lines = append(lines, formatInstalledLine(item))
	}

	if len(lines) == 0 {
		if note != "" {
			return TruncateRunes(note, maxRunes)
		}
		return "(no update details)"
	}

	used := 0
	if note != "" {
		prefix := note + "\n\n"
		if utf8.RuneCountInString(prefix) < maxRunes-32 {
			b.WriteString(prefix)
			used = utf8.RuneCountInString(prefix)
		} else {
			return TruncateRunes(note, maxRunes)
		}
	}

	for i, line := range lines {
		sep := ""
		if i > 0 {
			sep = "\n"
		}
		remainingAfter := len(lines) - (i + 1)
		overflowSuffix := ""
		if remainingAfter > 0 {
			overflowSuffix = fmt.Sprintf("\n... and %d more update(s)", remainingAfter)
		}

		candidateRunes := utf8.RuneCountInString(sep) + utf8.RuneCountInString(line)
		suffixRunes := utf8.RuneCountInString(overflowSuffix)

		if used+candidateRunes+suffixRunes > maxRunes {
			if i == 0 {
				// Always show at least the highest-priority item (e.g. first failure), truncated if gigantic.
				avail := maxRunes - used - utf8.RuneCountInString(overflowSuffix)
				if avail > 10 {
					b.WriteString(TruncateRunes(line, avail))
					if remainingAfter > 0 {
						b.WriteString(overflowSuffix)
					}
					return b.String()
				}
			}
			moreMsg := fmt.Sprintf("... and %d more update(s)", len(lines)-i)
			if i > 0 {
				moreMsg = "\n" + moreMsg
			}
			b.WriteString(TruncateRunes(moreMsg, maxRunes-used))
			return b.String()
		}

		b.WriteString(sep)
		b.WriteString(line)
		used += candidateRunes
	}

	return b.String()
}

func formatFailedLine(item UpdateItem) string {
	title := SanitizeLine(item.Title)
	if title == "" {
		title = "(unnamed update)"
	}
	title = TruncateRunes(title, 220)

	kb := SanitizeInline(item.KB)
	errCode := SanitizeInline(item.ErrorCode)

	var b strings.Builder
	b.WriteString("❌ **")
	b.WriteString(strings.ReplaceAll(title, "*", ""))
	b.WriteString("**")
	if kb != "" && !strings.Contains(strings.ToUpper(title), strings.ToUpper(kb)) {
		b.WriteString(" [")
		b.WriteString(kb)
		b.WriteString("]")
	}
	if errCode != "" {
		b.WriteString(" (Error: `")
		b.WriteString(errCode)
		b.WriteString("`)")
	}
	return b.String()
}

func formatInstalledLine(item UpdateItem) string {
	title := SanitizeLine(item.Title)
	if title == "" {
		title = "(unnamed update)"
	}
	title = TruncateRunes(title, 220)

	kb := SanitizeInline(item.KB)
	if kb != "" && !strings.Contains(strings.ToUpper(title), strings.ToUpper(kb)) {
		return "✅ " + title + " [" + kb + "]"
	}
	return "✅ " + title
}

// FormatReminderDuration formats a reboot reminder interval compactly (e.g. "12h", "24h", "45m").
func FormatReminderDuration(d time.Duration) string {
	if d <= 0 {
		return "24h"
	}
	if d%time.Hour == 0 {
		return fmt.Sprintf("%dh", int(d/time.Hour))
	}
	if d < time.Hour && d%time.Minute == 0 {
		return fmt.Sprintf("%dm", int(d/time.Minute))
	}
	return d.String()
}
