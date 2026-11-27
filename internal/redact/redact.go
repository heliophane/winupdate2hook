// Package redact masks Discord webhook URLs, tokens, and URL credentials
// before error messages or diagnostics are logged or displayed.
package redact

import (
	"net/url"
	"regexp"
	"strings"
)

const redactedURLPlaceholder = "[REDACTED_WEBHOOK_URL]"

var (
	webhookIDRe       = regexp.MustCompile(`/api/(?:v\d+/)?webhooks/(\d+)(?:/|$)`)
	webhookPathMaskRe = regexp.MustCompile(`(?i)^(/api/(?:v\d+/)?webhooks/\d+/)([^/]+)$`)
	webhookSecretRe   = regexp.MustCompile(`(?i)(https?://(?:[^/\s@]+@)?[^\s/]+/api/(?:v\d+/)?webhooks/\d+/)([^\s/?#"'>]+)`)
	urlUserinfoRe     = regexp.MustCompile(`(?i)(https?://)([^/\s@]+)@`)
)

// WebhookURL masks the token segment, query/fragment, and any URL userinfo
// of a Discord webhook URL while keeping scheme, host, and webhook ID visible.
func WebhookURL(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return redactedURLPlaceholder
	}

	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return redactedURLPlaceholder
	}

	prefix := parsed.Scheme + "://"
	if parsed.User != nil {
		prefix += "[REDACTED]@"
	}

	cleanPath := strings.TrimRight(parsed.Path, "/")
	if m := webhookPathMaskRe.FindStringSubmatch(cleanPath); len(m) == 3 {
		return prefix + parsed.Host + m[1] + "[REDACTED]"
	}

	return redactedURLPlaceholder
}

// ExtractWebhookID returns the numeric Discord webhook ID from rawURL,
// or an empty string if rawURL does not contain one.
func ExtractWebhookID(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return ""
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return ""
	}
	m := webhookIDRe.FindStringSubmatch(parsed.Path)
	if len(m) < 2 {
		return ""
	}
	return m[1]
}

// Secrets removes occurrences of webhookURL (including token segments),
// regex-matched Discord webhook URLs, and URL userinfo credentials from text.
func Secrets(text, webhookURL string) string {
	if text == "" {
		return text
	}

	result := text
	if stripped := strings.TrimSpace(webhookURL); stripped != "" {
		masked := WebhookURL(stripped)
		baseOnly := strings.SplitN(strings.SplitN(stripped, "?", 2)[0], "#", 2)[0]
		candidates := []string{
			stripped,
			strings.TrimRight(stripped, "/"),
			baseOnly,
			strings.TrimRight(baseOnly, "/"),
		}
		for _, c := range candidates {
			if c != "" {
				result = strings.ReplaceAll(result, c, masked)
			}
		}

		if parsed, err := url.Parse(stripped); err == nil {
			cleanPath := strings.TrimRight(parsed.Path, "/")
			if m := webhookPathMaskRe.FindStringSubmatch(cleanPath); len(m) == 3 && len(m[2]) >= 16 {
				result = strings.ReplaceAll(result, m[2], "[REDACTED]")
			}
		}
	}

	result = webhookSecretRe.ReplaceAllString(result, "${1}[REDACTED]")
	result = urlUserinfoRe.ReplaceAllString(result, "${1}[REDACTED]@")
	return result
}
