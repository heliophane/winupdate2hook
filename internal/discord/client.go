package discord

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/heliophane/winupdate2hook/internal/config"
	"github.com/heliophane/winupdate2hook/internal/redact"
)

const (
	defaultMaxAttempts    = 3
	defaultMaxTotalWait   = 30 * time.Second
	defaultRequestTimeout = 15 * time.Second
	maxErrorBodyBytes     = 4096
)

// DeliveryError describes a failed webhook delivery attempt with redacted details.
type DeliveryError struct {
	StatusCode int
	Temporary  bool
	RetryAfter time.Duration
	Message    string
	Err        error
}

func (e *DeliveryError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("discord delivery failed (status %d)", e.StatusCode)
}

func (e *DeliveryError) Unwrap() error {
	return e.Err
}

// Client posts Discord webhook payloads with redirect protection, rate-limit handling,
// bounded retries, and secret redaction.
type Client struct {
	HTTPClient           *http.Client
	MaxAttempts          int
	MaxTotalWait         time.Duration
	AllowInsecureTestURL bool
	Sleep                func(context.Context, time.Duration) error
	Now                  func() time.Time
}

// NewClient constructs a Discord webhook client using timeout for each HTTP attempt.
func NewClient(timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = defaultRequestTimeout
	}
	return &Client{
		HTTPClient: &http.Client{
			Timeout: timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		MaxAttempts:  defaultMaxAttempts,
		MaxTotalWait: defaultMaxTotalWait,
		Sleep:        sleepWithContext,
		Now:          time.Now,
	}
}

// Post sends payload to webhookURL. Secret tokens are redacted from all returned errors.
func (c *Client) Post(ctx context.Context, webhookURL string, payload Payload) error {
	if !c.AllowInsecureTestURL {
		if err := config.ValidateWebhookURL(webhookURL); err != nil {
			return &DeliveryError{
				Temporary: false,
				Message:   err.Error(),
				Err:       err,
			}
		}
	} else if strings.TrimSpace(webhookURL) == "" {
		return &DeliveryError{Temporary: false, Message: "webhook URL is empty"}
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return &DeliveryError{
			Temporary: false,
			Message:   redact.Secrets(fmt.Sprintf("marshal discord payload: %v", err), webhookURL),
			Err:       err,
		}
	}

	httpClient := c.httpClient()
	nowFn := c.nowFn()
	sleepFn := c.sleepFn()

	maxAttempts := c.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = defaultMaxAttempts
	}
	maxWait := c.MaxTotalWait
	if maxWait <= 0 {
		maxWait = defaultMaxTotalWait
	}
	deadline := nowFn().Add(maxWait)

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return &DeliveryError{
				Temporary: true,
				Message:   redact.Secrets(err.Error(), webhookURL),
				Err:       err,
			}
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhookURL, bytes.NewReader(bodyBytes))
		if err != nil {
			return &DeliveryError{
				Temporary: false,
				Message:   redact.Secrets(fmt.Sprintf("create discord request: %v", err), webhookURL),
			}
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "winupdate2hook")

		resp, err := httpClient.Do(req)
		if err != nil {
			safeErr := redact.Secrets(err.Error(), webhookURL)
			if attempt < maxAttempts {
				backoff := backoffDuration(attempt)
				if nowFn().Add(backoff).Before(deadline) {
					if sleepErr := sleepFn(ctx, backoff); sleepErr != nil {
						return &DeliveryError{
							Temporary: true,
							Message:   redact.Secrets(sleepErr.Error(), webhookURL),
							Err:       sleepErr,
						}
					}
					continue
				}
			}
			return &DeliveryError{
				Temporary: true,
				Message:   "discord request failed: " + safeErr,
			}
		}

		errBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		_ = resp.Body.Close()

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}

		bodySnippet := ""
		if readErr == nil {
			bodySnippet = redact.Secrets(strings.TrimSpace(string(errBody)), webhookURL)
		}

		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			return &DeliveryError{
				StatusCode: resp.StatusCode,
				Temporary:  false,
				Message:    fmt.Sprintf("discord returned unexpected redirect status %d (redirects are disabled)", resp.StatusCode),
			}
		}

		if resp.StatusCode == http.StatusTooManyRequests {
			waitDur := parseRetryAfter(errBody, resp.Header, nowFn())
			if attempt < maxAttempts && waitDur > 0 && !nowFn().Add(waitDur).After(deadline) {
				if sleepErr := sleepFn(ctx, waitDur); sleepErr != nil {
					return &DeliveryError{
						StatusCode: resp.StatusCode,
						Temporary:  true,
						RetryAfter: waitDur,
						Message:    redact.Secrets(sleepErr.Error(), webhookURL),
						Err:        sleepErr,
					}
				}
				continue
			}
			return &DeliveryError{
				StatusCode: resp.StatusCode,
				Temporary:  true,
				RetryAfter: waitDur,
				Message:    formatHTTPFailure(resp.StatusCode, bodySnippet),
			}
		}

		if resp.StatusCode >= 500 && resp.StatusCode < 600 {
			if attempt < maxAttempts {
				backoff := backoffDuration(attempt)
				if nowFn().Add(backoff).Before(deadline) {
					if sleepErr := sleepFn(ctx, backoff); sleepErr != nil {
						return &DeliveryError{
							StatusCode: resp.StatusCode,
							Temporary:  true,
							Message:    redact.Secrets(sleepErr.Error(), webhookURL),
							Err:        sleepErr,
						}
					}
					continue
				}
			}
			return &DeliveryError{
				StatusCode: resp.StatusCode,
				Temporary:  true,
				Message:    formatHTTPFailure(resp.StatusCode, bodySnippet),
			}
		}

		// Remaining 4xx responses are permanent configuration/payload errors.
		return &DeliveryError{
			StatusCode: resp.StatusCode,
			Temporary:  false,
			Message:    formatHTTPFailure(resp.StatusCode, bodySnippet),
		}
	}

	return &DeliveryError{
		Temporary: true,
		Message:   "discord delivery failed after maximum attempts",
	}
}

func (c *Client) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{
		Timeout: defaultRequestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (c *Client) sleepFn() func(context.Context, time.Duration) error {
	if c.Sleep != nil {
		return c.Sleep
	}
	return sleepWithContext
}

func (c *Client) nowFn() func() time.Time {
	if c.Now != nil {
		return c.Now
	}
	return time.Now
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func backoffDuration(attempt int) time.Duration {
	d := time.Second << uint(attempt-1)
	if d > 8*time.Second {
		return 8 * time.Second
	}
	return d
}

func parseRetryAfter(body []byte, headers http.Header, now time.Time) time.Duration {
	var parsed struct {
		RetryAfter *float64 `json:"retry_after"`
	}
	if len(body) > 0 && json.Unmarshal(body, &parsed) == nil && parsed.RetryAfter != nil {
		if sec := *parsed.RetryAfter; !math.IsNaN(sec) && !math.IsInf(sec, 0) && sec >= 0 {
			return secondsToDuration(sec)
		}
	}

	for _, key := range []string{"Retry-After", "X-RateLimit-Reset-After"} {
		val := strings.TrimSpace(headers.Get(key))
		if val == "" {
			continue
		}
		if sec, err := strconv.ParseFloat(val, 64); err == nil && !math.IsNaN(sec) && !math.IsInf(sec, 0) && sec >= 0 {
			return secondsToDuration(sec)
		}
		if t, err := http.ParseTime(val); err == nil {
			d := t.Sub(now)
			if d < 0 {
				return 0
			}
			return d
		}
	}

	return time.Second
}

func secondsToDuration(sec float64) time.Duration {
	if sec <= 0 {
		return 0
	}
	return time.Duration(math.Ceil(sec * float64(time.Second)))
}

func formatHTTPFailure(status int, bodySnippet string) string {
	if bodySnippet == "" {
		return fmt.Sprintf("discord returned HTTP %d", status)
	}
	return fmt.Sprintf("discord returned HTTP %d: %s", status, bodySnippet)
}

// IsTemporary reports whether err represents a transient failure eligible for retry.
func IsTemporary(err error) bool {
	var de *DeliveryError
	if errors.As(err, &de) {
		return de.Temporary
	}
	return false
}
