package discord

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestClientPostSuccessAndRetries(t *testing.T) {
	t.Run("204 success", func(t *testing.T) {
		var gotAuth string
		var gotContentType string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Method
			gotContentType = r.Header.Get("Content-Type")
			w.WriteHeader(http.StatusNoContent)
		}))
		defer srv.Close()

		c := NewClient(5 * time.Second)
		c.AllowInsecureTestURL = true
		if err := c.Post(context.Background(), srv.URL, BuildPayload(Report{Kind: KindTest})); err != nil {
			t.Fatalf("Post() error: %v", err)
		}
		if gotAuth != http.MethodPost || gotContentType != "application/json" {
			t.Fatalf("method=%s contentType=%s", gotAuth, gotContentType)
		}
	})

	t.Run("429 short retry_after then 200", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"message":"You are being rate limited.","retry_after":0.05}`))
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		defer srv.Close()

		var slept []time.Duration
		c := NewClient(5 * time.Second)
		c.AllowInsecureTestURL = true
		c.Sleep = func(_ context.Context, d time.Duration) error {
			slept = append(slept, d)
			return nil
		}

		if err := c.Post(context.Background(), srv.URL, BuildPayload(Report{Kind: KindTest})); err != nil {
			t.Fatalf("Post() error after retry: %v", err)
		}
		if calls.Load() != 2 || len(slept) != 1 || slept[0] != 50*time.Millisecond {
			t.Fatalf("calls=%d slept=%v, want 2 calls and 50ms sleep", calls.Load(), slept)
		}
	})

	t.Run("429 long Retry-After returns temporary error without sleeping", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusTooManyRequests)
		}))
		defer srv.Close()

		sleepCalled := false
		c := NewClient(5 * time.Second)
		c.AllowInsecureTestURL = true
		c.MaxTotalWait = 10 * time.Second
		c.Sleep = func(_ context.Context, _ time.Duration) error {
			sleepCalled = true
			return nil
		}

		err := c.Post(context.Background(), srv.URL, BuildPayload(Report{Kind: KindTest}))
		if err == nil {
			t.Fatal("expected error for long 429, got nil")
		}
		if sleepCalled {
			t.Fatal("Sleep was called for Retry-After exceeding MaxTotalWait")
		}
		var de *DeliveryError
		if !errors.As(err, &de) || !de.Temporary || de.RetryAfter != 120*time.Second {
			t.Fatalf("unexpected DeliveryError: %#v", err)
		}
	})

	t.Run("5xx retries then succeeds", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) < 3 {
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte("upstream error"))
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		c := NewClient(5 * time.Second)
		c.AllowInsecureTestURL = true
		c.Sleep = func(context.Context, time.Duration) error { return nil }

		if err := c.Post(context.Background(), srv.URL, BuildPayload(Report{Kind: KindTest})); err != nil {
			t.Fatalf("Post() error: %v", err)
		}
		if calls.Load() != 3 {
			t.Fatalf("calls = %d, want 3", calls.Load())
		}
	})

	t.Run("404 is permanent and does not retry", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Unknown Webhook"}`))
		}))
		defer srv.Close()

		c := NewClient(5 * time.Second)
		c.AllowInsecureTestURL = true
		err := c.Post(context.Background(), srv.URL, BuildPayload(Report{Kind: KindTest}))
		if err == nil || IsTemporary(err) {
			t.Fatalf("expected permanent error, got %v", err)
		}
		if calls.Load() != 1 {
			t.Fatalf("calls = %d, want 1", calls.Load())
		}
	})

	t.Run("302 redirect is rejected without following", func(t *testing.T) {
		redirected := false
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			redirected = true
			w.WriteHeader(http.StatusOK)
		}))
		defer target.Close()

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL, http.StatusFound)
		}))
		defer srv.Close()

		c := NewClient(5 * time.Second)
		c.AllowInsecureTestURL = true
		err := c.Post(context.Background(), srv.URL, BuildPayload(Report{Kind: KindTest}))
		if err == nil || IsTemporary(err) {
			t.Fatalf("expected permanent redirect rejection, got %v", err)
		}
		if redirected {
			t.Fatal("client followed 302 redirect")
		}
	})
}

func TestClientRedactsSecretsInTransportErrors(t *testing.T) {
	token := "SuperSecretWebhookToken_1234567890"
	hook := "https://discord.com/api/webhooks/123456789012345678/" + token

	c := NewClient(2 * time.Second)
	c.MaxAttempts = 1
	c.HTTPClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return nil, errors.New("dial failed for " + req.URL.String())
		}),
	}

	err := c.Post(context.Background(), hook, BuildPayload(Report{Kind: KindTest}))
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if strings.Contains(err.Error(), token) {
		t.Fatalf("error leaked webhook token: %v", err)
	}
	if !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("error missing [REDACTED] marker: %v", err)
	}
}

func TestClientRejectsNonOfficialURLWhenStrict(t *testing.T) {
	c := NewClient(2 * time.Second)
	err := c.Post(context.Background(), "https://example.com/api/webhooks/1234567890/TokenValue1234567890", BuildPayload(Report{Kind: KindTest}))
	if err == nil || IsTemporary(err) {
		t.Fatalf("expected permanent validation error, got %v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}
