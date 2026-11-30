package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestOAuthTokenSourceRefreshesAndReusesToken(t *testing.T) {
	var calls atomic.Int32
	source := NewOAuthTokenSource("expired", time.Now().Add(-time.Second), func(context.Context) (string, time.Time, error) {
		calls.Add(1)
		return "refreshed", time.Now().Add(time.Hour), nil
	})
	for range 2 {
		got, err := source.Token(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if got != "refreshed" {
			t.Fatalf("token=%q, want refreshed", got)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("refresh calls=%d, want 1", got)
	}
}

func TestOAuthTokenSourceReturnsRefreshErrors(t *testing.T) {
	want := errors.New("refresh failed")
	source := NewOAuthTokenSource("", time.Time{}, func(context.Context) (string, time.Time, error) {
		return "", time.Time{}, want
	})
	if _, err := source.Token(context.Background()); !errors.Is(err, want) {
		t.Fatalf("Token error=%v, want %v", err, want)
	}
}

func TestOAuthTransportReplacesStaticBearerToken(t *testing.T) {
	source := NewOAuthTokenSource("chatgpt-access", time.Now().Add(time.Hour), nil)
	transport := quotaAwareTransport{
		oauth: source,
		base: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			if got := req.Header.Get("Authorization"); got != "Bearer chatgpt-access" {
				t.Fatalf("Authorization=%q, want OAuth bearer", got)
			}
			var body map[string]any
			if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
				t.Fatalf("decode request body: %v", err)
			}
			if body["store"] != false || body["stream"] != true {
				t.Fatalf("OAuth request options=%v, want store=false and stream=true", body)
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("ok")),
				Request:    req,
			}, nil
		}),
	}
	req, err := http.NewRequest(http.MethodPost, "https://api.openai.com/v1/responses", bytes.NewBufferString(`{"model":"gpt-test","input":"hello","store":true,"stream":false}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer static-api-key")
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if got := req.Header.Get("Authorization"); got != "Bearer static-api-key" {
		t.Fatalf("transport mutated caller request header to %q", got)
	}
}

func TestOAuthTransportRejectsUnapprovedEndpoint(t *testing.T) {
	for _, endpoint := range []string{
		"https://example.test/v1/responses",
		"https://api.openai.com/v1/chat/completions",
		"http://api.openai.com/v1/models",
	} {
		t.Run(endpoint, func(t *testing.T) {
			called := false
			transport := quotaAwareTransport{
				oauth: NewOAuthTokenSource("chatgpt-access", time.Now().Add(time.Hour), nil),
				base: roundTripperFunc(func(*http.Request) (*http.Response, error) {
					called = true
					return nil, nil
				}),
			}
			req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewBufferString(`{}`))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := transport.RoundTrip(req); err == nil {
				t.Fatal("expected endpoint rejection")
			}
			if called {
				t.Fatal("OAuth request reached an unapproved endpoint")
			}
		})
	}
}

func TestOAuthTransportAllowsModelsEndpoint(t *testing.T) {
	called := false
	transport := quotaAwareTransport{
		oauth: NewOAuthTokenSource("chatgpt-access", time.Now().Add(time.Hour), nil),
		base: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			called = true
			if got := req.Header.Get("Authorization"); got != "Bearer chatgpt-access" {
				t.Fatalf("Authorization=%q, want OAuth bearer", got)
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("ok")),
				Request:    req,
			}, nil
		}),
	}
	req, err := http.NewRequest(http.MethodGet, "https://api.openai.com/v1/models", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if !called {
		t.Fatal("OAuth models request did not reach the base transport")
	}
}
