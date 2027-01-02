// Package llm talks to an optional local OpenAI-compatible endpoint (for
// example the llama.cpp server). The AI only adds display text: every error,
// timeout or invalid answer means "no result" (fail closed, no retries), and
// nothing in a response is ever interpreted as an action.
package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"patchsight/internal/secret"
)

const (
	maxResponseBytes = 64 << 10 // response body cap
	maxContentBytes  = 16 << 10 // cap of the model message
	maxTokens        = 700
)

// ErrOffline matches (errors.Is) a Chat error that says no AI backend serves the request now: HTTP 404
// (a gateway that is up but has no backend for the model) or no connection to the endpoint (refused,
// unreachable, DNS, connect timeout). The state is expected and temporary: a caller tries again later and
// records no failure for the item.
var ErrOffline = errors.New("llm: backend offline")

// offlineError adds ErrOffline to a cause without changing its text.
type offlineError struct{ cause error }

func (e offlineError) Error() string   { return e.cause.Error() }
func (e offlineError) Unwrap() []error { return []error{ErrOffline, e.cause} }

// noConnection reports a transport error that means the endpoint was not reached. A timeout after the
// connection stands (a slow answer) is a normal failure.
func noConnection(err error, connected bool) bool {
	if errors.Is(err, context.Canceled) {
		return false
	}
	var op *net.OpError
	var dns *net.DNSError
	if (errors.As(err, &op) && op.Op == "dial") || errors.As(err, &dns) {
		return true
	}
	var ne net.Error
	return !connected && errors.As(err, &ne) && ne.Timeout()
}

// Config configures a Client.
type Config struct {
	URL     string        // base URL, "/v1/chat/completions" is appended
	Model   string        // model name sent in the request
	APIKey  secret.Secret // optional
	Timeout time.Duration // per request
	Gate    *Gate         // optional shared budget; nil = unlimited (tests)
}

// Client is a minimal chat-completions client. It allows one request at a time.
type Client struct {
	endpoint string
	model    string
	key      secret.Secret
	timeout  time.Duration
	hc       *http.Client
	slot     chan struct{} // bounded concurrency 1
	gate     *Gate
}

// NewClient validates the config. No network access happens here.
func NewClient(cfg Config) (*Client, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return nil, errors.New("llm: url must be an http(s) URL without credentials")
	}
	if cfg.Model == "" {
		return nil, errors.New("llm: model is required")
	}
	if cfg.Timeout <= 0 {
		return nil, errors.New("llm: timeout must be > 0")
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/v1/chat/completions"
	u.RawQuery, u.Fragment = "", ""
	return &Client{
		endpoint: u.String(),
		model:    cfg.Model,
		key:      cfg.APIKey,
		timeout:  cfg.Timeout,
		slot:     make(chan struct{}, 1),
		gate:     cfg.Gate,
		hc: &http.Client{
			// No proxy from the environment, and no redirects at all: a
			// redirect to another host must never receive the API key.
			Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true, ResponseHeaderTimeout: cfg.Timeout},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatRequest struct {
	Model          string        `json:"model"`
	Messages       []chatMessage `json:"messages"`
	Temperature    float64       `json:"temperature"`
	MaxTokens      int           `json:"max_tokens"`
	Stream         bool          `json:"stream"`
	ResponseFormat responseFmt   `json:"response_format"`
}

type responseFmt struct {
	Type       string     `json:"type"`
	JSONSchema jsonSchema `json:"json_schema"`
}

type jsonSchema struct {
	Name   string          `json:"name"`
	Strict bool            `json:"strict"`
	Schema json.RawMessage `json:"schema"`
}

type chatResponse struct {
	Choices []struct {
		FinishReason string      `json:"finish_reason"`
		Message      chatMessage `json:"message"`
	} `json:"choices"`
}

// Chat sends one system+user exchange with a JSON-schema constrained answer and
// returns the raw message content. The caller must validate it strictly.
func (c *Client) Chat(ctx context.Context, system, user, schemaName string, schema json.RawMessage) (string, error) {
	if c.gate != nil {
		if err := c.gate.Allow(ctx); err != nil {
			return "", err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	select {
	case c.slot <- struct{}{}:
		defer func() { <-c.slot }()
	case <-ctx.Done():
		return "", fmt.Errorf("llm: waiting for slot: %w", ctx.Err())
	}

	body, err := json.Marshal(chatRequest{
		Model:       c.model,
		Messages:    []chatMessage{{Role: "system", Content: system}, {Role: "user", Content: user}},
		Temperature: 0,
		MaxTokens:   maxTokens,
		ResponseFormat: responseFmt{Type: "json_schema",
			JSONSchema: jsonSchema{Name: schemaName, Strict: true, Schema: schema}},
	})
	if err != nil {
		return "", fmt.Errorf("llm: encode request: %w", err)
	}
	var connected atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { connected.Store(true) }})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("llm: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if c.key.IsSet() {
		req.Header.Set("Authorization", "Bearer "+c.key.Reveal())
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		// url.Error contains the URL but never headers.
		werr := fmt.Errorf("llm: request: %w", err)
		if noConnection(err, connected.Load()) {
			return "", offlineError{werr}
		}
		return "", werr
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		serr := fmt.Errorf("llm: unexpected status %d", resp.StatusCode)
		if resp.StatusCode == http.StatusNotFound {
			return "", offlineError{serr}
		}
		return "", serr
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return "", fmt.Errorf("llm: read response: %w", err)
	}
	if len(raw) > maxResponseBytes {
		return "", errors.New("llm: response too large")
	}
	var cr chatResponse
	if err := json.Unmarshal(raw, &cr); err != nil {
		return "", fmt.Errorf("llm: decode response: %w", err)
	}
	if len(cr.Choices) == 0 {
		return "", errors.New("llm: no choices in response")
	}
	ch := cr.Choices[0]
	if ch.FinishReason != "stop" {
		return "", fmt.Errorf("llm: finish_reason %q (truncated or refused)", ch.FinishReason)
	}
	if len(ch.Message.Content) > maxContentBytes {
		return "", errors.New("llm: message too large")
	}
	return ch.Message.Content, nil
}

// Model returns the model name that the client sends (for the record of an analysis).
func (c *Client) Model() string { return c.model }
