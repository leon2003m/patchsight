package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	maxRespBytes = 64 << 10
	maxBackoff   = 5 * time.Second
)

// newHTTPClient returns a client with a timeout that never follows redirects:
// the requests carry secrets (webhook URL, bearer token).
func newHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// httpError is a status error without any URL or response content.
type httpError struct {
	Status int
	Code   string // optional protocol error code (Matrix errcode)
}

func (e *httpError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("HTTP %d (%s)", e.Status, e.Code)
	}
	return fmt.Sprintf("HTTP %d", e.Status)
}

// send does one request, with at most one retry on 429 (and on 5xx, except for a
// POST, see sendRetry). It returns the (capped) body of a 2xx answer. Errors never contain the URL: url.Error is
// reduced to its inner error and every secret is scrubbed.
func send(ctx context.Context, c *http.Client, backoff time.Duration, method, target string,
	header map[string]string, body []byte, secrets ...string) ([]byte, error) {
	return sendLimited(ctx, c, backoff, maxRespBytes, method, target, header, body, secrets...)
}

func sendLimited(ctx context.Context, c *http.Client, backoff time.Duration, limit int64, method, target string,
	header map[string]string, body []byte, secrets ...string) ([]byte, error) {
	return sendRetry(ctx, c, RetryPolicy{Backoff: backoff, Attempts: 2, MaxWait: maxBackoff}, limit, method, target, header, body, secrets...)
}

// RetryPolicy says how often and how long a request waits on 429 or 5xx.
// A POST is not idempotent: after a 5xx the server may have taken it, so only
// a 429 (refused) is retried.
// The wait is the Matrix retry_after_ms of the body, else the Retry-After
// header, else Backoff; never more than MaxWait. Sleep is a test hook.
type RetryPolicy struct {
	Backoff  time.Duration
	Attempts int // total tries, at least 1
	MaxWait  time.Duration
	Sleep    func(ctx context.Context, d time.Duration) error
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// retryAfter reads the server's wait hint: Matrix retry_after_ms (JSON body),
// else the Retry-After header in seconds. ok is false without a valid hint.
func retryAfter(h http.Header, body []byte) (time.Duration, bool) {
	var j struct {
		Ms *int64 `json:"retry_after_ms"`
	}
	if json.Unmarshal(body, &j) == nil && j.Ms != nil && *j.Ms >= 0 {
		return time.Duration(min(*j.Ms, int64(time.Hour/time.Millisecond))) * time.Millisecond, true
	}
	if s, err := strconv.Atoi(h.Get("Retry-After")); err == nil && s >= 0 {
		return time.Duration(min(s, 3600)) * time.Second, true
	}
	return 0, false
}

// DoRetry is send for other chat packages: errors without URL or secrets, retries
// on 429/5xx by rp (a POST only on 429). A 2xx answer longer than limit bytes is an error, never silently cut.
func DoRetry(ctx context.Context, c *http.Client, rp RetryPolicy, limit int64, method, target string,
	header map[string]string, body []byte, secrets ...string) ([]byte, error) {
	return sendRetry(ctx, c, rp, limit, method, target, header, body, secrets...)
}

func sendRetry(ctx context.Context, c *http.Client, rp RetryPolicy, limit int64, method, target string,
	header map[string]string, body []byte, secrets ...string) ([]byte, error) {
	var lastErr error
	if rp.Attempts < 1 {
		rp.Attempts = 1
	}
	if rp.Sleep == nil {
		rp.Sleep = sleepCtx
	}
	for attempt := 0; attempt < rp.Attempts; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
		if err != nil {
			return nil, errors.New("invalid request URL")
		}
		for k, v := range header {
			req.Header.Set(k, v)
		}
		resp, err := c.Do(req)
		if err != nil {
			var ue *url.Error
			if errors.As(err, &ue) {
				err = ue.Err
			}
			return nil, errors.New(scrub(err.Error(), append(secrets, target)...))
		}
		b, rerr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		_ = resp.Body.Close()
		if resp.StatusCode/100 == 2 {
			if rerr != nil || int64(len(b)) > limit {
				return nil, errors.New("reading response failed")
			}
			return b, nil
		}
		lastErr = &httpError{Status: resp.StatusCode, Code: errCode(b)}
		retryable := resp.StatusCode == http.StatusTooManyRequests || (resp.StatusCode >= 500 && method != http.MethodPost)
		if !retryable || attempt == rp.Attempts-1 {
			break
		}
		wait := rp.Backoff
		if d, ok := retryAfter(resp.Header, b); ok {
			wait = d
		}
		if wait > rp.MaxWait {
			wait = rp.MaxWait
		}
		if err := rp.Sleep(ctx, wait); err != nil {
			return nil, err
		}
	}
	return nil, lastErr
}

// errCode extracts a short Matrix-style errcode (M_FORBIDDEN) from an error
// body; anything else is ignored so that no remote text reaches our errors.
func errCode(b []byte) string {
	const key = `"errcode":"`
	s := string(b)
	i := strings.Index(s, key)
	if i < 0 {
		return ""
	}
	rest := s[i+len(key):]
	j := strings.IndexByte(rest, '"')
	if j < 0 || j > 40 {
		return ""
	}
	code := rest[:j]
	for _, r := range code {
		if !(r == '_' || r >= 'A' && r <= 'Z') {
			return ""
		}
	}
	return code
}

func scrub(s string, secrets ...string) string {
	for _, sec := range secrets {
		if sec != "" {
			s = strings.ReplaceAll(s, sec, "[REDACTED]")
		}
	}
	return s
}

// NewHTTPClient is the client every outbound chat request uses: a timeout and
// no redirects (the requests carry a bearer token).
func NewHTTPClient(timeout time.Duration) *http.Client { return newHTTPClient(timeout) }

// ErrStatus returns the HTTP status and the Matrix errcode of an error that
// Do returned for a non-2xx answer (0, "" for any other error).
func ErrStatus(err error) (status int, code string) {
	var he *httpError
	if errors.As(err, &he) {
		return he.Status, he.Code
	}
	return 0, ""
}
