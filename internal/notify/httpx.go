package notify

import (
	"bytes"
	"context"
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

// send does one request, with at most one retry on 429/5xx. It returns the
// (capped) body of a 2xx answer. Errors never contain the URL: url.Error is
// reduced to its inner error and every secret is scrubbed.
func send(ctx context.Context, c *http.Client, backoff time.Duration, method, target string,
	header map[string]string, body []byte, secrets ...string) ([]byte, error) {
	return sendLimited(ctx, c, backoff, maxRespBytes, method, target, header, body, secrets...)
}

func sendLimited(ctx context.Context, c *http.Client, backoff time.Duration, limit int64, method, target string,
	header map[string]string, body []byte, secrets ...string) ([]byte, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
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
		retryable := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		if !retryable || attempt == 1 {
			break
		}
		wait := backoff
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s >= 0 {
			wait = time.Duration(s) * time.Second
		}
		if wait > maxBackoff {
			wait = maxBackoff
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return nil, ctx.Err()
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

// Do is send for other chat packages: one request, at most one retry on
// 429/5xx, errors without URL or secrets. backoff is the wait before the retry.
// A 2xx answer longer than limit bytes is an error, never silently cut.
func Do(ctx context.Context, c *http.Client, backoff time.Duration, limit int64, method, target string,
	header map[string]string, body []byte, secrets ...string) ([]byte, error) {
	return sendLimited(ctx, c, backoff, limit, method, target, header, body, secrets...)
}

// ErrStatus returns the HTTP status and the Matrix errcode of an error that
// Do returned for a non-2xx answer (0, "" for any other error).
func ErrStatus(err error) (status int, code string) {
	var he *httpError
	if errors.As(err, &he) {
		return he.Status, he.Code
	}
	return 0, ""
}
