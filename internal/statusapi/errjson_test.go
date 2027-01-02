package statusapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// lockedBuf is a log buffer that the handler and the background refresh of the snapshot may write at once.
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// A failed answer is a JSON object with a fixed code, not text/plain, so Zabbix JSON
// preprocessing reports the failure instead of "invalid JSON". The log line names the endpoint.
func TestErrorAnswerIsJSONAndLogged(t *testing.T) {
	var buf lockedBuf
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(old)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	src := &slowSrc{err: errors.New("db path /secret")}
	for name, h := range map[string]http.Handler{
		"direct":   Handler(src, Health{}, fixed),
		"snapshot": HandlerSnapshot(ctx, time.Hour, 0, src, Health{}, fixed, nil),
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/status", nil))
		if w.Code != 500 {
			t.Errorf("%s: code %d", name, w.Code)
		}
		if ct := w.Header().Get("Content-Type"); ct != "application/json" {
			t.Errorf("%s: Content-Type %q", name, ct)
		}
		if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("%s: Cache-Control %q", name, cc)
		}
		var got map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatalf("%s: body is not JSON: %q (%v)", name, w.Body.String(), err)
		}
		if got["error"] != "internal error" || len(got) != 1 {
			t.Errorf("%s: body %q", name, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "secret") {
			t.Errorf("%s: body leaks the cause: %q", name, w.Body.String())
		}
	}
	out := buf.String()
	if !strings.Contains(out, "endpoint=/api/v1/status") || !strings.Contains(out, "tenant=") || !strings.Contains(out, "db path /secret") {
		t.Errorf("log line lacks endpoint, tenant or cause:\n%s", out)
	}
}
