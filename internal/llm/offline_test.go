package llm

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestChatOfflineClassification(t *testing.T) {
	chat := func(url string, timeout time.Duration) error {
		t.Helper()
		c, err := NewClient(Config{URL: url, Model: "m", Timeout: timeout})
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Chat(context.Background(), "s", "u", "x", json.RawMessage(`{}`))
		if err == nil {
			t.Fatal("no error")
		}
		return err
	}
	status := func(code int) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	if err := chat(status(http.StatusNotFound), time.Second); !errors.Is(err, ErrOffline) || err.Error() != "llm: unexpected status 404" {
		t.Errorf("404: %v", err)
	}
	for _, code := range []int{400, 401, 429, 500, 502, 503} {
		if err := chat(status(code), time.Second); errors.Is(err, ErrOffline) {
			t.Errorf("%d: %v", code, err)
		}
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("no json")) }))
	defer bad.Close()
	if err := chat(bad.URL, time.Second); errors.Is(err, ErrOffline) {
		t.Errorf("bad json: %v", err)
	}
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer slow.Close()
	defer close(release) // runs before slow.Close
	if err := chat(slow.URL, 200*time.Millisecond); errors.Is(err, ErrOffline) {
		t.Errorf("slow answer: %v", err)
	}
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	if err := chat(gone.URL, time.Second); !errors.Is(err, ErrOffline) {
		t.Errorf("refused: %v", err)
	}
	if err := chat("http://no-such-host.invalid", 5*time.Second); !errors.Is(err, ErrOffline) {
		t.Errorf("dns: %v", err)
	}
}

func TestNoConnectionTimeout(t *testing.T) {
	if !noConnection(context.DeadlineExceeded, false) {
		t.Error("connect timeout must be offline")
	}
	if noConnection(context.DeadlineExceeded, true) || noConnection(context.Canceled, false) {
		t.Error("a slow answer or a cancel is not offline")
	}
}
