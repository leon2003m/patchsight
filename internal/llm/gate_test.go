package llm

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newTestGate(t *testing.T, cfg GateConfig, start time.Time) (*Gate, *clock) {
	t.Helper()
	c := &clock{t: start}
	g, err := NewGate(cfg, c.now, nil)
	if err != nil {
		t.Fatal(err)
	}
	return g, c
}

func TestGateBudgetIsAHardSlidingCap(t *testing.T) {
	start := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	g, c := newTestGate(t, GateConfig{MaxPerHour: 3}, start)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if err := g.Allow(ctx); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		c.t = c.t.Add(10 * time.Minute)
	}
	if err := g.Allow(ctx); !errors.Is(err, ErrDeferred) {
		t.Fatalf("4th request in the hour: %v", err)
	}
	if err := g.Allow(Interactive(ctx)); !errors.Is(err, ErrDeferred) {
		t.Fatalf("interactive requests count against the budget too: %v", err)
	}
	c.t = start.Add(time.Hour) // first request leaves the window
	if err := g.Allow(ctx); err != nil {
		t.Fatalf("after the window moved: %v", err)
	}
	if err := g.Allow(ctx); !errors.Is(err, ErrDeferred) {
		t.Fatalf("window holds 3 again: %v", err)
	}
}

func TestGateDefaultBudget(t *testing.T) {
	g, _ := newTestGate(t, GateConfig{}, time.Now())
	n := 0
	for g.Allow(context.Background()) == nil {
		n++
	}
	if n != DefaultMaxRequestsPerHour {
		t.Errorf("default budget %d", n)
	}
}

func TestGateQuietHoursWrapAndZone(t *testing.T) {
	// 22:00-07:00 in Berlin. 2026-01-15 is winter time (UTC+1).
	cfg := GateConfig{MaxPerHour: 100, QuietHours: "22:00-07:00", TimeZone: "Europe/Berlin"}
	cases := []struct {
		utc   string
		quiet bool
	}{
		{"2026-01-15T20:59:00Z", false}, // 21:59 local
		{"2026-01-15T21:00:00Z", true},  // 22:00 local
		{"2026-01-15T23:30:00Z", true},  // 00:30 local, after midnight wrap
		{"2026-01-16T05:59:00Z", true},  // 06:59 local
		{"2026-01-16T06:00:00Z", false}, // 07:00 local
		{"2026-01-16T12:00:00Z", false},
	}
	for _, tc := range cases {
		ts, _ := time.Parse(time.RFC3339, tc.utc)
		g, _ := newTestGate(t, cfg, ts)
		err := g.Allow(context.Background())
		if tc.quiet != errors.Is(err, ErrDeferred) {
			t.Errorf("%s: background err=%v, want quiet=%v", tc.utc, err, tc.quiet)
		}
		if err := g.Allow(Interactive(context.Background())); err != nil {
			t.Errorf("%s: interactive must pass: %v", tc.utc, err)
		}
	}
}

func TestGateQuietHoursSameDayAndUTCDefault(t *testing.T) {
	g, c := newTestGate(t, GateConfig{QuietHours: "01:00-05:00"}, time.Date(2026, 6, 1, 3, 0, 0, 0, time.UTC))
	if err := g.Allow(Background(context.Background())); !errors.Is(err, ErrDeferred) {
		t.Fatalf("03:00 UTC: %v", err)
	}
	c.t = time.Date(2026, 6, 1, 5, 0, 0, 0, time.UTC)
	if err := g.Allow(context.Background()); err != nil {
		t.Fatalf("05:00 UTC is outside: %v", err)
	}
}

func TestGateUnmarkedIsBackground(t *testing.T) {
	g, _ := newTestGate(t, GateConfig{QuietHours: "00:00-23:59"}, time.Date(2026, 6, 1, 3, 0, 0, 0, time.UTC))
	if err := g.Allow(context.Background()); !errors.Is(err, ErrDeferred) {
		t.Fatalf("unmarked must be background: %v", err)
	}
	if err := g.Allow(Interactive(context.Background())); err != nil {
		t.Fatal(err)
	}
	if err := g.Allow(Background(Interactive(context.Background()))); !errors.Is(err, ErrDeferred) {
		t.Fatalf("Background overrides: %v", err)
	}
}

func TestGateValidation(t *testing.T) {
	for _, cfg := range []GateConfig{
		{MaxPerHour: -1}, {MaxPerHour: 3601}, {QuietHours: "x"}, {QuietHours: "10:00"},
		{QuietHours: "10:00-10:00"}, {QuietHours: "24:00-01:00"}, {QuietHours: "1:00-2:00"},
		{QuietHours: "01:00-02:00", TimeZone: "Nowhere/City"},
	} {
		if _, err := NewGate(cfg, nil, nil); err == nil {
			t.Errorf("%+v accepted", cfg)
		}
	}
}

func TestChatDeferredMakesNoNetworkCall(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "x", http.StatusInternalServerError)
	}))
	defer srv.Close()
	g, _ := newTestGate(t, GateConfig{MaxPerHour: 1}, time.Now())
	c1, err := NewClient(Config{URL: srv.URL, Model: "m", Timeout: time.Second, Gate: g})
	if err != nil {
		t.Fatal(err)
	}
	c2, _ := NewClient(Config{URL: srv.URL, Model: "m", Timeout: time.Second, Gate: g})
	_, _ = c1.Chat(context.Background(), "s", "u", "n", []byte(`{}`)) // uses the budget (fails with 500)
	_, err = c2.Chat(context.Background(), "s", "u", "n", []byte(`{}`))
	if !errors.Is(err, ErrDeferred) || hits.Load() != 1 {
		t.Fatalf("err=%v hits=%d: the second client must share the budget and not call out", err, hits.Load())
	}
}
