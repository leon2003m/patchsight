package archsec

import (
	"context"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

func TestStale(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) string { return now.Add(-d).Format(time.RFC3339Nano) }
	for _, c := range []struct {
		name    string
		version string
		after   time.Duration
		want    bool
	}{
		{"fresh", at(time.Hour), 3 * time.Hour, false},
		{"exactly at the limit is not stale", at(3 * time.Hour), 3 * time.Hour, false},
		{"just over", at(3*time.Hour + time.Second), 3 * time.Hour, true},
		{"limit off", at(1000 * time.Hour), 0, false},
		{"negative limit is off", at(1000 * time.Hour), -time.Hour, false},
		{"no data yet is not 'stale'", "", time.Hour, false},
		{"unreadable time is stale", "yesterday", time.Hour, true},
		{"date only is unreadable", "2026-12-09", time.Hour, true},
	} {
		if got := Stale(c.version, c.after, now); got != c.want {
			t.Errorf("%s: %v want %v", c.name, got, c.want)
		}
	}
	// the scanner uses its own clock
	s := &Scanner{StaleAfter: time.Hour, now: func() time.Time { return now }}
	if !s.stale(at(2*time.Hour)) || s.stale(at(time.Minute)) {
		t.Error("Scanner.stale does not follow its clock")
	}
	if c := (&Scanner{}).clock(); time.Since(c) > time.Minute || time.Since(c) < -time.Minute {
		t.Errorf("default clock %v", c)
	}
}

// Both loops do one round at once and stop with the context.
func TestRunLoopsStopOnCancel(t *testing.T) {
	st := openStore(t)
	seedHost(t, st, "arch1", "arch", []inventory.Package{pk("pam", "1.7.0-2")}, time.Now())
	if err := st.ReplaceArchTracker(context.Background(), fixture(t), "2026-12-07"); err != nil {
		t.Fatal(err)
	}
	scanned := func() bool {
		_, known, err := st.GetScanState(context.Background(), "arch1")
		return err == nil && known
	}
	srv, hits := serve(t, 500, []byte("down"))
	empty := openStore(t) // the refresher needs a store with no download yet: else it is not due
	runs := map[string]func(context.Context){
		"scanner":   (&Scanner{Store: st, Log: quiet()}).Run,
		"refresher": (&Refresher{Store: empty, URL: srv.URL, AllowHTTP: true, Refresh: time.Hour, Log: quiet()}).Run,
	}
	for name, run := range runs {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { run(ctx); close(done) }()
		round := scanned
		if name == "refresher" {
			round = func() bool { return hits.Load() > 0 }
		}
		for deadline := time.Now().Add(30 * time.Second); !round(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				cancel()
				t.Fatalf("%s did no round at start", name)
			}
		}
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s did not stop on cancel", name)
		}
	}
	if hits.Load() != 1 {
		t.Errorf("the refresher must try once at start: %d requests", hits.Load())
	}
}
