package store

import (
	"context"
	"strings"
	"testing"
	"time"
)

// The first-seen time stays while the check keeps failing and resets on a clean run.
func TestRecordHistoryCheckFirstSeen(t *testing.T) {
	t.Parallel()
	s := open(t)
	t0 := time.Date(2026, 3, 2, 10, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return t0 }
	if r := s.HistoryCheck(); len(r.Violations) != 0 || !r.FirstSeen.IsZero() {
		t.Fatalf("fresh store: %+v", r)
	}
	s.RecordHistoryCheck([]string{"x: 1"})
	s.now = func() time.Time { return t0.Add(48 * time.Hour) }
	s.RecordHistoryCheck([]string{"x: 2"})
	if r := s.HistoryCheck(); len(r.Violations) != 1 || !r.FirstSeen.Equal(t0) || !r.LastRun.Equal(t0.Add(48*time.Hour)) {
		t.Fatalf("still failing: %+v", r)
	}
	s.RecordHistoryCheck(nil)
	if r := s.HistoryCheck(); len(r.Violations) != 0 || !r.FirstSeen.IsZero() {
		t.Fatalf("clean run: %+v", r)
	}
}

// A store opened without SetHistory (an export opened for a look, a tool) must
// not report every non-Monday daily row of the last year as older than the daily
// window: a zero window used to end the daily resolution today.
func TestVerifyHistoryWithoutSetHistory(t *testing.T) {
	t.Parallel()
	if raw := open(t); raw.hist.RetainDailyHostCounts != defaultHistRetainDaily || raw.hist.RetainFindings != defaultHistRetain {
		t.Fatalf("a fresh store has no default history window: %+v", raw.hist)
	}
	s, host := histBase(t)
	d := histDay(s.histNow()) - 10
	for (d+3)%7 == 0 {
		d--
	}
	hx(t, s, `INSERT INTO daily_host_counts VALUES (?,?,0,0,0,0,1)`, d, host)
	bad, err := s.VerifyHistory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range bad {
		if strings.Contains(b, "non-Monday") {
			t.Fatalf("false alarm: %v", bad)
		}
	}
	// the same row 500 days back is outside the default window and must be flagged
	hx(t, s, `INSERT INTO daily_host_counts VALUES (?,?,0,0,0,0,1)`, d-490, host)
	bad, _ = s.VerifyHistory(context.Background())
	found := false
	for _, b := range bad {
		found = found || strings.Contains(b, "non-Monday")
	}
	if !found && (d-490+3)%7 != 0 {
		t.Fatalf("old non-Monday row not flagged: %v", bad)
	}
}
