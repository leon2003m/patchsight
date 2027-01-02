package store

import (
	"context"
	"testing"
	"time"
)

func TestDigestFixed(t *testing.T) {
	t.Parallel()
	s := newPropEnv(t).s
	ctx := context.Background()
	from := time.Date(2026, 11, 30, 8, 0, 0, 0, time.UTC)
	to := from.AddDate(0, 0, 7)
	if _, ok, err := s.DigestFixed(ctx, from, to); err != nil || ok {
		t.Fatalf("history off: ok=%v err=%v", ok, err)
	}
	hx(t, s, `INSERT INTO history_state VALUES ('recording_since','1')`)
	d := from.Unix() / 86400
	for i, n := range []int{3, 4, 0, 0, 0, 0, 5} { // days 0..6 are in the span
		hx(t, s, `INSERT INTO daily_host_activity(day,host_id,fixed) VALUES (?,1,?)`, d+int64(i), n)
	}
	hx(t, s, `INSERT INTO daily_host_activity(day,host_id,fixed) VALUES (?,1,100)`, d-1) // before
	hx(t, s, `INSERT INTO daily_host_activity(day,host_id,fixed) VALUES (?,1,100)`, d+7) // after
	n, ok, err := s.DigestFixed(ctx, from, to)
	if err != nil || !ok || n != 12 {
		t.Fatalf("fixed = %d ok=%v err=%v, want 12", n, ok, err)
	}
}
