package store

import (
	"context"
	"os"
	"testing"
	"time"
)

// TestPerfHistoryPages times the store reads of /history/trends and /history/day on a scale database
// with patch history (PW_PERF=1, PW_SCALE_DB = a database that the app opened and migrated before;
// it is opened read-only). The numbers are in docs/SCALE.md, section 30.
func TestPerfHistoryPages(t *testing.T) {
	path := os.Getenv("PW_SCALE_DB")
	if os.Getenv("PW_PERF") == "" || path == "" {
		t.Skip("set PW_PERF=1 and PW_SCALE_DB")
	}
	s, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	to := (now.Unix()/86400 + 1) * 86400
	for _, days := range []int{90, 365, 0} {
		from := int64(0)
		if days > 0 {
			from = to - int64(days)*86400
		}
		for i := 0; i < 2; i++ {
			t0 := time.Now()
			tr, err := s.HistoryTrends(ctx, AllScope, from, to)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("trends %3dd run %d: %v (%d days, %d weeks)", days, i, time.Since(t0).Round(time.Millisecond), len(tr.Days), len(tr.Weeks))
		}
	}
	for i := 0; i < 2; i++ {
		t0 := time.Now()
		d, err := s.HistoryDay(ctx, AllScope, now)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("day run %d: %v (%d hosts)", i, time.Since(t0).Round(time.Millisecond), len(d.Hosts))
	}
}
