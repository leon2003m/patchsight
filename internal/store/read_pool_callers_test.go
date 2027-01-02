package store

import (
	"context"
	"testing"
	"time"
)

// The callers moved to the read pool (status API, history check, extraction
// candidates, list_vulns) only read: on a query_only pool they all succeed.
func TestReadPoolServesMovedCallers(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	ctx := context.Background()
	r, err := OpenReadPool(s, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	hs, err := r.HostStatusScoped(ctx, AllScope)
	if err != nil || len(hs) != 10 {
		t.Fatalf("host status on the read pool: %d hosts, %v", len(hs), err)
	}
	if _, err := r.RefreshState(ctx); err != nil {
		t.Fatal(err)
	}
	if bad, err := r.VerifyHistory(ctx); err != nil || len(bad) != 0 {
		t.Fatalf("verify on the read pool: %v %v", bad, err)
	}
	if _, err := r.ExtractionCandidates(ctx, 5); err != nil {
		t.Fatal(err)
	}
	if fs, total, err := r.ListFindingsScoped(ctx, AllScope, "", "", 5); err != nil || len(fs) != 5 || total < 5 {
		t.Fatalf("list on the read pool: %d %d %v", len(fs), total, err)
	}
}

// The history options are set before the read pool opens (main.go); the pool
// must carry them, or VerifyHistory on the pool sees a zero daily window and
// reports every older non-Monday daily_host_counts row as a violation.
func TestReadPoolCopiesHistoryOptions(t *testing.T) {
	t.Parallel()
	s := open(t)
	o := HistoryOptions{Enabled: true, RetainDailyHostCounts: 90 * 24 * time.Hour}
	s.SetHistory(o)
	r, err := OpenReadPool(s, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if r.hist != s.hist {
		t.Fatalf("read pool history options %+v, writer %+v", r.hist, s.hist)
	}
	if got, want := histThinDay(r)[0], histThinDay(s)[0]; got != want {
		t.Fatalf("thin day on the read pool %v, writer %v", got, want)
	}
}
