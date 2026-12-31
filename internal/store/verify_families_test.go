package store

import (
	"context"
	"path/filepath"
	"testing"
)

// Every check family runs on the read pool and on a read-only open (the nightly job and
// patchsight -verify use them), finds nothing on consistent data, and a recorded failure
// shows in CheckProblems until a clean run clears it.
func TestVerifyFamiliesOnReadOnlyHandles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s, err := Open(filepath.Join(dir, "v.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	sysContHosts(t, s, "web-01", "web-02")
	s.SetHistory(HistoryOptions{Enabled: true})
	ctx := context.Background()
	pool, err := OpenReadPool(s, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	for _, f := range []string{CheckHistory, CheckRollups} {
		if bad, err := pool.VerifyFamily(ctx, f); err != nil || len(bad) != 0 {
			t.Errorf("read pool, %s: %v %v", f, bad, err)
		}
	}
	// the aggregates check writes (and rolls back): it runs on a copy made from the read-only handle
	if bad, err := pool.VerifyAggregatesOnCopy(ctx, dir); err != nil || len(bad) != 0 {
		t.Errorf("read pool, aggregates on a copy: %v %v", bad, err)
	}
	ro, err := OpenReadOnly(filepath.Join(dir, "v.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	ro.SetHistory(HistoryOptions{Enabled: true})
	for _, f := range []string{CheckHistory, CheckRollups} {
		if bad, err := ro.VerifyFamily(ctx, f); err != nil || len(bad) != 0 {
			t.Errorf("read-only, %s: %v %v", f, bad, err)
		}
	}
	if bad, err := ro.VerifyAggregatesOnCopy(ctx, dir); err != nil || len(bad) != 0 {
		t.Errorf("read-only, aggregates on a copy: %v %v", bad, err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "pw-verify-*")); len(left) != 0 {
		t.Errorf("copy files left behind: %v", left)
	}
	if _, err := s.VerifyFamily(ctx, "nope"); err == nil {
		t.Error("an unknown family must fail")
	}
	s.RecordCheck(CheckAggregates, []string{"x: 1"})
	ps := s.CheckProblems()
	if len(ps) != 1 || ps[0].Family != CheckAggregates || ps[0].Count != 1 || ps[0].Since.IsZero() {
		t.Fatalf("problems %+v", ps)
	}
	s.RecordCheck(CheckAggregates, nil)
	if len(s.CheckProblems()) != 0 {
		t.Error("a clean run must clear the problem")
	}
}
