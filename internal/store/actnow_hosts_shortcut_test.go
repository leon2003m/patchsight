package store

import (
	"context"
	"reflect"
	"testing"
	"time"
)

// The act-now host count and the page header give the same answer with the shortcut for hosts
// that are act-now by their tier-now counts and with the kept results of the reads as without
// them, in every scope and filter, and after a write.
func TestActHostsShortcutAndMemoEqualTheTables(t *testing.T) {
	if !runInOwnProcess(t) {
		return
	}
	s := cveWorld(t)
	ctx := context.Background()
	s.SetParkDays(1)
	s.SetClock(func() time.Time { return time.Now().Add(72 * time.Hour) })
	defer s.SetClock(time.Now)
	scopes := []Scope{AllScope, TenantScope("a"), TenantScope("b"), TenantScope("none")}
	var filters []CombinedFilter
	for _, fix := range []string{"", FixAvailable, FixNone, FixParked} {
		for _, pr := range []string{"", TierNow, TierSoon} {
			for _, sev := range []string{"", "HIGH"} {
				filters = append(filters, CombinedFilter{FindingFilter: FindingFilter{Severity: sev}, Fix: fix, Priority: pr, Park: true})
			}
		}
	}
	run := func(fast bool) []CVEGroupList {
		defer func(a, b bool) { actHostsShortcut, useDVMemo = a, b }(actHostsShortcut, useDVMemo)
		actHostsShortcut, useDVMemo = fast, fast
		var out []CVEGroupList
		for round := 0; round < 2; round++ { // the second round reads the kept results
			for _, sc := range scopes {
				for _, f := range filters {
					gl, err := s.ListCVEPage(ctx, sc, f, CVESpec{Limit: 5})
					if err != nil {
						t.Fatal(err)
					}
					out = append(out, gl)
				}
			}
		}
		return out
	}
	check := func(step string) {
		t.Helper()
		want, got := run(false), run(true)
		for i := range want {
			if !reflect.DeepEqual(want[i], got[i]) {
				t.Fatalf("%s: result %d differs:\n tables %+v\n kept   %+v", step, i, want[i], got[i])
			}
		}
	}
	check("start")
	for i, rows := range [][]KEVRow{
		{{CVE: "CVE-2026-0001", DateAdded: "2026-01-01"}},
		{{CVE: "CVE-2026-0002", DateAdded: "2026-01-01"}, {CVE: "CVE-2026-0003", DateAdded: "2026-01-01"}},
		nil,
	} {
		if err := s.ReplaceKEV(ctx, rows, "2026-02-01"); err != nil {
			t.Fatal(err)
		}
		check("after feed write " + string(rune('1'+i)))
	}
}

// TestKeptReadsKeysAreStable asks for the same CVE page again, with the clock a few seconds later: no kept
// read may get a new key. A key that changes at each request (a clock value that the query does not read,
// an unsorted list) fills the bounded memo and clears every other kept result.
func TestKeptReadsKeysAreStable(t *testing.T) {
	t.Parallel()
	s := cveWorld(t)
	ctx := context.Background()
	s.SetParkDays(1)
	base := time.Now().Add(72 * time.Hour).Truncate(time.Minute)
	defer s.SetClock(time.Now)
	s.SetClock(time.Now)
	s.fakeClock = false // the views cut the park cutoff to the minute with a real clock; the test moves the clock inside one minute
	size := func() int {
		h := s.rowColsHolder()
		h.mu.Lock()
		defer h.mu.Unlock()
		return len(h.dvm)
	}
	f := CombinedFilter{Park: true}
	var first int
	for i, d := range []time.Duration{0, time.Second, 7 * time.Second, 31 * time.Second} {
		s.now = func() time.Time { return base.Add(d) }
		for j := 0; j < 2; j++ {
			if _, err := s.ListCVEPage(ctx, AllScope, f, CVESpec{Limit: 5}); err != nil {
				t.Fatal(err)
			}
		}
		if i == 0 {
			first = size()
		} else if n := size(); n != first {
			t.Fatalf("kept results: %d after the first request, %d after the request %d: a key changes between requests", first, n, i+1)
		}
	}
}
