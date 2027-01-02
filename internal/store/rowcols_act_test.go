package store

import (
	"context"
	"reflect"
	"testing"
	"time"
)

// TestPageHeaderCopyEqualsTables: the CVE side of a /vulns page (host count of the headline, counts, funnel)
// and the rows of the keyed sorts are the same with the column copy and without it, for several scopes
// and filters that name no search text, with parking on and every page boundary of a small page.
func TestPageHeaderCopyEqualsTables(t *testing.T) {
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
	type result struct {
		gl CVEGroupList
		cl CombinedList
	}
	run := func(on bool) []result {
		var out []result
		withRowCols(on, func() {
			for _, sc := range scopes {
				for _, f := range filters {
					gl, err := s.ListCVEPage(ctx, sc, f, CVESpec{Limit: 5})
					if err != nil {
						t.Fatal(err)
					}
					out = append(out, result{gl: gl})
					for _, sortKey := range []string{SortFix, SortStatus, SortVex, SortWhyNow} {
						for _, desc := range []bool{false, true} {
							ff := f
							ff.Sort, ff.Desc = sortKey, desc
							for off := 0; off < 12; off += 3 {
								gl, cl, err := s.ListFindingsPage(ctx, sc, ff, off, 3)
								if err != nil {
									t.Fatal(err)
								}
								out = append(out, result{gl: gl, cl: cl})
							}
						}
					}
				}
			}
		})
		return out
	}
	want := run(false)
	before := rowColsReads.Load()
	got := run(true)
	if rowColsReads.Load() == before {
		t.Fatal("the copy answered nothing")
	}
	if len(want) != len(got) {
		t.Fatalf("%d results against %d", len(want), len(got))
	}
	for i := range want {
		if !reflect.DeepEqual(want[i], got[i]) {
			t.Fatalf("result %d differs:\n tables %+v\n copy   %+v", i, want[i], got[i])
		}
	}
}

// TestActCVEsFollowsFeedAndFloor: the kept set of act-now CVEs (KEV, or an EPSS score at or above the floor)
// sees a write of kev, a write of epss that moves a score across the floor, and a change of only the floor.
func TestActCVEsFollowsFeedAndFloor(t *testing.T) {
	t.Parallel()
	s := cveWorld(t) // floor 0.3; KEV: 0001 0004 9001 0010; EPSS: 0002 0.9, 0003 0.001, 0006 0.5, 0011 0.05, 0012 0.0501
	ctx := context.Background()
	has := func(step string, want map[string]bool) {
		t.Helper()
		got, err := s.actCVEs(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for id, w := range want {
			if got[id] != w {
				t.Fatalf("%s: %s in the set is %v, want %v (set %v)", step, id, got[id], w, got)
			}
		}
	}
	has("first", map[string]bool{"CVE-2026-0001": true, "CVE-2026-0002": true, "CVE-2026-0006": true, "CVE-2026-0003": false, "CVE-2026-0011": false, "CVE-2026-0007": false})
	has("second read from the memory", map[string]bool{"CVE-2026-0001": true, "CVE-2026-0011": false})
	if err := s.ReplaceKEV(ctx, []KEVRow{{CVE: "CVE-2026-0007", DateAdded: "2026-01-01"}}, "d2"); err != nil {
		t.Fatal(err)
	}
	has("kev replaced", map[string]bool{"CVE-2026-0007": true, "CVE-2026-0001": false, "CVE-2026-0002": true})
	if _, err := s.db.ExecContext(ctx, `UPDATE epss SET score=0.35 WHERE cve='CVE-2026-0011'`); err != nil {
		t.Fatal(err)
	}
	has("score above the floor", map[string]bool{"CVE-2026-0011": true})
	if _, err := s.db.ExecContext(ctx, `UPDATE epss SET score=0.29 WHERE cve='CVE-2026-0002'`); err != nil {
		t.Fatal(err)
	}
	has("score below the floor", map[string]bool{"CVE-2026-0002": false, "CVE-2026-0011": true, "CVE-2026-0006": true})
	s.SetVEX(true, 0.2) // only the floor changes
	has("floor lowered", map[string]bool{"CVE-2026-0002": true, "CVE-2026-0011": true, "CVE-2026-0003": false})
	s.SetVEX(true, 0.4)
	has("floor raised", map[string]bool{"CVE-2026-0002": false, "CVE-2026-0011": false, "CVE-2026-0006": true, "CVE-2026-0007": true})
}
