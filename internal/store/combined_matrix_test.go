package store

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"
)

// The findings view on the image facts (no pair table), against the complete
// sorted list: every sort in both directions, several scopes, each filter alone
// and in pairs, on a world with maintainer VEX, a human assessment, KEV and EPSS
// and several tenants. The pages are the first one, one that starts inside a
// block, one that crosses a block, the last (partial) page, one that ends exactly
// at the end and one past the end.
func TestFindingsViewMatrixAgainstSlow(t *testing.T) {
	t.Parallel()
	s := cveWorld(t)
	ctx := context.Background()
	singles := []CombinedFilter{
		{},
		{FindingFilter: FindingFilter{Severity: "HIGH"}},
		{FindingFilter: FindingFilter{Query: "lib1"}},
		{FindingFilter: FindingFilter{Host: "h00"}},
		{Priority: TierNow},
		{Fix: FixAvailable}, {Fix: FixNone},
		{Location: LocContainer}, {Location: LocHost},
		{FindingFilter: FindingFilter{RemoteUnauth: true}},
		{FindingFilter: FindingFilter{Vector: "network"}},
		{FindingFilter: FindingFilter{Impact: "code-exec"}},
	}
	filters := slices.Clone(singles)
	for i := 1; i < len(singles); i++ {
		for j := i + 1; j < len(singles); j += 3 {
			a, b := singles[i], singles[j]
			m := a
			if b.Priority != "" {
				m.Priority = b.Priority
			}
			if b.Fix != "" {
				m.Fix = b.Fix
			}
			if b.Location != "" {
				m.Location = b.Location
			}
			if b.Severity != "" {
				m.Severity = b.Severity
			}
			if b.Query != "" {
				m.Query = b.Query
			}
			if b.Host != "" {
				m.Host = b.Host
			}
			m.RemoteUnauth = m.RemoteUnauth || b.RemoteUnauth
			if b.Vector != "" {
				m.Vector = b.Vector
			}
			if b.Impact != "" {
				m.Impact = b.Impact
			}
			filters = append(filters, m)
		}
	}
	sorts := []string{"", SortID, SortPriority, SortSeverity, SortHost, SortPackage, SortSeen}
	scopes := []Scope{AllScope, TenantScope("a"), TenantScope("b"), TenantScope("a", "b"), TenantScope("none"), {}}
	if raceEnabled {
		sorts = []string{"", SortID, SortPackage}
		// every scope stays (the tenant-isolation oracle): the cut is in the filters
		filters = []CombinedFilter{filters[0], filters[len(filters)/2], filters[len(filters)-1]}
	}
	s.SetClock(func() time.Time { return time.Now().Add(48 * time.Hour) })
	defer s.SetClock(time.Now)
	checked := 0
	const limit = 9
	for _, sc := range scopes {
		for _, f := range filters {
			sf := f
			base, err := s.listCombinedSlow(ctx, sc, sf, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			total := len(base.Findings)
			pages := [][2]int{{0, limit}, {1, limit}, {total / 2, limit}, {max(0, total-limit), limit}, {max(0, total-4), limit}, {total, limit}, {total + 50, limit}}
			if total > 12 {
				pages = append(pages, [2]int{total / 3, 2*limit + 1})
			}
			for _, srt := range sorts {
				for _, desc := range []bool{false, true} {
					for _, pg := range pages {
						pf := f
						pf.Sort, pf.Desc = srt, desc
						got, err := s.ListCombinedPage(ctx, sc, pf, pg[0], pg[1])
						if err != nil {
							t.Fatal(err)
						}
						want := expectedPage(base.Findings, nil, srt, desc, pg[0], pg[1])
						checked++
						g, w := normalizeList(CombinedList{Findings: got.Findings}), normalizeList(CombinedList{Findings: want})
						if fmt.Sprint(keysOf(g.Findings)) != fmt.Sprint(keysOf(w.Findings)) {
							t.Fatalf("scope %v filter %+v sort %q desc %v page %v of %d:\n got  %v\n want %v", sc, f, srt, desc, pg, total, keysOf(g.Findings), keysOf(w.Findings))
						}
						if got.Total != base.Total {
							t.Fatalf("scope %v filter %+v: total %d, want %d", sc, f, got.Total, base.Total)
						}
					}
				}
			}
		}
	}
	t.Logf("%d pages compared", checked)
}
