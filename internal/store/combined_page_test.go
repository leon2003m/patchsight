package store

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func sevScore(s string) int {
	switch s {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	}
	return 0
}

// the feed rows the "whynow" sort is checked with
var (
	wnKEV  = map[string]bool{"CVE-2026-0002": true, "CVE-2026-0005": true}
	wnEPSS = map[string]float64{"CVE-2026-0001": 0.5, "CVE-2026-0000": 0.9, "CVE-2026-0005": 0.1}
)

// expectedPage sorts the complete list of the straightforward path the way the
// page does (a stable sort by one key over the urgency order) and cuts it. vexRank
// (see vexRankFn) ranks the findings for the "vex" sort; only that sort needs it.
func expectedPage(all []ListedFinding, vexRank func(ListedFinding) int, sort string, desc bool, offset, limit int) []ListedFinding {
	rows := slices.Clone(all)
	sgn := 1
	if desc {
		sgn = -1
	}
	slices.SortStableFunc(rows, func(a, b ListedFinding) int {
		switch sort {
		case SortID:
			return sgn * strings.Compare(a.VulnID, b.VulnID)
		case SortPriority:
			return sgn * cmp.Compare(TierRank(a.Priority()), TierRank(b.Priority()))
		case SortSeverity:
			return sgn * cmp.Compare(sevScore(a.Severity), sevScore(b.Severity))
		case SortHost:
			return sgn * strings.Compare(a.Host, b.Host)
		case SortPackage:
			return sgn * strings.Compare(a.Pkg, b.Pkg)
		case SortSeen:
			return sgn * strings.Compare(a.FirstSeen, b.FirstSeen)
		case SortFix: // fixed version first
			return sgn * cmp.Compare(b2i(a.FixedVersion == ""), b2i(b.FixedVersion == ""))
		case SortStatus:
			return sgn * strings.Compare(statusText(a.Status), statusText(b.Status))
		case SortVex: // the rank of the vendor verdict or the VEX status, most urgent first
			return sgn * cmp.Compare(vexRank(a), vexRank(b))
		case SortWhyNow: // KEV, EPSS, remote: most urgent first
			return sgn * cmp.Or(b2i(wnKEV[b.VulnID])-b2i(wnKEV[a.VulnID]), cmp.Compare(int(wnEPSS[b.VulnID]*1e6), int(wnEPSS[a.VulnID]*1e6)), b2i(b.RemoteUnauth)-b2i(a.RemoteUnauth))
		case SortAttack: // remote first, then the impact rank
			return sgn * cmp.Or(b2i(b.RemoteUnauth)-b2i(a.RemoteUnauth), cmp.Compare(impactRank(a.Impact), impactRank(b.Impact)))
		}
		return 0
	})
	if offset > len(rows) {
		offset = len(rows)
	}
	return rows[offset:min(len(rows), offset+limit)]
}

// Every page of every sort equals the same cut of the complete sorted list.
func TestListCombinedPageEqualsSortedSlow(t *testing.T) {
	t.Parallel()
	listCombinedPageEqualsSortedSlow(t)
}

// listCombinedPageEqualsSortedSlow is the body of TestListCombinedPageEqualsSortedSlow. The RowCols variant
// calls it with changed package globals, so it must not call t.Parallel itself.
func listCombinedPageEqualsSortedSlow(t *testing.T) {
	s := perfWorld(t)
	vendorWorld(t, s)
	ctx := context.Background()
	var kevRows []KEVRow
	for c := range wnKEV {
		kevRows = append(kevRows, KEVRow{CVE: c, DateAdded: "2026-01-01"})
	}
	if err := s.ReplaceKEV(ctx, kevRows, "d"); err != nil { // the stored kev flags follow the catalogue
		t.Fatal(err)
	}
	requireTierCoverage(t, s)
	for c, v := range wnEPSS {
		if _, err := s.db.ExecContext(ctx, `INSERT OR REPLACE INTO epss(cve,score,percentile) VALUES (?1,?2,0)`, c, v); err != nil {
			t.Fatal(err)
		}
	}
	filters := []CombinedFilter{
		{},
		{FindingFilter: FindingFilter{Severity: "HIGH"}},
		{FindingFilter: FindingFilter{Query: "openssl"}},
		{FindingFilter: FindingFilter{Query: "lib"}},
		{FindingFilter: FindingFilter{Host: "h00"}},
		{Priority: TierNow}, {Priority: TierSoon}, {Priority: TierPlan}, {Priority: TierWatch}, {Priority: TierWatch, Fix: FixNone},
		{Fix: FixNone}, {Fix: FixAvailable},
		{Location: LocContainer}, {Location: LocHost},
		{FindingFilter: FindingFilter{RemoteUnauth: true}},
		{FindingFilter: FindingFilter{Kernel: KernelOnlyInactive}},
		{CVE: "CVE-2026-0002"},
		{CVE: "CVE-2026-0000", FindingFilter: FindingFilter{Host: "h02"}},
	}
	sorts := []string{"", SortID, SortPriority, SortSeverity, SortHost, SortPackage, SortSeen, SortAttack, SortFix, SortStatus, SortWhyNow, SortVex, "no-such-key"}
	if raceEnabled { // the race detector slows the queries ~10x: a sample of the comparisons
		sorts = []string{"", SortSeverity, SortHost, SortAttack, SortFix, SortStatus, SortWhyNow, SortVex}
		filters = append(filters[:5:5], CombinedFilter{Priority: TierWatch}) // a sample, with the fourth tier
	}
	pages := [][2]int{{0, 7}, {7, 7}, {20, 5}, {0, 1000}, {5000, 10}}
	clocks := []time.Time{time.Now(), time.Now().Add(48 * time.Hour)}
	if raceEnabled {
		pages, clocks = [][2]int{{7, 7}, {0, 1000}, {5000, 10}}, clocks[1:]
	}
	checked := 0
	for _, now := range clocks {
		s.SetClock(func() time.Time { return now })
		for _, sc := range []Scope{AllScope, TenantScope("a")} {
			for _, f := range filters {
				slowF := f
				if f.CVE != "" { // the straightforward path matches by text: keep the exact id afterwards
					slowF.Query = f.CVE
				}
				base, err := s.listCombinedSlow(ctx, sc, slowF, 1<<20)
				if err != nil {
					t.Fatal(err)
				}
				if f.CVE != "" {
					base.Findings = slices.DeleteFunc(base.Findings, func(l ListedFinding) bool { return l.VulnID != f.CVE })
				}
				vexRank := vexRankFn(t, s, base.Findings)
				for _, srt := range sorts {
					for _, desc := range []bool{false, true} {
						for _, pg := range pages {
							pf := f
							pf.Sort, pf.Desc = srt, desc
							got, err := s.ListCombinedPage(ctx, sc, pf, pg[0], pg[1])
							if err != nil {
								t.Fatal(err)
							}
							want := expectedPage(base.Findings, vexRank, srt, desc, pg[0], pg[1])
							checked++
							g, w := normalizeList(CombinedList{Findings: got.Findings}), normalizeList(CombinedList{Findings: want})
							if fmt.Sprint(keysOf(g.Findings)) != fmt.Sprint(keysOf(w.Findings)) {
								t.Fatalf("scope %v filter %+v sort %q desc %v page %v:\n got  %v\n want %v", sc, f, srt, desc, pg, keysOf(g.Findings), keysOf(w.Findings))
							}
							if f.CVE == "" && got.Total != base.Total {
								t.Fatalf("total %d, want %d (%+v)", got.Total, base.Total, f)
							}
						}
					}
				}
			}
		}
	}
	s.SetClock(time.Now)
	t.Logf("%d pages compared", checked)
}

func keysOf(rs []ListedFinding) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.Host + "/" + r.Container + "/" + r.Pkg + "/" + r.VulnID + "/" + r.Installed
	}
	return out
}

func statusText(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}
