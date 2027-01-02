package store

import (
	"cmp"
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// cveWorld is perfWorld with feed data and maintainer VEX statements on the image findings.
func cveWorld(t *testing.T) *Store {
	t.Helper()
	s := perfWorld(t)
	ctx := context.Background()
	if err := s.ReplaceKEV(ctx, []KEVRow{{CVE: "CVE-2026-0001", DateAdded: "2026-01-01", Ransomware: true}, {CVE: "CVE-2026-0004", DateAdded: "2026-01-01"},
		{CVE: "CVE-2026-9001", DateAdded: "2026-01-01"}, {CVE: "CVE-2026-0010", DateAdded: "2026-01-01"}}, "d"); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceEPSS(ctx, []EPSSRow{{CVE: "CVE-2026-0002", Score: 0.9}, {CVE: "CVE-2026-0003", Score: 0.001}, {CVE: "CVE-2026-0006", Score: 0.5},
		{CVE: "CVE-2026-0011", Score: 0.05}, {CVE: "CVE-2026-0012", Score: 0.0501}}, "d"); err != nil {
		t.Fatal(err)
	}
	s.SetVEX(true, 0.3)
	for d := 0; d < 4; d++ {
		dg := fmt.Sprintf("sha256:%064d", d)
		var fs []Finding
		for c := 0; c < 20; c++ {
			f := Finding{Pkg: fmt.Sprintf("lib%d", c%7), Installed: "1", VulnID: fmt.Sprintf("CVE-2026-%04d", c*(d+1)%30), Severity: []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}[(c+d)%5],
				Status: "affected", Title: "img", AttackVector: []string{"network", "local", "unknown"}[c%3], PrivRequired: "none", Impact: []string{"code-exec", "dos", "info-leak", "unknown"}[c%4],
				RemoteUnauth: c%4 == 0, FixedVersion: []string{"", "2"}[c%2]}
			if c%3 == 0 {
				f.VexStatus, f.VexStatement = "not_affected", "vulnerable_code_not_present"
			} else if c%7 == 0 {
				f.VexStatus = "affected"
			}
			fs = append(fs, f)
		}
		if err := s.SaveImageScan(ctx, dg, fmt.Sprintf("reg.example/team/app%d@%s", d, dg), "db", 0, fs); err != nil {
			t.Fatal(err)
		}
	}
	// a human assessment of any state wins over the maintainer statement
	if _, err := s.AssessScoped(ctx, AllScope, "t@x", AssessInput{Host: "h04", Image: "reg.example/team/app0", VulnID: "CVE-2026-0000", State: AssessInvestigating}); err != nil {
		t.Fatalf("assess: %v", err)
	}
	verifyAggregates(t, s, "cve world")
	requireTierCoverage(t, s)
	return s
}

func plainGroup(g CVEGroup) CVEGroup {
	g.Title, g.URL = "", ""
	if len(g.Vendor) == 0 {
		g.Vendor = nil
	}
	if len(g.Vex) == 0 {
		g.Vex = nil
	}
	if len(g.Packages) == 0 {
		g.Packages = nil
	}
	return g
}

func sortedOracle(gs []CVEGroup, spec CVESpec) []CVEGroup {
	out := slices.Clone(gs)
	sgn := 1
	if spec.Desc {
		sgn = -1
	}
	slices.SortStableFunc(out, func(a, b CVEGroup) int {
		switch spec.Sort {
		case "id":
			return sgn * strings.Compare(a.VulnID, b.VulnID)
		case "priority":
			return sgn * cmp.Compare(TierRank(a.Worst), TierRank(b.Worst))
		case "severity":
			return sgn * cmp.Compare(sevScore(a.WorstSeverity), sevScore(b.WorstSeverity))
		case "hosts":
			return sgn * cmp.Compare(a.Hosts, b.Hosts)
		case "findings":
			return sgn * cmp.Compare(a.Findings, b.Findings)
		case "kev":
			return sgn * cmp.Compare(b2i(a.KEV), b2i(b.KEV))
		case "epss":
			return sgn * cmp.Compare(int(a.EPSS*1e6), int(b.EPSS*1e6))
		case "whynow": // KEV first, higher EPSS, remote first (ascending = most urgent)
			return sgn * cmp.Or(b2i(b.KEV)-b2i(a.KEV), cmp.Compare(int(b.EPSS*1e6), int(a.EPSS*1e6)), b2i(b.RemoteUnauth)-b2i(a.RemoteUnauth))
		case "fix": // every finding fixed, partly, none
			return sgn * cmp.Compare(fixRank(a.Findings, a.NoFix), fixRank(b.Findings, b.NoFix))
		}
		return 0
	})
	return out
}

// The CVE view of the summary tables equals the grouping of every finding in Go.
func TestListCVEPageEqualsOracle(t *testing.T) {
	t.Parallel()
	s := cveWorld(t)
	ctx := context.Background()
	filters := []CombinedFilter{
		{Park: true},
		{Park: true, FindingFilter: FindingFilter{Host: "h00"}},
		{Park: true, FindingFilter: FindingFilter{Severity: "CRITICAL"}},
		{Park: true, FindingFilter: FindingFilter{Severity: "LOW"}},
		{Park: true, FindingFilter: FindingFilter{Severity: "UNKNOWN"}},
		{Park: true, FindingFilter: FindingFilter{RemoteUnauth: true}},
		{Park: true, FindingFilter: FindingFilter{RemoteUnauth: true, HideUnknown: true}},
		{Park: true, FindingFilter: FindingFilter{Vector: "network"}},
		{Park: true, FindingFilter: FindingFilter{Impact: "code-exec"}},
		{Park: true, FindingFilter: FindingFilter{Query: "openssl"}},
		{Park: true, FindingFilter: FindingFilter{Query: "lib"}},
		{Park: true, FindingFilter: FindingFilter{Query: "CVE-2026-00"}},
		{Park: true, FindingFilter: FindingFilter{Hosts: []string{"h00", "h01", "h04"}}},
		{Park: true, FindingFilter: FindingFilter{Kernel: KernelOnlyInactive}},
		{Park: true, FindingFilter: FindingFilter{Kernel: KernelOnlyActive}},
		{Park: true, FindingFilter: FindingFilter{Orphan: OrphanNone, ThirdParty: ThirdNone}},
		{Park: true, Priority: TierNow}, {Park: true, Priority: TierSoon}, {Park: true, Priority: TierPlan}, {Park: true, Priority: TierWatch},
		{Park: true, Priority: TierWatch, Fix: FixNone}, {Park: true, Priority: TierNow, Fix: FixNone}, {Park: true, Priority: TierWatch, Location: LocContainer},
		{Park: true, Fix: FixAvailable}, {Park: true, Fix: FixNone}, {Park: true, Fix: FixParked},
		{Park: true, Priority: TierPlan, Fix: FixNone},
		{Park: true, Location: LocHost}, {Park: true, Location: LocContainer},
		{Park: true, Location: LocContainer, Priority: TierNow},
		{Park: true, Location: LocContainer, FindingFilter: FindingFilter{Severity: "HIGH"}},
		{Park: true, FindingFilter: FindingFilter{Severity: "HIGH"}, Fix: FixAvailable},
		{Park: true, FindingFilter: FindingFilter{Severity: "HIGH", Vector: "network", RemoteUnauth: true}, Fix: FixAvailable, Priority: TierNow},
		{Park: true, CVE: "CVE-2026-0002"},
		{Park: false},
	}
	scopes := []Scope{AllScope, TenantScope("a"), TenantScope("b"), TenantScope("a", "b"), TenantScope("none")}
	parks := []int{0, 2}
	if raceEnabled { // the race detector slows the queries ~10x: a sample of the comparisons
		// every scope stays (the tenant-isolation oracle): the cut is in the filters and park days
		parks = parks[:1]
		filters = []CombinedFilter{filters[0], filters[5], filters[16], filters[25]}
	}
	checked := 0
	for _, parkDays := range parks {
		s.SetParkDays(parkDays)
		times := []time.Time{time.Now()}
		if parkDays > 0 {
			times = []time.Time{time.Now().Add(48 * time.Hour), time.Now().Add(24 * 40 * time.Hour)} // the parked groups appear
		}
		for _, now := range times {
			s.SetClock(func() time.Time { return now })
			for _, sc := range scopes {
				for _, f := range filters {
					of := f
					if f.CVE != "" {
						of.Query = f.CVE
					}
					want, err := s.listCVEGroupsOracle(ctx, sc, of, 1<<20)
					if err != nil {
						t.Fatal(err)
					}
					if f.CVE != "" { // the oracle matches by text: keep the exact id
						want.Groups = slices.DeleteFunc(want.Groups, func(g CVEGroup) bool { return g.VulnID != f.CVE })
						continue
					}
					got, err := s.ListCVEPage(ctx, sc, f, CVESpec{Limit: 1 << 20})
					if err != nil {
						t.Fatal(err)
					}
					checked++
					where := fmt.Sprintf("park %d now+%v scope %v filter %+v", parkDays, -time.Until(now).Round(time.Hour), sc, f)
					if got.CVEs != want.CVEs || got.Findings != want.Findings {
						t.Errorf("%s: %d CVEs %d findings, want %d and %d", where, got.CVEs, got.Findings, want.CVEs, want.Findings)
					}
					if !reflect.DeepEqual(got.ActNow, want.ActNow) {
						t.Errorf("%s: act now %+v, want %+v", where, got.ActNow, want.ActNow)
					}
					gc, wc := normalizeList(got.Combined), normalizeList(want.Combined)
					if !reflect.DeepEqual(gc, wc) {
						t.Errorf("%s: combined differs:\n got %+v\n want %+v", where, gc.FixCounts, wc.FixCounts)
					}
					if len(got.Groups) != len(want.Groups) {
						t.Errorf("%s: %d groups, want %d", where, len(got.Groups), len(want.Groups))
						continue
					}
					for i := range got.Groups {
						g, w := plainGroup(got.Groups[i]), plainGroup(want.Groups[i])
						if !reflect.DeepEqual(g, w) {
							t.Errorf("%s: group %d differs:\n got  %+v\n want %+v", where, i, g, w)
							break
						}
					}
					// pages and sorts
					srts := []string{"", "id", "priority", "severity", "hosts", "findings", "kev", "epss", "whynow", "fix", "no-such-key"}
					if raceEnabled {
						srts = []string{"", "severity", "epss", "whynow", "fix"}
					}
					for _, srt := range srts {
						if len(f.FindingFilter.Hosts) > 0 || f.Park == false || parkDays > 0 {
							continue
						}
						for _, desc := range []bool{false, true} {
							spec := CVESpec{Sort: srt, Desc: desc, Offset: 3, Limit: 7}
							pg, err := s.ListCVEPage(ctx, sc, f, spec)
							if err != nil {
								t.Fatal(err)
							}
							exp := cut(sortedOracle(want.Groups, spec), spec.Offset, spec.Offset+spec.Limit)
							var gi, ei []string
							for _, g := range pg.Groups {
								gi = append(gi, g.VulnID)
							}
							for _, g := range exp {
								ei = append(ei, g.VulnID)
							}
							if fmt.Sprint(gi) != fmt.Sprint(ei) {
								t.Errorf("%s sort %q desc %v:\n got  %v\n want %v", where, srt, desc, gi, ei)
							}
						}
					}
				}
			}
		}
	}
	s.SetClock(time.Now)
	s.SetParkDays(0)
	t.Logf("%d filter and scope combinations compared", checked)
}
