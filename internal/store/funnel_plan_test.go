package store

import (
	"context"
	"strings"
	"testing"
)

// The level 1 query finds the finding groups through the partial indexes of
// migration 0065, each with an index search (the tier, the CVE), and never scans
// the table. The indexes are not covering for SQLite (tier_rank and hasfix are
// generated columns), so the test does not ask for that.
func TestFunnelUpdatesPlan(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	p := plan(t, s, funnelUpdatesSQL(), "", "", `["*"]`, `[]`, 0.1)
	noScan(t, "funnel updates", p, "g", "finding_groups")
	for _, want := range []string{"SEARCH g USING INDEX finding_groups_fix_tier (tier_rank=?)", "SEARCH g USING INDEX finding_groups_fix_vuln (vuln_id=?)"} {
		if !strings.Contains(p, want) {
			t.Errorf("plan lacks %q:\n%s", want, p)
		}
	}
}

// The severity counts come from the small count tables.
func TestFunnelSeverityPlan(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	f := funnelFilter(CombinedFilter{FindingFilter: FindingFilter{scope: AllScope}})
	_, a9 := f.where(false)
	p := plan(t, s, `SELECT c.severity,c.hasfix,SUM(c.n) FROM finding_group_counts c WHERE `+countFilterSQL()+` GROUP BY 1,2`, a9...)
	noScan(t, "funnel severities", p, "finding_groups", "findings")
	p = plan(t, s, `SELECT d.digest,d.severity,d.hasfix,SUM(d.n) FROM digest_counts d WHERE d.digest IN (SELECT value FROM json_each(?1)) GROUP BY 1,2,3`, `["x"]`)
	noScan(t, "funnel digests", p, "d", "digest_counts", "image_findings")
}

// On the mixed world (inactive kernels, container hosts, assessments, images) the
// funnel holds exactly the findings of the list, for every host filter and scope.
func TestFunnelHoldsEveryFinding(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	ctx := context.Background()
	for _, sc := range []Scope{AllScope, TenantScope("a"), TenantScope("a", "b")} {
		for _, host := range []string{"", "h00", "h01", "h02", "h04"} {
			f := CombinedFilter{FindingFilter: FindingFilter{Host: host}, Park: true}
			l, err := s.ListCVEPage(ctx, sc, f, CVESpec{Limit: 1})
			if err != nil {
				t.Fatal(err)
			}
			all, err := s.ListCombinedScoped(ctx, sc, f, 0)
			if err != nil {
				t.Fatal(err)
			}
			total := 0
			for _, c := range l.Funnel.Sev {
				if c.Fixable < 0 || c.NoFix < 0 {
					t.Errorf("negative count %+v", l.Funnel.Sev)
				}
				total += c.Total()
			}
			if total != all.Total+all.FixCounts.Parked {
				t.Errorf("%s host %q: funnel %d, list %d + %d parked", sc.json(), host, total, all.Total, all.FixCounts.Parked)
			}
			if l.Funnel.UpdateCount != len(l.Funnel.Updates) {
				t.Errorf("update list is cut: %d of %d", len(l.Funnel.Updates), l.Funnel.UpdateCount)
			}
		}
	}
}
