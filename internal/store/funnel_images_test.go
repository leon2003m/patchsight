package store

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"patchsight/internal/inventory"
)

// imageUnitEnv: host a runs web-1 and web-2 of image r/web (digest A), host b runs web-3 of the
// same digest and db-1 of image r/db (digest B). Digest A holds, with a fix: X1 (tier now),
// X2 (tier plan, on KEV), X3 (tier plan, not on KEV) and without a fix X4 (would be now, not on
// KEV). Digest B holds only Y1 (tier plan, with a fix, not on KEV).
func imageUnitEnv(t *testing.T) *propEnv {
	t.Helper()
	e := newPropEnv(t)
	ctx := context.Background()
	snap := func(name, id string, cs ...inventory.Container) HostSnapshot {
		return HostSnapshot{Name: name, ZabbixID: id, ContainersKnown: true, Containers: cs,
			Lang: &inventory.LangScan{}, Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{}}
	}
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{
		snap("a", "1", ctr("web-1", digA, "r/web", ""), ctr("web-2", digA, "r/web", "")),
		snap("b", "2", ctr("web-3", digA, "r/web", ""), ctr("db-1", digB, "r/db", "")),
	}); err != nil {
		t.Fatal(err)
	}
	fix := func(f Finding) Finding { f.FixedVersion = "9"; return f }
	if err := e.s.SaveImageScan(ctx, digA, "r/web@"+digA, "db", 0, []Finding{
		fix(af("CVE-X1", "HIGH", VecNetwork, PrivNone, ImpactCodeExec, true)),
		fix(af("CVE-X2", "MEDIUM", VecLocal, PrivLow, ImpactDoS, false)),
		fix(af("CVE-X3", "LOW", VecLocal, PrivLow, ImpactDoS, false)),
		af("CVE-X4", "CRITICAL", VecNetwork, PrivNone, ImpactCodeExec, true),
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.s.SaveImageScan(ctx, digB, "r/db@"+digB, "db", 0, []Finding{
		fix(af("CVE-Y1", "MEDIUM", VecLocal, PrivLow, ImpactDoS, false)),
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.s.ReplaceKEV(ctx, []KEVRow{{CVE: "CVE-X2", DateAdded: "2026-01-01"}}, "2026-01-01"); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestFunnelImageUnits(t *testing.T) {
	t.Parallel()
	e := imageUnitEnv(t)
	fn := funnelOf(t, e.s, CombinedFilter{Park: true})
	// one action per image digest, not one per finding or per container
	if fn.ImageCount != 1 || fn.ImageContainers != 3 || fn.ImageHosts != 2 || fn.UpdateCount != 0 || fn.ActionCount() != 1 {
		t.Fatalf("image units=%d containers=%d hosts=%d package updates=%d", fn.ImageCount, fn.ImageContainers, fn.ImageHosts, fn.UpdateCount)
	}
	u := fn.Images[0]
	// X1 (tier now) and X2 (KEV) count. X3 (plan) and X4 (no fix, not KEV) do not.
	if u.Digest != digA || u.CVEs != 2 || u.Findings != 2 || u.KEV != 1 || u.Worst != "HIGH" || len(u.Containers) != 3 || u.Hosts != 2 {
		t.Errorf("unit = %+v", u)
	}
	// the row of the page and the do_now set of list_fix_actions hold the same containers
	ctrs, err := e.s.funnelImageCtrs(context.Background(), AllScope, CombinedFilter{Park: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(ctrs) != 3 || !ctrs[[2]string{"a", "web-1"}] || !ctrs[[2]string{"b", "web-3"}] || ctrs[[2]string{"b", "db-1"}] {
		t.Errorf("do-now containers = %v", ctrs)
	}
	// one host: only its containers
	fn = funnelOf(t, e.s, CombinedFilter{FindingFilter: FindingFilter{Host: "b"}, Park: true})
	if fn.ImageCount != 1 || fn.ImageContainers != 1 {
		t.Errorf("host b: units=%d containers=%d", fn.ImageCount, fn.ImageContainers)
	}
	// the host-only location has no image units, the container location has them
	if fn = funnelOf(t, e.s, CombinedFilter{Location: LocHost, Park: true}); fn.ImageCount != 0 {
		t.Errorf("location host: %d image units", fn.ImageCount)
	}
	if fn = funnelOf(t, e.s, CombinedFilter{Location: LocContainer, Park: true}); fn.ImageCount != 1 {
		t.Errorf("location container: %d image units", fn.ImageCount)
	}
}

// A finding that a person assessed as not affected is not in a unit; the container that has
// no other counted finding leaves the unit, and a unit without a counted finding is gone.
func TestFunnelImageUnitsAssessed(t *testing.T) {
	t.Parallel()
	e := imageUnitEnv(t)
	ctx := context.Background()
	for _, cve := range []string{"CVE-X1", "CVE-X2"} {
		in := notAffected("a", cve)
		in.Image = "r/web"
		if _, err := e.s.AssessScoped(ctx, AllScope, "admin@x", in); err != nil {
			t.Fatal(err)
		}
	}
	fn := funnelOf(t, e.s, CombinedFilter{Park: true})
	// the assessment is per host and image: both containers of host a leave, web-3 stays
	if fn.ImageCount != 1 || fn.ImageContainers != 1 || fn.Images[0].Containers[0].Name != "web-3" {
		t.Fatalf("after assessment: units=%d containers=%d %+v", fn.ImageCount, fn.ImageContainers, fn.Images)
	}
	in := notAffected("b", "CVE-X1")
	in.Image = "r/web"
	if _, err := e.s.AssessScoped(ctx, AllScope, "admin@x", in); err != nil {
		t.Fatal(err)
	}
	in = notAffected("b", "CVE-X2")
	in.Image = "r/web"
	if _, err := e.s.AssessScoped(ctx, AllScope, "admin@x", in); err != nil {
		t.Fatal(err)
	}
	if fn = funnelOf(t, e.s, CombinedFilter{Park: true}); fn.ImageCount != 0 || fn.ImageContainers != 0 {
		t.Errorf("all assessed: units=%d containers=%d", fn.ImageCount, fn.ImageContainers)
	}
}

// unitsDump is the image units of the filter as one text: from the stored rows (live false) or
// with every digest computed from its findings (live true).
func unitsDump(t *testing.T, s *Store, live bool) string {
	t.Helper()
	ctx := context.Background()
	f := funnelFilter(CombinedFilter{Park: true})
	f.scope = AllScope
	_, exc, _, err := s.listCombinedPage(ctx, AllScope, f, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	act, err := s.actCVEs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	us, edges, err := s.imageUnitsMode(ctx, f, exc, act, live)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, u := range us {
		fmt.Fprintf(&b, "%s cves=%d find=%d kev=%d worst=%d n=%d:", u.digest[:12], u.ncve, u.nfind, u.nkev, u.worst, u.nctr)
		for _, c := range u.ctrsOf(edges) {
			fmt.Fprintf(&b, " %s/%s", c.host, c.name)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// The stored rows of funnel_images give the same units as a computation from the findings,
// after every kind of change: a scan, an assessment, a container change, a feed change.
func TestFunnelImagesStoredEqualsLive(t *testing.T) {
	// not parallel: it counts funnelRebuilds, which parallel tests also change
	e := imageUnitEnv(t)
	ctx := context.Background()
	check := func(step string) {
		t.Helper()
		st, lv := unitsDump(t, e.s, false), unitsDump(t, e.s, true)
		if st != lv {
			t.Errorf("%s: stored and live differ\nstored:\n%slive:\n%s", step, st, lv)
		}
		if bad, err := e.s.VerifyAggregates(ctx); err != nil || len(bad) > 0 {
			t.Errorf("%s: verify: %v %v", step, bad, err)
		}
	}
	check("start")
	// more scanned digests, so that a feed write that hits one of them takes the partial path
	for _, d := range []string{dg("c"), dg("d"), dg("e")} {
		if err := e.s.SaveImageScan(ctx, d, "r/other@"+d, "db", 0, []Finding{{Pkg: "p", Installed: "1", VulnID: "CVE-O1", Severity: "LOW", FixedVersion: "2", Status: "fixed",
			AttackVector: VecLocal, PrivRequired: PrivLow, Impact: ImpactDoS}}); err != nil {
			t.Fatal(err)
		}
	}
	check("more digests")
	if unitsDump(t, e.s, false) == "" {
		t.Fatal("the fixture has no unit")
	}
	fix := func(f Finding) Finding { f.FixedVersion = "9"; return f }
	// a new scan: X1 is gone, a new act-now finding appears
	if err := e.s.SaveImageScan(ctx, digA, "r/web@"+digA, "db2", 0, []Finding{
		fix(af("CVE-X2", "MEDIUM", VecLocal, PrivLow, ImpactDoS, false)),
		fix(af("CVE-X5", "CRITICAL", VecNetwork, PrivNone, ImpactCodeExec, true)),
	}); err != nil {
		t.Fatal(err)
	}
	check("rescan")
	if err := e.s.SaveImageScan(ctx, digB, "r/db@"+digB, "db2", 0, []Finding{
		fix(af("CVE-Y1", "MEDIUM", VecLocal, PrivLow, ImpactDoS, false)),
		fix(af("CVE-Y2", "HIGH", VecNetwork, PrivNone, ImpactMemCorrupt, true)),
	}); err != nil {
		t.Fatal(err)
	}
	check("scan of digest B")
	// an assessment of one finding on one host
	in := notAffected("a", "CVE-X5")
	in.Image = "r/web"
	if _, err := e.s.AssessScoped(ctx, AllScope, "admin@x", in); err != nil {
		t.Fatal(err)
	}
	check("assessment")
	// a feed change: Y1 on KEV
	if err := e.s.ReplaceKEV(ctx, []KEVRow{{CVE: "CVE-X2", DateAdded: "2026-01-01"}, {CVE: "CVE-Y1", DateAdded: "2026-01-01"}}, "2026-01-01"); err != nil {
		t.Fatal(err)
	}
	check("kev change")
	// a partial feed write: CVE-X2 stays on KEV, CVE-Y1 leaves KEV, CVE-X3 (digest A) crosses the EPSS floor, so
	// the digests of those CVEs change and the others do not (the partial path: one digest in five)
	before := funnelRebuilds.Load()
	if err := e.s.ReplaceEPSS(ctx, []EPSSRow{{CVE: "CVE-X3", Score: 0.5, Percentile: 0.9}, {CVE: "CVE-O1", Score: 0.01, Percentile: 0.1}}, "2026-01-02"); err != nil {
		t.Fatal(err)
	}
	if funnelRebuilds.Load() != before {
		t.Errorf("the EPSS write rebuilt every unit: the partial path was not taken")
	}
	check("epss crossing the floor")
	if err := e.s.ReplaceEPSS(ctx, []EPSSRow{{CVE: "CVE-X3", Score: 0.05, Percentile: 0.5}}, "2026-01-03"); err != nil {
		t.Fatal(err)
	}
	check("epss leaving the floor")
	snap := func(name, id string, cs ...inventory.Container) HostSnapshot {
		return HostSnapshot{Name: name, ZabbixID: id, ContainersKnown: true, Containers: cs,
			Lang: &inventory.LangScan{}, Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{}}
	}
	// a container change: web-3 leaves, db-2 joins
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{
		snap("a", "1", ctr("web-1", digA, "r/web", ""), ctr("web-2", digA, "r/web", "")),
		snap("b", "2", ctr("db-1", digB, "r/db", ""), ctr("db-2", digB, "r/db", "")),
	}); err != nil {
		t.Fatal(err)
	}
	check("container change")
	// a digest that no container runs any more is pruned with its row
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{
		snap("a", "1", ctr("web-1", digA, "r/web", "")),
		snap("b", "2"),
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.s.PruneImages(ctx); err != nil {
		t.Fatal(err)
	}
	check("prune")
}

// With OpenLazy a stale funnel_images is not built at Open: the page computes the units from the
// findings (the same answer) until FinishStartup has built the table.
func TestFunnelImagesLazyStart(t *testing.T) {
	t.Parallel()
	e := imageUnitEnv(t)
	ctx := context.Background()
	want := unitsDump(t, e.s, false)
	if want == "" {
		t.Fatal("the fixture has no unit")
	}
	if _, err := e.s.db.ExecContext(ctx, `UPDATE summary_state SET v='stale' WHERE k='funnel'`); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`DELETE FROM funnel_images`, `DELETE FROM funnel_units`} {
		if _, err := e.s.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	path := e.s.path
	_ = e.s.Close()
	l, err := OpenLazy(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	var n int
	if err := l.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM funnel_images`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("OpenLazy built funnel_images: %d rows, %v", n, err)
	}
	if !l.funnelStale() {
		t.Fatal("OpenLazy of a stale database must wait for FinishStartup")
	}
	if got := unitsDump(t, l, false); got != want {
		t.Errorf("before FinishStartup\ngot:\n%swant:\n%s", got, want)
	}
	if fn := funnelOf(t, l, CombinedFilter{Park: true}); fn.ImageCount != 1 || fn.ImageContainers != 3 {
		t.Errorf("funnel before FinishStartup: %d units, %d containers", fn.ImageCount, fn.ImageContainers)
	}
	if err := l.FinishStartup(ctx); err != nil {
		t.Fatal(err)
	}
	if err := l.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM funnel_images`).Scan(&n); err != nil || n == 0 {
		t.Fatalf("FinishStartup did not build funnel_images: %d rows, %v", n, err)
	}
	if got := unitsDump(t, l, false); got != want {
		t.Errorf("after FinishStartup\ngot:\n%swant:\n%s", got, want)
	}
	if bad, err := l.VerifyAggregates(ctx); err != nil || len(bad) > 0 {
		t.Errorf("verify: %v %v", bad, err)
	}
}
