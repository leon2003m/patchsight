package store

import (
	"context"
	"slices"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

const day = 24 * time.Hour

func nofix(f Finding) Finding { f.FixedVersion = ""; return f }

func withFix(f Finding, v string) Finding { f.FixedVersion = v; return f }

func parkIDs(l CombinedList) []string {
	var out []string
	for _, f := range l.Findings {
		out = append(out, f.VulnID)
	}
	slices.Sort(out)
	return out
}

func listPark(t *testing.T, s *Store, sc Scope, f CombinedFilter) CombinedList {
	t.Helper()
	f.Park = true
	l, err := s.ListCombinedScoped(context.Background(), sc, f, 1000)
	if err != nil {
		t.Fatal(err)
	}
	slow, err := s.listCombinedSlow(context.Background(), sc, f, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := parkIDs(l), parkIDs(slow); !slices.Equal(got, want) || l.Total != slow.Total || l.FixCounts != slow.FixCounts || !mapsEqualCounts(l.Counts, slow.Counts) ||
		l.UnknownVector != slow.UnknownVector || l.UnknownImpact != slow.UnknownImpact {
		t.Fatalf("fast and slow path differ for %+v:\n fast %v total %d fix %+v counts %v\n slow %v total %d fix %+v counts %v",
			f, got, l.Total, l.FixCounts, l.Counts, want, slow.Total, slow.FixCounts, slow.Counts)
	}
	return l
}

func mapsEqualCounts(a, b map[string]TierCount) bool {
	for _, k := range Tiers {
		if a[k] != b[k] {
			return false
		}
	}
	return true
}

// parkEnv: with a 30 day rule, host a has an old no-fix critical (CVE-OLD-CRIT), an old no-fix
// low (CVE-OLD-LOW), a fresh no-fix critical (CVE-NEW-CRIT) and an old finding with a fix
// (CVE-OLD-FIX); host b has one old no-fix critical only (CVE-B-ONLY).
func parkEnv(t *testing.T) *propEnv {
	t.Helper()
	e := newPropEnv(t)
	e.s.SetParkDays(30)
	crit := func(id string) Finding {
		f := af(id, "CRITICAL", VecNetwork, PrivNone, ImpactCodeExec, true)
		f.FixedVersion = ""
		return f
	}
	low := func(id string) Finding {
		f := af(id, "LOW", VecLocal, PrivLow, ImpactDoS, false)
		f.FixedVersion = ""
		return f
	}
	e.scan(t, "a", crit("CVE-OLD-CRIT"), low("CVE-OLD-LOW"), withFix(low("CVE-OLD-FIX"), "2"))
	e.scan(t, "b", crit("CVE-B-ONLY"))
	e.advance(40 * day)
	e.scan(t, "a", crit("CVE-OLD-CRIT"), low("CVE-OLD-LOW"), withFix(low("CVE-OLD-FIX"), "2"), crit("CVE-NEW-CRIT"))
	e.scan(t, "b", crit("CVE-B-ONLY"))
	return e
}

func TestParkedClassificationBoundary(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		age    time.Duration
		parked bool
	}{
		{"N-1 days", 29 * day, false},
		{"N days", 30 * day, false}, // older than N days: exactly N is still fresh
		{"N+1 days", 31 * day, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newPropEnv(t)
			e.s.SetParkDays(30)
			e.scan(t, "a", nofix(af("CVE-X", "HIGH", VecNetwork, PrivNone, ImpactCodeExec, true)))
			e.advance(tc.age)
			def := listPark(t, e.s, AllScope, CombinedFilter{})
			bucket := listPark(t, e.s, AllScope, CombinedFilter{Fix: FixParked})
			none := listPark(t, e.s, AllScope, CombinedFilter{Fix: FixNone})
			if got := len(def.Findings) == 0; got != tc.parked {
				t.Errorf("default list empty=%v, want %v", got, tc.parked)
			}
			if got := len(bucket.Findings) == 1; got != tc.parked {
				t.Errorf("bucket has the finding=%v, want %v", got, tc.parked)
			}
			if len(none.Findings) != 1 {
				t.Errorf("fix=none must list it either way, got %v", parkIDs(none))
			}
			if got := def.FixCounts.Parked == 1; got != tc.parked {
				t.Errorf("FixCounts.Parked=%d, want parked=%v", def.FixCounts.Parked, tc.parked)
			}
		})
	}
}

func TestParkedBucketAndMainList(t *testing.T) {
	t.Parallel()
	e := parkEnv(t)
	def := listPark(t, e.s, AllScope, CombinedFilter{})
	if got, want := parkIDs(def), []string{"CVE-NEW-CRIT", "CVE-OLD-FIX"}; !slices.Equal(got, want) {
		t.Errorf("default list %v, want %v", got, want)
	}
	if def.Total != 2 {
		t.Errorf("default total %d, want 2", def.Total)
	}
	if def.FixCounts.Parked != 3 || def.FixCounts.None != 4 || def.FixCounts.Total() != 5 {
		t.Errorf("fix counts %+v, want parked 3, none 4, total 5", def.FixCounts)
	}
	var tiers int
	for _, c := range def.Counts {
		tiers += c.Host + c.Container
	}
	if tiers != 2 {
		t.Errorf("tier counts add up to %d, want 2 (parked left out)", tiers)
	}
	b := listPark(t, e.s, AllScope, CombinedFilter{Fix: FixParked})
	if got, want := parkIDs(b), []string{"CVE-B-ONLY", "CVE-OLD-CRIT", "CVE-OLD-LOW"}; !slices.Equal(got, want) {
		t.Errorf("bucket %v, want %v", got, want)
	}
	n := listPark(t, e.s, AllScope, CombinedFilter{Fix: FixNone})
	if got, want := parkIDs(n), []string{"CVE-B-ONLY", "CVE-NEW-CRIT", "CVE-OLD-CRIT", "CVE-OLD-LOW"}; !slices.Equal(got, want) {
		t.Errorf("fix=none %v, want %v", got, want)
	}
	a := listPark(t, e.s, AllScope, CombinedFilter{Fix: FixAvailable})
	if got, want := parkIDs(a), []string{"CVE-OLD-FIX"}; !slices.Equal(got, want) {
		t.Errorf("fix=available %v, want %v", got, want)
	}
	// the other filters work on the bucket: host, priority, severity, search text
	if got := parkIDs(listPark(t, e.s, AllScope, CombinedFilter{Fix: FixParked, FindingFilter: FindingFilter{Host: "b"}})); !slices.Equal(got, []string{"CVE-B-ONLY"}) {
		t.Errorf("bucket of host b %v", got)
	}
	if got := parkIDs(listPark(t, e.s, AllScope, CombinedFilter{Fix: FixParked, Priority: TierPlan})); !slices.Equal(got, []string{"CVE-OLD-LOW"}) {
		t.Errorf("bucket, plan tier %v", got)
	}
	if got := parkIDs(listPark(t, e.s, AllScope, CombinedFilter{Fix: FixParked, FindingFilter: FindingFilter{Severity: "CRITICAL"}})); !slices.Equal(got, []string{"CVE-B-ONLY", "CVE-OLD-CRIT"}) {
		t.Errorf("bucket, critical %v", got)
	}
	if got := parkIDs(listPark(t, e.s, AllScope, CombinedFilter{Fix: FixParked, FindingFilter: FindingFilter{Query: "OLD-LOW"}})); !slices.Equal(got, []string{"CVE-OLD-LOW"}) {
		t.Errorf("bucket, search %v", got)
	}
	if got := parkIDs(listPark(t, e.s, AllScope, CombinedFilter{FindingFilter: FindingFilter{Query: "CVE-"}})); !slices.Equal(got, []string{"CVE-NEW-CRIT", "CVE-OLD-FIX"}) {
		t.Errorf("default list with a search %v", got)
	}
	// a caller that does not ask for parking sees the old behaviour
	all, err := e.s.ListCombinedScoped(context.Background(), AllScope, CombinedFilter{}, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(all.Findings) != 5 || all.FixCounts.Parked != 0 {
		t.Errorf("without Park: %v parked=%d, want all 5 and none parked", parkIDs(all), all.FixCounts.Parked)
	}
}

func TestParkedReturnsWhenFixAppears(t *testing.T) {
	t.Parallel()
	e := parkEnv(t)
	if got := parkIDs(listPark(t, e.s, AllScope, CombinedFilter{Fix: FixParked, FindingFilter: FindingFilter{Host: "b"}})); len(got) != 1 {
		t.Fatalf("setup: %v", got)
	}
	f := af("CVE-B-ONLY", "CRITICAL", VecNetwork, PrivNone, ImpactCodeExec, true)
	e.advance(day)
	e.scan(t, "b", withFix(f, "9"))
	def := listPark(t, e.s, AllScope, CombinedFilter{FindingFilter: FindingFilter{Host: "b"}})
	if got := parkIDs(def); !slices.Equal(got, []string{"CVE-B-ONLY"}) {
		t.Errorf("after the fix the finding is back in the main list: %v", got)
	}
	if b := listPark(t, e.s, AllScope, CombinedFilter{Fix: FixParked, FindingFilter: FindingFilter{Host: "b"}}); len(b.Findings) != 0 || b.FixCounts.Parked != 0 {
		t.Errorf("bucket still has %v", parkIDs(b))
	}
}

func TestParkingOff(t *testing.T) {
	t.Parallel()
	e := parkEnv(t)
	e.s.SetParkDays(0)
	def := listPark(t, e.s, AllScope, CombinedFilter{})
	if len(def.Findings) != 5 || def.FixCounts.Parked != 0 {
		t.Errorf("N=0: %v parked=%d, want all 5 listed", parkIDs(def), def.FixCounts.Parked)
	}
	if b := listPark(t, e.s, AllScope, CombinedFilter{Fix: FixParked}); len(b.Findings) != 0 {
		t.Errorf("N=0: the bucket must be empty, got %v", parkIDs(b))
	}
	if n := listPark(t, e.s, AllScope, CombinedFilter{Fix: FixNone}); len(n.Findings) != 4 {
		t.Errorf("N=0: fix=none %v", parkIDs(n))
	}
	hs, err := e.s.ListHostsScoped(context.Background(), AllScope)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hs {
		if h.VulnParked != 0 || h.OpenTotal() != h.VulnTotal {
			t.Errorf("N=0: host %s parked %d", h.Name, h.VulnParked)
		}
	}
	e.s.SetParkDays(-5)
	if e.s.ParkDays() != 0 {
		t.Error("a negative value switches parking off")
	}
}

func TestParkedHostCountsOverviewAndStatus(t *testing.T) {
	t.Parallel()
	e := parkEnv(t)
	ctx := context.Background()
	hs, err := e.s.ListHostsScoped(ctx, AllScope)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]HostSummary{}
	for _, h := range hs {
		by[h.Name] = h
	}
	a, b := by["a"], by["b"]
	// the full counts stay (MCP, status numbers); the open counts leave the parked groups out
	if a.VulnTotal != 4 || a.VulnCritical != 2 || a.VulnNoFix != 3 || a.VulnParked != 2 || a.VulnParkedCritical != 1 {
		t.Errorf("host a counts: %+v", a)
	}
	if a.OpenTotal() != 2 || a.OpenNoFix() != 1 {
		t.Errorf("host a open total %d no-fix %d, want 2 and 1", a.OpenTotal(), a.OpenNoFix())
	}
	if a.CriticalNoFix != 1 || a.CriticalActionable != 0 {
		t.Errorf("host a critical split: nofix %d actionable %d, want 1 (the fresh one) and 0", a.CriticalNoFix, a.CriticalActionable)
	}
	if b.VulnCritical != 1 || b.VulnParkedCritical != 1 || b.CriticalNoFix != 0 || b.OpenTotal() != 0 {
		t.Errorf("host b counts: %+v", b)
	}
	ov, err := e.s.OverviewScoped(ctx, AllScope)
	if err != nil {
		t.Fatal(err)
	}
	if ov.ParkDays != 30 || ov.ParkedFindings != 3 || ov.ParkedCritical != 2 || ov.HostsWithParked != 2 || ov.HostsOnlyParked != 1 {
		t.Errorf("overview parked: %+v", ov)
	}
	if ov.HostsCritical != 1 {
		t.Errorf("hosts critical %d, want 1 (host a through its fresh critical; host b has only a parked one)", ov.HostsCritical)
	}
	// the status numbers do not change: every finding is in Findings, the parked part is reported apart
	st, err := e.s.HostStatusScoped(ctx, AllScope)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range st {
		switch h.Name {
		case "a":
			if *h.Findings != (Severities{Critical: 2, Low: 2}) || *h.Parked != (Severities{Critical: 1, Low: 1}) {
				t.Errorf("status a: findings %+v parked %+v", *h.Findings, *h.Parked)
			}
		case "b":
			if *h.Findings != (Severities{Critical: 1}) || *h.Parked != (Severities{Critical: 1}) {
				t.Errorf("status b: findings %+v parked %+v", *h.Findings, *h.Parked)
			}
		}
	}
	e.s.SetParkDays(0)
	st0, err := e.s.HostStatusScoped(ctx, AllScope)
	if err != nil {
		t.Fatal(err)
	}
	for i, h := range st0 {
		if *h.Findings != *st[i].Findings || (*h.Parked != Severities{}) {
			t.Errorf("status %s with parking off: findings %+v parked %+v", h.Name, *h.Findings, *h.Parked)
		}
	}
}

func TestParkedTenantScope(t *testing.T) {
	t.Parallel()
	e := parkEnv(t)
	sc := TenantScope("nobody")
	l := listPark(t, e.s, sc, CombinedFilter{Fix: FixParked})
	if len(l.Findings) != 0 || l.FixCounts.Parked != 0 {
		t.Errorf("a scope without hosts sees %v parked=%d", parkIDs(l), l.FixCounts.Parked)
	}
	ov, err := e.s.OverviewScoped(context.Background(), sc)
	if err != nil {
		t.Fatal(err)
	}
	if ov.ParkedFindings != 0 || ov.HostsWithParked != 0 {
		t.Errorf("overview of an empty scope: %+v", ov)
	}
}

// Container image findings carry no first_seen: they are never parked, whatever their fix state.
func TestParkedContainerFindingsStayInTheMainList(t *testing.T) {
	t.Parallel()
	e := combinedEnv(t)
	e.s.SetParkDays(30)
	e.advance(40 * day)
	def := listPark(t, e.s, AllScope, CombinedFilter{})
	withFix := 0
	for _, f := range def.Findings {
		if f.FixedVersion != "" {
			withFix++ // a finding with a fix is never parked and is not in fix=none
		} else if f.Container == "" {
			t.Errorf("host finding %s is old and has no fix, it must be parked", f.VulnID)
		}
	}
	if len(def.Findings) == 0 {
		t.Fatal("the container findings must stay in the main list")
	}
	b := listPark(t, e.s, AllScope, CombinedFilter{Fix: FixParked})
	for _, f := range b.Findings {
		if f.Container != "" {
			t.Errorf("container finding %s in the parked bucket", f.VulnID)
		}
	}
	if len(b.Findings) == 0 || def.FixCounts.Parked != len(b.Findings) {
		t.Errorf("bucket %v, parked count %d", parkIDs(b), def.FixCounts.Parked)
	}
	all := listPark(t, e.s, AllScope, CombinedFilter{Fix: FixNone})
	if len(all.Findings) != len(def.Findings)-withFix+len(b.Findings) {
		t.Errorf("fix=none has %d rows (%v), main %d (%v) withFix %d + parked %d (%v)", len(all.Findings), parkIDs(all), len(def.Findings), parkIDs(def), withFix, len(b.Findings), parkIDs(b))
	}
}

// A finding assessed not affected is not open: it is neither in the bucket nor in the parked counts.
func TestParkedAssessedIsNotCounted(t *testing.T) {
	t.Parallel()
	e := parkEnv(t)
	ctx := context.Background()
	if _, err := e.s.AssessScoped(ctx, AllScope, "admin@x", AssessInput{Host: "b", VulnID: "CVE-B-ONLY", State: AssessNotAffected, Justification: "component_not_present", Note: "n"}); err != nil {
		t.Fatal(err)
	}
	b := listPark(t, e.s, AllScope, CombinedFilter{Fix: FixParked})
	if got, want := parkIDs(b), []string{"CVE-OLD-CRIT", "CVE-OLD-LOW"}; !slices.Equal(got, want) {
		t.Errorf("bucket %v, want %v", got, want)
	}
	if b.FixCounts.Parked != 2 {
		t.Errorf("parked count %d, want 2", b.FixCounts.Parked)
	}
	ov, err := e.s.OverviewScoped(ctx, AllScope)
	if err != nil {
		t.Fatal(err)
	}
	if ov.ParkedFindings != 2 || ov.ParkedCritical != 1 || ov.HostsOnlyParked != 0 {
		t.Errorf("overview %+v", ov)
	}
}

// The pies of the host list count what the /vulns list shows: a parked finding is not open, so it
// neither makes a package vulnerable nor a host a code execution host.
func TestParkedNotInOverviewPies(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	e.s.SetParkDays(30)
	ctx := context.Background()
	snap := func(name, id string, pkgs ...string) HostSnapshot {
		h := HostSnapshot{Name: name, ZabbixID: id, Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{},
			Procs: &inventory.Result[string]{}, ContainersKnown: true, Lang: &inventory.LangScan{}}
		for _, p := range pkgs {
			h.Packages = append(h.Packages, inventory.Package{Name: p, Version: "1", Arch: "amd64"})
		}
		return h
	}
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{snap("a", "1", "libold", "libnew"), snap("b", "2", "libold")}); err != nil {
		t.Fatal(err)
	}
	f := func(pkg, id string) Finding {
		x := af(id, "CRITICAL", VecNetwork, PrivNone, ImpactCodeExec, true)
		x.Pkg, x.FixedVersion = pkg, ""
		return x
	}
	e.scan(t, "a", f("libold", "CVE-OLD"))
	e.scan(t, "b", f("libold", "CVE-B-OLD"))
	e.advance(40 * day)
	e.scan(t, "a", f("libold", "CVE-OLD"), f("libnew", "CVE-NEW"))
	e.scan(t, "b", f("libold", "CVE-B-OLD"))

	on, err := e.s.OverviewScoped(ctx, AllScope)
	if err != nil {
		t.Fatal(err)
	}
	// only libnew on host a is open: host b has a parked finding only
	if on.PackagesVulnerable != 1 || on.PackagesVulnerableRemote != 1 || on.HostsCodeExecRemote != 1 || on.HostsCodeExecNone != 1 {
		t.Errorf("with parking: packages %d remote %d, code exec hosts %d, none %d; want 1, 1, 1, 1",
			on.PackagesVulnerable, on.PackagesVulnerableRemote, on.HostsCodeExecRemote, on.HostsCodeExecNone)
	}
	e.s.SetParkDays(0)
	off, err := e.s.OverviewScoped(ctx, AllScope)
	if err != nil {
		t.Fatal(err)
	}
	if off.PackagesVulnerable != 3 || off.PackagesVulnerableRemote != 3 || off.HostsCodeExecRemote != 2 {
		t.Errorf("parking off: packages %d remote %d, code exec hosts %d; want 3, 3, 2",
			off.PackagesVulnerable, off.PackagesVulnerableRemote, off.HostsCodeExecRemote)
	}
}
