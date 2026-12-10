package store

import (
	"context"
	"reflect"
	"testing"

	"patchsight/internal/inventory"
)

// df is a deb finding of the source package src (version sv) that is reachable
// over the network and runs code: tier Immediate.
func df(id, pkg, src, sv, fixed string) Finding {
	return Finding{Pkg: pkg, Installed: sv, SourceName: src, SourceVersion: sv, VulnID: id, Severity: "CRITICAL", Status: "affected",
		FixedVersion: fixed, AttackVector: VecNetwork, PrivRequired: PrivNone, UserInteraction: UINone, Impact: ImpactCodeExec, RemoteUnauth: true}
}

func soonF(f Finding) Finding {
	f.AttackVector, f.PrivRequired, f.Impact, f.RemoteUnauth, f.Severity = VecLocal, PrivLow, ImpactPrivesc, false, "HIGH"
	return f
}

func funnelOf(t *testing.T, s *Store, f CombinedFilter) Funnel {
	t.Helper()
	l, err := s.ListCVEPage(context.Background(), AllScope, f, CVESpec{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if !l.Funnel.Ok {
		t.Fatal("no funnel")
	}
	return l.Funnel
}

func TestFunnelCountsUpdatesNotFindings(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	var a, b []Finding
	// one source package (two binaries) fixes five Immediate CVEs: one update
	for _, id := range []string{"CVE-1", "CVE-2", "CVE-3", "CVE-4", "CVE-5"} {
		a = append(a, df(id, "libssl3", "openssl", "3.0.1", "3.0.9"), df(id, "openssl", "openssl", "3.0.1", "3.0.9"))
	}
	b = append(b, a[0], a[1])
	// no fix: not an update. Soon tier without KEV: not act-now.
	a = append(a, df("CVE-6", "libssl3", "openssl", "3.0.1", ""))
	a = append(a, soonF(df("CVE-7", "curl", "curl", "7.0", "7.1")))
	// KEV makes a Soon CVE act-now: a second update on host a
	a = append(a, soonF(df("CVE-8", "bash", "bash", "5.0", "5.1")))
	// two kernel builds fixed by a new kernel: one update
	a = append(a, df("CVE-9", "linux-image-6.1.0-18-amd64", "linux", "6.1.76", "6.1.90"), df("CVE-9", "linux-image-6.1.0-21-amd64", "linux", "6.1.90", "6.1.99"),
		df("CVE-10", "linux-image-6.1.0-18-amd64", "linux", "6.1.76", "6.1.90"))
	e.scan(t, "a", a...)
	e.scan(t, "b", b...)
	if err := e.s.ReplaceKEV(ctx, []KEVRow{{CVE: "CVE-8", DateAdded: "2026-01-01"}}, "2026-01-01"); err != nil {
		t.Fatal(err)
	}
	fn := funnelOf(t, e.s, CombinedFilter{Park: true})
	// host a: openssl, bash, kernel; host b: openssl
	if fn.UpdateCount != 4 || fn.UpdateHosts != 2 {
		t.Fatalf("updates=%d hosts=%d, want 4 on 2: %+v", fn.UpdateCount, fn.UpdateHosts, fn.Updates)
	}
	byKey := map[string]FunnelUpdate{}
	for _, u := range fn.Updates {
		byKey[u.Host+"/"+u.Package] = u
	}
	if u := byKey["a/openssl"]; u.CVEs != 5 || u.Installed != "3.0.1" {
		t.Errorf("openssl on a: %+v", u)
	}
	if u := byKey["a/kernel"]; !u.Kernel || u.CVEs != 2 || u.FixedIn != "6.1.99" || u.Installed != "6.1.76" {
		t.Errorf("kernel on a: %+v", u)
	}
	if _, ok := byKey["a/bash"]; !ok {
		t.Error("KEV update missing")
	}
	if _, ok := byKey["a/curl"]; ok {
		t.Error("a Soon CVE without KEV is no update of level 1")
	}
	// levels 2 and 3 hold every finding group
	l, err := e.s.ListCombinedScoped(ctx, AllScope, CombinedFilter{Park: true}, 0)
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, s := range fn.Sev {
		total += s.Total()
	}
	if total != l.Total+l.FixCounts.Parked {
		t.Errorf("funnel holds %d findings, the list %d (+%d parked): %+v", total, l.Total, l.FixCounts.Parked, fn.Sev)
	}
	if fn.Sev["CRITICAL"].NoFix != 1 {
		t.Errorf("critical without fix: %+v", fn.Sev["CRITICAL"])
	}
	// the host filter narrows it
	if h := funnelOf(t, e.s, CombinedFilter{FindingFilter: FindingFilter{Host: "b"}, Park: true}); h.UpdateCount != 1 || h.UpdateHosts != 1 {
		t.Errorf("host b: %+v", h)
	}
	// a flag filter of the page does not change the funnel
	if h := funnelOf(t, e.s, CombinedFilter{FindingFilter: FindingFilter{Severity: "LOW"}, Park: true}); h.UpdateCount != 4 {
		t.Errorf("severity filter changed the funnel: %+v", h)
	}
}

func TestFunnelAssessedGroupIsOut(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	e.scan(t, "a",
		df("CVE-1", "libssl3", "openssl", "3.0.1", "3.0.9"),
		df("CVE-2", "zlib1g", "zlib", "1.2", "1.3"),
	)
	if _, err := e.s.AssessScoped(ctx, AllScope, "u", AssessInput{Host: "a", VulnID: "CVE-2", State: AssessNotAffected,
		Justification: "component_not_present", Note: "not used"}); err != nil {
		t.Fatal(err)
	}
	fn := funnelOf(t, e.s, CombinedFilter{Park: true})
	if fn.UpdateCount != 1 || fn.Updates[0].Package != "openssl" {
		t.Errorf("assessed group counted: %+v", fn.Updates)
	}
	if got := fn.Sev["CRITICAL"].Fixable; got != 1 {
		t.Errorf("critical fixable = %d, want 1 (the assessed one is out)", got)
	}
}

func TestFunnelContainerFindings(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	c1, c2 := ctr("web", digA, "r/web", ""), ctr("web2", digA, "r/web", "")
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "a", ZabbixID: "1", ContainersKnown: true, Containers: []inventory.Container{c1, c2},
		Lang: &inventory.LangScan{}, Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{}}}); err != nil {
		t.Fatal(err)
	}
	e.scan(t, "a")
	f := af("CVE-C", "HIGH", VecNetwork, PrivNone, ImpactCodeExec, true)
	f.FixedVersion = "2"
	g := af("CVE-D", "MEDIUM", VecLocal, PrivLow, ImpactDoS, false)
	if err := e.s.SaveImageScan(ctx, digA, "r/web@"+digA, "db", 0, []Finding{f, g}); err != nil {
		t.Fatal(err)
	}
	fn := funnelOf(t, e.s, CombinedFilter{Park: true})
	// two containers run the image: each finding counts for both
	if fn.Sev["HIGH"].Fixable != 2 || fn.Sev["MEDIUM"].NoFix != 2 {
		t.Errorf("container counts: %+v", fn.Sev)
	}
	// container findings are no package update of level 1: they are one image update
	if fn.UpdateCount != 0 || fn.ImageCount != 1 || fn.ImageContainers != 2 {
		t.Errorf("updates = %d, image updates = %d for %d containers", fn.UpdateCount, fn.ImageCount, fn.ImageContainers)
	}
}

func TestKernelFamilySQLMatchesGo(t *testing.T) {
	t.Parallel()
	s := open(t)
	for _, n := range []string{"linux-image-6.1.0-18-amd64", "linux-image-unsigned-6.8.0-1-generic", "linux-headers-6.1.0-18-amd64", "linux-modules-extra-6.8.0-87-generic",
		"linux-tools-6.8.0-87", "linux-image-amd64", "linux-libc-dev", "linux-base", "proxmox-kernel-6.8.12-4-pve-signed", "proxmox-kernel-6.8", "pve-headers-6.2.16-3-pve",
		"linux-firmware", "libssl3", "linux-image-generic", "proxmox-default-kernel", "linux-cloud-tools-6.8.0-87"} {
		var got int
		if err := s.q().QueryRowContext(context.Background(), `SELECT `+kernelFamilySQL("?1"), n).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if (got == 1) != IsKernelPackage(n) {
			t.Errorf("%s: sql %v go %v", n, got == 1, IsKernelPackage(n))
		}
	}
}

// The funnel obeys the location of the filter (a type filter of /vulns implies
// one): for every location its levels 2 and 3 hold exactly the findings of the
// list with the same filter, and container findings give no package update.
func TestFunnelFollowsLocation(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	ctx := context.Background()
	for _, sc := range []Scope{AllScope, TenantScope("a")} {
		for _, loc := range []string{"", LocHost, LocContainer} {
			for _, hosts := range [][]string{nil, {"h00", "h02", "h04"}, {}} {
				f := CombinedFilter{FindingFilter: FindingFilter{Hosts: hosts}, Location: loc, Park: true}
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
					total += c.Total()
				}
				if total != all.Total+all.FixCounts.Parked {
					t.Errorf("%s location %q hosts %v: funnel %d, list %d + %d parked", sc.json(), loc, hosts, total, all.Total, all.FixCounts.Parked)
				}
				if loc == LocContainer && (l.Funnel.UpdateCount != 0 || l.Funnel.Cleanup != 0) {
					t.Errorf("%s image findings give package updates: %+v", sc.json(), l.Funnel.Updates)
				}
				// every count is the list behind its link: severity and fix state
				for sev, c := range l.Funnel.Sev {
					for fix, want := range map[string]int{FixAvailable: c.Fixable, FixNone: c.NoFix} {
						g := f
						g.Severity, g.Fix, g.Park = sev, fix, false
						one, err := s.ListCombinedScoped(ctx, sc, g, 0)
						if err != nil {
							t.Fatal(err)
						}
						if one.Total != want {
							t.Errorf("%s location %q hosts %v %s %s: funnel %d, list %d", sc.json(), loc, hosts, sev, fix, want, one.Total)
						}
					}
				}
			}
		}
	}
}

// The "show" link of a kernel update searches for a text that its findings
// hold: "linux" finds no Proxmox kernel package.
func TestFunnelKernelSearchFindsItsFindings(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	e.scan(t, "deb", df("CVE-1", "linux-image-6.1.0-18-amd64", "linux", "6.1.76", "6.1.90"))
	e.scan(t, "pve",
		df("CVE-1", "proxmox-kernel-6.8.12-4-pve-signed", "proxmox-kernel-6.8", "6.8.12-4", "6.8.12-9"),
		df("CVE-2", "proxmox-headers-6.8.12-4-pve", "proxmox-kernel-6.8", "6.8.12-4", "6.8.12-9"))
	e.scan(t, "old", df("CVE-1", "pve-kernel-5.15.108-1-pve", "pve-kernel-5.15", "5.15.108-1", "5.15.158-1"))
	fn := funnelOf(t, e.s, CombinedFilter{Park: true})
	if fn.UpdateCount != 3 {
		t.Fatalf("updates: %+v", fn.Updates)
	}
	for _, u := range fn.Updates {
		if !u.Kernel {
			t.Fatalf("not a kernel update: %+v", u)
		}
		l, err := e.s.ListCombinedScoped(ctx, AllScope, CombinedFilter{FindingFilter: FindingFilter{Host: u.Host, Query: u.Search()}, Fix: FixAvailable}, 0)
		if err != nil {
			t.Fatal(err)
		}
		if l.Total != u.CVEs {
			t.Errorf("host %s: the search %q lists %d findings, the update fixes %d CVEs", u.Host, u.Search(), l.Total, u.CVEs)
		}
	}
}

// The priority, fix and sort of the page do not change the funnel: the exception
// rows of the page are reused for it, and they must not depend on these filters.
func TestFunnelIgnoresPriorityAndFix(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	ctx := context.Background()
	for _, loc := range []string{"", LocHost, LocContainer} {
		base, err := s.ListCVEPage(ctx, AllScope, CombinedFilter{Location: loc, Park: true}, CVESpec{Limit: 1})
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range []CombinedFilter{
			{Location: loc, Park: true, Priority: TierNow}, {Location: loc, Park: true, Priority: TierPlan},
			{Location: loc, Park: true, Fix: FixAvailable}, {Location: loc, Park: true, Fix: FixNone}, {Location: loc, Park: true, Fix: FixParked},
			{Location: loc, Park: true, Sort: SortHost, Desc: true},
		} {
			for _, view := range []bool{true, false} {
				var got Funnel
				if view {
					l, err := s.ListCVEPage(ctx, AllScope, f, CVESpec{Limit: 1})
					if err != nil {
						t.Fatal(err)
					}
					got = l.Funnel
				} else {
					l, _, err := s.ListFindingsPage(ctx, AllScope, f, 0, 5)
					if err != nil {
						t.Fatal(err)
					}
					got = l.Funnel
				}
				if got.UpdateCount != base.Funnel.UpdateCount || got.Cleanup != base.Funnel.Cleanup || !reflect.DeepEqual(got.Sev, base.Funnel.Sev) {
					t.Errorf("location %q priority %q fix %q: funnel %d/%d/%v, want %d/%d/%v", loc, f.Priority, f.Fix,
						got.UpdateCount, got.Cleanup, got.Sev, base.Funnel.UpdateCount, base.Funnel.Cleanup, base.Funnel.Sev)
				}
			}
		}
	}
}
