package store

import (
	"context"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

func watchFinding(vuln, pkg, fixed string) Finding {
	return Finding{Pkg: pkg, Installed: "1.0", VulnID: vuln, Severity: "CRITICAL", FixedVersion: fixed, Status: "affected", Title: "t",
		AttackVector: "network", PrivRequired: "none", Impact: "code-exec", UserInteraction: "none", RemoteUnauth: true}
}

func tierOf(t *testing.T, s *Store, vuln string) int {
	t.Helper()
	var r int
	if err := s.db.QueryRow(`SELECT tier_rank FROM finding_groups WHERE vuln_id=?`, vuln).Scan(&r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestPriorityFixRule(t *testing.T) {
	t.Parallel()
	cases := []struct {
		fix, kev bool
		want     string
	}{{true, false, TierNow}, {false, true, TierNow}, {false, false, TierWatch}, {true, true, TierNow}}
	for _, c := range cases {
		if got := PriorityFix("CRITICAL", "network", "none", "code-exec", c.fix, c.kev); got != c.want {
			t.Errorf("fix=%v kev=%v: %s, want %s", c.fix, c.kev, got, c.want)
		}
	}
	// a finding that is not "now" never becomes "watch"
	if got := PriorityFix("LOW", "local", "none", "dos", false, false); got != TierPlan {
		t.Errorf("plan finding without fix: %s", got)
	}
	if TierLabel(TierWatch) != "Watch" || TierRank(TierWatch) != 3 {
		t.Error("watch label or rank")
	}
}

// A would-be-now finding without a fix is watch; with a fix, or on KEV, it is
// now at once, and the history tier tracking records the change.
func TestTierWatchTransitions(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, true)
	ctx := context.Background()
	e.snap(HostSnapshot{Name: "host001.example.org", ZabbixID: "z1"})
	scan := func(fixed string) {
		e.t.Helper()
		e.tick()
		if err := e.s.SaveScan(ctx, "host001.example.org", "h"+fixed, "db", []Finding{watchFinding("CVE-2026-0001", "libfoo", fixed)}); err != nil {
			e.t.Fatal(err)
		}
	}
	scan("")
	if got := tierOf(t, e.s, "CVE-2026-0001"); got != TierRank(TierWatch) {
		t.Fatalf("no fix: tier %d, want watch", got)
	}
	var life int
	if err := e.s.db.QueryRow(`SELECT tier_rank FROM finding_life WHERE vuln_id='CVE-2026-0001' AND closed_at IS NULL`).Scan(&life); err != nil || life != 3 {
		t.Fatalf("life tier %d %v, want 3", life, err)
	}
	if bad, err := e.s.VerifyAggregates(ctx); err != nil || len(bad) > 0 {
		t.Fatalf("aggregates: %v %v", bad, err)
	}
	// KEV: stays now without a fix, and goes back when the catalogue drops it
	if err := e.s.ReplaceKEV(ctx, []KEVRow{{CVE: "CVE-2026-0001", DateAdded: "2026-01-01"}}, "2026-11-01"); err != nil {
		t.Fatal(err)
	}
	if got := tierOf(t, e.s, "CVE-2026-0001"); got != 0 {
		t.Fatalf("kev: tier %d, want now", got)
	}
	if bad, err := e.s.VerifyAggregates(ctx); err != nil || len(bad) > 0 {
		t.Fatalf("aggregates after kev: %v %v", bad, err)
	}
	e.clock = e.clock.Add(24 * time.Hour)
	if err := e.s.ReplaceKEV(ctx, []KEVRow{{CVE: "CVE-2026-9999", DateAdded: "2026-01-01"}}, "2026-11-02"); err != nil {
		t.Fatal(err)
	}
	if got := tierOf(t, e.s, "CVE-2026-0001"); got != TierRank(TierWatch) {
		t.Fatalf("kev gone: tier %d, want watch", got)
	}
	// a fix appears: now at once
	scan("2.0")
	if got := tierOf(t, e.s, "CVE-2026-0001"); got != 0 {
		t.Fatalf("fix: tier %d, want now", got)
	}
	var tierAt, fixAt, openedAt int64
	var tier int
	if err := e.s.db.QueryRow(`SELECT tier_rank, tier_at, COALESCE(fix_at,0), opened_at FROM finding_life WHERE vuln_id='CVE-2026-0001' AND closed_at IS NULL`).Scan(&tier, &tierAt, &fixAt, &openedAt); err != nil {
		t.Fatal(err)
	}
	if tier != 0 || tierAt <= openedAt {
		t.Fatalf("history: tier %d tier_at %d opened_at %d: the change to now is not recorded", tier, tierAt, openedAt)
	}
	if bad, err := e.s.VerifyAggregates(ctx); err != nil || len(bad) > 0 {
		t.Fatalf("aggregates after fix: %v %v", bad, err)
	}
	e.verify("watch transitions")
}

func TestNoEffectSQLMatchesGo(t *testing.T) {
	t.Parallel()
	s := open(t)
	for _, n := range []string{"linux-image-6.8.0-87-generic", "linux-image-unsigned-6.8.0-87-generic", "linux-image-generic", "linux-headers-6.8.0-87", "linux-headers-generic",
		"linux-modules-6.8.0-87-generic", "linux-modules-extra-6.8.0-87-generic", "linux-modules-iwlwifi-6.8.0-87-generic", "linux-tools-6.8.0-87", "linux-cloud-tools-6.8.0-87",
		"linux-buildinfo-6.8.0-87-generic", "linux-source-6.8.0", "proxmox-kernel-6.8.12-4-pve-signed", "proxmox-kernel-6.8", "proxmox-headers-6.8", "pve-kernel-6.2.16-3-pve",
		"pve-headers-6.2.16-3-pve", "linux-libc-dev", "libssl3", "linux-firmware", "linux-image-"} {
		var got bool
		if err := s.db.QueryRow(`SELECT `+noEffectPkgSQLConst+` FROM (SELECT ? AS pkg)`, n).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if want := IsHostKernelPackage(n); got != want {
			t.Errorf("%s: SQL %v, Go %v", n, got, want)
		}
	}
}

// The kernel findings of a system container are not counted and not listed in
// the normal lists: they are listed apart ("in the host kernel").
func TestSystemContainerKernelFindingsLeftOut(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, false)
	ctx := context.Background()
	h := HostSnapshot{Name: "ct001.example.org", ZabbixID: "z1", Packages: []inventory.Package{{Name: "linux-image-6.8.0-87-generic", Version: "6.8.0-87.88"}, {Name: "libssl3", Version: "1.0"}}}
	e.snap(h) // not known as a container yet
	fs := []Finding{
		watchFinding("CVE-2026-0100", "linux-image-6.8.0-87-generic", "6.8.0-90.91"),
		watchFinding("CVE-2026-0101", "libssl3", "1.1"),
	}
	fs[0].SourceName, fs[0].SourceVersion = "linux", "6.8.0-87.88"
	if err := e.s.SaveScan(ctx, h.Name, "x", "db", fs); err != nil {
		t.Fatal(err)
	}
	n := func(q string) int { return histCount(t, e.s, q) }
	if got := n(`SELECT COUNT(*) FROM finding_groups`); got != 2 {
		t.Fatalf("groups before the host reports lxc: %d, want 2", got)
	}
	e.tick()
	h.VirtContainer = "lxc"
	e.snap(h) // the machine type changes: the kernel group leaves the counts
	if got := n(`SELECT COUNT(*) FROM finding_groups`); got != 1 {
		t.Fatalf("groups on an lxc host: %d, want 1", got)
	}
	if got := n(`SELECT COUNT(*) FROM finding_groups WHERE vuln_id='CVE-2026-0100'`); got != 0 {
		t.Fatal("the kernel group is still counted")
	}
	if bad, err := e.s.VerifyAggregates(ctx); err != nil || len(bad) > 0 {
		t.Fatalf("aggregates: %v %v", bad, err)
	}
	l, err := e.s.ListFindingsFiltered(ctx, FindingFilter{Host: h.Name}, 100)
	if err != nil || len(l.Findings) != 1 || l.Findings[0].VulnID != "CVE-2026-0101" {
		t.Fatalf("normal list: %+v %v", l.Findings, err)
	}
	k, err := e.s.ListFindingsFiltered(ctx, FindingFilter{Host: h.Name, InHostKernel: true}, 100)
	if err != nil || len(k.Findings) != 1 || k.Findings[0].VulnID != "CVE-2026-0100" {
		t.Fatalf("host kernel list: %+v %v", k.Findings, err)
	}
	// back to a normal host: the group returns
	e.tick()
	h.VirtContainer = "none"
	e.snap(h)
	if got := n(`SELECT COUNT(*) FROM finding_groups`); got != 2 {
		t.Fatalf("groups after the host stops being a container: %d, want 2", got)
	}
}

// fixedF gives a finding a fixed version (a would-be-now finding without a fix is "watch").
func fixedF(f Finding) Finding {
	f.FixedVersion = "9"
	return f
}
