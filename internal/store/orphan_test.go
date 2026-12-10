package store

import (
	"context"
	"testing"

	"patchsight/internal/inventory"
)

func orphanFinding(pkg, ver, src, id, fixed string) Finding {
	return Finding{Pkg: pkg, Installed: ver, VulnID: id, Severity: "CRITICAL", FixedVersion: fixed, Status: "affected",
		SourceName: src, SourceVersion: ver, AttackVector: VecNetwork, PrivRequired: PrivNone, Impact: ImpactCodeExec}
}

// Orphaned groups: every binary known only to dpkg with the matching version.
func TestOrphanedGroups(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	origin := func(ps ...inventory.OutOfDistro) *inventory.Origins {
		return &inventory.Origins{Known: true, Packages: ps}
	}
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "old", ZabbixID: "1", TenantID: "a", OS: inventory.OS{ID: "debian", Version: "12"}, Origin: origin(
			inventory.OutOfDistro{Name: "libssl1.1", Version: "1.1.1w-0", Origin: "dpkg-status"},
			inventory.OutOfDistro{Name: "libperl5.32", Version: "5.32.1-4", Origin: "dpkg-status"},
			inventory.OutOfDistro{Name: "perl-base-old", Version: "5.32.1-4", Origin: "dpkg-status"}, // second binary of the perl source
			inventory.OutOfDistro{Name: "libfoo", Version: "1.0", Origin: "dpkg-status"},
			inventory.OutOfDistro{Name: "libthird", Version: "2.0", Origin: "Docker"}, // third-party repo: not orphaned
			inventory.OutOfDistro{Name: "libver", Version: "3.0-old", Origin: "dpkg-status"})},
		{Name: "other", ZabbixID: "2", TenantID: "b", OS: inventory.OS{ID: "debian", Version: "12"}, Origin: origin(
			inventory.OutOfDistro{Name: "libssl1.1", Version: "1.1.1w-0", Origin: "dpkg-status"})},
	}); err != nil {
		t.Fatal(err)
	}
	fs := []Finding{
		orphanFinding("libssl1.1", "1.1.1w-0", "openssl", "CVE-1", "1.1.1w-1"), // orphaned with a fix: removing is the fix
		orphanFinding("libssl1.1", "1.1.1w-0", "openssl", "CVE-2", ""),         // orphaned, no fix: counted orphaned
		// one source, two binaries, both orphaned
		orphanFinding("libperl5.32", "5.32.1-4", "perl", "CVE-3", "5.32.1-5"),
		orphanFinding("perl-base-old", "5.32.1-4", "perl", "CVE-3", "5.32.1-5"),
		// one source, one binary orphaned and one a normal package: stays normal
		orphanFinding("libfoo", "1.0", "foo", "CVE-4", "1.1"),
		orphanFinding("foo-bin", "1.0", "foo", "CVE-4", "1.1"),
		orphanFinding("libthird", "2.0", "third", "CVE-5", "2.1"), // third-party origin: not orphaned
		orphanFinding("libver", "3.0-new", "ver", "CVE-6", "3.1"), // dpkg-status has another version: not orphaned
		{Pkg: "libssl1.1", Installed: "1.1.1w-0", VulnID: "CVE-7", Severity: "HIGH", FixedVersion: "x", Status: "affected", SourceName: "openssl", SourceVersion: "1.1.1w-0"}, // high: not in the critical split
	}
	if err := s.SaveScan(ctx, "old", "h", "db", fs); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveScan(ctx, "other", "h", "db", []Finding{orphanFinding("libssl1.1", "1.1.1w-0", "openssl", "CVE-1", "1.1.1w-1")}); err != nil {
		t.Fatal(err)
	}

	// the split of tenant a: 2 + 1 orphaned, libfoo/libthird/libver normal and fixable
	hosts, err := s.ListHostsScoped(ctx, TenantScope("a"))
	if err != nil || len(hosts) != 1 {
		t.Fatalf("hosts %v %v", hosts, err)
	}
	h := hosts[0]
	if got := [5]int{h.CriticalActionable, h.CriticalNoFix, h.CriticalKernelCleanup, h.CriticalRebootNeeded, h.CriticalOrphaned}; got != [5]int{3, 0, 0, 0, 3} {
		t.Errorf("actionable/nofix/kernel/reboot/orphaned = %v, want [3 0 0 0 3]", got)
	}
	if h.CriticalActionable+h.CriticalNoFix+h.CriticalKernelCleanup+h.CriticalRebootNeeded+h.CriticalOrphaned != h.VulnCritical {
		t.Errorf("parts do not add up: %+v", h)
	}
	// tenant b sees only its own host
	hb, err := s.ListHostsScoped(ctx, TenantScope("b"))
	if err != nil || len(hb) != 1 || hb[0].Name != "other" || hb[0].CriticalOrphaned != 1 {
		t.Errorf("tenant b: %+v %v", hb, err)
	}

	ids := func(l CombinedList) map[string]bool {
		m := map[string]bool{}
		for _, f := range l.Findings {
			if f.Host != "old" && f.Host != "other" {
				t.Errorf("unexpected host %s", f.Host)
			}
			m[f.Host+"/"+f.VulnID] = f.Orphaned
		}
		return m
	}
	for name, list := range map[string]func(Scope, CombinedFilter) (CombinedList, error){
		"fast": func(sc Scope, f CombinedFilter) (CombinedList, error) { return s.ListCombinedScoped(ctx, sc, f, 100) },
		"slow": func(sc Scope, f CombinedFilter) (CombinedList, error) { return s.listCombinedSlow(ctx, sc, f, 100) },
	} {
		all, err := list(TenantScope("a"), CombinedFilter{})
		if err != nil {
			t.Fatal(err)
		}
		m := ids(all)
		want := map[string]bool{"old/CVE-1": true, "old/CVE-2": true, "old/CVE-3": true, "old/CVE-4": false, "old/CVE-5": false, "old/CVE-6": false, "old/CVE-7": true}
		if len(m) != len(want) {
			t.Errorf("%s: %d rows, want %d: %v", name, len(m), len(want), m)
		}
		for k, v := range want {
			if got, ok := m[k]; !ok || got != v {
				t.Errorf("%s: %s orphaned=%v present=%v, want %v", name, k, got, ok, v)
			}
		}
		for _, f := range all.Findings {
			if f.VulnID == "CVE-1" && (f.FixText() != OrphanedFixText || f.Priority() != TierNow) {
				t.Errorf("%s: CVE-1 fix text %q priority %s", name, f.FixText(), f.Priority())
			}
		}
		if all.Total != 7 {
			t.Errorf("%s: total %d, want 7 (nothing hidden)", name, all.Total)
		}
		only, err := list(TenantScope("a"), CombinedFilter{FindingFilter: FindingFilter{Orphan: OrphanOnly}})
		if err != nil {
			t.Fatal(err)
		}
		om := ids(only)
		if len(om) != 4 || !om["old/CVE-1"] || !om["old/CVE-2"] || !om["old/CVE-3"] || !om["old/CVE-7"] {
			t.Errorf("%s: orphan=only: %v", name, om)
		}
		none, err := list(TenantScope("a"), CombinedFilter{FindingFilter: FindingFilter{Orphan: OrphanNone}})
		if err != nil {
			t.Fatal(err)
		}
		nm := ids(none)
		if len(nm) != 3 || nm["old/CVE-1"] {
			t.Errorf("%s: orphan=none: %v", name, nm)
		}
		// a search text takes the compact path
		q, err := list(TenantScope("a"), CombinedFilter{FindingFilter: FindingFilter{Query: "lib", Orphan: OrphanOnly}})
		if err != nil || len(ids(q)) != 4 {
			t.Errorf("%s: orphan=only with query: %v %v", name, ids(q), err)
		}
		// no leak: tenant b only sees its own host
		b, err := list(TenantScope("b"), CombinedFilter{FindingFilter: FindingFilter{Orphan: OrphanOnly}})
		if err != nil || len(b.Findings) != 1 || b.Findings[0].Host != "other" {
			t.Errorf("%s: tenant b orphan=only: %+v %v", name, b.Findings, err)
		}
		// the orphan filter also takes the container side out (container rows are never orphaned)
		if len(only.Findings) != 4 {
			t.Errorf("%s: only has %d rows", name, len(only.Findings))
		}
	}

	// an assessed orphaned critical is not counted
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", AssessInput{Host: "old", VulnID: "CVE-2", State: AssessNotAffected, Justification: "component_not_present", Note: "n"}); err != nil {
		t.Fatal(err)
	}
	hosts, _ = s.ListHostsScoped(ctx, TenantScope("a"))
	if hosts[0].CriticalOrphaned != 2 || hosts[0].CriticalNoFix != 0 {
		t.Errorf("after assessment: %+v", hosts[0])
	}
}
