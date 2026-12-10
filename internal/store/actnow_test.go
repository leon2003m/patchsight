package store

import (
	"context"
	"testing"

	"patchsight/internal/inventory"
)

func TestActNowBreakdown(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	c1 := ctr("web", digA, "r/web", "")
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "a", ZabbixID: "1", ContainersKnown: true, Containers: []inventory.Container{c1},
		Lang: &inventory.LangScan{}, Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{}}}); err != nil {
		t.Fatal(err)
	}
	fixed := func(f Finding, v string) Finding { f.FixedVersion = v; return f }
	e.scan(t, "a",
		fixed(af("CVE-H-OS", "HIGH", VecNetwork, PrivNone, ImpactCodeExec, true), "2"), // Now, host, fix: OS update
		af("CVE-H-NOFIX", "CRITICAL", VecNetwork, PrivNone, ImpactCodeExec, true),      // Now, no fix: only because it is on KEV
		fixed(af("CVE-H-SOON", "LOW", VecLocal, PrivLow, ImpactDoS, false), "2"),       // Plan, not act-now
		fixed(af("CVE-KEV", "MEDIUM", VecLocal, PrivLow, ImpactDoS, false), "2"),       // KEV makes it act-now
	)
	if err := e.s.SaveImageScan(ctx, digA, "r/web@"+digA, "db", 0, []Finding{
		fixed(af("CVE-C-IMG", "CRITICAL", VecNetwork, PrivNone, ImpactAuthBypass, true), "3"), // Now, container
		fixed(af("CVE-H-OS", "CRITICAL", VecNetwork, PrivNone, ImpactCodeExec, true), "3"),    // same CVE, worse severity
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.s.ReplaceKEV(ctx, []KEVRow{{CVE: "CVE-KEV", DateAdded: "2026-01-01"}, {CVE: "CVE-H-NOFIX", DateAdded: "2026-01-01"}}, "2026-01-01"); err != nil {
		t.Fatal(err)
	}
	l, err := e.s.ListCVEGroupsScoped(ctx, AllScope, CombinedFilter{Park: true}, 50)
	if err != nil {
		t.Fatal(err)
	}
	a := l.ActNow
	if a.CVEs != 4 || a.Hosts != 1 {
		t.Errorf("cves=%d hosts=%d, want 4 and 1", a.CVEs, a.Hosts)
	}
	want := map[string]int{"CRITICAL": 3, "MEDIUM": 1}
	for _, sv := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"} {
		if a.Severity[sv] != want[sv] {
			t.Errorf("severity %s = %d, want %d (%v)", sv, a.Severity[sv], want[sv], a.Severity)
		}
	}
	if a.Findings != 5 || a.OSUpdate != 2 || a.Image != 2 || a.NoFix != 1 || a.Manual != 0 {
		t.Errorf("findings=%d os=%d image=%d manual=%d nofix=%d", a.Findings, a.OSUpdate, a.Image, a.Manual, a.NoFix)
	}
	if a.OSUpdate+a.Image+a.Manual+a.NoFix != a.Findings {
		t.Error("action breakdown does not add up")
	}
}
