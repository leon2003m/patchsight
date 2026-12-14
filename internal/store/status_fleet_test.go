package store

import (
	"context"
	"testing"

	"patchsight/internal/inventory"
)

// ActNowFleetScoped counts each CVE once for the fleet, host and image findings together, and
// follows the same rule as HostStatus.ActNow (a not_affected assessment takes a finding out).
func TestActNowFleetCountsEachCVEOnce(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t) // hosts a, b
	ctx := context.Background()
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "a", ZabbixID: "1", PackagesAt: e.s.now(), ContainersKnown: true,
		Containers: []inventory.Container{ctr("web", digA, "r/web", "")}, Lang: &inventory.LangScan{}, Origin: &inventory.Origins{Known: true},
		Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{}}}); err != nil {
		t.Fatal(err)
	}
	fixed := func(f Finding, v string) Finding { f.FixedVersion = v; return f }
	if err := e.s.ReplaceKEV(ctx, []KEVRow{{CVE: "CVE-KEV", DateAdded: "2026-01-01"}}, "2026-01-01"); err != nil {
		t.Fatal(err)
	}
	got := func() ActNowFleet {
		t.Helper()
		f, err := e.s.ActNowFleetScoped(ctx, AllScope)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	if f := got(); f.CVEs != 0 || f.Images != 0 {
		t.Fatalf("empty fleet: %+v", f)
	}
	for _, h := range []string{"a", "b"} { // the same CVE on two hosts counts once
		e.scan(t, h, fixed(af("CVE-KEV", "MEDIUM", VecLocal, PrivLow, ImpactDoS, false), "2"),
			fixed(af("CVE-PLAIN", "HIGH", VecLocal, PrivLow, ImpactDoS, false), "2")) // not act-now
	}
	if f := got(); f.CVEs != 1 || f.Images != 0 {
		t.Fatalf("two hosts, one CVE: %+v", f)
	}
	if err := e.s.SaveImageScan(ctx, digA, "r/web@"+digA, "db", 0, []Finding{
		fixed(af("CVE-KEV", "CRITICAL", VecNetwork, PrivNone, ImpactCodeExec, true), "3"), // same CVE as on the hosts
		fixed(af("CVE-C-IMG", "CRITICAL", VecNetwork, PrivNone, ImpactAuthBypass, true), "3"),
	}); err != nil {
		t.Fatal(err)
	}
	if f := got(); f.CVEs != 2 || f.Images != 1 {
		t.Fatalf("with an image: %+v, want 2 CVEs and 1 image", f)
	}
	// An assessment on one host leaves the other host's finding.
	if _, err := e.s.AssessScoped(ctx, AllScope, "tester", notAffected("a", "CVE-KEV")); err != nil {
		t.Fatal(err)
	}
	if f := got(); f.CVEs != 2 {
		t.Fatalf("one host assessed: %+v", f)
	}
	// A tenant scope with no host sees nothing.
	if f, err := e.s.ActNowFleetScoped(ctx, TenantScope("nobody")); err != nil || f.CVEs != 0 || f.Images != 0 {
		t.Fatalf("empty tenant: %+v %v", f, err)
	}
}

// HostStatus.Upgradable is nil (unknown) when the package data cannot be trusted, never 0.
func TestHostStatusUpgradableUnknownIsNil(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	up := []inventory.Upgradable{{Name: "curl", Current: "1", Candidate: "2"}, {Name: "bash", Current: "1", Candidate: "2"}}
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "a", ZabbixID: "1", PackagesAt: e.s.now(), Upgradable: up},
		{Name: "stale", ZabbixID: "2", PackagesAt: e.s.now(), Stale: []string{keyUpgradable}, Upgradable: up},
		{Name: "trunc", ZabbixID: "3", PackagesAt: e.s.now(), Truncated: []string{keyUpgradable}},
		{Name: "empty", ZabbixID: "5", PackagesAt: e.s.now()},
	}); err != nil {
		t.Fatal(err)
	}
	hs, err := e.s.HostStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"a": 2, "empty": 0, "stale": -1, "trunc": -1}
	for _, h := range hs {
		w, ok := want[h.Name]
		if !ok {
			continue
		}
		switch {
		case w < 0 && h.Upgradable != nil:
			t.Errorf("%s: want unknown, got %d", h.Name, *h.Upgradable)
		case w >= 0 && (h.Upgradable == nil || *h.Upgradable != w):
			t.Errorf("%s: want %d, got %v", h.Name, w, h.Upgradable)
		}
	}
}
