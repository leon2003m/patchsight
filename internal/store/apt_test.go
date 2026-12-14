package store

import (
	"context"
	"testing"

	"patchsight/internal/inventory"
)

func TestHostAptsUsableAndCandidates(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	up := []inventory.Upgradable{
		{Name: "curl", Current: "1", Candidate: "2"},
		{Name: "curl", Current: "1", Candidate: "3"}, // second arch: the highest wins
		{Name: "bash", Current: "1", Candidate: "1.1"},
	}
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "a", ZabbixID: "1", PackagesAt: *e.clock, Upgradable: up},
		{Name: "stale", ZabbixID: "2", PackagesAt: *e.clock, Stale: []string{keyUpgradable}, Upgradable: up},
		{Name: "trunc", ZabbixID: "3", PackagesAt: *e.clock, Truncated: []string{keyUpgradable}},
		{Name: "pkgstale", ZabbixID: "4", PackagesAt: *e.clock, Stale: []string{keyPackages}},
		{Name: "empty", ZabbixID: "5", PackagesAt: *e.clock}, // nothing to upgrade is data, not a gap
	}); err != nil {
		t.Fatal(err)
	}
	m, err := e.s.HostApts(ctx, []string{"a", "stale", "trunc", "pkgstale", "empty", "ghost"})
	if err != nil {
		t.Fatal(err)
	}
	if len(m) != 6 {
		t.Fatalf("every asked host has an entry: %v", m)
	}
	if a := m["a"]; !a.Usable || a.Candidates["curl"] != "3" || a.Candidates["bash"] != "1.1" || len(a.Candidates) != 2 {
		t.Errorf("a: %+v", a)
	}
	for _, n := range []string{"stale", "trunc", "pkgstale", "ghost"} {
		if m[n].Usable {
			t.Errorf("%s must not be usable: %+v", n, m[n])
		}
	}
	if !m["empty"].Usable || len(m["empty"].Candidates) != 0 {
		t.Errorf("empty: %+v", m["empty"])
	}
	one, err := e.s.HostApt(ctx, "a")
	if err != nil || one == nil || one.Candidates["curl"] != "3" {
		t.Errorf("HostApt: %+v %v", one, err)
	}
	none, err := e.s.HostApts(ctx, nil)
	if err != nil || len(none) != 0 {
		t.Errorf("no hosts: %v %v", none, err)
	}
}

func TestHostAptScopedHidesOtherTenants(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "a", ZabbixID: "1", PackagesAt: *e.clock, TenantID: "t1", Upgradable: []inventory.Upgradable{{Name: "curl", Current: "1", Candidate: "2"}}},
	}); err != nil {
		t.Fatal(err)
	}
	got, err := e.s.HostAptScoped(ctx, TenantScope("t2"), "a")
	if err != nil || got == nil || got.Usable || len(got.Candidates) != 0 {
		t.Errorf("other tenant: %+v %v", got, err)
	}
	got, err = e.s.HostAptScoped(ctx, AllScope, "a")
	if err != nil || !got.Usable || got.Candidates["curl"] != "2" {
		t.Errorf("all: %+v %v", got, err)
	}
}
