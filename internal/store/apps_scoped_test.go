package store

import (
	"context"
	"testing"
)

func TestNotCoveredAppsScoped(t *testing.T) {
	e := newAdvEnv(t, false) // advisories off: every application is not covered
	ctx := context.Background()
	a, b := appSnapshot("host-a", "1.0"), appSnapshot("host-b", "2.0")
	a.TenantID, b.TenantID = "a", "b"
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{a, b}); err != nil {
		t.Fatal(err)
	}
	all, err := e.s.NotCoveredAppsScoped(ctx, AllScope)
	if err != nil || len(all) != 2 {
		t.Fatalf("all: %+v %v", all, err)
	}
	ta, err := e.s.NotCoveredAppsScoped(ctx, TenantScope("a"))
	if err != nil || len(ta) != 1 || ta[0].Host != "host-a" || ta[0].Name != "glpi/glpi" {
		t.Fatalf("tenant a: %+v %v", ta, err)
	}
	none, err := e.s.NotCoveredAppsScoped(ctx, Scope{})
	if err != nil || len(none) != 0 {
		t.Fatalf("empty scope: %+v %v", none, err)
	}
}
