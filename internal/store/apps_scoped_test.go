package store

import (
	"context"
	"testing"

	"patchsight/internal/inventory"
)

func TestNotCoveredAppsScoped(t *testing.T) {
	t.Parallel()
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

// A lockfile that could not be read is a "not scanned" marker and counts as not covered.
func TestUnparsedLockfileCountsAsNotCovered(t *testing.T) {
	t.Parallel()
	e := newAdvEnv(t, false)
	ctx := context.Background()
	h := appSnapshot("host-a", "1.0")
	h.Lang.Packages = append(h.Lang.Packages,
		inventory.LangPackage{Ecosystem: "cargo", Name: "serde", Version: "1.0.150", Path: "/opt/app/Cargo.lock", Count: 1},
		inventory.LangPackage{Ecosystem: "golang", Name: "unparsed-lockfile", Version: "unknown", Path: "/opt/app/go.mod", Count: 1})
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{h}); err != nil {
		t.Fatal(err)
	}
	hs, err := e.s.HostStatusScoped(ctx, AllScope)
	if err != nil || len(hs) != 1 {
		t.Fatalf("%+v %v", hs, err)
	}
	if hs[0].Apps != 2 { // the glpi application and the go.mod marker; a cargo package is not "not covered"
		t.Fatalf("not covered count %d, want 2", hs[0].Apps)
	}
	sum, err := e.s.ListHosts(ctx)
	if err != nil || len(sum) != 1 || sum[0].Apps != 2 {
		t.Fatalf("%+v %v", sum, err)
	}
}

// A host with only a "not scanned" marker lists it in NotCoveredAppsScoped, labelled with ecosystem and
// path, inside the scope. The marker is not an application.
func TestNotCoveredAppsScopedListsMarkersOnly(t *testing.T) {
	t.Parallel()
	e := newAdvEnv(t, false)
	ctx := context.Background()
	mk := func(name, tenant, eco, path string) HostSnapshot {
		h := appSnapshot(name, "1.0")
		h.TenantID = tenant
		h.Lang.Packages = []inventory.LangPackage{
			{Ecosystem: eco, Name: "unparsed-lockfile", Version: "unknown", Path: path, Count: 1},
			{Ecosystem: eco, Name: "serde", Version: "1.0.150", Path: path, Count: 1}}
		return h
	}
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{mk("host-a", "a", "maven", "/srv/app.jar"), mk("host-b", "b", "golang", "/srv/go.mod")}); err != nil {
		t.Fatal(err)
	}
	ta, err := e.s.NotCoveredAppsScoped(ctx, TenantScope("a"))
	if err != nil || len(ta) != 1 || !ta[0].Unparsed || ta[0].Host != "host-a" || ta[0].Ecosystem != "maven" || ta[0].Path != "/srv/app.jar" {
		t.Fatalf("tenant a: %+v %v", ta, err)
	}
	all, err := e.s.NotCoveredAppsScoped(ctx, AllScope)
	if err != nil || len(all) != 2 || all[1].Host != "host-b" {
		t.Fatalf("all: %+v %v", all, err)
	}
	if none, err := e.s.NotCoveredAppsScoped(ctx, Scope{}); err != nil || len(none) != 0 {
		t.Fatalf("empty scope: %+v %v", none, err)
	}
	apps, err := e.s.AppInstancesScoped(ctx, AllScope)
	if err != nil || len(apps) != 0 {
		t.Fatalf("markers are no applications: %+v %v", apps, err)
	}
}
