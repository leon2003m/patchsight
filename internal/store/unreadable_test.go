package store

import (
	"context"
	"testing"
)

// Unreadable paths are stored per host, shown with the host, listed as not covered inside the tenant
// scope only, and counted in the host's not-covered number. They are never clean.
func TestUnreadablePathsStoredAndScoped(t *testing.T) {
	t.Parallel()
	e := newAdvEnv(t, false)
	ctx := context.Background()
	mk := func(name, tenant string, u ...UnreadablePath) HostSnapshot {
		h := appSnapshot(name, "1.0")
		h.TenantID = tenant
		h.Unreadable = u
		return h
	}
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{
		mk("host-a", "a", UnreadablePath{"patchsight.unmanaged.files", "/opt/secret"}, UnreadablePath{"patchsight.lang", "/root"}),
		mk("host-b", "b", UnreadablePath{"patchsight.unmanaged.files", "/srv/private"}),
		mk("host-c", "a"),
	}); err != nil {
		t.Fatal(err)
	}
	d, ok, err := e.s.GetHostScoped(ctx, TenantScope("a"), "host-a")
	if err != nil || !ok || len(d.Unreadable) != 2 || d.Unreadable[0].Path != "/root" && d.Unreadable[0].Path != "/opt/secret" {
		t.Fatalf("%+v %v %v", d.Unreadable, ok, err)
	}
	h, ok, err := e.s.HostHeaderScoped(ctx, TenantScope("a"), "host-a")
	if err != nil || !ok || len(h.Unreadable) != 2 {
		t.Fatalf("header: %+v %v", h.Unreadable, err)
	}
	if _, ok, _ := e.s.HostHeaderScoped(ctx, TenantScope("a"), "host-b"); ok {
		t.Fatal("host of another tenant is visible")
	}
	ta, err := e.s.NotCoveredAppsScoped(ctx, TenantScope("a"))
	n := 0
	for _, a := range ta {
		if a.Unreadable {
			n++
			if a.Host != "host-a" || a.Path == "" || a.Ecosystem == "" {
				t.Errorf("%+v", a)
			}
		}
	}
	if err != nil || n != 2 {
		t.Fatalf("tenant a: %d unreadable entries %v %+v", n, err, ta)
	}
	if none, err := e.s.NotCoveredAppsScoped(ctx, Scope{}); err != nil || len(none) != 0 {
		t.Fatalf("empty scope: %+v %v", none, err)
	}
	hs, err := e.s.HostStatusScoped(ctx, AllScope)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range hs {
		want := 1 // the glpi application
		if s.Name == "host-a" {
			want = 3
		} else if s.Name == "host-b" {
			want = 2
		}
		if s.Apps != want {
			t.Errorf("%s: not covered %d, want %d", s.Name, s.Apps, want)
		}
	}
	// replaced with the next snapshot: a path that is readable now is gone
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{mk("host-a", "a")}); err != nil {
		t.Fatal(err)
	}
	if l, err := e.s.UnreadableOf(ctx, "host-a"); err != nil || len(l) != 0 {
		t.Fatalf("%+v %v", l, err)
	}
}
