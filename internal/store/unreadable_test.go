package store

import (
	"context"
	"testing"

	"patchsight/internal/inventory"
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

// pw-gz8: a confirmed program in a home folder the agent cannot read is unknown, never gone: the confirmation
// does not turn stale (its findings would be closed) while the folder is reported as unreadable.
func TestConfirmedProgramInUnreadableHomeIsNotStale(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		unreadable []UnreadablePath
		wantStale  bool
	}{
		{"readable", nil, true},
		{"folder above", []UnreadablePath{{"patchsight.unmanaged.files", "/home/u"}}, false},
		{"the path itself", []UnreadablePath{{"patchsight.unmanaged.files", "/home/u/tool/bin/x"}}, false},
		{"other folder", []UnreadablePath{{"patchsight.unmanaged.files", "/home/u/other"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, ctx := open(t), context.Background()
			snap := func(items []string, u []UnreadablePath) HostSnapshot {
				return HostSnapshot{Name: "a1", ZabbixID: "1", TenantID: "a", Unreadable: u,
					Files: &inventory.Result[string]{Items: items}, Procs: &inventory.Result[string]{}}
			}
			if err := s.ReplaceSnapshot(ctx, []HostSnapshot{snap([]string{"/home/u/tool/bin/x"}, nil)}); err != nil {
				t.Fatal(err)
			}
			if _, err := s.ConfirmUnmanagedScoped(ctx, AllScope, "al", confIn("a1", "/home/u/tool/bin/x", false)); err != nil {
				t.Fatal(err)
			}
			if err := s.ReplaceSnapshot(ctx, []HostSnapshot{snap(nil, tc.unreadable)}); err != nil {
				t.Fatal(err)
			}
			cs, err := s.ListUnmanagedConfirmationsScoped(ctx, AllScope)
			if err != nil || len(cs) != 1 {
				t.Fatalf("%+v %v", cs, err)
			}
			if cs[0].Stale != tc.wantStale || cs[0].Present {
				t.Errorf("stale=%v present=%v, want stale=%v", cs[0].Stale, cs[0].Present, tc.wantStale)
			}
		})
	}
}
