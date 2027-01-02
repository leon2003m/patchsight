package store

import (
	"context"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// A list that could miss the confirmed path never closes its findings: missing from an incomplete list is
// not "the software is gone".
func TestStaleConfirmationHonoursCoverageCuts(t *testing.T) {
	t.Parallel()
	const item = "patchsight.unmanaged.files"
	const path = "/opt/private-app"
	other := &inventory.Result[string]{Items: []string{"/srv/z"}}
	snap := func(name string, mod func(*HostSnapshot)) HostSnapshot {
		h := HostSnapshot{Name: name, ZabbixID: name[1:], TenantID: "a", Files: other}
		if mod != nil {
			mod(&h)
		}
		return h
	}
	cutBy := func(code string) func(*HostSnapshot) {
		return func(h *HostSnapshot) { h.Cuts = []ItemCut{{Item: item, Code: code}} }
	}
	unreadable := func(p string) func(*HostSnapshot) {
		return func(h *HostSnapshot) {
			h.Cuts = []ItemCut{{Item: item, Code: CutUnreadable, N: 1}}
			h.Unreadable = []UnreadablePath{{Source: item, Path: p}}
		}
	}
	for _, tc := range []struct {
		name    string
		allHost bool // the confirmation is for every host of the tenant
		hosts   []HostSnapshot
		stale   bool
	}{
		{"complete list", false, []HostSnapshot{snap("a1", nil)}, true},
		{"unreadable folder above the path", false, []HostSnapshot{snap("a1", unreadable("/opt"))}, false},
		{"the path itself unreadable", false, []HostSnapshot{snap("a1", unreadable(path))}, false},
		{"unreadable elsewhere", false, []HostSnapshot{snap("a1", unreadable("/opt/private"))}, true},
		{"root helper broken", false, []HostSnapshot{snap("a1", cutBy(CutRootHelper))}, false},
		{"agent cap", false, []HostSnapshot{snap("a1", cutBy(CutAgentCap))}, false},
		{"bad lines", false, []HostSnapshot{snap("a1", cutBy(CutBadLines))}, false},
		{"too many unreadable paths", false, []HostSnapshot{snap("a1", cutBy(CutUnreadableCap))}, false},
		{"merged into the folder above", false, []HostSnapshot{snap("a1", func(h *HostSnapshot) {
			h.Files = &inventory.Result[string]{Items: []string{"/opt"}}
		})}, false},
		{"one of all hosts incomplete", true, []HostSnapshot{snap("a1", nil), snap("a2", unreadable("/opt"))}, false},
		{"one of all hosts without a list", true, []HostSnapshot{snap("a1", nil), snap("a2", func(h *HostSnapshot) { h.Files = nil })}, false},
		{"a host without agent items does not count", true, []HostSnapshot{snap("a1", nil), snap("a2", func(h *HostSnapshot) { h.Files, h.NoAgentItems = nil, true })}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := confEnv(t)
			ctx := context.Background()
			c, err := s.ConfirmUnmanagedScoped(ctx, AllScope, "al", confIn("a1", "/opt/y", false))
			if err != nil {
				t.Fatal(err)
			}
			// move the confirmation to the path of this test
			if _, err := s.db.ExecContext(ctx, `UPDATE unmanaged_confirmations SET path=?, host=? WHERE id=?`,
				path, map[bool]string{false: "a1", true: ""}[tc.allHost], c.ID); err != nil {
				t.Fatal(err)
			}
			if err := s.ReplaceSnapshot(ctx, tc.hosts); err != nil {
				t.Fatal(err)
			}
			st, err := s.StaleUnmanagedAssets(ctx)
			if err != nil || st[c.AssetID()] != tc.stale {
				t.Fatalf("stale = %v, want %v (%v)", st[c.AssetID()], tc.stale, err)
			}
		})
	}
}

// A host that had the root helper switched on and then sends no readable unmanaged files list stays in the
// doctor facts as "unknown": it is not silently counted as "switched off".
func TestRootHelperHostKeepsPlaceWhenItemFails(t *testing.T) {
	t.Parallel()
	s := confEnv(t)
	ctx := context.Background()
	at := time.Date(2026, 11, 9, 11, 0, 0, 0, time.UTC)
	files := &inventory.Result[string]{Items: []string{"/srv/z"}}
	hosts := []HostSnapshot{
		{Name: "h1", ZabbixID: "1", TenantID: "a", Files: files, RootHelper: "ok 5", RootHelperAt: at},
		{Name: "h2", ZabbixID: "2", TenantID: "a", Files: files},
	}
	if err := s.ReplaceSnapshot(ctx, hosts); err != nil {
		t.Fatal(err)
	}
	// the next refresh: the item of both hosts failed (no list)
	hosts[0].Files, hosts[0].RootHelper, hosts[0].RootHelperAt = nil, "", time.Time{}
	hosts[1].Files = nil
	if err := s.ReplaceSnapshot(ctx, hosts); err != nil {
		t.Fatal(err)
	}
	f, err := s.DoctorFacts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.RootHelpers) != 1 || f.RootHelpers[0].Host != "h1" || f.RootHelpers[0].State != RootHelperUnknown || !f.RootHelpers[0].At.Equal(at) {
		t.Fatalf("root helpers = %+v", f.RootHelpers)
	}
	// the item works again and the helper is off: the host leaves the list
	hosts[0].Files = files
	if err := s.ReplaceSnapshot(ctx, hosts); err != nil {
		t.Fatal(err)
	}
	if f, err = s.DoctorFacts(ctx); err != nil || len(f.RootHelpers) != 0 {
		t.Fatalf("after recovery: %+v %v", f.RootHelpers, err)
	}
}
