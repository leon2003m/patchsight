package store

import (
	"context"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// fullHost is a snapshot with every older source delivered and empty: coverage is clean without the sandboxed source.
func fullHost(name, id string) HostSnapshot {
	return HostSnapshot{Name: name, ZabbixID: id, PackagesAt: time.Now(), Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{},
		Procs: &inventory.Result[string]{}, ContainersKnown: true, Lang: &inventory.LangScan{GeneratedAt: time.Now()}}
}

func TestSandboxedCoverage(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	off, none, missing, with := fullHost("a-off", "1"), fullHost("b-none", "2"), fullHost("c-missing", "3"), fullHost("d-with", "4")
	off.Sandboxed = &inventory.SandboxedScan{Apps: []inventory.SandboxedApp{{Kind: "snap", Name: "ignored"}}} // feature off: nothing is stored
	none.SandboxedOn, none.Sandboxed = true, &inventory.SandboxedScan{}
	missing.SandboxedOn = true // feature on, no usable list
	with.SandboxedOn, with.Sandboxed = true, &inventory.SandboxedScan{Apps: []inventory.SandboxedApp{
		{Kind: "snap", Name: "firefox", Version: "128.0", Origin: "latest/stable", Path: "/snap/firefox/current"},
		{Kind: "flatpak", Name: "org.gimp.GIMP", Version: "2.10.38", Origin: "flathub", Path: "/var/lib/flatpak/app/org.gimp.GIMP"},
		{Kind: "appimage", Name: "Tabby", Path: "/home/u/Applications/Tabby.AppImage"}}}
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{off, none, missing, with}); err != nil {
		t.Fatal(err)
	}
	hs, err := s.ListHosts(ctx)
	if err != nil || len(hs) != 4 {
		t.Fatalf("%+v %v", hs, err)
	}
	a, b, c, d := hs[0], hs[1], hs[2], hs[3]
	if a.SandboxedState != StateOff || a.Sandboxed != 0 || a.NotCovered() != 0 || a.CoverageUnknown() {
		t.Errorf("feature off must change nothing: %+v", a.Coverage)
	}
	if b.SandboxedState != StateOK || b.NotCovered() != 0 || b.CoverageUnknown() {
		t.Errorf("empty list = none found: %+v", b.Coverage)
	}
	if c.SandboxedState != StateUnknown || !c.CoverageUnknown() {
		t.Errorf("no list with the feature on must be unknown: %+v", c.Coverage)
	}
	// an unmatched snap, flatpak and AppImage count as not covered, never as clean
	if d.SandboxedState != StateOK || d.Sandboxed != 3 || d.NotCovered() != 3 || d.CoverageUnknown() {
		t.Errorf("three unmatched apps: %+v", d.Coverage)
	}
	st, err := s.HostStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range st {
		if h.Name == "d-with" && (h.Sandboxed != 3 || h.NotCovered() != 3) {
			t.Errorf("status API: %+v", h.Coverage)
		}
		if h.Name == "c-missing" && !h.CoverageUnknown() {
			t.Errorf("status API: missing list must be unknown: %+v", h.Coverage)
		}
	}
}

func TestSandboxedSoftwareView(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	h := fullHost("h", "1")
	h.SandboxedOn, h.Sandboxed = true, &inventory.SandboxedScan{Apps: []inventory.SandboxedApp{
		{Kind: "snap", Name: "firefox", Version: "128.0", Origin: "latest/stable", Path: "/snap/firefox/current"},
		{Kind: "appimage", Name: "Tabby", Path: "/home/u/Applications/Tabby.AppImage"}}}
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{h}); err != nil {
		t.Fatal(err)
	}
	pg, err := s.HostSoftwarePageScoped(ctx, AllScope, "h", HostSoftwareFilter{Origin: OriginSandboxed}, 0, 50)
	if err != nil || pg.Total != 2 {
		t.Fatalf("%+v %v", pg, err)
	}
	for _, r := range pg.Rows {
		if r.Scanned || r.Open != 0 {
			t.Errorf("an unmatched app must show as not scanned: %+v", r)
		}
	}
	if pg.Rows[0].Origin != "AppImage" && pg.Rows[0].Origin != "Snap latest/stable" {
		t.Errorf("origin label: %q", pg.Rows[0].Origin)
	}
	cs, err := s.HostSoftwareCountsScoped(ctx, AllScope, "h", nil)
	if err != nil {
		t.Fatal(err)
	}
	n := -1
	for _, c := range cs {
		if c.Origin == OriginSandboxed {
			n = c.N
		}
	}
	if n != 2 {
		t.Errorf("chip count %d, counts %+v", n, cs)
	}
	rows := func() int {
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sandboxed_apps WHERE host='h'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if rows() != 2 {
		t.Errorf("stored rows %d", rows())
	}
	// the next snapshot replaces the rows; a host that lost its list is unknown with no stale rows
	h.Sandboxed = nil
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{h}); err != nil {
		t.Fatal(err)
	}
	if rows() != 0 {
		t.Errorf("lost list left %d stale rows", rows())
	}
	if hs, _ := s.ListHosts(ctx); hs[0].SandboxedState != StateUnknown {
		t.Errorf("lost list state %q", hs[0].SandboxedState)
	}
}

// Directories the agent could not read are not covered (counted, shown) but never unknown and never clean.
func TestSandboxedUnreadableIsNotCoveredNotUnknown(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	h := fullHost("u-host", "1")
	h.SandboxedOn, h.Sandboxed = true, &inventory.SandboxedScan{Unreadable: 2}
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{h}); err != nil {
		t.Fatal(err)
	}
	hs, err := s.ListHosts(ctx)
	if err != nil || len(hs) != 1 {
		t.Fatalf("%+v %v", hs, err)
	}
	if c := hs[0]; c.SandboxedState != StateOK || c.NotCovered() != 1 || c.CoverageUnknown() {
		t.Errorf("unreadable must be not covered and not unknown: %+v", c.Coverage)
	}
	st, err := s.HostStatus(ctx)
	if err != nil || len(st) != 1 || st[0].NotCovered() != 1 || st[0].CoverageUnknown() {
		t.Errorf("status API: %+v %v", st, err)
	}
	var name string
	if err := s.db.QueryRowContext(ctx, `SELECT name FROM sandboxed_apps WHERE host='u-host'`).Scan(&name); err != nil || name != "2 directories not readable: AppImage files there are not checked" {
		t.Errorf("row %q %v", name, err)
	}
}

// A host with a sandboxed app and an unreadable path shows both states: both count as not covered.
func TestSandboxedAndUnreadableTogether(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	h := fullHost("both", "1")
	h.SandboxedOn, h.Sandboxed = true, &inventory.SandboxedScan{Apps: []inventory.SandboxedApp{
		{Kind: "snap", Name: "firefox", Version: "128.0", Path: "/snap/firefox/current"}}}
	h.Unreadable = []UnreadablePath{{"patchsight.unmanaged.files", "/opt/secret"}}
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{h}); err != nil {
		t.Fatal(err)
	}
	hs, err := s.ListHosts(ctx)
	if err != nil || len(hs) != 1 {
		t.Fatalf("%+v %v", hs, err)
	}
	if c := hs[0]; c.SandboxedState != StateOK || c.Sandboxed != 1 || c.Apps != 1 || c.NotCovered() != 2 {
		t.Errorf("list: %+v", c.Coverage)
	}
	st, err := s.HostStatus(ctx)
	if err != nil || len(st) != 1 {
		t.Fatalf("%+v %v", st, err)
	}
	if c := st[0]; c.Sandboxed != 1 || c.Apps != 1 || c.NotCovered() != 2 {
		t.Errorf("status: %+v", c.Coverage)
	}
	d, ok, err := s.GetHostScoped(ctx, AllScope, "both")
	if err != nil || !ok || len(d.Unreadable) != 1 {
		t.Fatalf("detail: %+v %v %v", d.Unreadable, ok, err)
	}
}
