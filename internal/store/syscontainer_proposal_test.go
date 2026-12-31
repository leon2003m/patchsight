package store

import (
	"context"
	"testing"
)

// An open proposal that only targets kernel packages of a host that turns out
// to be a system container is superseded by the normal reconcile.
func TestSystemContainerKernelProposalSuperseded(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, false)
	ctx := context.Background()
	h := HostSnapshot{Name: "ct002.example.org", ZabbixID: "z2"}
	e.snap(h)
	f := watchFinding("CVE-2026-0200", "linux-image-6.8.0-87-generic", "6.8.0-90.91")
	if err := e.s.SaveScan(ctx, h.Name, "x", "db", []Finding{f}); err != nil {
		t.Fatal(err)
	}
	if err := e.s.SyncProposals(ctx, h.Name, ""); err != nil {
		t.Fatal(err)
	}
	state := func() string {
		var st string
		if err := e.s.db.QueryRow(`SELECT state FROM proposals WHERE host=? ORDER BY id DESC LIMIT 1`, h.Name).Scan(&st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	if got := state(); got != StateOpen {
		t.Fatalf("proposal state %s, want open", got)
	}
	e.tick()
	h.VirtContainer = "lxc"
	e.snap(h)
	if err := e.s.SyncProposals(ctx, h.Name, ""); err != nil {
		t.Fatal(err)
	}
	if got := state(); got != StateSuperseded {
		t.Fatalf("proposal state %s after the host reports lxc, want superseded", got)
	}
}
