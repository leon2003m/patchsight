package vuln

import (
	"context"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// proposalFlow drives: scan finds a fixable CVE -> proposal -> approve -> task
// success (awaiting_rescan).
func proposalFlow(t *testing.T, sc *Scanner, st *store.Store, clock *time.Time, snap *store.HostSnapshot) {
	t.Helper()
	ctx := context.Background()
	*snap = host("a", inventory.OS{ID: "debian", Version: "12"}, "5")
	snap.PackagesAt = clock.Add(-time.Minute)
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{*snap}); err != nil {
		t.Fatal(err)
	}
	sc.Engine.(*fakeEngine).out = []store.Finding{{Pkg: "bash", Installed: "5", VulnID: "CVE-1", Severity: "HIGH", FixedVersion: "6", Status: "fixed"}}
	sc.Once(ctx)
	ps, _ := st.ListProposals(ctx, 10)
	if len(ps) != 1 || ps[0].State != store.StateOpen {
		t.Fatalf("no open proposal after scan: %+v", ps)
	}
	id, err := st.CreateProposalApproval(ctx, "admin", ps[0].ID, "a", ps[0].Template, "{}")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"started", "success"} {
		*clock = clock.Add(time.Minute)
		if err := st.FinishApproval(ctx, "system", id, s, 1, ""); err != nil {
			t.Fatal(err)
		}
	}
}

func state(t *testing.T, st *store.Store) string {
	t.Helper()
	ps, _ := st.ListProposals(context.Background(), 10)
	if len(ps) != 1 {
		t.Fatalf("proposals: %+v", ps)
	}
	return ps[0].State
}

func TestVerifyFixedAfterRescan(t *testing.T) {
	sc, eng, st, clock := newScanner(t)
	ctx := context.Background()
	var snap store.HostSnapshot
	proposalFlow(t, sc, st, clock, &snap)
	if s := state(t, st); s != store.StateAwaitingRescan {
		t.Fatalf("task success alone must not verify: %s", s)
	}
	// Package list changed (patched) but it was recorded BEFORE the task finished.
	eng.out = nil
	snap = host("a", inventory.OS{ID: "debian", Version: "12"}, "6")
	snap.PackagesAt = clock.Add(-time.Hour)
	_ = st.ReplaceSnapshot(ctx, []store.HostSnapshot{snap})
	sc.Once(ctx)
	if s := state(t, st); s != store.StateAwaitingRescan {
		t.Fatalf("older package list must not verify: %s", s)
	}
	// A package list recorded after the task finished, CVE gone.
	*clock = clock.Add(time.Minute)
	snap.PackagesAt = *clock
	_ = st.ReplaceSnapshot(ctx, []store.HostSnapshot{snap})
	sc.Once(ctx)
	if s := state(t, st); s != store.StateVerifiedFixed {
		t.Fatalf("want verified_fixed, got %s", s)
	}
}

func TestVerifyStillVulnerable(t *testing.T) {
	sc, _, st, clock := newScanner(t)
	ctx := context.Background()
	var snap store.HostSnapshot
	proposalFlow(t, sc, st, clock, &snap)
	// Task succeeded but the package set did not change (the scan is skipped
	// as unchanged) and a newer list arrives: the CVE is still there.
	*clock = clock.Add(time.Minute)
	snap.PackagesAt = *clock
	_ = st.ReplaceSnapshot(ctx, []store.HostSnapshot{snap})
	sc.Once(ctx)
	ps, _ := st.ListProposals(ctx, 10)
	if len(ps) != 1 || ps[0].State != store.StateStillVulnerable || ps[0].Reason == "" {
		t.Fatalf("want still_vulnerable with reason: %+v", ps)
	}
}

func TestVerifyWaitsAndGoesStale(t *testing.T) {
	sc, _, st, clock := newScanner(t)
	ctx := context.Background()
	var snap store.HostSnapshot
	proposalFlow(t, sc, st, clock, &snap)
	// No newer snapshot yet: nothing changes however often we scan.
	*clock = clock.Add(time.Hour)
	sc.Once(ctx)
	sc.Once(ctx)
	if s := state(t, st); s != store.StateAwaitingRescan {
		t.Fatalf("%s", s)
	}
	*clock = clock.Add(rescanWait)
	sc.Once(ctx)
	if s := state(t, st); s != store.StateRescanStale {
		t.Fatalf("want rescan_stale, got %s", s)
	}
	// It is still resolved when the newer list finally arrives.
	snap.PackagesAt = *clock
	_ = st.ReplaceSnapshot(ctx, []store.HostSnapshot{snap})
	sc.Once(ctx)
	if s := state(t, st); s != store.StateStillVulnerable {
		t.Fatalf("%s", s)
	}
}

func TestScannerClosesProposalsOfRemovedHosts(t *testing.T) {
	sc, _, st, clock := newScanner(t)
	ctx := context.Background()
	var snap store.HostSnapshot
	proposalFlow(t, sc, st, clock, &snap)
	_ = st.ReplaceSnapshot(ctx, nil)
	sc.Once(ctx)
	if s := state(t, st); s != store.StateDismissed {
		t.Fatalf("%s", s)
	}
}
