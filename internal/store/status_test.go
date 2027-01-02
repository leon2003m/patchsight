package store

import (
	"context"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

func TestHostStatus(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t) // hosts a, b
	ctx := context.Background()
	yes := true
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "a", ZabbixID: "1", PackagesAt: e.s.now(), RebootRequired: &yes,
			Origin: &inventory.Origins{Known: true, Packages: []inventory.OutOfDistro{{Name: "x", Version: "1", Origin: "Docker"}}},
			Files:  &inventory.Result[string]{Items: []string{"/opt/x"}}, Procs: &inventory.Result[string]{}, ContainersKnown: true, Lang: &inventory.LangScan{GeneratedAt: e.s.now()}},
		{Name: "b", ZabbixID: "2"},
		{Name: "c", ZabbixID: "3", PackagesAt: e.s.now(), Origin: &inventory.Origins{}, Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{}, ContainersKnown: true, Lang: &inventory.LangScan{GeneratedAt: e.s.now()}},
	}); err != nil {
		t.Fatal(err)
	}

	// Before any scan: findings are unknown (nil), not zero.
	hs, err := e.s.HostStatus(ctx)
	if err != nil || len(hs) != 3 {
		t.Fatalf("%+v %v", hs, err)
	}
	if hs[1].Findings != nil || hs[1].ScanState != ScanNever || !hs[1].LastScanOK.IsZero() || hs[1].RebootRequired != nil {
		t.Errorf("unscanned host: %+v", hs[1])
	}
	if hs[1].CoverageState != StateUnknown || hs[2].CoverageState != StateNoDistro || hs[0].CoverageState != StateOK {
		t.Errorf("coverage: %q %q %q", hs[0].CoverageState, hs[1].CoverageState, hs[2].CoverageState)
	}
	if hs[0].NotCovered() != 2 || hs[0].RebootRequired == nil || !*hs[0].RebootRequired {
		t.Errorf("a: %+v", hs[0])
	}

	// Scan a with mixed severities; b stays unscanned, c scans clean (real zero).
	e.scan(t, "a", fnd("CVE-1", "CRITICAL", "2"), fnd("CVE-2", "HIGH", ""), fnd("CVE-3", "LOW", ""), fnd("CVE-4", "WEIRD", ""))
	e.scan(t, "c")
	hs, _ = e.s.HostStatus(ctx)
	a := hs[0]
	if a.Findings == nil || *a.Findings != (Severities{Critical: 1, High: 1, Low: 1, Unknown: 1}) || a.ScanState != ScanOK ||
		!a.LastScanOK.Equal(*e.clock) {
		t.Errorf("a: %+v %+v", a, a.Findings)
	}
	if hs[2].Findings == nil || *hs[2].Findings != (Severities{}) {
		t.Errorf("clean scan must be a real zero: %+v", hs[2].Findings)
	}
	if a.OpenProposals != 1 || a.AwaitingApproval != 1 || a.VerifiedFixed7d != 0 || a.RolloutFailed {
		t.Errorf("proposals: %+v", a)
	}

	// A failed scan keeps the last good time and findings.
	okAt := *e.clock
	e.advance(time.Hour)
	if err := e.s.SaveScanFailure(ctx, "a", "boom"); err != nil {
		t.Fatal(err)
	}
	hs, _ = e.s.HostStatus(ctx)
	if hs[0].ScanState != ScanFailed || !hs[0].LastScanOK.Equal(okAt) || hs[0].Findings.Critical != 1 {
		t.Errorf("after failure: %+v", hs[0])
	}
	if hs[0].CoverageState == StateOK { // the host page says "not covered" too
		t.Errorf("a failed newest scan must not read as covered: %q", hs[0].CoverageState)
	}

	// Approve + task failure: rollout failed, no active proposal.
	e.approveAndFinish(t, e.only(t), "started", "failed")
	hs, _ = e.s.HostStatus(ctx)
	if !hs[0].RolloutFailed || hs[0].OpenProposals != 0 || hs[0].AwaitingApproval != 0 {
		t.Errorf("failed rollout: %+v", hs[0])
	}
}

func TestHostStatusVerifiedWindow(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	e.scan(t, "a", fnd("CVE-1", "HIGH", "2"))
	e.approveAndFinish(t, e.only(t), "started", "success")
	e.advance(time.Hour)
	if err := e.s.SaveScan(ctx, "a", "h2", "db", nil); err != nil { // fixed
		t.Fatal(err)
	}
	if err := e.s.SyncProposals(ctx, "a", e.at()); err != nil {
		t.Fatal(err)
	}
	if p := e.only(t); p.State != StateVerifiedFixed {
		t.Fatalf("setup: %s", p.State)
	}
	hs, _ := e.s.HostStatus(ctx)
	if hs[0].VerifiedFixed7d != 1 || hs[0].OpenProposals != 0 || hs[0].RolloutFailed {
		t.Errorf("inside window: %+v", hs[0])
	}
	e.advance(6 * 24 * time.Hour)
	if hs, _ = e.s.HostStatus(ctx); hs[0].VerifiedFixed7d != 1 {
		t.Errorf("day 6 still counts: %+v", hs[0])
	}
	e.advance(2 * 24 * time.Hour)
	if hs, _ = e.s.HostStatus(ctx); hs[0].VerifiedFixed7d != 0 {
		t.Errorf("after 7 days must not count: %+v", hs[0])
	}
}
