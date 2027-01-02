package store

import (
	"context"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

func TestFindingsLifecycle(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	clock := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return clock }
	hosts := []HostSnapshot{
		{Name: "a", ZabbixID: "1", OS: inventory.OS{ID: "debian", Version: "12"},
			Packages: []inventory.Package{{Name: "bash", Version: "5", Arch: "amd64", SourceName: "bash", SourceVersion: "5"}}},
		{Name: "b", ZabbixID: "2"},
	}
	if err := s.ReplaceSnapshot(ctx, hosts); err != nil {
		t.Fatal(err)
	}
	ts, err := s.ScanTargets(ctx)
	if err != nil || len(ts) != 2 || ts[0].OS.ID != "debian" {
		t.Fatalf("%+v %v", ts, err)
	}
	if pk, _ := s.HostPackages(ctx, "a"); len(pk) != 1 {
		t.Fatalf("packages %+v", pk)
	}
	if _, ok, _ := s.GetScanState(ctx, "a"); ok {
		t.Fatal("state before scan")
	}
	f1 := Finding{Pkg: "bash", Installed: "5", VulnID: "CVE-1", Severity: "LOW", Status: "affected"}
	f2 := Finding{Pkg: "bash", Installed: "5", VulnID: "CVE-2", Severity: "CRITICAL", FixedVersion: "6", Status: "fixed"}
	f3 := Finding{Pkg: "bash", Installed: "5", VulnID: "CVE-3", Severity: "CRITICAL", Status: "affected"}
	if err := s.SaveScan(ctx, "a", "h1", "db1", []Finding{f1, f2, f3, f1}); err != nil {
		t.Fatal(err)
	}
	// A second scan a day later: CVE-1 gone, CVE-4 new, CVE-2 kept.
	clock = clock.Add(24 * time.Hour)
	f4 := Finding{Pkg: "bash", Installed: "5", VulnID: "CVE-4", Severity: "HIGH", Status: "affected"}
	if err := s.SaveScan(ctx, "a", "h2", "db2", []Finding{f2, f4}); err != nil {
		t.Fatal(err)
	}
	got, total, err := s.ListFindings(ctx, "", "", 100)
	if err != nil || total != 2 || len(got) != 2 || got[0].VulnID != "CVE-2" || got[1].VulnID != "CVE-4" {
		t.Fatalf("%+v %d %v", got, total, err)
	}
	if got[0].FirstSeen == got[0].LastSeen || got[1].FirstSeen != got[1].LastSeen {
		t.Errorf("first_seen not kept / set: %+v", got)
	}
	// Inventory refresh must not wipe findings.
	if err := s.ReplaceSnapshot(ctx, hosts); err != nil {
		t.Fatal(err)
	}
	if _, total, _ := s.ListFindings(ctx, "a", "", 100); total != 2 {
		t.Fatalf("findings lost by ReplaceSnapshot: %d", total)
	}
	// Failure keeps findings and hash, marks the state.
	if err := s.SaveScanFailure(ctx, "a", "boom"); err != nil {
		t.Fatal(err)
	}
	st, ok, _ := s.GetScanState(ctx, "a")
	if !ok || st.OK || st.Error != "boom" || st.InputHash != "h2" || st.DBVersion != "db2" {
		t.Errorf("%+v", st)
	}
	if err := s.SaveScanFailure(ctx, "b", "never scanned"); err != nil {
		t.Fatal(err)
	}
	hs, _ := s.ListHosts(ctx)
	if !hs[0].Scanned || hs[0].VulnTotal != 2 || hs[0].VulnCritical != 1 || hs[0].VulnHigh != 1 || hs[0].VulnNoFix != 1 || hs[1].Scanned {
		t.Errorf("%+v", hs)
	}
	if _, total, _ := s.ListFindings(ctx, "a", "HIGH", 100); total != 1 {
		t.Errorf("severity filter: %d", total)
	}
	if rows, total, _ := s.ListFindings(ctx, "b", "", 100); total != 0 || len(rows) != 0 {
		t.Error("host filter")
	}
	if rows, total, _ := s.ListFindings(ctx, "", "", 1); total != 2 || len(rows) != 1 {
		t.Error("limit")
	}
	// Host disappears: pruned.
	if err := s.ReplaceSnapshot(ctx, hosts[1:]); err != nil {
		t.Fatal(err)
	}
	if err := s.PruneScans(ctx); err != nil {
		t.Fatal(err)
	}
	if _, total, _ := s.ListFindings(ctx, "", "", 100); total != 0 {
		t.Error("orphan findings kept")
	}
	if _, ok, _ := s.GetScanState(ctx, "a"); ok {
		t.Error("orphan state kept")
	}
}
