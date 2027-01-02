package store

import (
	"context"
	"path/filepath"
	"testing"

	"patchsight/internal/inventory"
)

// TestHostNoFixCountKeepsFixable pins that the per-host "no fix" count (list_hosts
// vuln_no_fix) only counts groups without any fixed version: a host whose
// findings partly have a fix must show fewer no-fix groups than groups.
func TestHostNoFixCountKeepsFixable(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "t.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	snap := func() []HostSnapshot {
		return []HostSnapshot{{Name: "h002", ZabbixID: "1", OS: inventory.OS{ID: "debian", Version: "12"},
			Packages: []inventory.Package{
				{Name: "openssl", Version: "3.0.1", Arch: "amd64", SourceName: "openssl", SourceVersion: "3.0.1"},
				{Name: "libssl3", Version: "3.0.1", Arch: "amd64", SourceName: "openssl", SourceVersion: "3.0.1"},
				{Name: "bash", Version: "5", Arch: "amd64", SourceName: "bash", SourceVersion: "5"}}}}
		// No apt candidates: an openssl candidate would give CVE-2 an inferred fix
		// (applyInferredFixes), and this test pins only the scanner's fix data.
	}
	if err := s.ReplaceSnapshot(ctx, snap()); err != nil {
		t.Fatal(err)
	}
	fs := []Finding{
		{Pkg: "openssl", Installed: "3.0.1", VulnID: "CVE-1", Severity: "HIGH", FixedVersion: "3.0.2", Status: "fixed", SourceName: "openssl", SourceVersion: "3.0.1"},
		{Pkg: "libssl3", Installed: "3.0.1", VulnID: "CVE-1", Severity: "HIGH", FixedVersion: "3.0.2", Status: "fixed", SourceName: "openssl", SourceVersion: "3.0.1"},
		{Pkg: "openssl", Installed: "3.0.1", VulnID: "CVE-2", Severity: "MEDIUM", Status: "affected", SourceName: "openssl", SourceVersion: "3.0.1"},
		{Pkg: "bash", Installed: "5", VulnID: "CVE-3", Severity: "LOW", Status: "affected", SourceName: "bash", SourceVersion: "5"},
	}
	if err := s.SaveScan(ctx, "h002", "h1", "db1", fs); err != nil {
		t.Fatal(err)
	}
	check := func(st *Store, total, nofix int, when string) {
		t.Helper()
		hs, err := st.ListHosts(ctx)
		if err != nil || len(hs) != 1 {
			t.Fatalf("%s: %v %+v", when, err, hs)
		}
		if hs[0].VulnTotal != total || hs[0].VulnNoFix != nofix {
			t.Errorf("%s: total=%d nofix=%d, want %d / %d", when, hs[0].VulnTotal, hs[0].VulnNoFix, total, nofix)
		}
	}
	check(s, 3, 2, "after scan")
	// the host page counts the same groups through another path
	sum, err := s.HostFindingSummaryScoped(ctx, AllScope, "h002", nil, nil)
	if err != nil || sum.FixAvail != 1 || sum.FixNone != 2 {
		t.Errorf("host page summary %+v %v, want 1 fixable / 2 without fix", sum, err)
	}
	// incremental: a new fixable finding, then a rescan where CVE-3 got a fix
	fs = append(fs, Finding{Pkg: "openssl", Installed: "3.0.1", VulnID: "CVE-4", Severity: "CRITICAL", FixedVersion: "3.0.2", Status: "fixed", SourceName: "openssl", SourceVersion: "3.0.1"})
	if err := s.SaveScan(ctx, "h002", "h2", "db2", fs); err != nil {
		t.Fatal(err)
	}
	check(s, 4, 2, "after rescan")
	fs[3].FixedVersion = "6"
	if err := s.SaveScan(ctx, "h002", "h3", "db3", fs); err != nil {
		t.Fatal(err)
	}
	check(s, 4, 1, "after fix appeared")
	// an inventory refresh must not disturb it
	if err := s.ReplaceSnapshot(ctx, snap()); err != nil {
		t.Fatal(err)
	}
	check(s, 4, 1, "after snapshot")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s2.Close() })
	check(s2, 4, 1, "after reopen")
}
