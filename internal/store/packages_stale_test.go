package store

import (
	"context"
	"testing"

	"patchsight/internal/inventory"
)

// A package list that is not reported (the dpkg item is old, unsupported or unreadable) does not drop
// the findings of the host: they come from the last scan and stay in every count. The package rows
// are gone and the host is marked incomplete (stale item), never clean. (The container list has its own
// rule: the last known rows stay, see containers_stale.go.)
func TestPackageListUnknownKeepsFindings(t *testing.T) {
	t.Parallel()
	s := open(t)
	s.SetHistory(HistoryOptions{Enabled: true})
	ctx := context.Background()
	pk := inventory.Package{Name: "curl", Version: "1", Arch: "amd64", SourceName: "curl", SourceVersion: "1"}
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "web-01", ZabbixID: "1", Packages: []inventory.Package{pk}}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveScan(ctx, "web-01", "h", "d", []Finding{{Pkg: "curl", Installed: "1", VulnID: "CVE-2026-P1", Severity: "HIGH", Status: "fixed", FixedVersion: "2", SourceName: "curl", SourceVersion: "1"}}); err != nil {
		t.Fatal(err)
	}
	total := func() (int, []string) {
		p, err := s.HostsPageScoped(ctx, AllScope)
		if err != nil {
			t.Fatal(err)
		}
		return p.Hosts[0].OpenTotal(), p.Hosts[0].StaleItems
	}
	if n, _ := total(); n != 1 {
		t.Fatalf("before: %d findings", n)
	}
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "web-01", ZabbixID: "1", Stale: []string{"patchsight.dpkg"}}}); err != nil {
		t.Fatal(err)
	}
	n, stale := total()
	if n != 1 {
		t.Errorf("the package list went missing: %d findings, want 1 (the last scan stays)", n)
	}
	if len(stale) == 0 {
		t.Error("the host must be marked incomplete (stale item)")
	}
	var closed int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM finding_life WHERE closed_at IS NOT NULL`).Scan(&closed); err != nil || closed != 0 {
		t.Errorf("%d finding lives closed by a missing package list (%v)", closed, err)
	}
	if bad, err := s.VerifyHistory(ctx); err != nil || len(bad) != 0 {
		t.Errorf("verify history: %v %v", bad, err)
	}
}
