package store

import (
	"context"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// An update row "name:arch" still gives the finding of the package its inferred fix, and HostApt offers the
// lowest candidate of all architectures of a name.
func TestForeignArchCandidates(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "web1", ZabbixID: "1", PackagesAt: time.Now(),
		Packages: []inventory.Package{{Name: "libfoo", Version: "1", Arch: "i386"}},
		Upgradable: []inventory.Upgradable{{Name: "libfoo:i386", Current: "1", Candidate: "3", OriginSuite: "trixie-security"},
			{Name: "libbar", Current: "1", Candidate: "3"}, {Name: "libbar:i386", Current: "1", Candidate: "2"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveScan(ctx, "web1", "h", "db", []Finding{{Pkg: "libfoo", Installed: "1", VulnID: "CVE-2026-1", Severity: "HIGH", Status: "affected", SourceName: "libfoo", SourceVersion: "1"}}); err != nil {
		t.Fatal(err)
	}
	var fixed string
	if err := s.db.QueryRowContext(ctx, `SELECT fixed_version FROM findings WHERE host='web1' AND pkg='libfoo'`).Scan(&fixed); err != nil || fixed != "3" {
		t.Fatalf("inferred fix %q %v, want 3", fixed, err)
	}
	a, err := s.HostApt(ctx, "web1")
	if err != nil || a.Candidates["libbar"] != "2" || a.Candidates["libfoo"] != "3" || len(a.ForeignNames["libbar"]) != 2 {
		t.Fatalf("%+v %v", a, err)
	}
}
