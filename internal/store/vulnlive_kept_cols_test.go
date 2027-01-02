package store

import (
	"context"
	"fmt"
	"reflect"
	"testing"
)

// TestLiveAggsPatchEqualsTheTables: the kept aggregation of a search (host side patched by host, image side kept by
// the write counters) equals the aggregation read from the tables after every kind of write. Each write that the
// aggregation reads must show in the next result; the test fails when a write is not seen.
func TestLiveAggsPatchEqualsTheTables(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	s := cveWorld(t)
	ctx := context.Background()
	s.SetParkDays(1)
	defer func(n int) { dvMemoMax = n }(dvMemoMax)
	dvMemoMax = 100000
	defer func(n int) { laMax = n }(laMax)
	laMax = 100000
	scopes := []Scope{AllScope, TenantScope("a"), TenantScope("none")}
	var filters []CombinedFilter
	for _, q := range []string{"lib", "CVE-2026-000", "openssl", "bash"} {
		for _, fix := range []string{"", FixAvailable, FixNone, FixParked} {
			for _, loc := range []string{"", LocHost, LocContainer} {
				filters = append(filters, CombinedFilter{FindingFilter: FindingFilter{Query: q}, Fix: fix, Location: loc, Park: true})
			}
		}
	}
	filters = append(filters, CombinedFilter{FindingFilter: FindingFilter{Query: "lib", Severity: "HIGH"}, Park: true},
		CombinedFilter{FindingFilter: FindingFilter{Query: "lib", Kernel: KernelOnlyActive}, Park: true},
		CombinedFilter{FindingFilter: FindingFilter{Query: "lib", Hosts: []string{"h00", "h01", "h02"}}, Park: true})
	check := func(step string) {
		t.Helper()
		for _, sc := range scopes {
			for _, f := range filters {
				f.scope = sc
				f.parkCutoff = s.parkCutoffKept()
				var want map[string]*cveAgg
				var err error
				withRowCols(false, func() { want, err = s.liveAggsRead(ctx, f, nil) })
				if err != nil {
					t.Fatal(err)
				}
				for round := 0; round < 2; round++ { // the second read takes the kept parts
					var got map[string]*cveAgg
					withRowCols(true, func() { got, err = s.liveAggs(ctx, f, nil) })
					if err != nil {
						t.Fatal(err)
					}
					if !reflect.DeepEqual(want, got) {
						t.Fatalf("%s: scope %v filter %+v round %d: kept aggregation differs from the tables (%d vs %d CVEs)", step, sc, f, round, len(got), len(want))
					}
				}
			}
		}
	}
	check("start")
	scan := func(host string, i int, drop bool) {
		t.Helper()
		fs := []Finding{
			{Pkg: "libssl", Installed: "3", VulnID: fmt.Sprintf("CVE-2026-%04d", i), Severity: "CRITICAL", FixedVersion: "4", Status: "affected", Title: "scan lib", AttackVector: "network", RemoteUnauth: true},
			{Pkg: "bash", Installed: "5", VulnID: "CVE-2026-0001", Severity: "HIGH", FixedVersion: "6", Status: "affected", Title: "bash", AttackVector: "local"},
		}
		if drop {
			fs = fs[:0]
		}
		if err := s.SaveScan(ctx, host, "x", "db", fs); err != nil {
			t.Fatal(err)
		}
	}
	p0 := laPatched.Load()
	scan("h00", 3, false)
	check("scan of h00")
	scan("h04", 6, false)
	check("scan of h04")
	scan("h00", 10, false)
	check("second scan of h00")
	scan("h04", 0, true)
	check("empty scan of h04")
	if laPatched.Load() == p0 {
		t.Error("no host side was patched by host")
	}
	// a write of the UI shows at once
	var vuln string
	if err := s.db.QueryRow(`SELECT vuln_id FROM finding_groups WHERE host='h02' AND ecosystem='os' AND fixed_version<>'' LIMIT 1`).Scan(&vuln); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AssessScoped(ctx, AllScope, "t@x", AssessInput{Host: "h02", VulnID: vuln, State: AssessNotAffected, Justification: "component_not_present", Note: "n"}); err != nil {
		t.Fatal(err)
	}
	check("after an assessment")
	if _, err := s.db.Exec(`UPDATE hosts SET tenant_id='a' WHERE name='h02'`); err != nil {
		t.Fatal(err)
	}
	check("after a tenant move")
	dg := fmt.Sprintf("sha256:%064d", 1)
	fs := []Finding{{Pkg: "lib1", Installed: "1", VulnID: "CVE-2026-0006", Severity: "CRITICAL", Status: "affected", Title: "img", AttackVector: "network", FixedVersion: "2"}}
	if err := s.SaveImageScan(ctx, dg, "reg.example/team/app1@"+dg, "db", 0, fs); err != nil {
		t.Fatal(err)
	}
	check("after an image scan")
	if _, err := s.db.Exec(`UPDATE image_findings SET fixed_version='9' WHERE rowid=(SELECT MIN(rowid) FROM image_findings WHERE fixed_version='')`); err != nil {
		t.Fatal(err)
	}
	check("after a write of image findings only")
	if _, err := s.db.Exec(`DELETE FROM containers WHERE rowid=(SELECT MIN(rowid) FROM containers)`); err != nil {
		t.Fatal(err)
	}
	check("after a container was removed")
	if err := s.ReplaceKEV(ctx, []KEVRow{{CVE: "CVE-2026-0003", DateAdded: "2026-01-01"}}, "2026-02-01"); err != nil {
		t.Fatal(err)
	}
	check("after a feed write")
	scan("h06", 12, false)
	check("scan of h06")
}
