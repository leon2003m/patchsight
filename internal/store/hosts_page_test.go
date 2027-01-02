package store

import (
	"context"
	"reflect"
	"testing"
)

// TestListHostsPageEqualsSlice: a page of the host list (MCP list_hosts) read for its own hosts only equals the
// same slice of the list of every host, for every scope (all hosts, one tenant, two tenants, no match; the
// hosts without a tenant belong to the all scope only) and after a scan, an assessment and a tenant move.
func TestListHostsPageEqualsSlice(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	ctx := context.Background()
	check := func(label string) {
		t.Helper()
		for _, sc := range []Scope{AllScope, TenantScope("a"), TenantScope("b"), TenantScope("a", "b"), TenantScope("zzz"), {}} {
			all, err := s.ListHostsScoped(ctx, sc)
			if err != nil {
				t.Fatal(err)
			}
			for _, pg := range [][2]int{{0, 3}, {3, 3}, {9, 3}, {0, 100}, {50, 3}, {1, 1}} {
				got, total, err := s.ListHostsPageScoped(ctx, sc, pg[0], pg[1])
				if err != nil {
					t.Fatal(err)
				}
				lo := min(pg[0], len(all))
				want := all[lo:min(len(all), lo+pg[1])]
				if total != len(all) || len(got) != len(want) {
					t.Fatalf("%s %v page %v: total %d/%d rows %d/%d", label, sc.json(), pg, total, len(all), len(got), len(want))
				}
				for i := range got {
					if !reflect.DeepEqual(got[i], want[i]) {
						t.Fatalf("%s %v page %v row %d:\n got %+v\nwant %+v", label, sc.json(), pg, i, got[i], want[i])
					}
				}
			}
		}
	}
	check("fresh")
	if err := s.SaveScan(ctx, "h02", "h", "db", []Finding{{Pkg: "p", Installed: "1", VulnID: "CVE-2030-1", Severity: "CRITICAL", Status: "affected", FixedVersion: "2"}}); err != nil {
		t.Fatal(err)
	}
	check("after a scan")
	if _, err := s.AssessScoped(ctx, AllScope, "x@y", notAffected("h02", "CVE-2030-1")); err != nil {
		t.Fatal(err)
	}
	check("after an assessment")
	if _, err := s.db.Exec(`UPDATE hosts SET tenant_id='b' WHERE name='h03'`); err != nil {
		t.Fatal(err)
	}
	check("after a tenant move")
}
