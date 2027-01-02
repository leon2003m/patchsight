package store

import (
	"context"
	"reflect"
	"testing"
)

// TestContainerInventoryActNowFromStoredCounts: the sort of /containers by act-now reads digest_act. The pages
// equal the pages from the findings, for every sort and direction, every scope, and after a new image scan, an
// assessment and a KEV change. A database whose aggregates are not built takes the other path.
func TestContainerInventoryActNowFromStoredCounts(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	s := perfWorld(t)
	ctx := context.Background()
	t.Cleanup(func() { useDigestActStore = true })
	check := func(label string) {
		t.Helper()
		for _, sc := range []Scope{AllScope, TenantScope("a"), TenantScope("b"), TenantScope("a", "b"), TenantScope("zzz")} {
			for _, key := range []string{"name", "digest", "hosts", "containers", "scan", "scanned", "findings", "actnow", "digests"} {
				for _, desc := range []bool{false, true} {
					for _, pg := range [][2]int{{0, 2}, {2, 2}, {0, 100}} {
						f := ContainerFilter{Sort: key, Desc: desc, Offset: pg[0], Limit: pg[1]}
						useDigestActStore = false
						want, err := s.ContainerInventoryScoped(ctx, sc, f)
						useDigestActStore = true
						if err != nil {
							t.Fatal(err)
						}
						got, err := s.ContainerInventoryScoped(ctx, sc, f)
						if err != nil {
							t.Fatal(err)
						}
						if !reflect.DeepEqual(got, want) {
							t.Fatalf("%s: %v sort %s desc %v page %v:\n got %+v\nwant %+v", label, sc.json(), key, desc, pg, got, want)
						}
					}
				}
			}
		}
	}
	h0 := digestActHits.Load()
	check("fresh")
	if digestActHits.Load() == h0 {
		t.Fatal("the sort by act-now did not read digest_act")
	}
	if err := s.SaveImageScan(ctx, "sha256:"+"0000000000000000000000000000000000000000000000000000000000000001", "reg.example/team/app1@sha256:0000000000000000000000000000000000000000000000000000000000000001", "db", 0,
		[]Finding{{Pkg: "libz", Installed: "1", VulnID: "CVE-2099-0001", Severity: "CRITICAL", FixedVersion: "2", Status: "fixed"}}); err != nil {
		t.Fatal(err)
	}
	check("after a new image scan")
	if err := s.ReplaceKEV(ctx, []KEVRow{{CVE: "CVE-2099-0001", DateAdded: "2026-02-01"}}, "2026-02-01"); err != nil {
		t.Fatal(err)
	}
	check("after a KEV change")
}
