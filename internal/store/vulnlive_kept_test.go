package store

import (
	"context"
	"fmt"
	"reflect"
	"testing"
)

// TestLiveAggsKeptFollowsTheTables: the aggregation of a search is kept while the tables it reads are not
// written (a feed write does not read it again), and every write of these tables shows in the next result.
func TestLiveAggsKeptFollowsTheTables(t *testing.T) {
	// not parallel: it counts liveAggsReads, which parallel tests also change
	s := cveWorld(t)
	ctx := context.Background()
	s.SetParkDays(1)
	f := CombinedFilter{FindingFilter: FindingFilter{Query: "lib", scope: AllScope}, Park: true}
	f.parkCutoff = s.parkCutoffKept()
	get := func() map[string]*cveAgg {
		t.Helper()
		a, err := s.liveAggs(ctx, f, nil)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	step := func(name string, wantRead bool) {
		t.Helper()
		n0 := liveAggsReads.Load()
		got := get()
		if read := liveAggsReads.Load() > n0; read != wantRead {
			t.Fatalf("%s: read from the rows = %v, want %v", name, read, wantRead)
		}
		want, err := s.liveAggsRead(ctx, f, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(want, got) {
			t.Fatalf("%s: kept aggregation differs from the tables", name)
		}
	}
	step("first", true)
	step("repeat", false)
	if err := s.ReplaceKEV(ctx, []KEVRow{{CVE: "CVE-2026-0003", DateAdded: "2026-01-01"}}, "2026-02-01"); err != nil {
		t.Fatal(err)
	}
	step("feed write", true) // KEV moves the tiers of the groups
	step("repeat after feed", false)
	fs := []Finding{{Pkg: "libnew", Installed: "3", VulnID: "CVE-2026-0777", Severity: "CRITICAL", FixedVersion: "4", Status: "affected", Title: "scan"}}
	if err := s.SaveScan(ctx, "h00", "x", "db", fs); err != nil {
		t.Fatal(err)
	}
	step("host scan", true)
	step("repeat after scan", false)
	dg := fmt.Sprintf("sha256:%064d", 1)
	fs = []Finding{{Pkg: "libimg", Installed: "1", VulnID: "CVE-2026-0778", Severity: "HIGH", Status: "affected", Title: "img"}}
	if err := s.SaveImageScan(ctx, dg, "reg.example/team/app1@"+dg, "db", 0, fs); err != nil {
		t.Fatal(err)
	}
	step("image scan", true)
	// a caller changes its copy: the kept result is not touched
	a := get()
	for _, x := range a {
		x.N += 1000
		x.KEV = true
	}
	step("after a caller changed its copy", false)
}
