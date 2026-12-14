package store

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// wantStats recomputes the expected package_stats from the snapshot input alone.
func wantStats(hosts []HostSnapshot) map[string][2]int {
	type k struct{ kind, name string }
	vers, hs := map[k]map[string]bool{}, map[k]map[string]bool{}
	add := func(kind, name, ver, host string) {
		key := k{kind, name}
		if vers[key] == nil {
			vers[key], hs[key] = map[string]bool{}, map[string]bool{}
		}
		vers[key][ver], hs[key][host] = true, true
	}
	for _, h := range hosts {
		if !slices.Contains(h.Stale, keyPackages) && !slices.Contains(h.Truncated, keyPackages) {
			for _, p := range h.Packages {
				add(PackageKindDpkg, p.Name, p.Version, h.Name)
			}
		}
		if h.Lang != nil {
			for _, p := range h.Lang.Packages {
				add(p.Ecosystem, p.Name, p.Version, h.Name)
			}
		}
	}
	out := map[string][2]int{}
	for key := range vers {
		out[key.kind+"/"+key.name] = [2]int{len(vers[key]), len(hs[key])}
	}
	return out
}

func gotStats(t *testing.T, s *Store) map[string][2]int {
	t.Helper()
	rows, err := s.db.Query(`SELECT kind,name,versions,hosts FROM package_stats`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string][2]int{}
	for rows.Next() {
		var kind, name string
		var v [2]int
		if err := rows.Scan(&kind, &name, &v[0], &v[1]); err != nil {
			t.Fatal(err)
		}
		out[kind+"/"+name] = v
	}
	var nfts, nstats int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM package_search`).Scan(&nfts)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM package_stats`).Scan(&nstats)
	if nfts != nstats {
		t.Errorf("package_search has %d rows, package_stats %d", nfts, nstats)
	}
	return out
}

func TestPackageStatsEqualRecomputation(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	gen := time.Now().UTC()
	lang := func(ps ...inventory.LangPackage) *inventory.LangScan {
		return &inventory.LangScan{GeneratedAt: gen, Packages: ps}
	}
	lp := func(eco, name, ver string) inventory.LangPackage {
		return inventory.LangPackage{Ecosystem: eco, Name: name, Version: ver, Path: "/p", Count: 1}
	}
	steps := [][]HostSnapshot{
		{
			{Name: "h1", ZabbixID: "1", PackagesAt: s.now(), TenantID: "a", Packages: []inventory.Package{pkg("a", "1", "a"), pkg("b", "1", "b")}, Lang: lang(lp("pypi", "x", "1"))},
			{Name: "h2", ZabbixID: "2", PackagesAt: s.now(), TenantID: "a", Packages: []inventory.Package{pkg("a", "1", "a"), pkg("c", "1", "c")}},
			{Name: "h3", ZabbixID: "3", PackagesAt: s.now(), TenantID: "b", Stale: []string{keyPackages}, Packages: []inventory.Package{pkg("a", "9", "a"), pkg("onlystale", "1", "o")}},
		},
		{ // version change, removals, additions, lang changes, a host dropped
			{Name: "h1", ZabbixID: "1", PackagesAt: s.now(), TenantID: "a", Packages: []inventory.Package{pkg("a", "2", "asrc"), pkg("d", "1", "d")}, Lang: lang(lp("pypi", "x", "2"), lp("npm", "x", "1"))},
			{Name: "h2", ZabbixID: "2", PackagesAt: s.now(), TenantID: "a", Packages: []inventory.Package{pkg("a", "1", "asrc")}, Lang: lang(lp("pypi", "x", "2"))},
			{Name: "h4", ZabbixID: "4", PackagesAt: s.now(), TenantID: "b", Truncated: []string{keyPackages}, Packages: []inventory.Package{pkg("cut", "1", "c")}, Lang: lang(lp("npm", "y", "3"))},
		},
		{}, // everything removed
	}
	for i, hosts := range steps {
		if err := s.ReplaceSnapshot(ctx, hosts); err != nil {
			t.Fatal(err)
		}
		if got, want := gotStats(t, s), wantStats(hosts); !reflect.DeepEqual(got, want) {
			t.Fatalf("step %d:\n got %v\nwant %v", i, got, want)
		}
		// the search index follows source-name changes: "asrc" exists from step 1 on
		inv, err := s.PackageInventoryScoped(ctx, AllScope, PackageFilter{Query: "asrc"})
		if err != nil {
			t.Fatal(err)
		}
		if wantN := map[int]int{0: 0, 1: 1, 2: 0}[i]; inv.Total != wantN {
			t.Fatalf("step %d: search asrc total %d, want %d", i, inv.Total, wantN)
		}
	}
}

func TestPackageStatsBackfillAtOpen(t *testing.T) {
	t.Parallel()
	s := pkgFixture(t)
	want := gotStats(t, s)
	if _, err := s.db.Exec(`DELETE FROM package_stats_meta; DELETE FROM package_stats; DELETE FROM package_search`); err != nil {
		t.Fatal(err)
	}
	if err := s.ensurePackageStats(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := gotStats(t, s); !reflect.DeepEqual(got, want) || len(got) == 0 {
		t.Fatalf("backfill:\n got %v\nwant %v", got, want)
	}
}

func invString(inv PackageInventory) string { return fmt.Sprintf("%+v", inv) }

// The indexed path must answer exactly like the grouped scan (same host set via a
// tenant scope that covers every host) for every sort, direction, kind and query.
func TestPackageInventoryFastEqualsScan(t *testing.T) {
	t.Parallel()
	s := pkgFixture(t)
	ctx := context.Background()
	both := TenantScope("a", "b")
	for _, key := range append([]string{""}, PackageSortKeys...) {
		for _, desc := range []bool{false, true} {
			for _, kind := range []string{"", "dpkg", "pypi", "nope"} {
				for _, q := range []string{"", "l", "ssl", "OpenSSL", "requests", "curl", "zzz", `"`} {
					for _, page := range [][2]int{{0, 2}, {2, 2}, {0, 100}} {
						f := PackageFilter{Query: q, Kind: kind, Sort: key, Desc: desc, Limit: page[1], Offset: page[0]}
						fast, err := s.PackageInventoryScoped(ctx, AllScope, f)
						if err != nil {
							t.Fatal(err)
						}
						scan, err := s.PackageInventoryScoped(ctx, both, f)
						if err != nil {
							t.Fatal(err)
						}
						if invString(fast) != invString(scan) {
							t.Fatalf("%+v\nfast %s\nscan %s", f, invString(fast), invString(scan))
						}
					}
				}
			}
		}
	}
	// the fast path is taken for an unrestricted scope
	var inv PackageInventory
	dh, lh, _ := s.packageHosts(ctx, s.db, AllScope, &inv)
	ok, err := s.packageInventoryFast(ctx, &inv, pkgSrc{}, jsonNames(dh), jsonNames(lh), PackageFilter{}, "", 10, 0)
	if err != nil || !ok {
		t.Fatalf("fast path not taken: %v %v", ok, err)
	}
}

// A host list that aged into stale after the snapshot changes the usable set:
// the indexed path steps aside and the numbers stay correct.
func TestPackageInventoryFastFallsBackOnChangedHostSet(t *testing.T) {
	t.Parallel()
	s := pkgFixture(t)
	ctx := context.Background()
	want, _ := s.PackageInventoryScoped(ctx, TenantScope("a", "b"), PackageFilter{Query: "curl"})
	if _, err := s.db.Exec(`UPDATE package_stats_meta SET dpkg_hosts='["a1"]'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE package_stats SET hosts=99`); err != nil {
		t.Fatal(err)
	}
	got, _ := s.PackageInventoryScoped(ctx, AllScope, PackageFilter{Query: "curl"})
	if invString(got) != invString(want) {
		t.Fatalf("got %s want %s", invString(got), invString(want))
	}
}

// package_stats is fleet-wide; a restricted scope must never see it.
func TestPackageStatsDoNotLeakAcrossScopes(t *testing.T) {
	t.Parallel()
	s := pkgFixture(t)
	ctx := context.Background()
	for _, q := range []string{"", "bonly", "ssl"} {
		inv, err := s.PackageInventoryScoped(ctx, TenantScope("a"), PackageFilter{Query: q})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range inv.Rows {
			if r.Name == "bonly" {
				t.Errorf("q=%q: tenant b package visible to tenant a", q)
			}
			if r.Name == "libssl3" && (r.Hosts != 2 || r.Versions != 2) {
				t.Errorf("q=%q: libssl3 counts of the whole fleet leaked: %+v", q, r)
			}
		}
		if q == "bonly" && inv.Total != 0 {
			t.Errorf("total %d", inv.Total)
		}
	}
	inv, _ := s.PackageInventoryScoped(ctx, TenantScope("b"), PackageFilter{})
	for _, r := range inv.Rows {
		if r.Name == "libssl3" && (r.Hosts != 1 || r.Versions != 1) {
			t.Errorf("tenant b libssl3: %+v", r)
		}
	}
	inv, _ = s.PackageInventoryScoped(ctx, Scope{}, PackageFilter{})
	if inv.Total != 0 || len(inv.Rows) != 0 || inv.Hosts != 0 {
		t.Errorf("empty scope: %+v", inv)
	}
}

// Every sort key walks its index: no temp b-tree for ORDER BY.
func TestPackageStatsQueryPlansUseIndexOrder(t *testing.T) {
	t.Parallel()
	s := pkgFixture(t)
	for _, key := range append([]string{""}, PackageSortKeys...) {
		for _, desc := range []bool{false, true} {
			index, order := packageSortIndex(key, desc)
			rows, err := s.db.Query(`EXPLAIN QUERY PLAN SELECT kind,name,versions,hosts FROM package_stats INDEXED BY ` + index + ` ORDER BY ` + order + ` LIMIT 10 OFFSET 5`)
			if err != nil {
				t.Fatal(err)
			}
			var plan []string
			for rows.Next() {
				var id, parent, x int
				var d string
				_ = rows.Scan(&id, &parent, &x, &d)
				plan = append(plan, d)
			}
			_ = rows.Close()
			if j := strings.Join(plan, "|"); strings.Contains(j, "TEMP B-TREE") || !strings.Contains(j, index) {
				t.Errorf("%s desc=%v: %s", key, desc, j)
			}
		}
	}
}
