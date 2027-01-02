package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

func pkg(name, ver, src string) inventory.Package {
	return inventory.Package{Name: name, Version: ver, Arch: "amd64", SourceName: src, SourceVersion: ver}
}

func pkgFixture(t *testing.T) *Store {
	t.Helper()
	s := open(t)
	gen := time.Now().UTC()
	err := s.ReplaceSnapshot(context.Background(), []HostSnapshot{
		{Name: "a1", ZabbixID: "1", PackagesAt: time.Now(), TenantID: "a", Packages: []inventory.Package{pkg("libssl3", "3.0.1", "openssl"), pkg("curl", "7.1", "curl")},
			Lang: &inventory.LangScan{GeneratedAt: gen, Packages: []inventory.LangPackage{{Ecosystem: "pypi", Name: "requests", Version: "2.30", Path: "/x", Count: 1}}}},
		{Name: "a2", ZabbixID: "2", PackagesAt: time.Now(), TenantID: "a", Packages: []inventory.Package{pkg("libssl3", "3.0.2", "openssl"), pkg("curl", "7.1", "curl")},
			Lang: &inventory.LangScan{GeneratedAt: gen, Truncated: true, Packages: []inventory.LangPackage{{Ecosystem: "npm", Name: "Requests-Lite", Version: "1.0", Path: "/y", Count: 1}}}},
		{Name: "b1", ZabbixID: "3", PackagesAt: time.Now(), TenantID: "b", Packages: []inventory.Package{pkg("bonly", "1", "bonly"), pkg("libssl3", "3.0.9", "openssl")}},
		// stale package list: its packages must not be included, but counted
		{Name: "a3", ZabbixID: "4", PackagesAt: time.Now(), TenantID: "a", Stale: []string{keyPackages}, Packages: []inventory.Package{pkg("staleonly", "1", "staleonly"), pkg("curl", "6.0", "curl")}},
		{Name: "a4", ZabbixID: "5", PackagesAt: time.Now(), TenantID: "a", Truncated: []string{keyPackages}, Packages: []inventory.Package{pkg("cutonly", "1", "cutonly")}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestPackageInventoryGroupingSearchAndCoverage(t *testing.T) {
	t.Parallel()
	s := pkgFixture(t)
	ctx := context.Background()
	inv, err := s.PackageInventoryScoped(ctx, TenantScope("a"), PackageFilter{Query: "OPENSSL"}) // source name, any case
	if err != nil {
		t.Fatal(err)
	}
	if inv.Total != 1 || len(inv.Groups) != 1 {
		t.Fatalf("%+v", inv)
	}
	g := inv.Groups[0]
	if g.Name != "libssl3" || g.Kind != "os" || len(g.Versions) != 2 || g.Versions[0].Version != "3.0.2" || g.Versions[0].HostNames[0] != "a2" {
		t.Errorf("group: %+v", g)
	}
	if inv.Rows[0].Versions != 2 || inv.Rows[0].Hosts != 2 {
		t.Errorf("row: %+v", inv.Rows[0])
	}
	// a3 (stale) and a4 (cut off) are counted, their packages are not in
	if inv.Hosts != 4 || inv.NoDpkgHosts != 2 {
		t.Errorf("coverage: hosts=%d noDpkg=%d", inv.Hosts, inv.NoDpkgHosts)
	}
	for _, q := range []string{"staleonly", "cutonly"} {
		if r, _ := s.PackageInventoryScoped(ctx, TenantScope("a"), PackageFilter{Query: q}); r.Total != 0 {
			t.Errorf("%s from an uncovered host is listed", q)
		}
	}
	// curl: a3's 6.0 is not counted
	r, _ := s.PackageInventoryScoped(ctx, TenantScope("a"), PackageFilter{Query: "curl"})
	if len(r.Groups) != 1 || len(r.Groups[0].Versions) != 1 || r.Groups[0].Versions[0].Hosts != 2 {
		t.Errorf("curl: %+v", r.Groups)
	}
	// lang: a1 and a2 have a known list (a3, a4 have none: unknown), one is cut at the cap
	if inv.NoLangHosts != 2 || inv.LangTruncatedHosts != 1 {
		t.Errorf("lang coverage: %d %d", inv.NoLangHosts, inv.LangTruncatedHosts)
	}
	// case-insensitive name search across kinds
	r, _ = s.PackageInventoryScoped(ctx, TenantScope("a"), PackageFilter{Query: "requests"})
	if r.Total != 2 {
		t.Errorf("requests: %+v", r.Rows)
	}
	r, _ = s.PackageInventoryScoped(ctx, TenantScope("a"), PackageFilter{Query: "requests", Kind: "npm"})
	if r.Total != 1 || r.Rows[0].Name != "Requests-Lite" || r.Rows[0].Kind != "npm" {
		t.Errorf("kind filter: %+v", r.Rows)
	}
	if want := "os npm pypi"; strings.Join(r.Kinds, " ") != want {
		t.Errorf("kinds %v, want %s", r.Kinds, want)
	}
	// an unknown kind matches nothing
	if r, _ = s.PackageInventoryScoped(ctx, TenantScope("a"), PackageFilter{Kind: "nope"}); r.Total != 0 || len(r.Rows) != 0 {
		t.Errorf("unknown kind: %+v", r)
	}
	// a LIKE wildcard is a literal character
	if r, _ = s.PackageInventoryScoped(ctx, TenantScope("a"), PackageFilter{Query: "%"}); r.Total != 0 {
		t.Errorf("wildcard matched %d", r.Total)
	}
}

func TestPackageInventoryScope(t *testing.T) {
	t.Parallel()
	s := pkgFixture(t)
	ctx := context.Background()
	for _, c := range []struct {
		sc    Scope
		bonly int
		ssl   int // versions of libssl3
	}{{AllScope, 1, 3}, {TenantScope("a"), 0, 2}, {TenantScope("b"), 1, 1}, {TenantScope("zzz"), 0, 0}, {Scope{}, 0, 0}} {
		r, err := s.PackageInventoryScoped(ctx, c.sc, PackageFilter{Query: "bonly"})
		if err != nil || r.Total != c.bonly {
			t.Errorf("%+v bonly: %d %v", c.sc, r.Total, err)
		}
		r, _ = s.PackageInventoryScoped(ctx, c.sc, PackageFilter{Query: "libssl3"})
		got := 0
		if len(r.Rows) == 1 {
			got = r.Rows[0].Versions
		}
		if got != c.ssl {
			t.Errorf("%+v libssl3 versions %d, want %d", c.sc, got, c.ssl)
		}
		if c.sc.Empty() && (r.Hosts != 0 || len(r.Kinds) != 0) {
			t.Errorf("empty scope sees %+v", r)
		}
	}
}

func TestPackageInventoryBounds(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	var snaps []HostSnapshot
	for i := 0; i < MaxPackageHostNames+10; i++ {
		var ps []inventory.Package
		ps = append(ps, pkg("common", "1", "common"))
		for j := 0; j < 3; j++ {
			ps = append(ps, pkg(fmt.Sprintf("p%03d-%d", i, j), "1", "x"))
		}
		snaps = append(snaps, HostSnapshot{Name: fmt.Sprintf("h%03d", i), ZabbixID: fmt.Sprint(i), PackagesAt: time.Now(), TenantID: "a", Packages: ps})
	}
	if err := s.ReplaceSnapshot(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	r, err := s.PackageInventoryScoped(ctx, AllScope, PackageFilter{Query: "common"})
	if err != nil {
		t.Fatal(err)
	}
	v := r.Groups[0].Versions[0]
	if v.Hosts != MaxPackageHostNames+10 || len(v.HostNames) != MaxPackageHostNames {
		t.Errorf("host cap: %d %d", v.Hosts, len(v.HostNames))
	}
	// paging, sorted by name, and a page size above the cap is cut
	p1, _ := s.PackageInventoryScoped(ctx, AllScope, PackageFilter{Limit: 1000})
	if len(p1.Rows) != MaxPackagePage || p1.Total != 1+3*(MaxPackageHostNames+10) {
		t.Errorf("page 1: %d rows, total %d", len(p1.Rows), p1.Total)
	}
	p2, _ := s.PackageInventoryScoped(ctx, AllScope, PackageFilter{Offset: MaxPackagePage})
	if len(p2.Rows) == 0 || p2.Rows[0].Name <= p1.Rows[len(p1.Rows)-1].Name {
		t.Errorf("page 2 does not continue page 1")
	}
	if len(p1.Groups) != 0 {
		t.Error("overview without a query carries version details")
	}
	// the query is cut at the limit instead of failing
	if _, err := s.PackageInventoryScoped(ctx, AllScope, PackageFilter{Query: strings.Repeat("x", 5000)}); err != nil {
		t.Error(err)
	}
}

func TestPackageInventoryFleetSize(t *testing.T) {
	if raceEnabled { // the latency bound is asserted without -race only: it must not compete with parallel tests
		t.Parallel()
	}
	s := open(t)
	ctx := context.Background()
	var snaps []HostSnapshot
	hosts, perHost := 25, 3000
	if raceEnabled { // the size assertions only matter without the detector; the fast/scan equality is in the sibling test
		hosts, perHost = 6, 3000
	}
	for i := 0; i < hosts; i++ {
		var ps []inventory.Package
		for j := 0; j < perHost; j++ {
			ps = append(ps, pkg(fmt.Sprintf("pkg%04d", j), fmt.Sprintf("1.%d", (i+j)%4), fmt.Sprintf("src%04d", j/2)))
		}
		snaps = append(snaps, HostSnapshot{Name: fmt.Sprintf("h%02d", i), ZabbixID: fmt.Sprint(i), PackagesAt: time.Now(), TenantID: "a", Packages: ps})
	}
	if err := s.ReplaceSnapshot(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	for _, f := range []PackageFilter{{}, {Query: "pkg00"}, {Query: "src1"}, {Query: "pkg0001"}} {
		start := time.Now()
		r, err := s.PackageInventoryScoped(ctx, TenantScope("a"), f)
		if err != nil || r.Total == 0 {
			t.Fatalf("%+v: %v %d", f, err, r.Total)
		}
		if d := time.Since(start); !raceEnabled && d > 500*time.Millisecond {
			t.Errorf("%+v took %s", f, d)
		}
	}
}
