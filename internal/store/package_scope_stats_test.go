package store

import (
	"context"
	"database/sql"
	"fmt"
	"math/rand"
	"reflect"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// psHosts is the host list of the fixture: tenants a and b, and a host without a tenant. bTenant moves b1.
func psHosts(clock time.Time, bTenant string, extra []inventory.Package) []HostSnapshot {
	hs := pvHosts(bTenant)
	hs = append(hs, HostSnapshot{Name: "n1", ZabbixID: "9", Packages: []inventory.Package{pkg("libssl3", "3.0.1", "openssl"), pkg("nonly", "2", "nonly")}})
	hs[1].Packages = append(hs[1].Packages, extra...)
	for i := range hs {
		hs[i].PackagesAt = clock
	}
	return hs
}

func psFixture(t *testing.T) (*Store, *time.Time) {
	t.Helper()
	s := open(t)
	ctx := context.Background()
	clock := time.Date(2026, 6, 1, 8, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return clock })
	if err := s.ReplaceSnapshot(ctx, psHosts(clock, "b", nil)); err != nil {
		t.Fatal(err)
	}
	scans := map[string][]Finding{
		"a1": {pvFinding("os", "libssl3", "CVE-1", "HIGH"), pvFinding("os", "libssl3", "CVE-2", "LOW"), pvFinding("os", "curl", "CVE-3", "CRITICAL"), pvFinding("pypi", "requests", "CVE-4", "MEDIUM")},
		"a2": {pvFinding("os", "libssl3", "CVE-1", "HIGH"), pvFinding("os", "curl", "CVE-6", "LOW")},
		"b1": {pvFinding("os", "libssl3", "CVE-5", "CRITICAL"), pvFinding("os", "bonly", "CVE-7", "HIGH")},
		"n1": {pvFinding("os", "nonly", "CVE-9", "MEDIUM")},
	}
	for h, fs := range scans {
		if err := s.SaveScan(ctx, h, "hash", "db1", fs); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range [][]string{{"a", "b"}, {"a", "zz"}, {"a", "b", "zz"}} {
		if err := s.EnsurePackageCombo(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	return s, &clock
}

// psEqual fails when a page of the inventory differs between the tenant tables and the grouped scan. It also
// checks that the tenant tables hold the same rows as a count from the packages.
func psEqual(t *testing.T, s *Store, label string) {
	t.Helper()
	ctx := context.Background()
	psTablesEqual(t, s, label)
	if s.packageVulnFresh(ctx) { // the stored numbers of every scope, the sets of tenants too, equal a count from the findings
		if n, err := s.CheckPackageVuln(ctx, false); err != nil || n != 0 {
			t.Fatalf("%s: package_vuln differs from the count in %d rows (%v)", label, n, err)
		}
	}
	for _, sc := range []Scope{AllScope, TenantScope("a"), TenantScope("b"), TenantScope("zz"), {Tenants: []string{"a", "b"}}, {Tenants: []string{"b", "a"}}, {Tenants: []string{"a", "zz"}}, {Tenants: []string{"a", "b", "zz"}}} {
		for _, sk := range []string{"", "name", "kind", "versions", "hosts", "cves", "worst"} {
			for _, desc := range []bool{false, true} {
				for _, q := range []string{"", "ssl", "c", "only", "libssl3,curl"} {
					for _, kind := range []string{"", "os", "pypi", "nokind"} {
						for _, page := range [][2]int{{2, 0}, {2, 2}, {50, 0}, {3, 40}} {
							f := PackageFilter{Query: q, Kind: kind, Sort: sk, Desc: desc, Limit: page[0], Offset: page[1]}
							usePackageScopeStats = true
							got, err := s.PackageInventoryScoped(ctx, sc, f)
							usePackageScopeStats = false
							want, err2 := s.PackageInventoryScoped(ctx, sc, f)
							usePackageScopeStats = true
							if err != nil || err2 != nil {
								t.Fatalf("%s: %v %v", label, err, err2)
							}
							if !reflect.DeepEqual(got, want) {
								t.Fatalf("%s: scope %+v filter %+v\n stored: %+v\n grouped: %+v", label, sc, f, got, want)
							}
						}
					}
				}
			}
		}
	}
}

// psTablesEqual compares package_scope_stats with a count from the packages, for every bucket.
func psTablesEqual(t *testing.T, s *Store, label string) {
	t.Helper()
	ctx := context.Background()
	hs, err := s.listPackageHosts(ctx, s.db, `1`)
	if err != nil {
		t.Fatal(err)
	}
	combos, err := comboKeys(ctx, s.db)
	if err != nil {
		t.Fatal(err)
	}
	by := scopeHostLists(hs, combos)
	type row struct {
		kind, name, srcs string
		v, h             int
	}
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM package_scope_stats`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	total, skipped := 0, false
	for tn, x := range by {
		var md, ml string
		if err := s.db.QueryRowContext(ctx, `SELECT dpkg_hosts, lang_hosts FROM package_scope_meta WHERE scope=?`, tn).Scan(&md, &ml); err != nil {
			t.Fatalf("%s: tenant %q has no meta row: %v", label, tn, err)
		}
		if md != jsonNames(x.d) || ml != jsonNames(x.l) { // a list aged into stale: the rows are not used until the next snapshot
			skipped = true
			continue
		}
		want, err := queryAll(ctx, s.db, `SELECT kind, name, COALESCE(group_concat(DISTINCT lower(src)), ''), COUNT(DISTINCT version), COUNT(DISTINCT host) FROM (
SELECT 'os' AS kind, name, version, host, source_name AS src FROM packages WHERE host IN (SELECT value FROM json_each(?1))
UNION ALL SELECT ecosystem, name, version, host, '' FROM lang_packages WHERE host IN (SELECT value FROM json_each(?2))) GROUP BY kind, name ORDER BY kind, name`,
			func(r *sql.Rows, x *row) error { return r.Scan(&x.kind, &x.name, &x.srcs, &x.v, &x.h) }, jsonNames(x.d), jsonNames(x.l))
		if err != nil {
			t.Fatal(err)
		}
		got, err := queryAll(ctx, s.db, `SELECT kind, name, srcs, versions, hosts FROM package_scope_stats WHERE scope=? ORDER BY kind, name`,
			func(r *sql.Rows, x *row) error { return r.Scan(&x.kind, &x.name, &x.srcs, &x.v, &x.h) }, tn)
		if err != nil {
			t.Fatal(err)
		}
		if len(want) != len(got) || (len(want) > 0 && !reflect.DeepEqual(want, got)) {
			t.Fatalf("%s: tenant %q: tables differ\n want %v\n got  %v", label, tn, want, got)
		}
		total += len(got)
	}
	if !skipped && total != n {
		t.Fatalf("%s: %d rows stored, %d expected (rows of a tenant that has no host?)", label, n, total)
	}
}

// The tenant tables give the same pages as the grouped scan for every sort, direction, search, kind and
// page, for every host, one tenant, two tenants and a tenant without hosts, also after changes.
func TestPackageScopeStatsPagesEqualTheGroupedScan(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	s, clock := psFixture(t) // not parallel: it switches usePackageScopeStats
	ctx := context.Background()
	if !s.packageVulnFresh(ctx) {
		t.Fatal("package_vuln is not fresh")
	}
	psEqual(t, s, "scans")
	before := pvFastHits.Load()
	for _, sk := range []string{"name", "hosts", "cves"} {
		if _, err := s.PackageInventoryScoped(ctx, TenantScope("a"), PackageFilter{Sort: sk, Limit: 5}); err != nil {
			t.Fatal(err)
		}
	}
	if got := pvFastHits.Load() - before; got != 1 { // the sort by name does not count as a vulnerability page
		t.Errorf("tenant pages by vulnerability took the stored path %d times, want 1", got)
	}
	var sc int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM package_scope_meta`).Scan(&sc); err != nil || sc != 6 {
		t.Fatalf("meta rows of the buckets a, b, none and the 3 sets: %d %v", sc, err)
	}
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", AssessInput{Host: "a1", VulnID: "CVE-3", State: AssessNotAffected, Justification: "component_not_present", Note: "n", ExpiryDays: 1}); err != nil {
		t.Fatal(err)
	}
	psEqual(t, s, "assessment")
	if err := s.ReplaceSnapshot(ctx, psHosts(*clock, "a", nil)); err != nil { // b1 moves to tenant a
		t.Fatal(err)
	}
	psEqual(t, s, "tenant move")
	if err := s.ReplaceSnapshot(ctx, psHosts(*clock, "a", []inventory.Package{pkg("newpkg", "1", "newpkg"), pkg("libssl3", "9.9", "openssl")})); err != nil {
		t.Fatal(err)
	}
	psEqual(t, s, "packages changed")
	*clock = clock.Add(48 * time.Hour) // the assessment expires; the package lists are stale now
	psEqual(t, s, "time passes")
	hs := psHosts(*clock, "a", nil)
	if err := s.ReplaceSnapshot(ctx, hs[:2]); err != nil { // b1 and n1 are gone, tenant b has no host
		t.Fatal(err)
	}
	// the findings of a removed host stay in the table (the count for every host reads them, the upkeep does not);
	// delete them like a cleanup does, so that the count and the stored numbers can be compared
	if _, err := s.db.ExecContext(ctx, `DELETE FROM findings WHERE host NOT IN (SELECT name FROM hosts)`); err != nil {
		t.Fatal(err)
	}
	psEqual(t, s, "hosts removed")
}

// A snapshot that changes the packages of one host writes the rows of its tenant only.
func TestPackageScopeStatsRefreshTouchesOnlyChangedTenants(t *testing.T) {
	t.Parallel()
	s, clock := psFixture(t)
	ctx := context.Background()
	for _, q := range []string{
		`CREATE TABLE ps_log (scope TEXT)`,
		`CREATE TRIGGER ps_log_i AFTER INSERT ON package_scope_stats BEGIN INSERT INTO ps_log VALUES (NEW.scope); END`,
		`CREATE TRIGGER ps_log_u AFTER UPDATE ON package_scope_stats BEGIN INSERT INTO ps_log VALUES (NEW.scope); END`,
		`CREATE TRIGGER ps_log_d AFTER DELETE ON package_scope_stats BEGIN INSERT INTO ps_log VALUES (OLD.scope); END`,
	} {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	scopes := func() map[string]int {
		rows, err := queryAll(ctx, s.db, `SELECT scope, COUNT(*) FROM ps_log GROUP BY scope`, func(r *sql.Rows, x *[2]any) error {
			var sc string
			var n int
			err := r.Scan(&sc, &n)
			x[0], x[1] = sc, n
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]int{}
		for _, r := range rows {
			m[r[0].(string)] = r[1].(int)
		}
		return m
	}
	for i := 0; i < 3; i++ { // nothing changed: nothing is written
		if err := s.ReplaceSnapshot(ctx, psHosts(*clock, "b", nil)); err != nil {
			t.Fatal(err)
		}
	}
	if m := scopes(); len(m) != 0 {
		t.Fatalf("an unchanged snapshot wrote %v", m)
	}
	if err := s.ReplaceSnapshot(ctx, psHosts(*clock, "b", []inventory.Package{pkg("newpkg", "1", "newpkg")})); err != nil { // a2 only
		t.Fatal(err)
	}
	if m := scopes(); len(m) != 4 || m["a"] != 1 { // tenant a and the three sets that hold it
		t.Fatalf("a change of a host of tenant a wrote %v", m)
	}
	psTablesEqual(t, s, "after change")
}

// After random package changes, tenant moves and removals the tables equal a count from the packages.
func TestPackageScopeStatsStayEqualAfterRandomChanges(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	clock := time.Date(2026, 6, 1, 8, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return clock })
	r := rand.New(rand.NewSource(11))
	names := []string{"libssl3", "curl", "zlib", "bonly", "p1", "p2"}
	for _, c := range [][]string{{"a", "b"}, {"b", "c"}, {"a", "b", "c"}} {
		if err := s.EnsurePackageCombo(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	for step := 0; step < 60; step++ {
		var hs []HostSnapshot
		for i := 0; i < 2+r.Intn(5); i++ {
			h := HostSnapshot{Name: fmt.Sprintf("h%d", i), ZabbixID: fmt.Sprint(i), PackagesAt: clock}
			if r.Intn(3) > 0 {
				h.TenantID = []string{"a", "b", "c"}[r.Intn(3)]
			}
			for j := r.Intn(4); j > 0; j-- {
				h.Packages = append(h.Packages, pkg(names[r.Intn(len(names))], fmt.Sprint(r.Intn(3)), "src"+fmt.Sprint(r.Intn(2))))
			}
			if r.Intn(2) == 0 {
				h.Lang = &inventory.LangScan{GeneratedAt: clock, Packages: []inventory.LangPackage{{Ecosystem: "pypi", Name: names[r.Intn(len(names))], Version: fmt.Sprint(r.Intn(3)), Path: "/x", Count: 1}}}
			}
			hs = append(hs, h)
		}
		if r.Intn(4) == 0 {
			clock = clock.Add(time.Duration(r.Intn(50)) * time.Hour)
		}
		if err := s.ReplaceSnapshot(ctx, hs); err != nil {
			t.Fatal(err)
		}
		if n, err := s.CheckPackageScopeStats(ctx, false); err != nil || n != 0 {
			t.Fatalf("step %d: %d rows differ (%v)", step, n, err)
		}
	}
}

// CheckPackageScopeStats finds a damaged table and repairs it.
func TestCheckPackageScopeStatsRepairs(t *testing.T) {
	t.Parallel()
	s, _ := psFixture(t)
	ctx := context.Background()
	if _, err := s.db.ExecContext(ctx, `UPDATE package_scope_stats SET hosts=hosts+5 WHERE name='curl'`); err != nil {
		t.Fatal(err)
	}
	if n, err := s.CheckPackageScopeStats(ctx, true); err != nil || n == 0 {
		t.Fatalf("damage not found: %d %v", n, err)
	}
	if n, err := s.CheckPackageScopeStats(ctx, false); err != nil || n != 0 {
		t.Fatalf("not repaired: %d %v", n, err)
	}
}

// The first request of a set of tenants takes the grouped scan and gives the set to the writer; later requests
// read the rows of the set, and the pages are the same.
func TestPackageComboIsRecordedByTheFirstRequest(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	s, _ := psFixture(t)
	ctx := context.Background()
	sc := Scope{Tenants: []string{"b", "a", "c"}} // not recorded by the fixture
	f := PackageFilter{Sort: "cves", Desc: true, Limit: 10}
	first, err := s.PackageInventoryScoped(ctx, sc, f)
	if err != nil {
		t.Fatal(err)
	}
	key := comboKey(sc.Tenants)
	for i := 0; ; i++ {
		var n int
		_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM package_combo WHERE key=?`, key).Scan(&n)
		if n == 1 {
			break
		}
		if i > 100 {
			t.Fatal("the set was not recorded")
		}
		time.Sleep(50 * time.Millisecond)
	}
	before := pvFastHits.Load()
	second, err := s.PackageInventoryScoped(ctx, sc, f)
	if err != nil {
		t.Fatal(err)
	}
	if pvFastHits.Load() == before {
		t.Error("the second request did not read the rows of the set")
	}
	if !reflect.DeepEqual(first, second) {
		t.Errorf("pages differ\n first %+v\n second %+v", first, second)
	}
}
