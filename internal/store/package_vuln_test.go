package store

import (
	"context"
	"fmt"
	"math/rand"
	"reflect"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

func pvFinding(eco, pkgName, id, sev string) Finding {
	return Finding{Ecosystem: eco, Pkg: pkgName, Installed: "1", VulnID: id, Severity: sev, Status: "affected", Title: id}
}

// pvHosts is the host list of the fixture; tenantOfB moves the host b1 to another tenant.
func pvHosts(tenantOfB string) []HostSnapshot {
	gen := time.Now().UTC()
	return []HostSnapshot{
		{Name: "a1", ZabbixID: "1", PackagesAt: time.Now(), TenantID: "a", Packages: []inventory.Package{pkg("libssl3", "3.0.1", "openssl"), pkg("curl", "7.1", "curl"), pkg("zlib", "1", "zlib")},
			Lang: &inventory.LangScan{GeneratedAt: gen, Packages: []inventory.LangPackage{{Ecosystem: "pypi", Name: "requests", Version: "2.30", Path: "/x", Count: 1}}}},
		{Name: "a2", ZabbixID: "2", PackagesAt: time.Now(), TenantID: "a", Packages: []inventory.Package{pkg("libssl3", "3.0.2", "openssl"), pkg("curl", "7.1", "curl")}},
		{Name: "b1", ZabbixID: "3", PackagesAt: time.Now(), TenantID: tenantOfB, Packages: []inventory.Package{pkg("libssl3", "3.0.9", "openssl"), pkg("bonly", "1", "bonly")}},
	}
}

func pvFixture(t *testing.T) *Store {
	t.Helper()
	s := open(t)
	ctx := context.Background()
	if err := s.ReplaceSnapshot(ctx, pvHosts("b")); err != nil {
		t.Fatal(err)
	}
	scans := map[string][]Finding{
		"a1": {pvFinding("os", "libssl3", "CVE-1", "HIGH"), pvFinding("os", "libssl3", "CVE-2", "LOW"), pvFinding("os", "curl", "CVE-3", "CRITICAL"), pvFinding("pypi", "requests", "CVE-4", "MEDIUM")},
		"a2": {pvFinding("os", "libssl3", "CVE-1", "HIGH"), pvFinding("os", "curl", "CVE-6", "LOW")},
		"b1": {pvFinding("os", "libssl3", "CVE-5", "CRITICAL"), pvFinding("os", "bonly", "CVE-7", "HIGH")},
	}
	for h, fs := range scans {
		if err := s.SaveScan(ctx, h, "hash", "db1", fs); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

// pvEqual fails when the pages of the inventory differ between the stored counts and the count from the findings.
func pvEqual(t *testing.T, s *Store, label string) {
	t.Helper()
	ctx := context.Background()
	if !s.packageVulnFresh(ctx) {
		t.Fatalf("%s: package_vuln is not fresh", label)
	}
	for _, sc := range []Scope{AllScope, TenantScope("a"), TenantScope("b")} {
		for _, sk := range []string{"", "name", "kind", "versions", "hosts", "cves", "worst"} {
			for _, desc := range []bool{false, true} {
				for _, q := range []string{"", "ssl", "c"} {
					for _, kind := range []string{"", "os", "pypi"} {
						for _, page := range [][2]int{{2, 0}, {2, 2}, {2, 4}, {50, 0}} {
							f := PackageFilter{Query: q, Kind: kind, Sort: sk, Desc: desc, Limit: page[0], Offset: page[1]}
							usePackageVulnStore = true
							got, err := s.PackageInventoryScoped(ctx, sc, f)
							usePackageVulnStore = false
							want, err2 := s.PackageInventoryScoped(ctx, sc, f)
							usePackageVulnStore = true
							if err != nil || err2 != nil {
								t.Fatalf("%s: %v %v", label, err, err2)
							}
							if !reflect.DeepEqual(got, want) {
								t.Fatalf("%s: scope %+v filter %+v\n stored: %+v\n counted: %+v", label, sc, f, got, want)
							}
						}
					}
				}
			}
		}
	}
}

// The stored counts give the same pages as the count from the findings, for every sort, both directions, a
// search, a kind, several pages, the every-host scope and two tenants, also after an assessment.
func TestPackageVulnPagesEqualTheCount(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	s := pvFixture(t) // not parallel: it switches usePackageVulnStore
	ctx := context.Background()
	pvEqual(t, s, "scans")
	before := pvFastHits.Load()
	if _, err := s.PackageInventoryScoped(ctx, AllScope, PackageFilter{Sort: "worst", Limit: 5}); err != nil {
		t.Fatal(err)
	}
	if pvFastHits.Load() == before {
		t.Error("the sort by vulnerability did not take the stored counts")
	}
	before = pvFastHits.Load()
	if _, err := s.PackageInventoryScoped(ctx, AllScope, PackageFilter{Query: "ssl", Sort: "cves", Desc: true, Limit: 5}); err != nil {
		t.Fatal(err)
	}
	if pvFastHits.Load() == before {
		t.Error("a search with a sort by vulnerability did not take the stored counts")
	}
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", AssessInput{Host: "a1", VulnID: "CVE-3", State: AssessNotAffected, Justification: "component_not_present", Note: "n"}); err != nil {
		t.Fatal(err)
	}
	pvEqual(t, s, "assessment")
	if err := s.ReplaceSnapshot(ctx, pvHosts("a")); err != nil { // b1 moves to tenant a
		t.Fatal(err)
	}
	pvEqual(t, s, "tenant change")
}

// pvWriteLog counts the writes to package_vuln (the table itself has no timestamps).
func pvWriteLog(t *testing.T, s *Store) func() int {
	t.Helper()
	ctx := context.Background()
	for _, q := range []string{
		`CREATE TABLE pv_log (n INTEGER)`,
		`CREATE TRIGGER pv_log_i AFTER INSERT ON package_vuln BEGIN INSERT INTO pv_log VALUES (1); END`,
		`CREATE TRIGGER pv_log_u AFTER UPDATE ON package_vuln BEGIN INSERT INTO pv_log VALUES (1); END`,
		`CREATE TRIGGER pv_log_d AFTER DELETE ON package_vuln BEGIN INSERT INTO pv_log VALUES (1); END`,
	} {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	return func() int {
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pv_log`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
}

// An inventory refresh and a scan that change nothing write nothing to package_vuln and leave no name marked.
func TestPackageVulnUnchangedRefreshWritesNothing(t *testing.T) {
	t.Parallel()
	s := pvFixture(t)
	ctx := context.Background()
	writes := pvWriteLog(t, s)
	for i := 0; i < 3; i++ {
		if err := s.ReplaceSnapshot(ctx, pvHosts("b")); err != nil {
			t.Fatal(err)
		}
		if err := s.SaveScan(ctx, "a1", "hash", "db1", []Finding{pvFinding("os", "libssl3", "CVE-1", "HIGH"), pvFinding("os", "libssl3", "CVE-2", "LOW"),
			pvFinding("os", "curl", "CVE-3", "CRITICAL"), pvFinding("pypi", "requests", "CVE-4", "MEDIUM")}); err != nil {
			t.Fatal(err)
		}
	}
	if n := writes(); n != 0 {
		t.Errorf("unchanged refreshes wrote %d rows to package_vuln", n)
	}
	var dirty int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM package_vuln_dirty`).Scan(&dirty); err != nil || dirty != 0 {
		t.Errorf("marked names left: %d %v", dirty, err)
	}
	// one changed finding writes the one row of its package, and no other
	if err := s.SaveScan(ctx, "a1", "hash2", "db1", []Finding{pvFinding("os", "libssl3", "CVE-1", "HIGH"), pvFinding("os", "libssl3", "CVE-2", "LOW"),
		pvFinding("os", "curl", "CVE-3", "CRITICAL"), pvFinding("os", "curl", "CVE-8", "CRITICAL"), pvFinding("pypi", "requests", "CVE-4", "MEDIUM")}); err != nil {
		t.Fatal(err)
	}
	if n := writes(); n != 2 {
		t.Errorf("one new CVE of curl wrote %d rows (want 2: the every-host row and the row of tenant a)", n)
	}
}

// After random scans, assessments, expiries and tenant moves, the stored counts equal a full count.
func TestPackageVulnStaysEqualToFullCountAfterRandomChanges(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	clock := time.Date(2026, 6, 1, 8, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return clock })
	hosts := func(tb string) []HostSnapshot {
		hs := pvHosts(tb)
		for i := range hs {
			hs[i].PackagesAt = clock
		}
		return hs
	}
	if err := s.ReplaceSnapshot(ctx, hosts("b")); err != nil {
		t.Fatal(err)
	}
	r := rand.New(rand.NewSource(7))
	names := []string{"libssl3", "curl", "zlib", "bonly"}
	sevs := []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}
	hn := []string{"a1", "a2", "b1"}
	for step := 0; step < 120; step++ {
		var what string
		switch op := r.Intn(10); {
		case op < 5:
			h := hn[r.Intn(len(hn))]
			var fs []Finding
			for i := r.Intn(6); i > 0; i-- {
				eco := "os"
				if r.Intn(5) == 0 {
					eco = "pypi"
				}
				fs = append(fs, pvFinding(eco, names[r.Intn(len(names))], fmt.Sprintf("CVE-%d", r.Intn(8)), sevs[r.Intn(len(sevs))]))
			}
			what = "scan " + h
			if err := s.SaveScan(ctx, h, fmt.Sprint(step), "db1", fs); err != nil {
				t.Fatal(err)
			}
		case op < 7:
			h := hn[r.Intn(len(hn))]
			what = "assess " + h
			_, _ = s.AssessScoped(ctx, AllScope, "admin@x", AssessInput{Host: h, VulnID: fmt.Sprintf("CVE-%d", r.Intn(8)), State: AssessNotAffected, Justification: "component_not_present", Note: "n", ExpiryDays: 1 + r.Intn(3)})
		case op < 8:
			clock = clock.Add(time.Duration(1+r.Intn(60)) * time.Hour)
			what = "time passes"
			if err := s.ReplaceSnapshot(ctx, hosts("b")); err != nil {
				t.Fatal(err)
			}
		default:
			what = "tenant move"
			if err := s.ReplaceSnapshot(ctx, hosts([]string{"a", "b", "c"}[r.Intn(3)])); err != nil {
				t.Fatal(err)
			}
		}
		if !s.packageVulnFresh(ctx) {
			// an expiry passed and no write followed yet: the next write counts it; the read falls back until then
			if err := s.ReplaceSnapshot(ctx, hosts("b")); err != nil {
				t.Fatal(err)
			}
		}
		if n, err := s.CheckPackageVuln(ctx, false); err != nil || n != 0 {
			var st, until, at string
			_ = s.db.QueryRow(`SELECT (SELECT v FROM summary_state WHERE k='pv'),(SELECT v FROM summary_state WHERE k='pv_until'),(SELECT v FROM summary_state WHERE k='pv_at')`).Scan(&st, &until, &at)
			t.Fatalf("step %d (%s): %d rows differ from the full count (%v) now=%s until=%s at=%s", step, what, n, err, s.nowStr(), until, at)
		}
	}
}

// CheckPackageVuln finds a damaged table and repairs it.
func TestCheckPackageVulnRepairs(t *testing.T) {
	t.Parallel()
	s := pvFixture(t)
	ctx := context.Background()
	if _, err := s.db.ExecContext(ctx, `UPDATE package_vuln SET n=n+5 WHERE name='curl'`); err != nil {
		t.Fatal(err)
	}
	if n, err := s.CheckPackageVuln(ctx, true); err != nil || n == 0 {
		t.Fatalf("damage not found: %d %v", n, err)
	}
	if n, err := s.CheckPackageVuln(ctx, false); err != nil || n != 0 {
		t.Fatalf("not repaired: %d %v", n, err)
	}
}
