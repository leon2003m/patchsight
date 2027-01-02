package store

import (
	"fmt"
	"testing"
	"time"
)

func epKernelFindings(host string, pkgs []string, cves int) []Finding {
	var fs []Finding
	for _, p := range pkgs {
		for c := 0; c < cves; c++ {
			fs = append(fs, lf(host, fmt.Sprintf("CVE-2026-%04d", c), p, "6.1.0"))
		}
	}
	return fs
}

// TestActivityCountsCVEsNotRows: one kernel update closes every kernel CVE once per
// binary package (6 packages x 100 CVEs = 600 finding rows); opened and fixed count
// the 100 CVEs of the host.
func TestActivityCountsCVEsNotRows(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "h1")
	pkgs := []string{"linux-image", "linux-headers", "linux-modules", "linux-tools", "linux-libc-dev", "linux-kbuild"}
	e.scan("h1", true, nil, epKernelFindings("h1", pkgs, 100)...)
	if n := e.count(`SELECT COUNT(*) FROM finding_life`); n != 600 {
		t.Fatalf("lives %d", n)
	}
	if n := e.count(`SELECT COALESCE(SUM(opened),0) FROM daily_host_activity`); n != 100 {
		t.Errorf("opened %d, want 100", n)
	}
	e.advance(time.Hour)
	var chg []int64
	for _, p := range pkgs {
		chg = append(chg, e.addChange("h1", p, "src-"+p, "6.1.0", "6.1.1", e.clock.Add(-10*time.Minute)))
	}
	e.scan("h1", true, nil)
	if n := e.count(`SELECT COUNT(*) FROM finding_life WHERE reason=1`); n != 600 {
		t.Fatalf("fixed lives %d", n)
	}
	if n := e.count(`SELECT COALESCE(SUM(fixed),0) FROM daily_host_activity`); n != 100 {
		t.Errorf("fixed %d, want 100", n)
	}
	if n := e.count(`SELECT COALESCE(SUM(fixed),0) FROM weekly_host_activity`); n != 100 {
		t.Errorf("weekly fixed %d, want 100", n)
	}
	for _, id := range chg { // per package change: 100 CVEs
		if n := e.count(`SELECT fixed_count FROM pkg_changes WHERE id=?`, id); n != 100 {
			t.Errorf("fixed_count %d, want 100", n)
		}
	}
	e.lifeCheck("kernel", true)
}

// TestActivityPartialFixCountsOnLastClose: a CVE in two packages is fixed only when
// the last open row closes as fixed.
func TestActivityPartialFixCountsOnLastClose(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "h1")
	a, b := "linux-image", "linux-headers"
	e.scan("h1", true, nil, epKernelFindings("h1", []string{a, b}, 10)...)
	e.advance(time.Hour)
	e.addChange("h1", a, "src-"+a, "6.1.0", "6.1.1", e.clock.Add(-10*time.Minute))
	e.scan("h1", true, nil, epKernelFindings("h1", []string{b}, 10)...) // package a fixed, b still open
	if n := e.count(`SELECT COALESCE(SUM(fixed),0) FROM daily_host_activity`); n != 0 {
		t.Errorf("fixed %d after the first package, want 0", n)
	}
	e.lifeCheck("partial", true)
	e.advance(time.Hour)
	e.addChange("h1", b, "src-"+b, "6.1.0", "6.1.1", e.clock.Add(-10*time.Minute))
	e.scan("h1", true, nil)
	if n := e.count(`SELECT COALESCE(SUM(fixed),0) FROM daily_host_activity`); n != 10 {
		t.Errorf("fixed %d after the last package, want 10", n)
	}
	if n := e.count(`SELECT COALESCE(SUM(opened),0) FROM daily_host_activity`); n != 10 {
		t.Errorf("opened %d, want 10", n)
	}
	// a new package of an already open CVE is not opened again
	e.advance(time.Hour)
	e.scan("h1", true, nil, epKernelFindings("h1", []string{a}, 10)...)
	e.advance(time.Hour)
	e.scan("h1", true, nil, epKernelFindings("h1", []string{a, b}, 10)...)
	if n := e.count(`SELECT COALESCE(SUM(opened),0) FROM daily_host_activity`); n != 20 {
		t.Errorf("opened %d after reopening, want 20 (10 more, not 20 more)", n)
	}
	e.lifeCheck("reopen", true)
}

// TestActivityMigrationRecomputesInflatedCounters: the migration rewrites the
// stored counters from finding_life and is idempotent.
func TestActivityMigrationRecomputesInflatedCounters(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "h1")
	pkgs := []string{"linux-image", "linux-headers", "linux-modules"}
	e.scan("h1", true, nil, epKernelFindings("h1", pkgs, 50)...)
	e.advance(time.Hour)
	for _, p := range pkgs {
		e.addChange("h1", p, "src-"+p, "6.1.0", "6.1.1", e.clock.Add(-10*time.Minute))
	}
	e.scan("h1", true, nil)
	// the counters as the old code wrote them: one per row
	if _, err := e.s.db.Exec(`UPDATE daily_host_activity SET opened = 150, fixed = 150, pkg_changed = pkg_changed + 0`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.db.Exec(`UPDATE pkg_changes SET fixed_count = 50`); err != nil {
		t.Fatal(err)
	}
	body, err := migrationsFS.ReadFile("migrations/0066_history_activity_per_cve.sql")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // twice: idempotent
		if _, err := e.s.db.Exec(string(body)); err != nil {
			t.Fatal(err)
		}
		if o, f := e.count(`SELECT COALESCE(SUM(opened),0) FROM weekly_host_activity`), e.count(`SELECT COALESCE(SUM(fixed),0) FROM weekly_host_activity`); o != 50 || f != 50 {
			t.Fatalf("run %d: weekly opened/fixed %d/%d, want 50/50", i, o, f)
		}
		if n := e.count(`SELECT COUNT(*) FROM pkg_changes WHERE fixed_count = 50`); n != 3 {
			t.Fatalf("run %d: fixed_count rows %d", i, n)
		}
		if n := e.count(`SELECT COALESCE(SUM(pkg_changed),0) FROM daily_host_activity`); n != 3 {
			t.Fatalf("run %d: pkg_changed %d", i, n)
		}
	}
	e.lifeCheck("migrated", true)
}
