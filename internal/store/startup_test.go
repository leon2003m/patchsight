package store

import (
	"context"
	"database/sql"
	"testing"
)

// reopen closes s and opens the same database file again, as a restart does.
func reopen(t *testing.T, s *Store) *Store {
	t.Helper()
	path := s.path
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	n, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })
	return n
}

func verifyClean(t *testing.T, s *Store, when string) {
	t.Helper()
	bad, err := s.VerifyAggregates(context.Background())
	if err != nil || len(bad) > 0 {
		t.Fatalf("%s: VerifyAggregates: %v %v", when, bad, err)
	}
	for _, sc := range []Scope{AllScope, TenantScope("a")} {
		st, live := funnelBoth(t, s, sc, "")
		sameFunnelUnits(t, when+" "+sc.json(), st, live)
	}
}

func fixCVEs(t *testing.T, s *Store) []string {
	t.Helper()
	cs, err := queryAll(context.Background(), s.db, `SELECT DISTINCT vuln_id FROM finding_groups WHERE hasfix=1 ORDER BY 1`,
		func(r *sql.Rows, c *string) error { return r.Scan(c) })
	if err != nil || len(cs) < 3 {
		t.Fatalf("the world needs fix groups: %v %v", cs, err)
	}
	return cs
}

// A restart with the same inputs (no migration, same EPSS floor, same feeds) must not rebuild
// funnel_units; a changed input (EPSS floor, act set) must.
func TestRestartSkipsFunnelRebuild(t *testing.T) {
	// not parallel: it counts funnelRebuilds, which parallel tests also change
	s := perfWorld(t)
	ctx := context.Background()
	cves := fixCVEs(t, s)
	if err := s.ReplaceKEV(ctx, []KEVRow{{CVE: cves[0], DateAdded: "2024-01-01"}}, "2024-01-01"); err != nil {
		t.Fatal(err)
	}
	verifyClean(t, s, "after KEV")

	before := funnelRebuilds.Load()
	s = reopen(t, s)
	s.SetVEX(true, 0) // the default floor, as the stamp
	if n := funnelRebuilds.Load() - before; n != 0 {
		t.Fatalf("a restart with unchanged inputs rebuilt the funnel units %d times", n)
	}
	verifyClean(t, s, "after restart")

	// a feed write that does not change the act set rewrites no unit
	if err := s.ReplaceKEV(ctx, []KEVRow{{CVE: cves[0], DateAdded: "2024-01-01"}}, "2024-01-02"); err != nil {
		t.Fatal(err)
	}
	if n := funnelRebuilds.Load() - before; n != 0 {
		t.Fatalf("an unchanged act set rebuilt the units %d times", n)
	}

	// a changed floor rebuilds (once) and the units follow it
	if err := s.ReplaceEPSS(ctx, []EPSSRow{{CVE: cves[1], Score: 0.3}, {CVE: cves[2], Score: 0.6}}, "2024-01-02"); err != nil {
		t.Fatal(err)
	}
	verifyClean(t, s, "after EPSS")
	s = reopen(t, s)
	before = funnelRebuilds.Load()
	s.SetVEX(true, 0.5)
	if n := funnelRebuilds.Load() - before; n != 1 {
		t.Fatalf("a changed EPSS floor rebuilt the units %d times, want 1", n)
	}
	verifyClean(t, s, "after floor change")
	s = reopen(t, s)
	before = funnelRebuilds.Load()
	s.SetVEX(true, 0.5)
	if n := funnelRebuilds.Load() - before; n != 0 {
		t.Fatalf("a restart with the changed floor rebuilt the units %d times", n)
	}

	// a changed act set (a CVE enters, one leaves) rewrites the units of its hosts
	if err := s.ReplaceKEV(ctx, []KEVRow{{CVE: cves[1], DateAdded: "2024-01-03"}}, "2024-01-03"); err != nil {
		t.Fatal(err)
	}
	verifyClean(t, s, "after act set change")
	if err := s.ReplaceEPSS(ctx, []EPSSRow{{CVE: cves[2], Score: 0.2}}, "2024-01-04"); err != nil {
		t.Fatal(err)
	}
	verifyClean(t, s, "after EPSS drop")
}

// A database whose units were left stale (a migration) is built once at Open, with the floor
// that cve_agg was written with, so SetVEX with that floor does not build it again.
func TestStaleFunnelBuiltOnceAtStart(t *testing.T) {
	// not parallel: it counts funnelRebuilds, which parallel tests also change
	s := perfWorld(t)
	ctx := context.Background()
	s.SetVEX(true, 0.5)
	if _, err := s.db.ExecContext(ctx, `UPDATE summary_state SET v='stale' WHERE k='funnel'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM funnel_units`); err != nil {
		t.Fatal(err)
	}
	before := funnelRebuilds.Load()
	s = reopen(t, s)
	s.SetVEX(true, 0.5)
	if n := funnelRebuilds.Load() - before; n != 1 {
		t.Fatalf("a stale table was built %d times, want 1", n)
	}
	verifyClean(t, s, "after stale start")
}

// With OpenLazy a stale table is not built at Open: the funnel is computed from the groups (the
// same answer as the stored units) until FinishStartup has built the table.
func TestLazyStartAnswersBeforeFinish(t *testing.T) {
	// not parallel: it counts funnelRebuilds, which parallel tests also change
	s := perfWorld(t)
	ctx := context.Background()
	if _, err := s.db.ExecContext(ctx, `UPDATE summary_state SET v='stale' WHERE k='funnel'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM funnel_units`); err != nil {
		t.Fatal(err)
	}
	path := s.path
	_ = s.Close()
	before := funnelRebuilds.Load()
	l, err := OpenLazy(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	if n := funnelRebuilds.Load() - before; n != 0 {
		t.Fatalf("OpenLazy built the units (%d)", n)
	}
	if !l.funnelStale() {
		t.Fatal("OpenLazy of a stale database must wait for FinishStartup")
	}
	pool, err := OpenReadPool(l, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close() })
	want := map[string]Funnel{}
	for _, sc := range []Scope{AllScope, TenantScope("a")} {
		got, live := funnelBoth(t, pool, sc, "")
		sameFunnelUnits(t, "before finish "+sc.json(), got, live) // both are live here
		if sc.All && got.UpdateCount == 0 {
			t.Fatal("the world has no funnel unit: the test checks nothing")
		}
		want[sc.json()] = got
	}
	if err := l.FinishStartup(ctx); err != nil {
		t.Fatal(err)
	}
	if l.funnelStale() || pool.funnelStale() {
		t.Fatal("the table is built: the stored units are used again")
	}
	if n := funnelRebuilds.Load() - before; n != 1 {
		t.Fatalf("FinishStartup built the units %d times, want 1", n)
	}
	for _, sc := range []Scope{AllScope, TenantScope("a")} {
		stored, _ := funnelBoth(t, pool, sc, "")
		sameFunnelUnits(t, "after finish "+sc.json(), stored, want[sc.json()])
	}
	verifyClean(t, l, "after finish")
}
