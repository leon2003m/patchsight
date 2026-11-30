package store

import (
	"context"
	"database/sql"
	"os"
	"testing"
	"time"
)

// TestPerfFeedWrite times a KEV and an EPSS feed write on a generated fleet (PW_PERF_SCALE_DB;
// the file is changed): the feeds as they are, then with some CVEs entering and leaving the act
// set, and for comparison the full rebuild of the units that every feed write did before.
func TestPerfFeedWrite(t *testing.T) {
	p := os.Getenv("PW_PERF_SCALE_DB")
	if p == "" {
		t.Skip("set PW_PERF_SCALE_DB to a database built by pw-scalegen")
	}
	st, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	kev, err := queryAll(ctx, st.db, `SELECT cve, date_added, ransomware, vendor_project, product FROM kev ORDER BY cve`,
		func(r *sql.Rows, k *KEVRow) error {
			var rw int
			err := r.Scan(&k.CVE, &k.DateAdded, &rw, &k.Vendor, &k.Product)
			k.Ransomware = rw == 1
			return err
		})
	if err != nil {
		t.Fatal(err)
	}
	epss, err := queryAll(ctx, st.db, `SELECT cve, score, percentile FROM epss ORDER BY cve`,
		func(r *sql.Rows, e *EPSSRow) error { return r.Scan(&e.CVE, &e.Score, &e.Percentile) })
	if err != nil {
		t.Fatal(err)
	}
	timed := func(name string, f func() error) {
		b := funnelRebuilds.Load()
		t0 := time.Now()
		if err := f(); err != nil {
			t.Fatal(err)
		}
		t.Logf("%-46s %8s  full rebuilds %d", name, time.Since(t0).Round(time.Millisecond), funnelRebuilds.Load()-b)
	}
	day := 0
	next := func() string { day++; return "2030-01-" + string(rune('0'+day/10)) + string(rune('0'+day%10)) }
	timed("KEV write, unchanged", func() error { return st.ReplaceKEV(ctx, kev, next()) })
	timed("EPSS write, unchanged", func() error { return st.ReplaceEPSS(ctx, epss, next()) })
	moved := append([]EPSSRow(nil), epss...)
	for i := 0; i < 60 && i < len(moved); i++ { // 60 CVEs cross the floor
		if moved[i].Score >= st.thirdEPSSFloor() {
			moved[i].Score = 0.001
		} else {
			moved[i].Score = 0.9
		}
	}
	timed("EPSS write, 60 CVEs cross the floor", func() error { return st.ReplaceEPSS(ctx, moved, next()) })
	timed("EPSS write, back", func() error { return st.ReplaceEPSS(ctx, epss, next()) })
	timed("full rebuild of the units (before: every write)", func() error {
		tx, err := st.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if err := st.rebuildFunnelUnits(ctx, tx); err != nil {
			return err
		}
		return tx.Commit()
	})
}

// TestPerfStartup times the start-up of the program on a generated fleet
// (PW_PERF_SCALE_DB=<file built by pw-scalegen>; the file is changed: migrations apply).
// It runs the steps of cmd/patchsight in order and prints the time of each, once as the
// first start after an upgrade and once as a normal restart. PW_PERF_RESTARTS sets the
// number of restarts (default 1).
func TestPerfStartup(t *testing.T) {
	p := os.Getenv("PW_PERF_SCALE_DB")
	if p == "" {
		t.Skip("set PW_PERF_SCALE_DB to a database built by pw-scalegen")
	}
	runs := 2
	if os.Getenv("PW_PERF_RESTARTS") != "" {
		runs = 1 + int(envMB("PW_PERF_RESTARTS"))
	}
	// PW_PERF_PREP puts the database in the state of an older version first:
	// "0081" (funnel_units built, migration 0090 not applied) or "0080" (units stale too).
	if prep := os.Getenv("PW_PERF_PREP"); prep != "" {
		db, err := sql.Open("sqlite", "file:"+p)
		if err != nil {
			t.Fatal(err)
		}
		q := []string{`DROP TABLE IF EXISTS funnel_act`, `DELETE FROM schema_migrations WHERE name='0090_funnel_act.sql'`}
		if prep == "0080" {
			q = append(q, `UPDATE summary_state SET v='stale' WHERE k='funnel'`, `DELETE FROM funnel_units`)
		}
		for _, x := range q {
			if _, err := db.Exec(x); err != nil {
				t.Fatal(err)
			}
		}
		_ = db.Close()
	}
	for i := 0; i < runs; i++ {
		ctx := context.Background()
		t0 := time.Now()
		StartupTrace = func(step string, d time.Duration) { t.Logf("start %d: Open/%s %s", i, step, d.Round(time.Millisecond)) }
		before := funnelRebuilds.Load()
		step := func(name string, f func()) {
			a := time.Now()
			f()
			t.Logf("start %d: %s %s", i, name, time.Since(a).Round(time.Millisecond))
		}
		var st *Store
		step("Open", func() {
			var err error
			if st, err = OpenLazy(p); err != nil {
				t.Fatal(err)
			}
		})
		StartupTrace = nil
		step("Verify (audit chain)", func() { _ = st.Verify(ctx) })
		step("SetVEX", func() { st.SetVEX(true, 0) })
		st.SetParkDays(30)
		st.SetThirdPartyRepos(false)
		st.SetHistory(HistoryOptions{Enabled: true})
		var rp *Store
		step("OpenReadPool", func() {
			var err error
			if rp, err = OpenReadPool(st, 8); err != nil {
				t.Fatal(err)
			}
		})
		step("RefreshRollups", func() {
			if err := st.RefreshRollups(ctx); err != nil {
				t.Fatal(err)
			}
		})
		step("SnapshotDaily", func() { _, _ = st.SnapshotDaily(ctx) })
		t.Logf("start %d: total until serving %s", i, time.Since(t0).Round(time.Millisecond))
		step("FinishStartup (background)", func() { _ = st.FinishStartup(ctx) })
		t.Logf("start %d: funnel rebuilds %d", i, funnelRebuilds.Load()-before)
		_ = rp.Close()
		_ = st.Close()
	}
}
