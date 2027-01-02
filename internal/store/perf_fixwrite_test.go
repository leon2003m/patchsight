package store

import (
	"context"
	"database/sql"
	"os"
	"slices"
	"testing"
	"time"
)

// TestPerfFunnelPickWrite times the upkeep of the picked versions of funnel_units (PW_PERF_SCALE_DB, a private copy): the rewrite of the
// units of one host (what a scan of the host does) and of all units (a feed change), with and without the picks, and the sweep for hosts
// with another OS that a snapshot runs. Every run is rolled back. The runs alternate between the two modes.
func TestPerfFunnelPickWrite(t *testing.T) {
	p := os.Getenv("PW_PERF_SCALE_DB")
	if p == "" {
		t.Skip("set PW_PERF_SCALE_DB to a private copy of a database built by pw-scalegen")
	}
	st, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	hosts, err := queryAll(ctx, st.db, `SELECT host FROM funnel_units GROUP BY host ORDER BY COUNT(*) DESC LIMIT 40`, func(r *sql.Rows, h *string) error { return r.Scan(h) })
	if err != nil || len(hosts) == 0 {
		t.Fatalf("hosts: %v", err)
	}
	run := func(fn func(tx *sql.Tx) error) time.Duration {
		tx, err := st.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		t0 := time.Now()
		if err := fn(tx); err != nil {
			t.Fatal(err)
		}
		return time.Since(t0)
	}
	med := func(d []time.Duration) time.Duration { slices.Sort(d); return d[len(d)/2] }
	var on, off []time.Duration
	for i := 0; i < 80; i++ {
		h := hosts[i%len(hosts)]
		funnelPicksOff = i%2 == 1
		d := run(func(tx *sql.Tx) error { return st.refreshFunnelUnits(ctx, tx, `host=?`, h) })
		funnelPicksOff = false
		if i%2 == 1 {
			off = append(off, d)
		} else {
			on = append(on, d)
		}
	}
	t.Logf("PERF write one host (the 40 hosts with most units): with picks median %d us, without %d us, overhead %.1f%%", med(on).Microseconds(), med(off).Microseconds(), 100*float64(med(on)-med(off))/float64(med(off)))
	for i := 0; i < 2; i++ {
		funnelPicksOff = true
		d0 := run(func(tx *sql.Tx) error { return st.rebuildFunnelUnitsAt(ctx, tx, st.thirdEPSSFloor()) })
		funnelPicksOff = false
		d1 := run(func(tx *sql.Tx) error { return st.rebuildFunnelUnitsAt(ctx, tx, st.thirdEPSSFloor()) })
		t.Logf("PERF write all units: with picks %d ms, without %d ms, overhead %.1f%%", d1.Milliseconds(), d0.Milliseconds(), 100*float64(d1-d0)/float64(d0))
	}
	d := run(func(tx *sql.Tx) error { return st.refreshFunnelPickOrders(ctx, tx) })
	t.Logf("PERF sweep for hosts with another OS (no host differs): %d ms", d.Milliseconds())
}
