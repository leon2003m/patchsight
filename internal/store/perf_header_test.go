package store

import (
	"context"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"
)

// TestPerfVulnsHeader times the default /vulns page and the default /fix page (PW_PERF_SCALE_DB, a private copy) for
// all hosts, one tenant and two tenants. PW_PERF_TENANTS=1 gives the hosts three tenants (only when the copy has none; the bench copy has tenant-a to tenant-d).
func TestPerfVulnsHeader(t *testing.T) {
	p := os.Getenv("PW_PERF_SCALE_DB")
	if p == "" {
		t.Skip("set PW_PERF_SCALE_DB to a database built by pw-scalegen")
	}
	w, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	w.SetParkDays(30)
	var last string
	_ = w.db.QueryRow(`SELECT COALESCE(MAX(updated_at),'') FROM hosts`).Scan(&last)
	if ts, err := time.Parse(time.RFC3339, last); err == nil {
		w.SetClock(func() time.Time { return ts.Add(time.Minute) })
	}
	ctx := context.Background()
	if os.Getenv("PW_PERF_TENANTS") != "" {
		var n int
		_ = w.db.QueryRow(`SELECT COUNT(DISTINCT tenant_id) FROM hosts WHERE tenant_id<>''`).Scan(&n)
		if n == 0 {
			if _, err := w.db.Exec(`UPDATE hosts SET tenant_id=CASE WHEN rowid%3=0 THEN 'b' WHEN rowid%3=1 THEN 'a' ELSE 'c' END`); err != nil {
				t.Fatal(err)
			}
			tx, err := w.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := w.rebuildVulnSummary(ctx, tx); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
		}
	}
	st, err := OpenReadPool(w, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.SetClock(w.now)
	scopes := []struct {
		n  string
		sc Scope
	}{{"all", AllScope}, {"tenant a", TenantScope("tenant-a")}, {"tenants a+b", TenantScope("tenant-a", "tenant-b")}}
	pages := []struct {
		n  string
		sp CVESpec
	}{
		{"vulns", CVESpec{Limit: 25}},
		{"fix", CVESpec{Limit: 1, HeaderOnly: true, Funnel: FunnelPages{Updates: FunnelPage{Limit: 25}, Images: FunnelPage{Limit: 25, NoList: true}}}},
	}
	for _, mode := range []string{"before", "after"} {
		if m := os.Getenv("PW_PERF_MODE"); m != "" && m != mode {
			continue
		}
		useHeaderStore = mode == "after"
		for _, sc := range scopes {
			if only := os.Getenv("PW_PERF_ONLY"); only != "" && only != sc.n {
				continue
			}
			if mode == "after" {
				t0 := time.Now()
				if err := st.BuildHeader(ctx, sc.sc); err != nil {
					t.Fatal(err)
				}
				t.Logf("PERF build %-12s %d ms fresh=%v", sc.n, time.Since(t0).Milliseconds(), st.HeaderStoreFresh(ctx, sc.sc))
			}
			for _, pg := range pages {
				var ds []time.Duration
				var gl CVEGroupList
				for i := 0; i < perfRuns(); i++ {
					t0 := time.Now()
					if gl, err = st.ListCVEPage(ctx, sc.sc, CombinedFilter{Park: true}, pg.sp); err != nil {
						t.Fatal(err)
					}
					ds = append(ds, time.Since(t0))
				}
				first := ds[0]
				slices.Sort(ds)
				t.Logf("PERF %-6s %-12s %-6s cves=%d hosts=%d updates=%d first=%d median=%d ms", mode, sc.n, pg.n, gl.CVEs, gl.ActNow.Hosts, gl.Funnel.UpdateCount, first.Milliseconds(), ds[4].Milliseconds())
			}
		}
	}
	useHeaderStore = true
}

// perfRuns is the number of runs of each case (PW_PERF_RUNS, default 9).
func perfRuns() int {
	if n, err := strconv.Atoi(os.Getenv("PW_PERF_RUNS")); err == nil && n > 0 {
		return n
	}
	return 9
}
