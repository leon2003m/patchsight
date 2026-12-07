//go:build scalebench

package web

import (
	"context"
	"fmt"
	"math/rand"
	"sort"
	"time"

	"patchsight/internal/scalegen"
	"patchsight/internal/store"
)

// histBench is the timing of one history read.
type histBench struct {
	Name          string
	Runs          int
	P50, P95, Max time.Duration
	// Rows is the size of the last answer (hosts plus containers listed).
	Rows int
}

// benchHistory times the date-D reads (store.HistoryAsOf) on a seeded database:
// the most widespread CVE over the fleet and the biggest host, in both modes,
// each run at a different random date inside the recorded range, as the All
// scope and as one tenant scope.
func benchHistory(ctx context.Context, st *store.Store, runs int, logf func(string, ...any)) ([]histBench, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	tg, err := st.HistoryBenchTargets(ctx)
	if err != nil {
		return nil, err
	}
	if tg.Vuln == "" || tg.Since == 0 {
		return nil, fmt.Errorf("no history in this database")
	}
	now := time.Now().Unix()
	r := rand.New(rand.NewSource(5)) // #nosec G404 -- fixture
	date := func() time.Time { return time.Unix(tg.Since+86400+r.Int63n(now-tg.Since-86400), 0) }
	var out []histBench
	run := func(name string, sc store.Scope, q store.HistAsOfQuery) error {
		var ds []time.Duration
		rows := 0
		for i := 0; i < runs+1; i++ {
			q.At = date()
			t := time.Now()
			a, err := st.HistoryAsOf(ctx, sc, q)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			if i == 0 {
				continue // warm-up
			}
			ds = append(ds, time.Since(t))
			rows = len(a.Hosts) + len(a.Containers)
		}
		sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
		b := histBench{Name: name, Runs: len(ds), P50: ds[len(ds)/2], P95: ds[min(len(ds)-1, (len(ds)*95+99)/100-1)], Max: ds[len(ds)-1], Rows: rows}
		out = append(out, b)
		logf("history read %-52s p50 %7.1f ms  p95 %7.1f ms  max %7.1f ms  rows %d", name,
			float64(b.P50.Microseconds())/1000, float64(b.P95.Microseconds())/1000, float64(b.Max.Microseconds())/1000, b.Rows)
		return nil
	}
	for _, mode := range []store.HistMode{store.HistKnown, store.HistExposed} {
		for _, c := range []struct {
			name, vuln, host string
			sc               store.Scope
		}{
			{"widest host CVE, fleet, All", tg.Vuln, "", store.AllScope},
			{"widest host CVE, fleet, one tenant", tg.Vuln, "", store.TenantScope(scalegen.Tenants[0])},
			{"widest image CVE, fleet, All", tg.ImageVuln, "", store.AllScope},
			{"biggest host x widest CVE", tg.Vuln, tg.Host, store.AllScope},
			{"biggest host x widest image CVE", tg.ImageVuln, tg.Host, store.AllScope},
		} {
			if err := run(fmt.Sprintf("%s [%s]", c.name, mode), c.sc, store.HistAsOfQuery{Vuln: c.vuln, Mode: mode, Host: c.host}); err != nil {
				return out, err
			}
		}
	}
	return out, nil
}
