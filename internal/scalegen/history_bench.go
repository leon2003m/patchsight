package scalegen

import (
	"context"
	"fmt"
	"math/rand"
	"sort"
	"time"

	"patchsight/internal/store"
)

// HistBench is the timing of one history read.
type HistBench struct {
	Name          string
	Runs          int
	P50, P95, Max time.Duration
	// Rows is the size of the last answer (hosts plus containers listed).
	Rows int
}

// BenchHistory times the date-D reads (store.HistoryAsOf) on a seeded database:
// the most widespread CVE over the fleet and the biggest host, in both modes,
// each run at a different random date inside the recorded range, as the All
// scope and as one tenant scope.
func BenchHistory(ctx context.Context, st *store.Store, runs int, logf func(string, ...any)) ([]HistBench, error) {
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
	var out []HistBench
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
		b := HistBench{Name: name, Runs: len(ds), P50: ds[len(ds)/2], P95: ds[min(len(ds)-1, (len(ds)*95+99)/100-1)], Max: ds[len(ds)-1], Rows: rows}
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
			{"widest host CVE, fleet, one tenant", tg.Vuln, "", store.TenantScope(Tenants[0])},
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

// estimateMB is the size estimate of docs/HISTORY-DESIGN.md section 1 for a table
// after months of history: its base size plus MB per month.
func estimateMB(table string, months int) (float64, bool) {
	m := float64(months)
	switch table {
	case "finding_life":
		return 130 + 15*m, true
	case "image_life":
		return 130 + 65*m, true
	case "pkg_changes":
		return 17 * m, true
	case "daily_host_counts":
		return 6 * min(m, 13), true // daily for 13 months, then Mondays only
	}
	return 0, false
}

// ReportHistory runs VerifyHistory and logs the size of every history table
// against the estimate of design section 1. It returns an error when
// VerifyHistory reports a violation.
func ReportHistory(ctx context.Context, st *store.Store, months int, logf func(string, ...any)) error {
	sizes, err := st.HistoryTableSizes(ctx)
	if err != nil {
		return err
	}
	var total, small int64
	logf("history tables after %d months (rows, MB with indexes, design estimate):", months)
	for _, s := range sizes {
		mb := float64(s.Bytes) / (1 << 20)
		est := "-"
		if e, ok := estimateMB(s.Name, months); ok {
			est = fmt.Sprintf("%.0f", e)
		}
		logf("  %-22s %12d rows %9.1f MB   est %s", s.Name, s.Rows, mb, est)
		total += s.Bytes
		switch s.Name {
		case "container_deploy", "host_events", "daily_host_activity", "daily_counts", "image_transitions":
			small += s.Bytes
		}
	}
	logf("  history total %.1f MB; small tables (deploys, events, activity, daily_counts, transitions) %.1f MB, estimate %d MB",
		float64(total)/(1<<20), float64(small)/(1<<20), 2*months)
	t := time.Now()
	bad, err := st.VerifyHistory(ctx)
	if err != nil {
		return err
	}
	logf("VerifyHistory: %d violations in %v", len(bad), time.Since(t).Round(time.Millisecond))
	for _, b := range bad {
		logf("  VIOLATION %s", b)
	}
	if len(bad) > 0 {
		return fmt.Errorf("VerifyHistory: %d violations", len(bad))
	}
	return nil
}
