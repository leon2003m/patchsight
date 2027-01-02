package store

import (
	"context"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"
)

// TestPerfListsPaged times the list reads of the history pages, /sources and the host history on a database
// built by `pw-scalegen -history` (PW_PERF_SCALE_DB, a private copy), for every sort key in both directions.
// It prints the median of 3 runs in ms. It picks the package with most lives and the CVE with most lives.
func TestPerfListsPaged(t *testing.T) {
	p := os.Getenv("PW_PERF_SCALE_DB")
	if p == "" {
		t.Skip("set PW_PERF_SCALE_DB to a private copy of a database built by pw-scalegen -history")
	}
	w, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	st, err := OpenReadPool(w, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	var pkg, vuln, host string
	var lives int
	_ = w.db.QueryRowContext(ctx, `SELECT pkg, COUNT(*) FROM finding_life GROUP BY pkg ORDER BY 2 DESC LIMIT 1`).Scan(&pkg, &lives)
	_ = w.db.QueryRowContext(ctx, `SELECT vuln_id FROM finding_life GROUP BY vuln_id ORDER BY COUNT(*) DESC LIMIT 1`).Scan(&vuln)
	_ = w.db.QueryRowContext(ctx, `SELECT h.name FROM finding_life l JOIN hist_hosts h ON h.id=l.host_id GROUP BY h.name ORDER BY COUNT(*) DESC LIMIT 1`).Scan(&host)
	var total int
	_ = w.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM finding_life`).Scan(&total)
	t.Logf("finding_life %d rows; package %q has %d lives; CVE %q; host %q", total, pkg, lives, vuln, host)
	now := time.Now()
	run := func(name string, f func() (int, error)) {
		var ds []time.Duration
		n := 0
		for i := 0; i < 3; i++ {
			t0 := time.Now()
			var err error
			if n, err = f(); err != nil {
				t.Errorf("%s: %v", name, err)
				return
			}
			ds = append(ds, time.Since(t0))
		}
		slices.Sort(ds)
		t.Logf("%-52s rows=%-7d median=%s", name, n, ds[1].Round(100*time.Microsecond))
	}
	t0 := time.Now()
	if err := w.EnsureHistOpen(ctx, AllScope, now.Unix()); err != nil {
		t.Fatal(err)
	}
	t.Logf("EnsureHistOpen (build of the cached list, latest state): %s", time.Since(t0).Round(time.Millisecond))
	for _, desc := range []bool{false, true} {
		for k := range HistOpenCVESorts {
			run(fmt.Sprintf("open CVEs, cached, sort=%s desc=%v", k, desc), func() (int, error) {
				st.memo = nil
				_, n, err := st.historyOpenCVEsOnDay(ctx, AllScope, now.Unix(), k, desc, 25, 0)
				return n, err
			})
		}
	}
	for _, desc := range []bool{false, true} {
		for k := range HistLifeSorts {
			run(fmt.Sprintf("package lives sort=%s desc=%v", k, desc), func() (int, error) {
				_, n, err := st.HistoryPackageLives(ctx, AllScope, pkg, "", now.Unix(), k, desc, 25, 0)
				return n, err
			})
		}
		for k := range HistCVEHostLifeSorts {
			run(fmt.Sprintf("CVE host lives sort=%s desc=%v", k, desc), func() (int, error) {
				_, n, err := st.HistoryCVEHostLives(ctx, AllScope, vuln, k, desc, 25, 0)
				return n, err
			})
		}
		for k := range HistOpenCVESorts {
			for _, ago := range []int{0, 30, 150} {
				end := now.AddDate(0, 0, -ago).Unix()
				run(fmt.Sprintf("open CVEs on a day sort=%s desc=%v ago=%dd", k, desc, ago), func() (int, error) {
					st.memo = nil
					_, n, err := st.historyOpenCVEsOnDay(ctx, AllScope, end, k, desc, 25, 0)
					return n, err
				})
			}
		}
		for _, k := range []string{HistSortPkg, HistSortHosts, HistSortChanges} {
			week := HistWeekStart(now.AddDate(0, 0, -7).Unix())
			run(fmt.Sprintf("week packages sort=%s desc=%v", k, desc), func() (int, error) {
				r, err := st.HistoryWeekPackages(ctx, AllScope, week, HistList{Sort: k, Desc: desc, Limit: 25})
				return r.Total, err
			})
		}
		for _, k := range []string{HistSortWhen, HistSortPkg, HistSortKind, HistSortChange, HistSortWindow, HistSortFixed, HistSortRun, HistSortNotes} {
			run(fmt.Sprintf("host package changes sort=%s desc=%v", k, desc), func() (int, error) {
				r, err := st.HistoryPkgChanges(ctx, AllScope, host, now.AddDate(-1, 0, 0), now, HistList{Sort: k, Desc: desc, Limit: 25})
				return r.Total, err
			})
		}
		for _, k := range []string{HistSortCVE, HistSortPkg, HistSortInst, HistSortWhen, HistSortFixedIn, HistSortOutcome} {
			run(fmt.Sprintf("host findings sort=%s desc=%v", k, desc), func() (int, error) {
				r, err := st.HistoryFindings(ctx, AllScope, host, now.AddDate(-1, 0, 0), now, HistList{Sort: k, Desc: desc, Limit: 25})
				return r.Total, err
			})
		}
		for _, k := range []string{HistSortWhen, HistSortEvent, HistSortBy, HistSortSubject, HistSortDetail} {
			run(fmt.Sprintf("host events sort=%s desc=%v", k, desc), func() (int, error) {
				r, err := st.HistoryEvents(ctx, AllScope, host, now.AddDate(-1, 0, 0), now, HistList{Sort: k, Desc: desc, Limit: 25})
				return r.Total, err
			})
		}
		for _, k := range []string{"", "hosts", "packages"} {
			run(fmt.Sprintf("sources sort=%q desc=%v", k, desc), func() (int, error) {
				r, err := st.SourcesScoped(ctx, AllScope, SourceFilter{Sort: k, Desc: desc, Limit: 25})
				return r.Total, err
			})
		}
	}
}
