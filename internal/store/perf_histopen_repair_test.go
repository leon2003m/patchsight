package store

import (
	"context"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"
)

// TestPerfHistOpenRepair times the upkeep of the stored list "open CVEs on a day" (docs/SCALE.md section 40) on
// synthetic lives (PW_PERF_SYNTH=<number of lives>, for example 1200000): the full build of an entry, then
// the repair after a change of 1, 10 and 100 lives, for the fleet and for one tenant.
func TestPerfHistOpenRepair(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("PW_PERF_SYNTH"))
	if n <= 0 {
		t.Skip("set PW_PERF_SYNTH to a number of lives")
	}
	s := open(t)
	base := time.Now().Unix()
	seedHistLives(t, s, 500, n, 38000, 70000, base, 1)
	ctx := context.Background()
	ms := func(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
	for _, sc := range []struct {
		name string
		sc   Scope
	}{{"fleet", AllScope}, {"tenant", TenantScope("t1")}} {
		t0 := time.Now()
		if err := s.EnsureHistOpen(ctx, sc.sc, histOpenLatest); err != nil {
			t.Fatal(err)
		}
		t.Logf("%s: full build %.0f ms", sc.name, ms(time.Since(t0)))
		for _, k := range []int{1, 10, 100} {
			var ds []time.Duration
			for run := 0; run < 5; run++ {
				if _, err := s.db.Exec(`UPDATE finding_life SET sevrank=(sevrank+1)%5 WHERE id IN (SELECT id FROM finding_life WHERE closed_at IS NULL ORDER BY random() LIMIT ?)`, k); err != nil {
					t.Fatal(err)
				}
				t0 := time.Now()
				if err := s.EnsureHistOpen(ctx, sc.sc, histOpenLatest); err != nil {
					t.Fatal(err)
				}
				ds = append(ds, time.Since(t0))
			}
			slices.Sort(ds)
			t.Logf("%s: repair after %d changed lives: median %.1f ms, slowest %.1f ms", sc.name, k, ms(ds[2]), ms(ds[4]))
		}
		var ds []time.Duration
		for run := 0; run < 5; run++ {
			t0 := time.Now()
			if _, _, err := s.HistoryOpenCVEsOnDay(ctx, sc.sc, time.Now().Unix(), "hosts", true, 25, run*25); err != nil {
				t.Fatal(err)
			}
			ds = append(ds, time.Since(t0))
		}
		slices.Sort(ds)
		t.Logf("%s: read of one page: median %.1f ms", sc.name, ms(ds[2]))
	}
}
