package store

import (
	"context"
	"os"
	"slices"
	"testing"
	"time"
)

// TestPerfCVEAffected times the table "Affected here" of the biggest CVE (PW_PERF_SCALE_DB, a private copy): the paged
// read and the slow path (every row read and sorted in Go), for every sort key.
func TestPerfCVEAffected(t *testing.T) {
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
	var last, id string
	_ = w.db.QueryRow(`SELECT COALESCE(MAX(updated_at),'') FROM hosts`).Scan(&last)
	if ts, err := time.Parse(time.RFC3339, last); err == nil {
		w.SetClock(func() time.Time { return ts.Add(time.Minute) })
	}
	_ = w.db.QueryRow(`SELECT vuln_id FROM cve_agg WHERE sc='*' ORDER BY n DESC LIMIT 1`).Scan(&id)
	st, err := OpenReadPool(w, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.SetClock(w.now)
	for _, mode := range []string{"slow", "paged"} {
		useAffectedFast = mode == "paged"
		for _, sk := range []string{"", AffHost, AffLocation, AffPackage, AffInstalled, AffFixed, AffStatus, AffSeen} {
			for _, off := range []int{0, 1500} {
				var ds []time.Duration
				var n int
				for i := 0; i < 5; i++ {
					t0 := time.Now()
					_, total, err := st.CVEAffectedPage(context.Background(), AllScope, id, CVEAffectedSpec{Sort: sk, Offset: off, Limit: 10})
					if err != nil {
						t.Fatal(err)
					}
					ds = append(ds, time.Since(t0))
					n = total
				}
				slices.Sort(ds)
				t.Logf("PERF %-5s %s sort=%-9s offset=%-5d total=%d median=%d ms", mode, id, sk, off, n, ds[2].Milliseconds())
			}
		}
	}
	useAffectedFast = true
}
