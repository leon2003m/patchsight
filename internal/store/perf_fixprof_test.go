package store

import (
	"context"
	"os"
	"runtime/pprof"
	"testing"
	"time"
)

// TestPerfFixProfile writes a CPU profile (PW_PERF_PROF) of 20 /fix requests: a helper to find where the time of the page goes.
func TestPerfFixProfile(t *testing.T) {
	p, prof := os.Getenv("PW_PERF_SCALE_DB"), os.Getenv("PW_PERF_PROF")
	if p == "" || prof == "" {
		t.Skip("set PW_PERF_SCALE_DB and PW_PERF_PROF")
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
	st, err := OpenReadPool(w, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.SetClock(w.now)
	f, _ := os.Create(prof)
	_ = pprof.StartCPUProfile(f)
	defer pprof.StopCPUProfile()
	for i := 0; i < 20; i++ {
		f := CombinedFilter{Park: true}
		f.scope = AllScope
		f.setPark(st)
		if _, err := st.funnelWith(context.Background(), AllScope, f, nil, false, false, FunnelPages{Updates: FunnelPage{Sort: "installed", Limit: 25}, Images: FunnelPage{Sort: "image", Limit: 25}}); err != nil {
			t.Fatal(err)
		}
	}
}
