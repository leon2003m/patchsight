package statusapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"slices"
	"testing"
	"time"

	"patchsight/internal/scalegen"
	"patchsight/internal/store"
)

// TestPerfStatusScale times GET /api/v1/status on a database that pw-scalegen built
// (PW_PERF_SCALE_DB=<file>, <file>.meta.json beside it): the first request, then PW_PERF_RUNS timed ones
// (default 5). PW_PERF_COMMIT=1 commits a scan of the biggest host before every request.
func TestPerfStatusScale(t *testing.T) {
	p := os.Getenv("PW_PERF_SCALE_DB")
	if p == "" {
		t.Skip("set PW_PERF_SCALE_DB to a database built by pw-scalegen")
	}
	var m scalegen.Meta
	b, err := os.ReadFile(p + ".meta.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	openT := time.Now()
	st, err := store.Open(p)
	t.Logf("store.Open: %s", time.Since(openT))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	st.SetParkDays(30)
	ctx := context.Background()
	if err := st.RefreshRollups(ctx); err != nil {
		t.Fatal(err)
	}
	if err := st.WarmRowCols(ctx); err != nil {
		t.Fatal(err)
	}
	h := Handler(st, Health{}, nil)
	commit := os.Getenv("PW_PERF_COMMIT") != ""
	n := 0
	scan := func() {
		if !commit || len(m.BigHostScan) == 0 {
			return
		}
		fs := slices.Clone(m.BigHostScan)
		if n++; n%2 == 1 {
			for i := 0; i < len(fs); i += 10 {
				fs[i].Severity, fs[i].FixedVersion = "LOW", ""
			}
		}
		if err := st.SaveScan(ctx, m.BigHost, "r", "db1", fs); err != nil {
			t.Fatal(err)
		}
	}
	do := func() time.Duration {
		scan()
		t0 := time.Now()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/status", nil))
		d := time.Since(t0)
		if w.Code != 200 {
			t.Fatalf("status %d", w.Code)
		}
		return d
	}
	t0 := time.Now()
	af, err := st.ActNowFleetScoped(ctx, store.AllScope)
	t.Logf("ActNowFleetScoped alone: %s %+v %v", time.Since(t0), af, err)
	t0 = time.Now()
	_, _ = st.HostStatus(ctx)
	t.Logf("HostStatus alone: %s", time.Since(t0))
	first := do()
	runs := 5
	if v := os.Getenv("PW_PERF_RUNS"); v != "" {
		_, _ = fmt.Sscan(v, &runs)
	}
	var ds []time.Duration
	for i := 0; i < runs; i++ {
		ds = append(ds, do())
	}
	slices.Sort(ds)
	t.Logf("commit=%v first %s p50 %s max %s (runs %v)", commit, first, ds[len(ds)/2], ds[len(ds)-1], ds)
}
