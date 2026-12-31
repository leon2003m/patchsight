package web

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
	"patchsight/internal/testsupport/perffix"
)

// TestPerfPaths times the paths of PW_PERF_PATHS (separated by spaces) PW_PERF_N times each
// (default 15) and prints the p50, the p95 and the CPU time per request. PW_SCALE_DB names a
// database that pw-scalegen built; without it the 200-host fixture is used (PW_PERF_DB).
func TestPerfPaths(t *testing.T) {
	if os.Getenv("PW_PERF") == "" || os.Getenv("PW_PERF_PATHS") == "" {
		t.Skip("set PW_PERF=1 and PW_PERF_PATHS")
	}
	n := 15
	if v, err := strconv.Atoi(os.Getenv("PW_PERF_N")); err == nil && v > 0 {
		n = v
	}
	var st *store.Store
	if p := os.Getenv("PW_SCALE_DB"); p != "" {
		var err error
		if st, err = store.Open(p); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		st.SetParkDays(30)
	} else {
		st, _ = perfStore(t, perffix.Default())
	}
	e := perfServer(t, st)
	admin := hdr("a@x", "patchsight-admin")
	var b strings.Builder
	for _, p := range strings.Fields(os.Getenv("PW_PERF_PATHS")) {
		w := do(e, "GET", p, admin, nil)
		ds := make([]time.Duration, 0, n)
		c0 := cpuTime()
		for i := 0; i < n; i++ {
			s := time.Now()
			do(e, "GET", p, admin, nil)
			ds = append(ds, time.Since(s))
		}
		cpu := (cpuTime() - c0) / time.Duration(n)
		sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
		fmt.Fprintf(&b, "p50 %7s p95 %7s cpu %7s %d %s\n", ds[n/2].Round(100*time.Microsecond), ds[(n*95+99)/100-1].Round(100*time.Microsecond), cpu.Round(100*time.Microsecond), w.Code, p)
	}
	t.Logf("\n%s", b.String())
}
