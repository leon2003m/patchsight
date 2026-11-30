package web

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"runtime/pprof"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"patchsight/internal/perffix"
	"patchsight/internal/scalegen"
	"patchsight/internal/store"
)

// scalePaths are the pages of the 1.5M-finding budget (docs/SCALE.md): the pages of
// the 200-host fixture plus the ones that only exist on a generated fleet.
func scalePaths(fl perffix.Fleet, m scalegen.Meta) []string {
	big, mid := m.BigHost, "host0010.example.org"
	ex := []string{
		"/vulns?fix=available", "/vulns?severity=CRITICAL", "/vulns?remote=1", "/vulns?page=50", "/vulns?view=findings&page=50", "/vulns?view=findings",
		"/vulns?q=" + m.CommonPkg, "/vulns?q=" + m.MidPkg, "/vulns?view=findings&q=" + m.CommonPkg, "/vulns?host=" + big, "/vulns?cve=" + m.CommonCVE,
		"/packages?page=100", "/packages?page=1000", "/packages?q=" + m.CommonPkg, "/packages?q=li", "/packages?q=" + m.MidPkg, "/packages?sort=name&page=100",
		"/packages?sort=versions&dir=desc&page=100", "/packages?sort=hosts&dir=asc&page=500", "/packages?sort=kind&dir=desc&page=100", "/packages?per=500&page=100",
		"/containers?page=20", "/proposals?page=5", "/proposals/1", "/cves/" + m.CommonCVE, "/",
		"/hosts/" + big, "/hosts/" + big + "/vulns", "/hosts/" + big + "/software", "/hosts/" + big + "/containers", "/hosts/" + big + "/facts", "/hosts/" + big + "/history",
		"/hosts/" + mid, "/hosts/" + mid + "/vulns", "/hosts/" + mid + "/software", "/hosts/" + mid + "/containers",
	}
	seen := map[string]bool{}
	var out []string
	for _, p := range append(perfPaths(fl), ex...) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// TestPerfScalePaths times every page of the 1.5M budget on a database that
// pw-scalegen built (PW_PERF_SCALE_DB=<file>, <file>.meta.json beside it) as a
// global admin: one warm-up request, then PW_PERF_RUNS timed ones (default 3);
// the median wall time, the CPU time of that request and the 95th percentile of the wall times and the time of the warm-up request (the first one pays for what is built on demand) are printed.
// PW_PERF_ONLY filters the paths, PW_PERF_CPU writes a CPU profile and
// PW_PERF_OUT a tab separated result file.
func TestPerfScalePaths(t *testing.T) {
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
	t0 := time.Now()
	st, err := store.Open(p) // applies the migrations and rebuilds the stale summary tables, as the server does at start
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("store.Open (migrations and start-up rebuild): %s", time.Since(t0).Round(time.Millisecond))
	t.Cleanup(func() { _ = st.Close() })
	st.SetParkDays(30)
	t1 := time.Now()
	if err := st.RefreshRollups(context.Background()); err != nil { // as the server does at start, after the setters
		t.Fatal(err)
	}
	t.Logf("RefreshRollups: %s", time.Since(t1).Round(time.Millisecond))
	fl := describe(t, st)
	e := perfServer(t, st)
	admin := hdr("a@x", "patchsight-admin")
	do(e, "GET", "/hosts", admin, nil)
	if f := os.Getenv("PW_PERF_CPU"); f != "" {
		fh, _ := os.Create(f)
		_ = pprof.StartCPUProfile(fh)
		defer pprof.StopCPUProfile()
	}
	runs := 3
	if v := os.Getenv("PW_PERF_RUNS"); v != "" {
		fmt.Sscan(v, &runs)
	}
	var tsv strings.Builder
	for _, path := range scalePaths(fl, m) {
		if only := os.Getenv("PW_PERF_ONLY"); only != "" && !perfOnly(only, path) {
			continue
		}
		w0 := time.Now()
		do(e, "GET", path, admin, nil)
		first := time.Since(w0) // the warm-up request: the first one after the start pays for what is built on demand
		var ds []time.Duration
		var cs []time.Duration
		code := 0
		for i := 0; i < runs; i++ {
			c0, t0 := cpuTime(), time.Now()
			w := do(e, "GET", path, admin, nil)
			ds, cs, code = append(ds, time.Since(t0)), append(cs, cpuTime()-c0), w.Code
		}
		i := medianIdx(ds)
		sorted := slices.Clone(ds)
		slices.Sort(sorted)
		p95 := sorted[min(len(sorted)-1, (len(sorted)*95+99)/100-1)] // the nearest rank; with few runs it is the slowest
		fmt.Fprintf(&tsv, "%d\t%d\t%d\t%s\t%d\t%d\n", ds[i].Milliseconds(), cs[i].Milliseconds(), code, path, p95.Milliseconds(), first.Milliseconds())
	}
	t.Logf("\nms\tcpu\tcode\tpath\tp95\tfirst\n%s", tsv.String())
	if o := os.Getenv("PW_PERF_OUT"); o != "" {
		_ = os.WriteFile(o, []byte(tsv.String()), 0o600)
	}
}

// perfOnly reports whether path passes the PW_PERF_ONLY filter: a "|" separated list of
// substrings, or "=<path>" for one exact path.
func perfOnly(only, path string) bool {
	for _, o := range strings.Split(only, "|") {
		if strings.Contains(path, o) || "="+path == o {
			return true
		}
	}
	return false
}

func medianIdx(ds []time.Duration) int {
	idx := make([]int, len(ds))
	for i := range idx {
		idx[i] = i
	}
	sort.Slice(idx, func(a, b int) bool { return ds[idx[a]] < ds[idx[b]] })
	return idx[len(idx)/2]
}
