package web

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"runtime/metrics"
	"runtime/pprof"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"patchsight/internal/scalegen"
	"patchsight/internal/store"
	"patchsight/internal/testsupport/perffix"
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
		"/containers?page=20", "/containers", "/images/" + m.BigImage, "/sources", "/sources/vendor3", "/sources/vendor3?tab=packages",
		"/fix/overdue", "/fix/overdue?sort=where", "/fix/overdue?sort=where&page=40", "/fix/overdue?sort=due&dir=desc&page=40", "/fix/overdue?source=images", "/fix/overdue?source=images&sort=where",
		"/fix/overdue?source=images&sort=where&page=40", "/fix/overdue?source=images&sort=where&dir=desc&page=100", "/fix/overdue?source=images&sort=cve&page=40", "/fix/overdue?source=images&sort=pkg&page=40", "/fix/overdue?source=images&sort=fixed&page=40", "/fix/overdue?source=images&sort=cve&dir=desc&page=100", "/fix/overdue?source=images&sort=pkg&dir=desc&page=100", "/fix/overdue?sort=cve&page=40", "/fix/overdue?sort=pkg&dir=desc&page=40", "/fix/overdue?tier=0", "/fix/overdue?tier=1&sort=where", "/fix/overdue?tier=2&page=40", "/fix/overdue?source=images&tier=0", "/fix/overdue?source=images&sort=due&dir=desc&page=100", "/fix/overdue?source=images&page=40",
		"/vulns?q=lib", "/vulns?q=lib&sort=hosts&dir=desc", "/vulns?q=linux", "/vulns?q=python", "/vulns?q=CVE-2024", "/vulns?view=findings&q=lib", "/proposals?page=5", "/proposals/1", "/cves/" + m.CommonCVE, "/",
		"/hosts/" + big, "/hosts/" + big + "/vulns", "/hosts/" + big + "/software", "/hosts/" + big + "/containers", "/hosts/" + big + "/facts", "/hosts/" + big + "/history",
		"/hosts/" + mid, "/hosts/" + mid + "/vulns", "/hosts/" + mid + "/software", "/hosts/" + mid + "/containers",
	}
	// the history "open CVEs on a day" list (docs/SCALE.md section 19): the latest state and two past days,
	// sorted by hosts and by CVE, the first page and a deep one
	day := func(ago int) string { return time.Now().UTC().AddDate(0, 0, -ago).Format("2006-01-02") }
	ex = append(ex, "/history/day", "/history/day?c_sort=cve&c_dir=asc", "/history/day?c_page=300", "/history/day?c_sort=packages&c_dir=desc",
		"/history/day?date="+day(30), "/history/day?date="+day(30)+"&c_sort=cve&c_dir=asc", "/history/day?date="+day(30)+"&c_page=300",
		"/history/day?date="+day(150), "/history/day?date="+day(150)+"&c_sort=severity&c_dir=asc")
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
	t.Setenv(store.TestProdSQLiteEnv, "1") // needs the production WAL files / timings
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
	t2 := time.Now()
	if err := st.WarmRowCols(context.Background()); err != nil { // as the server does when it has started
		t.Fatal(err)
	}
	t.Logf("WarmRowCols: %s", time.Since(t2).Round(time.Millisecond))
	fl := describe(t, st)
	perfWarm = true
	defer func() { perfWarm = false }()
	e := perfServer(t, st)
	e.srv.sla = &[store.SLATiers]int{7, 30, 90} // the SLA card of the start page and /overdue exist only with limits set, as in the program
	e.h = e.srv.Handler()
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
	// PW_PERF_COMMIT=1: a scan of the biggest host is committed before every request (the first request
	// after a commit is the one that is timed, the warm-up request included), as a running server sees it.
	commit := os.Getenv("PW_PERF_COMMIT") != ""
	nScan := 0
	scanNow := func() {
		if !commit || len(m.BigHostScan) == 0 {
			return
		}
		fs := slices.Clone(m.BigHostScan)
		if nScan++; nScan%2 == 1 {
			for i := 0; i < len(fs); i += 10 {
				fs[i].Severity, fs[i].FixedVersion = "LOW", ""
			}
		}
		if err := st.SaveScan(context.Background(), m.BigHost, "r", "db1", fs); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range scalePaths(fl, m) {
		if only := os.Getenv("PW_PERF_ONLY"); only != "" && !perfOnly(only, path) {
			continue
		}
		scanNow()
		w0 := time.Now()
		do(e, "GET", path, admin, nil)
		first := time.Since(w0) // the warm-up request: the first one after the start pays for what is built on demand
		var ds []time.Duration
		var cs []time.Duration
		var gs []gcSample
		var wal []int64
		code := 0
		for i := 0; i < runs; i++ {
			scanNow()
			g0 := readGC()
			wal = append(wal, fileKB(p+"-wal"))
			c0, t0 := cpuTime(), time.Now()
			w := do(e, "GET", path, admin, nil)
			ds, cs, code = append(ds, time.Since(t0)), append(cs, cpuTime()-c0), w.Code
			gs = append(gs, readGC().sub(g0))
		}
		if os.Getenv("PW_PERF_ALL") != "" {
			var ms []int64
			for _, d := range ds {
				ms = append(ms, d.Milliseconds())
			}
			t.Logf("%s runs (ms, in order): %v", path, ms)
			for i, g := range gs { // what the process did besides the request: GC cycles, assist and pause time
				t.Logf("  run %d: %d ms, cpu %d ms, wal %d KB, %s", i, ms[i], cs[i].Milliseconds(), wal[i], g)
			}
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

// gcSample is a reading of the garbage collector of this process.
type gcSample struct {
	cycles     uint64
	assist, bg float64 // CPU seconds of mark assist and of the background workers
	pauseNs    uint64
	runnable   string // the runnable threads of the machine when the reading was taken
}

func readGC() gcSample {
	ms := []metrics.Sample{{Name: "/gc/cycles/total:gc-cycles"}, {Name: "/cpu/classes/gc/mark/assist:cpu-seconds"}, {Name: "/cpu/classes/gc/mark/dedicated:cpu-seconds"}}
	metrics.Read(ms)
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return gcSample{ms[0].Value.Uint64(), ms[1].Value.Float64(), ms[2].Value.Float64(), m.PauseTotalNs, runnableNow()}
}

func (a gcSample) sub(b gcSample) gcSample {
	return gcSample{a.cycles - b.cycles, a.assist - b.assist, a.bg - b.bg, a.pauseNs - b.pauseNs, a.runnable}
}

func (g gcSample) String() string {
	return fmt.Sprintf("runnable on the machine %s, gc cycles %d, assist %.0f ms, mark workers %.0f ms, stop-the-world %.1f ms", g.runnable, g.cycles, g.assist*1000, g.bg*1000, float64(g.pauseNs)/1e6)
}

// runnableNow is the number of runnable threads of the whole machine (the fourth field of /proc/loadavg
// is "running/total"); a request that is slow while others compete for the CPU is not slow because of itself.
func runnableNow() string {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return "?"
	}
	f := strings.Fields(string(b))
	if len(f) < 4 {
		return "?"
	}
	return f[3]
}

// fileKB is the size of a file in KiB (-1 when it does not exist): the WAL is a part of what a slow request may owe.
func fileKB(path string) int64 {
	st, err := os.Stat(path)
	if err != nil {
		return -1
	}
	return st.Size() / 1024
}
