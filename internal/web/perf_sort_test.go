package web

import (
	"fmt"
	"os"
	"runtime/pprof"
	"strings"
	"syscall"
	"testing"
	"time"

	"patchsight/internal/store"
	"patchsight/internal/testsupport/perffix"
)

// sortedVulnPaths are the /vulns paths of every sort key of both views, both
// directions, first page and a deep page.
func sortedVulnPaths() []string {
	var out []string
	for _, k := range []string{"id", "priority", "severity", "whynow", "hosts", "findings", "pkgs", "fix", "vendor"} {
		for _, d := range []string{"", "&dir=desc"} {
			out = append(out, "/vulns?sort="+k+d, "/vulns?sort="+k+d+"&page=30")
		}
	}
	for _, k := range []string{"id", "priority", "severity", "host", "package", "fix", "whynow", "attack", "vex", "seen", "status"} {
		for _, d := range []string{"", "&dir=desc"} {
			out = append(out, "/vulns?view=findings&sort="+k+d, "/vulns?view=findings&sort="+k+d+"&page=40")
		}
	}
	return out
}

// TestPerfVulnsSort times the sorted and searched /vulns paths (PW_PERF=1).
// PW_PERF_CPU=<file> writes a CPU profile; PW_PERF_ONLY filters the paths.
func TestPerfVulnsSort(t *testing.T) {
	if os.Getenv("PW_PERF") == "" {
		t.Skip("set PW_PERF=1")
	}
	var st *store.Store
	if p := os.Getenv("PW_SCALE_DB"); p != "" { // a database that pw-scalegen built: the same paths on a bigger fleet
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
	paths := append([]string{"/vulns", "/vulns?priority=now", "/vulns?priority=watch", "/vulns?fix=parked", "/vulns?q=lib", "/vulns?q=openssl"}, perfSortedPaths()...)
	do(e, "GET", "/hosts", admin, nil)
	if f := os.Getenv("PW_PERF_CPU"); f != "" {
		fh, _ := os.Create(f)
		_ = pprof.StartCPUProfile(fh)
		defer pprof.StopCPUProfile()
	}
	reps := 0
	if os.Getenv("PW_PERF_REPS") != "" {
		reps = 5 // profile runs: repeat the request
	}
	var b strings.Builder
	for _, p := range paths {
		if only := os.Getenv("PW_PERF_ONLY"); only != "" && !(strings.Contains(p, only) || "="+p == only) {
			continue
		}
		for i := 0; i < reps; i++ {
			do(e, "GET", p, admin, nil)
		}
		c0 := cpuTime()
		start := time.Now()
		w := do(e, "GET", p, admin, nil)
		d := time.Since(start)
		fmt.Fprintf(&b, "%8s cpu %8s %3d %s\n", d.Round(time.Millisecond), (cpuTime() - c0).Round(time.Millisecond), w.Code, p)
	}
	t.Logf("\n%s", b.String())
}

// cpuTime is the CPU time (user and system) this process used so far; unlike the
// wall time it does not grow when other processes load the machine.
func cpuTime() time.Duration {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}
