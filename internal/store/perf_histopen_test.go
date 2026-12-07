package store

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"
)

// TestPerfHistOpenDay times HistoryOpenCVEsOnDay on a database that pw-scalegen built
// (PW_PERF_SCALE_DB=<file>): the fleet scope and one tenant, sorted by hosts and by CVE,
// the first page and a deep one, for today and for a day 30 and 200 days back.
// It works on a copy of the file. PW_PERF_RUNS sets the timed runs (default 5).
func TestPerfHistOpenDay(t *testing.T) {
	p := os.Getenv("PW_PERF_SCALE_DB")
	var s *Store
	var err error
	if n, _ := strconv.Atoi(os.Getenv("PW_PERF_SYNTH")); n > 0 {
		s = open(t)
		seedHistLives(t, s, 500, n, 38000, 70000, time.Now().Unix(), 1)
	} else if p == "" {
		t.Skip("set PW_PERF_SCALE_DB to a database built by pw-scalegen, or PW_PERF_SYNTH to a number of lives")
	} else {
		cp := t.TempDir() + "/perf.db"
		if err := copyFile(p, cp); err != nil {
			t.Fatal(err)
		}
		if s, err = Open(cp); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
	}
	runs := 5
	if v := os.Getenv("PW_PERF_RUNS"); v != "" {
		fmt.Sscan(v, &runs)
	}
	tenant := "tenant-a"
	if os.Getenv("PW_PERF_SYNTH") != "" {
		tenant = "t1"
	}
	ctx := context.Background()
	now := time.Now().Unix()
	type tc struct {
		name   string
		sc     Scope
		ago    int
		sort   string
		desc   bool
		offset int
	}
	var cases []tc
	for _, sc := range []struct {
		n string
		s Scope
	}{{"fleet", AllScope}, {"tenant", TenantScope(tenant)}} {
		for _, ago := range []int{0, 30, 200} {
			cases = append(cases, tc{sc.n + fmt.Sprintf(" -%dd hosts p1", ago), sc.s, ago, "hosts", true, 0},
				tc{sc.n + fmt.Sprintf(" -%dd cve p1", ago), sc.s, ago, "cve", false, 0},
				tc{sc.n + fmt.Sprintf(" -%dd hosts deep", ago), sc.s, ago, "hosts", true, 20000})
		}
	}
	oldRuns := max(1, runs/2)
	for _, c := range cases {
		end := (now-int64(c.ago)*86400)/86400*86400 + 86399
		if c.ago == 0 {
			end = now + 5 // today: the latest state
		}
		var build time.Duration
		{
			t0 := time.Now()
			if err := s.EnsureHistOpen(ctx, c.sc, end); err != nil {
				t.Fatal(err)
			}
			build = time.Since(t0)
		}
		var ds, os []time.Duration
		var total int
		for i := 0; i < runs+1; i++ {
			t0 := time.Now()
			_, total, err = s.HistoryOpenCVEsOnDay(ctx, c.sc, end, c.sort, c.desc, 50, c.offset)
			if err != nil {
				t.Fatal(err)
			}
			if i > 0 {
				ds = append(ds, time.Since(t0))
			}
		}
		for i := 0; i < oldRuns; i++ {
			t0 := time.Now()
			histOpenOracle(t, s, c.sc, end, c.sort, c.desc, 50, c.offset)
			os = append(os, time.Since(t0))
		}
		slices.Sort(ds)
		slices.Sort(os)
		t.Logf("%-26s total=%-6d new=%-6s (cold build %-6s) old=%s", c.name, total, ds[len(ds)/2].Round(time.Millisecond), build.Round(time.Millisecond), os[len(os)/2].Round(time.Millisecond))
	}
}

func copyFile(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o600)
}
