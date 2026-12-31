package store

import (
	"context"
	"os"
	"runtime"
	"slices"
	"testing"
	"time"
)

// TestPerfRowColsBuild times the build of the column copy and measures its memory on a database that
// pw-scalegen built (PW_PERF_SCALE_DB=<file>). Each round builds it from nothing (PW_PERF_RUNS rounds,
// default 3); the heap is the live Go heap after a garbage collection, with and without the copy.
func TestPerfRowColsBuild(t *testing.T) {
	p := os.Getenv("PW_PERF_SCALE_DB")
	if p == "" {
		t.Skip("set PW_PERF_SCALE_DB to a database built by pw-scalegen")
	}
	s, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	live := func() uint64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	var ds []time.Duration
	var rows int
	for i := 0; i < 3; i++ {
		before := live()
		t0 := time.Now()
		c, err := buildRowCols(ctx, s.db, 0, nil, true)
		d := time.Since(t0)
		if err != nil || c == nil {
			t.Fatalf("build: %v", err)
		}
		after := live()
		ds = append(ds, d)
		rows = len(c.gV) + len(c.iV)
		t.Logf("build %d: %v, %d rows (%d groups, %d image findings), %d text classes, heap %d MiB -> %d MiB, copy %d MiB",
			i+1, d.Round(time.Millisecond), rows, len(c.gV), len(c.iV), len(c.gText)+len(c.iText), before>>20, after>>20, (after-before)>>20)
		runtime.KeepAlive(c)
	}
	sorted := slices.Clone(ds)
	slices.Sort(sorted)
	t.Logf("build median %v, slowest %v", sorted[1].Round(time.Millisecond), sorted[2].Round(time.Millisecond))
}
