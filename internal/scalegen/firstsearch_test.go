package scalegen

import (
	"context"
	"encoding/json"
	"os"
	"runtime"
	"slices"
	"testing"
	"time"

	"patchsight/internal/store"
)

// TestPerfScaleFirstSearchAfterWrite times the first broad text search after a write on a database that
// pw-scalegen built (PW_PERF_SCALE_DB=<file>, with <file>.meta.json beside it): the very first search of the
// process, the next ones, then for a rescan of the biggest host (10 percent of its findings changed) and of
// the biggest image the first search after the write and the one after it. The live heap is logged before the
// first search and after the steady ones. The database is changed: use a copy.
func TestPerfScaleFirstSearchAfterWrite(t *testing.T) {
	p := os.Getenv("PW_PERF_SCALE_DB")
	if p == "" {
		t.Skip("set PW_PERF_SCALE_DB to a database built by pw-scalegen")
	}
	var m Meta
	b, err := os.ReadFile(p + ".meta.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.SetParkDays(30)
	ctx := context.Background()
	live := func() uint64 {
		runtime.GC()
		runtime.GC()
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		return ms.HeapAlloc
	}
	f := store.CombinedFilter{FindingFilter: store.FindingFilter{Query: "lib"}}
	search := func() time.Duration {
		t0 := time.Now()
		if _, err := st.ListCVEPage(ctx, store.AllScope, f, store.CVESpec{Limit: 25}); err != nil {
			t.Fatal(err)
		}
		return time.Since(t0)
	}
	before := live()
	first := search()
	steady := []time.Duration{search(), search(), search()}
	after := live()
	t.Logf("search: first %d ms, then %v ms; live heap %d MiB -> %d MiB (%d MiB)", first.Milliseconds(), ms(steady), before>>20, after>>20, (after-before)>>20)
	changed := func(fs []store.Finding) []store.Finding {
		out := slices.Clone(fs)
		for i := 0; i < len(out); i += 10 {
			out[i].Severity, out[i].FixedVersion = "LOW", ""
		}
		return out
	}
	for r := 0; r < 3; r++ {
		fs := m.BigHostScan
		if r%2 == 0 {
			fs = changed(fs)
		}
		if err := st.SaveScan(ctx, m.BigHost, "r", "db1", fs); err != nil {
			t.Fatal(err)
		}
		a := search()
		t.Logf("after a scan of the biggest host: first search %d ms, next %v ms", a.Milliseconds(), ms([]time.Duration{search(), search()}))
	}
	for r := 0; r < 3; r++ {
		fs := m.BigImageScan
		if r%2 == 0 {
			fs = changed(fs)
		}
		if err := st.SaveImageScan(ctx, m.BigImage, "r@"+m.BigImage, "db1", 0, fs); err != nil {
			t.Fatal(err)
		}
		a := search()
		t.Logf("after a scan of the biggest image: first search %d ms, next %v ms", a.Milliseconds(), ms([]time.Duration{search(), search()}))
	}
	if b, err := os.ReadFile(p + ".snap.json"); err == nil {
		if err := json.Unmarshal(b, &m.Snapshots); err != nil {
			t.Fatal(err)
		}
		if err := st.ReplaceSnapshot(ctx, m.Snapshots); err != nil {
			t.Fatal(err)
		}
		a := search()
		t.Logf("after a snapshot of all hosts: first search %d ms, next %v ms", a.Milliseconds(), ms([]time.Duration{search(), search()}))
	}
	if os.Getenv("PW_PERF_VERIFY") != "" { // it takes many minutes at 1.5M findings
		bad, err := st.VerifyAggregates(ctx)
		if err != nil || len(bad) > 0 {
			t.Fatalf("VerifyAggregates: %v %v", bad, err)
		}
	}
}

func ms(ds []time.Duration) []int64 {
	var out []int64
	for _, d := range ds {
		out = append(out, d.Milliseconds())
	}
	return out
}
