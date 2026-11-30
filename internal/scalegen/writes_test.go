package scalegen

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"testing"
	"time"

	"patchsight/internal/store"
)

// TestPerfScaleWrites times the write paths on a database that pw-scalegen built
// (PW_PERF_SCALE_DB=<file>, with <file>.meta.json and <file>.snap.json beside it): a rescan of the
// biggest host and of the biggest image, unchanged and with 10 percent of the findings changed, and a
// snapshot of all hosts. Every case runs PW_PERF_RUNS times (default 3); the median is logged. The
// database is changed: use a copy.
func TestPerfScaleWrites(t *testing.T) {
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
	if b, err = os.ReadFile(p + ".snap.json"); err == nil {
		if err := json.Unmarshal(b, &m.Snapshots); err != nil {
			t.Fatal(err)
		}
	}
	st, err := store.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	runs := 3
	timeIt := func(name string, f func() error) {
		var ds []time.Duration
		for i := 0; i < runs; i++ {
			t0 := time.Now()
			if err := f(); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			ds = append(ds, time.Since(t0))
		}
		all := slices.Clone(ds)
		slices.Sort(ds)
		t.Logf("write %-44s median %6d ms   runs %v", name, ds[len(ds)/2].Milliseconds(), all)
	}
	changed := func(fs []store.Finding) []store.Finding {
		out := slices.Clone(fs)
		for i := 0; i < len(out); i += 10 {
			out[i].Severity, out[i].FixedVersion = "LOW", ""
		}
		return out
	}
	// rounds of unchanged, 10 percent changed, changed back: the medians of each case
	rounds := func(name string, save func(fs []store.Finding) error, fs []store.Finding) {
		cases := []struct {
			n  string
			fs []store.Finding
		}{{"unchanged", fs}, {"10% changed", changed(fs)}, {"changed back", fs}}
		ds := map[string][]time.Duration{}
		for r := 0; r < runs; r++ {
			for _, c := range cases {
				t0 := time.Now()
				if err := save(c.fs); err != nil {
					t.Fatalf("%s %s: %v", name, c.n, err)
				}
				ds[c.n] = append(ds[c.n], time.Since(t0))
			}
		}
		for _, c := range cases {
			all := slices.Clone(ds[c.n])
			slices.Sort(all)
			t.Logf("write %-26s %-13s median %6d ms   runs %v", name, c.n, all[len(all)/2].Milliseconds(), ds[c.n])
		}
	}
	rounds("SaveScan big host", func(fs []store.Finding) error { return st.SaveScan(ctx, m.BigHost, "r", "db1", fs) }, m.BigHostScan)
	rounds("SaveImageScan biggest image", func(fs []store.Finding) error {
		return st.SaveImageScan(ctx, m.BigImage, "r@"+m.BigImage, "db1", 0, fs)
	}, m.BigImageScan)
	if len(m.Snapshots) > 0 {
		timeIt("ReplaceSnapshot, all hosts", func() error { return st.ReplaceSnapshot(ctx, m.Snapshots) })
	}
	if os.Getenv("PW_PERF_VERIFY") != "" { // it takes many minutes at 1.5M findings
		bad, err := st.VerifyAggregates(ctx)
		if err != nil || len(bad) > 0 {
			t.Fatalf("VerifyAggregates: %v %v", bad, err)
		}
	}
}
