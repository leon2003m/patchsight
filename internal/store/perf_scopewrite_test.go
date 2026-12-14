package store

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// TestPerfPackageScopeWrite times ReplaceSnapshot of all hosts (PW_PERF_SCALE_DB: a private copy of a database
// built by pw-scalegen, with its .snap.json) with and without the upkeep of package_scope_stats. Cases: the
// snapshot unchanged, and one package added to every 20th host (each run differs from the one before). The
// runs alternate between the two modes. The database is not valid afterwards: use a copy.
func TestPerfPackageScopeWrite(t *testing.T) {
	p := os.Getenv("PW_PERF_SCALE_DB")
	if p == "" {
		t.Skip("set PW_PERF_SCALE_DB to a private copy of a database built by pw-scalegen")
	}
	b, err := os.ReadFile(p + ".snap.json")
	if err != nil {
		t.Fatal(err)
	}
	var snaps []HostSnapshot
	if err := json.Unmarshal(b, &snaps); err != nil {
		t.Fatal(err)
	}
	st, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if os.Getenv("PW_PERF_TENANTS") != "" {
		for i := range snaps {
			snaps[i].TenantID = []string{"a", "b", "c", "d"}[i%4]
		}
	}
	ctx := context.Background()
	flip := 0
	changed := func() []HostSnapshot {
		flip++
		out := slices.Clone(snaps)
		for i := 0; i < len(out); i += 20 {
			out[i].Packages = append(slices.Clone(out[i].Packages), inventory.Package{Name: "perf-extra", Version: strconv.Itoa(flip % 2), SourceName: "perf-extra"})
		}
		return out
	}
	cases := []struct {
		name string
		hs   func() []HostSnapshot
	}{{"ReplaceSnapshot, unchanged", func() []HostSnapshot { return snaps }}, {"ReplaceSnapshot, 1 of 20 hosts has another package list", changed}}
	runs := 4
	if r := os.Getenv("PW_PERF_RUNS"); r != "" {
		runs, _ = strconv.Atoi(r)
	}
	for _, c := range cases {
		ds := map[bool][]time.Duration{}
		for r := 0; r < runs*4; r++ {
			off := (r/2)%2 == 1
			packageScopeUpkeepOff = off
			hs := c.hs()
			t0 := time.Now()
			err := st.ReplaceSnapshot(ctx, hs)
			packageScopeUpkeepOff = false
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			ds[off] = append(ds[off], time.Since(t0))
		}
		med := func(d []time.Duration) time.Duration { d = slices.Clone(d); slices.Sort(d); return d[len(d)/2] }
		on, off := med(ds[false]), med(ds[true])
		t.Logf("%-58s with upkeep %6d ms   without %6d ms   overhead %5.1f%%   runs on %v off %v", c.name, on.Milliseconds(), off.Milliseconds(), 100*float64(on-off)/float64(off), ds[false], ds[true])
	}
}
