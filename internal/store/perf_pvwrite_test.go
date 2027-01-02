package store

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestPerfPackageVulnWrite times SaveScan of the biggest host and ReplaceSnapshot of all hosts with and
// without the upkeep of package_vuln (PW_PERF_SCALE_DB: a private copy of a database built by pw-scalegen,
// with its .meta.json and .snap.json). Cases: the scan unchanged, 10 percent of the findings with another
// severity, and changed back. The runs alternate between the two modes, so the load of the machine hits both.
// The database is not valid afterwards: use a copy.
func TestPerfPackageVulnWrite(t *testing.T) {
	p := os.Getenv("PW_PERF_SCALE_DB")
	if p == "" {
		t.Skip("set PW_PERF_SCALE_DB to a private copy of a database built by pw-scalegen")
	}
	var m struct {
		BigHost     string
		BigHostScan []Finding
	}
	b, err := os.ReadFile(p + ".meta.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	var snaps []HostSnapshot
	if b, err = os.ReadFile(p + ".snap.json"); err == nil {
		if err := json.Unmarshal(b, &snaps); err != nil {
			t.Fatal(err)
		}
	}
	st, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	changed := func(fs []Finding, step int) []Finding {
		out := slices.Clone(fs)
		for i := 0; i < len(out); i += step {
			out[i].Severity, out[i].FixedVersion = "LOW", ""
		}
		return out
	}
	type cs struct {
		name string
		save func() error
	}
	save := func(fs []Finding) func() error {
		return func() error { return st.SaveScan(ctx, m.BigHost, "r", "db1", fs) }
	}
	ch, ch1 := changed(m.BigHostScan, 10), changed(m.BigHostScan, 100)
	flip, flip1 := 0, 0
	cases := []cs{{"SaveScan big host, unchanged", save(m.BigHostScan)}, {"SaveScan big host, 10% severity changed (every run differs from the one before)", func() error {
		flip++
		if flip%2 == 1 {
			return save(ch)()
		}
		return save(m.BigHostScan)()
	}}, {"SaveScan big host, 1% severity changed (every run differs from the one before)", func() error {
		flip1++
		if flip1%2 == 1 {
			return save(ch1)()
		}
		return save(m.BigHostScan)()
	}}}
	if len(snaps) > 0 {
		cases = append(cases, cs{"ReplaceSnapshot, all hosts, unchanged", func() error { return st.ReplaceSnapshot(ctx, snaps) }})
	}
	runs := 6
	if r := os.Getenv("PW_PERF_RUNS"); r != "" {
		runs, _ = strconv.Atoi(r)
	}
	for _, c := range cases {
		if o := os.Getenv("PW_PERF_ONLY"); o != "" && !strings.Contains(c.name, o) {
			continue
		}
		ds := map[bool][]time.Duration{}
		for r := 0; r < runs*4; r++ {
			off := (r/2)%2 == 1 // on, on, off, off, ...: the scans of a changing case alternate inside each mode
			packageVulnUpkeepOff = off
			t0 := time.Now()
			err := c.save()
			packageVulnUpkeepOff = false
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			ds[off] = append(ds[off], time.Since(t0))
		}
		med := func(d []time.Duration) time.Duration { d = slices.Clone(d); slices.Sort(d); return d[len(d)/2] }
		on, off := med(ds[false]), med(ds[true])
		t.Logf("%-42s with upkeep %6d ms   without %6d ms   overhead %5.1f%%   runs on %v off %v", c.name, on.Milliseconds(), off.Milliseconds(), 100*float64(on-off)/float64(off), ds[false], ds[true])
	}
}
