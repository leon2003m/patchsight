package scalegen

import (
	"context"
	"fmt"
	"slices"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// Measure times the write paths the performance gates name, on a database that
// Build filled: a new host's first scan, an unchanged and a partly changed rescan
// of the biggest image, and VerifyAggregates. The results go to m.Timings (and
// the log); the database is changed (a host is added).
func Measure(ctx context.Context, st *store.Store, m *Meta, logf func(string, ...any)) error {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	timeIt := func(name string, f func() error) error {
		t := time.Now()
		if err := f(); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		m.Timings[name] = time.Since(t)
		logf("measure %-48s %v", name, m.Timings[name].Round(time.Millisecond))
		return nil
	}
	if m.BigImage != "" {
		fs := append([]store.Finding(nil), m.BigImageScan...)
		for i := 0; i < len(fs); i += 10 { // 10% get a different severity
			fs[i].Severity = "LOW"
			fs[i].FixedVersion = ""
		}
		// Three rounds of unchanged, 10% changed, changed back. Every run is
		// printed (the first one is the first write after the bulk build and may
		// pay a WAL checkpoint); the stored timing is the median of the runs.
		cases := []struct {
			name string
			f    []store.Finding
		}{{"SaveImageScan biggest image, unchanged", m.BigImageScan}, {"SaveImageScan biggest image, 10% changed", fs},
			{"SaveImageScan biggest image, changed back", m.BigImageScan}}
		runs := map[string][]time.Duration{}
		for round := 0; round < 3; round++ {
			for _, c := range cases {
				t := time.Now()
				if err := st.SaveImageScan(ctx, m.BigImage, "r@"+m.BigImage, "db1", 0, c.f); err != nil {
					return fmt.Errorf("%s: %w", c.name, err)
				}
				d := time.Since(t)
				runs[c.name] = append(runs[c.name], d)
				logf("measure %-48s run %d: %v", c.name, round+1, d.Round(time.Millisecond))
			}
		}
		for _, c := range cases {
			r := append([]time.Duration(nil), runs[c.name]...)
			slices.Sort(r)
			m.Timings[c.name] = r[len(r)/2]
			logf("measure %-48s median %v", c.name, m.Timings[c.name].Round(time.Millisecond))
		}
	}
	if len(m.TypicalHostScan) > 0 && len(m.Snapshots) > 0 {
		snaps := append([]store.HostSnapshot(nil), m.Snapshots...)
		nh := store.HostSnapshot{Name: "hostnew.example.org", ZabbixID: "9999", IPs: []string{"10.9.9.9"},
			OS:       inventory.OS{ID: "debian", Version: "12", Pretty: "Debian GNU/Linux 12"},
			TenantID: Tenants[0], Origin: &inventory.Origins{Known: true}}
		snaps = append(snaps, nh)
		if err := timeIt("ReplaceSnapshot with one new host", func() error { return st.ReplaceSnapshot(ctx, snaps) }); err != nil {
			return err
		}
		if err := timeIt("SaveScan new host (typical size)", func() error {
			return st.SaveScan(ctx, nh.Name, "hnew", "db1", m.TypicalHostScan)
		}); err != nil {
			return err
		}
		if err := timeIt("SaveScan same host again, unchanged", func() error {
			return st.SaveScan(ctx, nh.Name, "hnew2", "db1", m.TypicalHostScan)
		}); err != nil {
			return err
		}
	}
	var bad []string
	if err := timeIt("VerifyAggregates", func() (err error) { bad, err = st.VerifyAggregates(ctx); return }); err != nil {
		return err
	}
	for _, b := range bad {
		logf("VERIFY MISMATCH: %s", b)
	}
	if len(bad) > 0 {
		return fmt.Errorf("VerifyAggregates: %d mismatches", len(bad))
	}
	return nil
}
