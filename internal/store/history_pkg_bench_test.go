package store

import (
	"context"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// BenchmarkHistSnapshotIngest measures ReplaceSnapshot with history on for a
// fleet of 20 hosts with 3000 packages each. "unchanged" sends the same lists
// again; "changed" changes the version of 100 packages on every host in each
// iteration (a normal patch day). The clock moves one day per iteration, so the
// per-host daily change limit is never reached.
func BenchmarkHistSnapshotIngest(b *testing.B) {
	const hosts, pkgs, changed = 20, 3000, 100
	mk := func(gen int) []HostSnapshot {
		out := make([]HostSnapshot, hosts)
		for h := range out {
			ps := make([]inventory.Package, pkgs)
			for i := range ps {
				v := "1"
				if i < changed {
					v = strconv.Itoa(gen)
				}
				n := "pkg" + strconv.Itoa(i)
				ps[i] = inventory.Package{Name: n, Version: v, Arch: "amd64", SourceName: n}
			}
			out[h] = HostSnapshot{Name: "h" + strconv.Itoa(h), ZabbixID: strconv.Itoa(h), Packages: ps}
		}
		return out
	}
	for _, mode := range []string{"unchanged", "changed"} {
		b.Run(mode, func(b *testing.B) {
			s, err := Open(filepath.Join(b.TempDir(), "b.db"))
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() { _ = s.Close() })
			s.SetHistory(HistoryOptions{Enabled: true})
			clock := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
			s.now = func() time.Time { return clock }
			ctx := context.Background()
			snaps := [2][]HostSnapshot{mk(1), mk(2)}
			if err := s.ReplaceSnapshot(ctx, snaps[0]); err != nil {
				b.Fatal(err)
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				clock = clock.Add(24 * time.Hour)
				in := snaps[0]
				if mode == "changed" {
					in = snaps[(i+1)%2]
				}
				if err := s.ReplaceSnapshot(ctx, in); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
