package store

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// BenchmarkSaveImageScan measures SaveImageScan of a big image (6000 findings)
// with history off and on: "first" scans a new digest each iteration, "rescan"
// scans an unchanged one, "changed" alternates two result sets that differ in
// 5% of the keys.
func BenchmarkSaveImageScan(b *testing.B) {
	const n = 6000
	mk := func(shift int) []Finding {
		fs := make([]Finding, n)
		for i := range fs {
			id := i
			if i >= n-300 {
				id += shift
			}
			fs[i] = ifnd(fmt.Sprintf("CVE-2026-%05d", id), fmt.Sprintf("pkg%d", i%700), "1.0",
				[]string{"CRITICAL", "HIGH", "MEDIUM", "LOW"}[i%4], []string{"", "2.0"}[i%2])
		}
		return fs
	}
	for _, on := range []bool{false, true} {
		name := "off"
		if on {
			name = "on"
		}
		setup := func(b *testing.B) (*Store, *time.Time) {
			s, err := Open(filepath.Join(b.TempDir(), "b.db"))
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() { _ = s.Close() })
			s.SetHistory(HistoryOptions{Enabled: on})
			clock := time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC)
			s.now = func() time.Time { return clock }
			return s, &clock
		}
		ctx := context.Background()
		b.Run("first/"+name, func(b *testing.B) {
			s, clock := setup(b)
			fs := mk(0)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				*clock = clock.Add(time.Second)
				if err := s.SaveImageScan(ctx, imgDig(i), "r/x", "db", 0, fs); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("rescan/"+name, func(b *testing.B) {
			s, clock := setup(b)
			fs := mk(0)
			if err := s.SaveImageScan(ctx, imgDig(0), "r/x", "db", 0, fs); err != nil {
				b.Fatal(err)
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				*clock = clock.Add(time.Second)
				if err := s.SaveImageScan(ctx, imgDig(0), "r/x", "db", 0, fs); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("changed/"+name, func(b *testing.B) {
			s, clock := setup(b)
			a, c := mk(0), mk(100000)
			if err := s.SaveImageScan(ctx, imgDig(0), "r/x", "db", 0, a); err != nil {
				b.Fatal(err)
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				*clock = clock.Add(time.Second)
				fs := a
				if i%2 == 0 {
					fs = c
				}
				if err := s.SaveImageScan(ctx, imgDig(0), "r/x", "db", 0, fs); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
