package store

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// Inventory data older than MaxItemAge is unknown when it is read, even though
// nothing was rewritten (a refresh that keeps succeeding cannot hide it).
func TestReadTimeStaleness(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	t0 := time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC)
	now := t0
	s.SetClock(func() time.Time { return now })
	good := HostSnapshot{Name: "a", ZabbixID: "1", PackagesAt: t0,
		Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{},
		ContainersKnown: true, Lang: &inventory.LangScan{GeneratedAt: now}}
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{good}); err != nil {
		t.Fatal(err)
	}
	state := func() (string, []string, []string) {
		hs, err := s.HostStatus(ctx)
		if err != nil || len(hs) != 1 {
			t.Fatalf("%+v %v", hs, err)
		}
		ls, err := s.ListHosts(ctx)
		if err != nil || len(ls) != 1 {
			t.Fatalf("%+v %v", ls, err)
		}
		return hs[0].CoverageState, hs[0].StaleItems, ls[0].StaleItems
	}
	now = t0.Add(MaxItemAge - time.Hour)
	if c, st, ui := state(); c != StateOK || len(st) != 0 || len(ui) != 0 {
		t.Fatalf("fresh: %s %v %v", c, st, ui)
	}
	now = t0.Add(MaxItemAge + time.Hour)
	if c, st, ui := state(); c != StateUnknown || !slices.Contains(st, keyPackages) || !slices.Contains(ui, keyPackages) {
		t.Fatalf("stale: %s %v %v", c, st, ui)
	}
}

// Every checked item is aged at read time, not only the package list: a reboot
// flag stored at T0 and never refreshed is stale at T0+25h, and an item dated
// far in the future is stale too.
func TestReadTimeStalenessOfOtherItems(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	t0 := time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC)
	now := t0
	s.SetClock(func() time.Time { return now })
	const reboot, future = "patchsight.reboot", "patchsight.lang"
	snap := HostSnapshot{Name: "a", ZabbixID: "1", PackagesAt: t0,
		ItemClocks: map[string]time.Time{reboot: t0, future: t0.Add(FutureTolerance + time.Minute)},
		Origin:     &inventory.Origins{Known: true}, Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{},
		ContainersKnown: true, Lang: &inventory.LangScan{GeneratedAt: now}}
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{snap}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		at   time.Time
		want []string
	}{
		{t0, []string{future}},
		{t0.Add(MaxItemAge - time.Hour), nil},
		{t0.Add(MaxItemAge + time.Hour), []string{keyPackages, reboot}},
	} {
		now = c.at
		hs, err := s.HostStatus(ctx)
		if err != nil || len(hs) != 1 {
			t.Fatalf("%+v %v", hs, err)
		}
		got := slices.Clone(hs[0].StaleItems)
		slices.Sort(got)
		slices.Sort(c.want)
		if len(got) == 0 {
			got = nil
		}
		if !slices.Equal(got, c.want) || (len(c.want) > 0) != (hs[0].CoverageState == StateUnknown) {
			t.Errorf("at %v: stale %v want %v, coverage %s", c.at, got, c.want, hs[0].CoverageState)
		}
	}
}
