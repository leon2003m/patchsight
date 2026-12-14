package store

import (
	"slices"
	"testing"
	"time"
)

func TestAgeStaleNamesTheKey(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	old := now.Add(-48 * time.Hour).Format(time.RFC3339Nano)
	cases := map[string]struct {
		clocks string
		want   []string
	}{
		"new keys":  {"patchsight.lang=" + old, []string{"patchsight.dpkg", "patchsight.lang"}},
		"no clocks": {"", []string{"patchsight.dpkg"}},
	}
	for name, tc := range cases {
		got := ageStale(nil, old, old, tc.clocks, now)
		slices.Sort(got)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

// The sync time of the host row must never make an old or missing package list look fresh.
func TestAgeStaleIgnoresSyncTime(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	fresh := now.Add(-time.Minute).Format(time.RFC3339Nano)
	old := now.Add(-48 * time.Hour).Format(time.RFC3339Nano)
	for name, tc := range map[string]struct {
		pkgsAt string
		stale  bool
	}{
		"no package clock, fresh sync": {"", true},
		"bad package clock":            {"junk", true},
		"old package clock":            {old, true},
		"fresh package clock":          {fresh, false},
	} {
		if got := slices.Contains(ageStale(nil, tc.pkgsAt, fresh, "", now), keyPackages); got != tc.stale {
			t.Errorf("%s: stale %v, want %v", name, got, tc.stale)
		}
	}
}
