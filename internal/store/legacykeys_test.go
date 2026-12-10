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
