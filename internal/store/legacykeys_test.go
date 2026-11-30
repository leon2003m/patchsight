package store

import (
	"slices"
	"testing"
	"time"
)

// Hosts whose agent still reports the old patchwarden.* keys keep working (legacy name, remove
// after migration): item lists are matched under both names and the old name is reported.
func TestHasItemBothNames(t *testing.T) {
	for _, tc := range []struct {
		list []string
		want bool
	}{
		{[]string{"patchsight.dpkg"}, true},
		{[]string{"patchwarden.dpkg"}, true},
		{[]string{"patchsight.lang"}, false},
		{nil, false},
	} {
		if got := hasItem(tc.list, keyPackages); got != tc.want {
			t.Errorf("%v: %v", tc.list, got)
		}
	}
}

func TestAgeStaleNamesTheKeyInUse(t *testing.T) {
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	old := now.Add(-48 * time.Hour).Format(time.RFC3339Nano)
	cases := map[string]struct {
		clocks string
		want   []string
	}{
		"new keys":  {"patchsight.lang=" + old, []string{"patchsight.dpkg", "patchsight.lang"}},
		"old keys":  {"patchwarden.lang=" + old, []string{"patchwarden.dpkg", "patchwarden.lang"}},
		"mixed":     {"patchwarden.lang=" + old + ",patchsight.docker.containers=" + now.Format(time.RFC3339Nano), []string{"patchsight.dpkg", "patchwarden.lang"}},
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
