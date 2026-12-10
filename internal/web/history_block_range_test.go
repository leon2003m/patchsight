package web

import (
	"testing"

	"patchsight/internal/store"
)

// A severity block carries the last total, the last day, the range and the day the change is
// measured against; an empty series carries none of them.
func TestTierBlockRangeFields(t *testing.T) {
	t.Parallel()
	day := func(n int, tiers ...int) store.HistTrendDay {
		d := store.HistTrendDay{Day: int64(n) * 86400}
		copy(d.Tier[:], tiers)
		return d
	}
	for _, c := range []struct {
		name               string
		days               []store.HistTrendDay
		ndays, last        int
		lastDay, rng, prev string
		draw               bool
	}{
		{"none", nil, 0, 0, "", "", "", false},
		{"one", []store.HistTrendDay{day(10, 3, 2)}, 1, 5, "1970-01-11", "1970-01-11 to 1970-01-11", "", false},
		{"two", []store.HistTrendDay{day(10, 1), day(11, 2, 1)}, 2, 3, "1970-01-12", "1970-01-11 to 1970-01-12", "1970-01-11", false},
		{"four", []store.HistTrendDay{day(10, 1), day(11, 2), day(12, 3), day(13, 4, 1, 1)}, 4, 6, "1970-01-14", "1970-01-11 to 1970-01-14", "1970-01-13", true},
	} {
		b := buildTierBlock(c.days)
		if b.NDays != c.ndays || b.Last != c.last || b.LastDay != c.lastDay || b.Range != c.rng || b.Prev != c.prev || b.Draw != c.draw {
			t.Errorf("%s: %+v", c.name, b)
		}
	}
}
