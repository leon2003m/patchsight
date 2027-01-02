package store

import (
	"math"
	"strings"
)

// compareCVEGroup orders the CVE view by the ranking: act-now first, then KEV,
// the worst tier, EPSS (two decimals), severity, host count, id.
func compareCVEGroup(a, b CVEGroup) int {
	if a.ActNow != b.ActNow {
		if a.ActNow {
			return -1
		}
		return 1
	}
	if a.KEV != b.KEV {
		if a.KEV {
			return -1
		}
		return 1
	}
	if c := TierRank(a.Worst) - TierRank(b.Worst); c != 0 {
		return c
	}
	if c := int(math.Round(b.EPSS*100)) - int(math.Round(a.EPSS*100)); c != 0 {
		return c
	}
	if c := rankOf(severityRank, a.WorstSeverity) - rankOf(severityRank, b.WorstSeverity); c != 0 {
		return c
	}
	if c := b.Hosts - a.Hosts; c != 0 {
		return c
	}
	return strings.Compare(a.VulnID, b.VulnID)
}

// rollupScope is the count_rollup scope of a read scope, if it has one.
func rollupScope(sc Scope) (string, bool) {
	switch {
	case sc.All:
		return "*", true
	case len(sc.Tenants) == 1 && sc.Tenants[0] != "" && sc.Tenants[0] != "*":
		return sc.Tenants[0], true
	}
	return "", false
}
