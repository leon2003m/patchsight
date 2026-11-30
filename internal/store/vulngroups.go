package store

import (
	"math"
	"strings"
)

// CVEGroup is one row of the /vulns CVE view: one vulnerability id with every
// finding (host x package) it has in the filtered result.
type CVEGroup struct {
	VulnID, Title, URL string
	Findings           int      // host x package (and container) findings of this CVE
	Hosts              int      // distinct hosts
	Packages           []string // distinct package names, sorted
	// Worst is the most urgent tier among the findings, WorstSeverity the highest severity.
	Worst, WorstSeverity string
	WithFix, NoFix       int // findings with and without a fixed version
	KEV, Ransomware      bool
	EPSS                 float64
	HasEPSS              bool
	// ActNow: the tier is "now" for at least one finding, or the CVE is on CISA KEV,
	// or its EPSS score is at or above the high-EPSS floor (see ActNowCVE).
	ActNow bool
	// RemoteUnauth: reachable over the network without login on at least one finding.
	RemoteUnauth bool
	// Vendor summarises what the distributions say about the findings of this CVE,
	// most common first (see VendorSummary). VendorNone counts the findings with no
	// verdict (container, third-party, or nothing known). Vex counts the maintainer
	// VEX statuses of the findings, most common first.
	Vendor     []VendorSummary
	VendorNone int
	Vex        []VexSummary
}

// VendorSummary is one distinct verdict (source, verdict, raw state) among the
// findings of a CVE and how many findings carry it. Text comes from an untrusted
// feed: templates escape it.
type VendorSummary struct {
	Source, Verdict, RawState, URL string
	Count                          int
}

// SourceLabel is the fixed UI name of the verdict source.
func (v VendorSummary) SourceLabel() string { return VendorVerdict{Source: v.Source}.SourceLabel() }

// VexSummary is one maintainer VEX status among the findings of a CVE.
type VexSummary struct {
	Status string
	Count  int
}

// FixState is "yes" (every finding has a fix), "partly" or "no".
func (g CVEGroup) FixState() string {
	switch {
	case g.NoFix == 0:
		return "yes"
	case g.WithFix == 0:
		return "no"
	}
	return "partly"
}

// ActNowCounts is the headline number of /vulns: distinct CVEs that need action
// and the distinct hosts they sit on.
type ActNowCounts struct {
	CVEs, Hosts int
	// Severity: distinct act-now CVEs by their worst severity (keys CRITICAL, HIGH,
	// MEDIUM, LOW, UNKNOWN); the values add up to CVEs.
	Severity map[string]int
	// Act-now findings (not CVEs) by what it takes to fix them; the four add up to
	// Findings. OSUpdate feeds the fix proposals (host deb package with a fixed
	// version); Image is a container finding with a fixed version (needs a new
	// image); Manual is a host finding with a fix that is no plain package update
	// (non-deb package, inactive kernel); NoFix has no fixed version yet.
	Findings, OSUpdate, Image, Manual, NoFix int
}

// CVEGroupList is the result of ListCVEGroupsScoped.
type CVEGroupList struct {
	Groups   []CVEGroup // at most the limit, most urgent first
	CVEs     int        // distinct CVEs in the result (all groups, not only the listed)
	Findings int        // findings in the result
	ActNow   ActNowCounts
	// Funnel is the three-level summary at the top of /vulns (funnel.go).
	Funnel Funnel
	// Partial is always false: the counts are exact at any scale (kept for the callers).
	Partial bool
	// EPSSFloor is the score at or above which a CVE counts as high EPSS.
	EPSSFloor float64
	// KEVData and EPSSData: whether the feeds hold any data for the listed CVEs.
	KEVData, EPSSData bool
	// Combined is the combined list the groups were made from (counts, fix counts,
	// assessed rows, coverage), without its findings.
	Combined CombinedList
}

// ActNowCVE is the one definition of "act on now": a finding with an Immediate
// tier, or a CVE on the CISA KEV catalog, or with an EPSS score at or above the
// floor (the one the maintainer-VEX and third-party lowering already use).
func ActNowCVE(tier string, kev bool, epss, floor float64) bool {
	return tier == TierNow || kev || (epss > 0 && epss >= floor)
}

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
