package store

import "time"

// Parked findings: a finding is "parked" when it has no fix (the same
// definition as the fix=none filter: no fixed version) and its first_seen is
// older than the configured number of days. Parking is only a view: the
// classification is computed from fixed_version and first_seen on every read,
// nothing is stored, so a finding returns to the main list as soon as a fix
// exists. The status API totals, the chat notifications, the proposals and the
// coverage logic do not use it. Container image findings are never parked: their
// first seen date is derived from the deployment history (combined_cont_seen.go) and
// parking ignores it.

// MaxParkDays bounds the configured number of days.
const MaxParkDays = 3650

// SetParkDays sets after how many days without a fix a finding is parked
// (config [trivy] park_no_fix_days). 0 or less switches parking off. Call it once
// at startup.
func (s *Store) SetParkDays(days int) {
	if days < 0 || days > MaxParkDays {
		days = 0
	}
	s.parkDays = days
	if s.reader != nil {
		s.reader.parkDays = days
	}
}

// ParkDays is the number of days after which a finding without a fix is parked
// (0 = parking is off).
func (s *Store) ParkDays() int { return s.parkDays }

// parkCutoff is the first_seen value (RFC3339Nano, UTC) that separates parked
// from fresh findings: a no-fix finding first seen before it is parked. "" when
// parking is off. The value is built from digits and fixed punctuation only, so
// the queries may inline it.
func (s *Store) parkCutoff() string {
	if s.parkDays <= 0 {
		return ""
	}
	return s.now().UTC().Add(-time.Duration(s.parkDays) * 24 * time.Hour).Format(time.RFC3339Nano)
}

// isParked applies the rule to one finding.
func isParked(cutoff, fixedVersion, firstSeen string) bool {
	return cutoff != "" && fixedVersion == "" && firstSeen != "" && firstSeen < cutoff
}

// OpenTotal is the host group count without the parked groups (what the host list and
// the host page show as open).
func (h HostSummary) OpenTotal() int { return h.VulnTotal - h.VulnParked }

// OpenHigh is VulnHigh without the parked groups.
func (h HostSummary) OpenHigh() int { return h.VulnHigh - h.VulnParkedHigh }

// OpenNoFix is VulnNoFix without the parked groups.
func (h HostSummary) OpenNoFix() int { return h.VulnNoFix - h.VulnParked }

// parkCutoffKept is parkCutoff for the CVE and findings views, with the clock cut to the hour (parkKeepStep). The kept
// reads of these views (dvmemo.go, vulnlive_kept.go) have the cutoff in their key; a cutoff that changes every minute
// made each of them miss once a minute (section 26 of docs/SCALE.md: one request in about 20 after a commit took 250 ms
// longer). A finding is parked up to one hour later than by parkCutoff, so it stays on the list a little longer: the safe
// direction for a threshold of days. With a clock set by SetClock the cutoff is exact.
func (s *Store) parkCutoffKept() string {
	if s.fakeClock {
		return s.parkCutoff()
	}
	if s.parkDays <= 0 {
		return ""
	}
	return s.now().UTC().Truncate(parkKeepStep).Add(-time.Duration(s.parkDays) * 24 * time.Hour).Format(time.RFC3339Nano)
}

// parkKeepStep is the step of the park cutoff of the kept reads.
const parkKeepStep = time.Hour
