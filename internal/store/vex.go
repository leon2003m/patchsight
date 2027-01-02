package store

import (
	"context"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Maintainer VEX statuses PatchSight keeps. Only not_affected and fixed lower a
// finding; affected and under_investigation are shown and change nothing.
const (
	VexNotAffected = "not_affected"
	VexFixed       = "fixed"
	VexAffected    = "affected"
	VexInvestigate = "under_investigation"
)

// DefaultVexEPSSFloor: a finding whose EPSS score is at or above it is never
// lowered by VEX (the maintainer may be wrong about something that is being
// exploited). The same number is the default of vex.epss_floor.
const DefaultVexEPSSFloor = 0.10

const (
	maxVexStatementRunes = 300
	maxVexSourceRunes    = 120
	maxVexURLBytes       = 300
)

// MaintainerVex is what a maintainer's VEX document says about one image
// finding. All text is untrusted (cleaned and capped before storing; the
// templates escape it).
type MaintainerVex struct {
	Status, Statement, Source, URL string
	// Lowered: the statement moved the finding to the lowest priority tier. It is
	// derived when the finding is read: never with KEV, high EPSS or a human
	// assessment of the finding, and not stored.
	Lowered bool
}

// VexStatusKnown reports whether s is a status PatchSight keeps.
func VexStatusKnown(s string) bool {
	switch s {
	case VexNotAffected, VexFixed, VexAffected, VexInvestigate:
		return true
	}
	return false
}

// VexStatusLabel is the fixed UI text of a status.
func VexStatusLabel(s string) string {
	switch s {
	case VexNotAffected:
		return "not affected"
	case VexFixed:
		return "fixed"
	case VexAffected:
		return "affected"
	case VexInvestigate:
		return "under investigation"
	}
	return "unknown"
}

// CleanVexText drops control characters and invalid UTF-8 and cuts to max runes.
func CleanVexText(s string, max int) string {
	var sb strings.Builder
	n := 0
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) {
			r = ' '
		}
		if n++; n > max {
			break
		}
		sb.WriteRune(r)
	}
	return strings.Join(strings.Fields(sb.String()), " ")
}

// CleanVexStatement, CleanVexSource and CleanVexURL are the cleaners for the
// stored text. The URL must be plain http(s) of sane charset, else "".
func CleanVexStatement(s string) string { return CleanVexText(s, maxVexStatementRunes) }
func CleanVexSource(s string) string    { return CleanVexText(s, maxVexSourceRunes) }
func CleanVexURL(s string) string {
	if len(s) > maxVexURLBytes || !strings.HasPrefix(s, "https://") {
		return ""
	}
	for _, c := range []byte(s) {
		if c <= ' ' || c >= 0x7f || c == '"' || c == '<' || c == '>' || c == '\\' || c == '\'' {
			return ""
		}
	}
	return s
}

// SetVEX switches the lowering of findings by maintainer VEX on and sets the EPSS
// floor (see DefaultVexEPSSFloor). Off (the default) nothing is lowered, even if
// statements are stored. Call it once at startup, before OpenReadPool. The error
// is the failure to bring the act-now flags of cve_agg in line with the floor;
// the flags are then stale, so the caller must not carry on as if they were current.
func (s *Store) SetVEX(on bool, epssFloor float64) error {
	s.vexOn = on
	if epssFloor <= 0 || epssFloor > 1 {
		epssFloor = DefaultVexEPSSFloor
	}
	s.vexEPSS = epssFloor
	if s.reader != nil {
		s.reader.vexOn, s.reader.vexEPSS = s.vexOn, s.vexEPSS
	}
	if s.path != "" { // the writer (a read pool has no path): the act-now flags of cve_agg follow the floor
		if err := s.refreshSummaryFloor(context.Background()); err != nil {
			return fmt.Errorf("refresh act-now flags for the EPSS floor: %w", err)
		}
	}
	return nil
}

// feedsLoadedSQL is true while both the KEV catalogue and the EPSS scores hold
// data. Without them (a first download that failed, a feed that is switched off)
// "not on KEV" and "low EPSS" are unknown, so nothing is lowered.
const feedsLoadedSQL = `EXISTS (SELECT 1 FROM kev) AND EXISTS (SELECT 1 FROM epss)`

// vexLoweredSQL is a SQL expression on a row of image_findings (columns vex_status
// and vuln_id, with the optional alias prefix p such as "i.") that is 1 when a
// stored statement lowers the finding: not_affected or fixed, both feeds have
// data, the CVE is not on CISA KEV and its EPSS score is below the floor. A human assessment is applied
// in Go where the host is known. "0" when the feature is off.
//
//nolint:unparam // p is the column prefix; "i." is the only alias in use today
func (s *Store) vexLoweredSQL(p string) string {
	if !s.vexOn {
		return "0"
	}
	return fmt.Sprintf(`(%[1]svex_status IN ('not_affected','fixed') AND %[3]s
 AND NOT EXISTS (SELECT 1 FROM kev WHERE kev.cve=%[1]svuln_id)
 AND NOT EXISTS (SELECT 1 FROM epss WHERE epss.cve=%[1]svuln_id AND epss.score>=%[2]g))`, p, s.vexEPSS, feedsLoadedSQL)
}

// vexOf builds the statement of a stored row (nil when there is none).
func vexOf(status, statement, source, url string, lowered bool) *MaintainerVex {
	if status == "" {
		return nil
	}
	return &MaintainerVex{Status: status, Statement: statement, Source: source, URL: url, Lowered: lowered}
}

// vexOverridden: a human assessment of the finding (any state that is not an
// active not_affected one, which already takes it out of the open list) always
// wins over a maintainer statement.
func vexOverridden(a *Assessment) bool { return a != nil }

func vexStatusOrEmpty(s string) string {
	if VexStatusKnown(s) {
		return s
	}
	return ""
}
