package store

import (
	"context"
	"database/sql"
)

// The header of the CVE page (docs/SCALE.md, section 39): the numbers and the sample row above the table "Affected here".
//
// The page used to read the 1000 most urgent findings of the CVE and fold them (270 ms for the biggest CVE of the 1.5M
// fleet). The numbers come from the counts of the list and one grouped read of the stored rows of the CVE, and the sample
// from the first rows. A CVE that has an assessment keeps the read of 1000 rows: its assessments table is built from the
// rows that carry them.

// CVEHeadRows is how many rows the header reads when the CVE has no assessment.
const CVEHeadRows = 20

// CVEHeadWide is the most rows the header reads when the CVE has an assessment.
const CVEHeadWide = 1000

// CVEHead is the header data of a CVE in a scope.
type CVEHead struct {
	// Rows are the most urgent open rows (at most CVEHeadRows, or CVEHeadWide with an assessment), Assessed the rows
	// with a not-affected assessment (all of them).
	Rows, Assessed []ListedFinding
	// Open is the number of open findings, Hosts the number of hosts with a finding or an assessed row.
	Open, Hosts int
	// WorstTier is the most urgent tier of the open findings (the last tier when there is none), WorstSeverity the highest
	// severity of all rows ("" when there is none).
	WorstTier, WorstSeverity string
	// WithFix and NoFix count the open findings by fixed version.
	WithFix, NoFix int
	// RemoteUnauth: a finding is reachable over the network without login. HasDeb: a host package of a deb host.
	RemoteUnauth, HasDeb bool
	// Wide: the numbers were folded from 1000 rows (the CVE has an assessment).
	Wide bool
}

// useCVEHeadFast lets the tests read the header from the rows alone.
var useCVEHeadFast = true

// CVEHeadScoped reads the header data of the CVE id in sc.
func (s *Store) CVEHeadScoped(ctx context.Context, sc Scope, id string) (CVEHead, error) {
	has := true
	if useCVEHeadFast {
		var err error
		if has, err = s.queryPositive(ctx, `SELECT EXISTS (SELECT 1 FROM assessments WHERE vuln_id=?1)`, id); err != nil {
			return CVEHead{}, err
		}
	}
	if has {
		l, err := s.ListCombinedScoped(ctx, sc, CombinedFilter{CVE: id}, CVEHeadWide)
		if err != nil {
			return CVEHead{}, err
		}
		return headFromRows(l), nil
	}
	l, err := s.ListCombinedScoped(ctx, sc, CombinedFilter{CVE: id}, CVEHeadRows)
	if err != nil {
		return CVEHead{}, err
	}
	h := CVEHead{Rows: l.Findings, Assessed: l.Assessed, Open: l.Total, WithFix: l.FixCounts.Available(), NoFix: l.FixCounts.None, WorstTier: Tiers[len(Tiers)-1]}
	for _, t := range Tiers {
		if c := l.Counts[t]; c.Host+c.Container > 0 {
			h.WorstTier = t
			break
		}
	}
	type hostRow struct {
		host     string
		sev, rem int
		deb      bool
	}
	scan := func(r *sql.Rows, x *hostRow) error { return r.Scan(&x.host, &x.sev, &x.rem, &x.deb) }
	hosts, err := queryAll(ctx, s.q(), `SELECT g.host,MIN(g.sevrank),MAX(g.remote_unauth),MAX(g.ecosystem='deb') FROM finding_groups g
 WHERE g.vuln_id=?1 AND `+hostScopeSQL("g.host", "?2")+` GROUP BY g.host`, scan, id, sc.json())
	if err != nil {
		return h, err
	}
	ctrs, err := queryAll(ctx, s.q(), `SELECT c.host,MIN(i.sevrank),MAX(i.remote_unauth),0 FROM image_findings i
 CROSS JOIN image_scans s ON s.digest=i.digest AND s.ok=1 CROSS JOIN containers c ON c.image_digest=i.digest AND c.ref_ok=1
 WHERE i.vuln_id=?1 AND `+hostScopeSQL("c.host", "?2")+` GROUP BY c.host`, scan, id, sc.json())
	if err != nil {
		return h, err
	}
	seen := map[string]bool{}
	worst := len(severityNames)
	for _, x := range append(hosts, ctrs...) {
		seen[x.host] = true
		worst = min(worst, x.sev)
		h.RemoteUnauth = h.RemoteUnauth || x.rem == 1
		h.HasDeb = h.HasDeb || x.deb
	}
	h.Hosts = len(seen)
	if worst < len(severityNames) {
		h.WorstSeverity = severityNames[worst]
	}
	return h, nil
}

// severityNames orders the severities of a finding by rank (0 is the most severe), as sevrank stores them.
var severityNames = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}

// headFromRows folds the header numbers from the rows of the list (the open rows and the assessed ones).
func headFromRows(l CombinedList) CVEHead {
	h := CVEHead{Rows: l.Findings, Assessed: l.Assessed, Open: l.Total, WorstTier: Tiers[len(Tiers)-1], Wide: true}
	hosts := map[string]bool{}
	worst := len(severityNames)
	note := func(f *ListedFinding) {
		hosts[f.Host] = true
		for i, n := range severityNames {
			if n == f.Severity {
				worst = min(worst, i)
			}
		}
		if f.Container == "" && f.Ecosystem == "deb" {
			h.HasDeb = true
		}
	}
	for i := range l.Findings {
		f := &l.Findings[i]
		note(f)
		h.RemoteUnauth = h.RemoteUnauth || f.RemoteUnauth
		if TierRank(f.Priority()) < TierRank(h.WorstTier) {
			h.WorstTier = f.Priority()
		}
		if f.FixedVersion != "" {
			h.WithFix++
		} else {
			h.NoFix++
		}
	}
	for i := range l.Assessed {
		note(&l.Assessed[i])
	}
	h.Hosts = len(hosts)
	if worst < len(severityNames) {
		h.WorstSeverity = severityNames[worst]
	}
	return h
}

// FirstText returns the first non-empty value that pick gives for the open rows, then the assessed ones.
func (h CVEHead) FirstText(pick func(*ListedFinding) string) string {
	for _, rows := range [][]ListedFinding{h.Rows, h.Assessed} {
		for i := range rows {
			if v := pick(&rows[i]); v != "" {
				return v
			}
		}
	}
	return ""
}
