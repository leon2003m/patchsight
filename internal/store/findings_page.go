package store

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"sort"
	"strings"
)

// useFindingsListSQL lets the tests switch the SQL page of the list of one host off, to compare it with the old
// path (every group of the host is built in Go and sorted).
var useFindingsListSQL = true

// listFindingsPage serves ListFindingsScoped without a host from the
// maintained group tables instead of folding every finding in Go: the total is
// the count_rollup sum (host groups of the scope) minus the groups carrying an active
// not_affected assessment, and the page is a bounded top-N over finding_groups
// in the order of compareFinding (the representative row of a group is the one
// hostGroups keeps). Only the first limit groups are materialised.
func (s *Store) listFindingsPage(ctx context.Context, sc Scope, severity string, limit int) ([]Finding, int, error) {
	return s.listFindingsPageAfter(ctx, sc, severity, nil, limit)
}

// listFindingsPageAfter is listFindingsPage for the groups that sort after the
// cursor (nil = from the start). The total is always the number of all matching groups.
func (s *Store) listFindingsPageAfter(ctx context.Context, sc Scope, severity string, after *FindingCursor, limit int) ([]Finding, int, error) {
	return s.listFindingsPageHost(ctx, sc, "", severity, after, limit)
}

// listFindingsPageHost is listFindingsPageAfter for one host (host != "": the groups of that host, if it is in
// the scope). The page walks the index finding_groups_list (migration 0184) in the order of compareFinding
// and stops after the limit; the total of a host is one count over its groups.
func (s *Store) listFindingsPageHost(ctx context.Context, sc Scope, host, severity string, after *FindingCursor, limit int) ([]Finding, int, error) {
	now := s.nowStr()
	scope := sc.json()
	var n int
	if host == "" {
		var total sql.NullInt64
		if err := s.q().QueryRowContext(ctx, `SELECT SUM(n) FROM count_rollup c WHERE c.loc=0 AND c.sc IN (SELECT value FROM json_each(?2)) AND (?1='' OR c.severity=?1)`, severity, rollupScopesJSON(sc)).Scan(&total); err != nil {
			return nil, 0, err
		}
		var assessed int
		if err := s.q().QueryRowContext(ctx, `SELECT COUNT(*) FROM assessments a JOIN finding_groups g ON g.host=a.host AND g.vuln_id=a.vuln_id
 WHERE `+activeAssessSQL("a", "?3")+` AND (?1='' OR g.severity=?1) AND `+hostScopeSQL("g.host", "?2"), severity, scope, now).Scan(&assessed); err != nil {
			return nil, 0, err
		}
		n = int(total.Int64) - assessed
	} else if err := s.q().QueryRowContext(ctx, `SELECT COUNT(*) FROM finding_groups g WHERE g.host=?4 AND (?1='' OR g.severity=?1) AND `+hostScopeSQL("g.host", "?2")+
		` AND NOT EXISTS (SELECT 1 FROM assessments a WHERE a.host=g.host AND a.vuln_id=g.vuln_id AND `+activeAssessSQL("a", "?3")+`)`, severity, scope, now, host).Scan(&n); err != nil {
		return nil, 0, err
	}
	if limit <= 0 || n <= 0 {
		return nil, max(n, 0), nil
	}
	lo, hi := 0, 4 // the severity as a range of sevrank: the index of the order then starts at the right place
	if i := slices.Index(severityNames5[:], severity); i >= 0 {
		lo, hi = i, i
	}
	rows, err := queryAll(ctx, s.q(), `SELECT `+groupCols+` FROM finding_groups g
 WHERE (?1='' OR g.severity=?1) AND (?15='' OR g.host=?15) AND `+hostScopeSQL("g.host", "?2")+` AND NOT EXISTS (SELECT 1 FROM assessments a WHERE a.host=g.host AND a.vuln_id=g.vuln_id AND `+activeAssessSQL("a", "?3")+`)
 AND g.sevrank>=?6 AND g.sevrank BETWEEN ?16 AND ?17
 AND (?5=0 OR (g.sevrank, -g.remote_unauth, g.impact_rank, g.hasfix-1, g.host, g.pkg, g.vuln_id, g.installed, g.ecosystem)
   > (?6, -?7, ?8, -?9, ?10, ?11, ?12, ?13, ?14))
 ORDER BY g.sevrank, g.remote_unauth DESC, g.impact_rank, g.hasfix, g.host, g.pkg, g.vuln_id, g.installed, g.ecosystem LIMIT ?4`,
		func(r *sql.Rows, g *groupRow) error { return scanGroupRow(r, g) }, append(append([]any{severity, scope, now, limit}, after.args()...), host, lo, hi)...)
	if err != nil {
		return nil, 0, err
	}
	out := make([]Finding, len(rows))
	for i := range rows {
		out[i] = rows[i].Finding
	}
	return out, n, nil
}

// activeAssessSQL is "alias is the current not_affected package assessment and
// has not expired" (the Active flag of scanAssessment), now bound as nowParam.
func activeAssessSQL(alias, nowParam string) string {
	a := alias + "."
	return a + `image='' AND ` + a + `state='` + AssessNotAffected + `' AND NOT (` + a + `expires_at<>'' AND ` + a + `expires_at<=` + nowParam + `)
 AND ` + a + `id=(SELECT MAX(x.id) FROM assessments x WHERE x.host=` + a + `host AND x.image=` + a + `image AND x.vuln_id=` + a + `vuln_id)`
}

// FindingCursor is the position of a finding in the order of ListFindingsScoped
// (severity, remote unauthenticated first, impact, no fix first, host, package,
// id, installed version, ecosystem). A page that starts after it needs no rows
// before it: the keyset replacement for an offset.
type FindingCursor struct {
	SevRank, ImpactRank          int
	Remote, NoFix                bool
	Host, Pkg, VulnID, Installed string
	Ecosystem                    string
}

// CursorOf is the position of f.
func CursorOf(f Finding) FindingCursor {
	return FindingCursor{SevRank: rankOf(severityRank, f.Severity), ImpactRank: impactRank(f.Impact), Remote: f.RemoteUnauth, NoFix: f.FixedVersion == "",
		Host: f.Host, Pkg: f.Pkg, VulnID: f.VulnID, Installed: f.Installed, Ecosystem: f.Ecosystem}
}

// args are the bound values ?5..?14 of the cursor condition (?5 = 0: no cursor).
func (c *FindingCursor) args() []any {
	if c == nil {
		return []any{0, 0, 0, 0, 0, "", "", "", "", ""}
	}
	return []any{1, c.SevRank, b2i(c.Remote), c.ImpactRank, b2i(c.NoFix), c.Host, c.Pkg, c.VulnID, c.Installed, c.Ecosystem}
}

func cmpCursor(a, b FindingCursor) int {
	return cmp.Or(cmp.Compare(a.SevRank, b.SevRank), cmp.Compare(b2i(b.Remote), b2i(a.Remote)), cmp.Compare(a.ImpactRank, b.ImpactRank),
		cmp.Compare(b2i(b.NoFix), b2i(a.NoFix)), strings.Compare(a.Host, b.Host), strings.Compare(a.Pkg, b.Pkg), strings.Compare(a.VulnID, b.VulnID),
		strings.Compare(a.Installed, b.Installed), strings.Compare(a.Ecosystem, b.Ecosystem))
}

// ListFindingsAfterScoped is ListFindingsScoped for the groups after the cursor
// (nil = from the start), at most limit of them, plus the total number of groups
// matching. It reads no row before the cursor for the whole-fleet list.
func (s *Store) ListFindingsAfterScoped(ctx context.Context, sc Scope, host, severity string, after *FindingCursor, limit int) ([]Finding, int, error) {
	if host == "" || useFindingsListSQL {
		return s.listFindingsPageHost(ctx, sc, host, severity, after, limit)
	}
	f := FindingFilter{Host: host, Severity: severity}
	f.scope = sc
	all, err := s.hostGroups(ctx, f)
	if err != nil {
		return nil, 0, err
	}
	gs, _ := splitAssessed(all)
	slices.SortFunc(gs, func(a, b Finding) int { return cmpCursor(CursorOf(a), CursorOf(b)) })
	total := len(gs)
	if after != nil {
		gs = gs[sort.Search(len(gs), func(i int) bool { return cmpCursor(CursorOf(gs[i]), *after) > 0 }):]
	}
	if len(gs) > limit {
		gs = gs[:limit]
	}
	return gs, total, nil
}

var severityNames5 = [5]string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}
