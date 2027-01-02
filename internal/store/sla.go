package store

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// The SLA clock (docs/CONFIG.md, [sla]). It measures how long a finding that has a fix stays open.
// It never blocks or changes anything. It reads the patch history, so it needs [history].
//
// A host finding (one open finding_life) is overdue when all of this is true:
//
//   - A fix exists now (fixed_version is set) and the history saw it (fix_at is set). A finding with
//     no fix is never overdue.
//   - The clock start is the latest of: fix_at (the scan that first showed a fixed version; for a
//     finding that was open before recording began it is its first_seen, flagged as an
//     approximation, never an invented time), tier_at (the scan that last changed the tier) and,
//     for a CVE on KEV, the time the KEV interval opened (cve_flag_history). So a change of tier
//     and a new KEV entry restart the clock.
//   - The newest assessment of the finding is not a current not_affected. While it is current the
//     finding is exempt. When it has expired, the clock starts again at the expiry time.
//   - The limit of the tier has passed since the clock start. The SLA tier is act-now (tier "now"
//     or on KEV), high (tier "soon") or rest (the others).
//
// The scan and NVD by CPE (os and nvd-cpe) can both have an open life with a fix for one CVE and
// package (an inferred fix of the scan does not make the NVD finding redundant). They are one finding:
// the one that is due first counts, the other is left out.
//
// Parked findings have no fix, so they are exempt by the first rule. Container image findings follow
// the same rules in sla_image.go and are reported apart.
//
// Speed: most findings need no exception. They are counted from the index fl_sla (tier, clock start)
// without a join. The few exceptions (CVEs on KEV, findings with an assessment, findings that both
// sources have) are computed in full and replace their count from the index.

// SLATiers is the number of SLA tiers: act-now, high, rest.
const SLATiers = 3

// OverdueItem is one overdue finding.
type OverdueItem struct {
	VulnID, Host, Title string
	Tier                int // SLA tier (0 act-now, 1 high, 2 rest)
	Days                int // whole days past the limit
}

// Overdue is the overdue summary of a scope.
type Overdue struct {
	Total  int // overdue findings (one per host and CVE source package)
	ByTier [SLATiers]int
	Items  []OverdueItem // the most overdue findings, most urgent tier first
}

// slaPred is the condition of a life that can be overdue at all (l is finding_life).
const slaPred = `l.closed_at IS NULL AND l.fix_at IS NOT NULL AND l.fixed_version<>''`

// slaExceptions is the CTE e: the lives that need the full computation, with their naive and exact
// class and time over the limit. ?2 nowStr(), ?3 unix now, ?4 to ?6 the limits in seconds.
// scope is the scope condition on h.name ("1" for all hosts). paused lives are not overdue in the
// exact count: assessed as not_affected, or the later due one of a pair of sources.
func slaExceptions(scope string) string {
	const cols = `l.id AS id, h.name AS host, l.host_id AS host_id, l.ecosystem AS eco, l.gs AS gs, l.pkg AS pkg, l.vuln_id AS vuln_id, l.sla_at AS sla_at, l.tier_rank AS tier_rank`
	// due is the time a life is due: the clock start (with KEV and an expired assessment) plus the limit.
	due := func(sla, cls string) string {
		return `MAX(` + sla + `, m.kev_at, m.freed)+` + slaLim(cls)
	}
	// twin: the other source has an open life with a fix for the CVE and package that is due first
	twin := `EXISTS (SELECT 1 FROM finding_life b INDEXED BY fl_open WHERE b.host_id=m.host_id
   AND b.ecosystem=CASE m.eco WHEN '` + EcoOS + `' THEN '` + EcoNVDCPE + `' WHEN '` + EcoNVDCPE + `' THEN '` + EcoOS + `' END
   AND b.vuln_id=m.vuln_id AND b.closed_at IS NULL AND (b.gs=m.gs OR b.pkg=m.pkg) AND b.fix_at IS NOT NULL AND b.fixed_version<>''
   AND (` + due("b.sla_at", `CASE WHEN m.on_kev THEN 0 ELSE MIN(b.tier_rank,2) END`) + `, b.id) < (` + due("m.sla_at", "m.ecls") + `, m.id))`
	return `e AS MATERIALIZED (
 SELECT id, host, vuln_id, ncls, ?3-sla_at-` + slaLim("ncls") + ` AS nover,
  ecls, ?3-MAX(sla_at, kev_at, freed)-` + slaLim("ecls") + ` AS eover,
  exp>?2 OR ` + twin + ` AS paused
 FROM (
  SELECT id, host, host_id, eco, gs, pkg, vuln_id, sla_at, MIN(tier_rank,2) AS ncls, on_kev, kev_at, exp,
   CASE WHEN tier_rank=0 OR on_kev THEN 0 ELSE MIN(tier_rank,2) END AS ecls,
   CASE WHEN exp<>'' AND exp<=?2 THEN CAST(strftime('%s',exp) AS INTEGER) ELSE 0 END AS freed
  FROM (
   SELECT r.*, r.vuln_id IN (SELECT cve FROM kev) AS on_kev,
    CASE WHEN r.vuln_id IN (SELECT cve FROM kev) THEN COALESCE((SELECT MAX(f.from_at) FROM cve_flag_history f WHERE f.vuln_id=r.vuln_id AND f.flag='kev' AND f.to_at IS NULL),0) ELSE 0 END AS kev_at,
    COALESCE((SELECT CASE WHEN a.state='not_affected' THEN a.expires_at ELSE '' END FROM assessments a
     WHERE a.host=r.host AND a.image='' AND a.vuln_id=r.vuln_id ORDER BY a.id DESC LIMIT 1),'') AS exp
   FROM (
    SELECT ` + cols + `
    FROM kev k CROSS JOIN finding_life l INDEXED BY fl_vuln ON l.vuln_id=k.cve AND ` + slaPred + `
    CROSS JOIN hist_hosts h ON h.id=l.host_id AND ` + scope + `
    UNION
    SELECT ` + cols + `
    FROM (SELECT DISTINCT host, vuln_id FROM assessments WHERE image='') a
    CROSS JOIN hist_hosts h ON h.name=a.host AND ` + scope + `
    CROSS JOIN finding_life l INDEXED BY fl_open_vuln ON l.host_id=h.id AND l.vuln_id=a.vuln_id AND ` + slaPred + `
    UNION
    SELECT ` + cols + `
    FROM hist_hosts h CROSS JOIN finding_life n INDEXED BY fl_open ON n.host_id=h.id AND n.ecosystem='` + EcoNVDCPE + `' AND n.closed_at IS NULL
    CROSS JOIN finding_life o INDEXED BY fl_open ON o.host_id=n.host_id AND o.ecosystem='` + EcoOS + `' AND o.vuln_id=n.vuln_id AND o.closed_at IS NULL AND (o.gs=n.gs OR o.pkg=n.pkg)
    CROSS JOIN finding_life l ON l.id IN (n.id, o.id) AND ` + slaPred + `
    WHERE ` + scope + `
   ) r
  )
 ) m
)`
}

// slaScope is the scope condition on the host name column h.name.
func slaScope(sc Scope) string {
	c := "1"
	if !sc.All || sc.host != "" {
		c = sc.cond("h.name", "?1")
	}
	if sc.noParked {
		c += " AND " + notParkedSQL("h")
	}
	return c
}

// slaParams is the first CTE of every SLA query. It names ?1 to ?6 before any named value (the host
// of a one-host scope, the page limit), so that the numbers of the numbered values stay what they are.
const slaParams = `slaparams AS (SELECT ?1, ?2, ?3, ?4, ?5, ?6),
`

// slaSrc is what differs between the two sources of the clock: the host finding lives and the
// container image finding lives. idx is the index of the open lives with a fix (tier, clock start),
// tbl the table, in the scope condition on the life l, exc the CTE e of the exceptions and name the column that
// names where the finding is (host name or image repository, once joined by the list query).
type slaSrc struct {
	tbl, idx, in, exc, name string
	// pred is the condition of a life that can be overdue at all (slaPred; for image lives slaImagePred).
	pred string
	// walk gives, for a sort key of the text columns (cve, where, pkg, fixed) and a direction (" ASC" or " DESC"),
	// the FROM part that reads the lives in the order of that key from an index, the ORDER BY and an extra condition.
	walk func(key, dir string) (from, order, where string)
}

func slaHostSrc(sc Scope) slaSrc {
	return slaSrc{"finding_life", "fl_sla", slaHostIn(sc), slaExceptions(slaScope(sc)), "h.name", slaPred, func(key, dir string) (string, string, string) {
		if key == "where" { // the hosts by name, the lives of a host by CVE (fl_open_vuln: host, CVE)
			return `hist_hosts h CROSS JOIN finding_life l INDEXED BY fl_open_vuln ON l.host_id=h.id`, `h.name` + dir + `, l.vuln_id` + dir, slaScope(sc)
		}
		idx, col := slaWalkIndex(key, "fl_k_")
		return `finding_life l INDEXED BY ` + idx + ` JOIN hist_hosts h ON h.id=l.host_id`, col + dir, slaHostIn(sc)
	}}
}

// slaWalkIndex is the index and the column of a text sort key; prefix is fl_k_ or il_k_. The CVE index of the
// image lives is il_open_vuln, made for the KEV lookup.
func slaWalkIndex(key, prefix string) (idx, col string) {
	switch key {
	case "cve":
		if prefix == "il_k_" {
			return "il_open_vuln", "l.vuln_id"
		}
		return prefix + "cve", "l.vuln_id"
	case "pkg":
		return prefix + "pkg", "l.pkg"
	}
	return prefix + "fixed", "l.fixed_version"
}

// slaArgs are the bound values of the SLA queries: ?1 scope, ?2 now as text, ?3 now, ?4 to ?6 the limits
// in seconds, then extra.
func (s *Store) slaArgs(sc Scope, days [SLATiers]int, extra ...any) []any {
	now := s.slaNow()
	return sc.with(append([]any{sc.json(), now.Format(expiryLayout), now.Unix(),
		int64(days[0]) * 86400, int64(days[1]) * 86400, int64(days[2]) * 86400}, extra...)...)
}

// slaNow is the clock of the SLA reads, cut to the minute: the kept totals (overdueCount) have it in their key, and
// a clock that changes every request would make each of them miss. A finding is overdue, and an assessment expires,
// up to one minute later than by the exact clock. With a clock set by SetClock it is exact.
func (s *Store) slaNow() time.Time {
	if s.fakeClock {
		return s.now().UTC()
	}
	return s.now().UTC().Truncate(time.Minute)
}

// OverdueScoped returns the findings of the scope that are past the SLA limit. days are the limits
// in days for the act-now, high and rest tier. It reads the open finding lives, so it is empty
// while [history] is off. limit caps Items (0 = no items).
func (s *Store) OverdueScoped(ctx context.Context, sc Scope, days [SLATiers]int, limit int) (Overdue, error) {
	sc, err := s.skipParked(ctx, sc)
	if err != nil {
		return Overdue{}, err
	}
	o, err := s.overdueCount(ctx, slaSummarySQL(slaHostSrc(sc)), sc, days)
	if err != nil || limit <= 0 || o.Total == 0 {
		return o, err
	}
	o.Items, err = queryAll(ctx, s.q(), slaItemsSQL(sc), func(r *sql.Rows, c *OverdueItem) error {
		return r.Scan(&c.VulnID, &c.Host, &c.Title, &c.Tier, &c.Days)
	}, s.slaArgs(sc, days, sql.Named("pwlimit", limit))...)
	return o, err
}

// overdueCount runs a summary query (slaSummarySQL) and adds up the counts per tier.
func (s *Store) overdueCount(ctx context.Context, query string, sc Scope, days [SLATiers]int, named ...any) (Overdue, error) {
	args := s.slaArgs(sc, days, named...)
	// kept until the next commit: the result depends on the stored tables and on the values in the key (scope, clock, limits)
	return memoAtVersion(ctx, s, "sla:"+query+fmt.Sprint(args...), func() (Overdue, error) { return s.overdueCountRun(ctx, query, args) })
}

func (s *Store) overdueCountRun(ctx context.Context, query string, args []any) (Overdue, error) {
	var o Overdue
	rows, err := s.q().QueryContext(ctx, query, args...)
	if err != nil {
		return o, err
	}
	defer rows.Close() // every return path; the early Close frees the single pool connection
	for rows.Next() {
		var cls, n int
		var src string
		if err := rows.Scan(&cls, &src, &n); err != nil {
			_ = rows.Close()
			return o, err
		}
		if src == "x" || src == "b" {
			o.ByTier[cls] += n
		} else {
			o.ByTier[cls] -= n
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return o, err
	}
	_ = rows.Close()
	for _, n := range o.ByTier {
		o.Total += n
	}
	return o, nil
}

// slaHostIn is the scope condition on the life l (by host id).
func slaHostIn(sc Scope) string {
	if sc.All && sc.host == "" && !sc.noParked {
		return "1"
	}
	return `l.host_id IN (SELECT h.id FROM hist_hosts h WHERE ` + slaScope(sc) + `)`
}

// slaRanks are the tier ranks of the life: now, soon, plan, watch and unknown (store.TierRank).
// The rest SLA tier is every rank from 2 up. One equality seek per rank keeps the query on fl_sla.
const slaRanks = 5

// slaUnion joins one subquery per tier rank.
func slaUnion(one func(rank int) string) string {
	parts := make([]string, slaRanks)
	for r := range parts {
		parts[r] = one(r)
	}
	return strings.Join(parts, ` UNION ALL `)
}

// slaSummarySQL counts per tier: the index count of every tier ('b'), minus the exceptions as the
// index counts them ('n'), plus the exceptions as computed in full ('x').
func slaSummarySQL(src slaSrc) string {
	base := func(rank int) string {
		cls := min(rank, 2)
		return `SELECT ` + strconv.Itoa(cls) + ` AS cls, 'b' AS src, COUNT(*) AS n FROM ` + src.tbl + ` l INDEXED BY ` + src.idx + ` WHERE ` + src.pred +
			` AND l.tier_rank=` + strconv.Itoa(rank) + ` AND l.sla_at<=?3-?` + strconv.Itoa(4+cls) + ` AND ` + src.in
	}
	return `WITH ` + slaParams + src.exc + ` ` + slaUnion(base) +
		` UNION ALL SELECT ncls, 'n', COUNT(*) FROM e WHERE nover>0 GROUP BY ncls` +
		` UNION ALL SELECT ecls, 'x', COUNT(*) FROM e WHERE eover>0 AND NOT paused GROUP BY ecls`
}

// slaItemsSQL lists the most overdue findings: the exceptions in full and, per tier, the oldest
// clock starts of the index that are no exception.
func slaItemsSQL(sc Scope) string {
	hostIn := slaHostIn(sc)
	top := func(rank int) string {
		cls := min(rank, 2)
		return `SELECT * FROM (SELECT ` + strconv.Itoa(cls) + ` AS cls, ?3-l.sla_at-?` + strconv.Itoa(4+cls) + ` AS over, l.host_id AS host_id, l.vuln_id AS vuln_id
 FROM finding_life l INDEXED BY fl_sla WHERE ` + slaPred + ` AND l.tier_rank=` + strconv.Itoa(rank) + ` AND l.sla_at<=?3-?` + strconv.Itoa(4+cls) +
			` AND ` + hostIn + ` AND l.id NOT IN (SELECT id FROM e) ORDER BY l.sla_at LIMIT @pwlimit)`
	}
	return `WITH ` + slaParams + slaExceptions(slaScope(sc)) + `
 SELECT t.vuln_id, t.host, COALESCE((SELECT g.title FROM finding_groups g WHERE g.host=t.host AND g.vuln_id=t.vuln_id LIMIT 1),''), t.cls, t.over/86400 FROM (
  SELECT ecls AS cls, eover AS over, host, vuln_id FROM e WHERE eover>0 AND NOT paused
  UNION ALL SELECT cls, over, (SELECT name FROM hist_hosts WHERE id=host_id), vuln_id FROM (` +
		slaUnion(top) + `)
 ) t ORDER BY t.cls, t.over DESC, t.vuln_id, t.host LIMIT @pwlimit`
}
