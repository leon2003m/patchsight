package store

// Patch history, fleet pages (docs/HISTORY-DESIGN.md section 4, step H9):
//
//   - HistoryWeek / HistoryWeekPackages: "what changed in week W" per host
//     (daily_host_activity, host_events) and the packages changed on most hosts
//     (pkg_changes through pkg_changes_time).
//   - HistoryTrends: open findings per tier over time (daily_counts), opened vs
//     fixed per week (daily_host_activity) and hosts with act-now findings
//     (daily_host_counts, one snapshot day per week).
//
// Rules shared with the other history reads: the tenant scope is applied through
// hist_hosts.tenant_id (daily_counts through its own sc column, which holds the
// tenant or '*'); an empty scope reads nothing; every value is a bound
// parameter; a day without a snapshot stays missing, it is never filled in.
// Weeks are ISO weeks in UTC: Monday 00:00 to the next Monday.

import (
	"context"
	"database/sql"
	"encoding/json"
	"sort"
	"strconv"
)

// histHostIn is the SQL "host id column is in scope" with the scope bound as n.
func histHostIn(col, n string) string {
	return `(` + n + `='null' OR ` + col + ` IN (SELECT id FROM hist_hosts WHERE tenant_id IN (SELECT value FROM json_each(` + n + `))))`
}

// HistWeekStart is the Monday 00:00 UTC (unix seconds) of the week of t.
func HistWeekStart(t int64) int64 {
	d := t / 86400
	if t < 0 && t%86400 != 0 {
		d--
	}
	return (d - ((d%7)+7+3)%7) * 86400 // day 0 (1970-01-01) is a Thursday
}

// HistWeekHost is one host's week.
type HistWeekHost struct {
	Host                            string
	Pkgs, Fixed, Opened, Runs, Gaps int
}

// HistWeek is the per-host table of one week (hosts with no activity are left out).
type HistWeek struct {
	Start, End     int64 // [Start, End)
	RecordingSince int64
	Hosts          []HistWeekHost
	HostsInScope   int
}

// HistoryWeek reads the per-host activity of the week that starts at weekStart
// (a Monday 00:00 UTC). Runs are rollout events in the week; gaps are inventory
// or scan gaps that overlap the week.
func (s *Store) HistoryWeek(ctx context.Context, sc Scope, weekStart int64) (*HistWeek, error) {
	out := &HistWeek{Start: weekStart, End: weekStart + 7*86400}
	if sc.Empty() {
		return out, nil
	}
	var err error
	if out.RecordingSince, err = s.histRecordingSince(ctx); err != nil {
		return nil, err
	}
	j := sc.json()
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM hist_hosts h WHERE ?1>=0 AND ?2>=0 AND `+histScopeCond, 0, 0, j).Scan(&out.HostsInScope); err != nil { // #nosec G202 -- constant fragment
		return nil, err
	}
	byID := map[int64]*HistWeekHost{}
	type row struct {
		id      int64
		name    string
		a, b, c int
	}
	read := func(q string, args ...any) ([]row, error) {
		return queryAll(ctx, s.db, q, func(r *sql.Rows, v *row) error { return r.Scan(&v.id, &v.name, &v.a, &v.b, &v.c) }, args...)
	}
	get := func(r row) *HistWeekHost {
		h := byID[r.id]
		if h == nil {
			h = &HistWeekHost{Host: r.name}
			byID[r.id] = h
		}
		return h
	}
	d0, d1 := weekStart/86400, out.End/86400
	act, err := read(`SELECT a.host_id, h.name, SUM(a.pkg_changed), SUM(a.fixed), SUM(a.opened)
 FROM daily_host_activity a JOIN hist_hosts h ON h.id = a.host_id
 WHERE a.day >= ?1 AND a.day < ?2 AND `+histScopeCond+` GROUP BY a.host_id`, d0, d1, j) // #nosec G202 -- constant fragment
	if err != nil {
		return nil, err
	}
	for _, r := range act {
		h := get(r)
		h.Pkgs, h.Fixed, h.Opened = r.a, r.b, r.c
	}
	// the two counts below ride in column a; b and c are constants
	runs, err := read(`SELECT e.host_id, h.name, COUNT(*), 0, 0 FROM host_events e JOIN hist_hosts h ON h.id = e.host_id
 WHERE e.kind = 'rollout' AND e.at >= ?1 AND e.at < ?2 AND `+histScopeCond+` GROUP BY e.host_id`, weekStart, out.End, j) // #nosec G202 -- constant fragment
	if err != nil {
		return nil, err
	}
	for _, r := range runs {
		get(r).Runs = r.a
	}
	gaps, err := read(`SELECT e.host_id, h.name, COUNT(*), 0, 0 FROM host_events e JOIN hist_hosts h ON h.id = e.host_id
 WHERE e.kind LIKE 'gap_%' AND e.at < ?2 AND (e.until_at IS NULL OR e.until_at >= ?1) AND `+histScopeCond+` GROUP BY e.host_id`, weekStart, out.End, j) // #nosec G202 -- constant fragment
	if err != nil {
		return nil, err
	}
	for _, r := range gaps {
		get(r).Gaps = r.a
	}
	for _, h := range byID {
		out.Hosts = append(out.Hosts, *h)
	}
	sort.Slice(out.Hosts, func(i, k int) bool { return out.Hosts[i].Host < out.Hosts[k].Host })
	return out, nil
}

// HistWeekPkg is one package changed in the week.
type HistWeekPkg struct {
	Name           string
	Hosts, Changes int
}

// HistWeekPkgs is one page of the packages table with the total of the week.
type HistWeekPkgs struct {
	Rows  []HistWeekPkg
	Total int
}

// Sort keys of HistoryWeekPackages (HistSortPkg is the package name).
const (
	HistSortHosts   = "hosts"
	HistSortChanges = "changes"
)

// HistoryWeekPackages lists the packages changed in the week, grouped by name,
// sorted and paged in SQL over all of them (default: on most hosts first).
func (s *Store) HistoryWeekPackages(ctx context.Context, sc Scope, weekStart int64, l HistList) (HistWeekPkgs, error) {
	var out HistWeekPkgs
	if sc.Empty() {
		return out, nil
	}
	ord := l.orderBy(map[string]string{HistSortPkg: "name", HistSortHosts: "hosts", HistSortChanges: "changes"}, HistSortHosts, "name")
	lim, off := l.limit()
	q := `SELECT name, hosts, changes, COUNT(*) OVER () FROM (
 SELECT name, COUNT(DISTINCT host_id) AS hosts, COUNT(*) AS changes FROM pkg_changes
 WHERE observed_at >= ?1 AND observed_at < ?2 AND ` + histHostIn("host_id", "?3") + ` GROUP BY name)` + ord + ` LIMIT ?4 OFFSET ?5` // #nosec G202 -- ord is built from a whitelist, the scope fragment is constant
	rows, err := s.db.QueryContext(ctx, q, weekStart, weekStart+7*86400, sc.json(), lim, off)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var p HistWeekPkg
		if err := rows.Scan(&p.Name, &p.Hosts, &p.Changes, &out.Total); err != nil {
			return out, err
		}
		out.Rows = append(out.Rows, p)
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	if len(out.Rows) == 0 && off > 0 { // page past the end: the total is still wanted
		err := s.db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT name) FROM pkg_changes WHERE observed_at >= ?1 AND observed_at < ?2 AND `+
			histHostIn("host_id", "?3"), weekStart, weekStart+7*86400, sc.json()).Scan(&out.Total) // #nosec G202 -- constant fragment
		return out, err
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Trends

// HistTrendDay is the open findings of one snapshot day by tier (host and
// container findings together). Tier[3] holds findings without a tier.
type HistTrendDay struct {
	Day  int64 // unix seconds, 00:00 UTC
	Tier [4]int
}

// Total is the sum of all tiers.
func (d HistTrendDay) Total() int { return d.Tier[0] + d.Tier[1] + d.Tier[2] + d.Tier[3] }

// HistTrendWeek is one week of the trend: lives opened and fixed (all days of
// the week, from daily_host_activity), the last snapshot day of the week and the
// number of hosts with act-now findings on it.
type HistTrendWeek struct {
	Start         int64
	Opened, Fixed int
	// KernelOpened and KernelFixed are the part of Opened and Fixed that sits in kernel
	// packages (a kernel update closes thousands of CVEs in one week).
	KernelOpened, KernelFixed int
	Snapshot                  int64 // unix start of the last snapshot day in the week (0 = none)
	Tier                      [4]int
	ActNowHosts               int
}

// HistTrends is the data of the trends page.
type HistTrends struct {
	RecordingSince int64
	From, To       int64 // unix seconds, [From, To)
	Days           []HistTrendDay
	Weeks          []HistTrendWeek
}

// HistoryTrends reads the trend of [from, to) (unix seconds; from <= 0 = since
// the first snapshot). Days without a snapshot are absent from Days; Weeks lists
// every week of the range, with Snapshot 0 when none was taken.
func (s *Store) HistoryTrends(ctx context.Context, sc Scope, from, to int64) (*HistTrends, error) {
	return memoDo(ctx, s.memo, "trends|"+sc.json()+"|"+strconv.FormatInt(from, 10)+"|"+strconv.FormatInt(to, 10), func(ctx context.Context) (*HistTrends, error) {
		return s.historyTrends(ctx, sc, from, to)
	})
}

func (s *Store) historyTrends(ctx context.Context, sc Scope, from, to int64) (*HistTrends, error) {
	out := &HistTrends{From: from, To: to}
	if sc.Empty() {
		return out, nil
	}
	var err error
	if out.RecordingSince, err = s.histRecordingSince(ctx); err != nil {
		return nil, err
	}
	j := sc.json()
	from = max(from, 0)
	d0, d1 := from/86400, (to+86399)/86400
	scCond := `((?3='null' AND sc='*') OR (?3<>'null' AND sc IN (SELECT value FROM json_each(?3))))`
	type dayRow struct {
		day     int64
		tier, n int
	}
	drs, err := queryAll(ctx, s.db, `SELECT day, tier_rank, SUM(n) FROM daily_counts WHERE day >= ?1 AND day < ?2 AND `+scCond+` GROUP BY day, tier_rank ORDER BY day`,
		func(r *sql.Rows, v *dayRow) error { return r.Scan(&v.day, &v.tier, &v.n) }, d0, d1, j) // #nosec G202 -- constant fragment
	if err != nil {
		return nil, err
	}
	for _, r := range drs {
		if len(out.Days) == 0 || out.Days[len(out.Days)-1].Day != r.day*86400 {
			out.Days = append(out.Days, HistTrendDay{Day: r.day * 86400})
		}
		out.Days[len(out.Days)-1].Tier[min(max(r.tier, 0), 3)] += r.n
	}
	// the week grid: from the first week with data (or the range start) to the week of `to`
	first := max(from, out.RecordingSince)
	if len(out.Days) > 0 && (first == 0 || out.Days[0].Day < first) {
		first = out.Days[0].Day
	}
	if first == 0 || first >= to {
		return out, nil
	}
	w0, wl := HistWeekStart(first), HistWeekStart(to-1)
	idx := map[int64]int{}
	for w := w0; w <= wl; w += 7 * 86400 {
		idx[w] = len(out.Weeks)
		out.Weeks = append(out.Weeks, HistTrendWeek{Start: w})
	}
	for _, d := range out.Days {
		if i, ok := idx[HistWeekStart(d.Day)]; ok && d.Day >= out.Weeks[i].Snapshot {
			out.Weeks[i].Snapshot, out.Weeks[i].Tier = d.Day, d.Tier
		}
	}
	type actRow struct {
		wk   int64
		o, f int
	}
	ars, err := queryAll(ctx, s.db, `SELECT a.week, SUM(a.opened), SUM(a.fixed) FROM weekly_host_activity a
 WHERE a.week >= ?1 AND a.week < ?2 AND `+histHostIn("a.host_id", "?3")+` GROUP BY 1`,
		func(r *sql.Rows, v *actRow) error { return r.Scan(&v.wk, &v.o, &v.f) }, (w0/86400+3)/7, (wl/86400+3)/7+1, j) // #nosec G202 -- constant fragment
	if err != nil {
		return nil, err
	}
	for _, r := range ars {
		if i, ok := idx[(r.wk*7-3)*86400]; ok {
			out.Weeks[i].Opened, out.Weeks[i].Fixed = r.o, r.f
		}
	}
	// the kernel part of opened and fixed: one CVE counts once per host; the sums are
	// capped by the totals (the totals follow the episode rules of the activity table)
	// A wide range reads the kernel lives through the package index. Left to itself the planner takes
	// the index on closed_at for the fixes and then reads (and tests) every closed life of the range:
	// 4.8 s on a cold 1.5M database, 0.4 s warm, against 20 ms through the package index.
	closedIdx := ""
	if from <= 0 || to-from > 120*86400 {
		closedIdx = " INDEXED BY fl_pkg"
	}
	for k, q := range []string{
		`SELECT (l.opened_at / 86400 + 3) / 7, COUNT(DISTINCT l.host_id || '|' || l.vuln_id) FROM finding_life l
 WHERE l.opened_at >= ?1 AND l.opened_at < ?2 AND l.flags & 1 = 0 AND ` + kernelFamilySQL("l.pkg") + ` AND ` + histHostIn("l.host_id", "?3") + ` GROUP BY 1`,
		`SELECT (l.closed_at / 86400 + 3) / 7, COUNT(DISTINCT l.host_id || '|' || l.vuln_id) FROM finding_life l` + closedIdx + `
 WHERE l.closed_at >= ?1 AND l.closed_at < ?2 AND l.reason = 1 AND ` + kernelFamilySQL("l.pkg") + ` AND ` + histHostIn("l.host_id", "?3") + ` GROUP BY 1`,
	} {
		krs, err := queryAll(ctx, s.db, q, func(r *sql.Rows, v *actRow) error { return r.Scan(&v.wk, &v.o) }, w0, wl+7*86400, j) // #nosec G202 -- constant fragments
		if err != nil {
			return nil, err
		}
		for _, r := range krs {
			i, ok := idx[(r.wk*7-3)*86400]
			if !ok {
				continue
			}
			if k == 0 {
				out.Weeks[i].KernelOpened = min(r.o, out.Weeks[i].Opened)
			} else {
				out.Weeks[i].KernelFixed = min(r.o, out.Weeks[i].Fixed)
			}
		}
	}
	// hosts with act-now findings on the snapshot day of each week (a host not covered that day is not counted):
	// one grouped read over the snapshot days, passed as a bound JSON array
	var snaps []int64
	wkOf := map[int64]int{} // snapshot day -> index in out.Weeks
	for i := range out.Weeks {
		if sd := out.Weeks[i].Snapshot; sd != 0 {
			snaps = append(snaps, sd/86400)
			wkOf[sd/86400] = i
		}
	}
	if len(snaps) == 0 {
		return out, nil
	}
	sj, err := json.Marshal(snaps)
	if err != nil {
		return nil, err
	}
	type anRow struct {
		day int64
		n   int
	}
	ans, err := queryAll(ctx, s.db, `SELECT c.day, COUNT(DISTINCT c.host_id) FROM daily_host_counts c
 WHERE c.day IN (SELECT value FROM json_each(?1)) AND c.tier_rank = 0 AND `+histHostIn("c.host_id", "?2")+` GROUP BY c.day`,
		func(r *sql.Rows, v *anRow) error { return r.Scan(&v.day, &v.n) }, string(sj), j) // #nosec G202 -- constant fragment
	if err != nil {
		return nil, err
	}
	for _, r := range ans {
		if i, ok := wkOf[r.day]; ok {
			out.Weeks[i].ActNowHosts = r.n
		}
	}
	return out, nil
}
