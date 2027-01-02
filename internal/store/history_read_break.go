package store

// Breakdown reads of the patch history: how many findings of each severity were
// open at the same time (from the daily snapshots), which CVEs were open on one
// day (from the finding lives), and the lives of one package. Every read joins
// hist_hosts and filters tenant_id by the scope, like the other history reads.
//
// "Open on day D" means open at the end of D (23:59:59 UTC): opened_at <= end and
// not closed or closed after end, on a host that was not gone by then. The fleet
// read looks at two sets: the open lives (partial index fl_open_cover) and the lives
// that closed after D (fl_closed); no other life can be open on D. Both grow with
// the fleet: the read scans every open life.

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"strconv"
)

// HistSevDay is the open findings of one snapshot day by severity: 0 critical,
// 1 high, 2 medium, 3 low, 4 unrated. A finding is one CVE on one host and package.
type HistSevDay struct {
	Day int64 // unix seconds, 00:00 UTC
	Sev [5]int
}

// Total is the sum of all severities.
func (d HistSevDay) Total() int { return d.Sev[0] + d.Sev[1] + d.Sev[2] + d.Sev[3] + d.Sev[4] }

// HistorySevSeries reads the severity counts of the snapshot days in [from, to)
// (unix seconds): of the whole scope, or of one host when host is not empty
// (ErrHostNotVisible outside the scope). Host and container image findings are
// counted together. Days without a snapshot are absent. A snapshot day on which
// the scope has no finding is present with zero. For a host this needs evidence:
// a zero day is given only when the host was covered at the start and at the end
// of the day (scanned, not gone, not in a gap) and the day is not thinned away;
// else the day is absent (unknown is never shown as zero).
func (s *Store) HistorySevSeries(ctx context.Context, sc Scope, host string, from, to int64) ([]HistSevDay, error) {
	if sc.Empty() {
		if host != "" {
			return nil, ErrHostNotVisible
		}
		return nil, nil
	}
	d0, d1 := max(from, 0)/86400, (to+86399)/86400
	type row struct {
		day int64
		sev int
		n   int
	}
	var rows []row
	var err error
	var hh *HistHostInfo
	if host != "" {
		h, herr := s.histHost(ctx, sc, host)
		if herr != nil {
			return nil, herr
		}
		hh = &h
		rows, err = queryAll(ctx, s.db, `SELECT day, sevrank, SUM(n) FROM daily_host_counts WHERE host_id=?1 AND day>=?2 AND day<?3 GROUP BY day, sevrank ORDER BY day`,
			func(r *sql.Rows, v *row) error { return r.Scan(&v.day, &v.sev, &v.n) }, h.ID, d0, d1)
	} else {
		rows, err = queryAll(ctx, s.db, `SELECT day, sevrank, SUM(n) FROM daily_counts WHERE day>=?1 AND day<?2 AND `+
			`((?3='null' AND sc='*') OR (?3<>'null' AND sc IN (SELECT value FROM json_each(?3)))) GROUP BY day, sevrank ORDER BY day`,
			func(r *sql.Rows, v *row) error { return r.Scan(&v.day, &v.sev, &v.n) }, d0, d1, sc.json())
	}
	if err != nil {
		return nil, err
	}
	var out []HistSevDay
	for _, r := range rows {
		if len(out) == 0 || out[len(out)-1].Day != r.day*86400 {
			out = append(out, HistSevDay{Day: r.day * 86400})
		}
		out[len(out)-1].Sev[min(max(r.sev, 0), 4)] += r.n
	}
	return s.histAddZeroDays(ctx, sc, out, hh, d0, d1)
}

// histAddZeroDays adds to the series (ascending) the snapshot days in [d0, d1)
// that it lacks, with zero counts. SnapshotDaily writes no row for a zero count,
// so a snapshot day is a day with any fleet row in daily_counts (a day on which
// the whole fleet had no finding leaves no trace and stays absent). For a host
// (h not nil) the day must also be one whose host rows are kept and on which the
// host was covered. For a tenant scope the day must not be before the first scan
// of a host of the scope: a scope without a scanned host gets no day at all.
func (s *Store) histAddZeroDays(ctx context.Context, sc Scope, have []HistSevDay, h *HistHostInfo, d0, d1 int64) ([]HistSevDay, error) {
	snap, err := queryAll(ctx, s.db, `SELECT DISTINCT day FROM daily_counts WHERE sc='*' AND day>=?1 AND day<?2 ORDER BY day`,
		func(r *sql.Rows, v *int64) error { return r.Scan(v) }, d0, d1)
	if err != nil {
		return nil, err
	}
	known := make(map[int64]bool, len(have))
	for _, d := range have {
		known[d.Day] = true
	}
	var missing []int64
	for _, d := range snap {
		if !known[d*86400] {
			missing = append(missing, d)
		}
	}
	if len(missing) == 0 {
		return have, nil
	}
	covered := func(int64) bool { return true }
	if h == nil && !sc.All {
		var first sql.NullInt64
		if err := s.db.QueryRowContext(ctx, `SELECT MIN(h.first_scan_at) FROM hist_hosts h WHERE ?1>=0 AND ?2>=0 AND `+histScopeCond, 0, 0, sc.json()).Scan(&first); err != nil {
			return nil, err
		}
		covered = func(day int64) bool { return first.Valid && first.Int64 <= day*86400+86399 }
	}
	if h != nil {
		thinned, err := s.histStateIntDB(ctx, histKeyThinnedThrough, 0)
		if err != nil {
			return nil, err
		}
		type ev struct {
			kind  string
			at    int64
			until sql.NullInt64
		}
		// the kind list is the predicate of the partial index host_events_host_gap
		evs, err := queryAll(ctx, s.db, `SELECT e.kind, e.at, e.until_at FROM host_events e
 WHERE e.host_id=?1 AND e.kind IN ('gap_inventory','gap_scan','gone','returned') ORDER BY e.at, e.id`,
			func(r *sql.Rows, e *ev) error { return r.Scan(&e.kind, &e.at, &e.until) }, h.ID)
		if err != nil {
			return nil, err
		}
		at := func(t int64) bool {
			if t < h.FirstSeen || t < h.RecordingSince || h.FirstScanAt == nil || *h.FirstScanAt > t || (h.GoneAt != nil && *h.GoneAt <= t) {
				return false
			}
			gone := false
			for _, e := range evs {
				if e.at > t {
					break
				}
				switch e.kind {
				case "gone":
					gone = true
				case "returned":
					gone = false
				default: // a gap that covers t
					if !e.until.Valid || e.until.Int64 > t {
						return false
					}
				}
			}
			return !gone
		}
		covered = func(day int64) bool {
			// below the thinning mark only the Mondays are kept (PruneHistory)
			if day < thinned && (day+3)%7 != 0 {
				return false
			}
			return at(day*86400) && at(day*86400+86399)
		}
	}
	for _, d := range missing {
		if covered(d) {
			have = append(have, HistSevDay{Day: d * 86400})
		}
	}
	slices.SortFunc(have, func(a, b HistSevDay) int { return cmp.Compare(a.Day, b.Day) })
	return have, nil
}

// HistOpenCVE is one CVE that was open on a day, over all hosts of the scope.
type HistOpenCVE struct {
	Vuln        string
	SevRank     int // the most severe of its lives
	Hosts       int
	Packages    int
	FirstOpened int64 // earliest opened_at of the lives open on that day
}

// HistOpenCVESorts is the whitelist of HistoryOpenCVEsOnDay sort keys.
var HistOpenCVESorts = map[string]string{
	"cve":      `vuln_id`,
	"severity": `MIN(sevrank)`,
	"hosts":    `COUNT(DISTINCT host_id)`,
	"packages": `COUNT(DISTINCT gs)`,
	"opened":   `MIN(opened_at)`,
}

// histOpenCTE is the open-at-end set of the hosts of the scope (?3): the lives that began by
// end (?1) and were not closed by then, on hosts that were in the scope and had not left the
// inventory. The hosts are looked up once (ok), not joined for every life.
const histOpenCTE = `WITH ok AS MATERIALIZED (SELECT h.id FROM hist_hosts h WHERE ` + histScopeCond + ` AND (h.gone_at IS NULL OR h.gone_at>?1)),
 d AS (
 SELECT l.vuln_id, l.sevrank, l.host_id, l.gs, l.opened_at FROM finding_life l INDEXED BY fl_open_cover
  WHERE l.closed_at IS NULL AND l.opened_at<=?1 AND ?2>=0 AND l.host_id IN (SELECT id FROM ok)
 UNION ALL
 SELECT l.vuln_id, l.sevrank, l.host_id, l.gs, l.opened_at FROM finding_life l INDEXED BY fl_closed
  WHERE l.closed_at>?1 AND l.opened_at<=?1 AND ?2>=0 AND l.host_id IN (SELECT id FROM ok))
`

// histOpenGroup is the one row of each CVE of histOpenCTE, with the total number of CVEs.
const histOpenGroup = histOpenCTE + `, g AS (SELECT vuln_id, MIN(sevrank) sv, COUNT(DISTINCT host_id) hc, COUNT(DISTINCT gs) pc, MIN(opened_at) fo FROM d GROUP BY vuln_id)
`

// histOpenCols are the sort expressions over the columns of g and of hist_open_cache (the
// same names), by sort key. HistOpenCVESorts is the public list of the keys.
var histOpenCols = map[string]string{"cve": "vuln_id", "severity": "sv", "hosts": "hc", "packages": "pc", "opened": "fo"}

// HistoryOpenCVEsOnDay lists the CVEs open at unix time end (the end of a day) on
// the hosts of the scope, one row per CVE, sorted by one of HistOpenCVESorts
// (default: hosts, most first), paged, with the total number of CVEs. The list of a
// scope comes from hist_open_cache when EnsureHistOpen has built it for that end
// and no change since made it wrong; any other list is computed from the lives.
func (s *Store) HistoryOpenCVEsOnDay(ctx context.Context, sc Scope, end int64, sortKey string, desc bool, limit, offset int) ([]HistOpenCVE, int, error) {
	if sc.Empty() {
		return nil, 0, nil
	}
	if _, ok := HistOpenCVESorts[sortKey]; !ok {
		sortKey, desc = "hosts", true
	}
	type page struct {
		rows  []HistOpenCVE
		total int
	}
	// "today" moves every second: the kept answer is shared by the requests of one minute
	key := "open|" + sc.json() + "|" + strconv.FormatInt(end/60, 10) + "|" + sortKey + "|" + strconv.FormatBool(desc) + "|" + strconv.Itoa(limit) + "|" + strconv.Itoa(offset)
	pg, err := memoDo(ctx, s.memo, key, func(ctx context.Context) (page, error) {
		rows, total, err := s.historyOpenCVEsOnDay(ctx, sc, end, sortKey, desc, limit, offset)
		return page{rows, total}, err
	})
	return pg.rows, pg.total, err
}

func (s *Store) historyOpenCVEsOnDay(ctx context.Context, sc Scope, end int64, sortKey string, desc bool, limit, offset int) ([]HistOpenCVE, int, error) {
	if histOpenCacheable(sc) {
		if rows, total, ok, err := s.histOpenCached(ctx, sc, end, sortKey, desc, limit, offset); ok || err != nil {
			return rows, total, err
		}
	}
	return s.histOpenDirect(ctx, sc, end, sortKey, desc, limit, offset)
}

// histOpenDirect computes the list from finding_life. The total comes with the page rows;
// a page after the last row has no row to carry it, so that case counts again.
func (s *Store) histOpenDirect(ctx context.Context, sc Scope, end int64, sortKey string, desc bool, limit, offset int) ([]HistOpenCVE, int, error) {
	dir := "ASC"
	if desc {
		dir = "DESC"
	}
	var total int
	rows, err := queryAll(ctx, s.db, histOpenGroup+`SELECT vuln_id, sv, hc, pc, fo, COUNT(*) OVER () FROM g
 ORDER BY `+histOpenCols[sortKey]+` `+dir+`, vuln_id LIMIT ?4 OFFSET ?5`,
		func(r *sql.Rows, v *HistOpenCVE) error {
			return r.Scan(&v.Vuln, &v.SevRank, &v.Hosts, &v.Packages, &v.FirstOpened, &total)
		}, end, 0, sc.json(), limit, offset)
	if err != nil {
		return nil, 0, err
	}
	if len(rows) == 0 && offset > 0 {
		err = s.db.QueryRowContext(ctx, histOpenGroup+`SELECT COUNT(*) FROM g`, end, 0, sc.json(), 0, 0).Scan(&total)
	}
	return rows, total, err
}

// HistLife is one finding life (a CVE on a host for a package) with its duration.
type HistLife struct {
	Host, Vuln, Pkg, GS, Installed string
	Ecosystem                      string
	SevRank                        int
	OpenedAt                       int64
	ClosedAt, GoneAt               *int64
	Reason                         int
	Backfilled                     bool
	// Secs is how long the life was open: until it closed, until its host left
	// the inventory (GoneAt), or until now.
	Secs int64
}

// HistLifeSorts is the whitelist of the sort keys of the life lists below.
var HistLifeSorts = map[string]string{
	"cve":       `l.vuln_id`,
	"host":      `h.name`,
	"severity":  `l.sevrank`,
	"pkg":       `l.pkg`,
	"installed": `l.installed`,
	"opened":    `l.opened_at`,
	"closed":    `COALESCE(l.closed_at, 9223372036854775807)`,
	"duration":  `COALESCE(l.closed_at, h.gone_at, ?4) - l.opened_at`,
}

func histLifeScan(r *sql.Rows, v *HistLife) error {
	var closed, gone sql.NullInt64
	var bf int
	if err := r.Scan(&v.Host, &v.Vuln, &v.Pkg, &v.GS, &v.Installed, &v.SevRank, &v.OpenedAt, &closed, &gone, &v.Reason, &bf, &v.Secs, &v.Ecosystem); err != nil {
		return err
	}
	v.ClosedAt, v.GoneAt, v.Backfilled = nullPtr(closed), nullPtr(gone), bf != 0
	return nil
}

const histLifeShowCols = `h.name, l.vuln_id, l.pkg, l.gs, l.installed, l.sevrank, l.opened_at, l.closed_at, h.gone_at, COALESCE(l.reason,0), l.flags&1,
 COALESCE(l.closed_at, h.gone_at, ?4) - l.opened_at, l.ecosystem`

const histHostOpenWhere = ` FROM finding_life l JOIN hist_hosts h ON h.id=l.host_id WHERE l.host_id=?1 AND l.opened_at<=?2 AND (l.closed_at IS NULL OR l.closed_at>?2) AND ?3>=0 AND ?4>=0`
const histPkgLivesWhere = ` FROM (SELECT id FROM finding_life INDEXED BY fl_gs WHERE gs=?1 UNION SELECT id FROM finding_life INDEXED BY fl_pkg WHERE pkg=?1) x
 CROSS JOIN finding_life l ON l.id=x.id CROSS JOIN hist_hosts h ON h.id=l.host_id WHERE (?2='' OR l.ecosystem=?2 OR (?2='os' AND l.ecosystem='nvd-cpe')) AND ?4>=0 AND ` + histScopeCond

// HistoryHostOpenOnDay lists the lives open on one host at unix time end (the end
// of a day), sorted by one of HistLifeSorts (default: severity, most severe
// first), paged, with the total. now bounds the duration of a life still open
// (a life on a host that is gone ends when the host went).
// ErrHostNotVisible when the host is outside the scope.
func (s *Store) HistoryHostOpenOnDay(ctx context.Context, sc Scope, host string, end, now int64, sortKey string, desc bool, limit, offset int) ([]HistLife, int, error) {
	h, err := s.histHost(ctx, sc, host)
	if err != nil {
		return nil, 0, err
	}
	col, dir := histLifeOrder(sortKey, desc, "l.sevrank", false)
	if h.GoneAt != nil && *h.GoneAt <= end {
		return nil, 0, nil
	}
	const where = histHostOpenWhere
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*)`+where, h.ID, end, 0, now).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := queryAll(ctx, s.db, `SELECT `+histLifeShowCols+where+` ORDER BY `+col+` `+dir+`, l.vuln_id, l.id LIMIT ?5 OFFSET ?6`,
		histLifeScan, h.ID, end, 0, now, limit, offset)
	return rows, total, err
}

// HistoryHostCoverage says what an empty list of HistoryHostOpenOnDay means for
// the host at unix time end, by the rules of HistoryAsOf: HistNoHistory when end
// is before the host was first seen or before recording began; HistUnknown with
// the gap reason when the host was gone, had no good scan or package list, or
// was not scanned yet (never clean without evidence); else HistClean. A gap is
// also returned with lives present. ErrHostNotVisible outside the scope.
func (s *Store) HistoryHostCoverage(ctx context.Context, sc Scope, host string, end int64) (HistState, string, error) {
	if sc.Empty() || host == "" {
		return "", "", ErrHostNotVisible
	}
	rec, err := s.histRecordingSince(ctx)
	if err != nil {
		return "", "", err
	}
	hosts, err := s.histLoadHosts(ctx, sc, host, end)
	if err != nil {
		return "", "", err
	}
	for _, h := range hosts {
		gap := h.gap(end)
		switch {
		case end < h.firstSeen || end < rec:
			return HistNoHistory, "", nil
		case gap != "":
			return HistUnknown, gap, nil
		}
		return HistClean, "", nil
	}
	return "", "", ErrHostNotVisible
}

// HistoryPackageLives lists every life of the package, host side: the lives whose
// source package or binary package is pkg. Sorted by one of HistLifeSorts (default:
// opened, newest first), paged, with the total. now bounds the duration of a life
// still open. kind is the package kind: the ecosystem of the lives, and for PackageKindOS also
// the vendor-repository lives (nvd-cpe), as in the package counts. "" = every kind.
func (s *Store) HistoryPackageLives(ctx context.Context, sc Scope, pkg, kind string, now int64, sortKey string, desc bool, limit, offset int) ([]HistLife, int, error) {
	if sc.Empty() || pkg == "" {
		return nil, 0, nil
	}
	col, dir := histLifeOrder(sortKey, desc, "l.opened_at", true)
	const where = histPkgLivesWhere
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*)`+where, pkg, kind, sc.json(), now).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := queryAll(ctx, s.db, `SELECT `+histLifeShowCols+where+` ORDER BY `+col+` `+dir+`, l.id LIMIT ?5 OFFSET ?6`,
		histLifeScan, pkg, kind, sc.json(), now, limit, offset)
	return rows, total, err
}

// histLifeOrder maps a sort key to its SQL expression and direction; an unknown
// key gives the default column (descending when defDesc).
func histLifeOrder(key string, desc bool, def string, defDesc bool) (string, string) {
	col, ok := HistLifeSorts[key]
	if !ok {
		col, desc = def, defDesc
	}
	if desc {
		return col, "DESC"
	}
	return col, "ASC"
}
