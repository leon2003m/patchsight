package store

// Patch history, CVE timeline and day view (docs/HISTORY-DESIGN.md section 4,
// pages "CVE timeline" and "Open on date D without a CVE"). The date-D lists of
// the CVE page come from HistoryAsOf (history_read_asof.go, one implementation
// of the semantics); this file adds
//
//   - HistoryCVE: the summary numbers and the step series "hosts and containers
//     affected over time" of one CVE. An interval here is the same predicate as
//     HistoryAsOf uses: known = opened_at <= D < closed_at, exposed = the
//     vulnerable version installed (initial image lives count from the
//     deployment), clipped by the host being gone, by recording_since and by the
//     host's first_seen. The series at date D therefore equals the number of
//     Open hosts (containers) of HistoryAsOf at D.
//   - HistoryCVEHostLives / HistoryCVEContainerLives: the lives table, sorted
//     and paged in SQL (a CVE has at most a few thousand host lives, but one row
//     per deployed container on the image side).
//   - HistoryDay: per-host counts of a day from daily_host_counts.
//
// Every read joins hist_hosts and filters tenant_id by the scope.

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"time"
)

const histInf = int64(9223372036854775807)

// HistCVEDay is one bucket of the step series: the values at the end of the day.
type HistCVEDay struct {
	// Day is the unix time of the start of the (UTC) day.
	Day int64
	// Hosts and Containers: affected at the end of the bucket.
	Hosts, Containers int
	// Opened and Ended: host lives that began / ended inside the bucket.
	Opened, Ended int
}

// HistCVE is the summary and the series of one CVE.
type HistCVE struct {
	Vuln           string
	Mode           HistMode
	RecordingSince int64
	// Found: the CVE has at least one life (host or image) in the scope.
	Found bool
	// FirstSeen: earliest opened_at of any life in the scope (0 = none).
	FirstSeen int64
	// LastEnded: latest end of an exposure interval that has ended (0 = none).
	LastEnded int64
	// Peak numbers and when they were reached.
	PeakHosts, PeakContainers     int
	PeakHostsAt, PeakContainersAt int64
	// OpenHosts, OpenContainers: affected now.
	OpenHosts, OpenContainers int
	// EverHosts, EverContainers: distinct hosts / deployed containers that were affected.
	EverHosts, EverContainers int
	// StepEvery is the bucket width in days (1 unless the range is very long).
	StepEvery int
	Days      []HistCVEDay

	hp, cp []histPt // the exact step functions behind Days
}

// At is the number of affected hosts and containers at unix time t (exact, not
// bucketed).
func (c *HistCVE) At(t int64) (hosts, containers int) {
	return histPtAt(c.hp, t), histPtAt(c.cp, t)
}

type histIv struct {
	key        int64
	start, end int64 // end histInf = still open
}

// histSweep turns intervals into a step function over the distinct keys: the
// number of keys with at least one interval covering t. Events with the same
// time are applied together.
type histPt struct {
	at int64
	n  int
}

func histSweep(ivs []histIv) (pts []histPt, ever int, lastEnd int64) {
	type ev struct {
		at    int64
		key   int64
		delta int
	}
	evs := make([]ev, 0, 2*len(ivs))
	seen := map[int64]struct{}{}
	for _, v := range ivs {
		if v.end <= v.start {
			continue
		}
		evs = append(evs, ev{v.start, v.key, 1})
		if v.end != histInf {
			evs = append(evs, ev{v.end, v.key, -1})
			lastEnd = max(lastEnd, v.end)
		}
		seen[v.key] = struct{}{}
	}
	sort.Slice(evs, func(i, j int) bool { return evs[i].at < evs[j].at })
	cnt := map[int64]int{}
	active := 0
	for i := 0; i < len(evs); {
		at := evs[i].at
		for ; i < len(evs) && evs[i].at == at; i++ {
			e := evs[i]
			before := cnt[e.key]
			cnt[e.key] = before + e.delta
			switch {
			case before == 0 && e.delta > 0:
				active++
			case before+e.delta == 0 && e.delta < 0:
				active--
			}
		}
		pts = append(pts, histPt{at, active})
	}
	return pts, len(seen), lastEnd
}

// histPtAt is the value of the step function at time t.
func histPtAt(pts []histPt, t int64) int {
	i := sort.Search(len(pts), func(i int) bool { return pts[i].at > t })
	if i == 0 {
		return 0
	}
	return pts[i-1].n
}

func histPeak(pts []histPt) (n int, at int64) {
	for _, p := range pts {
		if p.n > n {
			n, at = p.n, p.at
		}
	}
	return n, at
}

// HistoryCVE reads the summary and the step series of one CVE in the scope.
func (s *Store) HistoryCVE(ctx context.Context, sc Scope, vuln string, mode HistMode) (*HistCVE, error) {
	if mode == "" {
		mode = HistKnown
	}
	if mode != HistKnown && mode != HistExposed {
		return nil, errors.New("history: unknown mode " + string(mode))
	}
	out := &HistCVE{Vuln: vuln, Mode: mode, StepEvery: 1}
	if sc.Empty() {
		return out, nil
	}
	rec, err := s.histRecordingSince(ctx)
	if err != nil {
		return nil, err
	}
	out.RecordingSince = rec
	clamp := func(start, firstSeen int64) int64 { return max(start, rec, firstSeen) }

	type hl struct {
		host            int64
		opened, present int64
		closed, fixed   sql.NullInt64
		firstSeen       int64
		gone            sql.NullInt64
	}
	hosts, err := queryAll(ctx, s.db, `SELECT l.host_id, l.opened_at, l.present_since, l.closed_at, l.fixed_to, h.first_seen, h.gone_at
 FROM finding_life l JOIN hist_hosts h ON h.id=l.host_id
 WHERE l.vuln_id=?1 AND ?2>=0 AND `+histScopeCond, func(r *sql.Rows, v *hl) error {
		return r.Scan(&v.host, &v.opened, &v.present, &v.closed, &v.fixed, &v.firstSeen, &v.gone)
	}, vuln, 0, sc.json())
	if err != nil {
		return nil, err
	}
	var hivs []histIv
	var openedAt []int64 // for the per-day "opened" counts
	var endedAt []int64
	first := int64(0)
	noteFirst := func(t int64) {
		if first == 0 || t < first {
			first = t
		}
	}
	for _, l := range hosts {
		noteFirst(l.opened)
		start, end := l.opened, histInf
		if l.closed.Valid {
			end = l.closed.Int64
		}
		if mode == HistExposed {
			start = l.present // 0 = before recording began: the clamp below starts it with the recording
			end = histInf
			switch {
			case l.fixed.Valid:
				end = l.fixed.Int64
			case l.closed.Valid:
				end = l.closed.Int64
			}
		}
		if l.gone.Valid {
			end = min(end, l.gone.Int64)
		}
		start = clamp(start, l.firstSeen)
		if end <= start {
			continue
		}
		hivs = append(hivs, histIv{l.host, start, end})
		openedAt = append(openedAt, start)
		if end != histInf {
			endedAt = append(endedAt, end)
		}
	}

	type cl struct {
		deploy, host int64
		opened       int64
		initial      int
		closed       sql.NullInt64
		from         int64
		to           sql.NullInt64
		firstSeen    int64
		gone         sql.NullInt64
	}
	ctrs, err := queryAll(ctx, s.db, `SELECT d.id, d.host_id, i.opened_at, i.initial, i.closed_at, d.from_at, d.to_at, h.first_seen, h.gone_at
 FROM image_life i JOIN container_deploy d ON d.digest_id=i.digest_id AND d.proven=1 JOIN hist_hosts h ON h.id=d.host_id
 WHERE i.vuln_id=?1 AND ?2>=0 AND `+histScopeCond, func(r *sql.Rows, v *cl) error {
		return r.Scan(&v.deploy, &v.host, &v.opened, &v.initial, &v.closed, &v.from, &v.to, &v.firstSeen, &v.gone)
	}, vuln, 0, sc.json())
	if err != nil {
		return nil, err
	}
	var civs []histIv
	// first seen on the image side: the digest life opening, not the deployment
	imgFound := len(ctrs) > 0
	for _, l := range ctrs {
		// the life opens per digest for the whole fleet: a scope sees it from its own deployment
		noteFirst(max(l.opened, l.from))
		start := max(l.from, l.opened)
		if mode == HistExposed && l.initial == 1 {
			start = l.from
		}
		end := histInf
		if l.closed.Valid {
			end = l.closed.Int64
		}
		if l.to.Valid {
			end = min(end, l.to.Int64)
		}
		if l.gone.Valid {
			end = min(end, l.gone.Int64)
		}
		start = clamp(start, l.firstSeen)
		if end <= start {
			continue
		}
		civs = append(civs, histIv{l.deploy, start, end})
	}
	out.Found = len(hosts) > 0 || imgFound
	if !out.Found {
		return out, nil
	}
	out.FirstSeen = first
	hp, everH, lastH := histSweep(hivs)
	cp, everC, lastC := histSweep(civs)
	out.hp, out.cp = hp, cp
	out.EverHosts, out.EverContainers = everH, everC
	out.LastEnded = max(lastH, lastC)
	out.PeakHosts, out.PeakHostsAt = histPeak(hp)
	out.PeakContainers, out.PeakContainersAt = histPeak(cp)
	if len(hp) > 0 {
		out.OpenHosts = hp[len(hp)-1].n
	}
	if len(cp) > 0 {
		out.OpenContainers = cp[len(cp)-1].n
	}
	// the series: one bucket per day (every Nth day when the range is very long)
	startT := int64(0)
	for _, p := range [][]histPt{hp, cp} {
		if len(p) > 0 && (startT == 0 || p[0].at < startT) {
			startT = p[0].at
		}
	}
	if startT == 0 {
		return out, nil
	}
	now := s.histNow()
	d0, d1 := histDay(startT), histDay(max(now, startT))
	step := 1
	if span := int(d1 - d0 + 1); span > 1000 {
		step = (span + 999) / 1000
	}
	out.StepEvery = step
	sort.Slice(openedAt, func(i, j int) bool { return openedAt[i] < openedAt[j] })
	sort.Slice(endedAt, func(i, j int) bool { return endedAt[i] < endedAt[j] })
	for d := d0; d <= d1+int64(step)-1; d += int64(step) {
		lo, hi := d*86400, (d+int64(step))*86400 // bucket [lo, hi)
		out.Days = append(out.Days, HistCVEDay{
			Day: lo, Hosts: histPtAt(hp, hi-1), Containers: histPtAt(cp, hi-1),
			Opened: countIn(openedAt, lo, hi), Ended: countIn(endedAt, lo, hi),
		})
		if hi > now {
			break
		}
	}
	return out, nil
}

// countIn counts the values of the sorted slice in [lo, hi).
func countIn(sorted []int64, lo, hi int64) int {
	a := sort.Search(len(sorted), func(i int) bool { return sorted[i] >= lo })
	b := sort.Search(len(sorted), func(i int) bool { return sorted[i] >= hi })
	return b - a
}

func (s *Store) histRecordingSince(ctx context.Context) (int64, error) {
	var rec string
	if err := s.db.QueryRowContext(ctx, `SELECT v FROM history_state WHERE k=?`, histKeyRecordingSince).Scan(&rec); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		return 0, err
	}
	var n int64
	for _, c := range rec {
		if c < '0' || c > '9' {
			return 0, nil
		}
		n = n*10 + int64(c-'0')
	}
	return n, nil
}

// HistCVEHostRow is one host life of the CVE.
type HistCVEHostRow struct {
	LifeID                        int64
	Host, Tenant                  string
	Ecosystem, GS, Pkg, Installed string
	OpenedAt, PresentSince        int64
	ClosedAt, FixedTo             *int64
	Reason                        int
	PkgChangeID                   *int64
	ApprovalID                    int64
	Backfilled                    bool
	// Gone: the host is missing from the inventory since then (the life stays
	// open until the sweeper closes it).
	GoneAt *int64
}

// HistCVEHostLifeSorts is the whitelist of HistoryCVEHostLives sort keys.
var HistCVEHostLifeSorts = map[string]string{
	"host":      `h.name`,
	"pkg":       `l.pkg`,
	"installed": `l.installed`,
	"opened":    `l.opened_at`,
	"present":   `l.present_since`,
	"closed":    `COALESCE(l.closed_at, 9223372036854775807)`,
	"reason":    `COALESCE(l.reason, 0)`,
	"duration":  `COALESCE(l.closed_at, h.gone_at, CAST(strftime('%s', 'now') AS INTEGER)) - l.opened_at`,
}

// HistoryCVEHostLives lists the host lives of the CVE (every life, open and
// closed) sorted by one of HistCVEHostLifeSorts (default: opened, newest first)
// with limit/offset, and the total.
func (s *Store) HistoryCVEHostLives(ctx context.Context, sc Scope, vuln, sortKey string, desc bool, limit, offset int) ([]HistCVEHostRow, int, error) {
	if sc.Empty() {
		return nil, 0, nil
	}
	col, ok := HistCVEHostLifeSorts[sortKey]
	if !ok {
		col, desc = `l.opened_at`, true
	}
	dir := "ASC"
	if desc {
		dir = "DESC"
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM finding_life l JOIN hist_hosts h ON h.id=l.host_id
 WHERE l.vuln_id=?1 AND ?2>=0 AND `+histScopeCond, vuln, 0, sc.json()).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := queryAll(ctx, s.db, `SELECT l.id, h.name, h.tenant_id, l.ecosystem, l.gs, l.pkg, l.installed, l.opened_at, l.present_since,
 l.closed_at, l.fixed_to, COALESCE(l.reason,0), l.pkg_change_id, l.approval_id, h.gone_at, l.flags&1
 FROM finding_life l JOIN hist_hosts h ON h.id=l.host_id
 WHERE l.vuln_id=?1 AND ?2>=0 AND `+histScopeCond+` ORDER BY `+col+` `+dir+`, l.id `+dir+` LIMIT ?4 OFFSET ?5`, // #nosec G202 -- col and dir come from fixed whitelists
		func(r *sql.Rows, v *HistCVEHostRow) error {
			var closed, fixed, chg, gone sql.NullInt64
			var bf int
			if err := r.Scan(&v.LifeID, &v.Host, &v.Tenant, &v.Ecosystem, &v.GS, &v.Pkg, &v.Installed, &v.OpenedAt, &v.PresentSince,
				&closed, &fixed, &v.Reason, &chg, &v.ApprovalID, &gone, &bf); err != nil {
				return err
			}
			v.Backfilled = bf != 0
			v.ClosedAt, v.FixedTo, v.PkgChangeID, v.GoneAt = nullPtr(closed), nullPtr(fixed), nullPtr(chg), nullPtr(gone)
			return nil
		}, vuln, 0, sc.json(), limit, offset)
	return rows, total, err
}

// HistCVEContainerRow is one deployment (one container running one digest)
// that had the CVE, with the image lives folded in.
type HistCVEContainerRow struct {
	DeployID                int64
	Host, Tenant, Container string
	Repo, Digest, ImageRef  string
	DeployFrom              int64
	DeployTo                *int64
	// Packages: distinct image lives of the CVE (packages) in the digest.
	Packages int
	// Since: first time the container was affected; Until: when the last of its
	// exposures ended (nil = still affected).
	Since  int64
	Until  *int64
	GoneAt *int64
}

// HistCVEContainerSorts is the whitelist of HistoryCVEContainerLives sort keys.
var HistCVEContainerSorts = map[string]string{
	"host":      `h.name`,
	"container": `d.container`,
	"repo":      `g.repo`,
	"from":      `d.from_at`,
	"since":     `since`,
	"until":     `until_at`,
	"packages":  `npkg`,
}

// HistoryCVEContainerLives lists the deployments with the CVE (default sort:
// since, newest first), paged, with the total.
func (s *Store) HistoryCVEContainerLives(ctx context.Context, sc Scope, vuln string, mode HistMode, sortKey string, desc bool, limit, offset int) ([]HistCVEContainerRow, int, error) {
	if sc.Empty() {
		return nil, 0, nil
	}
	col, ok := HistCVEContainerSorts[sortKey]
	if !ok {
		col, desc = `since`, true
	}
	dir := "ASC"
	if desc {
		dir = "DESC"
	}
	exposed := 0
	if mode == HistExposed {
		exposed = 1
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT d.id) FROM image_life i JOIN container_deploy d ON d.digest_id=i.digest_id AND d.proven=1
 JOIN hist_hosts h ON h.id=d.host_id WHERE i.vuln_id=?1 AND ?2>=0 AND `+histScopeCond, vuln, 0, sc.json()).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := queryAll(ctx, s.db, `SELECT d.id, h.name, h.tenant_id, d.container, g.repo, g.digest, d.image_ref, d.from_at, d.to_at,
 COUNT(*) AS npkg,
 MIN(CASE WHEN ?6=1 AND i.initial=1 THEN d.from_at ELSE MAX(d.from_at, i.opened_at) END) AS since,
 MAX(MIN(COALESCE(i.closed_at, 9223372036854775807), COALESCE(d.to_at, 9223372036854775807))) AS until_at, h.gone_at
 FROM image_life i JOIN container_deploy d ON d.digest_id=i.digest_id AND d.proven=1 JOIN hist_hosts h ON h.id=d.host_id JOIN hist_digests g ON g.id=d.digest_id
 WHERE i.vuln_id=?1 AND ?2>=0 AND `+histScopeCond+` GROUP BY d.id ORDER BY `+col+` `+dir+`, d.id `+dir+` LIMIT ?4 OFFSET ?5`, // #nosec G202 -- col and dir come from fixed whitelists
		func(r *sql.Rows, v *HistCVEContainerRow) error {
			var to, gone sql.NullInt64
			var until int64
			if err := r.Scan(&v.DeployID, &v.Host, &v.Tenant, &v.Container, &v.Repo, &v.Digest, &v.ImageRef, &v.DeployFrom, &to,
				&v.Packages, &v.Since, &until, &gone); err != nil {
				return err
			}
			v.DeployTo, v.GoneAt = nullPtr(to), nullPtr(gone)
			if until != histInf {
				v.Until = &until
			}
			return nil
		}, vuln, 0, sc.json(), limit, offset, exposed)
	return rows, total, err
}

// Day view tiers and severities: indexes of HistDayHost.Tier and .Sev.
const (
	histDayTiers = 4
	histDaySevs  = 5
)

// HistGapSnapshot: the host came after the last snapshot on or before the day.
const HistGapSnapshot = "snapshot"

// HistDayHost is one host's row of the day view.
type HistDayHost struct {
	Host, Tenant string
	// State: open (findings counted), clean (a snapshot with none), unknown (see Gap).
	State HistState
	Gap   string
	// Tier counts host findings by tier rank (now, soon, plan, watch), Sev by severity
	// rank (critical, high, medium, low, unrated); HostTotal counts all of them.
	Tier      [histDayTiers]int
	Sev       [histDaySevs]int
	HostTotal int
	// CtrTotal: findings of the host's container images (digest facts times multiplicity).
	CtrTotal int
}

// HistDay is the answer of HistoryDay.
type HistDay struct {
	At             int64
	RecordingSince int64
	// SnapshotDay is the unix start of the day whose snapshot was used (0 = none
	// on or before the day); it may be earlier than the asked day (a missed day,
	// or older weeks that keep only Mondays).
	SnapshotDay int64
	Hosts       []HistDayHost
	// BackfilledFixes: host findings closed on that UTC day by lives rebuilt from past
	// PatchSight fixes (H10; the times are approximate). They are not part of the
	// snapshot counts, which only exist from the day recording began.
	BackfilledFixes int
}

// HistoryDay reads the per-host counts of the day of at from daily_host_counts.
// No snapshot on that day: the latest earlier one is used and the hosts that
// came later are unknown. A host in a gap on the day without findings is
// unknown, never clean (design 2.5). Sorted by host name.
func (s *Store) HistoryDay(ctx context.Context, sc Scope, at time.Time) (*HistDay, error) {
	t := at.Unix()
	out := &HistDay{At: t}
	if sc.Empty() {
		return out, nil
	}
	var err error
	if out.RecordingSince, err = s.histRecordingSince(ctx); err != nil {
		return nil, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM finding_life l INDEXED BY fl_backfilled_closed JOIN hist_hosts h ON h.id=l.host_id
 WHERE l.flags & 1 <> 0 AND l.reason = 1 AND l.closed_at>=?1 AND l.closed_at<?2 AND `+histScopeCond,
		histDay(t)*86400, histDay(t)*86400+86400, sc.json()).Scan(&out.BackfilledFixes); err != nil {
		return nil, err
	}
	var snap sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT MAX(day) FROM daily_host_counts WHERE day<=?`, histDay(t)).Scan(&snap); err != nil {
		return nil, err
	}
	hosts, err := s.histLoadHosts(ctx, sc, "", t)
	if err != nil {
		return nil, err
	}
	if !snap.Valid || t < out.RecordingSince {
		return out, nil
	}
	out.SnapshotDay = snap.Int64 * 86400
	type cnt struct {
		host           int64
		loc, tier, sev int
		n              int
	}
	cs, err := queryAll(ctx, s.db, `SELECT c.host_id, c.loc, c.tier_rank, c.sevrank, SUM(c.n) FROM daily_host_counts c JOIN hist_hosts h ON h.id=c.host_id
 WHERE c.day=?1 AND ?2>=0 AND `+histScopeCond+` GROUP BY c.host_id, c.loc, c.tier_rank, c.sevrank`,
		func(r *sql.Rows, v *cnt) error { return r.Scan(&v.host, &v.loc, &v.tier, &v.sev, &v.n) }, snap.Int64, 0, sc.json())
	if err != nil {
		return nil, err
	}
	rows := make(map[int64]*HistDayHost, len(hosts))
	for id, h := range hosts {
		rows[id] = &HistDayHost{Host: h.name, Tenant: h.tenant}
	}
	for _, c := range cs {
		r := rows[c.host]
		if r == nil {
			continue
		}
		if c.loc == 1 {
			r.CtrTotal += c.n
			continue
		}
		r.HostTotal += c.n
		if c.tier >= 0 && c.tier < histDayTiers {
			r.Tier[c.tier] += c.n
		}
		r.Sev[min(max(c.sev, 0), histDaySevs-1)] += c.n
	}
	snapEnd := snap.Int64*86400 + 86399
	for id, r := range rows {
		h := hosts[id]
		gap := h.gap(t)
		if gap == HistGapUnscanned {
			gap = "" // no scan yet judged it, but a snapshot with counts is its own evidence
			if r.HostTotal+r.CtrTotal == 0 {
				gap = HistGapUnscanned
			}
		}
		if gap == "" && h.firstSeen > snapEnd {
			gap = HistGapSnapshot
		}
		switch {
		case r.HostTotal+r.CtrTotal > 0:
			r.State, r.Gap = HistOpen, gap
		case gap != "":
			r.State, r.Gap = HistUnknown, gap
		default:
			r.State = HistClean
		}
		out.Hosts = append(out.Hosts, *r)
	}
	sort.Slice(out.Hosts, func(i, j int) bool { return out.Hosts[i].Host < out.Hosts[j].Host })
	return out, nil
}
