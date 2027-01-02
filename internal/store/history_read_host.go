package store

// Patch history, one host (docs/HISTORY-DESIGN.md section 4, step H7): "what
// changed on host Y in a given week" and "when was CVE X fixed on host Y".
//
// Three paged, server-sorted lists over a date range [from, to) and the Host x
// CVE answer. Rules:
//
//   - Tenant scope comes from hist_hosts.tenant_id only (as in history_read_asof.go).
//     A host outside the scope, or unknown, gives ErrHostNotVisible from every
//     function, before any row or count is read.
//   - Times are windows, never points: a package change is "between window_from
//     and window_to" unless exact_at is set; an opened or closed life is "between
//     the previous good scan and the scan that showed it".
//   - Sort keys are whitelisted per list; anything else falls back to the default
//     (newest first). Ties break on the row id, so pages are stable.
//   - The Host x CVE verdict never reads a gap, a missing scan or a host that went
//     missing as "clean": that is HistVerdictUnknown. An open life is positive
//     evidence and wins over a gap.

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"time"
)

// HistList selects one page of a sorted list. Sort is a key of the list (see the
// HistSort* constants); Desc is the direction.
type HistList struct {
	Sort          string
	Desc          bool
	Limit, Offset int
}

// Sort keys per list.
const (
	HistSortWhen    = "when"
	HistSortPkg     = "pkg"
	HistSortKind    = "kind"
	HistSortChange  = "change"
	HistSortWindow  = "window"
	HistSortFixed   = "fixed"
	HistSortRun     = "run"
	HistSortNotes   = "notes"
	HistSortEvent   = "event"
	HistSortCVE     = "cve"
	HistSortInst    = "installed"
	HistSortFixedIn = "fixedin"
	HistSortOutcome = "outcome"
	HistSortBy      = "by"
	HistSortSubject = "subject"
	HistSortDetail  = "detail"
)

// HistHostInfo is the host as the history knows it.
type HistHostInfo struct {
	ID                  int64
	Name, Tenant        string
	FirstSeen           int64
	GoneAt, FirstScanAt *int64
	RecordingSince      int64
}

// histHostCtxNow resolves the host inside the scope.
func (s *Store) histHost(ctx context.Context, sc Scope, name string) (HistHostInfo, error) {
	var h HistHostInfo
	if sc.Empty() || name == "" {
		return h, ErrHostNotVisible
	}
	var gone, scan sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT h.id, h.name, h.tenant_id, h.first_seen, h.gone_at, h.first_scan_at FROM hist_hosts h
 WHERE h.name=?2 AND (?1='null' OR h.tenant_id IN (SELECT value FROM json_each(?1)))`, sc.json(), name).
		Scan(&h.ID, &h.Name, &h.Tenant, &h.FirstSeen, &gone, &scan)
	if errors.Is(err, sql.ErrNoRows) {
		return h, ErrHostNotVisible
	}
	if err != nil {
		return h, err
	}
	h.GoneAt, h.FirstScanAt = nullPtr(gone), nullPtr(scan)
	var rec string
	if err := s.db.QueryRowContext(ctx, `SELECT v FROM history_state WHERE k=?`, histKeyRecordingSince).Scan(&rec); err == nil {
		for _, c := range rec {
			if c < '0' || c > '9' {
				break
			}
			h.RecordingSince = h.RecordingSince*10 + int64(c-'0')
		}
	}
	return h, nil
}

// HistoryHostInfo returns the host's history header (ErrHostNotVisible when the
// host is outside the scope).
func (s *Store) HistoryHostInfo(ctx context.Context, sc Scope, name string) (HistHostInfo, error) {
	return s.histHost(ctx, sc, name)
}

// orderBy builds "ORDER BY <expr> <dir>, <tiebreak>" from a whitelist.
func (l HistList) orderBy(exprs map[string]string, def string, tie string) string {
	e, ok := exprs[l.Sort]
	if !ok {
		e, l.Desc = exprs[def], true
	}
	dir := "ASC"
	if l.Desc {
		dir = "DESC"
	}
	return " ORDER BY " + e + " " + dir + ", " + tie + " " + dir
}

func (l HistList) limit() (int, int) {
	n := l.Limit
	if n <= 0 || n > 500 {
		n = 100
	}
	return n, max(l.Offset, 0)
}

// ---------------------------------------------------------------------------
// Package changes

// HistPkgChange is one package change of the host.
type HistPkgChange struct {
	ID                       int64
	Kind, Name, Arch, Source string
	Old, New                 string // "" = installed / removed
	ObservedAt               int64
	WindowFrom, WindowTo     int64
	ExactAt                  *int64
	ApprovalID, TaskID, Link int64
	Template                 string
	AfterGap                 bool
	FixedCount               int
	// Backfilled: rebuilt from a past PatchSight fix (H10), the times are approximate.
	Backfilled bool
}

// HistPkgChanges is one page of package changes with the total of the range.
type HistPkgChanges struct {
	Total int
	Rows  []HistPkgChange
}

var histPkgSort = map[string]string{
	HistSortWhen:   "c.observed_at",
	HistSortPkg:    "c.name",
	HistSortKind:   "c.kind",
	HistSortChange: "c.new_version",
	HistSortWindow: "c.window_to",
	HistSortFixed:  "c.fixed_count",
	HistSortRun:    "COALESCE(a.task_id, 0)",
	HistSortNotes:  "c.after_gap",
}

// HistoryPkgChanges lists the package changes of one host observed in [from, to).
func (s *Store) HistoryPkgChanges(ctx context.Context, sc Scope, host string, from, to time.Time, l HistList) (HistPkgChanges, error) {
	var out HistPkgChanges
	h, err := s.histHost(ctx, sc, host)
	if err != nil {
		return out, err
	}
	f, t := from.Unix(), to.Unix()
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pkg_changes WHERE host_id=?1 AND observed_at>=?2 AND observed_at<?3`, h.ID, f, t).Scan(&out.Total); err != nil {
		return out, err
	}
	lim, off := l.limit()
	out.Rows, err = queryAll(ctx, s.db, `SELECT c.id, c.kind, c.name, c.arch, c.source_name, c.old_version, c.new_version, c.observed_at, c.window_from, c.window_to,
 c.exact_at, c.approval_id, COALESCE(a.task_id,0), c.link, COALESCE(a.template,''), c.after_gap, c.fixed_count, c.backfilled
 FROM pkg_changes c LEFT JOIN approvals a ON a.id=c.approval_id AND c.approval_id<>0
 WHERE c.host_id=?1 AND c.observed_at>=?2 AND c.observed_at<?3`+l.orderBy(histPkgSort, HistSortWhen, "c.id")+` LIMIT ?4 OFFSET ?5`,
		func(r *sql.Rows, c *HistPkgChange) error {
			var exact sql.NullInt64
			var gap, bf int
			if err := r.Scan(&c.ID, &c.Kind, &c.Name, &c.Arch, &c.Source, &c.Old, &c.New, &c.ObservedAt, &c.WindowFrom, &c.WindowTo,
				&exact, &c.ApprovalID, &c.TaskID, &c.Link, &c.Template, &gap, &c.FixedCount, &bf); err != nil {
				return err
			}
			c.ExactAt, c.AfterGap, c.Backfilled = nullPtr(exact), gap != 0, bf != 0
			return nil
		}, h.ID, f, t, lim, off)
	return out, err
}

// ---------------------------------------------------------------------------
// Findings opened and closed

// HistFinding is one event of a finding life: it was opened or closed in the range.
type HistFinding struct {
	LifeID               int64
	Closed               bool // false: opened
	At                   int64
	After                int64 // the previous good scan (0 = baseline / unknown)
	Vuln, Pkg, Installed string
	Ecosystem            string
	FixedVersion         string
	Reason               int // closed only: 1 fixed 2 removed 3 db_change 4 host_gone
	Backfilled, Reopened bool
	ChangeID             int64
	ChgName, Old, New    string
	WindowFrom, WindowTo int64
	ApprovalID, TaskID   int64
}

// HistFindings is one page of finding events with the total of the range.
type HistFindings struct {
	Total int
	Rows  []HistFinding
}

var histFindSort = map[string]string{
	HistSortWhen:    "ev_at",
	HistSortEvent:   "ev",
	HistSortCVE:     "vuln_id",
	HistSortPkg:     "pkg",
	HistSortInst:    "installed",
	HistSortFixedIn: "fixed_version",
	HistSortOutcome: "reason",
	HistSortBy:      "chg_name",
}

// HistoryFindings lists the finding lives of one host opened or closed in [from, to).
func (s *Store) HistoryFindings(ctx context.Context, sc Scope, host string, from, to time.Time, l HistList) (HistFindings, error) {
	var out HistFindings
	h, err := s.histHost(ctx, sc, host)
	if err != nil {
		return out, err
	}
	f, t := from.Unix(), to.Unix()
	if err := s.db.QueryRowContext(ctx, `SELECT
 (SELECT COUNT(*) FROM finding_life WHERE host_id=?1 AND opened_at>=?2 AND opened_at<?3)+
 (SELECT COUNT(*) FROM finding_life WHERE host_id=?1 AND closed_at IS NOT NULL AND closed_at>=?2 AND closed_at<?3)`, h.ID, f, t).Scan(&out.Total); err != nil {
		return out, err
	}
	lim, off := l.limit()
	const cols = `l.id AS id, l.vuln_id AS vuln_id, l.pkg AS pkg, l.installed AS installed, l.fixed_version AS fixed_version, l.flags AS flags, l.ecosystem AS ecosystem`
	out.Rows, err = queryAll(ctx, s.db, `SELECT id, ev, ev_at, after_at, vuln_id, pkg, installed, fixed_version, reason, flags,
 chg_id, chg_name, old_v, new_v, w_from, w_to, approval_id, task_id, ecosystem FROM (
 SELECT `+cols+`, 0 AS ev, l.opened_at AS ev_at, l.opened_after AS after_at, 0 AS reason, 0 AS chg_id, '' AS chg_name, '' AS old_v, '' AS new_v,
  0 AS w_from, 0 AS w_to, 0 AS approval_id, 0 AS task_id
  FROM finding_life l WHERE l.host_id=?1 AND l.opened_at>=?2 AND l.opened_at<?3
 UNION ALL
 SELECT `+cols+`, 1, l.closed_at, COALESCE(l.closed_after,0), COALESCE(l.reason,0), COALESCE(c.id,0), COALESCE(c.name,''), COALESCE(c.old_version,''),
  COALESCE(c.new_version,''), COALESCE(c.window_from,0), COALESCE(c.window_to,0),
  COALESCE(NULLIF(l.approval_id,0), c.approval_id, 0), COALESCE(a.task_id,0)
  FROM finding_life l LEFT JOIN pkg_changes c ON c.id=l.pkg_change_id
  LEFT JOIN approvals a ON a.id=COALESCE(NULLIF(l.approval_id,0), c.approval_id, 0)
  WHERE l.host_id=?1 AND l.closed_at IS NOT NULL AND l.closed_at>=?2 AND l.closed_at<?3
 )`+l.orderBy(histFindSort, HistSortWhen, "id")+`, ev_at `+dirOf(l)+`, ev `+dirOf(l)+` LIMIT ?4 OFFSET ?5`,
		func(r *sql.Rows, v *HistFinding) error {
			var ev, flags int
			if err := r.Scan(&v.LifeID, &ev, &v.At, &v.After, &v.Vuln, &v.Pkg, &v.Installed, &v.FixedVersion, &v.Reason, &flags,
				&v.ChangeID, &v.ChgName, &v.Old, &v.New, &v.WindowFrom, &v.WindowTo, &v.ApprovalID, &v.TaskID, &v.Ecosystem); err != nil {
				return err
			}
			v.Closed, v.Backfilled, v.Reopened = ev == 1, flags&1 != 0, flags&2 != 0
			return nil
		}, h.ID, f, t, lim, off)
	return out, err
}

func dirOf(l HistList) string {
	if l.Desc || l.Sort == "" {
		return "DESC"
	}
	if _, ok := histFindSort[l.Sort]; !ok {
		return "DESC"
	}
	return "ASC"
}

// ---------------------------------------------------------------------------
// Containers and host events

// HistEvent is one row of the containers-and-events list. Kinds: the host_events
// kinds (baseline gap_inventory gap_scan gone returned renamed tenant reboot_on
// reboot_off os rollout) plus the container kinds "deploy" (a container started),
// "update" (it switched to another image build) and "stop".
type HistEvent struct {
	Kind, Subject, Detail string
	At                    int64
	// After is the start of the window the time is known to lie in (0 = exact or unknown).
	After int64
	// Until is the end of a gap (nil = still open); only for gap kinds.
	Until      *int64
	ApprovalID int64
	TaskID     int64
}

// HistEvents is one page of events with the total of the range.
type HistEvents struct {
	Total int
	Rows  []HistEvent
}

var histEventSort = map[string]string{
	HistSortWhen:    "ev_at",
	HistSortKind:    "kind",
	HistSortSubject: "subject",
	HistSortDetail:  "detail",
}

// events in range: point events by their time, gaps when they overlap the range.
const histEventRange = `e.host_id=?1 AND ((e.kind LIKE 'gap\_%' ESCAPE '\' AND e.at<?3 AND (e.until_at IS NULL OR e.until_at>=?2)) OR
 (e.kind NOT LIKE 'gap\_%' ESCAPE '\' AND e.at>=?2 AND e.at<?3))`

// HistoryEvents lists the host events and container deployments of one host in [from, to).
func (s *Store) HistoryEvents(ctx context.Context, sc Scope, host string, from, to time.Time, l HistList) (HistEvents, error) {
	var out HistEvents
	h, err := s.histHost(ctx, sc, host)
	if err != nil {
		return out, err
	}
	f, t := from.Unix(), to.Unix()
	if err := s.db.QueryRowContext(ctx, `SELECT
 (SELECT COUNT(*) FROM host_events e WHERE `+histEventRange+`)+
 (SELECT COUNT(*) FROM container_deploy d WHERE d.host_id=?1 AND d.from_at>=?2 AND d.from_at<?3)+
 (SELECT COUNT(*) FROM container_deploy d WHERE d.host_id=?1 AND d.to_at IS NOT NULL AND d.to_at>=?2 AND d.to_at<?3)`, h.ID, f, t).Scan(&out.Total); err != nil {
		return out, err
	}
	lim, off := l.limit()
	out.Rows, err = queryAll(ctx, s.db, `SELECT kind, subject, detail, ev_at, after_at, until_at, approval_id, task_id FROM (
 SELECT e.kind AS kind, e.a AS subject, e.b AS detail, e.at AS ev_at, 0 AS after_at, e.until_at AS until_at, e.approval_id AS approval_id,
  COALESCE(a.task_id,0) AS task_id, e.id AS id, 0 AS src
  FROM host_events e LEFT JOIN approvals a ON a.id=e.approval_id AND e.approval_id<>0 WHERE `+histEventRange+`
 UNION ALL
 SELECT CASE WHEN d.prev_digest_id>0 THEN 'update' ELSE 'deploy' END, d.container, d.image_ref, d.from_at, d.from_after, NULL, 0, 0, d.id, 1
  FROM container_deploy d WHERE d.host_id=?1 AND d.from_at>=?2 AND d.from_at<?3
 UNION ALL
 SELECT 'stop', d.container, d.image_ref, d.to_at, COALESCE(d.to_after,0), NULL, 0, 0, d.id, 2
  FROM container_deploy d WHERE d.host_id=?1 AND d.to_at IS NOT NULL AND d.to_at>=?2 AND d.to_at<?3
 )`+l.orderBy(histEventSort, HistSortWhen, "src, id")+` LIMIT ?4 OFFSET ?5`,
		func(r *sql.Rows, v *HistEvent) error {
			var until sql.NullInt64
			if err := r.Scan(&v.Kind, &v.Subject, &v.Detail, &v.At, &v.After, &until, &v.ApprovalID, &v.TaskID); err != nil {
				return err
			}
			v.Until = nullPtr(until)
			return nil
		}, h.ID, f, t, lim, off)
	return out, err
}

// ---------------------------------------------------------------------------
// Host x CVE

// HistVerdict is the answer to "is CVE X fixed on host Y".
type HistVerdict string

// The verdicts. HistVerdictUnknown is never "clean": a gap, a missing scan or a
// host that went missing means the state cannot be told.
const (
	HistVerdictOpen     HistVerdict = "open"     // an open life: the scanner shows it now
	HistVerdictFixed    HistVerdict = "fixed"    // the last life closed because the package was updated
	HistVerdictRemoved  HistVerdict = "removed"  // the last life closed because the package is gone
	HistVerdictAdvisory HistVerdict = "advisory" // the last life closed without a package change (advisory data changed)
	HistVerdictUnknown  HistVerdict = "unknown"
	HistVerdictNotSeen  HistVerdict = "notseen" // judged, and no finding was ever recorded
)

// HistChangeRef is the package change that closed a life.
type HistChangeRef struct {
	ID                       int64
	Kind, Name, Old, New     string
	WindowFrom, WindowTo     int64
	ExactAt                  *int64
	ApprovalID, TaskID, Link int64
	AfterGap                 bool
}

// HistCVELife is one life of the CVE on the host (one per source package).
type HistCVELife struct {
	LifeID                              int64
	Ecosystem, Source, Pkg, Installed   string
	FixedVersion                        string
	OpenedAfter, OpenedAt, PresentSince int64
	ClosedAfter, ClosedAt, FixedTo      *int64
	Reason                              int
	Backfilled, Reopened                bool
	// FixAt is when a fix first existed (nil = none); FixInferred: that time is when PatchSight
	// inferred the fix from the apt candidates, no scan has confirmed it.
	FixAt              *int64
	FixInferred        bool
	ApprovalID, TaskID int64
	Change             *HistChangeRef
}

// HistHostCVE is the Host x CVE answer.
type HistHostCVE struct {
	Host, Vuln string
	Verdict    HistVerdict
	// Gap is why the state is not certain today ("" = none): a HistGap* reason.
	Gap string
	// NoHistory: nothing was recorded for this host yet.
	NoHistory bool
	// Lives, newest first.
	Lives []HistCVELife
}

// HistoryHostCVE answers when CVE vuln was fixed on host, and by which update.
func (s *Store) HistoryHostCVE(ctx context.Context, sc Scope, host, vuln string) (*HistHostCVE, error) {
	h, err := s.histHost(ctx, sc, host)
	if err != nil {
		return nil, err
	}
	out := &HistHostCVE{Host: h.Name, Vuln: vuln}
	type row struct {
		HistCVELife
		chgID                    int64
		cKind, cName, cOld, cNew string
		cFrom, cTo               int64
		cExact                   sql.NullInt64
		cLink                    int64
		cGap                     int
	}
	rows, err := queryAll(ctx, s.db, `SELECT l.id, l.ecosystem, l.gs, l.pkg, l.installed, l.fixed_version, l.opened_after, l.opened_at, l.present_since,
 l.closed_after, l.closed_at, l.fixed_to, COALESCE(l.reason,0), l.flags, l.fix_at,
 COALESCE(NULLIF(l.approval_id,0), c.approval_id, 0), COALESCE(a.task_id,0),
 COALESCE(c.id,0), COALESCE(c.kind,''), COALESCE(c.name,''), COALESCE(c.old_version,''), COALESCE(c.new_version,''),
 COALESCE(c.window_from,0), COALESCE(c.window_to,0), c.exact_at, COALESCE(c.link,0), COALESCE(c.after_gap,0)
 FROM finding_life l LEFT JOIN pkg_changes c ON c.id=l.pkg_change_id
 LEFT JOIN approvals a ON a.id=COALESCE(NULLIF(l.approval_id,0), c.approval_id, 0)
 WHERE l.vuln_id=?1 AND l.host_id=?2 ORDER BY l.opened_at DESC, l.id DESC`,
		func(r *sql.Rows, v *row) error {
			var after, closed, fixedTo, fixAt sql.NullInt64
			var flags int
			if err := r.Scan(&v.LifeID, &v.Ecosystem, &v.Source, &v.Pkg, &v.Installed, &v.FixedVersion, &v.OpenedAfter, &v.OpenedAt, &v.PresentSince,
				&after, &closed, &fixedTo, &v.Reason, &flags, &fixAt, &v.ApprovalID, &v.TaskID,
				&v.chgID, &v.cKind, &v.cName, &v.cOld, &v.cNew, &v.cFrom, &v.cTo, &v.cExact, &v.cLink, &v.cGap); err != nil {
				return err
			}
			v.ClosedAfter, v.ClosedAt, v.FixedTo = nullPtr(after), nullPtr(closed), nullPtr(fixedTo)
			v.Backfilled, v.Reopened = flags&1 != 0, flags&2 != 0
			v.FixAt, v.FixInferred = nullPtr(fixAt), flags&lifeFlagFixInferred != 0
			return nil
		}, vuln, h.ID)
	if err != nil {
		return nil, err
	}
	for i := range rows {
		r := &rows[i]
		if r.chgID != 0 {
			r.Change = &HistChangeRef{ID: r.chgID, Kind: r.cKind, Name: r.cName, Old: r.cOld, New: r.cNew, WindowFrom: r.cFrom, WindowTo: r.cTo,
				ExactAt: nullPtr(r.cExact), ApprovalID: r.ApprovalID, TaskID: r.TaskID, Link: r.cLink, AfterGap: r.cGap != 0}
		}
		out.Lives = append(out.Lives, r.HistCVELife)
	}
	// where the host stands today: the same gap rules as the date-D read
	now := s.now().Unix()
	ctxs, err := s.histLoadHosts(ctx, sc, host, now)
	if err != nil {
		return nil, err
	}
	hc := ctxs[h.ID]
	if hc == nil {
		return nil, ErrHostNotVisible
	}
	out.Gap = hc.gap(now)
	out.NoHistory = now < h.RecordingSince
	open, last := false, (*HistCVELife)(nil)
	for i := range out.Lives {
		l := &out.Lives[i]
		if l.ClosedAt == nil {
			open = true
		} else if last == nil || *l.ClosedAt > *last.ClosedAt {
			last = l
		}
	}
	switch {
	case open:
		out.Verdict = HistVerdictOpen
		if out.Gap == HistGapUnscanned {
			out.Gap = ""
		}
	case last != nil:
		switch last.Reason {
		case 1:
			out.Verdict = HistVerdictFixed
		case 2:
			out.Verdict = HistVerdictRemoved
		case 4:
			out.Verdict = HistVerdictUnknown // the host went missing: nothing proves a fix
			if out.Gap == "" {
				out.Gap = HistGapGone
			}
		default:
			out.Verdict = HistVerdictAdvisory
		}
	case out.Gap != "" || out.NoHistory:
		out.Verdict = HistVerdictUnknown
	default:
		out.Verdict = HistVerdictNotSeen
	}
	sort.SliceStable(out.Lives, func(i, j int) bool { return out.Lives[i].OpenedAt > out.Lives[j].OpenedAt })
	return out, nil
}
