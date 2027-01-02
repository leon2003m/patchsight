package store

// Patch history, date-D read (docs/HISTORY-DESIGN.md sections 2.5 and 4): "was
// host or container Y exposed to CVE X on date D". One function answers both
// the CVE page ("open on date D", fleet) and the host x CVE question (Host set);
// the H7/H8 pages and the H6 oracle all use it.
//
// Rules (the single source of the semantics):
//
//   - Host side, mode known: a life of the CVE with opened_at <= D < closed_at
//     (the scanner showed it). Mode exposed: present_since <= D < fixed_to (the
//     vulnerable version was installed; fixed_to is closed_at when no fixing
//     change is known).
//   - Container side: the container runs a digest on D (container_deploy) and the
//     digest has a life of the CVE on D. Known: opened_at <= D < closed_at.
//     Exposed: an image is immutable, so the lives of the digest's first scan
//     (initial) count from the deployment on, later lives from opened_at.
//   - A life covering D is positive evidence: state Open (with Gap set when D is
//     inside a gap). Without one, a gap, a host that was gone or no scan yet on
//     D makes the state Unknown, never Clean. D before the host's first_seen or
//     before recording began is NoHistory.
//   - A host that is gone at D (gone_at <= D, a host that never came back) has no
//     open lives and no containers.
//   - Tenant scope: every row joins hist_hosts and filters tenant_id by the scope.

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strconv"
	"time"
)

// HistMode is the notion of "open on D".
type HistMode string

const (
	// HistKnown: the scanner showed the finding (opened_at <= D < closed_at).
	HistKnown HistMode = "known"
	// HistExposed: the vulnerable version was installed (present_since <= D < fixed_to).
	HistExposed HistMode = "exposed"
)

// HistState is the answer for one host or container on date D.
type HistState string

// The states of an answer.
const (
	HistOpen      HistState = "open"
	HistClean     HistState = "clean"
	HistUnknown   HistState = "unknown"
	HistNoHistory HistState = "nohistory"
)

// Gap reasons (HistHostAsOf.Gap, HistContainerAsOf.Gap), in priority order.
const (
	HistGapGone      = "gone"        // the host was missing from the inventory
	HistGapScan      = "scan"        // the host scan failed, no good scan since
	HistGapInventory = "inventory"   // the package list was truncated, missing or stale
	HistGapDigest    = "digest-scan" // the image scan failed or was limited
	HistGapUnscanned = "unscanned"   // no scan had judged the host or digest yet
)

// HistAsOfQuery asks for the state on one date.
type HistAsOfQuery struct {
	// Vuln is the CVE or advisory id.
	Vuln string
	// At is the date D.
	At   time.Time
	Mode HistMode
	// Host narrows the answer to one host (by name): the host and each of its
	// containers on D are listed whatever their state, clean and no-history too.
	// Empty: the fleet; only Open and Unknown entries are listed.
	Host string
}

// HistHostLife is one finding life that covers D.
type HistHostLife struct {
	LifeID                        int64
	Ecosystem, GS, Pkg, Installed string
	OpenedAt, PresentSince        int64
	ClosedAt, FixedTo             *int64
	Reason                        int
	PkgChangeID                   *int64
	ApprovalID                    int64
	Backfilled                    bool
}

// HistHostAsOf is the host-side answer.
type HistHostAsOf struct {
	Host, Tenant string
	State        HistState
	// Gap: why the state is not certain on D ("" = none).
	Gap   string
	Lives []HistHostLife
}

// HistImageLife is one image life that covers D.
type HistImageLife struct {
	LifeID         int64
	Pkg, Installed string
	OpenedAt       int64
	Initial        bool
	ClosedAt       *int64
}

// HistContainerAsOf is the container-side answer.
type HistContainerAsOf struct {
	Host, Tenant, Container string
	Digest, Repo, ImageRef  string
	DeployFrom              int64
	DeployTo                *int64
	State                   HistState
	Gap                     string
	Lives                   []HistImageLife
}

// HistAsOf is the answer of HistoryAsOf, sorted by host (then container).
type HistAsOf struct {
	At             int64
	Mode           HistMode
	Vuln           string
	RecordingSince int64
	Hosts          []HistHostAsOf
	Containers     []HistContainerAsOf
}

const histScopeCond = `(?3='null' OR h.tenant_id IN (SELECT value FROM json_each(?3)))`

// histGapEventsSQL reads the gap and gone/returned events up to date D. The kind
// list is the predicate of the partial index host_events_host_gap (migration
// 0061): keep the two identical or the planner reads every event of every host.
var histGapEventsSQL = `SELECT e.host_id, e.kind, e.at, e.until_at FROM host_events e JOIN hist_hosts h ON h.id=e.host_id
 WHERE e.kind IN ('gap_inventory','gap_scan','gone','returned') AND e.at<=?2
 AND (e.kind IN ('gone','returned') OR e.until_at IS NULL OR e.until_at>?2) AND ` + histScopeCond + ` AND (?4='' OR h.name=?4) AND ?1=''
 ORDER BY e.host_id, e.at, e.id`

// histHostCtx is what the reader knows about one host for date D.
type histHostCtx struct {
	id        int64
	name      string
	tenant    string
	firstSeen int64
	goneAt    sql.NullInt64
	firstScan sql.NullInt64
	goneOnD   bool // inside a gone interval of the events (or gone for good)
	scanGap   bool
	invGap    bool
}

// gap is the reason in priority order: gone, scan, inventory, unscanned.
func (h *histHostCtx) gap(at int64) string {
	switch {
	case h.goneOnD:
		return HistGapGone
	case h.scanGap:
		return HistGapScan
	case h.invGap:
		return HistGapInventory
	case !h.firstScan.Valid || h.firstScan.Int64 > at:
		return HistGapUnscanned
	}
	return ""
}

// histLoadHosts reads the hosts of the scope (one host when name is set) with
// their gap state on at.
func (s *Store) histLoadHosts(ctx context.Context, sc Scope, name string, at int64) (map[int64]*histHostCtx, error) {
	rows, err := queryAll(ctx, s.db, `SELECT h.id, h.name, h.tenant_id, h.first_seen, h.gone_at, h.first_scan_at FROM hist_hosts h
 WHERE `+histScopeCond+` AND (?4='' OR h.name=?4) AND (?4<>'' OR h.first_seen<=?2) AND ?1=''`,
		func(r *sql.Rows, h *histHostCtx) error {
			return r.Scan(&h.id, &h.name, &h.tenant, &h.firstSeen, &h.goneAt, &h.firstScan)
		}, "", at, sc.json(), name)
	if err != nil {
		return nil, err
	}
	m := make(map[int64]*histHostCtx, len(rows))
	for i := range rows {
		h := &rows[i]
		h.goneOnD = h.goneAt.Valid && h.goneAt.Int64 <= at
		m[h.id] = h
	}
	type ev struct {
		host  int64
		kind  string
		at    int64
		until sql.NullInt64
	}
	evs, err := queryAll(ctx, s.db, histGapEventsSQL,
		func(r *sql.Rows, e *ev) error { return r.Scan(&e.host, &e.kind, &e.at, &e.until) }, "", at, sc.json(), name)
	if err != nil {
		return nil, err
	}
	gone := map[int64]bool{}
	for _, e := range evs {
		switch e.kind {
		case "gone":
			gone[e.host] = true
		case "returned":
			gone[e.host] = false
		case "gap_scan":
			if h := m[e.host]; h != nil {
				h.scanGap = true
			}
		case "gap_inventory":
			if h := m[e.host]; h != nil {
				h.invGap = true
			}
		}
	}
	for id, g := range gone {
		if h := m[id]; h != nil && g {
			h.goneOnD = true
		}
	}
	return m, nil
}

// HistoryAsOf answers the date-D question (see the rules at the top of the file).
// A Host that does not exist or is outside the scope gives ErrHostNotVisible.
func (s *Store) HistoryAsOf(ctx context.Context, sc Scope, q HistAsOfQuery) (*HistAsOf, error) {
	if q.Mode == "" {
		q.Mode = HistKnown
	}
	if q.Mode != HistKnown && q.Mode != HistExposed {
		return nil, errors.New("history: unknown mode " + string(q.Mode))
	}
	at := q.At.Unix()
	out := &HistAsOf{At: at, Mode: q.Mode, Vuln: q.Vuln}
	if sc.Empty() {
		if q.Host != "" {
			return nil, ErrHostNotVisible
		}
		return out, nil
	}
	var rec string
	err := s.db.QueryRowContext(ctx, `SELECT v FROM history_state WHERE k=?`, histKeyRecordingSince).Scan(&rec)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	out.RecordingSince, _ = strconv.ParseInt(rec, 10, 64)
	hosts, err := s.histLoadHosts(ctx, sc, q.Host, at)
	if err != nil {
		return nil, err
	}
	if q.Host != "" && len(hosts) == 0 {
		return nil, ErrHostNotVisible
	}
	if out.Hosts, err = s.histAsOfHosts(ctx, sc, q, at, out.RecordingSince, hosts); err != nil {
		return nil, err
	}
	out.Containers, err = s.histAsOfContainers(ctx, sc, q, at, out.RecordingSince, hosts)
	return out, err
}

func (s *Store) histAsOfHosts(ctx context.Context, sc Scope, q HistAsOfQuery, at, rec int64, hosts map[int64]*histHostCtx) ([]HistHostAsOf, error) {
	cond := `l.opened_at<=?2 AND (l.closed_at IS NULL OR l.closed_at>?2)`
	if q.Mode == HistExposed {
		cond = `l.present_since<=?2 AND COALESCE(l.fixed_to, l.closed_at, 9223372036854775807)>?2`
	}
	type lr struct {
		host int64
		HistHostLife
	}
	lives, err := queryAll(ctx, s.db, `SELECT l.host_id, l.id, l.ecosystem, l.gs, l.pkg, l.installed, l.opened_at, l.present_since, l.closed_at, l.fixed_to,
 COALESCE(l.reason,0), l.pkg_change_id, l.approval_id, l.flags&1
 FROM finding_life l JOIN hist_hosts h ON h.id=l.host_id
 WHERE l.vuln_id=?1 AND `+cond+` AND (h.gone_at IS NULL OR h.gone_at>?2) AND `+histScopeCond+` AND (?4='' OR h.name=?4)`,
		func(r *sql.Rows, v *lr) error {
			var closed, fixed, chg sql.NullInt64
			var bf int
			if err := r.Scan(&v.host, &v.LifeID, &v.Ecosystem, &v.GS, &v.Pkg, &v.Installed, &v.OpenedAt, &v.PresentSince, &closed, &fixed,
				&v.Reason, &chg, &v.ApprovalID, &bf); err != nil {
				return err
			}
			v.Backfilled = bf != 0
			v.ClosedAt, v.FixedTo, v.PkgChangeID = nullPtr(closed), nullPtr(fixed), nullPtr(chg)
			return nil
		}, q.Vuln, at, sc.json(), q.Host)
	if err != nil {
		return nil, err
	}
	by := map[int64][]HistHostLife{}
	for _, l := range lives {
		by[l.host] = append(by[l.host], l.HistHostLife)
	}
	var out []HistHostAsOf
	for id, h := range hosts {
		a := HistHostAsOf{Host: h.name, Tenant: h.tenant, Lives: by[id]}
		gap := h.gap(at)
		switch {
		case at < h.firstSeen || at < rec:
			a.State = HistNoHistory
		case len(a.Lives) > 0:
			a.State = HistOpen
			if gap != HistGapUnscanned {
				a.Gap = gap
			}
		case gap != "":
			a.State, a.Gap = HistUnknown, gap
		default:
			a.State = HistClean
		}
		if q.Host == "" && a.State != HistOpen && a.State != HistUnknown {
			continue
		}
		sort.Slice(a.Lives, func(i, j int) bool { return a.Lives[i].LifeID < a.Lives[j].LifeID })
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out, nil
}

func nullPtr(n sql.NullInt64) *int64 {
	if !n.Valid {
		return nil
	}
	v := n.Int64
	return &v
}

type histDeploy struct {
	id, hostID, digestID int64
	container, ref       string
	from                 int64
	to                   sql.NullInt64
	digest, repo         string
	firstScan            sql.NullInt64
	digestGap            bool
}

const histDeployCols = `d.id, d.host_id, d.digest_id, d.container, d.image_ref, d.from_at, d.to_at, g.digest, g.repo, g.first_scan_at,
 EXISTS (SELECT 1 FROM digest_gaps x WHERE x.digest_id=g.id AND x.from_at<=?2 AND (x.until_at IS NULL OR x.until_at>?2))`

func scanHistDeploy(r *sql.Rows, d *histDeploy) error {
	return r.Scan(&d.id, &d.hostID, &d.digestID, &d.container, &d.ref, &d.from, &d.to, &d.digest, &d.repo, &d.firstScan, &d.digestGap)
}

func (s *Store) histAsOfContainers(ctx context.Context, sc Scope, q HistAsOfQuery, at, rec int64, hosts map[int64]*histHostCtx) ([]HistContainerAsOf, error) {
	life := `i.opened_at<=?2 AND (i.closed_at IS NULL OR i.closed_at>?2)`
	if q.Mode == HistExposed {
		life = `(i.initial=1 OR i.opened_at<=?2) AND (i.closed_at IS NULL OR i.closed_at>?2)`
	}
	const live = `d.from_at<=?2 AND (d.to_at IS NULL OR d.to_at>?2) AND (h.gone_at IS NULL OR h.gone_at>?2)`
	type lr struct {
		HistImageLife
		deploy histDeploy
	}
	evid, err := queryAll(ctx, s.db, `SELECT `+histDeployCols+`, i.id, i.pkg, i.installed, i.opened_at, i.initial, i.closed_at
 FROM image_life i JOIN container_deploy d ON d.digest_id=i.digest_id AND d.proven=1 JOIN hist_hosts h ON h.id=d.host_id JOIN hist_digests g ON g.id=d.digest_id
 WHERE i.vuln_id=?1 AND `+life+` AND `+live+` AND `+histScopeCond+` AND (?4='' OR h.name=?4)`,
		func(r *sql.Rows, v *lr) error {
			var closed sql.NullInt64
			var initial int
			if err := r.Scan(&v.deploy.id, &v.deploy.hostID, &v.deploy.digestID, &v.deploy.container, &v.deploy.ref, &v.deploy.from, &v.deploy.to,
				&v.deploy.digest, &v.deploy.repo, &v.deploy.firstScan, &v.deploy.digestGap,
				&v.LifeID, &v.Pkg, &v.Installed, &v.OpenedAt, &initial, &closed); err != nil {
				return err
			}
			v.Initial, v.ClosedAt = initial == 1, nullPtr(closed)
			v.OpenedAt = max(v.OpenedAt, v.deploy.from) // the life is per digest, fleet-wide
			return nil
		}, q.Vuln, at, sc.json(), q.Host)
	if err != nil {
		return nil, err
	}
	deploys := map[int64]*histDeploy{}
	lives := map[int64][]HistImageLife{}
	for i := range evid {
		d := evid[i].deploy
		deploys[d.id] = &d
		lives[d.id] = append(lives[d.id], evid[i].HistImageLife)
	}
	// The containers that may be unknown (digest not scanned yet, scan gap), or all of the host.
	var more []histDeploy
	if q.Host != "" {
		more, err = queryAll(ctx, s.db, `SELECT `+histDeployCols+` FROM container_deploy d JOIN hist_hosts h ON h.id=d.host_id JOIN hist_digests g ON g.id=d.digest_id
 WHERE ?1<>'' AND `+live+` AND `+histScopeCond+` AND h.name=?4`, scanHistDeploy, q.Vuln, at, sc.json(), q.Host)
	} else {
		more, err = queryAll(ctx, s.db, `WITH unk(id) AS (
  SELECT id FROM hist_digests WHERE first_seen<=?2 AND (first_scan_at IS NULL OR first_scan_at>?2)
  UNION SELECT digest_id FROM digest_gaps WHERE from_at<=?2 AND (until_at IS NULL OR until_at>?2))
 SELECT `+histDeployCols+` FROM unk JOIN container_deploy d ON d.digest_id=unk.id JOIN hist_hosts h ON h.id=d.host_id JOIN hist_digests g ON g.id=d.digest_id
 WHERE ?1<>'' AND `+live+` AND `+histScopeCond+` AND ?4=''`, scanHistDeploy, q.Vuln, at, sc.json(), "")
	}
	if err != nil {
		return nil, err
	}
	if q.Host == "" { // the containers of hosts that are inside a gone interval on D are unknown too
		var ids []int64
		for id, h := range hosts {
			if h.goneOnD {
				ids = append(ids, id)
			}
		}
		if len(ids) > 0 {
			b, _ := json.Marshal(ids) // []int64 always marshals
			gone, err := queryAll(ctx, s.db, `SELECT `+histDeployCols+` FROM container_deploy d JOIN hist_hosts h ON h.id=d.host_id JOIN hist_digests g ON g.id=d.digest_id
 WHERE ?1<>'' AND `+live+` AND `+histScopeCond+` AND ?4='' AND d.host_id IN (SELECT value FROM json_each(?5))`, scanHistDeploy, q.Vuln, at, sc.json(), "", string(b))
			if err != nil {
				return nil, err
			}
			more = append(more, gone...)
		}
	}
	for i := range more {
		if _, ok := deploys[more[i].id]; !ok {
			d := more[i]
			deploys[d.id] = &d
		}
	}
	var out []HistContainerAsOf
	for _, d := range deploys {
		h := hosts[d.hostID]
		if h == nil {
			continue
		}
		a := HistContainerAsOf{Host: h.name, Tenant: h.tenant, Container: d.container, Digest: d.digest, Repo: d.repo, ImageRef: d.ref,
			DeployFrom: d.from, DeployTo: nullPtr(d.to), Lives: lives[d.id]}
		gap := ""
		switch {
		case h.goneOnD:
			gap = HistGapGone
		case d.digestGap:
			gap = HistGapDigest
		}
		unscanned := !d.firstScan.Valid || d.firstScan.Int64 > at
		switch {
		case at < h.firstSeen || at < rec:
			a.State = HistNoHistory
		case len(a.Lives) > 0:
			a.State, a.Gap = HistOpen, gap
		case gap != "":
			a.State, a.Gap = HistUnknown, gap
		case unscanned:
			a.State, a.Gap = HistUnknown, HistGapUnscanned
		default:
			a.State = HistClean
		}
		if q.Host == "" && a.State != HistOpen && a.State != HistUnknown {
			continue
		}
		out = append(out, a)
	}
	slices.SortFunc(out, func(x, y HistContainerAsOf) int {
		return cmp.Or(cmp.Compare(x.Host, y.Host), cmp.Compare(x.Container, y.Container))
	})
	return out, nil
}
