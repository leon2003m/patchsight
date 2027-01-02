package store

// Patch history, shared part (docs/HISTORY-DESIGN.md): the dimension tables
// hist_hosts and hist_digests, time helpers and the activity counter. The
// capture itself lives in the hook files, one per import path:
//
//	history_pkg.go    histOnSnapshot (ReplaceSnapshot: packages, containers, host events)
//	history_life.go   histOnScan, histOnScanFailure (saveScan, SaveScanFailure)
//	history_image.go  histOnImageScan, histOnImageScanFailure (SaveImageScanSource and its failure path)
//
// Each hook is called exactly once from the write transaction of its import
// path and does nothing while history is disabled.
//
// The dimension upkeep runs whether history is enabled or not. It is cheap (one
// read of hist_hosts and of the digests of the incoming containers per
// snapshot, a write only for a new, renamed, moved, gone or returned host or a
// new digest) and it keeps hist_hosts.tenant_id and the ids correct, so turning
// history on later needs no dimension backfill and no id ever changes.

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// HistoryOptions are the [history] settings the store needs (see SetHistory).
type HistoryOptions struct {
	// Enabled switches the capture hooks on.
	Enabled bool
	// GoneGrace: a host missing for longer has its lives closed by the sweeper.
	GoneGrace time.Duration
	// RetainFindings: retention of closed finding lives and lives of retired digests.
	RetainFindings time.Duration
	// RetainDailyHostCounts: daily resolution window of daily_host_counts.
	RetainDailyHostCounts time.Duration
	// PruneBatch: maximum rows deleted per prune transaction.
	PruneBatch int
	// MaxPkgChangesPerHostDay is the churn limit of pkg_changes: when a host
	// already has this many change rows on the current day (UTC), its next
	// changed list opens an inventory gap instead of a diff, and the first list
	// of the next day closes the gap with the net diff. A diff that starts below
	// the limit is always written in full.
	MaxPkgChangesPerHostDay int
	// MaxStateEventsPerHostDay is the churn limit of the reboot_on, reboot_off
	// and os events of a host per day: further flips update the last such event
	// of the day (the last state stays correct) instead of adding a row.
	MaxStateEventsPerHostDay int
}

// Defaults of HistoryOptions (the config package has the same values).
const (
	defaultHistGoneGrace      = 7 * 24 * time.Hour
	defaultHistRetain         = 24 * 30 * 24 * time.Hour
	defaultHistRetainDaily    = 395 * 24 * time.Hour
	defaultHistPruneBatchSize = 5000
	defaultHistMaxPkgChanges  = 10000
	defaultHistMaxStateEvents = 50
)

// SetHistory sets the history options. Call it once at startup, before
// OpenReadPool. Zero values select the defaults.
func (s *Store) SetHistory(o HistoryOptions) {
	if o.GoneGrace <= 0 {
		o.GoneGrace = defaultHistGoneGrace
	}
	if o.RetainFindings <= 0 {
		o.RetainFindings = defaultHistRetain
	}
	if o.RetainDailyHostCounts <= 0 {
		o.RetainDailyHostCounts = defaultHistRetainDaily
	}
	if o.PruneBatch <= 0 {
		o.PruneBatch = defaultHistPruneBatchSize
	}
	if o.MaxPkgChangesPerHostDay <= 0 {
		o.MaxPkgChangesPerHostDay = defaultHistMaxPkgChanges
	}
	if o.MaxStateEventsPerHostDay <= 0 {
		o.MaxStateEventsPerHostDay = defaultHistMaxStateEvents
	}
	s.hist = o
	if s.reader != nil {
		s.reader.hist = o
	}
}

// HistoryEnabled reports whether the history capture hooks are on.
func (s *Store) HistoryEnabled() bool { return s.hist.Enabled }

// histUnix is a time as the unix seconds the history tables store.
func histUnix(t time.Time) int64 { return t.Unix() }

// histDay is the day number (unix seconds / 86400, UTC) of a unix time.
func histDay(unix int64) int64 { return unix / 86400 }

// histNow is the store clock as unix seconds.
func (s *Store) histNow() int64 { return histUnix(s.now()) }

// histActivitySQL is the upsert of each counter of daily_host_activity, one
// constant statement per column (no column name is built from input).
var histActivitySQL = func() map[string]string {
	m := map[string]string{}
	for k, q := range map[string]string{
		"pkg_changed": `INSERT INTO daily_host_activity(day, host_id, pkg_changed) VALUES (?,?,?) ON CONFLICT(day, host_id) DO UPDATE SET pkg_changed=pkg_changed+excluded.pkg_changed`,
		"opened":      `INSERT INTO daily_host_activity(day, host_id, opened) VALUES (?,?,?) ON CONFLICT(day, host_id) DO UPDATE SET opened=opened+excluded.opened`,
		"fixed":       `INSERT INTO daily_host_activity(day, host_id, fixed) VALUES (?,?,?) ON CONFLICT(day, host_id) DO UPDATE SET fixed=fixed+excluded.fixed`,
		"removed":     `INSERT INTO daily_host_activity(day, host_id, removed) VALUES (?,?,?) ON CONFLICT(day, host_id) DO UPDATE SET removed=removed+excluded.removed`,
		"db_closed":   `INSERT INTO daily_host_activity(day, host_id, db_closed) VALUES (?,?,?) ON CONFLICT(day, host_id) DO UPDATE SET db_closed=db_closed+excluded.db_closed`,
		"deploys":     `INSERT INTO daily_host_activity(day, host_id, deploys) VALUES (?,?,?) ON CONFLICT(day, host_id) DO UPDATE SET deploys=deploys+excluded.deploys`,
	} {
		m[k] = q
	}
	return m
}()

// bumpActivity adds n to one counter of daily_host_activity (pkg_changed,
// opened, fixed, removed, db_closed, deploys) for a host and day, creating the
// row. It runs in the transaction that writes the event.
func bumpActivity(ctx context.Context, tx *sql.Tx, day, hostID int64, field string, n int) error {
	if n == 0 {
		return nil
	}
	q, ok := histActivitySQL[field]
	if !ok {
		return fmt.Errorf("history: unknown activity field %q", field)
	}
	_, err := tx.ExecContext(ctx, q, day, hostID, n)
	return err
}

// histHost is one hist_hosts row.
type histHost struct {
	ID          int64
	Name        string
	ZabbixID    string
	TenantID    string
	FirstSeen   int64
	GoneAt      sql.NullInt64
	PkgHash     string
	LangHash    string
	CtrHash     string
	PkgAt       int64
	PkgGapSince sql.NullInt64
	ScanOKAt    int64
}

// histHostDelta is one host of a snapshot: its hist_hosts row before the
// upkeep (Old, nil for a host seen for the first time) and the incoming
// snapshot (New). ID is the stable hist_hosts id either way.
type histHostDelta struct {
	ID  int64
	Old *histHost
	New *HostSnapshot
	// Renamed: same zabbix_id, new name (Old.Name is the previous one).
	Renamed bool
	// TenantMoved: the tenant differs from Old.TenantID.
	TenantMoved bool
	// Returned: the host was marked gone and is back.
	Returned bool
}

// histSnapshotDelta is what the dimension upkeep of ReplaceSnapshot found; it is
// the input of the snapshot hook.
type histSnapshotDelta struct {
	// At is the snapshot time (unix seconds).
	At int64
	// Hosts has one entry per incoming host, in snapshot order.
	Hosts []histHostDelta
	// Gone are the hosts that were present before and are missing now (their
	// hist_hosts rows are marked gone_at = At by the upkeep).
	Gone []histHost
}

const histHostCols = `id, name, zabbix_id, tenant_id, first_seen, gone_at, pkg_hash, lang_hash, ctr_hash, pkg_at, pkg_gap_since, scan_ok_at`

func scanHistHost(r *sql.Rows, h *histHost) error {
	return r.Scan(&h.ID, &h.Name, &h.ZabbixID, &h.TenantID, &h.FirstSeen, &h.GoneAt, &h.PkgHash, &h.LangHash, &h.CtrHash,
		&h.PkgAt, &h.PkgGapSince, &h.ScanOKAt)
}

// histSyncHosts brings hist_hosts in line with the incoming snapshot, inside
// the ReplaceSnapshot transaction and before hosts is rewritten: a new host
// gets a row, a host with a known zabbix_id and a new name keeps its id and is
// renamed, the tenant is copied from the snapshot, a host that is missing gets
// gone_at (history is kept), one that is back has it cleared. Rows are written
// only for a change, so an unchanged snapshot writes nothing.
func (s *Store) histSyncHosts(ctx context.Context, tx *sql.Tx, hosts []HostSnapshot, at int64) (*histSnapshotDelta, error) {
	rows, err := queryAllTx(ctx, tx, `SELECT `+histHostCols+` FROM hist_hosts`, scanHistHost)
	if err != nil {
		return nil, err
	}
	byName := make(map[string]*histHost, len(rows))
	for i := range rows {
		byName[rows[i].Name] = &rows[i]
	}
	incoming := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		incoming[h.Name] = true
	}
	// Rename candidates: rows whose name is not in the snapshot, by zabbix_id.
	// A zabbix_id shared by several such rows is ambiguous and is not renamed.
	cand := map[string]*histHost{}
	dup := map[string]bool{}
	for i := range rows {
		r := &rows[i]
		if r.ZabbixID == "" || incoming[r.Name] || r.GoneAt.Valid {
			continue
		}
		if _, ok := cand[r.ZabbixID]; ok {
			dup[r.ZabbixID] = true
		}
		cand[r.ZabbixID] = r
	}
	d := &histSnapshotDelta{At: at, Hosts: make([]histHostDelta, 0, len(hosts))}
	claimed := map[int64]bool{}
	retired := map[int64]bool{}
	for i := range hosts {
		h := &hosts[i]
		tenant := h.TenantID
		hd := histHostDelta{New: h}
		old := byName[h.Name]
		if old != nil && old.ZabbixID != "" && h.ZabbixID != "" && old.ZabbixID != h.ZabbixID {
			// the name is reused by a different Zabbix host: it is a new host, not
			// the old one back. The old row is retired under a free name so its
			// history does not pass to the new host.
			if _, err := tx.ExecContext(ctx, `UPDATE hist_hosts SET name=name||'#'||id, gone_at=COALESCE(gone_at, ?1) WHERE id=?2`, at, old.ID); err != nil {
				return nil, err
			}
			if !old.GoneAt.Valid {
				d.Gone = append(d.Gone, *old)
			}
			retired[old.ID] = true
			old = nil
		}
		if old == nil && h.ZabbixID != "" && !dup[h.ZabbixID] {
			if c := cand[h.ZabbixID]; c != nil && !claimed[c.ID] {
				old = c
				hd.Renamed = true
			}
		}
		switch {
		case old == nil:
			res, err := tx.ExecContext(ctx,
				`INSERT INTO hist_hosts(name, zabbix_id, tenant_id, first_seen) VALUES (?,?,?,?)`,
				h.Name, h.ZabbixID, tenant, at)
			if err != nil {
				return nil, err
			}
			if hd.ID, err = res.LastInsertId(); err != nil {
				return nil, err
			}
		default:
			claimed[old.ID] = true
			o := *old
			hd.Old, hd.ID = &o, old.ID
			hd.TenantMoved = old.TenantID != tenant
			hd.Returned = old.GoneAt.Valid
			if hd.Renamed || hd.TenantMoved || hd.Returned || old.ZabbixID != h.ZabbixID {
				if _, err := tx.ExecContext(ctx,
					`UPDATE hist_hosts SET name=?, zabbix_id=?, tenant_id=?, gone_at=NULL WHERE id=?`,
					h.Name, h.ZabbixID, tenant, old.ID); err != nil {
					return nil, err
				}
			}
		}
		d.Hosts = append(d.Hosts, hd)
	}
	for i := range rows {
		r := &rows[i]
		if incoming[r.Name] || r.GoneAt.Valid || claimed[r.ID] || retired[r.ID] {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE hist_hosts SET gone_at=? WHERE id=?`, at, r.ID); err != nil {
			return nil, err
		}
		d.Gone = append(d.Gone, *r)
	}
	return d, nil
}

// histRepo is the repository part of an image reference: no digest, no tag.
func histRepo(ref string) string {
	if i := strings.IndexByte(ref, '@'); i >= 0 {
		ref = ref[:i]
	}
	if i := strings.LastIndexByte(ref, ':'); i > strings.LastIndexByte(ref, '/') {
		ref = ref[:i]
	}
	return ref
}

// histSyncDigests inserts a hist_digests row for every digest of the incoming
// containers that has none, and fills an empty repo. Existing digests are not
// touched (no write for an unchanged snapshot).
func (s *Store) histSyncDigests(ctx context.Context, tx *sql.Tx, hosts []HostSnapshot, at int64) error {
	var want map[string]string
	for i := range hosts {
		for _, c := range hosts[i].Containers {
			if c.ImageDigest == "" {
				continue
			}
			if want == nil {
				want = map[string]string{}
			}
			ref := c.ScanRef
			if ref == "" {
				ref = c.ImageRef
			}
			if r := histRepo(ref); want[c.ImageDigest] == "" {
				want[c.ImageDigest] = r
			}
		}
	}
	if len(want) == 0 {
		return nil
	}
	type dg struct{ digest, repo string }
	have, err := queryAllTx(ctx, tx, `SELECT digest, repo FROM hist_digests`,
		func(r *sql.Rows, v *dg) error { return r.Scan(&v.digest, &v.repo) })
	if err != nil {
		return err
	}
	known := make(map[string]string, len(have))
	for _, h := range have {
		known[h.digest] = h.repo
	}
	for digest, repo := range want {
		r, ok := known[digest]
		switch {
		case !ok:
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO hist_digests(digest, repo, first_seen) VALUES (?,?,?)`, digest, repo, at); err != nil {
				return err
			}
		case r == "" && repo != "":
			if _, err := tx.ExecContext(ctx, `UPDATE hist_digests SET repo=? WHERE digest=?`, repo, digest); err != nil {
				return err
			}
		}
	}
	return nil
}

// histDigestState is what histTouchDigest found about a digest before an image scan.
type histDigestState struct {
	ID int64
	// FirstScan: this is the first successful scan of the digest.
	FirstScan bool
}

// histTouchDigest makes sure the digest has a hist_digests row and records the
// scan: a successful one sets scan_ok_at (and first_scan_at once) and clears
// retired_at (the digest is in use again); a failed one changes nothing but the
// row's existence.
func (s *Store) histTouchDigest(ctx context.Context, tx *sql.Tx, digest, ref string, at int64, ok bool) (histDigestState, error) {
	var st histDigestState
	var first sql.NullInt64
	var repo string
	err := tx.QueryRowContext(ctx, `SELECT id, first_scan_at, repo FROM hist_digests WHERE digest=?`, digest).Scan(&st.ID, &first, &repo)
	switch {
	case err == sql.ErrNoRows:
		res, err := tx.ExecContext(ctx, `INSERT INTO hist_digests(digest, repo, first_seen) VALUES (?,?,?)`, digest, histRepo(ref), at)
		if err != nil {
			return st, err
		}
		if st.ID, err = res.LastInsertId(); err != nil {
			return st, err
		}
	case err != nil:
		return st, err
	case repo == "" && ref != "":
		if _, err := tx.ExecContext(ctx, `UPDATE hist_digests SET repo=? WHERE id=?`, histRepo(ref), st.ID); err != nil {
			return st, err
		}
	}
	if ok {
		st.FirstScan = !first.Valid
		if _, err := tx.ExecContext(ctx,
			`UPDATE hist_digests SET scan_ok_at=?, first_scan_at=COALESCE(first_scan_at, ?), retired_at=NULL WHERE id=?`,
			at, at, st.ID); err != nil {
			return st, err
		}
	}
	return st, nil
}

// histHostID is the hist_hosts id of a host name (0 = none).
func histHostID(ctx context.Context, tx *sql.Tx, name string) (int64, error) {
	return scalarOrZero[int64](ctx, tx, `SELECT id FROM hist_hosts WHERE name=?`, name)
}

// scalarOrZero runs a query that selects one value; no row gives the zero value.
func scalarOrZero[T any](ctx context.Context, tx *sql.Tx, q string, args ...any) (T, error) {
	var v T
	err := tx.QueryRowContext(ctx, q, args...).Scan(&v)
	if err == sql.ErrNoRows {
		var zero T
		return zero, nil
	}
	return v, err
}
