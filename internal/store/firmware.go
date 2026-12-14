package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"patchsight/internal/inventory"
)

// Firmware inventory (docs/FIRMWARE.md): the firmware versions the hosts report in the Zabbix item
// patchsight.firmware, with the history of version changes. A host with no usable data is "not
// covered", never "up to date".

// Statuses of a firmware host row.
const (
	FirmwareHostOK      = "ok"
	FirmwareHostVirtual = "virtual"
	FirmwareHostGap     = "gap"
)

// Sort keys of the firmware list (the whitelist of the web page).
const (
	FirmwareSortHost      = "host"
	FirmwareSortComponent = "component"
	FirmwareSortVendor    = "vendor"
	FirmwareSortModel     = "model"
	FirmwareSortVersion   = "version"
	FirmwareSortDate      = "date"
)

// FirmwareRow is one firmware component of one host.
type FirmwareRow struct {
	Host, Kind, ID, Name         string
	Vendor, Model, Version, Date string
	Source, GUIDs                string
	FirstSeen, LastSeen          string
}

// FirmwareChange is one history entry. OldVersion "" = first seen, NewVersion "" = removed.
type FirmwareChange struct {
	ID                           int64
	Host, Kind, ItemID, Name     string
	Vendor, Model                string
	OldVersion, NewVersion, Time string
}

// FirmwareHost is the state of the firmware data of one host.
type FirmwareHost struct {
	Host, Status, Reason, Virt string
	Generated, UpdatedAt       string
	SysVendor, SysProduct      string
	Errors                     []string
}

// FirmwareFilter selects rows of the list. Every text is a case-insensitive substring; Kind is exact.
type FirmwareFilter struct {
	Host, Kind, Vendor, Model, Version string
}

// FirmwareSort is the sort of the list.
type FirmwareSort struct {
	Key  string
	Desc bool
}

// FirmwareCover counts the hosts in a scope by firmware coverage.
type FirmwareCover struct {
	Hosts      int // all hosts in scope
	Reporting  int // hosts with current firmware data
	Virtual    int // virtual machines (report no firmware, not flagged)
	NotCovered int // no item, item unusable or data too old
}

// FirmwareGapRow is a host that is not covered, with the reason.
type FirmwareGapRow struct{ Host, Reason string }

const firmwareNoItemReason = "The host sends no firmware item (patchsight.firmware): link the template and install the scan timer."

func firmwareTime(t time.Time) string { return t.UTC().Format(cryptoTime) }

// firmwareErrorKinds returns the kinds whose part of the scan failed on the host. "items:" (limit
// reached) and an unknown prefix cover all kinds: a component that is missing then is not a removal.
func firmwareErrorKinds(errs []string) map[string]bool {
	m := map[string]bool{}
	for _, e := range errs {
		p, _, ok := strings.Cut(e, ":")
		if !ok {
			continue
		}
		if p == "items" {
			for _, k := range inventory.FirmwareKinds {
				m[k] = true
			}
		}
		m[p] = true
	}
	return m
}

// RecordFirmwareScan stores the scan of one host: the components as reported, and a history entry
// for every component that is new, changed its version, or is gone. A component of a kind whose part
// of the scan failed on the host (an entry in Errors) is kept: a failed tool is no removal. It returns
// the number of history entries. The history entry is dated with the time of the scan on the host.
func (s *Store) RecordFirmwareScan(ctx context.Context, host string, f inventory.FirmwareScan, now time.Time) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	at := firmwareTime(f.GeneratedAt)
	type key struct{ kind, id string }
	old := map[key]FirmwareRow{}
	rows, err := queryAllTx(ctx, tx, `SELECT host, kind, id, name, vendor, model, version, date, source, guids, first_seen, last_seen FROM firmware_items WHERE host=?1`, scanFirmwareRow, host)
	if err != nil {
		return 0, err
	}
	for _, r := range rows {
		old[key{r.Kind, r.ID}] = r
	}
	changes := 0
	change := func(r FirmwareRow, from, to string) error {
		changes++
		_, err := tx.ExecContext(ctx, `INSERT INTO firmware_changes(host, kind, item_id, name, vendor, model, old_version, new_version, observed_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)`,
			host, r.Kind, r.ID, r.Name, r.Vendor, r.Model, from, to, at)
		return err
	}
	seen := map[key]bool{}
	for _, it := range f.Items {
		k := key{it.Kind, it.ID}
		seen[k] = true
		r := FirmwareRow{Host: host, Kind: it.Kind, ID: it.ID, Name: it.Name, Vendor: it.Vendor, Model: it.Model, Version: it.Version, Date: it.Date, Source: it.Source, GUIDs: strings.Join(it.GUIDs, " ")}
		prev, had := old[k]
		if !had || prev.Version != it.Version {
			if err := change(r, prev.Version, it.Version); err != nil {
				return 0, err
			}
		}
		first := at
		if had {
			first = prev.FirstSeen
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO firmware_items(host, kind, id, name, vendor, model, version, date, source, guids, first_seen, last_seen)
VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)
ON CONFLICT(host, kind, id) DO UPDATE SET name=excluded.name, vendor=excluded.vendor, model=excluded.model, version=excluded.version,
 date=excluded.date, source=excluded.source, guids=excluded.guids, last_seen=excluded.last_seen`,
			host, r.Kind, r.ID, r.Name, r.Vendor, r.Model, r.Version, r.Date, r.Source, r.GUIDs, first, at); err != nil {
			return 0, err
		}
	}
	failed := firmwareErrorKinds(f.Errors)
	for k, r := range old {
		if seen[k] || failed[k.kind] {
			continue
		}
		if err := change(r, r.Version, ""); err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM firmware_items WHERE host=?1 AND kind=?2 AND id=?3`, host, k.kind, k.id); err != nil {
			return 0, err
		}
	}
	status := FirmwareHostOK
	if f.Virtual != "" {
		status = FirmwareHostVirtual
	}
	errs := f.Errors
	if errs == nil {
		errs = []string{}
	}
	eb, _ := json.Marshal(errs)
	if _, err := tx.ExecContext(ctx, `INSERT INTO firmware_hosts(host, status, reason, virt, generated, updated_at, sys_vendor, sys_product, errors)
VALUES(?1,?2,'',?3,?4,?5,?6,?7,?8)
ON CONFLICT(host) DO UPDATE SET status=excluded.status, reason='', virt=excluded.virt, generated=excluded.generated, updated_at=excluded.updated_at,
 sys_vendor=excluded.sys_vendor, sys_product=excluded.sys_product, errors=excluded.errors`,
		host, status, f.Virtual, at, firmwareTime(now), f.System.Vendor, f.System.Product, string(eb)); err != nil {
		return 0, err
	}
	return changes, tx.Commit()
}

// RecordFirmwareGaps marks hosts that have no usable firmware data now (item missing, unsupported,
// unreadable, too old). Their stored components are kept for the history but are not listed as
// current. It returns how many hosts changed; a host whose row already says the same is not written.
func (s *Store) RecordFirmwareGaps(ctx context.Context, gaps map[string]string, now time.Time) (int, error) {
	if len(gaps) == 0 {
		return 0, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	changed := 0
	for host, reason := range gaps {
		var st, rs string
		err := tx.QueryRowContext(ctx, `SELECT status, reason FROM firmware_hosts WHERE host=?1`, host).Scan(&st, &rs)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return 0, err
		}
		if err == nil && st == FirmwareHostGap && rs == reason {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO firmware_hosts(host, status, reason, updated_at) VALUES(?1,'gap',?2,?3)
ON CONFLICT(host) DO UPDATE SET status='gap', reason=excluded.reason, updated_at=excluded.updated_at`, host, reason, firmwareTime(now)); err != nil {
			return 0, err
		}
		changed++
	}
	return changed, tx.Commit()
}

// FirmwareScanTimes returns, per host with usable data (ok or virtual), the time of the scan that is
// stored. The collector skips a scan that is already stored.
func (s *Store) FirmwareScanTimes(ctx context.Context) (map[string]string, error) {
	return s.hostTimes(ctx, `SELECT host, generated FROM firmware_hosts WHERE status IN ('ok','virtual')`)
}

// hostTimes runs a query that returns (host, time) and gives the rows as a map.
func (s *Store) hostTimes(ctx context.Context, query string) (map[string]string, error) {
	rows, err := queryAll(ctx, s.q(), query, func(r *sql.Rows, v *[2]string) error { return r.Scan(&v[0], &v[1]) })
	if err != nil {
		return nil, err
	}
	m := make(map[string]string, len(rows))
	for _, r := range rows {
		m[r[0]] = r[1]
	}
	return m, nil
}

// FirmwareTimeString formats a time the way the firmware tables store it.
func FirmwareTimeString(t time.Time) string { return firmwareTime(t) }

// PruneFirmwareHosts deletes the host rows and components of hosts that are not in keep any more
// (not in the inventory). The history stays.
func (s *Store) PruneFirmwareHosts(ctx context.Context, keep map[string]bool) error {
	return s.pruneHosts(ctx, "firmware_hosts", keep, "firmware_items")
}

// pruneHosts deletes, for every host of hostTable that is not in keep, its rows in the tables and in hostTable.
// The names are constants of the callers.
func (s *Store) pruneHosts(ctx context.Context, hostTable string, keep map[string]bool, tables ...string) error {
	hosts, err := queryAll(ctx, s.q(), `SELECT host FROM `+hostTable, func(r *sql.Rows, v *string) error { return r.Scan(v) }) // #nosec G202 -- constant table name
	if err != nil {
		return err
	}
	for _, h := range hosts {
		if keep[h] {
			continue
		}
		for _, t := range append(tables, hostTable) {
			if _, err := s.db.ExecContext(ctx, `DELETE FROM `+t+` WHERE host=?1`, h); err != nil { // #nosec G202 -- constant table names
				return err
			}
		}
	}
	return nil
}

func scanFirmwareRow(r *sql.Rows, v *FirmwareRow) error {
	return r.Scan(&v.Host, &v.Kind, &v.ID, &v.Name, &v.Vendor, &v.Model, &v.Version, &v.Date, &v.Source, &v.GUIDs, &v.FirstSeen, &v.LastSeen)
}

const firmwareCols = `i.host, i.kind, i.id, i.name, i.vendor, i.model, i.version, i.date, i.source, i.guids, i.first_seen, i.last_seen`

func (f FirmwareFilter) build(sc Scope) *sqlArgs {
	a := &sqlArgs{}
	a.add(hostScopeSQL("i.host", "?"), sc.json())
	if f.Host != "" {
		a.add(`instr(lower(i.host), lower(?))>0`, f.Host)
	}
	if f.Kind != "" {
		a.add(`i.kind=?`, f.Kind)
	}
	if f.Vendor != "" {
		a.add(`instr(lower(i.vendor), lower(?))>0`, f.Vendor)
	}
	if f.Model != "" {
		a.add(`instr(lower(i.model), lower(?))>0`, f.Model)
	}
	if f.Version != "" {
		a.add(`instr(lower(i.version), lower(?))>0`, f.Version)
	}
	return a
}

func (so FirmwareSort) order() string {
	d := orderDir(so.Desc)
	switch so.Key {
	case FirmwareSortComponent:
		return `i.kind` + d + `, i.name` + d + `, i.host, i.id`
	case FirmwareSortVendor:
		return `i.vendor COLLATE NOCASE` + d + `, i.model COLLATE NOCASE, i.host, i.kind, i.id`
	case FirmwareSortModel:
		return `i.model COLLATE NOCASE` + d + `, i.vendor COLLATE NOCASE, i.host, i.kind, i.id`
	case FirmwareSortVersion:
		return `i.version` + d + `, i.host, i.kind, i.id`
	case FirmwareSortDate:
		return `i.date` + d + `, i.host, i.kind, i.id`
	}
	return `i.host` + d + `, i.kind, i.id`
}

// ListFirmware returns one page of the current components of the hosts in sc that have current data,
// filtered and sorted over all rows on the server.
func (s *Store) ListFirmware(ctx context.Context, sc Scope, f FirmwareFilter, so FirmwareSort, pg CryptoPage) (CryptoRowsPage[FirmwareRow], error) {
	a := f.build(sc)
	a.raw(`i.host IN (SELECT host FROM firmware_hosts WHERE status='ok')`)
	// only hosts of the inventory, like FirmwareCoverage: the header count and the rows are the same hosts
	a.raw(`i.host IN (SELECT name FROM hosts)`)
	return cryptoPage(ctx, s, "firmware_items i", firmwareCols, so.order(), a, pg, scanFirmwareRow)
}

// FirmwareCoverage counts the hosts of sc by coverage.
func (s *Store) FirmwareCoverage(ctx context.Context, sc Scope) (FirmwareCover, error) {
	var c FirmwareCover
	err := s.q().QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(f.status='ok'),0), COALESCE(SUM(f.status='virtual'),0)
FROM hosts h LEFT JOIN firmware_hosts f ON f.host=h.name WHERE `+hostScopeSQL("h.name", "?1"), sc.json()).Scan(&c.Hosts, &c.Reporting, &c.Virtual)
	c.NotCovered = c.Hosts - c.Reporting - c.Virtual
	return c, err
}

// FirmwareNotCovered lists up to limit hosts of sc without current firmware data, with the reason.
func (s *Store) FirmwareNotCovered(ctx context.Context, sc Scope, limit int) ([]FirmwareGapRow, error) {
	return queryAll(ctx, s.q(), `SELECT h.name, COALESCE(NULLIF(f.reason,''), ?3) FROM hosts h LEFT JOIN firmware_hosts f ON f.host=h.name
WHERE `+hostScopeSQL("h.name", "?1")+` AND (f.status IS NULL OR f.status='gap') ORDER BY h.name LIMIT ?2`,
		func(r *sql.Rows, v *FirmwareGapRow) error { return r.Scan(&v.Host, &v.Reason) }, sc.json(), limit, firmwareNoItemReason)
}

// FirmwareChanges returns the newest history entries of the hosts in sc, newest first; host "" = all.
func (s *Store) FirmwareChanges(ctx context.Context, sc Scope, host string, limit int) ([]FirmwareChange, error) {
	return queryAll(ctx, s.q(), `SELECT c.id, c.host, c.kind, c.item_id, c.name, c.vendor, c.model, c.old_version, c.new_version, c.observed_at
FROM firmware_changes c WHERE `+hostScopeSQL("c.host", "?1")+` AND (?2='' OR c.host=?2) ORDER BY c.observed_at DESC, c.id DESC LIMIT ?3`,
		scanFirmwareChange, sc.json(), host, limit)
}

func scanFirmwareChange(r *sql.Rows, v *FirmwareChange) error {
	return r.Scan(&v.ID, &v.Host, &v.Kind, &v.ItemID, &v.Name, &v.Vendor, &v.Model, &v.OldVersion, &v.NewVersion, &v.Time)
}

// FirmwareHostDetail returns the firmware state of one host in sc with all its current components.
// ok=false: the host has no firmware row (it never sent the item) or is not in sc.
func (s *Store) FirmwareHostDetail(ctx context.Context, sc Scope, host string) (FirmwareHost, []FirmwareRow, bool, error) {
	var h FirmwareHost
	var errs string
	err := s.q().QueryRowContext(ctx, `SELECT host, status, reason, virt, generated, updated_at, sys_vendor, sys_product, errors FROM firmware_hosts
WHERE host=?1 AND `+hostScopeSQL("host", "?2"), host, sc.json()).Scan(&h.Host, &h.Status, &h.Reason, &h.Virt, &h.Generated, &h.UpdatedAt, &h.SysVendor, &h.SysProduct, &errs)
	if errors.Is(err, sql.ErrNoRows) {
		return h, nil, false, nil
	}
	if err != nil {
		return h, nil, false, err
	}
	_ = json.Unmarshal([]byte(errs), &h.Errors)
	rows, err := queryAll(ctx, s.q(), `SELECT `+firmwareCols+` FROM firmware_items i WHERE i.host=?1 ORDER BY i.kind, i.name, i.id`, scanFirmwareRow, host)
	return h, rows, true, err
}

// FirmwareInUse reports whether any host in sc has a firmware row (the feature delivers data).
func (s *Store) FirmwareInUse(ctx context.Context, sc Scope) (bool, error) {
	var n int
	err := s.q().QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT 1 FROM firmware_hosts f WHERE `+hostScopeSQL("f.host", "?1")+` LIMIT 1)`, sc.json()).Scan(&n)
	return n > 0, err
}
