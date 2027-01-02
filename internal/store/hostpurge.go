package store

// Purge of a retired host (docs/REFERENCE.md, "Retiring and purging hosts").
//
// A host that left the Zabbix inventory (deleted, disabled or excluded) keeps
// its history, its assessments and its other rows. An admin can remove all of
// them in one step. The purge target is the history row of the host
// (hist_hosts): it carries the id of the history tables, the Zabbix host id of
// the retired rows (hostbind.go) and the tenant of the scope check.
//
// Rules:
//   - A host that is in the inventory (hosts), or still in Zabbix without
//     PatchSight items (uninventoried_hosts), by name or by Zabbix host id, is
//     refused with ErrHostPresent. The check runs again in every transaction.
//   - The large history tables are deleted in batches of historySweepBatch rows,
//     one transaction each, so a large host does not block the writer for long.
//     The last transaction deletes the rest, the hist_hosts row and writes the
//     audit entry "host_purged". A purge that stops half way leaves the
//     hist_hosts row: a second purge completes it.
//   - Rows that other hosts share stay: image digests and their findings and
//     lives, CVE data, the audit log. The fleet day totals (daily_counts) lose
//     the counts of the host, so they stay equal to the sum of the host rows.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// ErrHostPresent is returned by a purge of a host that is still in the Zabbix inventory.
var ErrHostPresent = errors.New("host is still in the Zabbix inventory")

// ErrHostChanged is returned by a purge whose target is not the history that was confirmed.
var ErrHostChanged = errors.New("the name belongs to another host history now")

// PurgeTarget is a retired host as the purge sees it.
type PurgeTarget struct {
	ID                     int64
	Name, ZabbixID, Tenant string
	GoneAt                 *int64
}

// purgeHistBatched are the history tables keyed by hist_hosts.id that can be
// large; they are deleted in batches, in this order (a finding life points to
// the package change that closed it).
var purgeHistBatched = []string{"finding_life", "host_events", "pkg_changes"}

// purgeHostChildTables reference hosts(name) with ON DELETE CASCADE. A host
// that is not in hosts has no rows there; the purge deletes them anyway.
var purgeHostChildTables = []string{"app_plugins", "containers", "host_ips", "host_item_clocks", "lang_packages",
	"item_cut_reasons", "out_of_distro", "packages", "sandboxed_apps", "unmanaged", "unreadable_paths", "upgradable"}

// purgeNameTables are the other tables keyed by the plain host name. They are
// deleted only when the history row has the plain name (a renamed history row
// "name#id" belongs to an older host of that name, whose rows under the plain
// name are now those of the current host).
var purgeNameTables = []string{"host_rollup", "container_seen", "advisory_review",
	"firmware_items", "firmware_matches", "firmware_changes", "firmware_hosts",
	"kmod_modules", "kmod_dkms", "kmod_nics", "kmod_hosts", "assessment_events", "git_checkouts", "main_software", "main_software_rejected", "module_asset_hosts", "third_party_matches", "third_party_suppressed", "project_links"}

// purgeRetiredTables keep their rows under the retired name of the host
// (hostbind.go) when another Zabbix host took the name, else under the plain name.
var purgeRetiredTables = []string{"assessments", "host_facts", "unmanaged_confirmations"}

// purgeTargetTx resolves the purge target by its history name inside sc and
// refuses a host that is still in the Zabbix inventory.
func purgeTargetTx(ctx context.Context, q querier, sc Scope, name string) (PurgeTarget, error) {
	var t PurgeTarget
	if sc.Empty() || name == "" {
		return t, ErrHostNotVisible
	}
	var gone sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT id, name, zabbix_id, tenant_id, gone_at FROM hist_hosts
 WHERE name=?2 AND (?1='null' OR tenant_id IN (SELECT value FROM json_each(?1)))`, sc.json(), name).
		Scan(&t.ID, &t.Name, &t.ZabbixID, &t.Tenant, &gone)
	if errors.Is(err, sql.ErrNoRows) {
		return t, ErrHostNotVisible
	}
	if err != nil {
		return t, err
	}
	if gone.Valid {
		t.GoneAt = &gone.Int64
	}
	var present bool
	err = q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM hosts WHERE name=?1 OR (?2<>'' AND zabbix_id=?2))
 OR EXISTS (SELECT 1 FROM uninventoried_hosts WHERE name=?1 OR (?2<>'' AND zabbix_id=?2))`, t.Name, t.ZabbixID).Scan(&present)
	if err != nil {
		return t, err
	}
	if present {
		return t, ErrHostPresent
	}
	return t, nil
}

// HostPurgeTarget returns the retired host of the history name within sc:
// ErrHostNotVisible when there is none, ErrHostPresent when it is still in the
// Zabbix inventory.
func (s *Store) HostPurgeTarget(ctx context.Context, sc Scope, name string) (PurgeTarget, error) {
	return purgeTargetTx(ctx, s.q(), sc, name)
}

// plainName is the host name of a history row (a renamed row is "name#id").
func (t PurgeTarget) plainName() (string, bool) {
	base, _, renamed := strings.Cut(t.Name, "#")
	return base, !renamed
}

// retiredName is the name the rows of the host have when another Zabbix host
// took its name (retiredHostSQL).
func (t PurgeTarget) retiredName() string {
	base, _ := t.plainName()
	if t.ZabbixID == "" {
		return base + "#unbound"
	}
	return base + "#z" + t.ZabbixID
}

// retiredCond selects the rows of the retired name r (bound as ?1): r itself
// and r#<n> (host_facts and unmanaged_confirmations append a row number).
const retiredCond = `(host=?1 OR (host>?1||'#' AND host<?1||'$'))`

// ParkedHistoryScoped returns the history rows of a Zabbix host id in sc, the
// newest first. A parked host is found by its id: its current name can be the
// history name of another host.
func (s *Store) ParkedHistoryScoped(ctx context.Context, sc Scope, zabbixID string) ([]PurgeTarget, error) {
	if sc.Empty() || zabbixID == "" {
		return nil, nil
	}
	return queryAll(ctx, s.q(), `SELECT id, name, zabbix_id, tenant_id FROM hist_hosts
 WHERE zabbix_id=?2 AND (?1='null' OR tenant_id IN (SELECT value FROM json_each(?1))) ORDER BY id DESC`,
		func(r *sql.Rows, t *PurgeTarget) error { return r.Scan(&t.ID, &t.Name, &t.ZabbixID, &t.Tenant) }, sc.json(), zabbixID)
}

// PurgeParkedHost purges every history row of the parked Zabbix host id in sc.
// All rows are checked before the first one is deleted.
func (s *Store) PurgeParkedHost(ctx context.Context, sc Scope, actor, zabbixID string) (map[string]int64, error) {
	if _, ok, err := s.ParkedByIDScoped(ctx, sc, zabbixID); err != nil {
		return nil, err
	} else if !ok {
		return nil, ErrHostNotVisible
	}
	ts, err := s.ParkedHistoryScoped(ctx, sc, zabbixID)
	if err != nil {
		return nil, err
	}
	if len(ts) == 0 {
		return nil, ErrHostNotVisible
	}
	for _, t := range ts {
		if _, err := s.HostPurgeTarget(ctx, sc, t.Name); err != nil {
			return nil, err
		}
	}
	counts := map[string]int64{}
	for _, t := range ts {
		n, err := s.PurgeHost(ctx, sc, actor, t)
		if err != nil {
			return nil, err
		}
		for k, v := range n {
			counts[k] += v
		}
	}
	return counts, nil
}

// PurgeHost deletes every row of a retired host (see the file comment) and
// writes the audit entry "host_purged". It returns the deleted rows per table.
// want is the target that was confirmed (name, history id and Zabbix id): when
// the name stands for another history now, nothing is deleted (ErrHostChanged).
func (s *Store) PurgeHost(ctx context.Context, sc Scope, actor string, want PurgeTarget) (map[string]int64, error) {
	t, err := s.HostPurgeTarget(ctx, sc, want.Name)
	if err != nil {
		return nil, err
	}
	if t.ID != want.ID || t.ZabbixID != want.ZabbixID {
		return nil, ErrHostChanged
	}
	counts := map[string]int64{}
	for _, table := range purgeHistBatched {
		for {
			n, err := s.purgeBatch(ctx, sc, t, table)
			if err != nil {
				return nil, err
			}
			counts[table] += n
			if n < historySweepBatch {
				break
			}
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := purgeRecheckTx(ctx, tx, sc, t); err != nil {
		return nil, err
	}
	if err := s.purgeRestTx(ctx, tx, t, counts); err != nil {
		return nil, err
	}
	if err := s.appendAuditTx(ctx, tx, actor, "host_purged", t.Name, purgeAuditParams(t, counts)); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return counts, nil
}

// purgeRecheckTx repeats the target checks inside a write transaction: the host
// may have come back or been renamed since the purge started.
func purgeRecheckTx(ctx context.Context, tx *sql.Tx, sc Scope, t PurgeTarget) error {
	now, err := purgeTargetTx(ctx, tx, sc, t.Name)
	if err != nil {
		return err
	}
	if now.ID != t.ID || now.ZabbixID != t.ZabbixID {
		return ErrHostChanged
	}
	return nil
}

// purgeBatch deletes up to historySweepBatch rows of table for the host in its own transaction.
func (s *Store) purgeBatch(ctx context.Context, sc Scope, t PurgeTarget, table string) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := purgeRecheckTx(ctx, tx, sc, t); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE id IN (SELECT id FROM `+table+` WHERE host_id=?1 LIMIT ?2)`, t.ID, historySweepBatch) // #nosec G202 -- constant table names
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	return n, tx.Commit()
}

// purgeExec runs a delete and adds its row count to counts[table].
func purgeExec(ctx context.Context, tx *sql.Tx, counts map[string]int64, table, query string, args ...any) error {
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	counts[table] += n
	return nil
}

// purgeRestTx deletes everything but the batched history tables, in one transaction.
func (s *Store) purgeRestTx(ctx context.Context, tx *sql.Tx, t PurgeTarget, counts map[string]int64) error {
	if err := s.purgeHistRestTx(ctx, tx, t, counts); err != nil {
		return err
	}
	name, plain := t.plainName()
	if plain {
		if err := s.purgeNameTx(ctx, tx, name, counts); err != nil {
			return err
		}
	}
	// proposals (with their events, rank rows and feedback) and their approvals
	scanID := func(r *sql.Rows, v *int64) error { return r.Scan(v) }
	pids, err := queryAllTx(ctx, tx, `SELECT id FROM proposals WHERE `+retiredCond, scanID, t.retiredName())
	if err != nil {
		return err
	}
	if plain {
		more, err := queryAllTx(ctx, tx, `SELECT id FROM proposals WHERE host=?1`, scanID, name)
		if err != nil {
			return err
		}
		pids = append(pids, more...)
	}
	for _, id := range pids {
		var approval sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT approval_id FROM proposals WHERE id=?1`, id).Scan(&approval); err != nil {
			return err
		}
		if err := purgeExec(ctx, tx, counts, "proposal_feedback", `DELETE FROM proposal_feedback WHERE proposal_id=?1`, id); err != nil {
			return err
		}
		if err := purgeExec(ctx, tx, counts, "proposals", `DELETE FROM proposals WHERE id=?1`, id); err != nil {
			return err
		}
		if approval.Valid {
			if err := purgeExec(ctx, tx, counts, "approvals", `DELETE FROM approvals WHERE id=?1`, approval.Int64); err != nil {
				return err
			}
		}
	}
	// rows under the retired name, and under the plain name when it is the host's
	for _, table := range purgeRetiredTables {
		if err := purgeExec(ctx, tx, counts, table, `DELETE FROM `+table+` WHERE `+retiredCond, t.retiredName()); err != nil {
			return err
		}
		if plain {
			if err := purgeExec(ctx, tx, counts, table, `DELETE FROM `+table+` WHERE host=?1`, name); err != nil {
				return err
			}
		}
	}
	if plain {
		if err := purgeExec(ctx, tx, counts, "approvals", `DELETE FROM approvals WHERE host=?1`, name); err != nil {
			return err
		}
	}
	return nil
}

// purgeHistRestTx deletes the remaining rows keyed by the history id and the
// history row itself. Open container deployments are closed first so the run
// flag of the image lives (migration 0145) follows, and digests that lose their
// last deployment are retired as the gone sweeper does.
func (s *Store) purgeHistRestTx(ctx context.Context, tx *sql.Tx, t PurgeTarget, counts map[string]int64) error {
	open, err := queryAllTx(ctx, tx, `SELECT DISTINCT digest_id FROM container_deploy WHERE host_id=?1 AND to_at IS NULL`,
		func(r *sql.Rows, v *int64) error { return r.Scan(v) }, t.ID)
	if err != nil {
		return err
	}
	at := s.histNow()
	if t.GoneAt != nil {
		at = *t.GoneAt
	}
	if _, err := tx.ExecContext(ctx, `UPDATE container_deploy SET to_at=MAX(?2, from_at) WHERE host_id=?1 AND to_at IS NULL`, t.ID, at); err != nil {
		return err
	}
	if err := purgeExec(ctx, tx, counts, "container_deploy", `DELETE FROM container_deploy WHERE host_id=?1`, t.ID); err != nil {
		return err
	}
	now := s.histNow()
	for _, id := range open {
		if err := retireIfUnused(ctx, tx, id, now); err != nil {
			return err
		}
	}
	// the fleet day totals lose the host's counts (invariant: sum of the host rows)
	if _, err := tx.ExecContext(ctx, `UPDATE daily_counts SET n=daily_counts.n-d.n FROM (
  SELECT day, loc, tier_rank, sevrank, hasfix, SUM(n) n FROM daily_host_counts WHERE host_id=?1 GROUP BY day, loc, tier_rank, sevrank, hasfix) d
 WHERE daily_counts.sc IN ('*', ?2) AND daily_counts.day=d.day AND daily_counts.loc=d.loc AND daily_counts.tier_rank=d.tier_rank
  AND daily_counts.sevrank=d.sevrank AND daily_counts.hasfix=d.hasfix`, t.ID, t.Tenant); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM daily_counts WHERE n<=0 AND sc IN ('*', ?1)`, t.Tenant); err != nil {
		return err
	}
	if err := purgeExec(ctx, tx, counts, "daily_host_counts", `DELETE FROM daily_host_counts WHERE host_id=?1`, t.ID); err != nil {
		return err
	}
	if err := purgeExec(ctx, tx, counts, "pkg_last_good", `DELETE FROM pkg_last_good WHERE host_id=?1`, t.ID); err != nil {
		return err
	}
	// daily_host_activity and weekly_host_activity lead with the day or week:
	// probe each day of the table's range instead of reading every row.
	if err := purgeExec(ctx, tx, counts, "daily_host_activity", `WITH RECURSIVE d(x) AS (
  SELECT (SELECT MIN(day) FROM daily_host_activity) UNION ALL SELECT x+1 FROM d WHERE x < (SELECT MAX(day) FROM daily_host_activity))
DELETE FROM daily_host_activity WHERE host_id=?1 AND day IN (SELECT x FROM d WHERE x IS NOT NULL)`, t.ID); err != nil {
		return err
	}
	// the delete trigger left zero sums; the rows go now
	if err := purgeExec(ctx, tx, counts, "weekly_host_activity", `WITH RECURSIVE w(x) AS (
  SELECT (SELECT MIN(week) FROM weekly_host_activity) UNION ALL SELECT x+1 FROM w WHERE x < (SELECT MAX(week) FROM weekly_host_activity))
DELETE FROM weekly_host_activity WHERE host_id=?1 AND week IN (SELECT x FROM w WHERE x IS NOT NULL)`, t.ID); err != nil {
		return err
	}
	// batched tables: a batch that ended exactly at the batch size leaves nothing
	for _, table := range purgeHistBatched {
		if err := purgeExec(ctx, tx, counts, table, `DELETE FROM `+table+` WHERE host_id=?1`, t.ID); err != nil {
			return err
		}
	}
	return purgeExec(ctx, tx, counts, "hist_hosts", `DELETE FROM hist_hosts WHERE id=?1`, t.ID)
}

// purgeNameTx deletes the rows keyed by the plain host name: the scan tables
// (out of the CVE aggregates first, as PruneScans does), the cascade children
// of hosts, the other per-host tables, the crypto rows and the host number.
func (s *Store) purgeNameTx(ctx context.Context, tx *sql.Tx, name string, counts map[string]int64) error {
	keys, err := s.pruneGoneSummary(ctx, tx, name)
	if err != nil {
		return err
	}
	for _, table := range goneHostTables {
		if err := purgeExec(ctx, tx, counts, table, `DELETE FROM `+table+` WHERE host=?1`, name); err != nil {
			return err
		}
	}
	if err := s.refreshSortKeys(ctx, tx, keys); err != nil {
		return err
	}
	for _, table := range slices.Concat(purgeHostChildTables, purgeNameTables) {
		if err := purgeExec(ctx, tx, counts, table, `DELETE FROM `+table+` WHERE host=?1`, name); err != nil {
			return err
		}
	}
	if err := purgeExec(ctx, tx, counts, "crypto_endpoints", `DELETE FROM crypto_endpoints WHERE owner_kind=?1 AND owner=?2`, CryptoOwnerHost, name); err != nil {
		return err
	}
	if err := purgeExec(ctx, tx, counts, "crypto_hosts", `DELETE FROM crypto_hosts WHERE owner_kind=?1 AND owner=?2`, CryptoOwnerHost, name); err != nil {
		return err
	}
	if counts["crypto_endpoints"] > 0 {
		if err := refreshCryptoRollupTx(ctx, tx); err != nil {
			return err
		}
	}
	// host_ids: a number is never reused, so the highest one stays as a row
	// without a host name (the next host gets the next number).
	var hid, maxHid sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT (SELECT hid FROM host_ids WHERE name=?1), (SELECT MAX(hid) FROM host_ids)`, name).Scan(&hid, &maxHid); err != nil {
		return err
	}
	switch {
	case !hid.Valid:
	case hid.Int64 == maxHid.Int64:
		if err := purgeExec(ctx, tx, counts, "host_ids", `UPDATE host_ids SET name='#purged#'||hid WHERE name=?1`, name); err != nil {
			return err
		}
	default:
		if err := purgeExec(ctx, tx, counts, "host_ids", `DELETE FROM host_ids WHERE name=?1`, name); err != nil {
			return err
		}
	}
	return nil
}

// purgeAuditParams is the parameter text of the audit entry: Zabbix host id,
// tenant and the deleted rows per table (tables without rows are left out).
func purgeAuditParams(t PurgeTarget, counts map[string]int64) string {
	var b strings.Builder
	fmt.Fprintf(&b, "zabbix_id=%s purged_tenant=%s", t.ZabbixID, t.Tenant)
	var total int64
	for _, k := range slices.Sorted(maps.Keys(counts)) {
		if counts[k] == 0 {
			continue
		}
		total += counts[k]
		fmt.Fprintf(&b, " %s=%d", k, counts[k])
	}
	fmt.Fprintf(&b, " rows=%d", total)
	return b.String()
}
