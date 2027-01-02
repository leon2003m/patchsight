package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
)

// Host binding (migration 0176): decisions about a host (assessments, host
// facts, fix proposals, confirmations of one host) are keyed by the host name
// and record the Zabbix host id of the host they were written for. A name that
// a different Zabbix host uses later must not inherit them: ReplaceSnapshot
// moves the rows of another (or an unknown) Zabbix host id to a retired name.
// A lost decision is acceptable, an inherited not_affected is not.

// hostZabbixIDTx is the Zabbix host id of the host name: from the inventory,
// else from the patch history of the name, else ”.
func hostZabbixIDTx(ctx context.Context, tx *sql.Tx, host string) (string, error) {
	var id string
	err := tx.QueryRowContext(ctx, `SELECT COALESCE((SELECT zabbix_id FROM hosts WHERE name=?1),
  (SELECT zabbix_id FROM hist_hosts WHERE name=?1), '')`, host).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return id, err
}

// retiredHostSQL is the retired name of a row: a host name never contains '#'
// (collector.go), so the retired name matches no host and shows the old id.
const retiredHostSQL = `host||'#'||CASE WHEN zabbix_id='' THEN 'unbound' ELSE 'z'||zabbix_id END`

// hostBinding is one host of the snapshot whose stored rows may belong to a
// different Zabbix host: the name is new or its Zabbix host id changed.
type hostBinding struct{ name, zabbixID string }

// bindingCandidates are the hosts of the snapshot whose name is not in the
// inventory, or is there with another Zabbix host id. Read before the hosts
// are rewritten; a host with the same id (the usual case) is not a candidate.
func bindingCandidates(ctx context.Context, tx *sql.Tx, hosts []HostSnapshot) ([]hostBinding, error) {
	cur, err := queryAllTx(ctx, tx, `SELECT name, zabbix_id FROM hosts`,
		func(r *sql.Rows, v *[2]string) error { return r.Scan(&v[0], &v[1]) })
	if err != nil {
		return nil, err
	}
	was := make(map[string]string, len(cur))
	for _, c := range cur {
		was[c[0]] = c[1]
	}
	var out []hostBinding
	for _, h := range hosts {
		if id, ok := was[h.Name]; !ok || id != h.ZabbixID {
			out = append(out, hostBinding{h.Name, h.ZabbixID})
		}
	}
	return out, nil
}

// retireForeignRowsTx moves the rows of each candidate host that belong to
// another Zabbix host id to the retired name. Active proposals are dismissed
// first. The rows stay for the audit trail. It returns the hosts that changed.
// A host without stored rows costs a few index probes. The held programs and the side inventories of the name are dropped for every candidate.
// The scan, its findings and the third-party mappings are dropped unless the same Zabbix host certainly made them:
// without its own scan a host is "never scanned", not clean, and never shows the findings of another machine.
func (s *Store) retireForeignRowsTx(ctx context.Context, tx *sql.Tx, cand []hostBinding) ([]string, error) {
	var changed []string
	for _, c := range cand {
		if _, err := tx.ExecContext(ctx, `DELETE FROM module_asset_hosts WHERE host=?1`, c.name); err != nil {
			return nil, err
		}
		dropped, err := s.dropForeignScanTx(ctx, tx, c)
		if err != nil {
			return nil, err
		}
		side, err := dropSideInventoryTx(ctx, tx, c.name)
		if err != nil {
			return nil, err
		}
		dropped = dropped || side
		props, err := queryAllTx(ctx, tx, `SELECT `+proposalCols+` FROM proposals WHERE host=?1 AND zabbix_id<>?2 AND state IN `+activeStates,
			func(r *sql.Rows, p *Proposal) error { return scanProposal(r, p) }, c.name, c.zabbixID)
		if err != nil {
			return nil, err
		}
		for i := range props {
			if err := s.transition(ctx, tx, &props[i], SystemActor, StateDismissed,
				"host was replaced by a different Zabbix host", upd{}); err != nil {
				return nil, err
			}
		}
		var n [4]int64
		for i, q := range []string{
			`UPDATE assessments SET host=` + retiredHostSQL + ` WHERE host=?1 AND zabbix_id<>?2`,
			`UPDATE host_facts SET host=` + retiredHostSQL + `||'#'||rowid WHERE host=?1 AND zabbix_id<>?2`,
			`UPDATE proposals SET host=` + retiredHostSQL + ` WHERE host=?1 AND zabbix_id<>?2`,
			`UPDATE unmanaged_confirmations SET host=` + retiredHostSQL + `||'#'||id WHERE host=?1 AND zabbix_id<>?2`,
		} {
			res, err := tx.ExecContext(ctx, q, c.name, c.zabbixID)
			if err != nil {
				return nil, err
			}
			if n[i], err = res.RowsAffected(); err != nil {
				return nil, err
			}
		}
		if n == [4]int64{} {
			if dropped {
				changed = append(changed, c.name)
			}
			continue
		}
		changed = append(changed, c.name)
		if err := s.appendAuditTx(ctx, tx, SystemActor, "host_replaced", c.name,
			fmt.Sprintf("zabbix_id=%s retired assessments=%d facts=%d proposals=%d confirmations=%d",
				c.zabbixID, n[0], n[1], n[2], n[3])); err != nil {
			return nil, err
		}
	}
	slices.Sort(changed)
	return changed, nil
}

// dropForeignScanTx removes the findings, finding groups, third-party mappings and matches, and scan state of the name, unless the
// scan state names the candidate's Zabbix host. It reports whether it removed anything.
func (s *Store) dropForeignScanTx(ctx context.Context, tx *sql.Tx, c hostBinding) (bool, error) {
	var drop bool
	if err := tx.QueryRowContext(ctx, `SELECT NOT EXISTS (SELECT 1 FROM scan_state WHERE host=?1 AND zabbix_id=?2)
 AND (EXISTS (SELECT 1 FROM scan_state WHERE host=?1) OR EXISTS (SELECT 1 FROM findings WHERE host=?1)
  OR EXISTS (SELECT 1 FROM third_party_matches WHERE host=?1))`, c.name, c.zabbixID).Scan(&drop); err != nil || !drop {
		return false, err
	}
	before, err := hostPkgVulnSet(ctx, tx, c.name)
	if err != nil {
		return false, err
	}
	for _, table := range []string{"findings", "third_party_matches", "third_party_suppressed", "scan_state"} {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE host=?1`, c.name); err != nil { // #nosec G202 -- constant table names
			return false, err
		}
	}
	if err := markPkgVulnChanges(ctx, tx, before, nil); err != nil {
		return false, err
	}
	if err := s.refreshGroupsAndSummary(ctx, tx, `host=?`, c.name); err != nil {
		return false, err
	}
	if err := refreshHostPkgStats(ctx, tx, c.name); err != nil {
		return false, err
	}
	return true, s.refreshPackageVuln(ctx, tx)
}

// dropSideInventoryTx removes the crypto, firmware, kernel module and git checkout rows of the
// name. They hold no Zabbix host id, and the collector skips a scan that is not newer than the
// stored one: the rows of an old owner of the name would hide an older scan of the new one. The
// same refresh reads them from Zabbix again. The firmware change history stays.
func dropSideInventoryTx(ctx context.Context, tx *sql.Tx, host string) (bool, error) {
	var rows, crypto int64
	for _, q := range []string{
		`DELETE FROM firmware_hosts WHERE host=?1`,
		`DELETE FROM firmware_items WHERE host=?1`,
		`DELETE FROM kmod_hosts WHERE host=?1`,
		`DELETE FROM kmod_modules WHERE host=?1`,
		`DELETE FROM kmod_dkms WHERE host=?1`,
		`DELETE FROM kmod_nics WHERE host=?1`,
		`DELETE FROM git_checkouts WHERE host=?1`,
	} {
		res, err := tx.ExecContext(ctx, q, host)
		if err != nil {
			return false, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return false, err
		}
		rows += n
	}
	for _, q := range []string{
		`DELETE FROM crypto_endpoints WHERE owner_kind=?1 AND owner=?2`,
		`DELETE FROM crypto_hosts WHERE owner_kind=?1 AND owner=?2`,
	} {
		res, err := tx.ExecContext(ctx, q, CryptoOwnerHost, host)
		if err != nil {
			return false, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return false, err
		}
		crypto += n
	}
	if crypto > 0 {
		if err := refreshCryptoRollupTx(ctx, tx); err != nil {
			return false, err
		}
	}
	return rows+crypto > 0, nil
}
