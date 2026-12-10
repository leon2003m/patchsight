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
// A host without stored rows costs four index probes.
func (s *Store) retireForeignRowsTx(ctx context.Context, tx *sql.Tx, cand []hostBinding) ([]string, error) {
	var changed []string
	for _, c := range cand {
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
			res, err := tx.ExecContext(ctx, q, c.name, c.zabbixID) // #nosec G202 -- constant fragments
			if err != nil {
				return nil, err
			}
			if n[i], err = res.RowsAffected(); err != nil {
				return nil, err
			}
		}
		if n == [4]int64{} {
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
