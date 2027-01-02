package store

import (
	"context"
	"database/sql"
	"strings"
)

// UninvHost is a Zabbix host that has none of PatchSight's agent items. It is not part of the
// inventory (no row in hosts, so no KPI, coverage count or finding), but it is listed so a
// machine whose template is not linked stays visible.
type UninvHost struct {
	Name       string
	ZabbixID   string
	ZabbixName string // only when it differs from Name
	TenantID   string // "" = none
	IPs        []string
}

// ReplaceUninventoried replaces the list of hosts without PatchSight items and their count in
// the refresh state.
func (s *Store) ReplaceUninventoried(ctx context.Context, hosts []UninvHost) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := replaceUninventoriedTx(ctx, tx, hosts); err != nil {
		return err
	}
	return tx.Commit()
}

func replaceUninventoriedTx(ctx context.Context, tx *sql.Tx, hosts []UninvHost) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM uninventoried_hosts`); err != nil {
		return err
	}
	for _, h := range hosts {
		var tenant any
		if h.TenantID != "" {
			tenant = h.TenantID
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT OR REPLACE INTO uninventoried_hosts(name, zabbix_id, zabbix_name, tenant_id, ips) VALUES (?,?,?,?,?)`,
			h.Name, h.ZabbixID, h.ZabbixName, tenant, strings.Join(h.IPs, ",")); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO refresh_state(id, uninventoried_count) VALUES (1,?)
ON CONFLICT(id) DO UPDATE SET uninventoried_count=excluded.uninventoried_count`, len(hosts)); err != nil {
		return err
	}
	return nil
}

// ListUninventoriedScoped returns the hosts without PatchSight items that the scope may see
// (same rule as hosts: a tenant scope never sees a host without a tenant), sorted by name.
func (s *Store) ListUninventoriedScoped(ctx context.Context, sc Scope) ([]UninvHost, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT name, zabbix_id, zabbix_name, COALESCE(tenant_id,''), ips FROM uninventoried_hosts
 WHERE (?1='`+allJSON+`' OR tenant_id IN (SELECT value FROM json_each(?1)))
 AND zabbix_id NOT IN (SELECT zabbix_id FROM host_parks)
 ORDER BY name`, sc.json())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UninvHost
	for rows.Next() {
		var h UninvHost
		var ips string
		if err := rows.Scan(&h.Name, &h.ZabbixID, &h.ZabbixName, &h.TenantID, &ips); err != nil {
			return nil, err
		}
		if ips != "" {
			h.IPs = strings.Split(ips, ",")
		}
		out = append(out, h)
	}
	return out, rows.Err()
}
