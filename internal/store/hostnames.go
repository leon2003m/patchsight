package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"

	"patchsight/internal/inventory"
)

// ListHostNamesScoped is ListHostsScoped reduced to what the filter pages need:
// the name and the IPs of every host in sc, sorted by name. It reads no
// findings, so it is cheap on a large fleet.
func (s *Store) ListHostNamesScoped(ctx context.Context, sc Scope) ([]HostSummary, error) {
	out, err := queryAll(ctx, s.db, `SELECT name, zabbix_name, virt_container, virt_machine FROM hosts h WHERE `+hostScopeSQL("h.name", "?1")+` AND `+notParkedSQL("h")+` ORDER BY name`,
		func(r *sql.Rows, h *HostSummary) error {
			return r.Scan(&h.Name, &h.ZabbixName, &h.VirtContainer, &h.VirtMachine)
		}, sc.json())
	if err != nil {
		return nil, err
	}
	ips, err := s.hostIPs(ctx)
	if err != nil {
		return nil, err
	}
	for i := range out {
		out[i].IPs = ips[out[i].Name]
	}
	return out, nil
}

// HostPackage is an installed package of a host.
type HostPackage struct {
	Host string
	inventory.Package
}

// InstalledPackagesScoped returns the packages of the hosts in sc whose name or
// source name equals one of names (ASCII case-insensitive; the caller may refine),
// by host name and then in inventory order. It reads only the matching rows, not
// the package list of every host.
func (s *Store) InstalledPackagesScoped(ctx context.Context, sc Scope, names ...string) ([]HostPackage, error) {
	lower := make([]string, len(names))
	for i, n := range names {
		lower[i] = strings.ToLower(n)
	}
	nj, _ := json.Marshal(lower)
	return queryAll(ctx, s.db, `SELECT p.host,p.name,p.version,p.arch,p.source_name,p.source_version FROM packages p
WHERE (lower(p.name) IN (SELECT value FROM json_each(?1)) OR (p.source_name<>'' AND lower(p.source_name) IN (SELECT value FROM json_each(?1))))
 AND `+hostScopeSQL("p.host", "?2")+` ORDER BY p.host, p.rowid`,
		func(r *sql.Rows, p *HostPackage) error {
			return r.Scan(&p.Host, &p.Name, &p.Version, &p.Arch, &p.SourceName, &p.SourceVersion)
		}, string(nj), sc.json())
}
