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
	return queryAll(ctx, s.db, installedPackagesSQL,
		func(r *sql.Rows, p *HostPackage) error {
			return r.Scan(&p.Host, &p.Name, &p.Version, &p.Arch, &p.SourceName, &p.SourceVersion)
		}, lowerJSON(names), sc.json())
}

// installedPackagesSQL finds the rows by name or source name through their
// lower() indexes. The "+" keeps the planner from walking a host index instead.
var installedPackagesSQL = `SELECT p.host,p.name,p.version,p.arch,p.source_name,p.source_version FROM packages p
WHERE p.rowid IN (SELECT rowid FROM packages WHERE lower(name) IN (SELECT value FROM json_each(?1))
 UNION SELECT rowid FROM packages WHERE source_name<>'' AND lower(source_name) IN (SELECT value FROM json_each(?1)))
 AND ` + hostScopeSQL("+p.host", "?2") + ` ORDER BY +p.host, p.rowid`

// HostLangPackage is a language package (or application) of a host.
type HostLangPackage struct {
	Host string
	inventory.LangPackage
}

// InstalledLangPackagesScoped returns the language packages and applications of
// the hosts in sc whose name equals one of names (ASCII case-insensitive), by
// host and then in the order of HostLangPackages. Only hosts with a known list
// (lang_state ok) are read. Only Host, Ecosystem, Name, Version and Path are set.
func (s *Store) InstalledLangPackagesScoped(ctx context.Context, sc Scope, names ...string) ([]HostLangPackage, error) {
	return queryAll(ctx, s.db, installedLangPackagesSQL,
		func(r *sql.Rows, p *HostLangPackage) error {
			return r.Scan(&p.Host, &p.Ecosystem, &p.Name, &p.Version, &p.Path)
		}, lowerJSON(names), sc.json(), StateOK)
}

// CROSS JOIN keeps lang_packages (read by name) as the outer table.
var installedLangPackagesSQL = `SELECT l.host,l.ecosystem,l.name,l.version,l.path FROM lang_packages l CROSS JOIN hosts h ON h.name=l.host
WHERE lower(l.name) IN (SELECT value FROM json_each(?1)) AND h.lang_state=?3
 AND ` + hostScopeSQL("+l.host", "?2") + ` ORDER BY +l.host, l.ecosystem, l.name, l.version`

// lowerJSON is names in lower case as a JSON array, for json_each.
func lowerJSON(names []string) string {
	lower := make([]string, len(names))
	for i, n := range names {
		lower[i] = strings.ToLower(n)
	}
	nj, _ := json.Marshal(lower)
	return string(nj)
}
