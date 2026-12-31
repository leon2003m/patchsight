package store

import (
	"context"
	"database/sql"

	"patchsight/internal/apkver"
	"patchsight/internal/inventory"
	"patchsight/internal/pacver"
	"patchsight/internal/rpmver"
)

// VersionOrder compares two package versions and returns -1, 0 or 1.
type VersionOrder func(a, b string) int

// VersionOrderForOS returns the version order of the package manager of a host with the OS id
// (hosts.os_id): apk for Alpine, rpm for the RPM distributions, pacman for Arch Linux and dpkg
// for everything else, also for an unknown or empty id (the old behaviour). Resolve it once per
// host or per query, never per row.
func VersionOrderForOS(osID string) VersionOrder {
	switch {
	case osID == inventory.OSArch:
		return pacver.Compare
	case osID == "":
		return CompareDebVersions
	}
	switch managerOf(osID) {
	case ManagerApk:
		return apkver.Compare
	case ManagerDnf, ManagerZypper:
		return rpmver.Compare
	}
	return CompareDebVersions
}

// hostOrders reads the version order of every host with one query (the hosts table is small).
type hostOrders map[string]VersionOrder

// of returns the order of a host; an unknown host gets the dpkg order.
func (h hostOrders) of(host string) VersionOrder {
	if o, ok := h[host]; ok {
		return o
	}
	return CompareDebVersions
}

func (s *Store) hostOrders(ctx context.Context) (hostOrders, error) {
	type row struct{ name, osID string }
	rows, err := queryAll(ctx, s.q(), `SELECT name, os_id FROM hosts WHERE os_id<>''`,
		func(r *sql.Rows, x *row) error { return r.Scan(&x.name, &x.osID) })
	if err != nil {
		return nil, err
	}
	out := make(hostOrders, len(rows))
	for _, r := range rows {
		out[r.name] = VersionOrderForOS(r.osID)
	}
	return out, nil
}

// HostVersionOrdersScoped returns the version order of each of the given hosts that is in sc (one
// query); a host outside sc gets the dpkg order, like an unknown host.
func (s *Store) HostVersionOrdersScoped(ctx context.Context, sc Scope, hosts []string) (map[string]VersionOrder, error) {
	out := make(map[string]VersionOrder, len(hosts))
	for _, h := range hosts {
		out[h] = CompareDebVersions
	}
	if len(hosts) == 0 {
		return out, nil
	}
	err := s.eachHostOS(ctx, `SELECT name, os_id FROM hosts WHERE name IN (SELECT value FROM json_each(?1)) AND (?2='`+allJSON+`' OR tenant_id IN (SELECT value FROM json_each(?2)))`,
		sc, hosts, func(name, osID string) { out[name] = VersionOrderForOS(osID) })
	if err != nil {
		return nil, err
	}
	return out, nil
}

// eachHostOS runs a query of (host name, os_id) with ?1 = the hosts and ?2 = the scope.
func (s *Store) eachHostOS(ctx context.Context, query string, sc Scope, hosts []string, fn func(name, osID string)) error {
	type row struct{ name, osID string }
	rows, err := queryAll(ctx, s.q(), query,
		func(r *sql.Rows, x *row) error { return r.Scan(&x.name, &x.osID) }, jsonNames(hosts), sc.json())
	if err != nil {
		return err
	}
	for _, r := range rows {
		fn(r.name, r.osID)
	}
	return nil
}
