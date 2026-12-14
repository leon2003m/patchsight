package store

import (
	"context"
	"database/sql"
	"encoding/json"
)

// The order and the page of the host list (/hosts) are chosen in SQL. The page of host names comes from
// HostsOrderPage; the rows themselves are the ones of HostsPageScoped (the same numbers as before).

// Sort keys of HostsOrderPage. The stored keys read columns of hosts and host_rollup (migration 0189); the
// computed keys (HostSortKeyed) read numbers that the caller gives for each host, because they depend on the clock,
// on the container scan or on a file that is not in the database.
const (
	HostSortWorst      = "worst" // open critical, open high, upgradable packages: most first (the default order)
	HostSortHost       = "host"
	HostSortIP         = "ip"
	HostSortType       = "type"
	HostSortOS         = "os"
	HostSortPackages   = "packages"
	HostSortContainers = "containers"
)

// HostSortKeyed are the sort keys whose numbers the caller gives in HostOrder.Keys.
var HostSortKeyed = []string{"cves", "data", "update", "reported"}

// HostOrder selects, orders and pages the host names of HostsOrderPage.
type HostOrder struct {
	Sort          string
	Desc          bool
	Offset, Limit int
	// Only keeps the hosts with these names (the filters that the caller evaluates); nil = every host in scope.
	Only []string
	// Keys are the sort numbers of a computed key (HostSortKeyed), by host name. A host without one sorts as 0.
	Keys map[string]int64
}

// HostsOrderPage returns the names of one page of the hosts in sc, sorted over all hosts that match, and the
// number of hosts that match. Ties are broken by host name, ascending. ok is false when the order cannot come
// from SQL (a host has no valid stored rollup, so its numbers could differ from the numbers shown); the caller then
// orders the hosts itself.
func (s *Store) HostsOrderPage(ctx context.Context, sc Scope, o HostOrder) (names []string, total int, ok bool, err error) {
	valid, err := s.rollupsAllValid(ctx, sc)
	if err != nil || !valid {
		return nil, 0, false, err
	}
	dir := "ASC"
	if o.Desc {
		dir = "DESC"
	}
	join, order, keys := "", "", ""
	switch o.Sort {
	case HostSortHost:
		order = "h.name " + dir
	case HostSortIP:
		order = "(SELECT MIN(ip) FROM host_ips WHERE host=h.name) IS NULL, (SELECT MIN(ip) FROM host_ips WHERE host=h.name) " + dir
	case HostSortType:
		order = "h.virt_container " + dir + ", h.virt_machine " + dir
	case HostSortOS:
		order = "lower(h.os_pretty) " + dir
	case HostSortPackages:
		order = "COALESCE(r.k_pkgs,0) " + dir
	case HostSortContainers:
		order = "COALESCE(r.k_ctrs,0) " + dir
	case "cves", "data", "update", "reported":
		pairs := make([][2]any, 0, len(o.Keys))
		for h, k := range o.Keys {
			pairs = append(pairs, [2]any{h, k})
		}
		b, _ := json.Marshal(pairs) // never fails
		join = ` LEFT JOIN (SELECT json_extract(value,'$[0]') AS n, json_extract(value,'$[1]') AS k FROM json_each(?3)) kv ON kv.n=h.name`
		keys = string(b)
		order = "COALESCE(kv.k,0) " + dir
	default: // worst: most first; the direction flips the whole order
		inv := map[bool]string{false: "DESC", true: "ASC"}[o.Desc]
		order = "COALESCE(r.k_crit,0) " + inv + ", COALESCE(r.k_high,0) " + inv + ", COALESCE(r.k_upg,0) " + inv
	}
	var only any
	if o.Only != nil {
		only = jsonNames(o.Only)
	}
	from := ` FROM hosts h LEFT JOIN host_rollup r ON r.host=h.name` + join + ` WHERE ` + sc.cond("h.name", "?1") + ` AND (?2 IS NULL OR h.name IN (SELECT value FROM json_each(?2)))`
	args := []any{sc.json(), only}
	if join != "" {
		args = append(args, keys)
	}
	args = sc.with(args...)
	if err := s.q().QueryRowContext(ctx, `SELECT COUNT(*)`+from, args...).Scan(&total); err != nil { // #nosec G202 -- constant fragments, values bound
		return nil, 0, false, err
	}
	offset, limit := max(o.Offset, 0), max(o.Limit, 0)
	names, err = queryAllStrings(ctx, s.q(), `SELECT h.name`+from+` ORDER BY `+order+`, h.name LIMIT `+itoa(limit)+` OFFSET `+itoa(offset), args...) // #nosec G202 -- order comes from a fixed list, integers
	if err != nil {
		return nil, 0, false, err
	}
	return names, total, true, nil
}

// rollupsAllValid reports whether every host in sc has a stored rollup of the current configuration that the clock has
// not made stale. Only then do the stored sort numbers equal the numbers of the rows.
func (s *Store) rollupsAllValid(ctx context.Context, sc Scope) (bool, error) {
	type row struct {
		sig, until sql.NullString
	}
	rows, err := queryAll(ctx, s.q(), `SELECT r.sig, r.valid_until FROM hosts h LEFT JOIN host_rollup r ON r.host=h.name WHERE `+sc.cond("h.name", "?1"),
		func(r *sql.Rows, v *row) error { return r.Scan(&v.sig, &v.until) }, sc.with(sc.json())...)
	if err != nil {
		return false, err
	}
	sig, now := s.rollupSig(), s.now()
	for _, r := range rows {
		if !r.sig.Valid || r.sig.String != sig || rollupStale(r.until.String, now) {
			return false, nil
		}
	}
	return true, nil
}
