package store

import (
	"context"
	"database/sql"
)

// Sort keys of PackageHostsScoped.
const (
	PkgHostSortHost    = "host"
	PkgHostSortVersion = "version"
	PkgHostSortUpdated = "updated"
)

// PackageHostRow is one host that has the package: the installed version and the
// time PatchSight last saw the package installed or changed on that host.
type PackageHostRow struct {
	Host, Version string
	// UpdatedAt is the Unix time of the last package change the history observed on
	// the host (0 = none since recording began: unknown, never "long ago").
	UpdatedAt int64
}

// PackageHostsPage is one page of the hosts of a package.
type PackageHostsPage struct {
	Rows  []PackageHostRow
	Total int
	// Hosts, NoDpkgHosts and NoLangHosts count the hosts in scope and the ones left out
	// because their list is not current (see PackageInventory).
	Hosts, NoDpkgHosts, NoLangHosts int
}

var pkgHostOrder = map[string]string{
	PkgHostSortHost:    `host COLLATE NOCASE`,
	PkgHostSortVersion: `version COLLATE debver`,
	PkgHostSortUpdated: `upd`,
}

// PackageHostsScoped lists the hosts in scope that have the package (kind is
// PackageKindDpkg or a language ecosystem) with its installed version and the
// time of its last change on the host, from the package change log. Hosts without
// a current list are counted, not listed. Sort is a PkgHostSort* key.
func (s *Store) PackageHostsScoped(ctx context.Context, sc Scope, kind, name, sortKey string, desc bool, limit, offset int) (PackageHostsPage, error) {
	var pg PackageHostsPage
	var inv PackageInventory
	dpkgHosts, langHosts, err := s.packageHosts(ctx, s.db, sc, &inv)
	if err != nil {
		return pg, err
	}
	pg.Hosts, pg.NoDpkgHosts, pg.NoLangHosts = inv.Hosts, inv.NoDpkgHosts, inv.NoLangHosts
	// the source rows and the kind of the change log (deb for dpkg, else the ecosystem)
	src, hosts, chgKind := `SELECT DISTINCT host, version FROM packages WHERE name=?1 AND host IN (SELECT value FROM json_each(?2))`, dpkgHosts, "deb"
	if kind != PackageKindDpkg {
		src, hosts, chgKind = `SELECT DISTINCT host, version FROM lang_packages WHERE ecosystem=?4 AND name=?1 AND host IN (SELECT value FROM json_each(?2))`, langHosts, kind
	}
	cte := `WITH x AS (` + src + ` AND ` + hostScopeSQL("host", "?3") + `), c AS (
 SELECT h.name AS host, MAX(c.observed_at) AS t FROM pkg_changes c JOIN hist_hosts h ON h.id=c.host_id
 WHERE c.name=?1 AND c.kind=?5 AND c.new_version<>'' GROUP BY c.host_id)`
	args := []any{name, jsonNames(hosts), sc.json(), kind, chgKind}
	if err := s.db.QueryRowContext(ctx, cte+` SELECT COUNT(*) FROM x`, args...).Scan(&pg.Total); err != nil { // #nosec G202 -- constant fragments, every value is bound
		return pg, err
	}
	if pg.Total == 0 || offset >= pg.Total {
		return pg, nil
	}
	order, ok := pkgHostOrder[sortKey]
	if !ok {
		order, desc = pkgHostOrder[PkgHostSortHost], false
	}
	dir := ` ASC`
	if desc {
		dir = ` DESC`
	}
	pg.Rows, err = queryAll(ctx, s.db, cte+` SELECT x.host AS host, x.version AS version, COALESCE(c.t,0) AS upd FROM x LEFT JOIN c ON c.host=x.host ORDER BY `+order+dir+`, host COLLATE NOCASE, version`+
		` LIMIT `+itoa(limit)+` OFFSET `+itoa(offset), // #nosec G202 -- constant fragments, every value is bound
		func(r *sql.Rows, p *PackageHostRow) error { return r.Scan(&p.Host, &p.Version, &p.UpdatedAt) }, args...)
	return pg, err
}
