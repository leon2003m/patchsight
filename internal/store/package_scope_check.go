package store

import (
	"context"
	"database/sql"
)

// CheckPackageScopeStats compares the tenant tables with a count from the packages. It returns the number of
// differing rows (0 = equal) and, when repair is set and there is a difference, counts every tenant again.
func (s *Store) CheckPackageScopeStats(ctx context.Context, repair bool) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	hs, err := s.listPackageHosts(ctx, tx, `1`)
	if err != nil {
		return 0, err
	}
	combos, err := comboKeys(ctx, tx)
	if err != nil {
		return 0, err
	}
	by := scopeHostLists(hs, combos)
	keys := make([]string, 0, len(by))
	for k := range by {
		keys = append(keys, k)
	}
	type row struct {
		kind, name, srcs string
		v, h             int
	}
	scan := func(r *sql.Rows, y *row) error { return r.Scan(&y.kind, &y.name, &y.srcs, &y.v, &y.h) }
	diff := 0
	for t, x := range by {
		want, err := queryAllTx(ctx, tx, `SELECT kind, name, COALESCE(group_concat(DISTINCT lower(src)), ''), COUNT(DISTINCT version), COUNT(DISTINCT host) FROM (
SELECT '`+PackageKindDpkg+`' AS kind, name, version, host, source_name AS src FROM packages WHERE host IN (SELECT value FROM json_each(?1))
UNION ALL SELECT ecosystem, name, version, host, '' FROM lang_packages WHERE host IN (SELECT value FROM json_each(?2))) GROUP BY kind, name`,
			scan, jsonNames(x.d), jsonNames(x.l))
		if err != nil {
			return 0, err
		}
		got, err := queryAllTx(ctx, tx, `SELECT kind, name, srcs, versions, hosts FROM package_scope_stats WHERE scope=?`, scan, t)
		if err != nil {
			return 0, err
		}
		w := make(map[[2]string]row, len(want))
		for _, y := range want {
			w[[2]string{y.kind, y.name}] = y
		}
		same := 0
		for _, y := range got {
			if z, ok := w[[2]string{y.kind, y.name}]; ok && z == y {
				same++
			} else {
				diff++
			}
		}
		diff += len(want) - same
	}
	var orphan int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM package_scope_stats WHERE scope NOT IN (SELECT value FROM json_each(?))`, jsonNames(keys)).Scan(&orphan); err != nil {
		return 0, err
	}
	diff += orphan
	if diff > 0 && repair {
		for _, q := range []string{`DELETE FROM package_scope_stats`, `DELETE FROM package_scope_meta`} {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return diff, err
			}
		}
		if err := s.refreshPackageScopeStats(ctx, tx, nil); err != nil {
			return diff, err
		}
		return diff, tx.Commit()
	}
	return diff, nil
}
