package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
)

// package_stats is the fleet-wide (All scope) overview behind /packages: per
// (kind, name) the distinct versions and hosts over the hosts whose list counts
// (see packageHosts). ReplaceSnapshot is the only writer of packages and
// lang_packages and rebuilds the table in its transaction; Open rebuilds it once
// when package_stats_meta is missing (a database migrated from before 0046).
//
// The table is only valid for the host sets it was built from, which are stored
// in package_stats_meta: a list that ages into "stale" between two snapshots, or
// any tenant-restricted scope, makes the request take the grouped scan instead,
// so the indexed path never answers with numbers of another host set.

// packageSortIndex maps a whitelisted sort key and direction to the index that
// delivers that order and the matching ORDER BY clause. Only constants are
// returned; INDEXED BY guarantees an index-ordered scan (no temp b-tree).
func packageSortIndex(key string, desc bool) (index, order string) {
	switch key {
	case "name":
		if desc {
			return "package_stats_name", "name DESC, kind DESC"
		}
		return "package_stats_name", "name, kind"
	case "kind":
		if desc {
			return "package_stats_kn_desc", "kind DESC, name"
		}
		return "package_stats_kn", "kind, name"
	case "versions":
		if desc {
			return "package_stats_versions_desc", "versions DESC, name, kind"
		}
		return "package_stats_versions", "versions, name, kind"
	case "hosts":
		if !desc {
			return "package_stats_hosts", "hosts, name, kind"
		}
	}
	return "package_stats_hosts_desc", "hosts DESC, name, kind" // default order
}

// refreshPackageStats rebuilds package_stats, package_search and
// package_stats_meta from the packages and lang_packages rows, for the hosts
// whose lists count right now.
func (s *Store) refreshPackageStats(ctx context.Context, tx *sql.Tx) error {
	var inv PackageInventory
	dpkgHosts, langHosts, err := s.packageHosts(ctx, tx, AllScope, &inv)
	if err != nil {
		return err
	}
	dh, lh := jsonNames(dpkgHosts), jsonNames(langHosts)
	// Aggregate into a temp table, then apply only the difference: a snapshot
	// replaces the same packages almost every time, and re-indexing every name for
	// the trigram search would cost most of the refresh.
	stmts := []struct {
		q    string
		args []any
	}{
		{`CREATE TEMP TABLE IF NOT EXISTS package_stats_new (kind TEXT NOT NULL, name TEXT NOT NULL, srcs TEXT NOT NULL, versions INTEGER NOT NULL, hosts INTEGER NOT NULL, PRIMARY KEY (kind, name)) WITHOUT ROWID`, nil},
		{`DELETE FROM package_stats_new`, nil},
		{`INSERT INTO package_stats_new(kind,name,srcs,versions,hosts)
SELECT kind, name, COALESCE(group_concat(DISTINCT lower(src)), ''), COUNT(DISTINCT version), COUNT(DISTINCT host)
FROM (SELECT '` + PackageKindDpkg + `' AS kind, name, version, host, source_name AS src FROM packages WHERE host IN (SELECT value FROM json_each(?1))
      UNION ALL
      SELECT ecosystem, name, version, host, '' FROM lang_packages WHERE host IN (SELECT value FROM json_each(?2)))
GROUP BY kind, name`, []any{dh, lh}},
		// rows that are gone or whose search text changed leave both tables
		{`CREATE TEMP TABLE IF NOT EXISTS package_stats_gone (id INTEGER PRIMARY KEY)`, nil},
		{`DELETE FROM package_stats_gone`, nil},
		{`INSERT INTO package_stats_gone SELECT s.id FROM package_stats s LEFT JOIN package_stats_new n ON n.kind=s.kind AND n.name=s.name WHERE n.kind IS NULL OR n.srcs<>s.srcs`, nil},
		{`DELETE FROM package_search WHERE rowid IN (SELECT id FROM package_stats_gone)`, nil},
		{`DELETE FROM package_stats WHERE id IN (SELECT id FROM package_stats_gone)`, nil},
		{`UPDATE package_stats SET versions=n.versions, hosts=n.hosts FROM package_stats_new n
 WHERE n.kind=package_stats.kind AND n.name=package_stats.name AND (package_stats.versions<>n.versions OR package_stats.hosts<>n.hosts)`, nil},
		{`INSERT INTO package_stats(kind,name,srcs,versions,hosts)
SELECT kind,name,srcs,versions,hosts FROM package_stats_new n WHERE NOT EXISTS (SELECT 1 FROM package_stats s WHERE s.kind=n.kind AND s.name=n.name)`, nil},
		// new rows have ids above every remaining one
		{`INSERT INTO package_search(rowid,name,srcs) SELECT id, name, srcs FROM package_stats WHERE id > (SELECT COALESCE(MAX(rowid),0) FROM package_search)`, nil},
		{`DELETE FROM package_stats_new`, nil},
		{`DELETE FROM package_stats_gone`, nil},
	}
	for _, st := range stmts {
		if _, err := tx.ExecContext(ctx, st.q, st.args...); err != nil {
			return err
		}
	}
	kinds, err := packageStatsKinds(ctx, tx)
	if err != nil {
		return err
	}
	kj, _ := json.Marshal(kinds) // []string always marshals
	_, err = tx.ExecContext(ctx, `INSERT INTO package_stats_meta(id,dpkg_hosts,lang_hosts,kinds) VALUES (1,?,?,?)
ON CONFLICT(id) DO UPDATE SET dpkg_hosts=excluded.dpkg_hosts, lang_hosts=excluded.lang_hosts, kinds=excluded.kinds`,
		dh, lh, string(kj))
	return err
}

// packageStatsKinds lists the kinds of package_stats, dpkg first, then the ecosystems sorted.
func packageStatsKinds(ctx context.Context, q pkgQuerier) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT DISTINCT kind FROM package_stats ORDER BY kind=? DESC, kind`, PackageKindDpkg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	kinds := []string{}
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		kinds = append(kinds, k)
	}
	return kinds, rows.Err()
}

// ensurePackageStats builds package_stats once for a database that has none yet.
func (s *Store) ensurePackageStats(ctx context.Context) error {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM package_stats_meta`).Scan(&n); err != nil || n > 0 {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.refreshPackageStats(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// ftsPhrase quotes q as one FTS5 phrase.
func ftsPhrase(q string) string { return `"` + strings.ReplaceAll(q, `"`, `""`) + `"` }

// packageInventoryFast answers from package_stats when the host sets match.
// ok=false means "use the grouped scan". inv already has the host counters.
func (s *Store) packageInventoryFast(ctx context.Context, inv *PackageInventory, src pkgSrc, dh, lh string, f PackageFilter, q string, limit, offset int) (ok bool, err error) {
	ok, err = s.pkgSrcKinds(ctx, inv, src, dh, lh)
	if err != nil || !ok {
		return false, err
	}
	if !inv.KindKnown(f.Kind) {
		return true, nil
	}

	index, order := packageSortIndex(f.Sort, f.Desc)
	from, where := ` FROM `+src.table(), ` WHERE 1`
	var args []any
	if src.scoped {
		where += ` AND scope=?`
		args = append(args, src.tenant)
		index = src.index(index)
	}
	if f.Kind != "" {
		where += ` AND kind=?`
		args = append(args, f.Kind)
	}
	if q != "" {
		if len([]rune(q)) >= 3 && !src.scoped {
			// The trigram index narrows the candidates (it folds case a little wider
			// than lower()); the instr test keeps the exact substring semantics.
			where += ` AND id IN (SELECT rowid FROM package_search WHERE package_search MATCH ?)`
			args = append(args, ftsPhrase(q))
		}
		where += ` AND (instr(lower(name), ?)>0 OR instr(srcs, ?)>0)`
		args = append(args, q, q)
	} else if index != "" {
		// No row filter besides kind: walk the index of the sort key.
		from += ` INDEXED BY ` + index
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*)`+from+where, args...).Scan(&inv.Total); err != nil {
		return false, err
	}
	if offset < inv.Total {
		inv.Rows, err = queryAll(ctx, s.db, `SELECT kind, name, versions, hosts`+from+where+` ORDER BY `+order+` LIMIT ? OFFSET ?`,
			func(r *sql.Rows, p *PackageRow) error { return r.Scan(&p.Kind, &p.Name, &p.Versions, &p.Hosts) },
			append(args, limit, offset)...)
		if err != nil {
			return false, err
		}
	}
	if q == "" || len(inv.Rows) == 0 {
		return true, nil
	}

	return true, s.packageDetailsFast(ctx, inv, dh, lh)
}

// packageDetailsFast fills inv.Groups (the version breakdown of the rows) for the fast path.
func (s *Store) packageDetailsFast(ctx context.Context, inv *PackageInventory, dh, lh string) error {
	// Per-version breakdown of the listed packages. The name indexes deliver the
	// rows already ordered by (name, version, host), so there is no sort; the host
	// set and the kind are checked here (cheaper than a join per row).
	var dpkgHosts, langHosts []string
	if err := json.Unmarshal([]byte(dh), &dpkgHosts); err != nil {
		return err
	}
	if err := json.Unmarshal([]byte(lh), &langHosts); err != nil {
		return err
	}
	dset := make(map[string]bool, len(dpkgHosts))
	for _, h := range dpkgHosts {
		dset[h] = true
	}
	lset := make(map[string]bool, len(langHosts))
	for _, h := range langHosts {
		lset[h] = true
	}
	want := make(map[string]bool, len(inv.Rows))
	var dnames, lnames []string
	for _, r := range inv.Rows {
		want[r.Kind+"\x1f"+r.Name] = true
		if r.Kind == PackageKindDpkg {
			dnames = append(dnames, r.Name)
		} else {
			lnames = append(lnames, r.Name)
		}
	}
	var det []pkgDetail
	if len(dnames) > 0 {
		rows, err := s.db.QueryContext(ctx, `SELECT name, version, host FROM packages WHERE name IN (SELECT value FROM json_each(?1)) GROUP BY name, version, host`, jsonNames(dnames))
		if err != nil {
			return err
		}
		defer rows.Close() // every return path; the early Close frees the single pool connection
		for rows.Next() && len(det) < packageDetailRows {
			var d pkgDetail
			d.kind = PackageKindDpkg
			if err := rows.Scan(&d.name, &d.version, &d.host); err != nil {
				_ = rows.Close()
				return err
			}
			if dset[d.host] {
				det = append(det, d)
			}
		}
		err = rows.Err()
		_ = rows.Close()
		if err != nil {
			return err
		}
	}
	if len(lnames) > 0 {
		rows, err := s.db.QueryContext(ctx, `SELECT ecosystem, name, version, host FROM lang_packages WHERE name IN (SELECT value FROM json_each(?1)) GROUP BY name, ecosystem, version, host`, jsonNames(lnames))
		if err != nil {
			return err
		}
		defer rows.Close() // every return path; the early Close frees the single pool connection
		for rows.Next() && len(det) < packageDetailRows {
			var d pkgDetail
			if err := rows.Scan(&d.kind, &d.name, &d.version, &d.host); err != nil {
				_ = rows.Close()
				return err
			}
			if lset[d.host] && want[d.kind+"\x1f"+d.name] {
				det = append(det, d)
			}
		}
		err = rows.Err()
		_ = rows.Close()
		if err != nil {
			return err
		}
	}
	buildPackageGroups(inv, det)
	return nil
}

// packageStatsRows lists every package of the filter (kind, search text) from package_stats, for the
// sorts by vulnerability that need all of them. ok=false: the host sets differ, use the grouped scan.
// inv gets the kinds.
func (s *Store) packageStatsRows(ctx context.Context, inv *PackageInventory, dh, lh string, f PackageFilter, q string) (rows []PackageRow, ok bool, err error) {
	var mdh, mlh, mk string
	err = s.db.QueryRowContext(ctx, `SELECT dpkg_hosts, lang_hosts, kinds FROM package_stats_meta WHERE id=1`).Scan(&mdh, &mlh, &mk)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if mdh != dh || mlh != lh {
		return nil, false, nil
	}
	if err := json.Unmarshal([]byte(mk), &inv.Kinds); err != nil {
		// Best effort on purpose: a corrupt cache row is a cache miss; the caller rebuilds it.
		softErr("pkg-stats-kinds", "package stats cache row is unreadable; rebuilding", err)
		return nil, false, nil
	}
	if !inv.KindKnown(f.Kind) {
		return nil, true, nil
	}
	where := ` WHERE 1`
	var args []any
	if f.Kind != "" {
		where += ` AND kind=?`
		args = append(args, f.Kind)
	}
	if q != "" {
		if len([]rune(q)) >= 3 {
			where += ` AND id IN (SELECT rowid FROM package_search WHERE package_search MATCH ?)`
			args = append(args, ftsPhrase(q))
		}
		where += ` AND (instr(lower(name), ?)>0 OR instr(srcs, ?)>0)`
		args = append(args, q, q)
	}
	rows, err = queryAll(ctx, s.db, `SELECT kind, name, versions, hosts FROM package_stats`+where,
		func(r *sql.Rows, p *PackageRow) error { return r.Scan(&p.Kind, &p.Name, &p.Versions, &p.Hosts) }, args...)
	if err != nil {
		return nil, false, err
	}
	return rows, true, nil
}

// pkgSrc names the table behind a fast page: package_stats (every host) or package_scope_stats (one tenant).
type pkgSrc struct {
	scoped bool
	tenant string // the key in package_scope_stats ("" = hosts without a tenant)
}

func (p pkgSrc) table() string {
	if p.scoped {
		return "package_scope_stats"
	}
	return "package_stats"
}

// index maps the name of a package_stats index to the one of package_scope_stats ("" = the primary key).
func (p pkgSrc) index(i string) string {
	if i == "package_stats_kn" {
		return ""
	}
	return strings.Replace(i, "package_stats_", "package_scope_stats_", 1)
}

// pkgSrcKinds checks that the table of src was built for the host lists dh and lh and sets inv.Kinds.
func (s *Store) pkgSrcKinds(ctx context.Context, inv *PackageInventory, src pkgSrc, dh, lh string) (bool, error) {
	if src.scoped {
		kinds, ok, err := s.packageScopeKinds(ctx, src.tenant, dh, lh)
		if ok {
			inv.Kinds = kinds
		}
		return ok, err
	}
	var mdh, mlh, mk string
	err := s.db.QueryRowContext(ctx, `SELECT dpkg_hosts, lang_hosts, kinds FROM package_stats_meta WHERE id=1`).Scan(&mdh, &mlh, &mk)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if mdh != dh || mlh != lh {
		return false, nil
	}
	if err := json.Unmarshal([]byte(mk), &inv.Kinds); err != nil {
		// Best effort on purpose: a corrupt cache row means "not usable"; the caller rebuilds it.
		softErr("pkg-stats-kinds-ok", "package stats cache row is unreadable; rebuilding", err)
		return false, nil
	}
	return true, nil
}
