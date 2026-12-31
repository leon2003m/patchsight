package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
)

// package_scope_stats is package_stats for one tenant (docs/SCALE.md, section 33): per tenant (the key "" is
// the bucket of the hosts without a tenant), kind and package name, the distinct versions and hosts of the
// hosts of that tenant whose lists count. A tenant viewer reads these rows and pages them in SQL.
//
// ReplaceSnapshot is the only writer of the package lists. It keeps a digest of the package lists of each
// host (package_scope_host). A tenant is counted again only when one of its hosts is new, gone, moved to
// another tenant or has another digest, or when its own usable host lists differ from the ones it was built
// from. Only the rows that differ are written.

// usePackageScopeStats lets the tests switch the stored rows off to compare with the grouped scan.
var usePackageScopeStats = true

// packageScopeUpkeepOff switches the upkeep off (the write benchmark only; a database written that way is not valid).
var packageScopeUpkeepOff = false

const pssStateKey = "pss" // "ok" once the tables were built

// packageHostDigest fingerprints the package lists of a host (what package_scope_stats reads).
func packageHostDigest(h HostSnapshot) string {
	d := sha256.New()
	w := func(ss ...string) {
		for _, s := range ss {
			_, _ = d.Write([]byte(s))
			_, _ = d.Write([]byte{0})
		}
	}
	for _, p := range h.Packages {
		w(p.Name, p.Version, p.SourceName)
	}
	w("-")
	if h.Lang != nil {
		for _, p := range h.Lang.Packages {
			w(p.Ecosystem, p.Name, p.Version)
		}
	}
	return hex.EncodeToString(d.Sum(nil)[:16])
}

// packageDigests makes the digest map of a snapshot.
func packageDigests(hosts []HostSnapshot) map[string]string {
	m := make(map[string]string, len(hosts))
	for _, h := range hosts {
		m[h.Name] = packageHostDigest(h)
	}
	return m
}

// refreshPackageScopeStats brings the tenant tables in line with the packages that ReplaceSnapshot wrote.
// digests is the digest of each host of the snapshot; nil = no host changed (only tenants and sets without rows are counted).
func (s *Store) refreshPackageScopeStats(ctx context.Context, tx *sql.Tx, digests map[string]string) error {
	if packageScopeUpkeepOff {
		return nil
	}
	hs, err := s.listPackageHosts(ctx, tx, `1`)
	if err != nil {
		return err
	}
	type old struct{ tenant, digest string }
	olds, err := queryAllTx(ctx, tx, `SELECT host, tenant, digest FROM package_scope_host`,
		func(r *sql.Rows, x *[3]string) error { return r.Scan(&x[0], &x[1], &x[2]) })
	if err != nil {
		return err
	}
	was := make(map[string]old, len(olds))
	for _, o := range olds {
		was[o[0]] = old{o[1], o[2]}
	}
	if digests == nil { // no host changed (a new set of tenants, or the first build): the tenants without rows are counted
		digests = make(map[string]string, len(was))
		for h, o := range was {
			digests[h] = o.digest
		}
	}
	type lists struct{ dpkg, lang []string }
	by := map[string]*lists{}
	dirty := map[string]bool{}
	seen := make(map[string]bool, len(hs))
	for _, h := range hs {
		seen[h.name] = true
		l := by[h.tenant]
		if l == nil {
			l = &lists{dpkg: []string{}, lang: []string{}}
			by[h.tenant] = l
		}
		if h.dpkgOK {
			l.dpkg = append(l.dpkg, h.name)
		}
		if h.langOK {
			l.lang = append(l.lang, h.name)
		}
		dg := digests[h.name]
		if o, ok := was[h.name]; !ok || o.tenant != h.tenant || o.digest != dg {
			dirty[h.tenant] = true
			if ok {
				dirty[o.tenant] = true
			}
		}
	}
	for h, o := range was {
		if !seen[h] {
			dirty[o.tenant] = true
		}
	}
	combos, err := comboKeys(ctx, tx)
	if err != nil {
		return err
	}
	isCombo := make(map[string]bool, len(combos))
	for _, k := range combos {
		isCombo[k] = true
	}
	metas, err := queryAllTx(ctx, tx, `SELECT scope, dpkg_hosts, lang_hosts FROM package_scope_meta`,
		func(r *sql.Rows, x *[3]string) error { return r.Scan(&x[0], &x[1], &x[2]) })
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, m := range metas {
		have[m[0]] = true
		if isCombo[m[0]] {
			continue // below
		}
		l := by[m[0]]
		if l == nil {
			dirty[m[0]] = true // the tenant has no host any more
			continue
		}
		if jsonNames(l.dpkg) != m[1] || jsonNames(l.lang) != m[2] {
			dirty[m[0]] = true // a list aged into stale, or a host list changed
		}
	}
	for t := range by {
		if !have[t] {
			dirty[t] = true
		}
	}
	// a registered set of tenants is counted again when one of its tenants is, or its host lists differ
	for _, k := range combos {
		l := &lists{dpkg: []string{}, lang: []string{}}
		members := comboTenants(k)
		for _, h := range hs { // by name
			if slices.Contains(members, h.tenant) {
				if h.dpkgOK {
					l.dpkg = append(l.dpkg, h.name)
				}
				if h.langOK {
					l.lang = append(l.lang, h.name)
				}
			}
		}
		redo := !have[k]
		for _, t := range members {
			redo = redo || dirty[t]
		}
		for _, m := range metas {
			if m[0] == k && (jsonNames(l.dpkg) != m[1] || jsonNames(l.lang) != m[2]) {
				redo = true
			}
		}
		if redo {
			if err := s.rebuildPackageScope(ctx, tx, k, l.dpkg, l.lang); err != nil {
				return err
			}
		}
	}
	for t := range dirty {
		l := by[t]
		if l == nil {
			if _, err := tx.ExecContext(ctx, `DELETE FROM package_scope_stats WHERE scope=?`, t); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM package_scope_meta WHERE scope=?`, t); err != nil {
				return err
			}
			continue
		}
		if err := s.rebuildPackageScope(ctx, tx, t, l.dpkg, l.lang); err != nil {
			return err
		}
	}
	// the digests of the hosts: only the rows that differ
	for _, h := range hs {
		dg := digests[h.name]
		if o, ok := was[h.name]; ok && o.tenant == h.tenant && o.digest == dg {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO package_scope_host(host,tenant,digest) VALUES (?1,?2,?3)
ON CONFLICT(host) DO UPDATE SET tenant=?2, digest=?3`, h.name, h.tenant, dg); err != nil {
			return err
		}
	}
	for h := range was {
		if !seen[h] {
			if _, err := tx.ExecContext(ctx, `DELETE FROM package_scope_host WHERE host=?`, h); err != nil {
				return err
			}
		}
	}
	return pvSetState(ctx, tx, pssStateKey, "ok")
}

// rebuildPackageScope counts the packages of one tenant again from its hosts and writes only the rows that differ.
func (s *Store) rebuildPackageScope(ctx context.Context, tx *sql.Tx, key string, dpkgHosts, langHosts []string) error {
	dh, lh := jsonNames(dpkgHosts), jsonNames(langHosts)
	stmts := []struct {
		q    string
		args []any
	}{
		{`CREATE TEMP TABLE IF NOT EXISTS package_scope_new (kind TEXT NOT NULL, name TEXT NOT NULL, srcs TEXT NOT NULL, versions INTEGER NOT NULL, hosts INTEGER NOT NULL, PRIMARY KEY (kind, name)) WITHOUT ROWID`, nil},
		{`DELETE FROM package_scope_new`, nil},
		{`INSERT INTO package_scope_new(kind,name,srcs,versions,hosts)
SELECT kind, name, COALESCE(group_concat(DISTINCT lower(src)), ''), COUNT(DISTINCT version), COUNT(DISTINCT host)
FROM (SELECT '` + PackageKindDpkg + `' AS kind, name, version, host, source_name AS src FROM packages WHERE host IN (SELECT value FROM json_each(?1))
      UNION ALL
      SELECT ecosystem, name, version, host, '' FROM lang_packages WHERE host IN (SELECT value FROM json_each(?2)))
GROUP BY kind, name`, []any{dh, lh}},
		{`DELETE FROM package_scope_stats WHERE scope=?1 AND NOT EXISTS (SELECT 1 FROM package_scope_new n WHERE n.kind=package_scope_stats.kind AND n.name=package_scope_stats.name)`, []any{key}},
		{`UPDATE package_scope_stats SET srcs=n.srcs, versions=n.versions, hosts=n.hosts FROM package_scope_new n
 WHERE package_scope_stats.scope=?1 AND n.kind=package_scope_stats.kind AND n.name=package_scope_stats.name
 AND (package_scope_stats.versions<>n.versions OR package_scope_stats.hosts<>n.hosts OR package_scope_stats.srcs<>n.srcs)`, []any{key}},
		{`INSERT INTO package_scope_stats(scope,kind,name,srcs,versions,hosts)
SELECT ?1, kind,name,srcs,versions,hosts FROM package_scope_new n WHERE NOT EXISTS (SELECT 1 FROM package_scope_stats s WHERE s.scope=?1 AND s.kind=n.kind AND s.name=n.name)`, []any{key}},
		{`DELETE FROM package_scope_new`, nil},
	}
	for _, st := range stmts {
		if _, err := tx.ExecContext(ctx, st.q, st.args...); err != nil {
			return err
		}
	}
	kinds, err := queryAllTx(ctx, tx, `SELECT DISTINCT kind FROM package_scope_stats WHERE scope=? ORDER BY kind=? DESC, kind`,
		func(r *sql.Rows, k *string) error { return r.Scan(k) }, key, PackageKindDpkg)
	if err != nil {
		return err
	}
	if kinds == nil {
		kinds = []string{}
	}
	kj, _ := json.Marshal(kinds) // []string always marshals
	_, err = tx.ExecContext(ctx, `INSERT INTO package_scope_meta(scope,dpkg_hosts,lang_hosts,kinds) VALUES (?1,?2,?3,?4)
ON CONFLICT(scope) DO UPDATE SET dpkg_hosts=?2, lang_hosts=?3, kinds=?4`, key, dh, lh, string(kj))
	return err
}

// ensurePackageScopeStats builds the tenant tables once for a database that has none yet.
func (s *Store) ensurePackageScopeStats(ctx context.Context) error {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT v FROM summary_state WHERE k=?`, pssStateKey).Scan(&v)
	if err == nil && v == "ok" {
		return nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.refreshPackageScopeStats(ctx, tx, nil); err != nil {
		return err
	}
	return tx.Commit()
}

// packageScopeKinds returns the kinds of the tenant rows when they were built for the host lists dh and lh.
// ok=false: the rows are not current, use the grouped scan.
func (s *Store) packageScopeKinds(ctx context.Context, key, dh, lh string) (kinds []string, ok bool, err error) {
	if !usePackageScopeStats || s.txq != nil {
		return nil, false, nil
	}
	var mdh, mlh, mk string
	err = s.db.QueryRowContext(ctx, `SELECT dpkg_hosts, lang_hosts, kinds FROM package_scope_meta WHERE scope=?`, key).Scan(&mdh, &mlh, &mk)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if mdh != dh || mlh != lh {
		return nil, false, nil
	}
	if err := json.Unmarshal([]byte(mk), &kinds); err != nil {
		// Best effort on purpose: a corrupt cache row is a cache miss; the caller rebuilds it.
		softErr("pkg-scope-kinds", "package scope cache row is unreadable; rebuilding", err)
		return nil, false, nil
	}
	return kinds, true, nil
}
