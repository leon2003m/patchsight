package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

// package_vuln holds the open-CVE count and the worst severity of every package that has an open CVE, per scope
// (the empty scope key is every host, else one tenant id). docs/SCALE.md, section 31.
//
// It is kept in step with the findings inside the write transaction that changes them, and only for the names
// that changed:
//   - a Trivy scan of a host (saveScan) compares the (ecosystem, package, CVE, severity) set of the host before
//     and after, and marks the packages that differ; an unchanged scan marks nothing;
//   - a trigger marks the packages of the findings of an assessment that is added, changed or removed;
//   - an inventory snapshot marks the packages of the hosts that were added, removed or changed tenant or
//     system-container state;
//   - a not-affected assessment that expires marks the packages of its findings (pv_until, pv_at below).
//
// refreshPackageVuln counts the marked names again and writes only the rows that differ. A full rebuild runs
// only when the table is missing (a migrated database), when the set of tenants changed, or when
// CheckPackageVuln finds a difference. A read uses the table only while it is fresh (packageVulnFresh);
// else it counts from the findings, as before.

// usePackageVulnStore lets the tests switch the stored counts off to compare with the count from the findings.
var usePackageVulnStore = true

// packageVulnUpkeepOff switches the upkeep of package_vuln off in the write paths (only the write benchmark
// sets it, to time a write with and without the upkeep; a database written that way is not valid).
var packageVulnUpkeepOff = false

const (
	pvStateKey  = "pv"        // "ok" once the table was built
	pvScopesKey = "pv_scopes" // JSON array of the scope keys the table holds
	pvUntilKey  = "pv_until"  // the first time at which an assessment in force expires
	pvAtKey     = "pv_at"     // expiries up to this time are counted
	pvNever     = "9999-12-31T00:00:00Z"
	pvChunk     = packageVulnProbeMax
)

// pvScopeKey maps a scope to its key in package_vuln. ok=false: the scope is not stored (several tenants).
func pvScopeKey(sc Scope) (string, bool) {
	switch {
	case sc.host != "":
		return "", false
	case sc.All:
		return "", true
	case len(sc.Tenants) == 1 && sc.Tenants[0] != "":
		return sc.Tenants[0], true
	}
	return "", false
}

func pvScope(key string) Scope {
	if key == "" {
		return AllScope
	}
	if isComboKey(key) {
		return Scope{Tenants: comboTenants(key)}
	}
	return TenantScope(key)
}

// markPackagesDirty records the names whose count must be made again.
func markPackagesDirty(ctx context.Context, tx *sql.Tx, names []string) error {
	if len(names) == 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO package_vuln_dirty(pkg) SELECT value FROM json_each(?)`, jsonNames(names))
	return err
}

// hostPkgVulnSet is the (ecosystem, package, CVE, severity) set of the findings of a host that count for the
// stored numbers (every ecosystem but the repository advisories).
func hostPkgVulnSet(ctx context.Context, tx *sql.Tx, host string) (map[[4]string]bool, error) {
	if packageVulnUpkeepOff {
		return nil, nil //nolint:nilnil // upkeep is switched off: a nil set means "nothing tracked", callers skip it
	}
	rows, err := queryAllTx(ctx, tx, `SELECT DISTINCT ecosystem, pkg, vuln_id, severity FROM findings WHERE host=? AND ecosystem<>?`,
		func(r *sql.Rows, k *[4]string) error { return r.Scan(&k[0], &k[1], &k[2], &k[3]) }, host, EcoGitHubRepo)
	if err != nil {
		return nil, err
	}
	m := make(map[[4]string]bool, len(rows))
	for _, k := range rows {
		m[k] = true
	}
	return m, nil
}

// markPkgVulnChanges marks the packages in which the two sets differ.
func markPkgVulnChanges(ctx context.Context, tx *sql.Tx, before, after map[[4]string]bool) error {
	if packageVulnUpkeepOff {
		return nil
	}
	seen := map[string]bool{}
	var names []string
	add := func(a, b map[[4]string]bool) {
		for k := range a {
			if !b[k] && !seen[k[1]] {
				seen[k[1]] = true
				names = append(names, k[1])
			}
		}
	}
	add(before, after)
	add(after, before)
	return markPackagesDirty(ctx, tx, names)
}

// notePkgVulnHostChanges marks the packages of the findings of the hosts that an inventory snapshot added,
// removed, or moved to another tenant or between "system container" and "not" (before is the state read before
// the snapshot replaced the hosts).
func (s *Store) notePkgVulnHostChanges(ctx context.Context, tx *sql.Tx, before snapshotState) error {
	if packageVulnUpkeepOff {
		return nil
	}
	after, err := loadSnapshotState(ctx, tx)
	if err != nil {
		return err
	}
	var changed []string
	for h, t := range after.tenant {
		if bt, ok := before.tenant[h]; !ok || bt != t || before.lxc[h] != after.lxc[h] {
			changed = append(changed, h)
		}
	}
	for h := range before.tenant {
		if _, ok := after.tenant[h]; !ok {
			changed = append(changed, h)
		}
	}
	if len(changed) == 0 {
		return nil
	}
	_, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO package_vuln_dirty(pkg) SELECT DISTINCT pkg FROM findings WHERE ecosystem<>? AND host IN (SELECT value FROM json_each(?))`,
		EcoGitHubRepo, jsonNames(changed))
	return err
}

func pvState(ctx context.Context, tx *sql.Tx, k string) (string, error) {
	var v string
	err := tx.QueryRowContext(ctx, `SELECT COALESCE((SELECT v FROM summary_state WHERE k=?), '')`, k).Scan(&v)
	return v, err
}

func pvSetState(ctx context.Context, tx *sql.Tx, k, v string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO summary_state(k,v) VALUES (?1,?2) ON CONFLICT(k) DO UPDATE SET v=?2 WHERE v<>?2`, k, v)
	return err
}

// pvScopeKeys lists the scope keys that the table holds: every host, and each tenant that has a host.
func pvScopeKeys(ctx context.Context, tx *sql.Tx) ([]string, error) {
	ts, err := queryAllTx(ctx, tx, `SELECT DISTINCT tenant_id FROM hosts WHERE tenant_id IS NOT NULL AND tenant_id<>'' ORDER BY tenant_id`,
		func(r *sql.Rows, t *string) error { return r.Scan(t) })
	if err != nil {
		return nil, err
	}
	cs, err := comboKeys(ctx, tx)
	if err != nil {
		return nil, err
	}
	return append(append([]string{""}, ts...), cs...), nil
}

// refreshPackageVuln brings package_vuln in line with the findings inside the write transaction tx. It counts
// again only the marked names; when nothing is marked it reads two small values and writes nothing.
func (s *Store) refreshPackageVuln(ctx context.Context, tx *sql.Tx) error {
	if packageVulnUpkeepOff {
		return nil
	}
	st := *s
	st.txq = tx
	now := s.nowStr()
	keys, err := pvScopeKeys(ctx, tx)
	if err != nil {
		return err
	}
	kj, _ := json.Marshal(keys)
	ok, err := pvState(ctx, tx, pvStateKey)
	if err != nil {
		return err
	}
	stored, err := pvState(ctx, tx, pvScopesKey)
	if err != nil {
		return err
	}
	if ok != "ok" {
		return st.rebuildPackageVuln(ctx, tx, keys, nil, now)
	}
	if stored != string(kj) {
		var old []string
		_ = json.Unmarshal([]byte(stored), &old)
		var fresh []string // scopes that are new: counted from scratch
		for _, k := range keys {
			if !slices.Contains(old, k) {
				fresh = append(fresh, k)
			}
		}
		for _, k := range old {
			if !slices.Contains(keys, k) {
				if _, err := tx.ExecContext(ctx, `DELETE FROM package_vuln WHERE scope=?`, k); err != nil {
					return err
				}
			}
		}
		for _, k := range fresh {
			if err := st.fillPackageVulnScope(ctx, tx, k, now); err != nil {
				return err
			}
		}
		if err := pvSetState(ctx, tx, pvScopesKey, string(kj)); err != nil {
			return err
		}
	}
	// an assessment in force that expired since the last count
	until, err := pvState(ctx, tx, pvUntilKey)
	if err != nil {
		return err
	}
	if now >= until {
		at, err := pvState(ctx, tx, pvAtKey)
		if err != nil {
			return err
		}
		if at > now { // the clock went back: look at every expiry
			at = ""
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO package_vuln_dirty(pkg)
SELECT f.pkg FROM assessments a JOIN findings f ON f.host=a.host AND f.vuln_id=a.vuln_id
WHERE a.image='' AND a.state='not_affected' AND a.expires_at>? AND a.expires_at<=?`, at, now); err != nil {
			return err
		}
		if err := pvSetState(ctx, tx, pvAtKey, now); err != nil {
			return err
		}
	}
	names, err := queryAllTx(ctx, tx, `SELECT pkg FROM package_vuln_dirty ORDER BY pkg`, func(r *sql.Rows, n *string) error { return r.Scan(n) })
	if err != nil {
		return err
	}
	for len(names) > 0 {
		chunk := names[:min(pvChunk, len(names))]
		names = names[len(chunk):]
		if err := st.recountPackageVulnScopes(ctx, tx, keys, chunk, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM package_vuln_dirty WHERE pkg IN (SELECT value FROM json_each(?))`, jsonNames(chunk)); err != nil {
			return err
		}
	}
	return st.setPackageVulnUntil(ctx, tx, now)
}

// setPackageVulnUntil stores the first expiry of an assessment in force (written only when it changed).
func (s *Store) setPackageVulnUntil(ctx context.Context, tx *sql.Tx, now string) error {
	var u sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT MIN(expires_at) FROM assessments WHERE image='' AND state='not_affected' AND expires_at>?`, now).Scan(&u); err != nil {
		return err
	}
	v := pvNever
	if u.Valid {
		v = u.String
	}
	return pvSetState(ctx, tx, pvUntilKey, v)
}

// rebuildPackageVuln counts every package of every scope again (a migrated database, or a repair).
func (s *Store) rebuildPackageVuln(ctx context.Context, tx *sql.Tx, keys []string, _ []string, now string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM package_vuln`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM package_vuln_dirty`); err != nil {
		return err
	}
	for _, k := range keys {
		if err := s.fillPackageVulnScope(ctx, tx, k, now); err != nil {
			return err
		}
	}
	kj, _ := json.Marshal(keys)
	if err := pvSetState(ctx, tx, pvScopesKey, string(kj)); err != nil {
		return err
	}
	if err := pvSetState(ctx, tx, pvAtKey, now); err != nil {
		return err
	}
	if err := s.setPackageVulnUntil(ctx, tx, now); err != nil {
		return err
	}
	return pvSetState(ctx, tx, pvStateKey, "ok")
}

// fillPackageVulnScope counts every package of one scope (s.txq is tx).
func (s *Store) fillPackageVulnScope(ctx context.Context, tx *sql.Tx, key, now string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM package_vuln WHERE scope=?`, key); err != nil {
		return err
	}
	vm, err := s.packageVulnMapQuery(ctx, pvScope(key), nil, now)
	if err != nil {
		return err
	}
	for k, v := range vm {
		kind, name, _ := strings.Cut(k, "\x1f")
		if _, err := tx.ExecContext(ctx, `INSERT INTO package_vuln(scope,kind,name,n,worst) VALUES (?,?,?,?,?)`, key, kind, name, v.n, v.worst); err != nil {
			return err
		}
	}
	return nil
}

// recountPackageVulnScopes counts the given names again for every scope with ONE read of the findings (a read
// per scope cost most of the write of a changed scan, docs/SCALE.md section 32) and writes only the rows that
// differ. The read gives the distinct (kind, package, tenant, CVE) with the worst severity; the every-host
// numbers and the numbers of each tenant are made from it in memory. The filter is the one of
// packageVulnMapQuery.
func (s *Store) recountPackageVulnScopes(ctx context.Context, tx *sql.Tx, keys []string, names []string, now string) error {
	ecos, err := queryAllTx(ctx, tx, `SELECT DISTINCT ecosystem FROM findings WHERE ecosystem<>?1`, func(r *sql.Rows, e *string) error { return r.Scan(e) }, EcoGitHubRepo)
	if err != nil {
		return err
	}
	type row struct {
		kind, pkg, tenant, vuln string
		worst                   int
	}
	rows, err := queryAllTx(ctx, tx, `WITH scn AS MATERIALIZED (SELECT name FROM hosts WHERE virt_container IN `+systemContainerSQL+`)
SELECT CASE WHEN ecosystem IN ('deb','nvd-cpe') THEN '`+PackageKindDpkg+`' ELSE ecosystem END, pkg, COALESCE(hh.tenant_id,''), vuln_id,
 MIN(CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END)
FROM hosts hh CROSS JOIN findings ON findings.host=hh.name AND findings.ecosystem IN (SELECT value FROM json_each(?5)) AND findings.pkg IN (SELECT value FROM json_each(?4))
WHERE ecosystem<>?3
 AND NOT `+activeNotAffected1+`
 AND NOT (host IN (SELECT name FROM scn) AND `+noEffectPkgSQLConst+`)
GROUP BY 1, 2, 3, 4`,
		func(r *sql.Rows, x *row) error { return r.Scan(&x.kind, &x.pkg, &x.tenant, &x.vuln, &x.worst) },
		now, "", EcoGitHubRepo, jsonNames(names), jsonNames(ecos))
	if err != nil {
		return err
	}
	type acc struct {
		vulns map[string]struct{}
		worst int
	}
	per := map[string]map[string]*acc{} // scope key -> kind\x1fname -> numbers
	add := func(key string, x row) {
		m := per[key]
		if m == nil {
			m = map[string]*acc{}
			per[key] = m
		}
		k := x.kind + "\x1f" + x.pkg
		a := m[k]
		if a == nil {
			a = &acc{vulns: map[string]struct{}{}, worst: x.worst}
			m[k] = a
		}
		a.vulns[x.vuln] = struct{}{}
		a.worst = min(a.worst, x.worst)
	}
	for _, x := range rows {
		add("", x)
		if x.tenant != "" {
			add(x.tenant, x)
			for _, k := range keys {
				if isComboKey(k) && slices.Contains(comboTenants(k), x.tenant) {
					add(k, x)
				}
			}
		}
	}
	for _, key := range keys {
		vm := make(map[string]pkgVuln, len(per[key]))
		for k, a := range per[key] {
			vm[k] = pkgVuln{len(a.vulns), a.worst}
		}
		if err := s.writePackageVulnRows(ctx, tx, key, names, vm); err != nil {
			return err
		}
	}
	return nil
}

// writePackageVulnRows makes the rows of the given names in one scope equal to vm and writes only the
// rows that differ.
func (s *Store) writePackageVulnRows(ctx context.Context, tx *sql.Tx, key string, names []string, vm map[string]pkgVuln) error {
	type row struct {
		kind, name string
		n, worst   int
	}
	old, err := queryAllTx(ctx, tx, `SELECT kind,name,n,worst FROM package_vuln WHERE scope=? AND name IN (SELECT value FROM json_each(?))`,
		func(r *sql.Rows, x *row) error { return r.Scan(&x.kind, &x.name, &x.n, &x.worst) }, key, jsonNames(names))
	if err != nil {
		return err
	}
	have := make(map[string]bool, len(old))
	for _, o := range old {
		k := o.kind + "\x1f" + o.name
		have[k] = true
		nv, ok := vm[k]
		switch {
		case !ok:
			_, err = tx.ExecContext(ctx, `DELETE FROM package_vuln WHERE scope=? AND kind=? AND name=?`, key, o.kind, o.name)
		case nv.n != o.n || nv.worst != o.worst:
			_, err = tx.ExecContext(ctx, `UPDATE package_vuln SET n=?, worst=? WHERE scope=? AND kind=? AND name=?`, nv.n, nv.worst, key, o.kind, o.name)
		}
		if err != nil {
			return err
		}
	}
	for k, v := range vm {
		if have[k] {
			continue
		}
		kind, name, _ := strings.Cut(k, "\x1f")
		if _, err := tx.ExecContext(ctx, `INSERT INTO package_vuln(scope,kind,name,n,worst) VALUES (?,?,?,?,?)`, key, kind, name, v.n, v.worst); err != nil {
			return err
		}
	}
	return nil
}

// ensurePackageVuln builds package_vuln once for a database that has none yet (a migrated one).
func (s *Store) ensurePackageVuln(ctx context.Context) error {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT v FROM summary_state WHERE k=?`, pvStateKey).Scan(&v)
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
	if err := s.refreshPackageVuln(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// packageVulnFresh reports that package_vuln may be read: it was built, no name waits to be counted, and no
// assessment in force has expired since.
func (s *Store) packageVulnFresh(ctx context.Context) bool {
	if !usePackageVulnStore || s.txq != nil {
		return false
	}
	var ok bool
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE((SELECT v FROM summary_state WHERE k=?2),'')='ok'
 AND NOT EXISTS (SELECT 1 FROM package_vuln_dirty)
 AND ?1 < COALESCE((SELECT v FROM summary_state WHERE k=?3),'')`, s.nowStr(), pvStateKey, pvUntilKey).Scan(&ok)
	return err == nil && ok
}

// storedPackageVulns reads the stored numbers of one scope: of the given names, or (nil) of every package.
func (s *Store) storedPackageVulns(ctx context.Context, key string, names []string) (map[string]pkgVuln, error) {
	type row struct {
		kind, name string
		n, worst   int
	}
	q, args := `SELECT kind,name,n,worst FROM package_vuln WHERE scope=?`, []any{key}
	if names != nil {
		q += ` AND name IN (SELECT value FROM json_each(?))`
		args = append(args, jsonNames(names))
	}
	rows, err := queryAll(ctx, s.db, q, func(r *sql.Rows, x *row) error { return r.Scan(&x.kind, &x.name, &x.n, &x.worst) }, args...)
	if err != nil {
		return nil, err
	}
	out := make(map[string]pkgVuln, len(rows))
	for _, r := range rows {
		out[r.kind+"\x1f"+r.name] = pkgVuln{r.n, r.worst}
	}
	return out, nil
}

// CheckPackageVuln compares package_vuln with a count from the findings. It returns the number of differing
// rows (0 = equal) and, when repair is set and there is a difference, rebuilds the table.
func (s *Store) CheckPackageVuln(ctx context.Context, repair bool) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	st := *s
	st.txq = tx
	now := s.nowStr()
	keys, err := pvScopeKeys(ctx, tx)
	if err != nil {
		return 0, err
	}
	diff := 0
	for _, k := range keys {
		want, err := st.packageVulnMapQuery(ctx, pvScope(k), nil, now)
		if err != nil {
			return 0, err
		}
		type row struct {
			kind, name string
			n, worst   int
		}
		got, err := queryAllTx(ctx, tx, `SELECT kind,name,n,worst FROM package_vuln WHERE scope=?`,
			func(r *sql.Rows, x *row) error { return r.Scan(&x.kind, &x.name, &x.n, &x.worst) }, k)
		if err != nil {
			return 0, err
		}
		seen := 0
		for _, g := range got {
			if w, ok := want[g.kind+"\x1f"+g.name]; !ok || w.n != g.n || w.worst != g.worst {
				diff++
			} else {
				seen++
			}
		}
		diff += len(want) - seen
	}
	if diff > 0 && repair {
		if err := st.rebuildPackageVuln(ctx, tx, keys, nil, now); err != nil {
			return diff, err
		}
		return diff, tx.Commit()
	}
	return diff, nil
}
