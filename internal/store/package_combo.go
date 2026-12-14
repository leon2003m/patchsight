package store

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"sync"
	"time"
)

// A viewer of several tenants has its own rows (docs/SCALE.md, section 37): the distinct versions and CVEs of
// two tenants are not the sum of the two. A set of tenants that a viewer asked for is recorded in package_combo.
// Its rows live in package_scope_stats, package_scope_meta and package_vuln under the key of the set. The write
// transaction of a snapshot, a scan or an assessment keeps them like the rows of a tenant.
//
// The read pool cannot write. The first request for a new set gives the set to the writer (in a goroutine) and
// takes the grouped scan; the next requests read the rows.

// comboState is the set of tenant sets that were given to the writer and are not finished.
type comboState struct {
	mu      sync.Mutex
	pending map[string]bool
}

const comboSep = "\x1f"

// comboKey is the scope key of a set of two or more tenants ("" = not a set: the tenants are fewer than two, or one is empty).
func comboKey(tenants []string) string {
	t := slices.Clone(tenants)
	slices.Sort(t)
	t = slices.Compact(t)
	if len(t) < 2 || slices.Contains(t, "") {
		return ""
	}
	return strings.Join(t, comboSep)
}

func comboTenants(key string) []string { return strings.Split(key, comboSep) }

func isComboKey(key string) bool { return strings.Contains(key, comboSep) }

// comboKeys lists the recorded sets.
func comboKeys(ctx context.Context, q interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT key FROM package_combo ORDER BY key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// storedScopeKey maps a scope to its key in package_vuln and package_scope_stats: every host (""), one tenant,
// or a recorded set of tenants. ok=false: the scope has no rows (a new set is given to the writer).
func (s *Store) storedScopeKey(ctx context.Context, sc Scope) (string, bool) {
	if k, ok := pvScopeKey(sc); ok {
		return k, true
	}
	if sc.All || sc.host != "" {
		return "", false
	}
	key := comboKey(sc.Tenants)
	if key == "" {
		return "", false
	}
	var one int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM package_combo WHERE key=?`, key).Scan(&one)
	if err == nil {
		return key, true
	}
	if err == sql.ErrNoRows {
		s.requestCombo(key)
	}
	return "", false
}

// requestCombo gives a new set to the writer (once for each set at a time).
func (s *Store) requestCombo(key string) {
	w := s.owner
	if w == nil {
		w = s
	}
	if w.combos == nil || w.analysisOnly {
		return
	}
	w.combos.mu.Lock()
	if w.combos.pending[key] {
		w.combos.mu.Unlock()
		return
	}
	w.combos.pending[key] = true
	w.combos.mu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		_ = w.EnsurePackageCombo(ctx, comboTenants(key))
		w.combos.mu.Lock()
		delete(w.combos.pending, key)
		w.combos.mu.Unlock()
	}()
}

// EnsurePackageCombo records a set of tenants and builds its rows. A set of fewer than two tenants is ignored.
func (s *Store) EnsurePackageCombo(ctx context.Context, tenants []string) error {
	key := comboKey(tenants)
	if key == "" {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO package_combo(key) VALUES (?)`, key)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil
	}
	if err := s.refreshPackageScopeStats(ctx, tx, nil); err != nil {
		return err
	}
	if err := s.refreshPackageVuln(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// scopeList is the usable dpkg and language hosts of one scope key (sorted by name).
type scopeList struct{ d, l []string }

// scopeHostLists groups the hosts (sorted by name) by tenant, and adds the sets of tenants.
func scopeHostLists(hs []pkgHostRow, combos []string) map[string]*scopeList {
	by := map[string]*scopeList{}
	add := func(k string, h pkgHostRow) {
		x := by[k]
		if x == nil {
			x = &scopeList{d: []string{}, l: []string{}}
			by[k] = x
		}
		if h.dpkgOK {
			x.d = append(x.d, h.name)
		}
		if h.langOK {
			x.l = append(x.l, h.name)
		}
	}
	for _, h := range hs {
		add(h.tenant, h)
	}
	for _, k := range combos {
		by[k] = &scopeList{d: []string{}, l: []string{}}
		members := comboTenants(k)
		for _, h := range hs {
			if slices.Contains(members, h.tenant) {
				add(k, h)
			}
		}
	}
	return by
}
