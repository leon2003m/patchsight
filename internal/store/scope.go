package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
)

// Scope is which hosts (by tenant) a read may return (docs/TENANTS.md, "Who
// sees what"). All sees every host, including those with no tenant
// (unassigned or ambiguous). A tenant scope sees only hosts whose tenant_id is
// listed and never a host without a tenant. The zero value is an EMPTY scope:
// it matches nothing, so a forgotten scope fails closed.
type Scope struct {
	All     bool
	Tenants []string
	// host, when set, narrows the scope to this one host (never widens it): the
	// per-host computations of the host rollup and the host page use it so that
	// they do not touch the other hosts' rows. Unexported: only the store sets it.
	host string
	// names, when set, is a JSON array of host names that narrows the scope to those hosts (never widens it):
	// the page of a host list reads the rows of its own hosts only.
	names string
	// noParked leaves the parked hosts out; only the overdue reads set it (hostpark.go).
	noParked bool
}

// only narrows sc to the single host name.
func (sc Scope) only(name string) Scope {
	sc.Tenants = slices.Clone(sc.Tenants)
	sc.host = name
	return sc
}

// hostParam is the named parameter that carries the one-host name (bound by
// with; never spliced into the SQL text).
const hostParam = "@pwhost"

// with appends the bound host parameter to args when sc is narrowed to one host.
// Every query that uses cond or hostEq passes its args through it.
func (sc Scope) with(args ...any) []any {
	if sc.names != "" {
		args = append(args, sql.Named("pwnames", sc.names))
	}
	if sc.host == "" {
		return args
	}
	return append(args, sql.Named("pwhost", sc.host))
}

// cond is hostScopeSQL for col, narrowed to the single host of sc when set.
func (sc Scope) cond(col, n string) string {
	c := hostScopeSQL(col, n)
	if sc.names != "" {
		c = "(" + c + " AND " + col + " IN (SELECT value FROM json_each(@pwnames)))"
	}
	if sc.host == "" {
		return c
	}
	return "(" + c + " AND " + col + "=" + hostParam + ")"
}

// hostEq is the SQL " AND col=<host>" narrowing an otherwise unscoped query to
// the single host of sc ("" when sc is not narrowed).
func (sc Scope) hostEq(col string) string {
	r := ""
	if sc.names != "" {
		r = " AND " + col + " IN (SELECT value FROM json_each(@pwnames))"
	}
	if sc.host == "" {
		return r
	}
	return r + " AND " + col + "=" + hostParam
}

// AllScope sees everything. Only code that is not user-facing (collector,
// scanner, notifier, status API) and global admins use it.
var AllScope = Scope{All: true}

// TenantScope is a scope of the given tenants (none = empty scope).
func TenantScope(ids ...string) Scope {
	return Scope{Tenants: slices.Clone(ids)}
}

// Empty reports that the scope matches no host.
func (sc Scope) Empty() bool { return !sc.All && len(sc.Tenants) == 0 }

// allJSON is the bound parameter of an All scope. It is valid JSON (json_each
// never sees a malformed value) and cannot be a tenant id array.
const allJSON = "null"

// json is the bound parameter of the scope clause: allJSON = all hosts, else a
// JSON array of tenant ids (an empty array matches nothing).
func (sc Scope) json() string {
	if sc.All {
		return allJSON
	}
	ts := sc.Tenants
	if ts == nil {
		ts = []string{}
	}
	b, _ := json.Marshal(ts) // []string always marshals
	return string(b)
}

// hostScopeSQL is the SQL condition "this host name is in scope" for the
// column col, with the scope bound as numbered parameter n (for example "?9").
// The parameter is allJSON for All, else a JSON array of tenant ids.
func hostScopeSQL(col, n string) string {
	return `(` + n + `='` + allJSON + `' OR ` + col + ` IN (SELECT name FROM hosts WHERE tenant_id IN (SELECT value FROM json_each(` + n + `))))`
}

// ErrHostNotVisible is returned by a write that names a host outside the scope.
var ErrHostNotVisible = errors.New("host is not in the caller's scope")

// HostTenantScoped returns the tenant of a host in scope ("" for a host with no
// tenant, which only an All scope sees). ok=false: no such host or not visible.
func (s *Store) HostTenantScoped(ctx context.Context, sc Scope, host string) (tenant string, ok bool, err error) {
	var t sql.NullString
	err = s.db.QueryRowContext(ctx, `SELECT tenant_id FROM hosts WHERE name=?1 AND `+hostScopeSQL("name", "?2"), host, sc.json()).Scan(&t)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return t.String, true, nil
}

// hostVisible reports whether host exists and is in scope.
func (s *Store) hostVisible(ctx context.Context, sc Scope, host string) (bool, error) {
	_, ok, err := s.HostTenantScoped(ctx, sc, host)
	return ok, err
}

// hostInScopeTx is hostVisible inside a transaction: ErrHostNotVisible unless
// the host exists and is in sc. An All scope accepts a host that is no longer
// in the inventory (a finished approval of a vanished host), as before.
func hostInScopeTx(ctx context.Context, tx *sql.Tx, sc Scope, host string) error {
	if sc.All {
		return nil
	}
	var n int
	err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosts WHERE name=?1 AND `+hostScopeSQL("name", "?2"), host, sc.json()).Scan(&n)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrHostNotVisible
	}
	return nil
}
