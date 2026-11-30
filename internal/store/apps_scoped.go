package store

import (
	"context"
	"database/sql"
)

// AppInstancesScoped lists all detected applications of the hosts in sc,
// covered by a CVE source or not.
func (s *Store) AppInstancesScoped(ctx context.Context, sc Scope) ([]AppInstance, error) {
	return s.appsScoped(ctx, sc, false)
}

// NotCoveredAppsScoped lists the detected applications of the hosts in sc that
// have no confirmed CVE source (see AppView.Covered), sorted by host and name.
// "No finding" for such an application never means clean.
func (s *Store) NotCoveredAppsScoped(ctx context.Context, sc Scope) ([]AppInstance, error) {
	return s.appsScoped(ctx, sc, true)
}

func (s *Store) appsScoped(ctx context.Context, sc Scope, onlyNotCovered bool) ([]AppInstance, error) {
	views, err := s.appViews(ctx, "")
	if err != nil {
		return nil, err
	}
	visible, err := queryAll(ctx, s.db, `SELECT name FROM hosts WHERE `+hostScopeSQL("name", "?1"),
		func(r *sql.Rows, n *string) error { return r.Scan(n) }, sc.json())
	if err != nil {
		return nil, err
	}
	vis := make(map[string]bool, len(visible))
	for _, n := range visible {
		vis[n] = true
	}
	var out []AppInstance
	for _, v := range views {
		if (!onlyNotCovered || !v.Covered) && vis[v.Host] {
			out = append(out, AppInstance{Host: v.Host, Name: v.Name, Version: v.Version, Path: v.Path})
		}
	}
	return out, nil
}
