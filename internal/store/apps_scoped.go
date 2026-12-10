package store

import (
	"context"
	"database/sql"
	"sort"
)

// AppInstancesScoped lists all detected applications of the hosts in sc,
// covered by a CVE source or not.
func (s *Store) AppInstancesScoped(ctx context.Context, sc Scope) ([]AppInstance, error) {
	return s.appsScoped(ctx, sc, false)
}

// NotCoveredAppsScoped lists the detected applications of the hosts in sc that
// have no confirmed CVE source (see AppView.Covered), and the "lockfile not
// scanned" markers of those hosts (AppInstance.Unparsed), sorted by host and
// name. It also lists the paths the agent could not read (AppInstance.Unreadable). "No finding" for such an
// entry never means clean.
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
			out = append(out, AppInstance{Host: v.Host, Name: v.Name, Version: v.Version, Path: v.Path, Ecosystem: EcoComposer})
		}
	}
	if onlyNotCovered {
		marks, err := queryAll(ctx, s.db, `SELECT host,ecosystem,name,version,path FROM lang_packages
WHERE `+unparsedRow+` AND host IN (SELECT name FROM hosts WHERE `+hostScopeSQL("name", "?1")+`)`,
			func(r *sql.Rows, a *AppInstance) error {
				a.Unparsed = true
				return r.Scan(&a.Host, &a.Ecosystem, &a.Name, &a.Version, &a.Path)
			}, sc.json())
		if err != nil {
			return nil, err
		}
		out = append(out, marks...)
		unread, err := s.unreadableScoped(ctx, sc)
		if err != nil {
			return nil, err
		}
		out = append(out, unread...)
		sort.SliceStable(out, func(i, j int) bool {
			if out[i].Host != out[j].Host {
				return out[i].Host < out[j].Host
			}
			if out[i].Name != out[j].Name {
				return out[i].Name < out[j].Name
			}
			return out[i].Path < out[j].Path
		})
	}
	return out, nil
}
