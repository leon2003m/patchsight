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
// name. It also lists the git checkouts that are not covered and the paths the agent could not read (AppInstance.Unreadable). "No finding" for such an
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
		gits, err := s.gitViews(ctx, sc, "")
		if err != nil {
			return nil, err
		}
		for _, m := range gits {
			if m.Coverage != ModCovered {
				out = append(out, AppInstance{Host: m.Host, Name: m.Identity, Version: m.Version, Path: m.Path, Ecosystem: "git"})
			}
		}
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

// AppUpdatesScoped lists the detected applications of the hosts in sc whose
// mapped repository has a known latest release, with the advisory findings of
// the installed version (the web layer classifies the update from them). It is
// empty if the update check is off. The list is as long as the number of
// detected applications, not packages, so it is not paged.
func (s *Store) AppUpdatesScoped(ctx context.Context, sc Scope) ([]AppView, error) {
	if !s.advisories.Enabled || !s.advisories.UpdateCheck {
		return nil, nil
	}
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
	var out []AppView
	for _, v := range views {
		if v.Release != nil && vis[v.Host] {
			out = append(out, v)
		}
	}
	return out, nil
}

// AppFixVersions returns, per host, application name and installed version
// (key host+"\x00"+name+"\x00"+version), the versions that fix an advisory
// finding of that installed version. A finding with a current not-affected
// assessment does not count.
func (s *Store) AppFixVersions(ctx context.Context) (map[string][]string, error) {
	type row struct{ host, name, ver, fixed string }
	rows, err := queryAll(ctx, s.q(), `SELECT host,pkg,installed,fixed_version FROM findings WHERE ecosystem=?1 AND fixed_version<>'' AND NOT `+activeNotAffectedSQL("?2")+` ORDER BY host,pkg,installed,fixed_version`,
		func(r *sql.Rows, x *row) error { return r.Scan(&x.host, &x.name, &x.ver, &x.fixed) }, EcoGitHubRepo, s.nowStr())
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, r := range rows {
		k := AppFixKey(r.host, r.name, r.ver)
		out[k] = append(out[k], r.fixed)
	}
	return out, nil
}

// AppFixKey is the key of AppFixVersions.
func AppFixKey(host, name, version string) string { return host + "\x00" + name + "\x00" + version }
