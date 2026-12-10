package store

import (
	"context"
	"database/sql"
)

// UnreadablePath is a path an agent helper could not read (no permission). Source is the Zabbix item
// key of the helper. Such a path is not scanned: it never counts as clean.
type UnreadablePath struct {
	Source, Path string
}

// insertUnreadable stores the unreadable paths of one host (inside the snapshot transaction).
func insertUnreadable(ctx context.Context, tx *sql.Tx, host string, list []UnreadablePath) error {
	for _, u := range list {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO unreadable_paths(host,source,path) VALUES (?,?,?)`,
			host, u.Source, u.Path); err != nil {
			return err
		}
	}
	return nil
}

// UnreadableOf lists the unreadable paths of one host, sorted by source and path.
func (s *Store) UnreadableOf(ctx context.Context, host string) ([]UnreadablePath, error) {
	return queryAll(ctx, s.q(), `SELECT source,path FROM unreadable_paths WHERE host=? ORDER BY source,path`,
		func(r *sql.Rows, u *UnreadablePath) error { return r.Scan(&u.Source, &u.Path) }, host)
}

// unreadableScoped lists the unreadable paths of the hosts in sc as AppInstance entries (Unreadable).
func (s *Store) unreadableScoped(ctx context.Context, sc Scope) ([]AppInstance, error) {
	return queryAll(ctx, s.db, `SELECT host,source,path FROM unreadable_paths
WHERE host IN (SELECT name FROM hosts WHERE `+hostScopeSQL("name", "?1")+`) ORDER BY host,source,path`,
		func(r *sql.Rows, a *AppInstance) error {
			a.Unreadable = true
			return r.Scan(&a.Host, &a.Ecosystem, &a.Path)
		}, sc.json())
}
