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

// Reasons why an item is incomplete (ItemCut.Code). The collector sets them, the host page explains them.
const (
	CutZabbixLimit   = "zabbix-limit"   // the value is at or above the Zabbix text limit
	CutTooLarge      = "too-large"      // the value is larger than PatchSight accepts
	CutAgentCap      = "agent-cap"      // the agent stopped at its cap (N = paths listed, 0 = unknown)
	CutAgentTime     = "agent-time"     // the agent search ran out of time (N = paths listed)
	CutUnreadableCap = "unreadable-cap" // more unreadable paths than the agent lists (N = listed)
	CutDecode        = "decode"         // the compressed value is damaged
	CutNoHeader      = "no-header"      // no valid header
	CutAgentFailed   = "agent-failed"   // the agent script failed on the host
	CutRejected      = "rejected"       // the whole value was rejected (too many lines, ...)
	CutBadLines      = "bad-lines"      // N lines could not be read
	CutUnreadable    = "unreadable"     // N paths could not be read by the agent user
	CutEmptyList     = "empty-list"     // a package list without rows
	CutAbsent        = "absent"         // the host has no such package manager
	CutRootHelper    = "root-helper"    // the root helper is switched on and has no usable result
)

// ItemCut is one reason why the item Item of a host is incomplete. N is a count that belongs to Code.
type ItemCut struct {
	Item, Code string
	N          int
}

func insertCuts(ctx context.Context, tx *sql.Tx, host string, list []ItemCut) error {
	for _, c := range list {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO item_cut_reasons(host,item,code,n) VALUES (?,?,?,?)`,
			host, c.Item, c.Code, c.N); err != nil {
			return err
		}
	}
	return nil
}

// CutsOf lists the reasons of the incomplete items of one host, sorted by item and code.
func (s *Store) CutsOf(ctx context.Context, host string) ([]ItemCut, error) {
	return queryAll(ctx, s.q(), `SELECT item,code,n FROM item_cut_reasons WHERE host=? ORDER BY item,code`,
		func(r *sql.Rows, c *ItemCut) error { return r.Scan(&c.Item, &c.Code, &c.N) }, host)
}
