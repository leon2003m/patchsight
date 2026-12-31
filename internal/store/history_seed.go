package store

// Helpers for tools that seed or measure patch history directly (pw-scalegen,
// the scale benchmark). Production code does not call them.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// HistorySeedTx runs fn in one write transaction of the main database. It is
// the entry for pw-scalegen, which writes 24 months of synthetic history
// straight into the history tables instead of replaying imports.
func (s *Store) HistorySeedTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// HistoryRecountActivity rebuilds daily_host_activity (inside the retention
// window) from the source tables, the same recount VerifyHistory compares
// against. A seeded history calls it once at the end.
func (s *Store) HistoryRecountActivity(ctx context.Context) error {
	return s.HistorySeedTx(ctx, func(tx *sql.Tx) error {
		args := histRetainDay(s)
		if _, err := tx.ExecContext(ctx, `DELETE FROM daily_host_activity WHERE day >= ?`, args...); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, histActivitySrc+`INSERT INTO daily_host_activity(day, host_id, pkg_changed, opened, fixed, removed, db_closed, deploys)
 SELECT day, host_id, pkg_changed, opened, fixed, removed, db_closed, deploys FROM src
  WHERE pkg_changed <> 0 OR opened <> 0 OR fixed <> 0 OR removed <> 0 OR db_closed <> 0 OR deploys <> 0`, args...)
		return err
	})
}

// TableSize is the size of a table with its indexes in the database file.
type TableSize struct {
	Name  string
	Rows  int64
	Bytes int64 // table plus all its indexes
}

// HistoryTableSizes reports rows and bytes (with indexes) of the history tables,
// from the dbstat virtual table. The row counts are exact COUNT(*)s.
func (s *Store) HistoryTableSizes(ctx context.Context) ([]TableSize, error) {
	return s.TableSizes(ctx, []string{"finding_life", "image_life", "pkg_changes", "daily_host_counts", "daily_counts",
		"daily_host_activity", "container_deploy", "host_events", "image_transitions", "hist_hosts", "hist_digests",
		"digest_gaps", "cve_flag_history", "pkg_last_good"})
}

// tableNames lists every user table, sorted by name.
func (s *Store) tableNames(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// TableSizes is HistoryTableSizes for any list of table names (names come from
// the caller's constants, they are checked against sqlite_master); nil lists every table.
func (s *Store) TableSizes(ctx context.Context, tables []string) ([]TableSize, error) {
	if tables == nil { // every table
		var err error
		tables, err = s.tableNames(ctx)
		if err != nil {
			return nil, err
		}
	}
	var out []TableSize
	for _, t := range tables {
		var ok int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, t).Scan(&ok); err != nil {
			return nil, err
		}
		if ok == 0 {
			continue
		}
		ts := TableSize{Name: t}
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM "`+t+`"`).Scan(&ts.Rows); err != nil {
			return nil, err
		}
		err := s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(pgsize),0) FROM dbstat WHERE name=?1 OR name IN (SELECT name FROM sqlite_master WHERE type='index' AND tbl_name=?1)`, t).Scan(&ts.Bytes)
		if err != nil {
			return nil, fmt.Errorf("dbstat: %w", err)
		}
		out = append(out, ts)
	}
	return out, nil
}

// HistoryTargets are the objects the history benchmark queries.
type HistoryTargets struct {
	// Vuln: the CVE with the most host lives; ImageVuln: the one with the most image lives.
	Vuln, ImageVuln string
	// Host: the host with the most finding lives (the biggest host).
	Host string
	// Since is the start of recording (unix seconds, 0 = none).
	Since int64
}

// HistoryBenchTargets finds the objects the history benchmark queries.
func (s *Store) HistoryBenchTargets(ctx context.Context) (HistoryTargets, error) {
	var t HistoryTargets
	for q, dst := range map[string]*string{
		`SELECT vuln_id FROM finding_life GROUP BY vuln_id ORDER BY COUNT(*) DESC LIMIT 1`:                                          &t.Vuln,
		`SELECT vuln_id FROM image_life GROUP BY vuln_id ORDER BY COUNT(*) DESC LIMIT 1`:                                            &t.ImageVuln,
		`SELECT h.name FROM finding_life l JOIN hist_hosts h ON h.id = l.host_id GROUP BY l.host_id ORDER BY COUNT(*) DESC LIMIT 1`: &t.Host,
	} {
		if err := s.db.QueryRowContext(ctx, q).Scan(dst); err != nil && err != sql.ErrNoRows {
			return t, err
		}
	}
	var v string
	switch err := s.db.QueryRowContext(ctx, `SELECT v FROM history_state WHERE k=?`, histKeyRecordingSince).Scan(&v); {
	case err == nil:
		if _, err := fmt.Sscan(v, &t.Since); err != nil {
			return t, fmt.Errorf("history_state %s=%q: %w", histKeyRecordingSince, v, err)
		}
	case !errors.Is(err, sql.ErrNoRows):
		return t, err
	}
	return t, nil
}

// SetBulkLoad switches the writer connection to bulk-load settings (on:
// synchronous=OFF, in-memory rollback journal) or back to the production ones
// (off: WAL, synchronous=FULL). It is for pw-scalegen's generation phase only:
// a crash while on can corrupt the file, which is fine for throwaway data.
func (s *Store) SetBulkLoad(ctx context.Context, on bool) error {
	stmts := []string{`PRAGMA synchronous=FULL`, `PRAGMA journal_mode=WAL`}
	if on {
		stmts = []string{`PRAGMA synchronous=OFF`, `PRAGMA journal_mode=MEMORY`}
	}
	for _, q := range stmts {
		var res string
		if err := s.db.QueryRowContext(ctx, q).Scan(&res); err != nil && err != sql.ErrNoRows {
			return fmt.Errorf("%s: %w", q, err)
		}
	}
	return nil
}
