package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

// FeedArch is the feed name of the Arch Linux Security Tracker (FeedState.Feed). Its state is the table
// arch_feed: exploit_feeds only accepts the names of the exploit feeds.
const FeedArch = "arch"

// ArchTrackerPrefix is the start of the URL of every finding that comes from the Arch Linux Security
// Tracker (the page of its group). Package fixplan recognises an Arch Linux fix by it.
const ArchTrackerPrefix = "https://security.archlinux.org/"

// ArchEntry is one package of one advisory group (AVG) of the Arch Linux Security Tracker.
type ArchEntry struct {
	AVG, Pkg string
	// Status is the status text of the tracker (Vulnerable, Fixed, Not affected, Unknown, ...).
	Status string
	// Severity is the tracker severity in upper case (CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN).
	Severity string
	// Kind is the tracker issue type ("arbitrary code execution", ...).
	Kind string
	// Affected is the newest version known to be affected, Fixed the version that fixes the group
	// ("" = none given, no fix released).
	Affected, Fixed string
	// Issues are the CVE ids of the group.
	Issues []string
}

// ReplaceArchTracker replaces the whole tracker data and records the success, in one
// transaction: on any error the old data stays. Like the other feeds it refuses a copy with
// fewer than half of the stored rows (a broken or hostile endpoint must not erase the data).
func (s *Store) ReplaceArchTracker(ctx context.Context, rows []ArchEntry, dataDate string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var oldRows int
	switch err := tx.QueryRowContext(ctx, `SELECT rows FROM arch_feed WHERE last_ok<>''`).Scan(&oldRows); err {
	case nil:
		if oldRows >= feedShrinkMin && len(rows)*2 < oldRows {
			return fmt.Errorf("arch feed refused: %d rows, fewer than half of the stored %d", len(rows), oldRows)
		}
	case sql.ErrNoRows:
	default:
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM arch_tracker`); err != nil {
		return err
	}
	st, err := tx.PrepareContext(ctx, `INSERT OR REPLACE INTO arch_tracker(pkg,avg,status,severity,kind,affected,fixed,issues) VALUES (?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }() // the transaction reports the outcome
	for _, r := range rows {
		if _, err := st.ExecContext(ctx, r.Pkg, r.AVG, r.Status, r.Severity, r.Kind, r.Affected, r.Fixed, strings.Join(r.Issues, ",")); err != nil {
			return err
		}
	}
	now := s.ts()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO arch_feed(id,last_try,last_ok,rows,data_date,error) VALUES (1,?,?,?,?,'')
		 ON CONFLICT(id) DO UPDATE SET last_try=excluded.last_try,last_ok=excluded.last_ok,rows=excluded.rows,data_date=excluded.data_date,error=''`,
		now, now, len(rows), dataDate); err != nil {
		return err
	}
	return tx.Commit()
}

// ArchTracker returns the stored tracker data by package name. The version identifies the
// download (the time of the last success): it changes with every successful refresh. An empty
// version means that no download ever succeeded: there is no data, which is not "no advisory".
func (s *Store) ArchTracker(ctx context.Context) (byPkg map[string][]ArchEntry, version string, err error) {
	if err := s.db.QueryRowContext(ctx, `SELECT last_ok FROM arch_feed`).Scan(&version); err != nil && err != sql.ErrNoRows {
		return nil, "", err
	}
	if version == "" {
		return nil, "", nil
	}
	rows, err := queryAll(ctx, s.db, `SELECT pkg,avg,status,severity,kind,affected,fixed,issues FROM arch_tracker ORDER BY pkg,avg`,
		func(r *sql.Rows, e *ArchEntry) error {
			var issues string
			if err := r.Scan(&e.Pkg, &e.AVG, &e.Status, &e.Severity, &e.Kind, &e.Affected, &e.Fixed, &issues); err != nil {
				return err
			}
			e.Issues = splitItems(issues)
			return nil
		})
	if err != nil {
		return nil, "", err
	}
	byPkg = make(map[string][]ArchEntry)
	for _, e := range rows {
		byPkg[e.Pkg] = append(byPkg[e.Pkg], e)
	}
	return byPkg, version, nil
}

// ClearArchTracker removes the tracker data and its state (the feed was switched off).
func (s *Store) ClearArchTracker(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM arch_tracker`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM arch_feed`); err != nil {
		return err
	}
	return tx.Commit()
}

// ArchFeedState returns the state of the download (ok = false: never tried).
func (s *Store) ArchFeedState(ctx context.Context) (st FeedState, ok bool, err error) {
	st.Feed = FeedArch
	err = s.db.QueryRowContext(ctx, `SELECT last_try,last_ok,rows,data_date,error FROM arch_feed`).
		Scan(&st.LastTry, &st.LastOK, &st.Rows, &st.DataDate, &st.Error)
	if err == sql.ErrNoRows {
		return st, false, nil
	}
	return st, err == nil, err
}

// SaveArchFailure records a failed download. The data and the time of the last success stay.
func (s *Store) SaveArchFailure(ctx context.Context, msg string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO arch_feed(id,last_try,error) VALUES (1,?,?)
		 ON CONFLICT(id) DO UPDATE SET last_try=excluded.last_try,error=excluded.error`,
		s.ts(), failureText(msg))
	return err
}
