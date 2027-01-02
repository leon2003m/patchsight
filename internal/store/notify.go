package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// NotifyBackoff returns the persisted retry state of target: consecutive
// failures and the earliest next attempt. A target without a row (never
// failed, or recovered) has zero failures and a zero time.
func (s *Store) NotifyBackoff(ctx context.Context, target string) (fails int, next time.Time, err error) {
	var ts string
	err = s.db.QueryRowContext(ctx, `SELECT fails,next_at FROM notify_backoff WHERE target=?`, target).Scan(&fails, &ts)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, time.Time{}, nil
	}
	if err != nil {
		return 0, time.Time{}, err
	}
	next, err = time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		// Best effort on purpose: unreadable time: retry later from now, not "never failed".
		softErr("notify-backoff", "stored notify backoff time is unreadable; backing off from now", err, "target", target)
		return fails, s.now(), nil
	}
	return fails, next, nil
}

// SetNotifyBackoff stores the retry state of a failing target.
func (s *Store) SetNotifyBackoff(ctx context.Context, target string, fails int, next time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO notify_backoff(target,fails,next_at,updated_at) VALUES (?1,?2,?3,?4)
		 ON CONFLICT(target) DO UPDATE SET fails=excluded.fails, next_at=excluded.next_at, updated_at=excluded.updated_at`,
		target, fails, next.UTC().Format(time.RFC3339Nano), s.ts())
	return err
}

// ClearNotifyBackoff forgets the retry state of target (it delivered again).
func (s *Store) ClearNotifyBackoff(ctx context.Context, target string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM notify_backoff WHERE target=?`, target)
	return err
}

// ProposalNotifyEvent is a proposal state change together with the proposal
// as it is now.
type ProposalNotifyEvent struct {
	EventID  int64
	TS       string
	From, To string
	Detail   string
	Proposal Proposal
}

// NotifyCursor returns the last proposal event id handed to target. A target seen for the first
// time starts at the current maximum, so existing history is not announced.
func (s *Store) NotifyCursor(ctx context.Context, target string) (int64, error) {
	return s.eventCursor(ctx, notifyCursorSQL, target)
}

// AdvanceNotifyCursor moves the cursor of target forward to eventID. It never
// moves backwards.
func (s *Store) AdvanceNotifyCursor(ctx context.Context, target string, eventID int64) error {
	return s.advanceCursor(ctx, notifyCursorSQL, target, eventID)
}

// cursorSQL is the fixed statements of one event cursor table (notify, assessment, asset).
type cursorSQL struct{ get, max, insert, advance string }

var notifyCursorSQL = cursorSQL{
	get:     `SELECT event_id FROM notify_cursor WHERE target=?`,
	max:     `SELECT COALESCE(MAX(id),0) FROM proposal_events`,
	insert:  `INSERT INTO notify_cursor(target,event_id,updated_at) VALUES (?,?,?)`,
	advance: `INSERT INTO notify_cursor(target,event_id,updated_at) VALUES (?1,?2,?3) ON CONFLICT(target) DO UPDATE SET event_id=excluded.event_id, updated_at=excluded.updated_at WHERE excluded.event_id > notify_cursor.event_id`,
}

// eventCursor returns the cursor of target; a target seen for the first time starts at the current
// maximum event id, so existing history is not announced.
func (s *Store) eventCursor(ctx context.Context, q cursorSQL, target string) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var id int64
	err = tx.QueryRowContext(ctx, q.get, target).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		if err = tx.QueryRowContext(ctx, q.max).Scan(&id); err != nil {
			return 0, err
		}
		_, err = tx.ExecContext(ctx, q.insert, target, id, s.ts())
	}
	if err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// advanceCursor moves the cursor of target forward; never backwards.
func (s *Store) advanceCursor(ctx context.Context, q cursorSQL, target string, eventID int64) error {
	_, err := s.db.ExecContext(ctx, q.advance, target, eventID, s.ts())
	return err
}

// ProposalEventsAfter returns up to limit state changes with id > after,
// oldest first.
func (s *Store) ProposalEventsAfter(ctx context.Context, after int64, limit int) ([]ProposalNotifyEvent, error) {
	type row struct {
		ProposalNotifyEvent
		pid int64
	}
	rows, err := queryAll(ctx, s.db,
		`SELECT id,proposal_id,ts,from_state,to_state,detail FROM proposal_events WHERE id>? ORDER BY id LIMIT ?`,
		func(r *sql.Rows, e *row) error {
			return r.Scan(&e.EventID, &e.pid, &e.TS, &e.From, &e.To, &e.Detail)
		}, after, limit)
	if err != nil {
		return nil, err
	}
	out := make([]ProposalNotifyEvent, 0, len(rows))
	for _, r := range rows {
		err := scanProposal(s.db.QueryRowContext(ctx, `SELECT `+proposalCols+` FROM proposals WHERE id=?`, r.pid), &r.Proposal)
		if errors.Is(err, sql.ErrNoRows) {
			continue // proposal deleted; nothing to link to
		}
		if err != nil {
			return nil, err
		}
		out = append(out, r.ProposalNotifyEvent)
	}
	return out, nil
}

// OpenProposalsWithoutSummary returns open proposals that have no summary for
// their current targets (none yet, or one written for older targets), oldest
// first.
func (s *Store) OpenProposalsWithoutSummary(ctx context.Context, limit int) ([]Proposal, error) {
	return queryAll(ctx, s.db,
		`SELECT `+proposalCols+` FROM proposals WHERE state=? AND (ai_summary IS NULL OR ai_summary_hash IS NOT target_hash) ORDER BY id LIMIT ?`,
		func(r *sql.Rows, p *Proposal) error { return scanProposal(r, p) }, StateOpen, limit)
}

// ProposalKey names one proposal with one target set.
type ProposalKey struct {
	ID         int64
	TargetHash string
}

// OpenProposalsWithoutSummarySkip is OpenProposalsWithoutSummary without the
// rows named in skip, so rows the caller must not retry yet do not fill the
// limit window.
func (s *Store) OpenProposalsWithoutSummarySkip(ctx context.Context, limit int, skip []ProposalKey) ([]Proposal, error) {
	q := `SELECT ` + proposalCols + ` FROM proposals WHERE state=? AND (ai_summary IS NULL OR ai_summary_hash IS NOT target_hash)`
	args := []any{StateOpen}
	for _, k := range skip {
		q += ` AND NOT (id=? AND target_hash=?)`
		args = append(args, k.ID, k.TargetHash)
	}
	return queryAll(ctx, s.db, q+` ORDER BY id LIMIT ?`,
		func(r *sql.Rows, p *Proposal) error { return scanProposal(r, p) }, append(args, limit)...)
}
