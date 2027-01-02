package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// RecoverInterruptedApprovals finishes approvals (and their proposals) that
// can no longer finish on their own, so a proposal never stays "approved" or
// "started" forever and never looks successful. It starts nothing: it only
// writes final states.
//
//   - An approval still "approved" and older than grace was interrupted between
//     the approval and the outcome of the task start (process crash, failed
//     write). Whether Semaphore got the task is unknown. It becomes
//     "interrupted", its proposal "failed" with the reason, and the host is free
//     for a new proposal. The reason tells an admin to check Semaphore.
//   - With pollerRuns false nothing watches "started" tasks (semaphore.enabled
//     is off, for example after being turned off): such an approval becomes
//     "unknown" and its proposal "failed".
//   - A proposal that is approved/started but whose approval is missing or
//     already final is failed as well.
//
// Call it at startup with grace 0 (nothing of this process is in flight yet)
// and periodically with a grace longer than a task start. It returns how many
// approvals and proposals it finished.
func (s *Store) RecoverInterruptedApprovals(ctx context.Context, grace time.Duration, pollerRuns bool) (int, error) {
	cutoff := s.now().Add(-grace).UTC().Format(time.RFC3339Nano)
	type item struct {
		id     int64
		status string
		task   int
	}
	// the rows are read and closed before any approval is finished below (one connection at a time)
	todo, err := func() ([]item, error) {
		rows, err := s.db.QueryContext(ctx,
			`SELECT id,status,task_id FROM approvals WHERE (status='approved' AND created_at<=?) OR (status='started' AND ?=0) ORDER BY id`,
			cutoff, boolInt(pollerRuns))
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var todo []item
		for rows.Next() {
			var it item
			if err := rows.Scan(&it.id, &it.status, &it.task); err != nil {
				return nil, err
			}
			todo = append(todo, it)
		}
		return todo, rows.Err()
	}()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, it := range todo {
		final, detail := "interrupted", "approval interrupted before the task start was recorded (restart or failed write): check Semaphore whether a task ran; nothing was verified"
		if it.status == "started" {
			final, detail = "unknown", "task is not watched any more (semaphore.enabled is off): check Semaphore by hand; nothing was verified"
		}
		if err := s.FinishApproval(ctx, "system", it.id, final, it.task, detail); err != nil {
			return n, fmt.Errorf("recover approval %d: %w", it.id, err)
		}
		n++
	}

	// Proposals whose approval cannot move them any more.
	err = s.eachProposal(ctx, "", func(tx *sql.Tx, p *Proposal) error {
		if p.State != StateApproved && p.State != StateStarted {
			return nil
		}
		var status string
		err := tx.QueryRowContext(ctx, `SELECT status FROM approvals WHERE id=?`, p.ApprovalID).Scan(&status)
		if err == nil && (status == "approved" || status == "started") {
			return nil // still owned by the approval path
		}
		if err != nil && err != sql.ErrNoRows {
			return err
		}
		n++
		return s.transition(ctx, tx, p, "system", StateFailed,
			"approval is missing or already final but the proposal never finished: check Semaphore; nothing was verified", upd{})
	})
	return n, err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
