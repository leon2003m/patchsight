package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
)

// RuleDay is a day on which the counting rule of the stored daily numbers changed.
type RuleDay struct {
	Day  int64 // unix day, UTC
	Rule string
	Note string
}

// HistoryRuleDays lists the counting rule changes, oldest first. The charts
// of the history mark them.
func (s *Store) HistoryRuleDays(ctx context.Context) ([]RuleDay, error) {
	return queryAll(ctx, s.q(), `SELECT day, rule, note FROM history_rule_days ORDER BY day, rule`,
		func(r *sql.Rows, d *RuleDay) error { return r.Scan(&d.Day, &d.Rule, &d.Note) })
}

// ensureSystemContainerProposals applies the rule "kernel packages of a system
// container have no effect" to the open proposals that were written before the
// rule. A proposal with no other target is superseded; a mixed one loses the
// kernel targets. Both go through the state machine with an event that says why.
// Approved and started proposals are left alone (the approval path owns them).
// It runs once (summary_state proposals_syscont) and is idempotent.
func (s *Store) ensureSystemContainerProposals(ctx context.Context) error {
	var v string
	if err := s.db.QueryRowContext(ctx, `SELECT v FROM summary_state WHERE k='proposals_syscont'`).Scan(&v); err != nil {
		if err == sql.ErrNoRows {
			return nil
		}
		return err
	}
	if v == "ok" {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	ps, err := queryAllTx(ctx, tx, `SELECT `+proposalCols+` FROM proposals WHERE state=? AND host IN
		(SELECT name FROM hosts WHERE virt_container IN `+systemContainerSQL+`) ORDER BY id`,
		func(r *sql.Rows, p *Proposal) error { return scanProposal(r, p) }, StateOpen)
	if err != nil {
		return err
	}
	for i := range ps {
		p := ps[i]
		_, fixable, err := hostFindings(ctx, tx, p.Host)
		if err != nil {
			return err
		}
		if len(fixable) == 0 {
			if err := s.transition(ctx, tx, &p, "system", StateSuperseded,
				"kernel packages of a system container have no effect: patch the host kernel", upd{}); err != nil {
				return err
			}
			continue
		}
		if h := targetHash(fixable); h != p.TargetHash {
			b, err := json.Marshal(fixable)
			if err != nil {
				return err
			}
			if err := s.transition(ctx, tx, &p, "system", StateOpen,
				fmt.Sprintf("kernel packages of a system container removed from the targets: %d CVE/package pairs left", len(fixable)),
				upd{targets: ptr(string(b)), hash: ptr(h), dropSummary: true}); err != nil {
				return err
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE summary_state SET v='ok' WHERE k='proposals_syscont'`); err != nil {
		return err
	}
	return tx.Commit()
}
