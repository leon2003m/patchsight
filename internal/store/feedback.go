package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Verdicts of a proposal feedback.
const (
	VerdictWrongRank     = "wrong_rank"
	VerdictNotApplicable = "not_applicable"
	VerdictOK            = "ok"
)

// FeedbackVerdicts lists the accepted verdicts.
var FeedbackVerdicts = []string{VerdictWrongRank, VerdictNotApplicable, VerdictOK}

// Bounds of the feedback.
const (
	MaxFeedbackReasonRunes = 500
	MaxFeedbackActorBytes  = 256
	// MaxFeedbackPerProposal bounds the rows one proposal can collect, so a
	// misbehaving client cannot grow the database or flood the proposal page.
	MaxFeedbackPerProposal = 200
	// MaxFeedbackPerActor bounds the rows one actor can leave on one proposal,
	// so a single viewer cannot fill every slot of the proposal.
	MaxFeedbackPerActor = 20
)

// ErrProposalNotFound is returned by a feedback write for a proposal that does
// not exist or is outside the caller's scope (not distinguishable).
var ErrProposalNotFound = errors.New("proposal not found")

// Feedback is one note on a proposal. Reason and Actor are untrusted text: show
// them escaped.
type Feedback struct {
	ID         int64
	ProposalID int64
	Actor      string
	TS         string
	Verdict    string
	Reason     string
}

// checkFeedbackReason validates and normalizes the reason: valid UTF-8, one
// paragraph of at most MaxFeedbackReasonRunes characters without control or
// invisible formatting characters (no newlines, no bidi overrides).
func checkFeedbackReason(reason string) (string, error) {
	reason = strings.TrimSpace(reason)
	if !utf8.ValidString(reason) {
		return "", invalid("reason is not valid UTF-8")
	}
	if utf8.RuneCountInString(reason) > MaxFeedbackReasonRunes {
		return "", invalid(fmt.Sprintf("reason is longer than %d characters", MaxFeedbackReasonRunes))
	}
	for _, r := range reason {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == ' ' || r == ' ' {
			return "", invalid("reason must be one paragraph of plain text without control characters")
		}
	}
	return reason, nil
}

// AddFeedbackScoped stores a feedback on a proposal whose host is in sc. A
// proposal outside the scope gives ErrProposalNotFound, like a missing id. It
// writes only the feedback row and an audit entry: no ranking, proposal state
// or assessment changes.
func (s *Store) AddFeedbackScoped(ctx context.Context, sc Scope, actor string, proposalID int64, verdict, reason string) (Feedback, error) {
	var zero Feedback
	switch verdict {
	case VerdictWrongRank, VerdictNotApplicable, VerdictOK:
	default:
		return zero, invalid("verdict must be one of wrong_rank, not_applicable, ok")
	}
	reason, err := checkFeedbackReason(reason)
	if err != nil {
		return zero, err
	}
	if reason == "" && verdict != VerdictOK {
		return zero, invalid("a reason is required for wrong_rank and not_applicable")
	}
	if actor == "" || len(actor) > MaxFeedbackActorBytes || !utf8.ValidString(actor) {
		return zero, invalid("invalid actor")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer func() { _ = tx.Rollback() }()
	var host string
	err = tx.QueryRowContext(ctx, `SELECT host FROM proposals WHERE id=?1 AND `+hostScopeSQL("host", "?2"), proposalID, sc.json()).Scan(&host)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, ErrProposalNotFound
	}
	if err != nil {
		return zero, err
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM proposal_feedback WHERE proposal_id=?`, proposalID).Scan(&n); err != nil {
		return zero, err
	}
	if n >= MaxFeedbackPerProposal {
		return zero, invalid("this proposal already has the maximum number of feedback entries")
	}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM proposal_feedback WHERE proposal_id=? AND actor=?`, proposalID, actor).Scan(&n); err != nil {
		return zero, err
	}
	if n >= MaxFeedbackPerActor {
		return zero, invalid("you already left the maximum number of feedback entries on this proposal")
	}
	f := Feedback{ProposalID: proposalID, Actor: actor, TS: s.ts(), Verdict: verdict, Reason: reason}
	res, err := tx.ExecContext(ctx, `INSERT INTO proposal_feedback(proposal_id,actor,ts,verdict,reason) VALUES (?,?,?,?,?)`,
		f.ProposalID, f.Actor, f.TS, f.Verdict, f.Reason)
	if err != nil {
		return zero, err
	}
	if f.ID, err = res.LastInsertId(); err != nil {
		return zero, err
	}
	if err := s.appendAuditTx(ctx, tx, actor, "proposal_feedback", host, fmt.Sprintf("proposal=%d verdict=%s", proposalID, verdict)); err != nil {
		return zero, err
	}
	return f, tx.Commit()
}

// ListFeedbackScoped returns the feedback on the proposals in sc, newest first,
// and the total number. proposalID > 0 limits it to one proposal.
func (s *Store) ListFeedbackScoped(ctx context.Context, sc Scope, proposalID int64, limit, offset int) ([]Feedback, int, error) {
	const from = ` FROM proposal_feedback f JOIN proposals p ON p.id=f.proposal_id WHERE (?1=0 OR f.proposal_id=?1) AND `
	scope := hostScopeSQL("p.host", "?2")
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*)`+from+scope, proposalID, sc.json()).Scan(&total); err != nil {
		return nil, 0, err
	}
	fs, err := queryAll(ctx, s.db, `SELECT f.id,f.proposal_id,f.actor,f.ts,f.verdict,f.reason`+from+scope+` ORDER BY f.id DESC LIMIT ?3 OFFSET ?4`,
		func(r *sql.Rows, f *Feedback) error {
			return r.Scan(&f.ID, &f.ProposalID, &f.Actor, &f.TS, &f.Verdict, &f.Reason)
		}, proposalID, sc.json(), limit, offset)
	return fs, total, err
}

// FeedbackCounts returns the number of feedback rows per verdict (all tenants:
// numbers only, for the diagnostics snapshot).
func (s *Store) FeedbackCounts(ctx context.Context) (map[string]int, error) {
	type row struct {
		k string
		n int
	}
	rows, err := queryAll(ctx, s.db, `SELECT verdict, COUNT(*) FROM proposal_feedback GROUP BY verdict`,
		func(r *sql.Rows, v *row) error { return r.Scan(&v.k, &v.n) })
	if err != nil {
		return nil, err
	}
	out := map[string]int{}
	for _, v := range rows {
		out[v.k] = v.n
	}
	return out, nil
}

// ListProposalsPageScoped is ListProposalsScoped with paging and a state filter
// (state "" = every state): newest first by proposal id, the order of the
// /proposals page. It also returns the number of matching proposals.
func (s *Store) ListProposalsPageScoped(ctx context.Context, sc Scope, state string, limit, offset int) ([]Proposal, int, error) {
	return s.proposalsPage(ctx, proposalsInState, state, sc, limit, offset)
}

// proposalsInState and proposalsNotInState are the FROM/WHERE parts of the two paged proposal lists
// (?1 is the state argument, the scope condition follows).
const (
	proposalsInState    = ` FROM proposals WHERE (?1='' OR state=?1) AND `
	proposalsNotInState = ` FROM proposals WHERE state<>?1 AND `
)

// proposalsPage returns one page (newest first by id) of the proposals selected by from with the
// state argument arg, and the number of matching proposals.
func (s *Store) proposalsPage(ctx context.Context, from, arg string, sc Scope, limit, offset int) ([]Proposal, int, error) {
	scope := hostScopeSQL("host", "?2")
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*)`+from+scope, arg, sc.json()).Scan(&total); err != nil {
		return nil, 0, err
	}
	ps, err := queryAll(ctx, s.db, `SELECT `+proposalCols+from+scope+` ORDER BY id DESC LIMIT ?3 OFFSET ?4`,
		func(r *sql.Rows, p *Proposal) error { return scanProposal(r, p) }, arg, sc.json(), limit, offset)
	return ps, total, err
}
