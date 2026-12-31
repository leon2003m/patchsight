package store

// Step H10 of the patch history (docs/HISTORY-DESIGN.md section 3): backfill what
// PatchSight already knew about past fixes, from before history was enabled.
//
//   - Every proposal in state verified_fixed gives one closed finding life per
//     target (host, CVE, package), a package change installed -> fixed version,
//     both flagged backfilled. The window is the approval (or, without one, the
//     proposal) to the re-scan that verified the fix. The times are approximate:
//     the real fix lies somewhere in that window, and the life opened "at the
//     latest" when the proposal was made.
//   - Every approval gives a host_events row of kind rollout, with the exact times
//     of the approval and of the last task_* audit row.
//
// Rules: idempotent (a second run writes nothing), real history wins (a target is
// skipped when a real life of the same key overlaps its window, when any life of
// the key is open, or when the finding is still in finding_groups), and it never
// closes anything real data shows open. Skipping is the safe direction.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// History state keys and limits of the past-fix backfill.
const (
	histKeyPastFixes   = "past_fixes_backfill"   // "done" once the fix part ran
	histKeyRolloutsPos = "rollouts_backfill_pos" // highest approval id looked at
	histKeyLivesDone   = "lives_backfill"        // the open-life backfill (history_life.go)

	histBackfillPropMax = 200 // proposals per transaction
	histBackfillApprMax = 500 // approvals per transaction

	histPastEcosystem   = "deb" // proposals only ever fix deb packages
	histPastDefaultTier = 1     // unknown tier: the middle one
)

// HistoryBackfillStats counts what one pass wrote.
type HistoryBackfillStats struct {
	// Lives, PkgChanges: closed lives and package changes inserted from proposals.
	Lives, PkgChanges int
	// Skipped: proposal targets left alone (real data wins, still open, already
	// done, unknown host or unreadable time).
	Skipped int
	// Rollouts: host_events rows of kind rollout inserted.
	Rollouts int
}

// Total is the number of rows written.
func (b HistoryBackfillStats) Total() int { return b.Lives + b.PkgChanges + b.Rollouts }

// HistoryBackfillPast runs the whole past backfill once, ignoring the start-up
// marks: it is idempotent through the rows themselves, so a second call returns a
// zero Total. It does nothing while history is disabled.
func (s *Store) HistoryBackfillPast(ctx context.Context) (HistoryBackfillStats, error) {
	var st HistoryBackfillStats
	if !s.hist.Enabled {
		return st, nil
	}
	if err := s.histBackfillFixes(ctx, &st); err != nil {
		return st, err
	}
	_, err := s.histBackfillRollouts(ctx, 0, &st)
	return st, err
}

// HistoryBackfillPastFixes is the start-up entry (see cmd/patchsight/history.go).
// It waits for the open-life backfill (a real open life must be there before a
// fix is judged against it), runs the fix part once behind the history_state mark
// past_fixes_backfill, and the rollout part incrementally on every start, so
// approvals made after history was switched on get their rollout row too.
func (s *Store) HistoryBackfillPastFixes(ctx context.Context) error {
	if !s.hist.Enabled {
		return nil
	}
	var v string
	if err := s.db.QueryRowContext(ctx, `SELECT v FROM history_state WHERE k=?`, histKeyLivesDone).Scan(&v); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if v != "done" {
		return nil // retried on the next start
	}
	var st HistoryBackfillStats
	var mark string
	if err := s.db.QueryRowContext(ctx, `SELECT v FROM history_state WHERE k=?`, histKeyPastFixes).Scan(&mark); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if mark != "done" {
		if err := s.histBackfillFixes(ctx, &st); err != nil {
			return err
		}
		if err := histSetState(ctx, s.db, histKeyPastFixes, "done"); err != nil {
			return err
		}
	}
	pos, err := histStateInt64(ctx, s.db, histKeyRolloutsPos)
	if err != nil {
		return err
	}
	top, err := s.histBackfillRollouts(ctx, pos, &st)
	if err != nil {
		return err
	}
	if top > pos {
		return histSetState(ctx, s.db, histKeyRolloutsPos, strconv.FormatInt(top, 10))
	}
	return nil
}

type histExec interface {
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
}

func histSetState(ctx context.Context, db histExec, k, v string) error {
	_, err := db.ExecContext(ctx, `INSERT INTO history_state(k,v) VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, k, v)
	return err
}

func histStateInt64(ctx context.Context, db *sql.DB, k string) (int64, error) {
	var v string
	if err := db.QueryRowContext(ctx, `SELECT v FROM history_state WHERE k=?`, k).Scan(&v); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		return 0, err
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		// Best effort on purpose: an unreadable progress marker restarts that step from zero, which is safe
		// (the backfill is idempotent) and better than a backfill that can never start.
		softErr("hist-state-int", "history state value is not a number; treated as 0", err, "key", k)
		return 0, nil
	}
	return n, nil
}

type pastProposal struct {
	id         int64
	host       string
	targets    string
	approvalID int64
	created    string
	approved   string // approvals.created_at, '' without an approval
	taskDone   string
	verifiedAt string
}

func (s *Store) histBackfillFixes(ctx context.Context, st *HistoryBackfillStats) error {
	var after int64
	for {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		props, err := queryAllTx(ctx, tx, `SELECT p.id, p.host, p.targets, p.approval_id, p.created_at, COALESCE(a.created_at,''), p.task_finished_at,
 COALESCE((SELECT MAX(e.ts) FROM proposal_events e WHERE e.proposal_id=p.id AND e.to_state='verified_fixed'), p.updated_at)
 FROM proposals p LEFT JOIN approvals a ON a.id=p.approval_id AND p.approval_id>0
 WHERE p.state='verified_fixed' AND p.id>? ORDER BY p.id LIMIT ?`,
			func(r *sql.Rows, p *pastProposal) error {
				return r.Scan(&p.id, &p.host, &p.targets, &p.approvalID, &p.created, &p.approved, &p.taskDone, &p.verifiedAt)
			}, after, histBackfillPropMax)
		if err != nil {
			_ = tx.Rollback()
			return err
		}
		for i := range props {
			if err := histBackfillProposal(ctx, tx, &props[i], st); err != nil {
				_ = tx.Rollback()
				return err
			}
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		if len(props) < histBackfillPropMax {
			return nil
		}
		after = props[len(props)-1].id
	}
}

func parseHistTime(s string) (int64, bool) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return 0, false
	}
	return t.Unix(), true
}

func histBackfillProposal(ctx context.Context, tx *sql.Tx, p *pastProposal, st *HistoryBackfillStats) error {
	var targets []ProposalTarget
	if err := json.Unmarshal([]byte(p.targets), &targets); err != nil || len(targets) == 0 {
		// One corrupt or empty historic proposal must not abort the whole backfill; it is counted in
		// st.Skipped, which the caller reports.
		st.Skipped++
		return nil //nolint:nilerr // deliberate: skip and count, see above
	}
	var hostID int64
	switch err := tx.QueryRowContext(ctx, `SELECT id FROM hist_hosts WHERE name=?`, p.host).Scan(&hostID); {
	case err == nil:
	case errors.Is(err, sql.ErrNoRows):
		st.Skipped += len(targets)
		return nil
	default:
		return err
	}
	opened, ok1 := parseHistTime(p.created)
	to, ok2 := parseHistTime(p.verifiedAt)
	if !ok1 || !ok2 {
		st.Skipped += len(targets)
		return nil
	}
	from := opened
	if t, ok := parseHistTime(p.approved); ok && p.approvalID > 0 {
		from = t
	}
	if from > to { // clock oddity: keep the window well formed
		from = to
	}
	opened = min(opened, from)
	var fixedTo sql.NullInt64
	if t, ok := parseHistTime(p.taskDone); ok && t >= from && t <= to {
		fixedTo = sql.NullInt64{Int64: t, Valid: true}
	}
	for _, t := range targets {
		if t.VulnID == "" || t.Pkg == "" || t.FixedVersion == "" {
			st.Skipped++
			continue
		}
		if err := histBackfillTarget(ctx, tx, p, hostID, t, opened, from, to, fixedTo, st); err != nil {
			return err
		}
	}
	return nil
}

func histBackfillTarget(ctx context.Context, tx *sql.Tx, p *pastProposal, hostID int64, t ProposalTarget, opened, from, to int64, fixedTo sql.NullInt64, st *HistoryBackfillStats) error {
	// The grain of a life is the source package; use what the history or the
	// inventory knows, the binary name otherwise.
	var gs string
	if err := tx.QueryRowContext(ctx, `SELECT gs FROM finding_life WHERE host_id=? AND ecosystem=? AND vuln_id=? AND pkg=? LIMIT 1`,
		hostID, histPastEcosystem, t.VulnID, t.Pkg).Scan(&gs); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("history backfill: look up grain of %s/%s: %w", t.VulnID, t.Pkg, err)
	}
	if gs == "" {
		if err := tx.QueryRowContext(ctx, `SELECT source_name FROM packages WHERE host=? AND name=? LIMIT 1`, p.host, t.Pkg).Scan(&gs); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("history backfill: look up source package of %s: %w", t.Pkg, err)
		}
	}
	if gs == "" {
		gs = t.Pkg
	}
	var n int
	// Already backfilled: same key, same close.
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM finding_life WHERE host_id=?1 AND ecosystem=?2 AND vuln_id=?3 AND gs=?4
 AND flags&1<>0 AND closed_at=?5`, hostID, histPastEcosystem, t.VulnID, gs, to).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		st.Skipped++
		return nil
	}
	// An open life of the key (real, or the open-life backfill), or a real life
	// overlapping the window: real data wins, nothing is closed that real data
	// shows open.
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM finding_life WHERE host_id=?1 AND ecosystem=?2 AND vuln_id=?3 AND gs=?4
 AND (closed_at IS NULL OR (flags&1=0 AND opened_at<=?6 AND closed_at>=?5))`,
		hostID, histPastEcosystem, t.VulnID, gs, from, to).Scan(&n); err != nil {
		return err
	}
	if n == 0 { // the scanner shows it right now: not fixed, whatever the proposal says
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM finding_groups WHERE host=?1 AND ecosystem=?2 AND vuln_id=?3 AND gs=?4`,
			p.host, histPastEcosystem, t.VulnID, gs).Scan(&n); err != nil {
			return err
		}
	}
	if n > 0 {
		st.Skipped++
		return nil
	}
	chg, err := histBackfillChange(ctx, tx, p, hostID, t, gs, from, to, st)
	if err != nil {
		return err
	}
	sev := 4
	switch strings.ToUpper(t.Severity) {
	case "CRITICAL":
		sev = 0
	case "HIGH":
		sev = 1
	case "MEDIUM":
		sev = 2
	case "LOW":
		sev = 3
	}
	err = histEpisodeDelta(ctx, tx, hostID, []string{t.VulnID}, func() error {
		_, err := tx.ExecContext(ctx, `INSERT INTO finding_life(host_id, ecosystem, vuln_id, gs, pkg, installed, sevrank, tier_rank, tier_at,
 fixed_version, fix_at, opened_at, opened_after, present_since, closed_at, closed_after, reason, pkg_change_id, approval_id, fixed_to, flags)
 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,0,0,?,?,?,?,?,?,?)`,
			hostID, histPastEcosystem, t.VulnID, gs, t.Pkg, t.Installed, sev, histPastDefaultTier, opened,
			t.FixedVersion, opened, opened, to, from, lifeFixed, chg, p.approvalID, fixedTo, lifeFlagBackfilled)
		return err
	})
	if err != nil {
		return err
	}
	st.Lives++
	// fixed_count counts CVEs: only the first life of a CVE under this change adds one
	var same int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM finding_life WHERE pkg_change_id=? AND reason=1 AND vuln_id=?`, chg, t.VulnID).Scan(&same); err != nil {
		return err
	}
	if same == 1 {
		_, err = tx.ExecContext(ctx, `UPDATE pkg_changes SET fixed_count=fixed_count+1 WHERE id=?`, chg)
	}
	return err
}

// histBackfillChange returns the package change that closed the life: a real one
// of the host (same package and fixed version, seen inside the window) wins and
// only gets its fixed_count raised; else a backfilled one is reused or inserted.
func histBackfillChange(ctx context.Context, tx *sql.Tx, p *pastProposal, hostID int64, t ProposalTarget, gs string, from, to int64, st *HistoryBackfillStats) (int64, error) {
	var id int64
	err := tx.QueryRowContext(ctx, `SELECT id FROM pkg_changes WHERE host_id=? AND name=? AND new_version=? AND backfilled=0
 AND observed_at>=? AND observed_at<=? ORDER BY id LIMIT 1`, hostID, t.Pkg, t.FixedVersion, from, to).Scan(&id)
	if err == nil {
		return id, nil // fixed_count is raised by histBackfillTarget once the life is in
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	err = tx.QueryRowContext(ctx, `SELECT id FROM pkg_changes WHERE host_id=? AND name=? AND new_version=? AND backfilled=1 AND observed_at=? AND approval_id=? LIMIT 1`,
		hostID, t.Pkg, t.FixedVersion, to, p.approvalID).Scan(&id)
	if err == nil {
		return id, nil // fixed_count is raised by histBackfillTarget once the life is in
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	link := 0
	if p.approvalID > 0 {
		link = 2 // a run of an approval whose proposal targeted this package
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO pkg_changes(host_id, kind, name, arch, source_name, old_version, new_version, observed_at, window_from, window_to,
 approval_id, link, fixed_count, backfilled) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,0,1)`,
		hostID, histPastEcosystem, t.Pkg, "", gs, t.Installed, t.FixedVersion, to, from, to, p.approvalID, link)
	if err != nil {
		return 0, err
	}
	st.PkgChanges++
	if id, err = res.LastInsertId(); err != nil {
		return 0, err
	}
	return id, bumpActivity(ctx, tx, histDay(to), hostID, "pkg_changed", 1)
}

// histLastTaskAudit maps an approval id to the time of its last task_* audit row.
func (s *Store) histLastTaskAudit(ctx context.Context) (map[int64]int64, error) {
	last := map[int64]int64{}
	rows, err := s.db.QueryContext(ctx, `SELECT ts, params FROM audit_log WHERE action LIKE 'task\_%' ESCAPE '\' AND action<>?`, ActionTaskStartAttempt)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var ts, params string
		if err := rows.Scan(&ts, &params); err != nil {
			return nil, err
		}
		rest, ok := strings.CutPrefix(params, "approval=")
		if !ok {
			continue
		}
		idStr, _, _ := strings.Cut(rest, " ")
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			continue
		}
		if t, ok := parseHistTime(ts); ok && t > last[id] {
			last[id] = t
		}
	}
	return last, rows.Err()
}

// histBackfillRollouts writes a host_events row of kind rollout for every
// approval with id > after whose host is in hist_hosts and that has none yet. at
// is the approval, until_at the last task_* audit row of it. It returns the highest
// approval id looked at.
func (s *Store) histBackfillRollouts(ctx context.Context, after int64, st *HistoryBackfillStats) (int64, error) {
	// task_* audit rows carry "approval=<id> task=<n> detail=..."; one pass.
	last, err := s.histLastTaskAudit(ctx)
	if err != nil {
		return after, err
	}
	type appr struct {
		id                     int64
		host, template, status string
		created                string
	}
	top := after
	for {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return top, err
		}
		as, err := queryAllTx(ctx, tx, `SELECT a.id, a.host, a.template, a.status, a.created_at FROM approvals a WHERE a.id>? ORDER BY a.id LIMIT ?`,
			func(r *sql.Rows, a *appr) error { return r.Scan(&a.id, &a.host, &a.template, &a.status, &a.created) }, top, histBackfillApprMax)
		if err != nil {
			_ = tx.Rollback()
			return top, err
		}
		for _, a := range as {
			top = a.id
			at, ok := parseHistTime(a.created)
			if !ok {
				continue
			}
			var hostID int64
			switch err := tx.QueryRowContext(ctx, `SELECT id FROM hist_hosts WHERE name=?`, a.host).Scan(&hostID); err {
			case nil:
			case sql.ErrNoRows:
				continue
			default:
				_ = tx.Rollback()
				return top, err
			}
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM host_events WHERE host_id=? AND kind='rollout' AND approval_id=?`, hostID, a.id).Scan(&n); err != nil {
				_ = tx.Rollback()
				return top, err
			}
			if n > 0 {
				continue
			}
			until := sql.NullInt64{}
			if u := last[a.id]; u >= at {
				until = sql.NullInt64{Int64: u, Valid: true}
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO host_events(host_id, at, until_at, kind, a, b, approval_id) VALUES (?,?,?,'rollout',?,?,?)`,
				hostID, at, until, a.template, a.status, a.id); err != nil {
				_ = tx.Rollback()
				return top, err
			}
			st.Rollouts++
		}
		if err := tx.Commit(); err != nil {
			return top, err
		}
		if len(as) < histBackfillApprMax {
			return top, nil
		}
	}
}
