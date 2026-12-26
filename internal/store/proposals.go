package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// OSUpdateTemplate is the Semaphore template (config name) that fixes OS
// package CVEs. Proposals always use it.
const OSUpdateTemplate = "os_update"

// Proposal states.
//
//	open            fixable CVEs found, waiting for an admin (analysis-only: the
//	                recommendation; an admin rolls it out in Semaphore)
//	approved        admin approved; the task is not (yet) started
//	started         Semaphore task running
//	awaiting_rescan task succeeded; waiting for a package list recorded after it
//	rescan_stale    awaiting_rescan, but no newer package list arrived in time
//	verified_fixed  a newer scan no longer shows the targeted CVEs (final)
//	still_vulnerable a newer scan still shows targeted CVEs (final, visible)
//	failed          task refused/failed/errored (final)
//	superseded      the findings went away before approval (final)
//	dismissed       host left the inventory (final)
//
// A successful task alone never leads to verified_fixed. In analysis-only mode
// (SetAnalysisOnly) there is no task: an open proposal reaches verified_fixed
// when a newer package list shows none of its CVEs.
const (
	StateOpen            = "open"
	StateApproved        = "approved"
	StateStarted         = "started"
	StateAwaitingRescan  = "awaiting_rescan"
	StateRescanStale     = "rescan_stale"
	StateVerifiedFixed   = "verified_fixed"
	StateStillVulnerable = "still_vulnerable"
	StateFailed          = "failed"
	StateSuperseded      = "superseded"
	StateDismissed       = "dismissed"
)

// activeStates must match the partial unique index in migration 0003.
const activeStates = `('open','approved','started','awaiting_rescan','rescan_stale')`

// ErrProposalNotOpen is returned when approving a proposal that is not open
// (already approved, superseded, ...).
var ErrProposalNotOpen = errors.New("proposal is not open")

// ProposalTarget is one CVE on one package that the proposal fixes.
type ProposalTarget struct {
	VulnID       string `json:"vuln_id"`
	Pkg          string `json:"pkg"`
	Installed    string `json:"installed"`
	FixedVersion string `json:"fixed_version"`
	Severity     string `json:"severity"`
	Title        string `json:"title"`
	URL          string `json:"url"`
	// How the CVE can be attacked and what it does (see Finding). Display only:
	// not part of the target identity, so targetHash ignores them.
	AttackVector    string `json:"attack_vector,omitempty"`
	PrivRequired    string `json:"priv_required,omitempty"`
	UserInteraction string `json:"user_interaction,omitempty"`
	Impact          string `json:"impact,omitempty"`
	RemoteUnauth    bool   `json:"remote_unauth,omitempty"`
	KEV             bool   `json:"kev,omitempty"`
	// FixInferred: FixedVersion is the version apt offers, not a scanner fix (FixInferredSecurity
	// or FixInferredUpdate, see inferfix.go). Display only, not part of the target hash.
	FixInferred int `json:"fix_inferred,omitempty"`
}

// Proposal is a fix proposal for one host.
type Proposal struct {
	ID             int64
	Host           string
	Template       string
	State          string
	Targets        []ProposalTarget
	TargetHash     string
	ApprovalID     int64
	TaskFinishedAt string
	Reason         string
	// AISummary is empty when there is none or when it was not written for the
	// current target set (ai_summary_hash != target_hash); display-only, must be
	// rendered escaped.
	AISummary string
	CreatedAt string
	UpdatedAt string
}

// ProposalEvent is one state change.
type ProposalEvent struct {
	TS, Actor, From, To, Detail string
}

// ProposalPath is the URL path of a proposal's page. Notifications link to it.
func ProposalPath(id int64) string { return "/proposals/" + strconv.FormatInt(id, 10) }

// Path is ProposalPath(p.ID).
func (p Proposal) Path() string { return ProposalPath(p.ID) }

// Approvable reports whether an admin may approve the proposal now.
func (p Proposal) Approvable() bool { return p.State == StateOpen }

// Active reports whether the proposal is still in progress.
func (p Proposal) Active() bool {
	switch p.State {
	case StateOpen, StateApproved, StateStarted, StateAwaitingRescan, StateRescanStale:
		return true
	}
	return false
}

const proposalCols = `id,host,template,state,targets,target_hash,approval_id,task_finished_at,reason,ai_summary,ai_summary_hash,created_at,updated_at`

type rowScanner interface{ Scan(...any) error }

func scanProposal(r rowScanner, p *Proposal) error {
	var targets string
	var ai, aiHash sql.NullString
	if err := r.Scan(&p.ID, &p.Host, &p.Template, &p.State, &targets, &p.TargetHash, &p.ApprovalID,
		&p.TaskFinishedAt, &p.Reason, &ai, &aiHash, &p.CreatedAt, &p.UpdatedAt); err != nil {
		return err
	}
	// A summary that does not belong to the current targets is never shown.
	p.AISummary = ""
	if ai.Valid && aiHash.Valid && aiHash.String == p.TargetHash {
		p.AISummary = ai.String
	}
	return decodeTargets(targets, p)
}

func decodeTargets(targets string, p *Proposal) error {
	return json.Unmarshal([]byte(targets), &p.Targets)
}

// upd carries optional column changes for transition; nil fields stay as they are.
type upd struct {
	approvalID *int64
	finishedAt *string
	targets    *string
	hash       *string
	// dropSummary removes the AI summary (the targets it described changed).
	dropSummary bool
}

// transition moves p to state "to" inside tx: it updates the row, appends a
// history event and an audit entry.
func (s *Store) transition(ctx context.Context, tx *sql.Tx, p *Proposal, actor, to, detail string, u upd) error {
	if len(detail) > 500 {
		detail = detail[:500]
	}
	now := s.ts()
	if _, err := tx.ExecContext(ctx,
		`UPDATE proposals SET state=?, reason=?, updated_at=?, approval_id=COALESCE(?,approval_id),
		 task_finished_at=COALESCE(?,task_finished_at), targets=COALESCE(?,targets), target_hash=COALESCE(?,target_hash),
		 ai_summary=CASE WHEN ? THEN NULL ELSE ai_summary END, ai_summary_hash=CASE WHEN ? THEN NULL ELSE ai_summary_hash END
		 WHERE id=?`, to, detail, now, u.approvalID, u.finishedAt, u.targets, u.hash, u.dropSummary, u.dropSummary, p.ID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO proposal_events(proposal_id,ts,actor,from_state,to_state,detail) VALUES (?,?,?,?,?,?)`,
		p.ID, now, actor, p.State, to, detail); err != nil {
		return err
	}
	action := "proposal_" + to
	if to == p.State {
		action = "proposal_updated"
	}
	if err := s.appendAuditTx(ctx, tx, actor, action, p.Host,
		fmt.Sprintf("proposal=%d from=%s detail=%s", p.ID, p.State, detail)); err != nil {
		return err
	}
	p.State = to
	return nil
}

func targetHash(ts []ProposalTarget) string {
	h := sha256.New()
	for _, t := range ts {
		hashf(h, "%d:%s|%d:%s|%d:%s|%d:%s\n", len(t.VulnID), t.VulnID, len(t.Pkg), t.Pkg,
			len(t.Installed), t.Installed, len(t.FixedVersion), t.FixedVersion)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// hostFindings returns the deb findings of a host. Language-package findings
// (pypi, npm) are deliberately excluded: no automatic fix path exists for
// them, so they never become proposals and never count as fixed or remaining.
func hostFindings(ctx context.Context, tx *sql.Tx, host string) (all map[[2]string]bool, fixable []ProposalTarget, err error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT vuln_id,pkg,installed,fixed_version,severity,title,url,attack_vector,priv_required,user_interaction,impact,remote_unauth,fix_inferred FROM findings WHERE host=? AND ecosystem='deb'
 AND NOT (COALESCE((SELECT virt_container FROM hosts WHERE name=findings.host),'') IN `+systemContainerSQL+` AND `+noEffectPkgSQLConst+`)
 ORDER BY vuln_id,pkg,installed`, host)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	all = map[[2]string]bool{}
	seen := map[[2]string]bool{}
	for rows.Next() {
		var t ProposalTarget
		if err := rows.Scan(&t.VulnID, &t.Pkg, &t.Installed, &t.FixedVersion, &t.Severity, &t.Title, &t.URL,
			&t.AttackVector, &t.PrivRequired, &t.UserInteraction, &t.Impact, &t.RemoteUnauth, &t.FixInferred); err != nil {
			return nil, nil, err
		}
		k := [2]string{t.VulnID, t.Pkg}
		all[k] = true
		if t.FixedVersion != "" && !seen[k] {
			seen[k] = true
			fixable = append(fixable, t)
		}
	}
	return all, fixable, rows.Err()
}

// SyncProposals reconciles the proposal of a host with its stored findings.
// The scanner calls it after every successful scan, and again when a scan was
// skipped because nothing changed (the stored findings are then still current).
// packagesAt is the Zabbix timestamp of the package list the findings are
// based on (Store.PackagesAt), "" if unknown.
//
//   - A proposal waiting for a re-scan is verified only if packagesAt is after
//     the task finished: verified_fixed if none of its CVEs remain,
//     still_vulnerable otherwise.
//   - In analysis-only mode (no approval path) an open proposal is verified_fixed
//     if none of its CVEs remain and packagesAt is after the proposal was
//     created. A package list that is not newer, or a scan that did not run
//     or failed (SyncProposals is not called then), never proves a fix; if the
//     findings vanish without a newer package list the proposal is superseded.
//   - An open proposal is updated to the current fixable findings (superseded
//     if there are none). Without an active proposal one is created for
//     fixable findings, unless the last proposal ended still_vulnerable on these same CVEs
//     ended still_vulnerable (not silently retried).
//   - Approved/started proposals are left alone.
//
// It is idempotent.
func (s *Store) SyncProposals(ctx context.Context, host, packagesAt string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	all, fixable, err := hostFindings(ctx, tx, host)
	if err != nil {
		return err
	}
	var p Proposal
	err = scanProposal(tx.QueryRowContext(ctx,
		`SELECT `+proposalCols+` FROM proposals WHERE host=? AND state IN `+activeStates, host), &p)
	active := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if active {
		switch p.State {
		case StateAwaitingRescan, StateRescanStale:
			if !newerThan(packagesAt, p.TaskFinishedAt) {
				return nil // no package list recorded after the task yet
			}
			var remaining []string
			for _, t := range p.Targets {
				if all[[2]string{t.VulnID, t.Pkg}] {
					remaining = append(remaining, t.VulnID+" ("+t.Pkg+")")
				}
			}
			if len(remaining) == 0 {
				if err := s.transition(ctx, tx, &p, "system", StateVerifiedFixed,
					"re-scan of a package list recorded after the task shows none of the targeted CVEs", upd{}); err != nil {
					return err
				}
			} else if err := s.transition(ctx, tx, &p, "system", StateStillVulnerable,
				"re-scan after the task still shows: "+strings.Join(remaining, ", "), upd{}); err != nil {
				return err
			}
			// new findings may need a new proposal: the code after the switch creates one
		case StateOpen:
			if s.analysisOnly && newerThan(packagesAt, p.CreatedAt) && !anyRemaining(p.Targets, all) {
				if err := s.transition(ctx, tx, &p, "system", StateVerifiedFixed,
					"a package list recorded after the proposal shows none of the targeted CVEs", upd{}); err != nil {
					return err
				}
				// new findings may need a new proposal: the code after the switch creates one
				break
			}
			h := targetHash(fixable)
			switch {
			case len(fixable) == 0:
				if err := s.transition(ctx, tx, &p, "system", StateSuperseded, "no fixable findings remain", upd{}); err != nil {
					return err
				}
			case h != p.TargetHash:
				b, err := json.Marshal(fixable)
				if err != nil {
					return err
				}
				if err := s.transition(ctx, tx, &p, "system", StateOpen,
					fmt.Sprintf("targets updated: %d CVE/package pairs", len(fixable)),
					upd{targets: ptr(string(b)), hash: ptr(h), dropSummary: true}); err != nil {
					return err
				}
			default:
				// Same CVE set (same hash): only the display fields (attack
				// vector, impact) may have changed. Refresh them quietly; no
				// event, the AI summary stays valid.
				cur, err1 := json.Marshal(p.Targets)
				nb, err2 := json.Marshal(fixable)
				if err1 != nil || err2 != nil {
					return errors.Join(err1, err2)
				}
				if !bytes.Equal(cur, nb) {
					if _, err := tx.ExecContext(ctx, `UPDATE proposals SET targets=? WHERE id=?`, string(nb), p.ID); err != nil {
						return err
					}
				}
			}
			return tx.Commit()
		default:
			return nil // approved/started: the approval path owns it
		}
	}
	if len(fixable) == 0 {
		return tx.Commit()
	}
	var last Proposal
	err = scanProposal(tx.QueryRowContext(ctx, `SELECT `+proposalCols+` FROM proposals WHERE host=? ORDER BY id DESC LIMIT 1`, host), &last)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil && last.State == StateStillVulnerable && subsetOf(fixable, last.Targets) {
		return tx.Commit() // the same CVEs survived a fix: an admin must look, no silent retry
	}
	b, err := json.Marshal(fixable)
	if err != nil {
		return err
	}
	zid, err := hostZabbixIDTx(ctx, tx, host) // host binding (hostbind.go)
	if err != nil {
		return err
	}
	now := s.ts()
	res, err := tx.ExecContext(ctx,
		`INSERT INTO proposals(host,template,state,targets,target_hash,created_at,updated_at,zabbix_id) VALUES (?,?,?,?,?,?,?,?)`,
		host, OSUpdateTemplate, StateOpen, string(b), targetHash(fixable), now, now, zid)
	if err != nil {
		return err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return err
	}
	detail := fmt.Sprintf("%d fixable CVE/package pairs", len(fixable))
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO proposal_events(proposal_id,ts,actor,from_state,to_state,detail) VALUES (?,?,?,?,?,?)`,
		id, now, "system", "", StateOpen, detail); err != nil {
		return err
	}
	if err := s.appendAuditTx(ctx, tx, "system", "proposal_open", host, fmt.Sprintf("proposal=%d detail=%s", id, detail)); err != nil {
		return err
	}
	return tx.Commit()
}

// anyRemaining reports whether any target is still among the host's findings.
func anyRemaining(ts []ProposalTarget, all map[[2]string]bool) bool {
	for _, t := range ts {
		if all[[2]string{t.VulnID, t.Pkg}] {
			return true
		}
	}
	return false
}

// subsetOf reports whether every CVE/package pair of a is also in b.
func subsetOf(a, b []ProposalTarget) bool {
	in := map[[2]string]bool{}
	for _, t := range b {
		in[[2]string{t.VulnID, t.Pkg}] = true
	}
	for _, t := range a {
		if !in[[2]string{t.VulnID, t.Pkg}] {
			return false
		}
	}
	return true
}

// ErrSummaryStale is returned by SetProposalAISummary when the proposal's
// targets changed after the summary was requested.
var ErrSummaryStale = errors.New("proposal targets changed since the summary was requested")

// SetProposalAISummary stores the optional AI-generated summary (display-only,
// never used for decisions) for the target set identified by targetHash (the
// TargetHash of the proposal the text was written for). If the proposal's
// targets changed in the meantime nothing is stored and ErrSummaryStale is
// returned, so a slow LLM answer can never describe an old target set. Text is
// cut to 4000 bytes; empty clears it.
func (s *Store) SetProposalAISummary(ctx context.Context, id int64, targetHash, text string) error {
	if len(text) > 4000 {
		text = strings.ToValidUTF8(text[:4000], "")
	}
	var v, h any
	if text != "" {
		v, h = text, targetHash
	}
	res, err := s.db.ExecContext(ctx, `UPDATE proposals SET ai_summary=?, ai_summary_hash=? WHERE id=? AND target_hash=?`, v, h, id, targetHash)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var one int
		if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM proposals WHERE id=?`, id).Scan(&one); err != nil {
			return err // sql.ErrNoRows: no such proposal
		}
		return ErrSummaryStale
	}
	return nil
}

// newerThan reports whether RFC3339 time a is strictly after b. An unknown or
// unparsable a is never newer; an unparsable b is treated as "never finished".
func newerThan(a, b string) bool {
	ta, err := time.Parse(time.RFC3339Nano, a)
	if err != nil {
		return false
	}
	tb, err := time.Parse(time.RFC3339Nano, b)
	if err != nil {
		return false
	}
	return ta.After(tb)
}

// FlagStaleProposals marks proposals that have been awaiting a re-scan for
// longer than maxWait since the task finished as rescan_stale (visible, and
// they still verify when a newer package list finally arrives).
func (s *Store) FlagStaleProposals(ctx context.Context, maxWait time.Duration) error {
	cutoff := s.now().Add(-maxWait)
	return s.eachProposal(ctx, StateAwaitingRescan, func(tx *sql.Tx, p *Proposal) error {
		fin, err := time.Parse(time.RFC3339Nano, p.TaskFinishedAt)
		if err != nil {
			// Best effort on purpose: one proposal with an unreadable finish time must not stop the others
			// from being flagged (this runs in one transaction over all of them); it is skipped.
			softErr("proposal-stale-time", "proposal has an unreadable task finish time; not flagged stale", err, "proposal", p.ID)
			return nil
		}
		if fin.After(cutoff) {
			return nil
		}
		return s.transition(ctx, tx, p, "system", StateRescanStale,
			fmt.Sprintf("no package list recorded after the task within %s: check the Zabbix agent and item", maxWait), upd{})
	})
}

// CloseOrphanProposals dismisses active proposals of hosts that are no longer
// in the inventory.
func (s *Store) CloseOrphanProposals(ctx context.Context) error {
	return s.eachProposal(ctx, "", func(tx *sql.Tx, p *Proposal) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosts WHERE name=?`, p.Host).Scan(&n); err != nil || n > 0 {
			return err
		}
		return s.transition(ctx, tx, p, "system", StateDismissed, "host is no longer in the inventory", upd{})
	})
}

// eachProposal runs fn in one transaction for every active proposal (or only
// those in the given state).
func (s *Store) eachProposal(ctx context.Context, state string, fn func(*sql.Tx, *Proposal) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	where := ` WHERE state IN ` + activeStates
	var args []any
	if state != "" {
		where, args = ` WHERE state=?`, []any{state}
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+proposalCols+` FROM proposals`+where+` ORDER BY id`, args...)
	if err != nil {
		return err
	}
	defer rows.Close() // every return path; the early Close frees the single pool connection
	var ps []Proposal
	for rows.Next() {
		var p Proposal
		if err := scanProposal(rows, &p); err != nil {
			_ = rows.Close()
			return err
		}
		ps = append(ps, p)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_ = rows.Close()
	for i := range ps {
		if err := fn(tx, &ps[i]); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListProposals returns the newest proposals first.
func (s *Store) ListProposals(ctx context.Context, limit int) ([]Proposal, error) {
	return s.ListProposalsScoped(ctx, AllScope, limit)
}

// ListProposalsScoped returns the newest proposals of the hosts in sc first.
func (s *Store) ListProposalsScoped(ctx context.Context, sc Scope, limit int) ([]Proposal, error) {
	return queryAll(ctx, s.db, `SELECT `+proposalCols+` FROM proposals WHERE `+hostScopeSQL("host", "?1")+` ORDER BY id DESC LIMIT ?2`,
		func(r *sql.Rows, p *Proposal) error { return scanProposal(r, p) }, sc.json(), limit)
}

// ListOpenProposalsScoped returns the open proposals of the hosts in sc (the
// newest limit of them, ordered by id ascending). The caller ranks them (see
// internal/proprank); the order here is only deterministic, not a priority.
func (s *Store) ListOpenProposalsScoped(ctx context.Context, sc Scope, limit int) ([]Proposal, error) {
	return queryAll(ctx, s.db, `SELECT `+proposalCols+` FROM (SELECT `+proposalCols+` FROM proposals WHERE state=?1 AND `+hostScopeSQL("host", "?2")+` ORDER BY id DESC LIMIT ?3) ORDER BY id`,
		func(r *sql.Rows, p *Proposal) error { return scanProposal(r, p) }, StateOpen, sc.json(), limit)
}

// ListNonOpenProposalsPageScoped returns a page of the proposals of the hosts
// in sc that are not open, newest first by id, and the number of them.
func (s *Store) ListNonOpenProposalsPageScoped(ctx context.Context, sc Scope, limit, offset int) ([]Proposal, int, error) {
	return s.proposalsPage(ctx, proposalsNotInState, StateOpen, sc, limit, offset)
}

// GetProposal returns one proposal and its state history (oldest first).
func (s *Store) GetProposal(ctx context.Context, id int64) (p Proposal, events []ProposalEvent, ok bool, err error) {
	return s.GetProposalScoped(ctx, AllScope, id)
}

// GetProposalScoped is GetProposal for a proposal whose host is in sc; ok=false
// if it does not exist or is outside the scope (not distinguishable).
func (s *Store) GetProposalScoped(ctx context.Context, sc Scope, id int64) (p Proposal, events []ProposalEvent, ok bool, err error) {
	err = scanProposal(s.db.QueryRowContext(ctx, `SELECT `+proposalCols+` FROM proposals WHERE id=?1 AND `+hostScopeSQL("host", "?2"), id, sc.json()), &p)
	if errors.Is(err, sql.ErrNoRows) {
		return p, nil, false, nil
	}
	if err != nil {
		return p, nil, false, err
	}
	events, err = queryAll(ctx, s.db,
		`SELECT ts,actor,from_state,to_state,detail FROM proposal_events WHERE proposal_id=? ORDER BY id`,
		func(r *sql.Rows, e *ProposalEvent) error { return r.Scan(&e.TS, &e.Actor, &e.From, &e.To, &e.Detail) }, id)
	return p, events, err == nil, err
}

// CreateProposalApproval is CreateApproval for a proposal: in one transaction
// the proposal must still be open, moves to "approved", and the approval is
// linked to it. A second concurrent approval gets ErrProposalNotOpen.
func (s *Store) CreateProposalApproval(ctx context.Context, actor string, proposalID int64, host, template, paramsJSON string) (int64, error) {
	return s.createApproval(ctx, AllScope, actor, host, template, paramsJSON, proposalID)
}

// CreateProposalApprovalScoped is CreateProposalApproval for a host in sc (see
// CreateApprovalScoped).
func (s *Store) CreateProposalApprovalScoped(ctx context.Context, sc Scope, actor string, proposalID int64, host, template, paramsJSON string) (int64, error) {
	return s.createApproval(ctx, sc, actor, host, template, paramsJSON, proposalID)
}

// proposalFinishTx updates the proposal linked to approval id after its status
// changed (called by FinishApproval inside its transaction).
func (s *Store) proposalFinishTx(ctx context.Context, tx *sql.Tx, actor string, approvalID int64, status, detail string) error {
	var p Proposal
	err := scanProposal(tx.QueryRowContext(ctx, `SELECT `+proposalCols+` FROM proposals WHERE approval_id=?`, approvalID), &p)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if !p.Active() {
		return nil
	}
	switch status {
	case "started":
		if p.State == StateApproved {
			return s.transition(ctx, tx, &p, actor, StateStarted, "Semaphore task started", upd{})
		}
	case "success":
		if p.State == StateApproved || p.State == StateStarted {
			return s.transition(ctx, tx, &p, actor, StateAwaitingRescan,
				"task succeeded; waiting for a package list recorded after it", upd{finishedAt: ptr(s.ts())})
		}
	case "refused":
		// Kill switch or rate limit: nothing ran, the admin may try again later.
		if p.State == StateApproved {
			return s.transition(ctx, tx, &p, actor, StateOpen, "approval refused ("+detail+"); can be approved again", upd{approvalID: ptr(int64(0))})
		}
	default: // failed, error, stopped, lost, unknown
		if p.State == StateApproved || p.State == StateStarted {
			if detail == "" {
				detail = "task " + status
			}
			return s.transition(ctx, tx, &p, actor, StateFailed, detail, upd{})
		}
	}
	return nil
}

func ptr[T any](v T) *T { return &v }
