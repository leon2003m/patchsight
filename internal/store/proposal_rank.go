package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Stored proposal ranking (migration 0047). internal/proprank computes the keys
// (the store cannot import it) and saves them here; the list reads them with SQL.

// ProposalRank is the stored ranking of one open proposal: the ordering keys
// plus what the list shows.
type ProposalRank struct {
	ProposalID                                                              int64
	Bucket, KEVTargets, TierRank, Exposure, TierTargets, RemoteUnauth, EPSS int
	Sev, Disruption, CVECount                                               int
	KEV, FixClear                                                           bool
	KeysJSON, Fix, Tier                                                     string
}

// RankInput is an open proposal without a stored rank, with the revision the rank
// must be saved against.
type RankInput struct {
	Proposal
	Rev int64
}

// RankState is the state row of the stored ranks.
type RankState struct {
	FP       string
	RankedAt time.Time
	Epoch    int64
}

// RankedProposal is one line of the ranked list: the proposal without its
// targets (only their number), its stored rank (nil for a proposal that is not
// open) and its position among the open proposals of the caller's scope.
type RankedProposal struct {
	Proposal
	TargetCount int
	Rank        *ProposalRank
	Position    int // 1-based among the open proposals in scope; 0 = not ranked
	OpenTotal   int // open proposals in scope
}

// RankQuery selects a window of the proposal list.
type RankQuery struct {
	// IncludeAll lists every proposal (open ones ranked first in the default
	// sort); false lists open ones only.
	IncludeAll bool
	// Sort is one of the RankSort* columns; "" = the ranking order (open ones
	// best first, then the others newest first).
	Sort          string
	Desc          bool
	Limit, Offset int
}

// Sort columns of RankQuery.
const (
	RankSortRank    = "rank"
	RankSortState   = "state"
	RankSortHost    = "host"
	RankSortID      = "id"
	RankSortUpdated = "updated"
	RankSortFix     = "fix"
	RankSortCVEs    = "cves"
	RankSortTier    = "tier"
	// RankSortTemplate sorts by the Semaphore template.
	RankSortTemplate = "template"
)

// rankOrder is the ranking order of two open proposals (proprank.compare) as
// ORDER BY terms over the aliases r (proposal_rank) and p (proposals).
const rankOrder = `r.bucket, r.kev DESC, r.kev_targets DESC, r.tier_rank, r.exposure, r.tier_targets DESC, r.remote_unauth DESC,
 r.epss DESC, r.sev DESC, r.fix_clear DESC, r.disruption, r.cve_count DESC, p.created_at, p.id`

const rankCols = `r.proposal_id,r.bucket,r.kev,r.kev_targets,r.tier_rank,r.exposure,r.tier_targets,r.remote_unauth,r.epss,r.sev,r.fix_clear,r.disruption,r.cve_count,r.keys_json,r.fix,r.tier`

const rankedSelect = `SELECT p.id,p.host,p.template,p.state,p.target_hash,p.approval_id,p.task_finished_at,p.reason,p.created_at,p.updated_at,p.target_count,
 ord.pos, ord.total, ` + rankCols + `
 FROM proposal_list p
 LEFT JOIN proposal_rank r ON r.proposal_id=p.id AND p.state='open'`

// RankState returns the state row (one small read).
func (s *Store) RankState(ctx context.Context) (RankState, error) {
	var st RankState
	var at string
	err := s.db.QueryRowContext(ctx, `SELECT fp,ranked_at,epoch FROM proposal_rank_state WHERE id=1`).Scan(&st.FP, &at, &st.Epoch)
	if err != nil {
		return st, err
	}
	st.RankedAt, _ = time.Parse(time.RFC3339Nano, at)
	return st, nil
}

// OpenProposalHosts returns the distinct hosts of the open proposals (the
// exposure lookup of the ranking fingerprint).
func (s *Store) OpenProposalHosts(ctx context.Context) ([]string, error) {
	return queryAll(ctx, s.db, `SELECT DISTINCT host FROM proposal_list WHERE state=? ORDER BY host`,
		func(r *sql.Rows, h *string) error { return r.Scan(h) }, StateOpen)
}

// ProposalsToRank returns up to limit open proposals with id > afterID, in id
// order. With all false only those without a stored rank.
func (s *Store) ProposalsToRank(ctx context.Context, all bool, afterID int64, limit int) ([]RankInput, error) {
	sub := `SELECT l.id FROM proposal_list l WHERE l.state=?1 AND l.id>?2`
	if !all {
		sub += ` AND NOT EXISTS (SELECT 1 FROM proposal_rank r WHERE r.proposal_id=l.id)`
	}
	q := `SELECT ` + proposalCols + `,(SELECT rank_rev FROM proposal_list WHERE id=proposals.id) FROM proposals WHERE id IN (` + sub + ` ORDER BY l.id LIMIT ?3)`
	return queryAll(ctx, s.db, q+` ORDER BY id`, func(r *sql.Rows, in *RankInput) error {
		var targets string
		var ai, aiHash sql.NullString
		p := &in.Proposal
		if err := r.Scan(&p.ID, &p.Host, &p.Template, &p.State, &targets, &p.TargetHash, &p.ApprovalID,
			&p.TaskFinishedAt, &p.Reason, &ai, &aiHash, &p.CreatedAt, &p.UpdatedAt, &in.Rev); err != nil {
			return err
		}
		return decodeTargets(targets, p)
	}, StateOpen, afterID, limit)
}

// SaveProposalRanks stores ranks computed from the given revisions. A rank whose
// proposal changed (revision) or is no longer open since it was loaded is not
// stored; it stays dirty. revs[i] belongs to rs[i].
func (s *Store) SaveProposalRanks(ctx context.Context, rs []ProposalRank, revs []int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for i, r := range rs {
		_, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO proposal_rank(proposal_id,bucket,kev,kev_targets,tier_rank,exposure,tier_targets,remote_unauth,epss,sev,fix_clear,disruption,cve_count,keys_json,fix,tier)
 SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,? WHERE EXISTS (SELECT 1 FROM proposal_list WHERE id=? AND state=? AND rank_rev=?)`,
			r.ProposalID, r.Bucket, b2i(r.KEV), r.KEVTargets, r.TierRank, r.Exposure, r.TierTargets, r.RemoteUnauth, r.EPSS, r.Sev,
			b2i(r.FixClear), r.Disruption, r.CVECount, r.KeysJSON, r.Fix, r.Tier, r.ProposalID, StateOpen, revs[i])
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

// FinishRanking records that every open proposal was ranked from the inputs with
// this fingerprint (which includes the epoch), and drops ranks of proposals that
// are not open.
func (s *Store) FinishRanking(ctx context.Context, fp string, at time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM proposal_rank WHERE proposal_id NOT IN (SELECT id FROM proposal_list WHERE state=?)`, StateOpen); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE proposal_rank_state SET fp=?, ranked_at=? WHERE id=1`,
		fp, at.UTC().Format(time.RFC3339Nano)); err != nil {
		return err
	}
	return tx.Commit()
}

// rankPosition is the subquery numbering the open proposals of the scope (the
// condition scope) in ranking order.
func rankPosition(scope string) string {
	return `SELECT p.id AS id, ROW_NUMBER() OVER (ORDER BY ` + rankOrder + `) AS pos, COUNT(*) OVER () AS total
 FROM proposal_list p JOIN proposal_rank r ON r.proposal_id=p.id WHERE p.state='open' AND ` + scope
}

// sortOrder is the ORDER BY of a RankQuery over p, r and ord.
func (q RankQuery) sortOrder() string {
	dir, flip := "ASC", "DESC"
	if q.Desc {
		dir, flip = "DESC", "ASC"
	}
	switch q.Sort {
	case RankSortState:
		return `p.state ` + dir + `, p.id DESC`
	case RankSortHost:
		return `p.host COLLATE NOCASE ` + dir + `, p.id DESC`
	case RankSortID:
		return `p.id ` + dir
	case RankSortUpdated:
		return `p.updated_at ` + dir + `, p.id DESC`
	case RankSortFix:
		return `COALESCE(r.fix,'') ` + dir + `, p.id DESC`
	case RankSortTemplate:
		return `p.template ` + dir + `, p.id DESC`
	case RankSortCVEs:
		return `p.target_count ` + dir + `, p.id DESC`
	case RankSortTier:
		// most urgent first when ascending; proposals without a stored tier last
		return `COALESCE(r.tier_rank, 99) ` + dir + `, p.id DESC`
	}
	// The ranking order: open proposals best first, then open proposals whose
	// rank is not computed yet (ranking pending) newest first, then the rest
	// newest first; descending is the exact reverse.
	return `(p.state<>'open') ` + dir + `, (ord.pos IS NULL) ` + dir + `, ord.pos ` + dir + `, p.id ` + flip
}

// RankedProposalsPageScoped returns a window of the proposals of the hosts in sc
// and the number of proposals in the whole list. Targets of the rows are not
// decoded (see TargetCount).
func (s *Store) RankedProposalsPageScoped(ctx context.Context, sc Scope, q RankQuery) ([]RankedProposal, int, error) {
	scope := hostScopeSQL("p.host", "?1")
	where := scope
	if !q.IncludeAll {
		where += ` AND p.state='open'`
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM proposal_list p WHERE `+where, sc.json()).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, rankedSelect+`
 LEFT JOIN (`+rankPosition(scope)+`) ord ON ord.id=p.id
 WHERE `+where+` ORDER BY `+q.sortOrder()+` LIMIT ?2 OFFSET ?3`, sc.json(), max(q.Limit, 0), max(q.Offset, 0))
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []RankedProposal
	for rows.Next() {
		rp, err := scanRanked(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, rp)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	_ = rows.Close()
	if err := s.fillOpenTotal(ctx, sc, scope, out); err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

// fillOpenTotal sets OpenTotal on rows of a page that holds no open proposal.
func (s *Store) fillOpenTotal(ctx context.Context, sc Scope, scope string, rs []RankedProposal) error {
	if len(rs) == 0 || slices.ContainsFunc(rs, func(r RankedProposal) bool { return r.OpenTotal > 0 }) {
		return nil
	}
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM proposal_list p JOIN proposal_rank r ON r.proposal_id=p.id WHERE p.state='open' AND `+scope, sc.json()).Scan(&n); err != nil {
		return err
	}
	for i := range rs {
		rs[i].OpenTotal = n
	}
	return nil
}

func scanRanked(r rowScanner) (RankedProposal, error) {
	var rp RankedProposal
	var pos, total sql.NullInt64
	// the rank columns are NULL for a proposal without a stored rank
	var id, bucket, kev, kevT, tierRank, exposure, tierT, remote, epss, sev, fix, dis, cves sql.NullInt64
	var keys, fixText, tier sql.NullString
	p := &rp.Proposal
	if err := r.Scan(&p.ID, &p.Host, &p.Template, &p.State, &p.TargetHash, &p.ApprovalID, &p.TaskFinishedAt, &p.Reason, &p.CreatedAt, &p.UpdatedAt,
		&rp.TargetCount, &pos, &total, &id, &bucket, &kev, &kevT, &tierRank, &exposure, &tierT, &remote, &epss, &sev, &fix, &dis, &cves, &keys, &fixText, &tier); err != nil {
		return rp, err
	}
	rp.Position, rp.OpenTotal = int(pos.Int64), int(total.Int64)
	if id.Valid {
		rp.Rank = &ProposalRank{ProposalID: id.Int64, Bucket: int(bucket.Int64), KEV: kev.Int64 != 0, KEVTargets: int(kevT.Int64), TierRank: int(tierRank.Int64),
			Exposure: int(exposure.Int64), TierTargets: int(tierT.Int64), RemoteUnauth: int(remote.Int64), EPSS: int(epss.Int64), Sev: int(sev.Int64),
			FixClear: fix.Int64 != 0, Disruption: int(dis.Int64), CVECount: int(cves.Int64), KeysJSON: keys.String, Fix: fixText.String, Tier: tier.String}
	}
	return rp, nil
}

// RankedProposalScoped returns one proposal of a host in sc with its stored rank
// and position (decoding no targets); ok=false when it is not visible.
func (s *Store) RankedProposalScoped(ctx context.Context, sc Scope, id int64) (RankedProposal, bool, error) {
	scope := hostScopeSQL("p.host", "?1")
	rp, err := scanRanked(s.db.QueryRowContext(ctx, rankedSelect+`
 LEFT JOIN (`+rankPosition(scope)+`) ord ON ord.id=p.id
 WHERE p.id=?2 AND `+scope, sc.json(), id))
	if errors.Is(err, sql.ErrNoRows) {
		return rp, false, nil
	}
	if err != nil {
		return rp, false, err
	}
	out := []RankedProposal{rp}
	if err := s.fillOpenTotal(ctx, sc, scope, out); err != nil {
		return rp, false, err
	}
	return out[0], true, nil
}

// ProposalsByIDScoped returns the full proposals (with targets) of the given ids
// that are in sc, by id.
func (s *Store) ProposalsByIDScoped(ctx context.Context, sc Scope, ids []int64) (map[int64]Proposal, error) {
	out := map[int64]Proposal{}
	if len(ids) == 0 {
		return out, nil
	}
	var sb strings.Builder
	args := []any{sc.json()}
	for i, id := range ids {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, "?%d", i+2)
		args = append(args, id)
	}
	ps, err := queryAll(ctx, s.db, `SELECT `+proposalCols+` FROM proposals WHERE id IN (`+sb.String()+`) AND `+hostScopeSQL("host", "?1"),
		func(r *sql.Rows, p *Proposal) error { return scanProposal(r, p) }, args...)
	for _, p := range ps {
		out[p.ID] = p
	}
	return out, err
}

// snapshotRankFP fingerprints the data of a snapshot that the ranking reads
// (container type, item states, apt candidates): a refresh that changes none of
// it leaves the stored ranks valid.
func snapshotRankFP(hosts []HostSnapshot) string {
	h := sha256.New()
	hs := slices.Clone(hosts)
	slices.SortFunc(hs, func(a, b HostSnapshot) int { return strings.Compare(a.Name, b.Name) })
	for _, x := range hs {
		hashf(h, "H%q|%q|%q|%q\n", x.Name, x.VirtContainer, strings.Join(x.Truncated, ","), strings.Join(x.Stale, ","))
		up := make([]string, 0, len(x.Upgradable))
		for _, u := range x.Upgradable {
			up = append(up, u.Name+"\x00"+u.Candidate)
		}
		slices.Sort(up)
		hashf(h, "%q\n", up)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// noteSnapshotRankTx bumps the ranking epoch when the snapshot data the ranking
// reads changed.
// bumped is true when the epoch changed.
func noteSnapshotRankTx(ctx context.Context, tx *sql.Tx, hosts []HostSnapshot) (bumped bool, err error) {
	res, err := tx.ExecContext(ctx, `UPDATE proposal_rank_state SET epoch=epoch+1, snapshot_fp=?1 WHERE id=1 AND snapshot_fp<>?1`, snapshotRankFP(hosts))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// SetRankChangedHook sets f, which the store calls after a committed inventory
// refresh that made the stored proposal ranks outdated (the epoch changed). The
// background ranking (proprank.Refresher.Kick) uses it. f must not block.
func (s *Store) SetRankChangedHook(f func()) {
	if s.rankChanged != nil {
		s.rankChanged.Store(&f)
	}
}

// rankChangedNow calls the hook of SetRankChangedHook, if there is one.
func (s *Store) rankChangedNow() {
	if s.rankChanged == nil {
		return
	}
	if f := s.rankChanged.Load(); f != nil && *f != nil {
		(*f)()
	}
}

// BumpRankEpochForTest bumps the ranking epoch like an inventory refresh whose
// apt or container data changed: the stored ranks become outdated. It exists for
// the tests and the scale benchmark.
func (s *Store) BumpRankEpochForTest(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `UPDATE proposal_rank_state SET epoch=epoch+1 WHERE id=1`)
	return err
}
