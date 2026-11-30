package proprank

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"patchsight/internal/fixplan"
	"patchsight/internal/store"
)

// Stored ranking. The keys of every open proposal are computed here (KeysOf, the
// one definition of the order) when the proposal or one of the ranking inputs
// changes, and saved in the store (table proposal_rank). The lists then page with
// SQL and decode only the listed rows; Sort stays the reference implementation
// and the tests prove that the stored order equals it.
//
// Inputs and how a change reaches the stored rank:
//   - targets or state of a proposal (findings change, new scan, approval): a
//     database trigger drops the proposal's rank row; Ensure refills it.
//   - KEV, EPSS (feed refresh), the exposure file, the feed state: part of the
//     fingerprint (Fingerprint); a different fingerprint re-ranks every open
//     proposal.
//   - apt candidates and container type of a host (inventory refresh): the store
//     bumps an epoch when a refresh changed them; the epoch is part of the
//     fingerprint.
//   - the age of host data (apt "usable" turns false with time): a full re-rank
//     every maxAge, done by the background Refresher.

// RankStore is the part of the store the stored ranking needs. *store.Store has it.
type RankStore interface {
	RankState(ctx context.Context) (store.RankState, error)
	OpenProposalHosts(ctx context.Context) ([]string, error)
	ProposalsToRank(ctx context.Context, all bool, afterID int64, limit int) ([]store.RankInput, error)
	SaveProposalRanks(ctx context.Context, rs []store.ProposalRank, revs []int64) error
	FinishRanking(ctx context.Context, fp string, at time.Time) error
	RankedProposalsPageScoped(ctx context.Context, sc store.Scope, q store.RankQuery) ([]store.RankedProposal, int, error)
	RankedProposalScoped(ctx context.Context, sc store.Scope, id int64) (store.RankedProposal, bool, error)
	ProposalsByIDScoped(ctx context.Context, sc store.Scope, ids []int64) (map[int64]store.Proposal, error)
}

// Fingerprinter is the optional part of a Source that tells whether any ranking
// input of the open hosts changed (the feeds' refresh time included). Without it
// the fingerprint is built from Signals.
type Fingerprinter interface {
	Fingerprint(ctx context.Context, hosts []string) (string, error)
}

// rankBatch is how many proposals are decoded and ranked at once.
const rankBatch = 50

var ensureMu sync.Mutex

// Now is the clock of Ensure (tests).
var Now = time.Now

func fingerprintOf(ctx context.Context, src Source, hosts []string) (string, error) {
	if src == nil {
		return "off", nil
	}
	if f, ok := src.(Fingerprinter); ok {
		return f.Fingerprint(ctx, hosts)
	}
	sig, err := src.Signals(ctx, nil, hosts)
	if err != nil {
		return "", err
	}
	return SignalsFingerprint(sig), nil
}

// SignalsFingerprint hashes the host-wide parts of Signals (feed states and
// dates, exposure).
func SignalsFingerprint(sig Signals) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s|%s|%v|%s\n", sig.KEVState, sig.KEVDate, sig.EPSSState, sig.EPSSDate, sig.ExposureOn, sig.ExposureGenerated)
	for _, k := range sortedMapKeys(sig.Exposure) {
		fmt.Fprintf(h, "%s=%s\n", k, sig.Exposure[k])
	}
	return hex.EncodeToString(h.Sum(nil))
}

func sortedMapKeys(m map[string]string) []string {
	set := make(map[string]bool, len(m))
	for k := range m {
		set[k] = true
	}
	return sortedKeys(set)
}

// Ensure brings the stored ranks up to date: proposals without a rank row are
// ranked; when the ranking inputs changed (fingerprint) or, with maxAge > 0, the
// last full ranking is older than maxAge, every open proposal is ranked again.
// Cheap (a few small queries) when nothing changed.
func Ensure(ctx context.Context, rs RankStore, src Source, maxAge time.Duration) error {
	ensureMu.Lock()
	defer ensureMu.Unlock()
	st, err := rs.RankState(ctx)
	if err != nil {
		return err
	}
	hosts, err := rs.OpenProposalHosts(ctx)
	if err != nil {
		return err
	}
	fp, err := fingerprintOf(ctx, src, hosts)
	if err != nil {
		return err
	}
	fp = fmt.Sprintf("%s|%d", fp, st.Epoch)
	now := Now()
	full := st.FP != fp || st.RankedAt.IsZero() || (maxAge > 0 && now.Sub(st.RankedAt) > maxAge)
	var after int64
	for {
		in, err := rs.ProposalsToRank(ctx, full, after, rankBatch)
		if err != nil {
			return err
		}
		if len(in) == 0 {
			break
		}
		after = in[len(in)-1].ID
		rows, revs, err := rankInputs(ctx, rs, src, in)
		if err != nil {
			return err
		}
		if err := rs.SaveProposalRanks(ctx, rows, revs); err != nil {
			return err
		}
	}
	if full {
		return rs.FinishRanking(ctx, fp, now)
	}
	return nil
}

// rankInputs computes the stored rank of each proposal.
func rankInputs(ctx context.Context, l any, src Source, in []store.RankInput) ([]store.ProposalRank, []int64, error) {
	ps := make([]store.Proposal, len(in))
	for i := range in {
		ps[i] = in[i].Proposal
	}
	sig, err := signalsOf(ctx, l, src, ps)
	if err != nil {
		return nil, nil, err
	}
	fd := fixDataOfSignals(sig, ps)
	rows := make([]store.ProposalRank, len(in))
	revs := make([]int64, len(in))
	for i, p := range ps {
		rows[i] = RankRowOf(p, KeysOf(p, sig), fd.Summary(p))
		revs[i] = in[i].Rev
	}
	return rows, revs, nil
}

// fixDataOfSignals is FixDataOf from data signalsOf already loaded: nil when the
// store supplied none.
func fixDataOfSignals(sig Signals, ps []store.Proposal) FixData {
	if sig.Apt == nil && sig.Containers == nil {
		return nil
	}
	out := FixData{}
	for _, p := range ps {
		out[p.Host] = fixplan.Opts{Apt: sig.Apt[p.Host], Container: sig.Containers[p.Host]}
	}
	return out
}

// RankRowOf is the stored form of the keys of proposal p.
func RankRowOf(p store.Proposal, k Keys, fix string) store.ProposalRank {
	b, _ := json.Marshal(k) // plain struct, cannot fail
	return store.ProposalRank{ProposalID: p.ID, Bucket: k.bucket, KEV: k.KEV, KEVTargets: k.KEVTargets, TierRank: store.TierRank(k.WorstTier),
		Exposure: k.exposure, TierTargets: k.TierTargets, RemoteUnauth: k.RemoteUnauthTargets, EPSS: k.epss, Sev: sevRank(k.WorstSeverity),
		FixClear: k.FixClear, Disruption: k.disruption, CVECount: k.CVECount, KeysJSON: string(b), Fix: fix, Tier: k.WorstTier}
}

// KeysOfRank restores the Keys of a stored rank (nil if it has none or the
// stored JSON is unreadable).
func KeysOfRank(r *store.ProposalRank) *Keys {
	if r == nil {
		return nil
	}
	var k Keys
	if json.Unmarshal([]byte(r.KeysJSON), &k) != nil {
		return nil
	}
	k.bucket, k.disruption, k.exposure, k.epss = r.Bucket, r.Disruption, r.Exposure, r.EPSS
	return &k
}

// Row is one line of the stored list: the proposal (no targets decoded: see
// TargetCount) and the stored rank.
type Row struct {
	store.RankedProposal
	Keys *Keys
}

// Item is the ranked item of the row (Proposal without targets).
func (r Row) Item() Item {
	return Item{Proposal: r.Proposal, Rank: r.Position, Keys: r.Keys, OpenTotal: r.OpenTotal}
}

// List is one window of the proposal list, ordered by q, from the stored ranks.
// Only the rows of the window are read; targets are not decoded. Total is the
// number of proposals of the whole list.
func List(ctx context.Context, rs RankStore, src Source, sc store.Scope, q store.RankQuery) (rows []Row, total int, err error) {
	if err := Ensure(ctx, rs, src, 0); err != nil {
		return nil, 0, err
	}
	rps, total, err := rs.RankedProposalsPageScoped(ctx, sc, q)
	if err != nil {
		return nil, 0, err
	}
	for _, rp := range rps {
		rows = append(rows, Row{RankedProposal: rp, Keys: KeysOfRank(rp.Rank)})
	}
	return rows, total, nil
}

// pageStored is Page over the stored ranks: the window of the order, with the
// full proposals (targets) of the window's rows only.
func pageStored(ctx context.Context, rs RankStore, src Source, sc store.Scope, includeAll bool, limit, offset int) ([]Item, int, error) {
	rows, total, err := List(ctx, rs, src, sc, store.RankQuery{IncludeAll: includeAll, Limit: limit, Offset: offset})
	if err != nil {
		return nil, 0, err
	}
	ids := make([]int64, len(rows))
	for i, r := range rows {
		ids[i] = r.ID
	}
	full, err := rs.ProposalsByIDScoped(ctx, sc, ids)
	if err != nil {
		return nil, 0, err
	}
	items := make([]Item, 0, len(rows))
	for _, r := range rows {
		it := r.Item()
		if p, ok := full[r.ID]; ok {
			it.Proposal = p
		}
		items = append(items, it)
	}
	return items, total, nil
}

// ofStored is Of over the stored ranks.
func ofStored(ctx context.Context, rs RankStore, src Source, sc store.Scope, p store.Proposal) (Item, error) {
	if err := Ensure(ctx, rs, src, 0); err != nil {
		return Item{}, err
	}
	rp, ok, err := rs.RankedProposalScoped(ctx, sc, p.ID)
	if err != nil {
		return Item{}, err
	}
	it := Item{Proposal: p, OpenTotal: rp.OpenTotal}
	if ok && p.State == store.StateOpen && rp.Rank != nil {
		it.Rank, it.Keys = rp.Position, KeysOfRank(rp.Rank)
	}
	return it, nil
}

// Refresher keeps the stored ranks current in the background, so a request
// rarely has to compute anything: it runs Ensure every Every (default one
// minute), with a full re-rank when the data is older than MaxAge (default ten
// minutes: the age of host data changes what counts as usable).
type Refresher struct {
	Store  RankStore
	Source Source
	Every  time.Duration
	MaxAge time.Duration
	Log    *slog.Logger
}

// Run blocks until ctx is done.
func (r *Refresher) Run(ctx context.Context) {
	every, maxAge := r.Every, r.MaxAge
	if every <= 0 {
		every = time.Minute
	}
	if maxAge <= 0 {
		maxAge = 10 * time.Minute
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := Ensure(ctx, r.Store, r.Source, maxAge); err != nil && ctx.Err() == nil && r.Log != nil {
			r.Log.Error("rank proposals", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
