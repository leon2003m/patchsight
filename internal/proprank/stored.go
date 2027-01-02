package proprank

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
//
// In the server only the background Refresher runs Ensure. The request paths
// (List, Page, Of with a Refresher) read the stored ranks only and never wait for
// a ranking run: an open proposal without a stored rank is listed after the
// ranked ones (ranking pending), and Status tells the pages that the shown order
// is older than the data. Without a Refresher (tests, one-shot commands) the
// request paths run Ensure themselves, as before.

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

// runningSince is the start (Unix nanoseconds) of the Ensure run that computes
// ranks now; 0 = none.
var runningSince atomic.Int64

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
	// hash.Hash.Write is specified to never return an error.
	_, _ = fmt.Fprintf(h, "%s|%s|%s|%s|%v|%s|%v\n", sig.KEVState, sig.KEVDate, sig.EPSSState, sig.EPSSDate, sig.ExposureOn, sig.ExposureGenerated, sig.ExposureStale)
	for _, k := range sortedMapKeys(sig.Exposure) {
		_, _ = fmt.Fprintf(h, "%s=%s\n", k, sig.Exposure[k])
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
	defer runningSince.Store(0)
	var after int64
	for {
		in, err := rs.ProposalsToRank(ctx, full, after, rankBatch)
		if err != nil {
			return err
		}
		if len(in) == 0 {
			break
		}
		if after == 0 {
			runningSince.Store(Now().UnixNano())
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
	b, err := json.Marshal(k)
	if err != nil {
		b = nil // cannot happen for finite scores; no stored keys, KeysOfRank then gives nil
	}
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
	return Item{Proposal: r.Proposal, Rank: r.Position, Keys: r.Keys, OpenTotal: r.OpenTotal, Pending: r.Pending()}
}

// List is one window of the proposal list, ordered by q, from the stored ranks.
// Only the rows of the window are read; targets are not decoded. Total is the
// number of proposals of the whole list.
//
// With bg nil, List first brings the stored ranks up to date (Ensure). With a
// background Refresher it only reads: an open row without a stored rank has Keys
// nil (ranking pending, listed after the ranked ones) and wakes bg.
func List(ctx context.Context, rs RankStore, src Source, bg *Refresher, sc store.Scope, q store.RankQuery) (rows []Row, total int, err error) {
	if bg == nil {
		if err := Ensure(ctx, rs, src, 0); err != nil {
			return nil, 0, err
		}
	}
	rps, total, err := rs.RankedProposalsPageScoped(ctx, sc, q)
	if err != nil {
		return nil, 0, err
	}
	pending := false
	for _, rp := range rps {
		r := Row{RankedProposal: rp, Keys: KeysOfRank(rp.Rank)}
		pending = pending || r.Pending()
		rows = append(rows, r)
	}
	if bg != nil && pending {
		bg.Kick()
	}
	return rows, total, nil
}

// Pending is true for an open proposal whose rank is not computed yet.
func (r Row) Pending() bool {
	return r.State == store.StateOpen && r.Keys == nil
}

// pageStored is Page over the stored ranks: the window of the order, with the
// full proposals (targets) of the window's rows only.
func pageStored(ctx context.Context, rs RankStore, src Source, bg *Refresher, sc store.Scope, includeAll bool, limit, offset int) ([]Item, int, error) {
	rows, total, err := List(ctx, rs, src, bg, sc, store.RankQuery{IncludeAll: includeAll, Limit: limit, Offset: offset})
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
func ofStored(ctx context.Context, rs RankStore, src Source, bg *Refresher, sc store.Scope, p store.Proposal) (Item, error) {
	if bg == nil {
		if err := Ensure(ctx, rs, src, 0); err != nil {
			return Item{}, err
		}
	}
	rp, ok, err := rs.RankedProposalScoped(ctx, sc, p.ID)
	if err != nil {
		return Item{}, err
	}
	it := Item{Proposal: p, OpenTotal: rp.OpenTotal}
	if ok && p.State == store.StateOpen && rp.Rank != nil {
		it.Rank, it.Keys = rp.Position, KeysOfRank(rp.Rank)
	}
	if bg != nil && p.State == store.StateOpen && it.Keys == nil {
		it.Pending = true
		bg.Kick()
	}
	return it, nil
}

// Status is the state of the stored ranking, for the note on the pages.
type Status struct {
	// RankedAt is the end of the last full ranking (zero = never).
	RankedAt time.Time
	// Running: a ranking run computes ranks now, since Since.
	Running bool
	Since   time.Time
	// Outdated: an inventory refresh changed ranking data after RankedAt (the
	// epoch moved). The background run takes the change soon.
	Outdated bool
}

// StatusOf reads the state of the stored ranking (one small read, no wait).
func StatusOf(ctx context.Context, rs RankStore) (Status, error) {
	st, err := rs.RankState(ctx)
	if err != nil {
		return Status{}, err
	}
	out := Status{RankedAt: st.RankedAt}
	if ns := runningSince.Load(); ns != 0 {
		out.Running, out.Since = true, time.Unix(0, ns)
	}
	ep := ""
	if i := strings.LastIndexByte(st.FP, '|'); i >= 0 {
		ep = st.FP[i+1:]
	}
	out.Outdated = st.RankedAt.IsZero() || ep != strconv.FormatInt(st.Epoch, 10)
	return out, nil
}

// Refresher keeps the stored ranks current in the background, so that no
// request computes ranks. It runs Ensure:
//   - soon after Kick (an inventory refresh that changed ranking data, a feed
//     refresh, a request that saw a proposal without a stored rank); kicks
//     within Settle are taken together into one run;
//   - every Every (default 15 seconds) as a safety check: a run with no changed
//     input only reads the fingerprint (exposure file and feed changes are found
//     here too);
//   - with a full re-rank when the last one is older than MaxAge (default ten
//     minutes: the age of host data changes what counts as usable).
//
// Only one ranking run happens at a time (Ensure holds ensureMu). Each batch of
// ranks is its own short write transaction, so readers never wait.
type Refresher struct {
	Store  RankStore
	Source Source
	Every  time.Duration
	MaxAge time.Duration
	// Settle is the wait after the first Kick (default two seconds).
	Settle time.Duration
	Log    *slog.Logger

	kickOnce sync.Once
	kick     chan struct{}
}

func (r *Refresher) kickCh() chan struct{} {
	r.kickOnce.Do(func() { r.kick = make(chan struct{}, 1) })
	return r.kick
}

// Kick asks for a ranking run soon. It never blocks; a nil Refresher ignores it.
func (r *Refresher) Kick() {
	if r == nil {
		return
	}
	select {
	case r.kickCh() <- struct{}{}:
	default:
	}
}

// Run blocks until ctx is done.
func (r *Refresher) Run(ctx context.Context) {
	every, maxAge, settle := r.Every, r.MaxAge, r.Settle
	if every <= 0 {
		every = 15 * time.Second
	}
	if maxAge <= 0 {
		maxAge = 10 * time.Minute
	}
	if settle <= 0 {
		settle = 2 * time.Second
	}
	kick := r.kickCh()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		start := time.Now()
		if err := Ensure(ctx, r.Store, r.Source, maxAge); err != nil && ctx.Err() == nil && r.Log != nil {
			r.Log.Error("rank proposals", "err", err)
		} else if d := time.Since(start); d > 5*time.Second && r.Log != nil {
			r.Log.Info("proposals ranked", "duration", d.Round(time.Millisecond).String())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-kick:
			// take the kicks of the next moments into the same run
			w := time.NewTimer(settle)
			select {
			case <-ctx.Done():
				w.Stop()
				return
			case <-w.C:
			}
			select {
			case <-kick:
			default:
			}
		}
	}
}
