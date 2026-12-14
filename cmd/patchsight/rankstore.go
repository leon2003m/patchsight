package main

import (
	"context"
	"time"

	"patchsight/internal/proprank"
	"patchsight/internal/store"
)

// rankStore is the store of the background ranking (proprank.Refresher): every read goes
// to the read pool, only the two writes go to the writer. The ranking reads the proposals with
// their targets (hundreds of kilobytes each) and the host data of every open proposal. Done on
// the writer connection, a slow disk would keep that connection busy for the whole run, and
// every other write (an approve request, an assessment, a scan) would wait behind it.
// A rank that was computed from a proposal that changed since the read is dropped by
// SaveProposalRanks (revision check), so a read from the pool is safe.
type rankStore struct{ w, r *store.Store }

func (s rankStore) RankState(ctx context.Context) (store.RankState, error) { return s.r.RankState(ctx) }
func (s rankStore) OpenProposalHosts(ctx context.Context) ([]string, error) {
	return s.r.OpenProposalHosts(ctx)
}
func (s rankStore) ProposalsToRank(ctx context.Context, all bool, afterID int64, limit int) ([]store.RankInput, error) {
	return s.r.ProposalsToRank(ctx, all, afterID, limit)
}
func (s rankStore) SaveProposalRanks(ctx context.Context, rs []store.ProposalRank, revs []int64) error {
	return s.w.SaveProposalRanks(ctx, rs, revs)
}
func (s rankStore) FinishRanking(ctx context.Context, fp string, at time.Time) error {
	return s.w.FinishRanking(ctx, fp, at)
}
func (s rankStore) RankedProposalsPageScoped(ctx context.Context, sc store.Scope, q store.RankQuery) ([]store.RankedProposal, int, error) {
	return s.r.RankedProposalsPageScoped(ctx, sc, q)
}
func (s rankStore) RankedProposalScoped(ctx context.Context, sc store.Scope, id int64) (store.RankedProposal, bool, error) {
	return s.r.RankedProposalScoped(ctx, sc, id)
}
func (s rankStore) ProposalsByIDScoped(ctx context.Context, sc store.Scope, ids []int64) (map[int64]store.Proposal, error) {
	return s.r.ProposalsByIDScoped(ctx, sc, ids)
}
func (s rankStore) HostApts(ctx context.Context, hosts []string) (map[string]*store.HostApt, error) {
	return s.r.HostApts(ctx, hosts)
}
func (s rankStore) HostVirtContainers(ctx context.Context, hosts []string) (map[string]string, error) {
	return s.r.HostVirtContainers(ctx, hosts)
}

var _ proprank.RankStore = rankStore{}
var _ proprank.AptLister = rankStore{}
var _ proprank.ContainerLister = rankStore{}
