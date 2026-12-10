package store

import (
	"context"
	"testing"
	"time"
)

func rankedFixture(t *testing.T) (*Store, map[string][]int64) {
	t.Helper()
	ctx := context.Background()
	s := open(t)
	var snaps []HostSnapshot
	for _, h := range []struct{ name, tenant string }{{"a1", "a"}, {"a2", "a"}, {"b1", "b"}, {"b2", "b"}} {
		snaps = append(snaps, HostSnapshot{Name: h.name, ZabbixID: h.name, TenantID: h.tenant})
	}
	if err := s.ReplaceSnapshot(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	ids := map[string][]int64{}
	for _, h := range []string{"a1", "a2", "b1", "b2"} {
		f := Finding{Pkg: "curl", Installed: "1", VulnID: "CVE-2026-" + h, Severity: "HIGH", FixedVersion: "2", Status: "fixed", Title: "t",
			AttackVector: VecNetwork, PrivRequired: PrivNone, Impact: ImpactCodeExec}
		if err := s.SaveScan(ctx, h, "x", "db", []Finding{f}); err != nil {
			t.Fatal(err)
		}
		if err := s.SyncProposals(ctx, h, ""); err != nil {
			t.Fatal(err)
		}
	}
	ps, err := s.ListProposals(ctx, 10)
	if err != nil || len(ps) != 4 {
		t.Fatal(ps, err)
	}
	// rank rows as proprank.Ensure would save them: the host name decides the order (bucket)
	in, err := s.ProposalsToRank(ctx, false, 0, 100)
	if err != nil || len(in) != 4 {
		t.Fatal(in, err)
	}
	var rows []ProposalRank
	var revs []int64
	for i, p := range in {
		rows = append(rows, ProposalRank{ProposalID: p.ID, Bucket: i, TierRank: 0, KeysJSON: "{}", Fix: "fix " + p.Host, Tier: "now"})
		revs = append(revs, p.Rev)
		ids[p.Host] = append(ids[p.Host], p.ID)
	}
	if err := s.SaveProposalRanks(ctx, rows, revs); err != nil {
		t.Fatal(err)
	}
	return s, ids
}

// A tenant sees only the proposals of its hosts, and the position and the open
// total are relative to what it can see.
func TestRankedProposalsAreScoped(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, ids := rankedFixture(t)
	all, total, err := s.RankedProposalsPageScoped(ctx, AllScope, RankQuery{IncludeAll: true, Limit: 10})
	if err != nil || total != 4 || len(all) != 4 {
		t.Fatalf("%v %d %v", all, total, err)
	}
	for i, r := range all {
		if r.Position != i+1 || r.OpenTotal != 4 {
			t.Errorf("row %d: position %d of %d", i, r.Position, r.OpenTotal)
		}
	}
	b, total, err := s.RankedProposalsPageScoped(ctx, TenantScope("b"), RankQuery{IncludeAll: true, Limit: 10})
	if err != nil || total != 2 || len(b) != 2 {
		t.Fatalf("%v %d %v", b, total, err)
	}
	for i, r := range b {
		if r.Host[0] != 'b' || r.Position != i+1 || r.OpenTotal != 2 {
			t.Errorf("tenant b row %d: %s position %d of %d", i, r.Host, r.Position, r.OpenTotal)
		}
	}
	if none, total, _ := s.RankedProposalsPageScoped(ctx, TenantScope("nobody"), RankQuery{IncludeAll: true, Limit: 10}); len(none) != 0 || total != 0 {
		t.Errorf("a tenant without hosts sees %d proposals", total)
	}
	// single proposal and full proposals by id
	if _, ok, err := s.RankedProposalScoped(ctx, TenantScope("b"), ids["a1"][0]); ok || err != nil {
		t.Errorf("tenant b reads a proposal of tenant a: %v %v", ok, err)
	}
	if rp, ok, err := s.RankedProposalScoped(ctx, TenantScope("a"), ids["a2"][0]); !ok || err != nil || rp.Position != 2 || rp.OpenTotal != 2 {
		t.Errorf("tenant a own proposal: %+v %v %v", rp, ok, err)
	}
	var every []int64
	for _, v := range ids {
		every = append(every, v...)
	}
	got, err := s.ProposalsByIDScoped(ctx, TenantScope("a"), every)
	if err != nil || len(got) != 2 {
		t.Errorf("tenant a gets %d full proposals by id: %v", len(got), err)
	}
	for _, p := range got {
		if p.Host[0] != 'a' {
			t.Errorf("tenant a got the proposal of %s", p.Host)
		}
	}
}

// Every sort column orders in SQL over all rows, both directions, and the window
// is cut after sorting.
func TestRankedProposalsSortAndPage(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, _ := rankedFixture(t)
	for _, col := range []string{RankSortRank, RankSortState, RankSortHost, RankSortID, RankSortUpdated, RankSortFix, RankSortCVEs, RankSortTier, RankSortTemplate} {
		for _, desc := range []bool{false, true} {
			full, _, err := s.RankedProposalsPageScoped(ctx, AllScope, RankQuery{IncludeAll: true, Sort: col, Desc: desc, Limit: 10})
			if err != nil || len(full) != 4 {
				t.Fatalf("%s: %v %v", col, full, err)
			}
			for off := 0; off < 4; off++ {
				one, _, err := s.RankedProposalsPageScoped(ctx, AllScope, RankQuery{IncludeAll: true, Sort: col, Desc: desc, Limit: 1, Offset: off})
				if err != nil || len(one) != 1 || one[0].ID != full[off].ID {
					t.Fatalf("%s desc=%v offset %d: %v %v", col, desc, off, one, err)
				}
			}
		}
	}
	asc, _, _ := s.RankedProposalsPageScoped(ctx, AllScope, RankQuery{IncludeAll: true, Sort: RankSortHost, Limit: 10})
	desc, _, _ := s.RankedProposalsPageScoped(ctx, AllScope, RankQuery{IncludeAll: true, Sort: RankSortHost, Desc: true, Limit: 10})
	if asc[0].Host != "a1" || desc[0].Host != "b2" {
		t.Errorf("host sort: %s ... %s", asc[0].Host, desc[0].Host)
	}
	byFix, _, _ := s.RankedProposalsPageScoped(ctx, AllScope, RankQuery{IncludeAll: true, Sort: RankSortFix, Desc: true, Limit: 10})
	if byFix[0].Rank.Fix != "fix b2" {
		t.Errorf("fix sort: %s", byFix[0].Rank.Fix)
	}
}

// The rank row is dropped by the triggers whenever targets or state change, and
// a rank computed from an older revision is not stored.
func TestRankRowDroppedOnChangeAndStaleSaveRefused(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, ids := rankedFixture(t)
	count := func() int {
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM proposal_rank`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count() != 4 {
		t.Fatal(count())
	}
	// same targets again: nothing changes, the rank stays
	if err := s.SyncProposals(ctx, "a1", ""); err != nil || count() != 4 {
		t.Fatalf("an unchanged sync dropped a rank: %d %v", count(), err)
	}
	// the display fields of the targets change quietly (same hash): the rank (remote_unauth) is dropped
	f := Finding{Pkg: "curl", Installed: "1", VulnID: "CVE-2026-a1", Severity: "HIGH", FixedVersion: "2", Status: "fixed", Title: "t",
		AttackVector: VecLocal, PrivRequired: PrivLow, Impact: ImpactDoS}
	if err := s.SaveScan(ctx, "a1", "y", "db", []Finding{f}); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncProposals(ctx, "a1", ""); err != nil {
		t.Fatal(err)
	}
	if count() != 3 {
		t.Fatalf("a changed proposal kept its rank: %d", count())
	}
	in, err := s.ProposalsToRank(ctx, false, 0, 10)
	if err != nil || len(in) != 1 || in[0].ID != ids["a1"][0] {
		t.Fatalf("dirty = %v %v", in, err)
	}
	// a save against the revision loaded before a further change is refused
	old := in[0]
	f.Severity = "LOW"
	f.VulnID = "CVE-2026-new"
	if err := s.SaveScan(ctx, "a1", "z", "db", []Finding{f}); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncProposals(ctx, "a1", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveProposalRanks(ctx, []ProposalRank{{ProposalID: old.ID, KeysJSON: "{}"}}, []int64{old.Rev}); err != nil {
		t.Fatal(err)
	}
	if count() != 3 {
		t.Fatalf("a rank of an old revision was stored: %d", count())
	}
	// state change: approving drops the rank; the row of a non-open proposal is never stored
	if _, err := s.CreateProposalApproval(ctx, "admin", ids["a2"][0], "a2", OSUpdateTemplate, "{}"); err != nil {
		t.Fatal(err)
	}
	if count() != 2 {
		t.Fatalf("approved proposal kept its rank: %d", count())
	}
	if err := s.FinishRanking(ctx, "fp", time.Now()); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.RankState(ctx); st.FP != "fp" || st.RankedAt.IsZero() {
		t.Errorf("%+v", st)
	}
}
