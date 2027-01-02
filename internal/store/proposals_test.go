package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

type propEnv struct {
	s     *Store
	clock *time.Time
}

func (e *propEnv) advance(d time.Duration) { *e.clock = e.clock.Add(d) }
func (e *propEnv) at() string              { return e.clock.UTC().Format(time.RFC3339Nano) }

func newPropEnv(t *testing.T) *propEnv {
	t.Helper()
	s := open(t)
	clock := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return clock }
	if err := s.ReplaceSnapshot(context.Background(), []HostSnapshot{{Name: "a", ZabbixID: "1"}, {Name: "b", ZabbixID: "2"}}); err != nil {
		t.Fatal(err)
	}
	return &propEnv{s: s, clock: &clock}
}

func fnd(id, sev, fixed string) Finding {
	return Finding{Pkg: "bash", Installed: "5", VulnID: id, Severity: sev, FixedVersion: fixed, Status: "affected"}
}

func (e *propEnv) scan(t *testing.T, host string, fs ...Finding) {
	t.Helper()
	ctx := context.Background()
	if err := e.s.SaveScan(ctx, host, "h", "db", fs); err != nil {
		t.Fatal(err)
	}
	if err := e.s.SyncProposals(ctx, host, e.at()); err != nil {
		t.Fatal(err)
	}
}

func (e *propEnv) only(t *testing.T) Proposal {
	t.Helper()
	ps, err := e.s.ListProposals(context.Background(), 10)
	if err != nil || len(ps) != 1 {
		t.Fatalf("want exactly one proposal: %+v %v", ps, err)
	}
	return ps[0]
}

func (e *propEnv) approveAndFinish(t *testing.T, p Proposal, finals ...string) int64 {
	t.Helper()
	ctx := context.Background()
	id, err := e.s.CreateProposalApproval(ctx, "admin", p.ID, p.Host, p.Template, `{"target_hosts":"a"}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range finals {
		if err := e.s.FinishApproval(ctx, "system", id, st, 7, ""); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

func TestProposalCreateUpdateIdempotent(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	e.scan(t, "a", fnd("CVE-1", "HIGH", ""), fnd("CVE-2", "LOW", "6"))
	p := e.only(t)
	if p.State != StateOpen || p.Template != OSUpdateTemplate || len(p.Targets) != 1 || p.Targets[0].VulnID != "CVE-2" {
		t.Fatalf("only the fixable CVE is targeted: %+v", p)
	}
	if p.Path() != "/proposals/1" || ProposalPath(p.ID) != p.Path() {
		t.Errorf("path %q", p.Path())
	}
	// Same scan again: no duplicate, no new history, no extra audit entry.
	before, _ := e.s.AuditList(ctx, 100)
	e.scan(t, "a", fnd("CVE-1", "HIGH", ""), fnd("CVE-2", "LOW", "6"))
	after, _ := e.s.AuditList(ctx, 100)
	if len(before) != len(after) {
		t.Errorf("idempotent sync wrote audit entries: %d -> %d", len(before), len(after))
	}
	_ = e.only(t)
	// New fixable CVE: the open proposal is updated, not duplicated.
	e.scan(t, "a", fnd("CVE-2", "LOW", "6"), fnd("CVE-3", "CRITICAL", "6"))
	p = e.only(t)
	if len(p.Targets) != 2 {
		t.Fatalf("targets not updated: %+v", p.Targets)
	}
	_, ev, _, _ := e.s.GetProposal(ctx, p.ID)
	if len(ev) != 2 || ev[1].From != StateOpen || ev[1].To != StateOpen {
		t.Errorf("history %+v", ev)
	}
	// Findings disappear: superseded; a later fixable finding opens a new one.
	e.scan(t, "a")
	ps, _ := e.s.ListProposals(ctx, 10)
	if len(ps) != 1 || ps[0].State != StateSuperseded {
		t.Fatalf("%+v", ps)
	}
	e.scan(t, "a", fnd("CVE-9", "LOW", "2"))
	ps, _ = e.s.ListProposals(ctx, 10)
	if len(ps) != 2 || ps[0].State != StateOpen {
		t.Fatalf("%+v", ps)
	}
	// Findings that only have no fix never create a proposal.
	e.scan(t, "b", fnd("CVE-5", "HIGH", ""))
	if ps, _ = e.s.ListProposals(ctx, 10); len(ps) != 2 {
		t.Errorf("proposal for unfixable findings: %+v", ps)
	}
	if err := e.s.Verify(ctx); err != nil {
		t.Errorf("audit chain: %v", err)
	}
}

func TestProposalVerifiedOnlyAfterNewerPackageList(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	e.scan(t, "a", fnd("CVE-1", "HIGH", "6"))
	p := e.only(t)
	id := e.approveAndFinish(t, p, "started")
	if p, _, _, _ = e.s.GetProposal(ctx, p.ID); p.State != StateStarted || p.ApprovalID != id {
		t.Fatalf("%+v", p)
	}
	e.advance(time.Minute)
	if err := e.s.FinishApproval(ctx, "system", id, "success", 7, ""); err != nil {
		t.Fatal(err)
	}
	finished := e.at()
	if p = e.only(t); p.State != StateAwaitingRescan || p.TaskFinishedAt != finished {
		t.Fatalf("success must only await re-scan: %+v", p)
	}
	// A scan of the OLD package list (recorded before the task finished), even
	// with the CVE gone from findings, must not verify.
	old := e.clock.Add(-time.Hour).UTC().Format(time.RFC3339Nano)
	if err := e.s.SaveScan(ctx, "a", "h", "db", nil); err != nil {
		t.Fatal(err)
	}
	if err := e.s.SyncProposals(ctx, "a", old); err != nil {
		t.Fatal(err)
	}
	if err := e.s.SyncProposals(ctx, "a", ""); err != nil {
		t.Fatal(err)
	}
	if p = e.only(t); p.State != StateAwaitingRescan {
		t.Fatalf("verified on stale package list: %+v", p)
	}
	// Newer package list, CVE gone.
	e.advance(time.Minute)
	if err := e.s.SyncProposals(ctx, "a", e.at()); err != nil {
		t.Fatal(err)
	}
	if p = e.only(t); p.State != StateVerifiedFixed {
		t.Fatalf("%+v", p)
	}
	// Repeating changes nothing.
	if err := e.s.SyncProposals(ctx, "a", e.at()); err != nil {
		t.Fatal(err)
	}
	if p = e.only(t); p.State != StateVerifiedFixed {
		t.Fatalf("%+v", p)
	}
}

func TestProposalStillVulnerableNotRetried(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	e.scan(t, "a", fnd("CVE-1", "HIGH", "6"), fnd("CVE-2", "LOW", "6"))
	e.approveAndFinish(t, e.only(t), "started", "success")
	e.advance(time.Minute)
	e.scan(t, "a", fnd("CVE-1", "HIGH", "6")) // CVE-2 fixed, CVE-1 remains
	p := e.only(t)
	if p.State != StateStillVulnerable || p.Reason == "" {
		t.Fatalf("%+v", p)
	}
	// Same findings again: no new proposal (no silent retry, no spam).
	e.advance(time.Hour)
	e.scan(t, "a", fnd("CVE-1", "HIGH", "6"))
	_ = e.only(t)
	// A different fixable set does get a new proposal.
	e.scan(t, "a", fnd("CVE-1", "HIGH", "6"), fnd("CVE-7", "HIGH", "6"))
	ps, _ := e.s.ListProposals(ctx, 10)
	if len(ps) != 2 || ps[0].State != StateOpen || ps[1].State != StateStillVulnerable {
		t.Fatalf("%+v", ps)
	}
}

func TestProposalApprovalGuards(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	e.scan(t, "a", fnd("CVE-1", "HIGH", "6"))
	p := e.only(t)
	if _, err := e.s.CreateProposalApproval(ctx, "admin", p.ID, "b", p.Template, "{}"); !errors.Is(err, ErrProposalNotOpen) {
		t.Errorf("wrong host accepted: %v", err)
	}
	id := e.approveAndFinish(t, p)
	if _, err := e.s.CreateProposalApproval(ctx, "admin", p.ID, p.Host, p.Template, "{}"); !errors.Is(err, ErrProposalNotOpen) {
		t.Errorf("double approval: %v", err)
	}
	as, _ := e.s.ListApprovals(ctx, 10)
	if len(as) != 1 {
		t.Errorf("rejected approval left a row: %+v", as)
	}
	// While approved/started, new findings do not touch it or create another.
	e.scan(t, "a", fnd("CVE-1", "HIGH", "6"), fnd("CVE-2", "HIGH", "6"))
	if q := e.only(t); q.State != StateApproved || len(q.Targets) != 1 {
		t.Fatalf("%+v", q)
	}
	// Kill switch / rate limit: goes back to open and can be approved again.
	if err := e.s.FinishApproval(ctx, "admin", id, "refused", 0, "kill switch"); err != nil {
		t.Fatal(err)
	}
	if q := e.only(t); q.State != StateOpen || q.ApprovalID != 0 {
		t.Fatalf("%+v", q)
	}
	e.approveAndFinish(t, e.only(t), "started", "error")
	if q := e.only(t); q.State != StateFailed {
		t.Fatalf("%+v", q)
	}
	// Failed is final; the next scan opens a fresh proposal.
	e.scan(t, "a", fnd("CVE-1", "HIGH", "6"))
	ps, _ := e.s.ListProposals(ctx, 10)
	if len(ps) != 2 || ps[0].State != StateOpen {
		t.Fatalf("%+v", ps)
	}
	if err := e.s.Verify(ctx); err != nil {
		t.Errorf("audit chain: %v", err)
	}
}

func TestProposalStaleAndOrphan(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	e.scan(t, "a", fnd("CVE-1", "HIGH", "6"))
	e.scan(t, "b", fnd("CVE-1", "HIGH", "6"))
	ps, _ := e.s.ListProposals(ctx, 10)
	pa := ps[1]
	e.approveAndFinish(t, pa, "started", "success")
	if err := e.s.FlagStaleProposals(ctx, 6*time.Hour); err != nil {
		t.Fatal(err)
	}
	if p, _, _, _ := e.s.GetProposal(ctx, pa.ID); p.State != StateAwaitingRescan {
		t.Fatalf("flagged too early: %+v", p)
	}
	e.advance(7 * time.Hour)
	if err := e.s.FlagStaleProposals(ctx, 6*time.Hour); err != nil {
		t.Fatal(err)
	}
	if p, _, _, _ := e.s.GetProposal(ctx, pa.ID); p.State != StateRescanStale || p.Reason == "" {
		t.Fatalf("%+v", p)
	}
	// A stale proposal still verifies when the newer list arrives.
	e.scan(t, "a")
	if p, _, _, _ := e.s.GetProposal(ctx, pa.ID); p.State != StateVerifiedFixed {
		t.Fatalf("%+v", p)
	}
	// Host b disappears from the inventory: its proposal is dismissed.
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "a", ZabbixID: "1"}}); err != nil {
		t.Fatal(err)
	}
	if err := e.s.CloseOrphanProposals(ctx); err != nil {
		t.Fatal(err)
	}
	ps, _ = e.s.ListProposals(ctx, 10)
	if ps[0].Host != "b" || ps[0].State != StateDismissed {
		t.Fatalf("%+v", ps)
	}
}

func TestProposalAISummaryNullable(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	e.scan(t, "a", fnd("CVE-1", "HIGH", "6"))
	p := e.only(t)
	if p.AISummary != "" {
		t.Fatal("summary must default to none")
	}
	if _, err := e.s.db.Exec(`UPDATE proposals SET ai_summary=?, ai_summary_hash=target_hash WHERE id=?`, "<b>x</b>", p.ID); err != nil {
		t.Fatal(err)
	}
	if got, _, _, _ := e.s.GetProposal(context.Background(), p.ID); got.AISummary != "<b>x</b>" {
		t.Errorf("%q", got.AISummary)
	}
}

// Analysis-only: findings that vanish without a newer package list prove nothing.
func TestAnalysisOnlyOlderPackageListIsNoProof(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	e.s.SetAnalysisOnly(true)
	ctx := context.Background()
	e.scan(t, "a", fnd("CVE-1", "HIGH", "6"), fnd("CVE-2", "LOW", "6"))
	if p := e.only(t); p.State != StateOpen {
		t.Fatal(p.State)
	}
	same := e.at()
	if err := e.s.SaveScan(ctx, "a", "h2", "db", nil); err != nil {
		t.Fatal(err)
	}
	if err := e.s.SyncProposals(ctx, "a", same); err != nil {
		t.Fatal(err)
	}
	if got := e.only(t); got.State != StateSuperseded {
		t.Fatalf("not-newer list: %s, want superseded", got.State)
	}
}

func TestAnalysisOnlyVerifiedFixedAfterNewerScan(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	e.s.SetAnalysisOnly(true)
	ctx := context.Background()
	e.scan(t, "a", fnd("CVE-1", "HIGH", "6"))
	e.advance(time.Hour)
	// A failed or absent scan never calls SyncProposals and leaves the
	// findings: the proposal stays open.
	if got := e.only(t); got.State != StateOpen {
		t.Fatal(got.State)
	}
	// Still vulnerable on a newer scan: stays open.
	e.scan(t, "a", fnd("CVE-1", "HIGH", "6"))
	if got := e.only(t); got.State != StateOpen {
		t.Fatal(got.State)
	}
	// The targeted CVE is gone but another appeared: old verified, new opened.
	e.advance(time.Hour)
	e.scan(t, "a", fnd("CVE-9", "HIGH", "7"))
	ps, _ := e.s.ListProposals(ctx, 10)
	if len(ps) != 2 || ps[1].State != StateVerifiedFixed || ps[0].State != StateOpen {
		t.Fatalf("%+v", ps)
	}
	e.advance(time.Hour)
	e.scan(t, "a")
	ps, _ = e.s.ListProposals(ctx, 10)
	if ps[0].State != StateVerifiedFixed {
		t.Fatalf("%s", ps[0].State)
	}
}

// A remaining CVE that lost its fix is not fixed.
func TestAnalysisOnlyNoFixIsNotVerified(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	e.s.SetAnalysisOnly(true)
	e.scan(t, "a", fnd("CVE-1", "HIGH", "6"))
	e.advance(time.Hour)
	e.scan(t, "a", fnd("CVE-1", "HIGH", ""))
	if got := e.only(t); got.State != StateSuperseded {
		t.Fatalf("%s", got.State)
	}
}

// Without analysis-only mode an open proposal whose CVEs vanish stays superseded.
func TestOpenProposalGoneIsSupersededWhenApprovalsExist(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	e.scan(t, "a", fnd("CVE-1", "HIGH", "6"))
	e.advance(time.Hour)
	e.scan(t, "a")
	if got := e.only(t); got.State != StateSuperseded {
		t.Fatalf("%s", got.State)
	}
}
