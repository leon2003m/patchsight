package store

import (
	"context"
	"testing"
)

func TestNotifyCursor(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newPropEnv(t)
	e.scan(t, "a", fnd("CVE-1", "HIGH", "6"))

	// First use starts at the current max id: history is not announced.
	c, err := e.s.NotifyCursor(ctx, "matrix")
	if err != nil || c == 0 {
		t.Fatalf("cursor = %d, %v; want max event id", c, err)
	}
	evs, err := e.s.ProposalEventsAfter(ctx, c, 10)
	if err != nil || len(evs) != 0 {
		t.Fatalf("history after initial cursor: %+v %v", evs, err)
	}

	// New events show up, in order, with the proposal attached.
	p := e.only(t)
	e.approveAndFinish(t, p, "started", "success")
	evs, err = e.s.ProposalEventsAfter(ctx, c, 10)
	if err != nil || len(evs) != 3 {
		t.Fatalf("events = %+v %v", evs, err)
	}
	if evs[0].To != StateApproved || evs[2].To != StateAwaitingRescan || evs[2].Proposal.ID != p.ID {
		t.Fatalf("unexpected events: %+v", evs)
	}
	if got, _ := e.s.ProposalEventsAfter(ctx, c, 2); len(got) != 2 {
		t.Fatalf("limit not applied: %d", len(got))
	}

	// The cursor persists, never moves back, and is per target.
	if err := e.s.AdvanceNotifyCursor(ctx, "matrix", evs[1].EventID); err != nil {
		t.Fatal(err)
	}
	if err := e.s.AdvanceNotifyCursor(ctx, "matrix", evs[0].EventID); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.s.NotifyCursor(ctx, "matrix"); got != evs[1].EventID {
		t.Fatalf("cursor = %d, want %d", got, evs[1].EventID)
	}
	if got, _ := e.s.NotifyCursor(ctx, "rocketchat"); got != evs[2].EventID {
		t.Fatalf("new target starts at max id, got %d", got)
	}
}

func TestOpenProposalsWithoutSummary(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newPropEnv(t)
	e.scan(t, "a", fnd("CVE-1", "HIGH", "6"))
	p := e.only(t)
	ps, err := e.s.OpenProposalsWithoutSummary(ctx, 5)
	if err != nil || len(ps) != 1 || ps[0].ID != p.ID {
		t.Fatalf("got %+v %v", ps, err)
	}
	if err := e.s.SetProposalAISummary(ctx, p.ID, p.TargetHash, "text"); err != nil {
		t.Fatal(err)
	}
	if ps, _ := e.s.OpenProposalsWithoutSummary(ctx, 5); len(ps) != 0 {
		t.Fatalf("proposal with summary listed: %+v", ps)
	}
}
