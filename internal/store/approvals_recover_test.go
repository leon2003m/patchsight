package store

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A crash between the approval and the outcome of the task start leaves the
// approval "approved" and the proposal "approved". It must not stay there, must
// not look like a success, and must free the host.
func TestRecoverInterruptedApproval(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newPropEnv(t)
	e.scan(t, "a", fnd("CVE-1", "HIGH", "6"))
	p := e.only(t)
	aid := e.approveAndFinish(t, p) // approved, never started or finished
	if got := e.only(t); got.State != StateApproved {
		t.Fatalf("setup: %s", got.State)
	}

	// Inside the grace period (a start may be in flight) nothing happens.
	if n, err := e.s.RecoverInterruptedApprovals(ctx, time.Minute, true); err != nil || n != 0 {
		t.Fatalf("recovered in flight approval: %d %v", n, err)
	}
	e.advance(2 * time.Minute)
	n, err := e.s.RecoverInterruptedApprovals(ctx, time.Minute, true)
	if err != nil || n != 1 {
		t.Fatalf("recover: %d %v", n, err)
	}
	got := e.only(t)
	if got.State != StateFailed || !strings.Contains(got.Reason, "check Semaphore") {
		t.Errorf("proposal: %s %q", got.State, got.Reason)
	}
	as, _ := e.s.ListApprovals(ctx, 5)
	if len(as) != 1 || as[0].ID != aid || as[0].Status != "interrupted" || as[0].TaskID != 0 {
		t.Errorf("approval: %+v", as)
	}
	// Never a success state.
	for _, s := range []string{StateAwaitingRescan, StateVerifiedFixed} {
		if got.State == s {
			t.Errorf("false success %s", s)
		}
	}
	// The host is free again: the next sync opens a new proposal.
	if err := e.s.SyncProposals(ctx, "a", e.at()); err != nil {
		t.Fatal(err)
	}
	ps, _ := e.s.ListProposals(ctx, 5)
	if len(ps) != 2 || ps[0].State != StateOpen {
		t.Errorf("host still blocked: %+v", ps)
	}
	if err := e.s.Verify(ctx); err != nil {
		t.Errorf("audit: %v", err)
	}
	// Idempotent.
	if n, err := e.s.RecoverInterruptedApprovals(ctx, 0, true); err != nil || n != 0 {
		t.Errorf("second run: %d %v", n, err)
	}
}

// Started tasks nobody watches (semaphore disabled) are closed as unknown; with
// a poller running they are left alone.
func TestRecoverStartedWithoutPoller(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newPropEnv(t)
	e.scan(t, "a", fnd("CVE-1", "HIGH", "6"))
	p := e.only(t)
	e.approveAndFinish(t, p, "started")
	if n, err := e.s.RecoverInterruptedApprovals(ctx, 0, true); err != nil || n != 0 {
		t.Fatalf("poller runs: %d %v", n, err)
	}
	if got := e.only(t); got.State != StateStarted {
		t.Fatalf("%s", got.State)
	}
	n, err := e.s.RecoverInterruptedApprovals(ctx, 0, false)
	if err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	as, _ := e.s.ListApprovals(ctx, 5)
	if got := e.only(t); got.State != StateFailed || as[0].Status != "unknown" {
		t.Errorf("%s %+v", got.State, as)
	}
}

// A proposal that points at no live approval is failed too.
func TestRecoverOrphanApprovedProposal(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newPropEnv(t)
	e.scan(t, "a", fnd("CVE-1", "HIGH", "6"))
	p := e.only(t)
	if _, err := e.s.db.Exec(`UPDATE proposals SET state='approved', approval_id=0 WHERE id=?`, p.ID); err != nil {
		t.Fatal(err)
	}
	if n, err := e.s.RecoverInterruptedApprovals(ctx, time.Hour, true); err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	if got := e.only(t); got.State != StateFailed {
		t.Errorf("%s", got.State)
	}
}
