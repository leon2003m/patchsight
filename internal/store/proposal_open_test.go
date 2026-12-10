package store

import (
	"context"
	"testing"
)

func TestListOpenAndNonOpenProposalsScoped(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := open(t)
	ids := feedbackFixture(t, s)
	ps, err := s.ListOpenProposalsScoped(ctx, AllScope, 10)
	if err != nil || len(ps) != 3 || ps[0].ID >= ps[1].ID || ps[1].ID >= ps[2].ID {
		t.Fatalf("all open (id ascending): %v %v", ps, err)
	}
	// the bound keeps the newest ones
	if ps, _ := s.ListOpenProposalsScoped(ctx, AllScope, 2); len(ps) != 2 || ps[0].ID != ids["b1"] || ps[1].ID != ids["n1"] {
		t.Errorf("bounded: %v", ps)
	}
	if ps, _ := s.ListOpenProposalsScoped(ctx, TenantScope("a"), 10); len(ps) != 1 || ps[0].Host != "a1" {
		t.Errorf("tenant a: %v", ps)
	}
	if ps, _ := s.ListOpenProposalsScoped(ctx, Scope{}, 10); len(ps) != 0 {
		t.Errorf("empty scope: %v", ps)
	}
	// dismiss two: they move to the non-open list, newest first
	for _, h := range []string{"a1", "b1"} {
		if _, err := s.db.ExecContext(ctx, `UPDATE proposals SET state=? WHERE id=?`, StateDismissed, ids[h]); err != nil {
			t.Fatal(err)
		}
	}
	rest, total, err := s.ListNonOpenProposalsPageScoped(ctx, AllScope, 1, 0)
	if err != nil || total != 2 || len(rest) != 1 || rest[0].ID != ids["b1"] {
		t.Fatalf("non-open page 1: %v %d %v", rest, total, err)
	}
	if rest, _, _ := s.ListNonOpenProposalsPageScoped(ctx, AllScope, 1, 1); len(rest) != 1 || rest[0].ID != ids["a1"] {
		t.Errorf("non-open page 2: %v", rest)
	}
	if rest, total, _ := s.ListNonOpenProposalsPageScoped(ctx, TenantScope("a"), 10, 0); total != 1 || len(rest) != 1 || rest[0].Host != "a1" {
		t.Errorf("non-open tenant a: %v %d", rest, total)
	}
	if _, total, _ := s.ListNonOpenProposalsPageScoped(ctx, TenantScope("zzz"), 10, 0); total != 0 {
		t.Errorf("non-open foreign tenant: %d", total)
	}
	if ps, _ := s.ListOpenProposalsScoped(ctx, AllScope, 10); len(ps) != 1 || ps[0].ID != ids["n1"] {
		t.Errorf("open after dismiss: %v", ps)
	}
}
