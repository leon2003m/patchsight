package store

import (
	"context"
	"testing"
)

// The stored picks of funnel_units follow the version order of the OS of the host: a host that moves to another OS gets its
// picks again, and VerifyAggregates finds a pick that does not match.
func TestFunnelPicksFollowTheOSOfTheHost(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	ctx := context.Background()
	bad, err := s.VerifyAggregates(ctx)
	if err != nil || len(bad) != 0 {
		t.Fatalf("start: %v %v", bad, err)
	}
	var host, ord string
	if err := s.db.QueryRow(`SELECT host, ordk FROM funnel_units ORDER BY host LIMIT 1`).Scan(&host, &ord); err != nil {
		t.Fatal(err)
	}
	if ord != "dpkg" {
		t.Fatalf("order of %s: %q", host, ord)
	}
	if _, err := s.db.Exec(`UPDATE hosts SET os_id='alpine' WHERE name=?`, host); err != nil {
		t.Fatal(err)
	}
	if bad, err = s.VerifyAggregates(ctx); err != nil || len(bad) == 0 {
		t.Fatalf("a host with another OS must be found: %v %v", bad, err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.refreshFunnelPickOrders(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if bad, err = s.VerifyAggregates(ctx); err != nil || len(bad) != 0 {
		t.Fatalf("after the refresh: %v %v", bad, err)
	}
	if err := s.db.QueryRow(`SELECT ordk FROM funnel_units WHERE host=? LIMIT 1`, host).Scan(&ord); err != nil || ord != "apk" {
		t.Fatalf("order after the move: %q %v", ord, err)
	}
}

// picksAfterOSChange does what a snapshot does after the OS of a host changed: it picks the versions of its units again.
func picksAfterOSChange(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.refreshFunnelPickOrders(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}
