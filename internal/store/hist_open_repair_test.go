package store

import (
	"context"
	"math/rand"
	"testing"
)

// TestHistOpenRepairTouchesOnlyMarkedCVEs: a change of one life repairs the entries for that CVE alone (no full
// build), 30 rounds of single changes stay equal to the oracle, and the marks are dropped when every entry has seen them.
func TestHistOpenRepairTouchesOnlyMarkedCVEs(t *testing.T) {
	t.Parallel()
	s, base := newHistOpenStore(t, 7)
	ctx := context.Background()
	scopes := []Scope{AllScope, TenantScope("t1")}
	ends := []int64{base, base - 40*86400}
	for _, sc := range scopes {
		for _, e := range ends {
			if err := s.EnsureHistOpen(ctx, sc, e); err != nil {
				t.Fatal(err)
			}
		}
	}
	rng := rand.New(rand.NewSource(7))
	for round := 0; round < 30; round++ {
		full, rep := histOpenFullBuilds.Load(), histOpenRepairs.Load()
		var vuln string
		if err := s.db.QueryRow(`SELECT vuln_id FROM finding_life ORDER BY random() LIMIT 1`).Scan(&vuln); err != nil {
			t.Fatal(err)
		}
		switch round % 3 {
		case 0:
			_, _ = s.db.Exec(`UPDATE finding_life SET sevrank=? WHERE id=(SELECT id FROM finding_life WHERE vuln_id=? ORDER BY random() LIMIT 1)`, rng.Intn(5), vuln)
		case 1:
			_, _ = s.db.Exec(`UPDATE finding_life SET closed_at=? WHERE id=(SELECT id FROM finding_life WHERE vuln_id=? AND closed_at IS NULL ORDER BY random() LIMIT 1)`, base-int64(rng.Intn(60*86400)), vuln)
		case 2:
			_, _ = s.db.Exec(`DELETE FROM finding_life WHERE id=(SELECT id FROM finding_life WHERE vuln_id=? ORDER BY random() LIMIT 1)`, vuln)
		}
		for _, sc := range scopes {
			for _, e := range ends {
				if err := s.EnsureHistOpen(ctx, sc, e); err != nil {
					t.Fatal(err)
				}
				histOpenCompare(t, s, sc, e, true)
			}
		}
		if got := histOpenFullBuilds.Load(); got != full {
			t.Fatalf("round %d: %d full builds after one change", round, got-full)
		}
		if histOpenRepairs.Load()-rep > 4 {
			t.Fatalf("round %d: too many repairs", round)
		}
	}
	var dirty int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM hist_open_dirty`).Scan(&dirty); err != nil || dirty > 1 {
		t.Fatalf("marks left: %d %v", dirty, err)
	}
	if bad, err := s.VerifyAggregates(ctx); err != nil || len(bad) != 0 {
		t.Fatalf("VerifyAggregates: %v %v", bad, err)
	}
}
