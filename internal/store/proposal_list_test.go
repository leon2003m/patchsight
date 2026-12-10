package store

import (
	"context"
	"testing"
)

// proposal_list (the slim copy the list queries read) always equals proposals.
func TestProposalListMirrorsProposals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, ids := rankedFixture(t)
	check := func(step string) {
		t.Helper()
		var n int
		err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM proposals p LEFT JOIN proposal_list l ON l.id=p.id
 WHERE l.id IS NULL OR l.host<>p.host OR l.template<>p.template OR l.state<>p.state OR l.target_hash<>p.target_hash OR l.approval_id<>p.approval_id
 OR l.task_finished_at<>p.task_finished_at OR l.reason<>p.reason OR l.created_at<>p.created_at OR l.updated_at<>p.updated_at
 OR l.target_count<>json_array_length(p.targets)`).Scan(&n)
		if err != nil || n != 0 {
			t.Fatalf("%s: %d proposals differ from their list row (%v)", step, n, err)
		}
		if err := s.db.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM proposals) - (SELECT COUNT(*) FROM proposal_list)`).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s: row counts differ by %d", step, n)
		}
	}
	check("created")
	// more targets on one host: targets and target_count change
	fs := []Finding{
		{Pkg: "curl", Installed: "1", VulnID: "CVE-2026-a1", Severity: "HIGH", FixedVersion: "2", Status: "fixed", Title: "t", AttackVector: VecNetwork, PrivRequired: PrivNone, Impact: ImpactCodeExec},
		{Pkg: "bash", Installed: "1", VulnID: "CVE-2026-x", Severity: "LOW", FixedVersion: "2", Status: "fixed", Title: "t", AttackVector: VecLocal, PrivRequired: PrivLow, Impact: ImpactDoS},
	}
	if err := s.SaveScan(ctx, "a1", "n", "db", fs); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncProposals(ctx, "a1", ""); err != nil {
		t.Fatal(err)
	}
	check("targets changed")
	var c int
	if err := s.db.QueryRowContext(ctx, `SELECT target_count FROM proposal_list WHERE id=?`, ids["a1"][0]).Scan(&c); err != nil || c != 2 {
		t.Fatalf("target_count %d %v", c, err)
	}
	if _, err := s.CreateProposalApproval(ctx, "admin", ids["b1"][0], "b1", OSUpdateTemplate, "{}"); err != nil {
		t.Fatal(err)
	}
	check("approved")
	if err := s.SaveScan(ctx, "b2", "n", "db", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncProposals(ctx, "b2", ""); err != nil {
		t.Fatal(err)
	}
	check("superseded")
	if err := s.SetProposalAISummary(ctx, ids["a2"][0], mustHash(t, s, ids["a2"][0]), "text"); err != nil {
		t.Fatal(err)
	}
	check("ai summary")
}

func mustHash(t *testing.T, s *Store, id int64) string {
	t.Helper()
	var h string
	if err := s.db.QueryRow(`SELECT target_hash FROM proposals WHERE id=?`, id).Scan(&h); err != nil {
		t.Fatal(err)
	}
	return h
}
