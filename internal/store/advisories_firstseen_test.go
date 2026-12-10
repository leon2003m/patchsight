package store

import (
	"context"
	"testing"
	"time"
)

// A rematch of an advisory finding keeps its first_seen; a new finding gets the time of the match.
func TestAdvisoryMatchesKeepFirstSeen(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newAdvEnv(t, true)
	s := e.s
	if err := s.SaveAdvisories(ctx, "glpi-project/glpi", nil); err != nil {
		t.Fatal(err)
	}
	seen := func(id string) string {
		var ts string
		if err := s.db.QueryRowContext(ctx, `SELECT first_seen FROM findings WHERE ecosystem=? AND vuln_id=?`, EcoGitHubRepo, id).Scan(&ts); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		return ts
	}
	if err := s.SaveAdvisoryMatches(ctx, []Finding{advFinding("ok", "CVE-2026-1")}, nil); err != nil {
		t.Fatal(err)
	}
	first := seen("CVE-2026-1")
	*e.clock = e.clock.Add(24 * time.Hour)
	if err := s.SaveAdvisoryMatches(ctx, []Finding{advFinding("ok", "CVE-2026-1"), advFinding("ok", "CVE-2026-2")}, nil); err != nil {
		t.Fatal(err)
	}
	if got := seen("CVE-2026-1"); got != first {
		t.Errorf("first_seen of a kept finding changed: %q -> %q", first, got)
	}
	if got := seen("CVE-2026-2"); got == first {
		t.Errorf("a new finding must get a later first_seen than %q", first)
	}
}
