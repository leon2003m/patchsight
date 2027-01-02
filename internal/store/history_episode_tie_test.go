package store

import (
	"testing"
	"time"
)

// tieEnv has one CVE on two packages of a host; both rows are closed in the same
// second with the given reasons (set by hand: the tie is what is under test).
func tieEnv(t *testing.T, reasonA, reasonB int) *lifeEnv {
	t.Helper()
	e := newLifeEnv(t, "h1")
	e.scan("h1", true, nil, lf("h1", "CVE-2026-0001", "liba", "1"), lf("h1", "CVE-2026-0001", "libb", "1"))
	e.advance(time.Hour)
	at := e.clock.Unix()
	for pkg, reason := range map[string]int{"liba": reasonA, "libb": reasonB} {
		if _, err := e.s.db.Exec(`UPDATE finding_life SET closed_at=?, reason=? WHERE pkg=?`, at, reason, pkg); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

// TestEpisodeFixedDoesNotDependOnRowOrder: rows of one (host, CVE) that close in the
// same second end the episode together. It is fixed when at least one of them closed
// as fixed, whichever row has the lower id.
func TestEpisodeFixedDoesNotDependOnRowOrder(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		a, b int
		want int
	}{
		{"fixed then removed", lifeFixed, lifeRemoved, 1},
		{"removed then fixed", lifeRemoved, lifeFixed, 1},
		{"fixed then db closed", lifeFixed, lifeDBChange, 1},
		{"db closed then fixed", lifeDBChange, lifeFixed, 1},
		{"both fixed", lifeFixed, lifeFixed, 1},
		{"removed and db closed", lifeRemoved, lifeDBChange, 0},
	}
	for _, c := range cases {
		e := tieEnv(t, c.a, c.b)
		if err := e.s.HistoryRecountActivity(e.ctx); err != nil {
			t.Fatal(err)
		}
		if n := e.count(`SELECT COALESCE(SUM(fixed),0) FROM daily_host_activity`); n != c.want {
			t.Errorf("%s: fixed episodes %d, want %d", c.name, n, c.want)
		}
	}
}

// TestEpisodeTieMigrationRecomputes: migration 0069 gives the same numbers as the
// recount, from counters that the old rule left behind, and is idempotent.
func TestEpisodeTieMigrationRecomputes(t *testing.T) {
	t.Parallel()
	e := tieEnv(t, lifeFixed, lifeRemoved)
	if _, err := e.s.db.Exec(`UPDATE daily_host_activity SET fixed = 0`); err != nil { // what 0066 stored
		t.Fatal(err)
	}
	body, err := migrationsFS.ReadFile("migrations/0069_history_episode_fixed_tie.sql")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := e.s.db.Exec(string(body)); err != nil {
			t.Fatal(err)
		}
		if n := e.count(`SELECT COALESCE(SUM(fixed),0) FROM daily_host_activity`); n != 1 {
			t.Fatalf("run %d: fixed %d, want 1", i, n)
		}
		if n := e.count(`SELECT COALESCE(SUM(opened),0) FROM daily_host_activity`); n != 1 {
			t.Fatalf("run %d: opened %d, want 1", i, n)
		}
	}
	// the migration and the recount agree (the hand-made rows break other invariants,
	// so VerifyHistory is not used here)
	if err := e.s.HistoryRecountActivity(e.ctx); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT COALESCE(SUM(fixed),0) FROM daily_host_activity`); n != 1 {
		t.Errorf("recount: fixed %d, want 1", n)
	}
}
