package store

import "testing"

// vexRankOfStatus (used to size the key classes) is the same rank as vexRankSQL.
func TestVexRankOfStatusEqualsSQL(t *testing.T) {
	t.Parallel()
	s := open(t)
	for _, st := range []string{"", "affected", "under_investigation", "not_affected", "fixed", "other"} {
		var got int64
		if err := s.db.QueryRow(`SELECT `+vexRankSQL("?1"), st).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if want := vexRankOfStatus(st); got != want {
			t.Errorf("status %q: SQL %d, Go %d", st, got, want)
		}
	}
}
