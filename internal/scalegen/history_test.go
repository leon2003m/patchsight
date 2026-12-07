package scalegen

import (
	"context"
	"database/sql"
	"path/filepath"
	"strconv"
	"testing"

	"patchsight/internal/store"
)

// TestSeedHistoryIsConsistent builds a small fleet with history, seeds 6 months and checks that the
// store's own consistency check passes and that the lives have the shape the SLA views need: open
// lives with a fix that range in age, closed lives, and reopened lives.
func TestSeedHistoryIsConsistent(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a fleet")
	}
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	st.ThrowAway()
	st.SetHistory(store.HistoryOptions{Enabled: true})
	m, err := Build(ctx, st, ForFindings("t", 20000), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := SeedHistory(ctx, st, m, 6, nil); err != nil {
		t.Fatal(err)
	}
	bad, err := st.VerifyHistory(ctx)
	if err != nil || len(bad) != 0 {
		t.Fatalf("VerifyHistory: %v %v", bad, err)
	}
	count := func(q string) (n int) {
		if err := st.HistorySeedTx(ctx, func(tx *sql.Tx) error { return tx.QueryRowContext(ctx, q).Scan(&n) }); err != nil {
			t.Fatal(err)
		}
		return
	}
	const open = `closed_at IS NULL AND fix_at IS NOT NULL AND fixed_version<>''`
	age := func(lo, hi int) int { // open lives with a fix whose clock is between lo and hi days old
		return count("SELECT COUNT(*) FROM finding_life WHERE " + open +
			" AND strftime('%s','now') - sla_at >= " + itoa(lo*86400) + " AND strftime('%s','now') - sla_at < " + itoa(hi*86400))
	}
	fixable := count("SELECT COUNT(*) FROM finding_life WHERE " + open)
	if fixable == 0 || fixable == count("SELECT COUNT(*) FROM finding_life WHERE closed_at IS NULL") {
		t.Fatalf("fixable open lives: %d (want some, not all)", fixable)
	}
	for _, r := range [][2]int{{0, 7}, {7, 30}, {30, 90}, {90, 100000}} {
		if age(r[0], r[1]) == 0 {
			t.Errorf("no open life with a fix whose clock is %d to %d days old", r[0], r[1])
		}
	}
	if count("SELECT COUNT(*) FROM finding_life WHERE closed_at IS NOT NULL AND reason = 1") == 0 {
		t.Error("no fixed life")
	}
	if count("SELECT COUNT(*) FROM finding_life WHERE flags & 2 <> 0") == 0 {
		t.Error("no reopened life")
	}
	if count("SELECT COUNT(*) FROM finding_life WHERE fix_at < opened_at") != 0 {
		t.Errorf("a fix older than its life: %d open", count("SELECT COUNT(*) FROM finding_life WHERE fix_at < opened_at AND closed_at IS NULL"))
	}
}

func itoa(n int) string { return strconv.Itoa(n) }
