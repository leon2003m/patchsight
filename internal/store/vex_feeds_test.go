package store

import (
	"context"
	"testing"
)

// loadFeeds gives both exploitability feeds data that names none of the CVEs of a
// test: without data in both, nothing is lowered.
func loadFeeds(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	if err := s.ReplaceKEV(ctx, []KEVRow{{CVE: "CVE-1999-0001", DateAdded: "2024-01-01"}}, "d"); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceEPSS(ctx, []EPSSRow{{CVE: "CVE-1999-0001", Score: 0.01, Percentile: 0.1}}, "d"); err != nil {
		t.Fatal(err)
	}
}

// Without KEV or EPSS data (failed first download, feed switched off) nobody knows
// that a CVE is not exploited: no maintainer statement may lower it.
func TestVEXLowersNothingWithoutFeedData(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := imageEnv(t)
	if err := s.SetVEX(true, 0); err != nil {
		t.Fatal(err)
	}
	fs := []Finding{vexFinding("CVE-1", VexNotAffected), vexFinding("CVE-2", VexFixed)}
	if err := s.SaveImageScan(ctx, dg("1"), repoNC+"@"+dg("1"), "db", 0, fs); err != nil {
		t.Fatal(err)
	}
	check := func(step, tier string, now int) {
		t.Helper()
		got := tiersOf(t, s, "a1")
		if got["CVE-1"] != tier || got["CVE-2"] != tier {
			t.Errorf("%s: tiers %v, want %s", step, got, tier)
		}
		d, err := s.containerViews(ctx, "a1")
		if err != nil {
			t.Fatal(err)
		}
		if d[0].Now != now {
			t.Errorf("%s: host view now %d, want %d", step, d[0].Now, now)
		}
		// the stored act-now counts of the digest follow the same rule
		acts, err := s.imageActNowCounts(ctx, []string{dg("1")})
		if err != nil {
			t.Fatal(err)
		}
		if acts[dg("1")] != now {
			t.Errorf("%s: act-now count %d, want %d", step, acts[dg("1")], now)
		}
		verifyClean(t, s, step)
	}
	check("no feed", TierNow, 2)
	if err := s.ReplaceEPSS(ctx, []EPSSRow{{CVE: "CVE-1999-0001", Score: 0.01, Percentile: 0.1}}, "d"); err != nil {
		t.Fatal(err)
	}
	check("EPSS only", TierNow, 2)
	loadFeeds(t, s)
	check("both feeds", TierPlan, 0)
	if err := s.ClearFeed(ctx, FeedKEV); err != nil {
		t.Fatal(err)
	}
	check("KEV switched off", TierNow, 2)
}

// Clearing a feed must take its flags out of the stored per-CVE rows at once.
func TestClearFeedRefreshesStoredColumns(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := imageEnv(t)
	if err := s.ReplaceKEV(ctx, []KEVRow{{CVE: "CVE-9", DateAdded: "2024-01-01", Ransomware: true}}, "d"); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceEPSS(ctx, []EPSSRow{{CVE: "CVE-8", Score: 0.9, Percentile: 0.9}}, "d"); err != nil {
		t.Fatal(err)
	}
	flagged := func() (n int) {
		t.Helper()
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM cve_agg WHERE kev<>0 OR ransom<>0 OR epss<>0`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if flagged() == 0 {
		t.Fatal("setup: no stored flags")
	}
	for _, feed := range []string{FeedKEV, FeedEPSS} {
		if err := s.ClearFeed(ctx, feed); err != nil {
			t.Fatal(err)
		}
		verifyClean(t, s, "after clearing "+feed)
	}
	if n := flagged(); n != 0 {
		t.Errorf("%d stored rows keep a flag of a cleared feed", n)
	}
}

// One Go stdlib in two binaries gives the same CVE, package and version twice. A
// statement about one binary must not hide the occurrence in the other.
func TestImageDuplicateWithoutVEXWins(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := imageEnv(t)
	if err := s.SetVEX(true, 0); err != nil {
		t.Fatal(err)
	}
	loadFeeds(t, s)
	fs := []Finding{
		vexFinding("CVE-1", VexNotAffected), vexFinding("CVE-1", ""),
		vexFinding("CVE-2", ""), vexFinding("CVE-2", VexFixed),
	}
	for _, step := range []string{"first scan", "rescan"} {
		if err := s.SaveImageScan(ctx, dg("1"), repoNC+"@"+dg("1"), "db", 0, fs); err != nil {
			t.Fatal(err)
		}
		if got := tiersOf(t, s, "a1"); got["CVE-1"] != TierNow || got["CVE-2"] != TierNow {
			t.Errorf("%s: %v", step, got)
		}
		verifyClean(t, s, step)
	}
}
