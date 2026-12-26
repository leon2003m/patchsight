package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// histClock is a store on a fake clock with history on.
func histClock(t *testing.T, o HistoryOptions) (*Store, *time.Time) {
	t.Helper()
	s := open(t)
	clock := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return clock }
	o.Enabled = true
	s.SetHistory(o)
	return s, &clock
}

func hx(t *testing.T, s *Store, q string, args ...any) {
	t.Helper()
	if _, err := s.db.Exec(q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func hcount(t *testing.T, s *Store, q string, args ...any) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

func verifyEmpty(t *testing.T, s *Store, step string) {
	t.Helper()
	bad, err := s.VerifyHistory(context.Background())
	if err != nil {
		t.Fatalf("%s: VerifyHistory: %v", step, err)
	}
	if len(bad) > 0 {
		t.Errorf("%s: VerifyHistory: %v", step, bad)
	}
}

func seedCounts(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	ctr := inventory.Container{Name: "c1", ImageRef: "reg.example/app:1", ImageDigest: "sha256:aa", ScanRef: "reg.example/app@sha256:aa"}
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "h1", ZabbixID: "1", TenantID: "t1", ContainersKnown: true, Containers: []inventory.Container{ctr}},
		{Name: "h2", ZabbixID: "2"},
	}); err != nil {
		t.Fatal(err)
	}
	fs := []Finding{
		{Pkg: "p", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", Status: "affected", FixedVersion: "2"},
		{Pkg: "q", Installed: "1", VulnID: "CVE-2", Severity: "LOW", Status: "affected"},
	}
	if err := s.SaveScan(ctx, "h1", "x", "db", fs); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveScan(ctx, "h2", "x", "db", fs[:1]); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveImageScan(ctx, "sha256:aa", "reg.example/app@sha256:aa", "db", 0,
		[]Finding{{Pkg: "z", Installed: "1", VulnID: "CVE-3", Severity: "CRITICAL", Status: "affected"}}); err != nil {
		t.Fatal(err)
	}
}

func TestHistoryDailySnapshot(t *testing.T) {
	t.Parallel()
	s, clock := histClock(t, HistoryOptions{})
	ctx := context.Background()
	seedCounts(t, s)
	verifyEmpty(t, s, "write paths")
	day1 := histDay(clock.Unix())

	for i := 0; i < 3; i++ { // a rerun, or a restart, on the same day writes nothing more
		wrote, err := s.SnapshotDaily(ctx)
		if err != nil || wrote != (i == 0) {
			t.Fatalf("run %d: wrote %v err %v", i, wrote, err)
		}
	}
	if n := hcount(t, s, `SELECT COUNT(DISTINCT day) FROM daily_counts`); n != 1 {
		t.Fatalf("days in daily_counts: %d", n)
	}
	if n := hcount(t, s, `SELECT SUM(n) FROM daily_counts WHERE sc='*' AND loc=0`); n != 3 {
		t.Errorf("host groups at '*': %d, want 3", n)
	}
	if n := hcount(t, s, `SELECT SUM(n) FROM daily_counts WHERE sc='*' AND loc=1`); n != 1 {
		t.Errorf("container pairs at '*': %d, want 1", n)
	}
	if n := hcount(t, s, `SELECT SUM(n) FROM daily_counts WHERE sc='t1' AND loc=0`); n != 2 {
		t.Errorf("tenant t1: %d, want 2", n)
	}
	if n := hcount(t, s, `SELECT COUNT(DISTINCT host_id) FROM daily_host_counts WHERE loc=0`); n != 2 {
		t.Errorf("hosts in daily_host_counts: %d", n)
	}
	if n := hcount(t, s, `SELECT COUNT(*) FROM daily_host_counts WHERE loc=1 AND sevrank=0 AND n=1`); n != 1 {
		t.Errorf("container row: %d", n)
	}
	verifyEmpty(t, s, "day 1")

	// the next day, then a gap of two days: the missed days stay empty
	*clock = clock.Add(24 * time.Hour)
	if wrote, err := s.SnapshotDaily(ctx); err != nil || !wrote {
		t.Fatalf("day 2: %v %v", wrote, err)
	}
	*clock = clock.Add(3 * 24 * time.Hour)
	if wrote, err := s.SnapshotDaily(ctx); err != nil || !wrote {
		t.Fatalf("day 5: %v %v", wrote, err)
	}
	if wrote, err := s.SnapshotDaily(ctx); err != nil || wrote {
		t.Fatalf("day 5 again: %v %v", wrote, err)
	}
	for d, want := range map[int64]bool{day1: true, day1 + 1: true, day1 + 2: false, day1 + 3: false, day1 + 4: true} {
		if got := hcount(t, s, `SELECT COUNT(*) FROM daily_counts WHERE day=?`, d) > 0; got != want {
			t.Errorf("day %+d has a snapshot: %v, want %v", d-day1, got, want)
		}
		if got := hcount(t, s, `SELECT COUNT(*) FROM daily_host_counts WHERE day=?`, d) > 0; got != want {
			t.Errorf("day %+d has host counts: %v, want %v", d-day1, got, want)
		}
	}
	// the clock going backwards does not write an older day
	*clock = clock.Add(-48 * time.Hour)
	if wrote, err := s.SnapshotDaily(ctx); err != nil || wrote {
		t.Fatalf("backwards: %v %v", wrote, err)
	}
	if n := hcount(t, s, `SELECT COUNT(*) FROM history_state WHERE k='recording_since'`); n != 1 {
		t.Errorf("recording_since rows: %d", n)
	}
	verifyEmpty(t, s, "after gap")
}

func TestHistoryDailyDisabled(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	seedCounts(t, s)
	if wrote, err := s.SnapshotDaily(ctx); err != nil || wrote {
		t.Fatalf("snapshot: %v %v", wrote, err)
	}
	hx(t, s, `INSERT INTO daily_host_counts(day,host_id,loc,tier_rank,sevrank,hasfix,n) VALUES (1,1,0,0,0,0,1)`)
	hx(t, s, `INSERT INTO finding_life(host_id,ecosystem,vuln_id,gs,pkg,installed,sevrank,tier_rank,tier_at,fixed_version,opened_at,opened_after,present_since,closed_at,reason)
	  VALUES (1,'deb','CVE-1','p','p','1',0,0,1,'',1,0,0,2,3)`)
	p, err := s.PruneHistory(ctx)
	if err != nil || p != (HistoryPruned{}) {
		t.Fatalf("prune: %+v %v", p, err)
	}
	if hcount(t, s, `SELECT COUNT(*) FROM daily_counts`) != 0 || hcount(t, s, `SELECT COUNT(*) FROM finding_life`) != 1 ||
		hcount(t, s, `SELECT COUNT(*) FROM daily_host_counts`) != 1 {
		t.Fatal("a disabled history job wrote or deleted rows")
	}
	if err := s.ReplaceKEV(ctx, []KEVRow{{CVE: "CVE-1", DateAdded: "2024-01-01"}}, "d"); err != nil {
		t.Fatal(err)
	}
	if hcount(t, s, `SELECT COUNT(*) FROM cve_flag_history`) != 0 {
		t.Fatal("KEV history written while disabled")
	}
}

func TestHistoryPrune(t *testing.T) {
	t.Parallel()
	s, clock := histClock(t, HistoryOptions{RetainFindings: 100 * 24 * time.Hour, RetainDailyHostCounts: 30 * 24 * time.Hour, PruneBatch: 2})
	ctx := context.Background()
	now := clock.Unix()
	old, recent := now-101*86400, now-99*86400
	life := func(vuln string, closed any, reason any) {
		hx(t, s, `INSERT INTO finding_life(host_id,ecosystem,vuln_id,gs,pkg,installed,sevrank,tier_rank,tier_at,fixed_version,opened_at,opened_after,present_since,closed_at,reason)
		  VALUES (1,'deb',?,'p','p','1',0,0,1,'',1,0,0,?,?)`, vuln, closed, reason)
	}
	for i := 0; i < 5; i++ { // five old closed lives: batches of two, two and one
		life("CVE-OLD"+string(rune('A'+i)), old, 3)
	}
	life("CVE-RECENT", recent, 3)
	life("CVE-OPEN", nil, nil) // open since a long time: never pruned
	hx(t, s, `INSERT INTO hist_hosts(id,name,zabbix_id,first_seen) VALUES (1,'h','1',1)`)
	hx(t, s, `INSERT INTO hist_digests(id,digest,repo,first_seen,retired_at) VALUES (1,'d1','r',1,?), (2,'d2','r',1,?), (3,'d3','r',1,NULL)`, old, recent)
	for d := 1; d <= 3; d++ {
		for _, v := range []string{"CVE-1", "CVE-2", "CVE-3"} {
			hx(t, s, `INSERT INTO image_life(digest_id,vuln_id,pkg,installed,sevrank,tier_rank,tier_at,fixed_version,opened_at,initial) VALUES (?,?,'p','1',0,0,1,'',1,1)`, d, v)
		}
	}
	nowDay := histDay(now)
	var monday, tuesday int64
	for d := nowDay - 40; monday == 0 || tuesday == 0; d-- { // days before the daily window
		if (d+3)%7 == 0 && monday == 0 {
			monday = d
		}
		if (d+3)%7 == 1 && tuesday == 0 {
			tuesday = d
		}
	}
	old5 := []int64{tuesday, nowDay - 45, nowDay - 46, nowDay - 47, nowDay - 48}
	oldNonMonday := 0
	for _, d := range old5 {
		if (d+3)%7 != 0 {
			oldNonMonday++
		}
	}
	for _, d := range append([]int64{monday, nowDay - 20}, old5...) {
		hx(t, s, `INSERT INTO daily_host_counts(day,host_id,loc,tier_rank,sevrank,hasfix,n) VALUES (?,1,0,0,0,0,1) ON CONFLICT DO NOTHING`, d)
	}
	rows := hcount(t, s, `SELECT COUNT(*) FROM daily_host_counts`)

	p, err := s.PruneHistory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p.FindingLives != 5 || p.ImageLives != 3 || p.DailyHostRows != int64(oldNonMonday) {
		t.Errorf("pruned %+v, want 5 lives, 3 image lives, %d daily rows", p, oldNonMonday)
	}
	if n := hcount(t, s, `SELECT COUNT(*) FROM finding_life`); n != 2 {
		t.Errorf("finding_life left: %d", n)
	}
	if n := hcount(t, s, `SELECT COUNT(*) FROM finding_life WHERE closed_at IS NULL`); n != 1 {
		t.Error("the open life was pruned")
	}
	if n := hcount(t, s, `SELECT COUNT(*) FROM image_life WHERE digest_id=1`); n != 0 {
		t.Errorf("lives of the long retired digest left: %d", n)
	}
	if n := hcount(t, s, `SELECT COUNT(*) FROM image_life WHERE digest_id IN (2,3)`); n != 6 {
		t.Errorf("lives of recent and active digests: %d", n)
	}
	if n := hcount(t, s, `SELECT COUNT(*) FROM daily_host_counts`); n != rows-oldNonMonday {
		t.Errorf("daily_host_counts %d, want %d", n, rows-oldNonMonday)
	}
	if n := hcount(t, s, `SELECT COUNT(*) FROM daily_host_counts WHERE day IN (?,?)`, monday, nowDay-20); n != 2 {
		t.Errorf("Monday and recent day kept: %d", n)
	}
	if p, err := s.PruneHistory(ctx); err != nil || p != (HistoryPruned{}) {
		t.Errorf("second run: %+v %v", p, err)
	}
}

func TestHistoryKEVFlags(t *testing.T) {
	t.Parallel()
	s, clock := histClock(t, HistoryOptions{})
	ctx := context.Background()
	kev := func(ids ...string) {
		t.Helper()
		var rows []KEVRow
		for _, id := range ids {
			rows = append(rows, KEVRow{CVE: id, DateAdded: "2024-01-01"})
		}
		if err := s.ReplaceKEV(ctx, rows, "d"); err != nil {
			t.Fatal(err)
		}
	}
	t0 := clock.Unix()
	kev("CVE-A", "CVE-B")
	kev("CVE-A", "CVE-B") // unchanged: no row
	if n := hcount(t, s, `SELECT COUNT(*) FROM cve_flag_history`); n != 2 {
		t.Fatalf("rows: %d", n)
	}
	verifyEmpty(t, s, "kev 1")
	*clock = clock.Add(time.Hour)
	kev("CVE-B", "CVE-C")
	if n := hcount(t, s, `SELECT COUNT(*) FROM cve_flag_history WHERE vuln_id='CVE-A' AND from_at=? AND to_at=?`, t0, t0+3600); n != 1 {
		t.Error("CVE-A interval not closed")
	}
	if n := hcount(t, s, `SELECT COUNT(*) FROM cve_flag_history WHERE vuln_id='CVE-C' AND from_at=? AND to_at IS NULL`, t0+3600); n != 1 {
		t.Error("CVE-C interval not opened")
	}
	if n := hcount(t, s, `SELECT COUNT(*) FROM cve_flag_history WHERE vuln_id='CVE-B' AND to_at IS NULL AND from_at=?`, t0); n != 1 {
		t.Error("CVE-B interval changed")
	}
	// A returns later: a new interval, the old one stays
	*clock = clock.Add(time.Hour)
	kev("CVE-A", "CVE-B", "CVE-C")
	if n := hcount(t, s, `SELECT COUNT(*) FROM cve_flag_history WHERE vuln_id='CVE-A'`); n != 2 {
		t.Errorf("CVE-A intervals: %d", n)
	}
	verifyEmpty(t, s, "kev 2")
	// the feed is switched off: every open interval closes
	if err := s.ClearFeed(ctx, FeedKEV); err != nil {
		t.Fatal(err)
	}
	if n := hcount(t, s, `SELECT COUNT(*) FROM cve_flag_history WHERE to_at IS NULL`); n != 0 {
		t.Errorf("open intervals after clear: %d", n)
	}
	verifyEmpty(t, s, "kev cleared")
}

// histBase is a consistent set of hand-inserted history rows on one host.
func histBase(t *testing.T) (*Store, int64) {
	t.Helper()
	s, clock := histClock(t, HistoryOptions{})
	ctx := context.Background()
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "h1", ZabbixID: "1"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveImageScan(ctx, "sha256:aa", "reg/a@sha256:aa", "db", 0, nil); err != nil {
		t.Fatal(err)
	}
	var host, dg int64
	if err := s.db.QueryRow(`SELECT id FROM hist_hosts WHERE name='h1'`).Scan(&host); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow(`SELECT id FROM hist_digests WHERE digest='sha256:aa'`).Scan(&dg); err != nil {
		t.Fatal(err)
	}
	// start from empty history tables, whatever the hooks wrote
	for _, q := range []string{`DELETE FROM pkg_changes`, `DELETE FROM host_events`, `DELETE FROM finding_life`, `DELETE FROM image_life`,
		`DELETE FROM container_deploy`, `DELETE FROM daily_host_activity`, `DELETE FROM daily_counts`, `DELETE FROM daily_host_counts`,
		`DELETE FROM history_state`, `DELETE FROM pkg_last_good`, `DELETE FROM cve_flag_history`} {
		hx(t, s, q)
	}
	hx(t, s, `UPDATE hist_hosts SET pkg_gap_since=NULL WHERE id=?`, host)
	// scan limits: nothing may be closed, so open lives need no finding group
	hx(t, s, `INSERT OR REPLACE INTO scan_state(host,input_hash,db_version,scanned_at,ok,error,limits) VALUES ('h1','x','d','x',1,'','os-eol')`)
	t0 := clock.Unix()
	hx(t, s, `INSERT INTO pkg_changes(id,host_id,kind,name,arch,source_name,old_version,new_version,observed_at,window_from,window_to,fixed_count)
	  VALUES (1,?,'deb','libx','amd64','libx','1','2',?,?,?,1)`, host, t0-3600, t0-7200, t0-3600)
	life := func(id int64, vuln string, opened int64, closed, reason, change any) {
		hx(t, s, `INSERT INTO finding_life(id,host_id,ecosystem,vuln_id,gs,pkg,installed,sevrank,tier_rank,tier_at,fixed_version,opened_at,opened_after,present_since,closed_at,closed_after,reason,pkg_change_id)
		  VALUES (?,?,'deb',?,'libx','libx','1',1,1,?,'2',?,0,0,?,?,?,?)`, id, host, vuln, opened, opened, closed, closed, reason, change)
	}
	life(1, "CVE-1", t0-3*86400, t0-3600, 1, 1)
	life(2, "CVE-2", t0-2*86400, nil, nil, nil)
	life(3, "CVE-3", t0-4*86400, t0-2*86400, 3, nil)
	hx(t, s, `INSERT INTO image_life(digest_id,vuln_id,pkg,installed,sevrank,tier_rank,tier_at,fixed_version,opened_at,initial,closed_at,reason) VALUES (?,'CVE-9','z','1',0,0,?,'',?,1,?,3)`, dg, t0-86400, t0-86400, t0-3600)
	hx(t, s, `INSERT INTO container_deploy(host_id,container,digest_id,image_ref,from_at,from_after,to_at,to_after,prev_digest_id) VALUES (?,'c',?,'reg/a',?,?,NULL,NULL,0)`, host, dg, t0-7200, t0-10800)
	hx(t, s, `INSERT INTO host_events(host_id,at,until_at,kind) VALUES (?,?,?,'gap_scan')`, host, t0-5000, t0-4000)
	// activity as the events above would have counted it (written out by hand)
	type act struct{ day, pkg, opened, fixed, removed, dbc, deploys int64 }
	acts := map[int64]*act{}
	at := func(ts int64) *act {
		d := histDay(ts)
		if acts[d] == nil {
			acts[d] = &act{day: d}
		}
		return acts[d]
	}
	at(t0-3600).pkg++
	at(t0-3*86400).opened++
	at(t0-3600).fixed++
	at(t0-2*86400).opened++
	at(t0-4*86400).opened++
	at(t0-2*86400).dbc++
	at(t0-7200).deploys++
	for _, a := range acts {
		hx(t, s, `INSERT INTO daily_host_activity(day,host_id,pkg_changed,opened,fixed,removed,db_closed,deploys) VALUES (?,?,?,?,?,?,?,?)`,
			a.day, host, a.pkg, a.opened, a.fixed, a.removed, a.dbc, a.deploys)
	}
	return s, host
}

func TestHistoryVerifyConsistent(t *testing.T) {
	t.Parallel()
	s, _ := histBase(t)
	verifyEmpty(t, s, "base")
	s.SetHistory(HistoryOptions{}) // disabled: same answer
	verifyEmpty(t, s, "base disabled")
}

func TestHistoryVerifyBroken(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	lifeSQL := `INSERT INTO finding_life(host_id,ecosystem,vuln_id,gs,pkg,installed,sevrank,tier_rank,tier_at,fixed_version,opened_at,opened_after,present_since)
	  VALUES (?,'deb','CVE-2','libx','libx','1',1,1,1,'2',1,0,0)`
	imgSQL := `INSERT INTO image_life(digest_id,vuln_id,pkg,installed,sevrank,tier_rank,tier_at,fixed_version,opened_at,initial) SELECT id,?,'p','1',0,0,1,'',1,1 FROM hist_digests`
	cases := []struct {
		want string // substring of the violated invariant
		mut  func(t *testing.T, s *Store, host int64)
	}{
		{"hosts without a matching live hist_hosts row", func(t *testing.T, s *Store, h int64) { hx(t, s, `UPDATE hist_hosts SET tenant_id='zz' WHERE id=?`, h) }},
		{"hist_hosts rows of missing hosts", func(t *testing.T, s *Store, h int64) {
			hx(t, s, `INSERT INTO hist_hosts(name,zabbix_id,first_seen) VALUES ('ghost','9',1)`)
		}},
		{"digests without a hist_digests row", func(t *testing.T, s *Store, h int64) { hx(t, s, `DELETE FROM hist_digests`) }},
		{"hist_digests: scan times out of order", func(t *testing.T, s *Store, h int64) {
			hx(t, s, `UPDATE hist_digests SET first_scan_at=10, scan_ok_at=5`)
		}},
		{"finding_life with an unknown host_id", func(t *testing.T, s *Store, h int64) { hx(t, s, `UPDATE finding_life SET host_id=999 WHERE id=3`) }},
		{"pkg_changes with an unknown host_id", func(t *testing.T, s *Store, h int64) { hx(t, s, `UPDATE pkg_changes SET host_id=999`) }},
		{"pkg_last_good with an unknown host_id", func(t *testing.T, s *Store, h int64) {
			hx(t, s, `INSERT INTO pkg_last_good VALUES (999,'deb','a','amd64','1','a')`)
		}},
		{"host_events with an unknown host_id", func(t *testing.T, s *Store, h int64) { hx(t, s, `UPDATE host_events SET host_id=999`) }},
		{"container_deploy with an unknown host_id", func(t *testing.T, s *Store, h int64) { hx(t, s, `UPDATE container_deploy SET host_id=999`) }},
		{"container_deploy with an unknown digest_id", func(t *testing.T, s *Store, h int64) { hx(t, s, `UPDATE container_deploy SET digest_id=999`) }},
		{"image_life with an unknown digest_id", func(t *testing.T, s *Store, h int64) { hx(t, s, `UPDATE image_life SET digest_id=999`) }},
		{"image_transitions with an unknown digest_id", func(t *testing.T, s *Store, h int64) {
			hx(t, s, `INSERT INTO image_transitions VALUES (998,999,0,0,1)`)
		}},
		{"daily_host_counts with an unknown host_id", func(t *testing.T, s *Store, h int64) {
			hx(t, s, `INSERT INTO daily_host_counts VALUES (1,999,0,0,0,0,1)`)
		}},
		{"daily_host_activity with an unknown host_id", func(t *testing.T, s *Store, h int64) {
			hx(t, s, `INSERT INTO daily_host_activity(day,host_id,opened) VALUES (1,999,1)`)
		}},
		{"finding_life: duplicate open life", func(t *testing.T, s *Store, h int64) {
			hx(t, s, `DROP INDEX fl_open`)
			hx(t, s, lifeSQL, h)
		}},
		{"finding_life: open life with closing fields", func(t *testing.T, s *Store, h int64) { hx(t, s, `UPDATE finding_life SET reason=1 WHERE id=2`) }},
		{"finding_life: closed life without a valid reason", func(t *testing.T, s *Store, h int64) { hx(t, s, `UPDATE finding_life SET reason=9 WHERE id=3`) }},
		{"finding_life: closed before opened", func(t *testing.T, s *Store, h int64) {
			hx(t, s, `UPDATE finding_life SET closed_at=opened_at-1 WHERE id=3`)
		}},
		{"finding_life: opened_after later", func(t *testing.T, s *Store, h int64) {
			hx(t, s, `UPDATE finding_life SET opened_after=opened_at+1 WHERE id=3`)
		}},
		{"finding_life: closed_after later", func(t *testing.T, s *Store, h int64) {
			hx(t, s, `UPDATE finding_life SET closed_after=closed_at+1 WHERE id=3`)
		}},
		{"finding_life: invalid severity", func(t *testing.T, s *Store, h int64) { hx(t, s, `UPDATE finding_life SET sevrank=7 WHERE id=3`) }},
		{"finding_life: fixed without a package change of that host", func(t *testing.T, s *Store, h int64) {
			hx(t, s, `UPDATE finding_life SET pkg_change_id=NULL WHERE id=1`)
		}},
		{"finding_life: fixed without a package change of that host", func(t *testing.T, s *Store, h int64) {
			hx(t, s, `INSERT INTO hist_hosts(id,name,zabbix_id,first_seen) VALUES (?,'other','7',1)`, h+1000)
			hx(t, s, `UPDATE pkg_changes SET host_id=?`, h+1000)
		}},
		{"finding_life: package change on a life that was not fixed", func(t *testing.T, s *Store, h int64) { hx(t, s, `UPDATE finding_life SET pkg_change_id=1 WHERE id=3`) }},
		{"pkg_changes: fixed_count below", func(t *testing.T, s *Store, h int64) { hx(t, s, `UPDATE pkg_changes SET fixed_count=0`) }},
		{"finding_groups without an open finding_life", func(t *testing.T, s *Store, h int64) {
			if err := s.SaveScan(ctx, "h1", "y", "db", []Finding{{Pkg: "p", Installed: "1", VulnID: "CVE-77", Severity: "HIGH", Status: "affected"}}); err != nil {
				t.Fatal(err)
			}
			hx(t, s, `DELETE FROM finding_life WHERE vuln_id='CVE-77'`)
			hx(t, s, `UPDATE scan_state SET limits='os-eol'`)
		}},
		{"missed close", func(t *testing.T, s *Store, h int64) { hx(t, s, `UPDATE scan_state SET limits=''`) }},
		{"host_events: until_at before at", func(t *testing.T, s *Store, h int64) { hx(t, s, `UPDATE host_events SET until_at=at-1`) }},
		{"host_events: more than one open gap", func(t *testing.T, s *Store, h int64) {
			hx(t, s, `INSERT INTO host_events(host_id,at,kind) VALUES (?,1,'gap_scan'), (?,2,'gap_scan')`, h, h)
		}},
		{"hist_hosts: pkg_gap_since without", func(t *testing.T, s *Store, h int64) { hx(t, s, `UPDATE hist_hosts SET pkg_gap_since=5 WHERE id=?`, h) }},
		{"host_events: open gap_inventory event without pkg_gap_since", func(t *testing.T, s *Store, h int64) {
			hx(t, s, `INSERT INTO host_events(host_id,at,kind) VALUES (?,1,'gap_inventory')`, h)
		}},
		{"pkg_last_good rows of a host without", func(t *testing.T, s *Store, h int64) {
			hx(t, s, `INSERT INTO pkg_last_good VALUES (?,'deb','a','amd64','1','a')`, h)
		}},
		{"pkg_changes: window or version shape", func(t *testing.T, s *Store, h int64) { hx(t, s, `UPDATE pkg_changes SET new_version=old_version`) }},
		{"pkg_changes: link without an approval", func(t *testing.T, s *Store, h int64) { hx(t, s, `UPDATE pkg_changes SET link=1`) }},
		{"container_deploy: duplicate open", func(t *testing.T, s *Store, h int64) {
			hx(t, s, `DROP INDEX cd_open`)
			hx(t, s, `INSERT INTO container_deploy(host_id,container,digest_id,image_ref,from_at,from_after) SELECT host_id,container,digest_id,image_ref,from_at,from_after FROM container_deploy`)
		}},
		{"container_deploy: closed before opened", func(t *testing.T, s *Store, h int64) {
			hx(t, s, `UPDATE container_deploy SET to_at=from_at-1, to_after=1`)
		}},
		{"containers of live hosts without an open container_deploy", func(t *testing.T, s *Store, h int64) {
			hx(t, s, `INSERT INTO containers(host,name,image_ref,image_digest,compose_project,state) VALUES ('h1','other','reg/a','sha256:aa','','running')`)
		}},
		{"image_life: duplicate open", func(t *testing.T, s *Store, h int64) {
			hx(t, s, `DROP INDEX il_open`)
			hx(t, s, imgSQL, "CVE-V")
			hx(t, s, imgSQL, "CVE-V")
		}},
		{"image_life: closed life without reason 3", func(t *testing.T, s *Store, h int64) { hx(t, s, `UPDATE image_life SET reason=1`) }},
		{"image_life: invalid severity, tier or initial flag", func(t *testing.T, s *Store, h int64) { hx(t, s, `UPDATE image_life SET initial=2`) }},
		{"image_findings without an open image_life", func(t *testing.T, s *Store, h int64) {
			if err := s.SaveImageScan(ctx, "sha256:aa", "reg/a@sha256:aa", "db", 0, []Finding{{Pkg: "q", Installed: "1", VulnID: "CVE-5", Severity: "LOW", Status: "affected"}}); err != nil {
				t.Fatal(err)
			}
			hx(t, s, `DELETE FROM image_life WHERE vuln_id='CVE-5' AND closed_at IS NULL`)
		}},
		{"open image_life without an image finding", func(t *testing.T, s *Store, h int64) {
			hx(t, s, imgSQL, "CVE-6")
		}},
		{"cve_flag_history: to_at before from_at", func(t *testing.T, s *Store, h int64) {
			hx(t, s, `INSERT INTO cve_flag_history VALUES ('CVE-A','kev',10,5)`)
		}},
		{"cve_flag_history: overlapping", func(t *testing.T, s *Store, h int64) {
			hx(t, s, `INSERT INTO cve_flag_history VALUES ('CVE-A','kev',10,20), ('CVE-A','kev',15,NULL)`)
		}},
		{"KEV catalogue differs", func(t *testing.T, s *Store, h int64) {
			if err := s.ReplaceKEV(ctx, []KEVRow{{CVE: "CVE-A"}}, "d"); err != nil {
				t.Fatal(err)
			}
			hx(t, s, `INSERT INTO kev(cve,date_added,ransomware,vendor_project,product) VALUES ('CVE-B','x',0,'','')`)
		}},
		{"daily tables: empty or negative", func(t *testing.T, s *Store, h int64) {
			hx(t, s, `INSERT INTO daily_counts VALUES (1,'*',0,0,0,0,0)`)
			hx(t, s, `INSERT INTO history_state VALUES ('last_snapshot_day','5')`)
		}},
		{"daily_counts: a day after last_snapshot_day", func(t *testing.T, s *Store, h int64) {
			hx(t, s, `INSERT INTO daily_counts VALUES (9999999,'*',0,0,0,0,1)`)
			hx(t, s, `INSERT INTO history_state VALUES ('last_snapshot_day','5')`)
		}},
		{"daily_counts and daily_host_counts totals differ", func(t *testing.T, s *Store, h int64) {
			d := histDay(s.histNow())
			hx(t, s, `INSERT INTO daily_counts VALUES (?,'*',0,0,0,0,3)`, d)
			hx(t, s, `INSERT INTO daily_host_counts VALUES (?,?,0,0,0,0,2)`, d, h)
			hx(t, s, `INSERT INTO history_state VALUES ('last_snapshot_day',?)`, d)
		}},
		{"daily_host_counts: non-Monday rows older", func(t *testing.T, s *Store, h int64) {
			d := histDay(s.histNow()) - 500
			for (d+3)%7 == 0 {
				d--
			}
			hx(t, s, `INSERT INTO daily_host_counts VALUES (?,?,0,0,0,0,1)`, d, h)
		}},
		{"daily_host_activity differs", func(t *testing.T, s *Store, h int64) {
			hx(t, s, `UPDATE daily_host_activity SET opened=opened+1 WHERE opened>0`)
		}},
		{"daily_host_activity differs", func(t *testing.T, s *Store, h int64) {
			hx(t, s, `DELETE FROM daily_host_activity WHERE deploys>0`)
		}},
		{"daily_host_activity differs", func(t *testing.T, s *Store, h int64) {
			hx(t, s, `INSERT INTO daily_host_activity(day,host_id,fixed) VALUES (?,?,4)`, histDay(s.histNow())-1, h)
		}},
	}
	for i, c := range cases {
		t.Run(fmt.Sprintf("%02d %s", i, strings.NewReplacer("#", "", ":", "").Replace(c.want)), func(t *testing.T) {
			s, host := histBase(t)
			c.mut(t, s, host)
			bad, err := s.VerifyHistory(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, b := range bad {
				if strings.Contains(b, c.want) {
					return
				}
			}
			t.Fatalf("not reported (%q); got %v", c.want, bad)
		})
	}
}
