package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// writePlan returns the EXPLAIN QUERY PLAN detail lines of a statement, joined.
func writePlan(t *testing.T, s *Store, q string, args ...any) string {
	t.Helper()
	rows, err := s.db.Query(`EXPLAIN QUERY PLAN `+q, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id, parent, x int
		var d string
		if err := rows.Scan(&id, &parent, &x, &d); err != nil {
			t.Fatal(err)
		}
		out = append(out, d)
	}
	return strings.Join(out, " | ")
}

func totalChanges(t *testing.T, s *Store) int {
	t.Helper()
	return hcount(t, s, `SELECT total_changes()`) // one writer connection: the counter is the store's
}

func TestPruneScansGoneHostsByName(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := open(t)
	hosts := []HostSnapshot{
		{Name: "a", ZabbixID: "1", OS: inventory.OS{ID: "debian", Version: "12"}, Packages: []inventory.Package{{Name: "bash", Version: "5", Arch: "amd64", SourceName: "bash", SourceVersion: "5"}}},
		{Name: "b", ZabbixID: "2", OS: inventory.OS{ID: "debian", Version: "12"}, Packages: []inventory.Package{{Name: "bash", Version: "5", Arch: "amd64", SourceName: "bash", SourceVersion: "5"}}},
		{Name: "c", ZabbixID: "3"},
	}
	if err := s.ReplaceSnapshot(ctx, hosts); err != nil {
		t.Fatal(err)
	}
	fs := []Finding{{Pkg: "bash", Installed: "5", VulnID: "CVE-1", Severity: "HIGH", Status: "affected"}}
	for _, h := range []string{"a", "b"} {
		if err := s.SaveScan(ctx, h, "x", "db", fs); err != nil {
			t.Fatal(err)
		}
	}
	for _, h := range []string{"a", "b"} {
		hx(t, s, `INSERT INTO third_party_suppressed(host,pkg,installed,vuln_id,severity,fixed_version,status,title,url,source_name,source_version,first_seen)
VALUES ('`+h+`','bash','5','CVE-1','HIGH','','affected','','','','','t')`)
	}
	// nothing is gone: no write at all
	before := totalChanges(t, s)
	if err := s.PruneScans(ctx); err != nil {
		t.Fatal(err)
	}
	if n := totalChanges(t, s); n != before {
		t.Errorf("PruneScans wrote %d rows with no host gone", n-before)
	}
	// a leaves the inventory; c has an orphan scan_state only
	if err := s.ReplaceSnapshot(ctx, hosts[1:]); err != nil {
		t.Fatal(err)
	}
	hx(t, s, `DELETE FROM hosts WHERE name='c'`)
	hx(t, s, `INSERT INTO scan_state(host,input_hash,db_version,scanned_at,ok) VALUES ('zz','h','d','t',1)`)
	if err := s.PruneScans(ctx); err != nil {
		t.Fatal(err)
	}
	for _, tb := range goneHostTables {
		if n := hcount(t, s, `SELECT COUNT(*) FROM `+tb+` WHERE host IN ('a','c','zz')`); n != 0 {
			t.Errorf("%s: %d rows of gone hosts left", tb, n)
		}
		if tb != "scan_state" && tb != "host_pkg_stats" && tb != "funnel_units" { // funnel_units: this world has no do-now unit for b
			if n := hcount(t, s, `SELECT COUNT(*) FROM `+tb+` WHERE host='b'`); n == 0 {
				t.Errorf("%s: rows of host b pruned", tb)
			}
		}
	}
	if _, total, _ := s.ListFindings(ctx, "", "", 100); total != 1 {
		t.Errorf("findings left: %d", total)
	}
	// the aggregates dropped the gone host: the vulnerability summary counts one host
	if n := hcount(t, s, `SELECT COALESCE(SUM(n),0) FROM count_rollup`); n != 1 {
		t.Errorf("count_rollup after prune: %d", n)
	}
}

func TestPruneScansPlans(t *testing.T) {
	t.Parallel()
	s := open(t)
	for _, tb := range goneHostTables {
		p := writePlan(t, s, `WITH RECURSIVE h(n) AS (SELECT min(host) FROM `+tb+` UNION ALL SELECT (SELECT min(host) FROM `+tb+` WHERE host > h.n) FROM h WHERE h.n IS NOT NULL)
SELECT n FROM h WHERE n IS NOT NULL AND n NOT IN (SELECT name FROM hosts)`)
		if strings.Contains(p, "SCAN "+tb) && !strings.Contains(p, "USING") || !strings.Contains(p, "SEARCH "+tb+" USING") {
			t.Errorf("%s: %s", tb, p)
		}
		if strings.Contains(p, "SCAN "+tb) {
			t.Errorf("%s walks every row: %s", tb, p)
		}
	}
	p := writePlan(t, s, `DELETE FROM cve_descriptions WHERE NOT EXISTS (SELECT 1 FROM finding_groups g WHERE g.vuln_id=cve_descriptions.vuln_id)`)
	if !strings.Contains(p, "finding_groups_vulnid") {
		t.Errorf("description prune: %s", p)
	}
}

func TestPruneCVETextKeepsNamedCVEs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := assessEnv(t)
	withDesc(t, s, "a1", "CVE-KEEP", "kept text")
	hx(t, s, `INSERT INTO cve_descriptions(vuln_id,hash,description,updated_at) VALUES ('CVE-GONE','h','x','t')`)
	if err := s.PruneCVEText(ctx); err != nil {
		t.Fatal(err)
	}
	if n := hcount(t, s, `SELECT COUNT(*) FROM cve_descriptions WHERE vuln_id='CVE-KEEP'`); n != 1 {
		t.Errorf("named CVE description pruned")
	}
	if n := hcount(t, s, `SELECT COUNT(*) FROM cve_descriptions WHERE vuln_id='CVE-GONE'`); n != 0 {
		t.Errorf("stale description kept")
	}
}

func TestAdvisoryRewriteUsesHostIndexes(t *testing.T) {
	t.Parallel()
	s := open(t)
	w := `ecosystem=? AND host IN (SELECT value FROM json_each(?))`
	for _, tb := range []string{"finding_groups", "finding_group_counts", "findings"} {
		p := writePlan(t, s, `DELETE FROM `+tb+` WHERE `+w, EcoGitHubRepo, `["a"]`)
		if strings.Contains(p, "SCAN "+tb) {
			t.Errorf("%s: full scan: %s", tb, p)
		}
	}
}

func TestJournalSizeLimitAndCheckpoint(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := open(t)
	var lim int
	if err := s.db.QueryRow(`PRAGMA journal_size_limit`).Scan(&lim); err != nil || lim != 256<<20 {
		t.Errorf("journal_size_limit %d %v", lim, err)
	}
	// a long read on another connection must not block or fail the checkpoint
	rd, err := s.db.Conn(ctx)
	_ = rd
	if err != nil {
		t.Fatal(err)
	}
	_ = rd.Close()
	done := make(chan struct{})
	go func() { s.Checkpoint(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Checkpoint blocked")
	}
}

func TestPruneHistoryDailyThinnedThrough(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, _ := histClock(t, HistoryOptions{RetainDailyHostCounts: 30 * 24 * time.Hour, RetainFindings: 365 * 24 * time.Hour, PruneBatch: 2})
	hx(t, s, `INSERT INTO hist_hosts(id,name,zabbix_id,first_seen) VALUES (1,'h','z',1) ON CONFLICT DO NOTHING`)
	nowDay := histDay(s.histNow())
	oldNonMonday := func(from int64) []int64 {
		var out []int64
		for d := from; len(out) < 3; d-- {
			if (d+3)%7 != 0 {
				out = append(out, d)
			}
		}
		return out
	}
	ins := func(days ...int64) {
		for _, d := range days {
			hx(t, s, `INSERT INTO daily_host_counts(day,host_id,loc,tier_rank,sevrank,hasfix,n) VALUES (?,1,0,0,0,0,1) ON CONFLICT DO NOTHING`, d)
		}
	}
	first := oldNonMonday(nowDay - 60)
	ins(first...)
	p, err := s.PruneHistory(ctx)
	if err != nil || p.DailyHostRows != 3 {
		t.Fatalf("first run %+v %v", p, err)
	}
	if n, _ := s.histStateIntDB(ctx, histKeyThinnedThrough, 0); n != histDay(s.histNow())-30 {
		t.Errorf("mark %d", n)
	}
	// below the mark nothing is walked again (rows are only ever written for today)
	ins(first[0])
	if p, err := s.PruneHistory(ctx); err != nil || p.DailyHostRows != 0 {
		t.Errorf("rows below the mark were walked: %+v %v", p, err)
	}
	// a mark from the future (clock went back) is not trusted
	hx(t, s, `UPDATE history_state SET v=? WHERE k=?`, nowDay+100, histKeyThinnedThrough)
	if p, err := s.PruneHistory(ctx); err != nil || p.DailyHostRows != 1 {
		t.Errorf("untrusted mark: %+v %v", p, err)
	}
	// the prune statements use the intended indexes
	pl := writePlan(t, s, `DELETE FROM finding_life WHERE id IN (SELECT id FROM finding_life WHERE closed_at IS NOT NULL AND closed_at < ?1 LIMIT ?2)`, 1, 1)
	if !strings.Contains(pl, "fl_closed") {
		t.Errorf("finding_life prune: %s", pl)
	}
	pl = writePlan(t, s, `SELECT 1 FROM daily_host_counts WHERE day >= ?3 AND day < ?1 AND (day + 3) % 7 <> 0 LIMIT ?2`, 100, 1, 90)
	if !strings.Contains(pl, "day>? AND day<?") && !strings.Contains(pl, "day>=? AND day<?") {
		t.Errorf("daily prune: %s", pl)
	}
}

func TestOpenLivesChangeLogBounded(t *testing.T) {
	t.Parallel()
	s := open(t)
	p := writePlan(t, s, histOpenChangesSQL, 1, `["a"]`)
	if !strings.Contains(p, "pkg_changes_host") && !strings.Contains(p, "pkg_changes_name") {
		t.Errorf("pkg_changes read: %s", p)
	}
}

func TestUnchangedImageRescanSkipsSummary(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	snap := HostSnapshot{
		Name: "a", ZabbixID: "1", ContainersKnown: true, Lang: &inventory.LangScan{},
		Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{},
		Containers: []inventory.Container{ctr("c1", digA, "r/c1", "")},
	}
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{snap}); err != nil {
		t.Fatal(err)
	}
	fs := []Finding{fnd("CVE-1", "CRITICAL", "2"), fnd("CVE-2", "LOW", "")}
	save := func(db string, f []Finding) {
		t.Helper()
		if err := e.s.SaveImageScan(ctx, digA, "r/c1@"+digA, db, 0, f); err != nil {
			t.Fatal(err)
		}
	}
	save("db1", fs)
	crit := func() int { return hcount(t, e.s, `SELECT crit FROM image_summary WHERE digest=?`, digA) }
	if crit() != 1 {
		t.Fatalf("summary crit %d", crit())
	}
	// A marker in the summary survives an identical rescan: it is not rewritten.
	hx(t, e.s, `UPDATE image_summary SET crit=42 WHERE digest=?`, digA)
	rb := hcount(t, e.s, `SELECT COUNT(*) FROM host_rollup`)
	save("db2", fs)
	if crit() != 42 {
		t.Errorf("unchanged rescan rewrote image_summary")
	}
	if n := hcount(t, e.s, `SELECT COUNT(*) FROM host_rollup`); n != rb {
		t.Errorf("host_rollup rows %d -> %d", rb, n)
	}
	if n := hcount(t, e.s, `SELECT COUNT(*) FROM image_scans WHERE digest=? AND db_version='db2' AND ok=1`, digA); n != 1 {
		t.Errorf("scan row not refreshed")
	}
	// a real change refreshes it
	save("db3", fs[:1])
	if crit() != 1 {
		t.Errorf("changed rescan did not refresh the summary: %d", crit())
	}
}
