package store

import (
	"context"
	"fmt"
	"math/rand"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type lifeEnv struct {
	t     *testing.T
	s     *Store
	clock time.Time
	ctx   context.Context
}

func newLifeEnv(t *testing.T, hosts ...string) *lifeEnv {
	t.Helper()
	e := &lifeEnv{t: t, s: open(t), clock: time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC), ctx: context.Background()}
	e.s.now = func() time.Time { return e.clock }
	e.s.SetHistory(HistoryOptions{Enabled: true})
	e.snapshot(hosts...)
	return e
}

func (e *lifeEnv) snapshot(hosts ...string) {
	e.t.Helper()
	var hs []HostSnapshot
	for _, h := range hosts {
		hs = append(hs, HostSnapshot{Name: h, ZabbixID: "z-" + h}) // stable: a changed id is a new host
	}
	if err := e.s.ReplaceSnapshot(e.ctx, hs); err != nil {
		e.t.Fatal(err)
	}
}

func (e *lifeEnv) advance(d time.Duration) { e.clock = e.clock.Add(d) }

func lf(host, vuln, pkg, ver string) Finding {
	return Finding{Host: host, Pkg: pkg, Installed: ver, VulnID: vuln, Severity: "HIGH", SourceName: "src-" + pkg, SourceVersion: ver,
		AttackVector: "network", PrivRequired: "none", Impact: "code-exec", FixedVersion: "9.9"}
}

func (e *lifeEnv) scan(host string, replaceLang bool, limits []string, fs ...Finding) {
	e.t.Helper()
	if err := e.s.SaveScanLimits(e.ctx, host, "h", "v", fs, replaceLang, limits); err != nil {
		e.t.Fatal(err)
	}
}

func (e *lifeEnv) hostID(name string) int64 {
	e.t.Helper()
	id, _, _ := histHostRow(e.t, e.s, name)
	return id
}

func (e *lifeEnv) count(q string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.s.db.QueryRow(q, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// lifeCheck: the open lives of every present host equal the finding_groups keys
// (strict) or contain them (after a scan that could not judge everything).
func (e *lifeEnv) lifeCheck(step string, strict bool) {
	e.t.Helper()
	const keys = `SELECT d.name||'|'||ecosystem||'|'||vuln_id||'|'||gs FROM finding_groups g JOIN hist_hosts d ON d.name=g.host WHERE d.gone_at IS NULL GROUP BY 1`
	const lives = `SELECT d.name||'|'||l.ecosystem||'|'||l.vuln_id||'|'||l.gs FROM finding_life l JOIN hist_hosts d ON d.id=l.host_id
 WHERE l.closed_at IS NULL AND d.gone_at IS NULL GROUP BY 1`
	get := func(q string) map[string]bool {
		rows, err := e.s.db.Query(q)
		if err != nil {
			e.t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		m := map[string]bool{}
		for rows.Next() {
			var k string
			if err := rows.Scan(&k); err != nil {
				e.t.Fatal(err)
			}
			m[k] = true
		}
		return m
	}
	g, l := get(keys), get(lives)
	for k := range g {
		if !l[k] {
			e.t.Errorf("%s: group %s has no open life", step, k)
		}
	}
	if strict {
		for k := range l {
			if !g[k] {
				e.t.Errorf("%s: open life %s has no group", step, k)
			}
		}
	}
	if bad, err := e.s.VerifyHistory(e.ctx); err != nil || len(bad) > 0 {
		e.t.Errorf("%s: VerifyHistory: %v %v", step, bad, err)
	}
	if n := e.count(`SELECT COUNT(*) FROM (SELECT host_id, ecosystem, vuln_id, gs FROM finding_life WHERE closed_at IS NULL GROUP BY 1,2,3,4 HAVING COUNT(*)>1)`); n != 0 {
		e.t.Errorf("%s: %d keys with two open lives", step, n)
	}
}

func (e *lifeEnv) addChange(host, name, source, oldV, newV string, observed time.Time) int64 {
	e.t.Helper()
	res, err := e.s.db.Exec(`INSERT INTO pkg_changes(host_id,kind,name,arch,source_name,old_version,new_version,observed_at,window_from,window_to,approval_id)
 VALUES (?, 'deb', ?, 'amd64', ?, ?, ?, ?, ?, ?, 7)`, e.hostID(host), name, source, oldV, newV, observed.Unix(), observed.Add(-time.Hour).Unix(), observed.Unix())
	if err != nil {
		e.t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	if _, err := e.s.db.Exec(`INSERT INTO daily_host_activity(day,host_id,pkg_changed) VALUES (?,?,1) ON CONFLICT(day,host_id) DO UPDATE SET pkg_changed=pkg_changed+1`,
		histDay(observed.Unix()), e.hostID(host)); err != nil {
		e.t.Fatal(err)
	}
	return id
}

type lifeRec struct {
	ID                        int64
	Vuln, Installed           string
	Opened                    int64
	Closed, Reason, Change    *int64
	Appr, Flags               int64
	FixedTo, FixAt, ClosedAft *int64
}

func (e *lifeEnv) lives(host string) []lifeRec {
	e.t.Helper()
	rows, err := e.s.db.Query(`SELECT id, vuln_id, installed, opened_at, closed_at, reason, pkg_change_id, approval_id, flags, fixed_to, fix_at, closed_after
 FROM finding_life WHERE host_id=? ORDER BY id`, e.hostID(host))
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []lifeRec
	for rows.Next() {
		var r lifeRec
		if err := rows.Scan(&r.ID, &r.Vuln, &r.Installed, &r.Opened, &r.Closed, &r.Reason, &r.Change, &r.Appr, &r.Flags, &r.FixedTo, &r.FixAt, &r.ClosedAft); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func (e *lifeEnv) dump() string {
	e.t.Helper()
	var b strings.Builder
	for _, q := range []string{`SELECT * FROM finding_life ORDER BY id`, `SELECT * FROM host_events ORDER BY id`, `SELECT * FROM daily_host_activity ORDER BY day, host_id`,
		`SELECT * FROM pkg_changes ORDER BY id`} {
		rows, err := e.s.db.Query(q)
		if err != nil {
			e.t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			v := make([]any, len(cols))
			p := make([]any, len(cols))
			for i := range v {
				p[i] = &v[i]
			}
			if err := rows.Scan(p...); err != nil {
				e.t.Fatal(err)
			}
			fmt.Fprintln(&b, v...)
		}
		_ = rows.Close()
	}
	return b.String()
}

func TestLifeOpenFixedClose(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "h1")
	e.scan("h1", true, nil, lf("h1", "CVE-1", "libssl3", "1.0"), lf("h1", "CVE-2", "curl", "7.0"))
	e.lifeCheck("open", true)
	ls := e.lives("h1")
	if len(ls) != 2 || ls[0].Closed != nil || ls[0].Opened != e.clock.Unix() || ls[0].FixAt == nil || ls[0].Flags != 0 {
		t.Fatalf("lives %+v", ls)
	}
	if n := e.count(`SELECT opened FROM daily_host_activity`); n != 2 {
		t.Errorf("opened activity %d", n)
	}
	e.advance(time.Hour)
	first := e.clock
	e.scan("h1", true, nil, lf("h1", "CVE-1", "libssl3", "1.0"), lf("h1", "CVE-2", "curl", "7.0")) // unchanged
	e.advance(time.Hour)
	chg := e.addChange("h1", "libssl3", "src-libssl3", "1.0", "1.1", e.clock.Add(-10*time.Minute))
	e.scan("h1", true, nil, lf("h1", "CVE-2", "curl", "7.0"))
	e.lifeCheck("fixed", true)
	var fixed *lifeRec
	for _, r := range e.lives("h1") {
		if r.Vuln == "CVE-1" {
			r := r
			fixed = &r
		}
	}
	if fixed == nil || fixed.Closed == nil || *fixed.Closed != e.clock.Unix() || *fixed.Reason != lifeFixed || *fixed.Change != chg || fixed.Appr != 7 ||
		*fixed.ClosedAft != first.Unix() || *fixed.FixedTo != e.clock.Add(-10*time.Minute).Unix() {
		t.Fatalf("fixed life %+v", fixed)
	}
	if n := e.count(`SELECT fixed_count FROM pkg_changes WHERE id=?`, chg); n != 1 {
		t.Errorf("fixed_count %d", n)
	}
	if n := e.count(`SELECT fixed FROM daily_host_activity`); n != 1 {
		t.Errorf("fixed activity %d", n)
	}
	// db_change: the finding vanishes with no package change.
	e.advance(time.Hour)
	e.scan("h1", true, nil)
	for _, r := range e.lives("h1") {
		if r.Vuln == "CVE-2" && (r.Reason == nil || *r.Reason != lifeDBChange || r.Change != nil) {
			t.Errorf("db_change life %+v", r)
		}
	}
	e.lifeCheck("empty", true)
	// Removed package.
	e.scan("h1", true, nil, lf("h1", "CVE-3", "bash", "5.0"))
	e.advance(time.Hour)
	e.addChange("h1", "bash", "src-bash", "5.0", "", e.clock.Add(-time.Minute))
	e.scan("h1", true, nil)
	for _, r := range e.lives("h1") {
		if r.Vuln == "CVE-3" && (r.Reason == nil || *r.Reason != lifeRemoved || r.Change == nil) {
			t.Errorf("removed life %+v", r)
		}
	}
}

func TestLifeUpgradeStillVulnerableContinues(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "h1")
	e.scan("h1", true, nil, lf("h1", "CVE-1", "libssl3", "1.0"))
	id := e.lives("h1")[0].ID
	e.advance(time.Hour)
	e.addChange("h1", "libssl3", "src-libssl3", "1.0", "1.1", e.clock.Add(-time.Minute))
	e.scan("h1", true, nil, lf("h1", "CVE-1", "libssl3", "1.1"))
	ls := e.lives("h1")
	if len(ls) != 1 || ls[0].ID != id || ls[0].Closed != nil || ls[0].Installed != "1.1" {
		t.Fatalf("%+v", ls)
	}
	e.lifeCheck("upgrade", true)
}

func TestLifeLimitedScanClosesNothing(t *testing.T) {
	t.Parallel()
	for _, limit := range []string{LimitFindingsCapped, LimitFindingsRejected, LimitOSEOL, LimitOSUnknown} {
		e := newLifeEnv(t, "h1")
		e.scan("h1", true, nil, lf("h1", "CVE-1", "a", "1"), lf("h1", "CVE-2", "b", "1"))
		e.advance(time.Hour)
		e.scan("h1", true, []string{limit}, lf("h1", "CVE-1", "a", "1"), lf("h1", "CVE-3", "c", "1"))
		e.lifeCheck(limit, false)
		for _, r := range e.lives("h1") {
			if r.Closed != nil {
				t.Errorf("%s: closed %+v", limit, r)
			}
		}
		if n := e.count(`SELECT COUNT(*) FROM finding_life WHERE closed_at IS NULL`); n != 3 { // new one still opens
			t.Errorf("%s: %d open", limit, n)
		}
		e.advance(time.Hour)
		e.scan("h1", true, nil, lf("h1", "CVE-1", "a", "1"), lf("h1", "CVE-3", "c", "1"))
		e.lifeCheck(limit+" full", true)
		if n := e.count(`SELECT COUNT(*) FROM finding_life WHERE closed_at IS NOT NULL`); n != 1 {
			t.Errorf("%s: %d closed after the full scan", limit, n)
		}
	}
}

func TestLifeKeepLangClosesOnlyDeb(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "h1")
	py := lf("h1", "CVE-9", "requests", "2.0")
	py.Ecosystem = "pypi"
	e.scan("h1", true, nil, lf("h1", "CVE-1", "a", "1"), py)
	e.advance(time.Hour)
	e.scan("h1", false, nil)
	e.lifeCheck("keeplang", true)
	if n := e.count(`SELECT COUNT(*) FROM finding_life WHERE closed_at IS NULL`); n != 1 {
		t.Fatalf("%d open", n)
	}
	e.advance(time.Hour)
	e.scan("h1", true, []string{LimitLangTruncated})
	e.lifeCheck("truncated", false)
	if n := e.count(`SELECT COUNT(*) FROM finding_life WHERE closed_at IS NULL`); n != 1 {
		t.Fatalf("%d open after lang-truncated", n)
	}
	e.advance(time.Hour)
	e.scan("h1", true, nil)
	e.lifeCheck("full", true)
}

func TestLifeUnchangedRescanWritesNothing(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "h1")
	fs := []Finding{lf("h1", "CVE-1", "a", "1"), lf("h1", "CVE-2", "b", "1")}
	e.scan("h1", true, nil, fs...)
	before := e.dump()
	for i := 0; i < 3; i++ {
		e.advance(time.Hour)
		e.scan("h1", true, nil, fs...)
	}
	if after := e.dump(); after != before {
		t.Errorf("rescan changed history rows:\n%s\n---\n%s", before, after)
	}
}

func TestLifeReopenedAndFailureGap(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "h1")
	e.scan("h1", true, nil, lf("h1", "CVE-1", "a", "1"))
	e.advance(time.Hour)
	for i := 0; i < 2; i++ {
		if err := e.s.SaveScanFailure(e.ctx, "h1", "boom"); err != nil {
			t.Fatal(err)
		}
	}
	if n := e.count(`SELECT COUNT(*) FROM host_events WHERE kind='gap_scan' AND until_at IS NULL`); n != 1 {
		t.Fatalf("%d open gaps", n)
	}
	e.lifeCheck("failure", true)
	if n := e.count(`SELECT COUNT(*) FROM finding_life WHERE closed_at IS NOT NULL`); n != 0 {
		t.Fatal("a failure closed a life")
	}
	e.advance(time.Hour)
	e.scan("h1", true, nil)
	if n := e.count(`SELECT COUNT(*) FROM host_events WHERE kind='gap_scan' AND until_at IS NULL`); n != 0 {
		t.Fatalf("gap not closed")
	}
	e.advance(time.Hour)
	e.scan("h1", true, nil, lf("h1", "CVE-1", "a", "1"))
	ls := e.lives("h1")
	if len(ls) != 2 || ls[1].Flags&lifeFlagReopened == 0 || ls[1].FixAt == nil {
		t.Fatalf("%+v", ls)
	}
	e.advance(10 * 24 * time.Hour) // later than the window: a fresh life
	e.scan("h1", true, nil)
	e.advance(10 * 24 * time.Hour)
	e.scan("h1", true, nil, lf("h1", "CVE-1", "a", "1"))
	if ls := e.lives("h1"); len(ls) != 3 || ls[2].Flags&lifeFlagReopened != 0 {
		t.Fatalf("%+v", ls)
	}
}

func TestLifeGoneSweeper(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "h1", "h2")
	e.scan("h1", true, nil, lf("h1", "CVE-1", "a", "1"))
	e.scan("h2", true, nil, lf("h2", "CVE-1", "a", "1"))
	e.advance(time.Hour)
	goneAt := e.clock.Unix()
	e.snapshot("h2") // h1 vanished
	if n := e.count(`SELECT COUNT(*) FROM finding_life WHERE closed_at IS NOT NULL`); n != 0 {
		t.Fatal("a missing host closed a life")
	}
	for _, h := range []string{"h1", "h2"} {
		if _, err := e.s.db.Exec(`UPDATE hist_hosts SET pkg_gap_since=? WHERE id=?`, e.clock.Unix(), e.hostID(h)); err != nil {
			t.Fatal(err)
		}
		if _, err := e.s.db.Exec(`INSERT INTO host_events(host_id,at,kind) VALUES (?,?,'gap_inventory')`, e.hostID(h), e.clock.Unix()); err != nil {
			t.Fatal(err)
		}
		if _, err := e.s.db.Exec(`INSERT INTO pkg_last_good(host_id,kind,name,arch,version,source_name) VALUES (?,'deb','a','amd64','1','a')`, e.hostID(h)); err != nil {
			t.Fatal(err)
		}
	}
	e.advance(24 * time.Hour)
	if n, err := e.s.HistorySweepGone(e.ctx); err != nil || n != 0 {
		t.Fatalf("sweep inside the grace: %d %v", n, err)
	}
	if n := e.count(`SELECT COUNT(*) FROM pkg_last_good`); n != 2 {
		t.Fatalf("pkg_last_good dropped inside the grace: %d", n)
	}
	e.advance(8 * 24 * time.Hour)
	if n, err := e.s.HistorySweepGone(e.ctx); err != nil || n != 1 {
		t.Fatalf("sweep: %d %v", n, err)
	}
	r := e.lives("h1")[0]
	if r.Closed == nil || *r.Closed != goneAt || *r.Reason != lifeHostGone {
		t.Fatalf("%+v", r)
	}
	if n := e.count(`SELECT COUNT(*) FROM pkg_last_good WHERE host_id=?`, e.hostID("h1")); n != 0 {
		t.Fatalf("pkg_last_good of the finalized host kept: %d", n)
	}
	if n := e.count(`SELECT COUNT(*) FROM pkg_last_good WHERE host_id=?`, e.hostID("h2")); n != 1 {
		t.Fatalf("pkg_last_good of a present host dropped: %d", n)
	}
	if n, err := e.s.HistorySweepGone(e.ctx); err != nil || n != 0 {
		t.Fatalf("second sweep: %d %v", n, err)
	}
	if e.lives("h2")[0].Closed != nil {
		t.Fatal("present host closed")
	}
	e.lifeCheck("gone", true)
}

func TestLifeAdvisoryHook(t *testing.T) {
	t.Parallel()
	e := newAdvEnv(t, true)
	e.s.SetHistory(HistoryOptions{Enabled: true})
	f := Finding{Host: "ok", Pkg: "glpi/glpi", Installed: "10.0.11", VulnID: "GHSA-aaaa", Severity: "HIGH", FixedVersion: "10.0.12"}
	le := &lifeEnv{t: t, s: e.s, ctx: context.Background()}
	if err := e.s.SaveAdvisoryMatches(le.ctx, []Finding{f}, nil); err != nil {
		t.Fatal(err)
	}
	le.lifeCheck("adv open", true)
	if n := le.count(`SELECT COUNT(*) FROM finding_life WHERE ecosystem='github-repo' AND closed_at IS NULL`); n != 1 {
		t.Fatalf("%d github-repo lives", n)
	}
	before := le.dump()
	if err := e.s.SaveAdvisoryMatches(le.ctx, []Finding{f}, nil); err != nil {
		t.Fatal(err)
	}
	if le.dump() != before {
		t.Error("unchanged advisory run wrote history rows")
	}
	// A Trivy scan neither opens nor closes advisory lives.
	if err := e.s.SaveScan(le.ctx, "ok", "h", "v", nil); err != nil {
		t.Fatal(err)
	}
	le.lifeCheck("trivy scan", true)
	*e.clock = e.clock.Add(time.Hour)
	if err := e.s.SaveAdvisoryMatches(le.ctx, nil, nil); err != nil {
		t.Fatal(err)
	}
	le.lifeCheck("adv closed", true)
	if n := le.count(`SELECT COUNT(*) FROM finding_life WHERE ecosystem='github-repo' AND closed_at IS NOT NULL AND reason=?`, lifeDBChange); n != 1 {
		t.Fatalf("%d closed", n)
	}
}

func TestLifeDisabledWritesNothing(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "h1")
	// newLifeEnv wrote its initial snapshot with history on (a baseline event); start clean.
	if _, err := e.s.db.Exec(`DELETE FROM host_events`); err != nil {
		t.Fatal(err)
	}
	e.s.SetHistory(HistoryOptions{})
	e.scan("h1", true, nil, lf("h1", "CVE-1", "a", "1"))
	if err := e.s.SaveScanFailure(e.ctx, "h1", "x"); err != nil {
		t.Fatal(err)
	}
	e.scan("h1", true, nil)
	if err := e.s.HistoryBackfillLives(e.ctx); err != nil {
		t.Fatal(err)
	}
	if n, err := e.s.HistorySweepGone(e.ctx); err != nil || n != 0 {
		t.Fatal(n, err)
	}
	for _, tbl := range []string{"finding_life", "host_events", "daily_host_activity", "history_state"} {
		if n := e.count(`SELECT COUNT(*) FROM ` + tbl); n != 0 {
			t.Errorf("%s: %d rows", tbl, n)
		}
	}
}

// TestLifeBackfill: findings stored while history was off become open lives,
// resumable and idempotent, and a host scanned before the backfill reaches it is
// backfilled by its own scan.
func TestLifeBackfill(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "bf.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	clock := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return clock }
	ctx := context.Background()
	var hosts []HostSnapshot
	for i := 0; i < 60; i++ {
		hosts = append(hosts, HostSnapshot{Name: fmt.Sprintf("h%02d", i), ZabbixID: fmt.Sprint(i)})
	}
	if err := s.ReplaceSnapshot(ctx, hosts); err != nil {
		t.Fatal(err)
	}
	for i, h := range hosts {
		clock = clock.Add(time.Hour)
		fs := []Finding{lf(h.Name, "CVE-1", "a", "1"), lf(h.Name, "CVE-2", "b", "1")}
		if i%2 == 0 {
			fs[1].FixedVersion = ""
		}
		if err := s.SaveScan(ctx, h.Name, "h", "v", fs); err != nil {
			t.Fatal(err)
		}
	}
	clock = clock.Add(24 * time.Hour)
	e := &lifeEnv{t: t, s: s, ctx: ctx, clock: clock}
	if n := e.count(`SELECT COUNT(*) FROM finding_life`); n != 0 {
		t.Fatalf("history off wrote %d lives", n)
	}
	s.SetHistory(HistoryOptions{Enabled: true})
	// h59 is scanned (with an unchanged result) before the backfill reaches it.
	if err := s.SaveScan(ctx, "h59", "h", "v", []Finding{lf("h59", "CVE-1", "a", "1"), lf("h59", "CVE-2", "b", "1")}); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT COUNT(*) FROM finding_life WHERE host_id=(SELECT id FROM hist_hosts WHERE name='h59')`); n != 2 {
		t.Fatalf("lazy backfill: %d lives", n)
	}
	// One batch, then resume.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if done, err := s.histBackfillBatch(ctx, tx); err != nil || done {
		t.Fatal(done, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT COUNT(DISTINCT host_id) FROM finding_life`); n != historyBackfillBatch+1 {
		t.Fatalf("after one batch: %d hosts", n)
	}
	if err := s.HistoryBackfillLives(ctx); err != nil {
		t.Fatal(err)
	}
	e.lifeCheck("backfill", true)
	if n := e.count(`SELECT COUNT(*) FROM finding_life`); n != 120 {
		t.Fatalf("%d lives", n)
	}
	if n := e.count(`SELECT COUNT(*) FROM finding_life WHERE flags&1=0 OR opened_at=0 OR present_since<>0 OR opened_after<>0`); n != 0 {
		t.Fatalf("%d lives with wrong backfill fields", n)
	}
	// opened_at is the first_seen of the findings, not the migration time.
	var op int64
	if err := s.db.QueryRow(`SELECT opened_at FROM finding_life WHERE host_id=(SELECT id FROM hist_hosts WHERE name='h00') AND vuln_id='CVE-1'`).Scan(&op); err != nil ||
		op != time.Date(2026, 10, 1, 1, 0, 0, 0, time.UTC).Unix() {
		t.Errorf("opened_at %d %v", op, err)
	}
	if n := e.count(`SELECT COUNT(*) FROM finding_life WHERE flags&4<>0`); n != 90 { // h even: only CVE-1 has a fix; h odd: both
		t.Errorf("%d approximate fix_at", n)
	}
	before := e.dump()
	if err := s.HistoryBackfillLives(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`DELETE FROM history_state`); err != nil {
		t.Fatal(err)
	}
	if err := s.HistoryBackfillLives(ctx); err != nil {
		t.Fatal(err)
	}
	if e.dump() != before {
		t.Error("second backfill changed rows")
	}
	// After the backfill a normal scan keeps working off the backfilled lives.
	clock = clock.Add(time.Hour)
	if err := s.SaveScan(ctx, "h00", "h", "v", []Finding{lf("h00", "CVE-1", "a", "1")}); err != nil {
		t.Fatal(err)
	}
	e.lifeCheck("after", true)
	if n := e.count(`SELECT COUNT(*) FROM finding_life WHERE closed_at IS NOT NULL`); n != 1 {
		t.Errorf("%d closed", n)
	}
}

// TestLifeRandomSteps drives random scans and failures over three hosts and
// checks the open lives against finding_groups after every step.
func TestLifeRandomSteps(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewSource(7))
	e := newLifeEnv(t, "h1", "h2", "h3")
	pkgs := []string{"a", "b", "c", "d"}
	for step := 0; step < 150; step++ {
		e.advance(time.Duration(1+rng.Intn(5)) * time.Hour)
		h := fmt.Sprintf("h%d", 1+rng.Intn(3))
		switch r := rng.Intn(10); {
		case r == 0:
			if err := e.s.SaveScanFailure(e.ctx, h, "x"); err != nil {
				t.Fatal(err)
			}
			e.lifeCheck(fmt.Sprint("fail ", step), false)
		default:
			var fs []Finding
			for i := 0; i < rng.Intn(8); i++ {
				f := lf(h, fmt.Sprintf("CVE-%d", rng.Intn(5)), pkgs[rng.Intn(len(pkgs))], fmt.Sprint(rng.Intn(3)))
				if rng.Intn(4) == 0 {
					f.Ecosystem = "pypi"
				}
				if rng.Intn(3) == 0 {
					f.Severity = "LOW"
				}
				fs = append(fs, f)
			}
			var limits []string
			if r == 1 {
				limits = []string{LimitFindingsCapped}
			}
			e.scan(h, rng.Intn(4) != 0, limits, fs...)
			e.lifeCheck(fmt.Sprint("scan ", step), false)
		}
	}
	e.scan("h1", true, nil)
	e.scan("h2", true, nil)
	e.scan("h3", true, nil)
	e.lifeCheck("final", true)
}
