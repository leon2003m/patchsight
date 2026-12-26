package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func btime(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// addPastFix inserts an approval (when appr), a verified_fixed proposal with the
// given targets and its verifying event, and returns the approval id.
func (e *lifeEnv) addPastFix(host string, appr bool, created, verified time.Time, targets ...ProposalTarget) int64 {
	e.t.Helper()
	var aid int64
	if appr {
		res, err := e.s.db.Exec(`INSERT INTO approvals(host,template,params,requested_by,created_at,status,task_id,detail) VALUES (?,?,?,?,?,?,?,?)`,
			host, "apt-upgrade", "{}", "admin", btime(created.Add(time.Minute)), "success", 5, "")
		if err != nil {
			e.t.Fatal(err)
		}
		aid, _ = res.LastInsertId()
	}
	js, _ := json.Marshal(targets)
	res, err := e.s.db.Exec(`INSERT INTO proposals(host,template,state,targets,target_hash,approval_id,task_finished_at,reason,created_at,updated_at)
 VALUES (?,?,?,?,?,?,?,?,?,?)`, host, "apt-upgrade", StateVerifiedFixed, string(js), fmt.Sprint(created.UnixNano()), aid,
		btime(created.Add(10*time.Minute)), "", btime(created), btime(verified))
	if err != nil {
		e.t.Fatal(err)
	}
	pid, _ := res.LastInsertId()
	if _, err := e.s.db.Exec(`INSERT INTO proposal_events(proposal_id,ts,actor,from_state,to_state,detail) VALUES (?,?,?,?,?,?)`,
		pid, btime(verified), "system", StateAwaitingRescan, StateVerifiedFixed, "x"); err != nil {
		e.t.Fatal(err)
	}
	return aid
}

func pt(vuln, pkg, inst, fixed string) ProposalTarget {
	return ProposalTarget{VulnID: vuln, Pkg: pkg, Installed: inst, FixedVersion: fixed, Severity: "HIGH"}
}

func (e *lifeEnv) rowCounts() [4]int {
	return [4]int{
		e.count(`SELECT COUNT(*) FROM finding_life`), e.count(`SELECT COUNT(*) FROM pkg_changes`),
		e.count(`SELECT COUNT(*) FROM host_events`), e.count(`SELECT COUNT(*) FROM daily_host_activity`),
	}
}

func TestHistoryBackfillPast(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "h1")
	created := e.clock.Add(-30 * 24 * time.Hour)
	verified := created.Add(6 * time.Hour)
	aid := e.addPastFix("h1", true, created, verified, pt("CVE-1", "libx", "1.0", "1.1"), pt("CVE-2", "libx", "1.0", "1.1"))
	if err := e.s.Audit(e.ctx, "admin", "task_started", "h1", fmt.Sprintf("approval=%d task=5 detail=", aid)); err != nil {
		t.Fatal(err)
	}
	if err := e.s.Audit(e.ctx, "system", ActionTaskStartAttempt, "h1", fmt.Sprintf("approval=%d", aid)); err != nil {
		t.Fatal(err)
	}

	st, err := e.s.HistoryBackfillPast(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Lives != 2 || st.PkgChanges != 1 || st.Rollouts != 1 {
		t.Fatalf("first run: %+v", st)
	}
	var flags, reason, appr, closed, opened, chg int64
	if err := e.s.db.QueryRow(`SELECT flags, reason, approval_id, closed_at, opened_at, pkg_change_id FROM finding_life WHERE vuln_id='CVE-1'`).
		Scan(&flags, &reason, &appr, &closed, &opened, &chg); err != nil {
		t.Fatal(err)
	}
	if flags&1 == 0 || reason != lifeFixed || appr != aid || closed != verified.Unix() || opened > closed {
		t.Errorf("life: flags %d reason %d appr %d closed %d opened %d", flags, reason, appr, closed, opened)
	}
	var bf, link, fc int
	var from, to int64
	var oldV, newV string
	if err := e.s.db.QueryRow(`SELECT backfilled, link, fixed_count, window_from, window_to, old_version, new_version FROM pkg_changes WHERE id=?`, chg).
		Scan(&bf, &link, &fc, &from, &to, &oldV, &newV); err != nil {
		t.Fatal(err)
	}
	if bf != 1 || link != 2 || fc != 2 || to != verified.Unix() || from != created.Add(time.Minute).Unix() || oldV != "1.0" || newV != "1.1" {
		t.Errorf("change: bf %d link %d fixed_count %d window %d-%d %s>%s", bf, link, fc, from, to, oldV, newV)
	}
	var at, until int64
	if err := e.s.db.QueryRow(`SELECT at, until_at FROM host_events WHERE kind='rollout' AND approval_id=?`, aid).Scan(&at, &until); err != nil {
		t.Fatalf("rollout: %v", err)
	}
	if at != created.Add(time.Minute).Unix() || until < at {
		t.Errorf("rollout times %d %d", at, until)
	}
	if bad, err := e.s.VerifyHistory(e.ctx); err != nil || len(bad) > 0 {
		t.Errorf("VerifyHistory: %v %v", bad, err)
	}

	// Idempotent: a second run writes nothing.
	before := e.rowCounts()
	st, err = e.s.HistoryBackfillPast(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Total() != 0 || e.rowCounts() != before {
		t.Errorf("second run wrote rows: %+v %v -> %v", st, before, e.rowCounts())
	}
	if bad, err := e.s.VerifyHistory(e.ctx); err != nil || len(bad) > 0 {
		t.Errorf("VerifyHistory after rerun: %v %v", bad, err)
	}
}

func TestHistoryBackfillPastNoApproval(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "h1")
	created := e.clock.Add(-10 * 24 * time.Hour)
	e.addPastFix("h1", false, created, created.Add(time.Hour), pt("CVE-1", "libx", "1.0", "1.1"))
	st, err := e.s.HistoryBackfillPast(e.ctx)
	if err != nil || st.Lives != 1 || st.PkgChanges != 1 || st.Rollouts != 0 {
		t.Fatalf("%+v %v", st, err)
	}
	if n := e.count(`SELECT COUNT(*) FROM pkg_changes WHERE link=0 AND approval_id=0 AND backfilled=1`); n != 1 {
		t.Errorf("change of a fix outside an approval: %d", n)
	}
	if bad, err := e.s.VerifyHistory(e.ctx); err != nil || len(bad) > 0 {
		t.Errorf("VerifyHistory: %v %v", bad, err)
	}
}

// Real data wins: an open life, a still-present finding, an overlapping real life
// and a real package change are never closed, replaced or duplicated.
func TestHistoryBackfillPastRealDataWins(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "h1", "h2", "h3")
	created := e.clock.Add(-20 * 24 * time.Hour)
	verified := created.Add(2 * time.Hour)

	// h1: the finding is open now (real life + finding group): the proposal claims a fix, the scanner disagrees.
	e.scan("h1", true, nil, lf("h1", "CVE-1", "libx", "1.0"))
	e.addPastFix("h1", true, created, verified, pt("CVE-1", "libx", "1.0", "1.1"))

	// h2: a real closed life that overlaps the window, with its real package change.
	e.scan("h2", true, nil, lf("h2", "CVE-1", "libx", "1.0"))
	chg := e.addChange("h2", "libx", "src-libx", "1.0", "1.1", verified.Add(-time.Hour))
	e.advance(time.Minute)
	e.scan("h2", true, nil)
	if _, err := e.s.db.Exec(`UPDATE finding_life SET opened_at=?, closed_at=?, closed_after=? WHERE host_id=?`,
		created.Unix(), verified.Unix(), created.Unix(), e.hostID("h2")); err != nil {
		t.Fatal(err)
	}
	e.addPastFix("h2", true, created, verified, pt("CVE-1", "libx", "1.0", "1.1"))

	// h3: a real package change that is the fix; no real life of the key: the backfilled life links to it.
	e.addPastFix("h3", true, created, verified, pt("CVE-9", "liby", "2.0", "2.1"))
	chg3 := e.addChange("h3", "liby", "src-liby", "2.0", "2.1", verified.Add(-30*time.Minute))
	if _, err := e.s.db.Exec(`UPDATE pkg_changes SET observed_at=?, window_from=?, window_to=? WHERE id=?`,
		verified.Add(-30*time.Minute).Unix(), created.Unix(), verified.Unix(), chg3); err != nil {
		t.Fatal(err)
	}

	js := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	h1Before := js(e.lives("h1"))
	h2Before := js(e.lives("h2"))
	st, err := e.s.HistoryBackfillPast(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Lives != 1 || st.PkgChanges != 0 {
		t.Errorf("only the h3 life may be written: %+v", st)
	}
	if got := js(e.lives("h1")); got != h1Before {
		t.Errorf("h1 life changed:\n%v\n%v", h1Before, got)
	}
	if got := js(e.lives("h2")); got != h2Before {
		t.Errorf("h2 lives changed:\n%v\n%v", h2Before, got)
	}
	if n := e.count(`SELECT COUNT(*) FROM finding_life WHERE host_id=? AND closed_at IS NULL`, e.hostID("h1")); n != 1 {
		t.Errorf("h1 open lives: %d", n)
	}
	var link int64
	if err := e.s.db.QueryRow(`SELECT pkg_change_id FROM finding_life WHERE host_id=? AND vuln_id='CVE-9'`, e.hostID("h3")).Scan(&link); err != nil || link != chg3 {
		t.Errorf("h3 life links %d want real change %d (%v)", link, chg3, err)
	}
	if n := e.count(`SELECT COUNT(*) FROM pkg_changes WHERE backfilled=1`); n != 0 {
		t.Errorf("a backfilled change was written next to a real one: %d", n)
	}
	if n := e.count(`SELECT fixed_count FROM pkg_changes WHERE id=?`, chg); n != 0 {
		t.Errorf("real change of h2 touched: %d", n)
	}
	if n := e.count(`SELECT fixed_count FROM pkg_changes WHERE id=?`, chg3); n != 1 {
		t.Errorf("real change of h3 fixed_count %d", n)
	}
	if st2, err := e.s.HistoryBackfillPast(e.ctx); err != nil || st2.Total() != 0 {
		t.Errorf("second run: %+v %v", st2, err)
	}
}

// Targets of an unknown host, with a bad time or without a fixed version are skipped.
func TestHistoryBackfillPastSkipsUnusable(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "h1")
	created := e.clock.Add(-5 * 24 * time.Hour)
	e.addPastFix("ghost", false, created, created.Add(time.Hour), pt("CVE-1", "libx", "1.0", "1.1"))
	e.addPastFix("h1", false, created, created.Add(time.Hour), pt("CVE-1", "libx", "1.0", ""))
	if _, err := e.s.db.Exec(`UPDATE proposals SET updated_at='garbage' WHERE host='h1'`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.db.Exec(`DELETE FROM proposal_events`); err != nil {
		t.Fatal(err)
	}
	st, err := e.s.HistoryBackfillPast(e.ctx)
	if err != nil || st.Total() != 0 || st.Skipped < 2 {
		t.Errorf("%+v %v", st, err)
	}
}

func TestHistoryBackfillPastDisabled(t *testing.T) {
	t.Parallel()
	s := open(t)
	st, err := s.HistoryBackfillPast(t.Context())
	if err != nil || st.Total() != 0 {
		t.Errorf("%+v %v", st, err)
	}
	if err := s.HistoryBackfillPastFixes(t.Context()); err != nil {
		t.Error(err)
	}
}

// The start-up entry waits for the open-life backfill, marks the fix part done and
// still picks up the rollouts of approvals made later.
func TestHistoryBackfillPastFixesStartup(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "h1")
	created := e.clock.Add(-3 * 24 * time.Hour)
	aid := e.addPastFix("h1", true, created, created.Add(time.Hour), pt("CVE-1", "libx", "1.0", "1.1"))

	if err := e.s.HistoryBackfillPastFixes(e.ctx); err != nil { // lives backfill not done yet
		t.Fatal(err)
	}
	if n := e.count(`SELECT COUNT(*) FROM finding_life WHERE flags&1<>0 AND closed_at IS NOT NULL`); n != 0 {
		t.Fatalf("ran before the open-life backfill: %d", n)
	}
	if err := e.s.HistoryBackfillLives(e.ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.s.HistoryBackfillPastFixes(e.ctx); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT COUNT(*) FROM finding_life WHERE flags&1<>0 AND closed_at IS NOT NULL`); n != 1 {
		t.Fatalf("closed backfilled lives: %d", n)
	}
	if n := e.count(`SELECT COUNT(*) FROM host_events WHERE kind='rollout' AND approval_id=?`, aid); n != 1 {
		t.Fatalf("rollouts: %d", n)
	}
	before := e.rowCounts()
	if err := e.s.HistoryBackfillPastFixes(e.ctx); err != nil {
		t.Fatal(err)
	}
	if e.rowCounts() != before {
		t.Errorf("second start wrote rows")
	}
	// A later approval gets its rollout row on the next start.
	e.advance(time.Hour)
	if _, err := e.s.db.Exec(`INSERT INTO approvals(host,template,params,requested_by,created_at,status,task_id,detail) VALUES ('h1','t','{}','a',?,'started',1,'')`,
		btime(e.clock)); err != nil {
		t.Fatal(err)
	}
	if err := e.s.HistoryBackfillPastFixes(e.ctx); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT COUNT(*) FROM host_events WHERE kind='rollout'`); n != 2 {
		t.Errorf("rollouts after a new approval: %d", n)
	}
}

// 0058 applies on an existing database and keeps its rows readable.
func TestHistoryBackfillMigrationOnPreviousSchema(t *testing.T) {
	t.Parallel()
	path := oldSchema(t, "0057_image_cve_cover.sql")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO hist_hosts(id,name,zabbix_id,first_seen) VALUES (1,'h','1',1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO pkg_changes(host_id,kind,name,arch,source_name,old_version,new_version,observed_at,window_from,window_to) VALUES (1,'deb','p','','p','1','2',5,4,5)`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatalf("upgrade from 0057: %v", err)
	}
	defer s.Close()
	var bf int
	if err := s.db.QueryRow(`SELECT backfilled FROM pkg_changes WHERE name='p'`).Scan(&bf); err != nil || bf != 0 {
		t.Errorf("old row: %d %v", bf, err)
	}
}

// The day view count of backfilled fixes must use the partial index, not scan finding_life.
func TestHistoryBackfilledDayCountUsesIndex(t *testing.T) {
	t.Parallel()
	s := open(t)
	rows, err := s.db.Query(`EXPLAIN QUERY PLAN SELECT COUNT(*) FROM finding_life l INDEXED BY fl_backfilled_closed JOIN hist_hosts h ON h.id=l.host_id
 WHERE l.flags & 1 <> 0 AND l.reason = 1 AND l.closed_at>=?1 AND l.closed_at<?2 AND `+histScopeCond, 0, 86400, "null")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var plan string
	for rows.Next() {
		var a, b, c int
		var d string
		if err := rows.Scan(&a, &b, &c, &d); err != nil {
			t.Fatal(err)
		}
		plan += d + "\n"
	}
	if !strings.Contains(plan, "fl_backfilled_closed") {
		t.Errorf("plan does not use the partial index:\n%s", plan)
	}
}

// A database error while looking up the grain must stop the backfill; it must
// not fall back to the binary name and write the life under the wrong grain.
func TestHistoryBackfillPastGrainLookupErrorIsReturned(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "h1")
	created := e.clock.Add(-30 * 24 * time.Hour)
	e.addPastFix("h1", true, created, created.Add(6*time.Hour), pt("CVE-1", "libx", "1.0", "1.1"))
	if _, err := e.s.db.Exec(`ALTER TABLE packages RENAME TO packages_gone`); err != nil {
		t.Fatal(err)
	}
	_, err := e.s.HistoryBackfillPast(e.ctx)
	if err == nil || !strings.Contains(err.Error(), "source package of libx") {
		t.Fatalf("want a lookup error, got %v", err)
	}
	var n int
	if err := e.s.db.QueryRow(`SELECT COUNT(*) FROM finding_life WHERE vuln_id='CVE-1'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("a life was written under a guessed grain: %d rows", n)
	}
}
