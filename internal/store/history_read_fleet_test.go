package store

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestHistWeekStart(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ in, want string }{
		{"2026-11-02T00:00:00Z", "2026-11-02"}, // a Monday
		{"2026-11-08T23:59:59Z", "2026-11-02"}, // the Sunday before the next Monday
		{"2026-11-09T00:00:00Z", "2026-11-09"},
		{"2026-11-21T10:00:00Z", "2026-11-16"},
		{"1970-01-01T00:00:00Z", "1969-12-29"},
	} {
		in, _ := time.Parse(time.RFC3339, c.in)
		if got := time.Unix(HistWeekStart(in.Unix()), 0).UTC().Format("2006-01-02"); got != c.want {
			t.Errorf("%s: %s, want %s", c.in, got, c.want)
		}
	}
}

// fleetEnv: hosts a1, a2 (tenant a), b1 (tenant b) with hand-written history rows
// in the week of Monday 2026-11-02.
func newFleetEnv(t *testing.T) (*lifeEnv, int64) {
	e := newLifeEnv(t, "a1", "a2", "b1")
	for h, tn := range map[string]string{"a1": "a", "a2": "a", "b1": "b"} {
		if _, err := e.s.db.Exec(`UPDATE hist_hosts SET tenant_id=? WHERE name=?`, tn, h); err != nil {
			t.Fatal(err)
		}
	}
	mon := time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC).Unix()
	d := mon / 86400
	ex := func(q string, args ...any) {
		t.Helper()
		if _, err := e.s.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	act := func(day int64, h string, pkg, opened, fixed int) {
		ex(`INSERT INTO daily_host_activity(day,host_id,pkg_changed,opened,fixed) VALUES (?,?,?,?,?)`, day, e.hostID(h), pkg, opened, fixed)
	}
	act(d, "a1", 3, 1, 2)
	act(d+2, "a1", 1, 0, 1)
	act(d+6, "a2", 5, 4, 0)
	act(d+7, "a2", 99, 99, 99) // next week
	act(d-1, "b1", 7, 7, 7)    // week before
	act(d+3, "b1", 2, 0, 2)
	pc := func(h, name string, at int64) {
		ex(`INSERT INTO pkg_changes(host_id,kind,name,arch,source_name,old_version,new_version,observed_at,window_from,window_to) VALUES (?,'deb',?,'amd64',?,'1','2',?,?,?)`,
			e.hostID(h), name, name, at, at-60, at)
	}
	pc("a1", "libssl3", mon+3600)
	pc("a2", "libssl3", mon+7200)
	pc("b1", "libssl3", mon+7200)
	pc("a1", "curl", mon+3600)
	pc("a1", "curl", mon+7200)
	pc("a2", "zlib", mon-5)
	ev := func(h, kind string, at int64, until any) {
		ex(`INSERT INTO host_events(host_id,at,until_at,kind,a,b) VALUES (?,?,?,?,'','')`, e.hostID(h), at, until, kind)
	}
	ev("a1", "rollout", mon+100, nil)
	ev("a1", "rollout", mon+86400, nil)
	ev("a2", "rollout", mon+7*86400, nil)         // next week
	ev("a1", "gap_inventory", mon-10*86400, nil)  // still open: overlaps
	ev("a2", "gap_scan", mon-10*86400, mon-86400) // ended before the week
	ev("a2", "gap_scan", mon+86400, mon+2*86400)  // inside
	ev("b1", "gap_scan", mon-86400, mon+3600)     // ends in the week
	ev("b1", "rollout", mon+5, nil)
	return e, mon
}

func TestHistoryWeek(t *testing.T) {
	t.Parallel()
	e, mon := newFleetEnv(t)
	w, err := e.s.HistoryWeek(e.ctx, AllScope, mon)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]HistWeekHost{
		"a1": {Host: "a1", Pkgs: 4, Fixed: 3, Opened: 1, Runs: 2, Gaps: 1},
		"a2": {Host: "a2", Pkgs: 5, Fixed: 0, Opened: 4, Runs: 0, Gaps: 1},
		"b1": {Host: "b1", Pkgs: 2, Fixed: 2, Opened: 0, Runs: 1, Gaps: 1},
	}
	if len(w.Hosts) != 3 || w.HostsInScope != 3 {
		t.Fatalf("%+v", w)
	}
	for _, h := range w.Hosts {
		if h != want[h.Host] {
			t.Errorf("%s: %+v, want %+v", h.Host, h, want[h.Host])
		}
	}
	// tenant scope: only its hosts, and the same numbers
	wa, err := e.s.HistoryWeek(e.ctx, TenantScope("a"), mon)
	if err != nil || len(wa.Hosts) != 2 || wa.HostsInScope != 2 {
		t.Fatalf("%+v %v", wa, err)
	}
	for _, h := range wa.Hosts {
		if h.Host == "b1" || h != want[h.Host] {
			t.Errorf("tenant a: %+v", h)
		}
	}
	for _, sc := range []Scope{{}, TenantScope(), TenantScope("zz")} {
		w, err := e.s.HistoryWeek(e.ctx, sc, mon)
		if err != nil || len(w.Hosts) != 0 {
			t.Errorf("scope %+v: %+v %v", sc, w, err)
		}
	}
	// a week with nothing
	w, err = e.s.HistoryWeek(e.ctx, AllScope, mon-14*86400)
	if err != nil || len(w.Hosts) != 2 || w.Hosts[0].Gaps != 1 || w.Hosts[1].Gaps != 1 || w.Hosts[0].Pkgs != 0 { // the open gap of a1 and the closed gap of a2 span it
		t.Errorf("empty week: %+v %v", w, err)
	}
}

func TestHistoryWeekPackages(t *testing.T) {
	t.Parallel()
	e, mon := newFleetEnv(t)
	get := func(sc Scope, l HistList) HistWeekPkgs {
		t.Helper()
		p, err := e.s.HistoryWeekPackages(e.ctx, sc, mon, l)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := get(AllScope, HistList{})
	if p.Total != 2 || len(p.Rows) != 2 || p.Rows[0] != (HistWeekPkg{"libssl3", 3, 3}) || p.Rows[1] != (HistWeekPkg{"curl", 1, 2}) {
		t.Fatalf("%+v", p)
	}
	// every key, both directions; unknown key falls back
	for _, k := range []string{HistSortPkg, HistSortHosts, HistSortChanges, "bogus"} {
		for _, desc := range []bool{false, true} {
			if r := get(AllScope, HistList{Sort: k, Desc: desc}); len(r.Rows) != 2 {
				t.Errorf("%s %v: %+v", k, desc, r)
			}
		}
	}
	if r := get(AllScope, HistList{Sort: HistSortPkg}); r.Rows[0].Name != "curl" {
		t.Errorf("pkg asc: %+v", r)
	}
	if r := get(AllScope, HistList{Sort: HistSortChanges, Desc: true, Limit: 1, Offset: 1}); r.Total != 2 || len(r.Rows) != 1 || r.Rows[0].Name != "curl" {
		t.Errorf("paged: %+v", r)
	}
	if r := get(AllScope, HistList{Limit: 1, Offset: 10}); r.Total != 2 || len(r.Rows) != 0 {
		t.Errorf("past the end: %+v", r)
	}
	if r := get(TenantScope("b"), HistList{}); r.Total != 1 || r.Rows[0] != (HistWeekPkg{"libssl3", 1, 1}) {
		t.Errorf("tenant b: %+v", r)
	}
	if r := get(Scope{}, HistList{}); r.Total != 0 || len(r.Rows) != 0 {
		t.Errorf("empty scope: %+v", r)
	}
}

func TestHistoryTrends(t *testing.T) {
	t.Parallel()
	e, mon := newFleetEnv(t)
	d := mon / 86400
	ex := func(q string, args ...any) {
		t.Helper()
		if _, err := e.s.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.s.db.Exec(`INSERT INTO history_state(k,v) VALUES ('recording_since', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, strconv.FormatInt(mon-14*86400, 10)); err != nil {
		t.Fatal(err)
	}
	// daily_counts: '*' = all, per tenant a and b; two snapshot days in the week of mon, one before
	dc := func(day int64, sc string, loc, tier, n int) {
		ex(`INSERT INTO daily_counts(day,sc,loc,tier_rank,sevrank,hasfix,n) VALUES (?,?,?,?,0,1,?)`, day, sc, loc, tier, n)
	}
	for _, day := range []int64{d - 7, d + 1, d + 4} {
		dc(day, "*", 0, 0, 3)
		dc(day, "*", 1, 0, 1)
		dc(day, "*", 0, 1, 10)
		dc(day, "*", 0, 2, 20)
		dc(day, "a", 0, 0, 2)
		dc(day, "a", 0, 2, 20)
		dc(day, "b", 0, 0, 1)
		dc(day, "b", 1, 0, 1)
		dc(day, "b", 0, 1, 10)
	}
	dc(d+4, "*", 0, 3, 5) // an unranked finding on the last day
	hc := func(day int64, h string, tier int) {
		ex(`INSERT INTO daily_host_counts(day,host_id,loc,tier_rank,sevrank,hasfix,n) VALUES (?,?,0,?,0,1,1)`, day, e.hostID(h), tier)
	}
	hc(d+4, "a1", 0)
	hc(d+4, "a2", 1)
	hc(d+4, "b1", 0)
	hc(d+1, "a1", 0) // earlier snapshot of the same week: not the one counted
	from, to := mon-7*86400, mon+7*86400
	tr, err := e.s.HistoryTrends(e.ctx, AllScope, from, to)
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.Days) != 3 || len(tr.Weeks) != 2 {
		t.Fatalf("%d days %d weeks", len(tr.Days), len(tr.Weeks))
	}
	if tr.Days[2].Tier != [4]int{4, 10, 20, 5} || tr.Days[2].Total() != 39 {
		t.Errorf("tiers %+v", tr.Days[2])
	}
	w := tr.Weeks[1]
	if w.Start != mon || w.Snapshot != (d+4)*86400 || w.ActNowHosts != 2 || w.Tier[0] != 4 {
		t.Errorf("week %+v", w)
	}
	// activity: opened/fixed of the week of mon (a1 1+0, a2 4, b1 0 = 5 opened; 2+1+0+2 = 5 fixed) and of the week before (b1: 7/7)
	if w.Opened != 5 || w.Fixed != 5 || tr.Weeks[0].Opened != 7 || tr.Weeks[0].Fixed != 7 {
		t.Errorf("activity %+v / %+v", w, tr.Weeks[0])
	}
	if tr.Weeks[0].ActNowHosts != 0 || tr.Weeks[0].Snapshot != (d-7)*86400 {
		t.Errorf("first week %+v", tr.Weeks[0])
	}
	// tenant a sums its own sc rows and its own hosts only
	ta, err := e.s.HistoryTrends(e.ctx, TenantScope("a"), from, to)
	if err != nil {
		t.Fatal(err)
	}
	if ta.Days[2].Tier != [4]int{2, 0, 20, 0} || ta.Weeks[1].ActNowHosts != 1 || ta.Weeks[1].Opened != 5 || ta.Weeks[1].Fixed != 3 || ta.Weeks[0].Opened != 0 {
		t.Errorf("tenant a: %+v / %+v", ta.Days[2], ta.Weeks)
	}
	tab, err := e.s.HistoryTrends(e.ctx, TenantScope("a", "b"), from, to)
	if err != nil || tab.Days[2].Tier != [4]int{4, 10, 20, 0} {
		t.Errorf("tenants a+b: %+v %v", tab.Days[2], err)
	}
	for _, sc := range []Scope{{}, TenantScope("zz")} {
		x, err := e.s.HistoryTrends(e.ctx, sc, from, to)
		if err != nil || len(x.Days) != 0 || (len(x.Weeks) > 0 && (x.Weeks[0].Opened != 0 || x.Weeks[1].ActNowHosts != 0)) {
			t.Errorf("scope %+v: %+v %v", sc, x, err)
		}
	}
	// the whole history
	all, err := e.s.HistoryTrends(e.ctx, AllScope, 0, to)
	if err != nil || len(all.Days) != 3 || len(all.Weeks) < 2 {
		t.Errorf("all: %d days %d weeks %v", len(all.Days), len(all.Weeks), err)
	}
}

// TestHistoryFleetIndexes: the two reads that look at host_events use the partial
// indexes of migration 0059, not a scan of the whole table.
func TestHistoryFleetIndexes(t *testing.T) {
	t.Parallel()
	e, mon := newFleetEnv(t)
	for name, c := range map[string]struct{ q, idx string }{
		"rollouts": {`SELECT e.host_id, COUNT(*) FROM host_events e WHERE e.kind = 'rollout' AND e.at >= ?1 AND e.at < ?2 GROUP BY e.host_id`, "host_events_rollout"},
		"gaps":     {`SELECT e.host_id, COUNT(*) FROM host_events e WHERE e.kind LIKE 'gap_%' AND e.at < ?2 AND (e.until_at IS NULL OR e.until_at >= ?1) GROUP BY e.host_id`, "host_events_gaps"},
	} {
		rows, err := e.s.db.Query(`EXPLAIN QUERY PLAN `+c.q, mon, mon+7*86400)
		if err != nil {
			t.Fatal(err)
		}
		var plan strings.Builder
		for rows.Next() {
			var a, b, c2 int
			var d string
			if err := rows.Scan(&a, &b, &c2, &d); err != nil {
				t.Fatal(err)
			}
			plan.WriteString(d + "\n")
		}
		_ = rows.Close()
		if !strings.Contains(plan.String(), c.idx) {
			t.Errorf("%s does not use %s:\n%s", name, c.idx, plan.String())
		}
	}
}
