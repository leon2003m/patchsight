package store

import (
	"strings"
	"testing"
	"time"
)

// breakEnv: a1, a2 (tenant a) and b1 (tenant b). Day 0 (2026-11-01): a1 has CVE-1 and CVE-2,
// a2 and b1 have CVE-1. Day 2: a1 is fixed for CVE-1 (the package is gone from its scan).
func newBreakEnv(t *testing.T) *lifeEnv {
	t.Helper()
	e := newLifeEnv(t, "a1", "a2", "b1")
	var hs []HostSnapshot
	for _, h := range []struct{ name, tenant string }{{"a1", "a"}, {"a2", "a"}, {"b1", "b"}} {
		hs = append(hs, HostSnapshot{Name: h.name, ZabbixID: "z-" + h.name, TenantID: h.tenant})
	}
	if err := e.s.ReplaceSnapshot(e.ctx, hs); err != nil {
		t.Fatal(err)
	}
	crit := lf("a1", "CVE-2", "zlib", "1")
	crit.Severity = "CRITICAL"
	e.scan("a1", false, nil, lf("a1", "CVE-1", "openssl", "1"), crit)
	e.scan("a2", false, nil, lf("a2", "CVE-1", "openssl", "1"))
	e.scan("b1", false, nil, lf("b1", "CVE-1", "openssl", "1"))
	if _, err := e.s.SnapshotDaily(e.ctx); err != nil {
		t.Fatal(err)
	}
	e.advance(48 * time.Hour)
	e.scan("a1", false, nil, crit)
	if _, err := e.s.SnapshotDaily(e.ctx); err != nil {
		t.Fatal(err)
	}
	return e
}

func dayEnd(t time.Time) int64 { return t.Unix()/86400*86400 + 86399 }

func TestHistorySevSeries(t *testing.T) {
	t.Parallel()
	e := newBreakEnv(t)
	to := e.clock.Unix() + 86400
	all, err := e.s.HistorySevSeries(e.ctx, AllScope, "", 0, to)
	if err != nil || len(all) != 2 {
		t.Fatalf("fleet: %+v %v", all, err)
	}
	// day 0: 4 findings (3x CVE-1 high, 1 critical); day 2: 3 (2 high, 1 critical)
	if all[0].Sev[0] != 1 || all[0].Sev[1] != 3 || all[1].Sev[0] != 1 || all[1].Sev[1] != 2 || all[1].Total() != 3 {
		t.Errorf("fleet counts: %+v", all)
	}
	a, _ := e.s.HistorySevSeries(e.ctx, TenantScope("a"), "", 0, to)
	if len(a) != 2 || a[0].Total() != 3 || a[1].Total() != 2 {
		t.Errorf("tenant a: %+v", a)
	}
	h, err := e.s.HistorySevSeries(e.ctx, AllScope, "a1", 0, to)
	if err != nil || len(h) != 2 || h[0].Total() != 2 || h[1].Total() != 1 || h[1].Sev[0] != 1 {
		t.Errorf("host a1: %+v %v", h, err)
	}
	if _, err := e.s.HistorySevSeries(e.ctx, TenantScope("b"), "a1", 0, to); err != ErrHostNotVisible {
		t.Errorf("foreign host: %v", err)
	}
	if x, _ := e.s.HistorySevSeries(e.ctx, TenantScope("nope"), "", 0, to); len(x) != 0 {
		t.Errorf("foreign scope: %+v", x)
	}
	if x, _ := e.s.HistorySevSeries(e.ctx, AllScope, "", e.clock.Unix()+86400*5, to+86400*9); len(x) != 0 {
		t.Errorf("range after the data: %+v", x)
	}
}

func TestHistoryOpenOnDay(t *testing.T) {
	t.Parallel()
	e := newBreakEnv(t)
	d0 := dayEnd(time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC))
	d3 := dayEnd(time.Date(2026, 11, 3, 0, 0, 0, 0, time.UTC))
	now := e.clock.Unix()
	// fleet, day 0: CVE-1 on 3 hosts, CVE-2 on 1
	rows, n, err := e.s.HistoryOpenCVEsOnDay(e.ctx, AllScope, d0, "hosts", true, 50, 0)
	if err != nil || n != 2 || len(rows) != 2 || rows[0].Vuln != "CVE-1" || rows[0].Hosts != 3 || rows[1].Vuln != "CVE-2" || rows[1].SevRank != 0 {
		t.Fatalf("day 0: %+v %d %v", rows, n, err)
	}
	// day 3: CVE-1 only on a2 and b1 (a1 fixed it on day 2)
	rows, _, _ = e.s.HistoryOpenCVEsOnDay(e.ctx, AllScope, d3, "cve", false, 50, 0)
	if len(rows) != 2 || rows[0].Vuln != "CVE-1" || rows[0].Hosts != 2 {
		t.Errorf("day 3: %+v", rows)
	}
	rows, _, _ = e.s.HistoryOpenCVEsOnDay(e.ctx, TenantScope("b"), d3, "cve", false, 50, 0)
	if len(rows) != 1 || rows[0].Hosts != 1 {
		t.Errorf("tenant b: %+v", rows)
	}
	if rows, n, _ = e.s.HistoryOpenCVEsOnDay(e.ctx, AllScope, d0, "cve", false, 1, 1); n != 2 || len(rows) != 1 || rows[0].Vuln != "CVE-2" {
		t.Errorf("paging: %+v %d", rows, n)
	}
	if rows, n, _ = e.s.HistoryOpenCVEsOnDay(e.ctx, AllScope, d0-5*86400, "cve", false, 50, 0); n != 0 || len(rows) != 0 {
		t.Errorf("before recording: %+v", rows)
	}
	// host, day 0 and day 3, with the duration
	ls, n, err := e.s.HistoryHostOpenOnDay(e.ctx, AllScope, "a1", d0, now, "severity", false, 50, 0)
	if err != nil || n != 2 || len(ls) != 2 || ls[0].Vuln != "CVE-2" || ls[0].Secs != now-ls[0].OpenedAt {
		t.Fatalf("host day 0: %+v %d %v", ls, n, err)
	}
	ls, n, _ = e.s.HistoryHostOpenOnDay(e.ctx, AllScope, "a1", d3, now, "duration", true, 50, 0)
	if n != 1 || ls[0].Vuln != "CVE-2" {
		t.Errorf("host day 3: %+v", ls)
	}
	if _, _, err := e.s.HistoryHostOpenOnDay(e.ctx, TenantScope("b"), "a1", d0, now, "cve", false, 50, 0); err != ErrHostNotVisible {
		t.Errorf("foreign host: %v", err)
	}
	// coverage: day 0 is covered, a day before recording began is not, a foreign host is not visible
	if st, gap, err := e.s.HistoryHostCoverage(e.ctx, AllScope, "a1", d0); err != nil || st != HistClean || gap != "" {
		t.Errorf("coverage day 0: %s %s %v", st, gap, err)
	}
	if st, _, err := e.s.HistoryHostCoverage(e.ctx, AllScope, "a1", d0-5*86400); err != nil || st != HistNoHistory {
		t.Errorf("coverage before recording: %s %v", st, err)
	}
	if _, _, err := e.s.HistoryHostCoverage(e.ctx, TenantScope("b"), "a1", d0); err != ErrHostNotVisible {
		t.Errorf("coverage of a foreign host: %v", err)
	}
	if _, _, err := e.s.HistoryHostCoverage(e.ctx, Scope{}, "a1", d0); err != ErrHostNotVisible {
		t.Errorf("coverage with an empty scope: %v", err)
	}
	// a bad sort key falls back to the default
	if _, _, err := e.s.HistoryHostOpenOnDay(e.ctx, AllScope, "a1", d0, now, "x; DROP TABLE finding_life", true, 50, 0); err != nil {
		t.Error(err)
	}
}

func TestHistoryPackageLives(t *testing.T) {
	t.Parallel()
	e := newBreakEnv(t)
	now := e.clock.Unix() + 86400
	// lf names the source package "src-<pkg>": both names find the lives
	for _, name := range []string{"openssl", "src-openssl"} {
		ls, n, err := e.s.HistoryPackageLives(e.ctx, AllScope, name, "", now, "duration", true, 50, 0)
		if err != nil || n != 3 || len(ls) != 3 {
			t.Fatalf("%s: %+v %d %v", name, ls, n, err)
		}
		if ls[0].Secs < ls[2].Secs {
			t.Errorf("%s: not sorted by duration: %+v", name, ls)
		}
	}
	ls, n, _ := e.s.HistoryPackageLives(e.ctx, AllScope, "openssl", "", now, "host", false, 50, 0)
	closed := 0
	for _, l := range ls {
		if l.ClosedAt != nil {
			closed++
			if l.Host != "a1" || l.Secs != *l.ClosedAt-l.OpenedAt {
				t.Errorf("closed life: %+v", l)
			}
		}
	}
	if n != 3 || closed != 1 || ls[0].Host != "a1" {
		t.Errorf("lives: %+v", ls)
	}
	if _, n, _ = e.s.HistoryPackageLives(e.ctx, TenantScope("b"), "openssl", "", now, "cve", false, 50, 0); n != 1 {
		t.Errorf("tenant b sees %d lives", n)
	}
	if _, n, _ = e.s.HistoryPackageLives(e.ctx, AllScope, "nothing", "", now, "cve", false, 50, 0); n != 0 {
		t.Errorf("unknown package: %d", n)
	}
	if _, n, _ = e.s.HistoryPackageLives(e.ctx, AllScope, "openssl", "", now, "opened", false, 2, 1); n != 3 {
		t.Errorf("total with paging: %d", n)
	}
}

// TestHistoryBreakdownPlans: the breakdown reads use indexes, not scans of the big tables.
func TestHistoryBreakdownPlans(t *testing.T) {
	t.Parallel()
	e := newBreakEnv(t)
	check := func(name, q string, must string, scanned []string, args ...any) {
		t.Helper()
		p := writePlan(t, e.s, q, args...)
		t.Logf("%s: %s", name, p)
		if must != "" && !strings.Contains(p, must) {
			t.Errorf("%s does not use %s: %s", name, must, p)
		}
		for _, tb := range scanned {
			for _, part := range strings.Split(p, " | ") {
				if part == "SCAN "+tb || strings.HasPrefix(part, "SCAN "+tb+" ") && !strings.Contains(part, "USING") {
					t.Errorf("%s: full scan of %s: %s", name, tb, p)
				}
			}
		}
	}
	json := AllScope.json()
	check("package lives", `SELECT COUNT(*)`+histPkgLivesWhere, "fl_", []string{"l", "finding_life"}, "p", 0, json, 1)
	check("package lives page", `SELECT l.id`+histPkgLivesWhere+` ORDER BY l.opened_at DESC LIMIT 10`, "fl_", []string{"l", "finding_life"}, "p", 0, json, 1)
	if p := writePlan(t, e.s, `SELECT COUNT(*)`+histPkgLivesWhere, "p", 0, json, 1); !strings.Contains(p, "fl_gs") || !strings.Contains(p, "fl_pkg") {
		t.Errorf("package lives need both package indexes: %s", p)
	}
	check("host open on day", `SELECT COUNT(*)`+histHostOpenWhere, "fl_host_opened", []string{"l", "finding_life"}, 1, 5, 0, 1)
	check("fleet open on day", histOpenGroup+`SELECT COUNT(*) FROM g`, "", []string{"l", "finding_life"}, 5, 0, json)
	p := writePlan(t, e.s, histOpenGroup+`SELECT COUNT(*) FROM g`, 5, 0, json)
	if !strings.Contains(p, "fl_open") || !strings.Contains(p, "fl_closed") {
		t.Errorf("fleet open on day must read fl_open and fl_closed only: %s", p)
	}
	check("host sev series", `SELECT day, sevrank, SUM(n) FROM daily_host_counts WHERE host_id=?1 AND day>=?2 AND day<?3 GROUP BY day, sevrank`, "dhc_host", []string{"daily_host_counts"}, 1, 0, 9)
}

// A snapshot day on which a host or a scope has no finding is a day with zero,
// not a missing day: a host that was patched must drop to zero in its chart.
// A day on which the host was not covered stays absent (unknown is not zero).
func TestHistorySevSeriesKeepsZeroDays(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "a1", "b1", "n1")
	var hs []HostSnapshot
	for _, h := range []struct{ name, tenant string }{{"a1", "a"}, {"b1", "b"}} {
		hs = append(hs, HostSnapshot{Name: h.name, ZabbixID: "z-" + h.name, TenantID: h.tenant})
	}
	if err := e.s.ReplaceSnapshot(e.ctx, hs); err != nil {
		t.Fatal(err)
	}
	e.scan("a1", false, nil, lf("a1", "CVE-1", "openssl", "1"))
	e.scan("b1", false, nil, lf("b1", "CVE-1", "openssl", "1"))
	snap := func() {
		t.Helper()
		if _, err := e.s.SnapshotDaily(e.ctx); err != nil {
			t.Fatal(err)
		}
	}
	snap() // day 0: both have one finding
	e.advance(24 * time.Hour)
	e.scan("b1", false, nil) // b1 is patched
	// n1 appears in the inventory but is not scanned yet
	if err := e.s.ReplaceSnapshot(e.ctx, append(hs, HostSnapshot{Name: "n1", ZabbixID: "z-n1", TenantID: "b"})); err != nil {
		t.Fatal(err)
	}
	snap() // day 1
	e.advance(24 * time.Hour)
	snap() // day 2
	to := e.clock.Unix() + 86400
	totals := func(ds []HistSevDay) []int {
		var out []int
		for _, d := range ds {
			out = append(out, d.Total())
		}
		return out
	}
	eq := func(name string, got []HistSevDay, want ...int) {
		t.Helper()
		g := totals(got)
		if len(g) != len(want) {
			t.Errorf("%s: %v, want %v", name, g, want)
			return
		}
		for i := range g {
			if g[i] != want[i] {
				t.Errorf("%s: %v, want %v", name, g, want)
				return
			}
		}
	}
	h, err := e.s.HistorySevSeries(e.ctx, AllScope, "b1", 0, to)
	if err != nil {
		t.Fatal(err)
	}
	eq("patched host", h, 1, 0, 0)
	b, _ := e.s.HistorySevSeries(e.ctx, TenantScope("b"), "", 0, to)
	eq("tenant with no finding left", b, 1, 0, 0)
	all, _ := e.s.HistorySevSeries(e.ctx, AllScope, "", 0, to)
	eq("fleet", all, 2, 1, 1)
	// not scanned yet: no day at all, never a zero
	n, err := e.s.HistorySevSeries(e.ctx, AllScope, "n1", 0, to)
	if err != nil {
		t.Fatal(err)
	}
	eq("unscanned host", n)
	// a range without a snapshot stays empty
	old, _ := e.s.HistorySevSeries(e.ctx, AllScope, "b1", 0, 86400*100)
	eq("before the snapshots", old)
	// below the thinning mark the host rows of the days that are not a Monday are deleted:
	// such a day is unknown for the host, not zero (day 1 is a Monday, day 2 is not)
	if _, err := e.s.db.ExecContext(e.ctx, `INSERT INTO history_state(k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`,
		histKeyThinnedThrough, "99999"); err != nil {
		t.Fatal(err)
	}
	if wd := time.Unix(h[1].Day, 0).UTC().Weekday(); wd != time.Monday {
		t.Fatalf("day 1 of the test is a %s, the test needs a Monday", wd)
	}
	thin, _ := e.s.HistorySevSeries(e.ctx, AllScope, "b1", 0, to)
	eq("thinned host days", thin, 1, 0)
	// the fleet counts are never thinned
	b, _ = e.s.HistorySevSeries(e.ctx, TenantScope("b"), "", 0, to)
	eq("tenant after thinning", b, 1, 0, 0)
}

// A life on a host that left the inventory ends when the host went: its
// duration does not grow after that, and the duration sort uses the same end.
func TestHistoryLifeDurationEndsWhenHostIsGone(t *testing.T) {
	t.Parallel()
	e := newBreakEnv(t)
	e.advance(24 * time.Hour)
	// b1 leaves the inventory
	if err := e.s.ReplaceSnapshot(e.ctx, []HostSnapshot{{Name: "a1", ZabbixID: "z-a1", TenantID: "a"}, {Name: "a2", ZabbixID: "z-a2", TenantID: "a"}}); err != nil {
		t.Fatal(err)
	}
	goneAt := e.clock.Unix()
	e.advance(30 * 24 * time.Hour)
	now := e.clock.Unix()
	ls, _, err := e.s.HistoryPackageLives(e.ctx, AllScope, "openssl", "", now, "duration", true, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	var b1, a2 *HistLife
	for i := range ls {
		switch ls[i].Host {
		case "a2":
			a2 = &ls[i]
		default:
			if strings.HasPrefix(ls[i].Host, "b1") {
				b1 = &ls[i]
			}
		}
	}
	if b1 == nil || a2 == nil {
		t.Fatalf("lives: %+v", ls)
	}
	if b1.GoneAt == nil || b1.ClosedAt != nil {
		t.Fatalf("b1 must be gone with an open life: %+v", b1)
	}
	if want := *b1.GoneAt - b1.OpenedAt; b1.Secs != want || *b1.GoneAt != goneAt {
		t.Errorf("gone host: open for %d s, want %d (until the host went at %d)", b1.Secs, want, goneAt)
	}
	if a2.Secs != now-a2.OpenedAt {
		t.Errorf("present host: open for %d s, want %d", a2.Secs, now-a2.OpenedAt)
	}
	// longest first: a2 (still open, 33 days) before b1 (3 days until the host went)
	if ls[0].Host != "a2" {
		t.Errorf("duration order: %s first, want a2", ls[0].Host)
	}
	// the CVE page sorts its lives by the same duration
	hl, _, err := e.s.HistoryCVEHostLives(e.ctx, AllScope, "CVE-1", "duration", true, 50, 0)
	if err != nil || len(hl) != 3 {
		t.Fatalf("cve lives: %+v %v", hl, err)
	}
	if hl[0].Host != "a2" {
		t.Errorf("cve page duration order: %s first, want a2", hl[0].Host)
	}
}
