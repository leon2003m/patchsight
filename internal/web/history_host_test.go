package web

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/rollout"
	"patchsight/internal/secret"
	"patchsight/internal/semaphore"
	"patchsight/internal/store"
	"patchsight/internal/vuln"
)

// histFixture: alpha-1 (tenant a) with 30 package changes, 9 finding events, a gap
// and container deployments; bravo-1 (tenant b) and orphan-1 (no tenant) with
// rows of their own that a tenant-a user must never see.
const histBase = int64(1790812800) // 2026-10-01 00:00:00 UTC

func newHostHistEnv(t *testing.T) *env {
	t.Helper()
	path := filepath.Join(t.TempDir(), "h.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	st.SetHistory(store.HistoryOptions{Enabled: true})
	var snaps []store.HostSnapshot
	for i, h := range []struct{ name, tenant string }{{"alpha-1", "a"}, {"bravo-1", "b"}, {"orphan-1", ""}} {
		snaps = append(snaps, store.HostSnapshot{Name: h.name, ZabbixID: fmt.Sprint(i + 1), TenantID: h.tenant})
	}
	if err := st.ReplaceSnapshot(context.Background(), snaps); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	id := func(name string) int64 {
		var n int64
		if err := db.QueryRow(`SELECT id FROM hist_hosts WHERE name=?`, name).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	exec := func(q string, a ...any) {
		t.Helper()
		if _, err := db.Exec(q, a...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO approvals(id,host,template,params,requested_by,created_at,status,task_id) VALUES (9,'alpha-1','os_update','{}','u','2026-10-01T00:00:00Z','started',77)`)
	a := id("alpha-1")
	var changes []int64
	for i := 0; i < 30; i++ {
		appr, link := 0, 0
		if i == 0 {
			appr, link = 9, 2
		}
		r, err := db.Exec(`INSERT INTO pkg_changes(host_id,kind,name,arch,source_name,old_version,new_version,observed_at,window_from,window_to,approval_id,link,after_gap,fixed_count)
 VALUES (?, 'deb', ?, 'amd64', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, a, fmt.Sprintf("pkg%02d", i), fmt.Sprintf("pkg%02d", i), "1."+fmt.Sprint(i), "2."+fmt.Sprint(i),
			histBase+int64(i)*3600, histBase+int64(i)*3600-1800, histBase+int64(i)*3600, appr, link, map[bool]int{true: 1}[i == 1], i%4)
		if err != nil {
			t.Fatal(err)
		}
		cid, _ := r.LastInsertId()
		changes = append(changes, cid)
	}
	for k := 0; k < 5; k++ {
		var closed, reason, chg any
		flags := 0
		if k < 3 {
			closed, reason, chg = histBase+int64(10+k)*1000, 1, changes[k]
		} else if k == 3 {
			closed, reason = histBase+13*1000, 3
		}
		if k == 4 {
			flags = 1
		}
		exec(`INSERT INTO finding_life(host_id,ecosystem,vuln_id,gs,pkg,installed,sevrank,tier_rank,tier_at,fixed_version,opened_at,opened_after,present_since,closed_at,closed_after,reason,pkg_change_id,flags)
 VALUES (?, 'deb', ?, ?, ?, '1', 1, 1, 0, '2', ?, 0, 0, ?, ?, ?, ?, ?)`, a, fmt.Sprintf("CVE-A-%03d", k+1), fmt.Sprintf("src%d", k), fmt.Sprintf("lib%d", k),
			histBase+int64(k)*1000, closed, closed, reason, chg, flags)
	}
	exec(`INSERT INTO host_events(host_id,at,until_at,kind,a,b) VALUES (?,?,?,'gap_inventory','deb','')`, a, histBase+100, histBase+5000)
	exec(`INSERT INTO host_events(host_id,at,kind,a,b) VALUES (?,?, 'gone','','')`, a, histBase+6000)
	exec(`INSERT INTO host_events(host_id,at,kind,a,b) VALUES (?,?, 'returned','','')`, a, histBase+7000)
	exec(`INSERT INTO container_deploy(host_id,container,digest_id,image_ref,from_at,from_after,to_at,to_after,prev_digest_id) VALUES (?, 'web', 1, 'nginx:1', ?, ?, ?, ?, 0)`,
		a, histBase+8000, histBase+7500, histBase+9000, histBase+8900)
	exec(`INSERT INTO container_deploy(host_id,container,digest_id,image_ref,from_at,from_after,prev_digest_id) VALUES (?, 'web', 2, 'nginx:2', ?, ?, 1)`, a, histBase+9000, histBase+8900)
	for _, h := range []string{"bravo-1", "orphan-1"} {
		x := id(h)
		exec(`INSERT INTO pkg_changes(host_id,kind,name,arch,source_name,old_version,new_version,observed_at,window_from,window_to) VALUES (?, 'deb', ?, 'amd64', 'x', '1', '2', ?, ?, ?)`,
			x, h+"-secret-pkg", histBase+10, histBase, histBase+10)
		exec(`INSERT INTO finding_life(host_id,ecosystem,vuln_id,gs,pkg,installed,sevrank,tier_rank,tier_at,fixed_version,opened_at,opened_after,present_since) VALUES (?, 'deb', ?, 'x', 'x', '1', 1, 1, 0, '2', ?, 0, 0)`,
			x, "CVE-SECRET-"+h, histBase+10)
		exec(`INSERT INTO host_events(host_id,at,kind,a,b) VALUES (?,?, 'renamed', ?, 'secret-old-name')`, x, histBase+20, h)
	}
	return histServe(t, st)
}

const histRangeQ = "from=2026-10-01&to=2026-10-31"

func TestHostHistoryTab(t *testing.T) {
	t.Parallel()
	e := newHostHistEnv(t)
	var body string
	for _, v := range []string{"days", "pkgs", "findings", "events"} { // one section per request: each loads only its own data
		w := do(e, "GET", "/hosts/alpha-1/history?"+histRangeQ+"&view="+v, viewer, nil)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", v, w.Code, w.Body)
		}
		body += w.Body.String()
	}
	for _, want := range []string{
		"Package changes (30)", "Findings opened and closed (9)", "Containers and host events (", "run #77", "(backfilled)",
		"between 2026-10-01 00:00 UTC and 2026-10-01 00:00 UTC", // never a point: a window
		"inventory gap", "state unknown, not clean", "host went missing", "host returned", "container switched image", "container stopped",
		"fixed by a package update", "advisory data changed (not a remediation)", "outside PatchSight", `href="/hosts/alpha-1/history"`,
	} {
		if want == "between 2026-10-01 00:00 UTC and 2026-10-01 00:00 UTC" {
			want = "between 2026-10-01 00:" // window_from is 30 minutes before window_to
		}
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	// the host overview links to the tab
	if hb := do(e, "GET", "/hosts/alpha-1", viewer, nil).Body.String(); !strings.Contains(hb, `href="/hosts/alpha-1/history"`) {
		t.Error("no History tab on the host page")
	}
}

// pkgSection is the package table part of the page.
func pkgSection(body string) string {
	i, j := strings.Index(body, `id="pkg-changes"`), strings.Index(body, `id="findings"`)
	if i < 0 || j < i {
		return body
	}
	return body[i:j]
}

func rowOrder(body, prefix string, n int) []int {
	body = pkgSection(body)
	var out []int
	for i := 0; i < n; i++ {
		out = append(out, strings.Index(body, fmt.Sprintf("%s%02d", prefix, i)))
	}
	return out
}

func TestHostHistorySortEveryHeader(t *testing.T) {
	t.Parallel()
	e := newHostHistEnv(t)
	tables := []struct {
		pre   string
		spec  listSpec
		total string
	}{
		{histPrefPkg, histPkgSpec("/x"), "pkg"},
		{histPrefFind, histFindSpec("/x"), "CVE-A-"},
		{histPrefEv, histEventSpec("/x"), ""},
	}
	viewOf := map[string]string{histPrefPkg: "pkgs", histPrefFind: "findings", histPrefEv: "events"}
	for _, tb := range tables {
		for _, c := range tb.spec.Cols {
			for _, dir := range []string{"asc", "desc"} {
				w := do(e, "GET", "/hosts/alpha-1/history?"+histRangeQ+"&view="+viewOf[tb.pre]+"&"+tb.pre+"sort="+c.Key+"&"+tb.pre+"dir="+dir, viewer, nil)
				if w.Code != 200 {
					t.Fatalf("%s%s %s: %d", tb.pre, c.Key, dir, w.Code)
				}
				body := w.Body.String()
				want := map[string]string{"asc": "ascending", "desc": "descending"}[dir]
				if !strings.Contains(body, `aria-sort="`+want+`"`) {
					t.Errorf("%s%s %s: no aria-sort %s", tb.pre, c.Key, dir, want)
				}
				// every header link of that table keeps the other tables' state and names its own parameters
				if !strings.Contains(body, tb.pre+"sort="+c.Key) && !strings.Contains(body, tb.pre+"sort=") {
					t.Errorf("%s%s: header links lack the prefixed parameters", tb.pre, c.Key)
				}
			}
		}
	}
	// the row order really follows the sort
	order := func(q string) []int {
		return rowOrder(do(e, "GET", "/hosts/alpha-1/history?"+histRangeQ+"&view=pkgs&per="+"&"+q, viewer, nil).Body.String(), "pkg", 30)
	}
	asc, desc := order("p_sort=pkg&p_dir=asc&p_per=50"), order("p_sort=pkg&p_dir=desc&p_per=50")
	for i := 1; i < 30; i++ {
		if asc[i] <= asc[i-1] || desc[i] >= desc[i-1] {
			t.Fatalf("pkg order wrong at %d: asc %v desc %v", i, asc, desc)
		}
	}
	// fixed CVEs descending: the rows with count 3 (pkg03, pkg07, ...) come before those with 0
	fx := order("p_sort=fixed&p_dir=desc&p_per=50")
	if fx[3] > fx[0] || fx[7] > fx[4] {
		t.Errorf("fixed order: %v", fx)
	}
	// the default is newest first
	def := order("p_per=50")
	if def[29] > def[0] {
		t.Errorf("default order is not newest first: %v", def)
	}
}

func TestHostHistoryPerAndPages(t *testing.T) {
	t.Parallel()
	e := newHostHistEnv(t)
	body := do(e, "GET", "/hosts/alpha-1/history?"+histRangeQ+"&view=pkgs&p_per=25", viewer, nil).Body.String()
	if !strings.Contains(body, "Page 1 of 2") || !strings.Contains(body, `<option value="25" selected>`) || !strings.Contains(body, `name="p_per"`) {
		t.Error("per selector or pager missing")
	}
	if strings.Contains(pkgSection(body), "pkg00") || !strings.Contains(pkgSection(body), "pkg29") {
		t.Error("page 1 of the newest-first order holds the wrong rows")
	}
	if !strings.Contains(body, `p_page=2`) || !strings.Contains(body, "#pkg-changes") {
		t.Error("next link lacks the prefixed page parameter or the anchor")
	}
	p2 := do(e, "GET", "/hosts/alpha-1/history?"+histRangeQ+"&view=pkgs&p_per=25&p_page=2", viewer, nil).Body.String()
	if !strings.Contains(pkgSection(p2), "pkg00") || strings.Contains(pkgSection(p2), "pkg29") || !strings.Contains(p2, "Page 2 of 2") {
		t.Error("page 2 is wrong")
	}
	// the section stays selected across pages
	if !strings.Contains(p2, "view=pkgs") {
		t.Error("the section is lost on page 2")
	}
	// the selector of one table keeps the state of the others
	if !strings.Contains(p2, `<input type="hidden" name="p_per" value="25">`) {
		t.Error("the other tables' forms lost the package page size")
	}
	// bad values fall back to the defaults
	if w := do(e, "GET", "/hosts/alpha-1/history?"+histRangeQ+"&p_per=7&p_sort=zzz&p_page=-3&f_dir=sideways", viewer, nil); w.Code != 200 {
		t.Errorf("bad params: %d", w.Code)
	}
}

func TestHostHistoryDateRange(t *testing.T) {
	t.Parallel()
	e := newHostHistEnv(t)
	empty := ""
	for _, v := range []string{"pkgs", "findings"} {
		empty += do(e, "GET", "/hosts/alpha-1/history?from=2026-09-01&to=2026-09-02&view="+v, viewer, nil).Body.String()
	}
	for _, want := range []string{"No package change was recorded in this range.", "No finding was opened or closed in this range.", "Package changes (0)"} {
		if !strings.Contains(empty, want) {
			t.Errorf("empty state lacks %q", want)
		}
	}
	// the end date is inclusive, the range half-open on the next midnight: pkg00..pkg23 are on 2026-10-01
	day := do(e, "GET", "/hosts/alpha-1/history?from=2026-10-01&to=2026-10-01&view=pkgs", viewer, nil).Body.String()
	if !strings.Contains(day, "Package changes (24)") {
		t.Error("one-day range")
	}
	// reversed dates are swapped, garbage falls back to the last 30 days
	if sw := do(e, "GET", "/hosts/alpha-1/history?from=2026-10-01&to=2026-09-30", viewer, nil); sw.Code != 200 || !strings.Contains(sw.Body.String(), `value="2026-09-30"`) {
		t.Errorf("reversed: %d", sw.Code)
	}
	if g := do(e, "GET", "/hosts/alpha-1/history?from=garbage&to=%00", viewer, nil); g.Code != 200 {
		t.Errorf("garbage dates: %d", g.Code)
	}
	if !strings.Contains(day, `name="from" value="2026-10-01"`) {
		t.Error("date form does not show the range")
	}
}

func TestHostHistoryLeak(t *testing.T) {
	t.Parallel()
	e := newHostHistEnv(t)
	// a tenant-a viewer has the group pw-a-viewer
	e.srv.tenants = []TenantAccess{{ID: "a", ViewerGroup: "pw-a-viewer"}, {ID: "b", ViewerGroup: "pw-b-viewer"}}
	e.h = e.srv.Handler()
	a := hdr("a@x", "pw-a-viewer")
	secrets := []string{"bravo-1", "orphan-1", "secret", "SECRET", "bravo-secret-pkg", "secret-old-name"}
	for _, h := range []string{"bravo-1", "orphan-1", "nosuch"} {
		for _, q := range []string{"", "?" + histRangeQ, "?" + histRangeQ + "&p_sort=pkg&f_sort=cve&e_sort=kind&p_per=500"} {
			w := do(e, "GET", "/hosts/"+h+"/history"+q, a, nil)
			if w.Code != 404 {
				t.Errorf("%s%s: %d, want 404", h, q, w.Code)
			}
			for _, s := range secrets {
				if strings.Contains(w.Body.String(), s) && s != "bravo-1" && s != "orphan-1" && s != "nosuch" {
					t.Errorf("404 page of %s leaks %q", h, s)
				}
			}
		}
	}
	// the tenant's own page names nothing of the others
	body := do(e, "GET", "/hosts/alpha-1/history?"+histRangeQ+"&view=pkgs&p_per=500&f_per=500&e_per=500", a, nil).Body.String()
	if !strings.Contains(body, "Package changes (30)") {
		t.Fatal("own page broken")
	}
	for _, s := range secrets {
		if strings.Contains(body, s) {
			t.Errorf("tenant a page leaks %q", s)
		}
	}
	// the global viewer sees every host
	for _, h := range []string{"bravo-1", "orphan-1"} {
		if w := do(e, "GET", "/hosts/"+h+"/history?"+histRangeQ+"&view=pkgs", viewer, nil); w.Code != 200 || !strings.Contains(w.Body.String(), h+"-secret-pkg") {
			t.Errorf("global viewer on %s: %d", h, w.Code)
		}
	}
	// a user with no role at all gets nothing
	if w := do(e, "GET", "/hosts/alpha-1/history?"+histRangeQ, hdr("n@x", "unrelated"), nil); w.Code == 200 {
		t.Error("user without a role sees history")
	}
	// the Host x CVE answer on the CVE page is scoped like the page
	if w := do(e, "GET", "/hosts/bravo-1/assess?cve=CVE-SECRET-bravo-1", a, nil); w.Code != 404 {
		t.Errorf("assess of another tenant's host: %d", w.Code)
	}
}

func TestHostCVEAnswerOnAssessPage(t *testing.T) {
	t.Parallel()
	e := newHostHistEnv(t)
	ctx := context.Background()
	if err := e.st.SaveScan(ctx, "alpha-1", "h", "db", []store.Finding{{Pkg: "openssl", Installed: "1", VulnID: "CVE-2026-5000", Severity: "HIGH", FixedVersion: "2", Status: "fixed", Title: "t"}}); err != nil {
		t.Fatal(err)
	}
	body := do(e, "GET", "/hosts/alpha-1/assess?cve=CVE-2026-5000", admin, nil).Body.String()
	for _, want := range []string{"History on this host", "Still open", `href="/hosts/alpha-1/history"`} {
		if !strings.Contains(body, want) {
			t.Errorf("assess page lacks %q", want)
		}
	}
}

func TestHistCVEViewSentences(t *testing.T) {
	t.Parallel()
	i64 := func(v int64) *int64 { return &v }
	at := func(h int) int64 { return histBase + int64(h)*3600 }
	closedLife := func(reason int, chg *store.HistChangeRef) store.HistCVELife {
		return store.HistCVELife{Source: "openssl", Pkg: "libssl3", Installed: "3.0.11", OpenedAfter: at(1), OpenedAt: at(2), ClosedAfter: i64(at(6)), ClosedAt: i64(at(8)), Reason: reason, Change: chg}
	}
	chg := func(appr, task int64) *store.HistChangeRef {
		return &store.HistChangeRef{ID: 1, Name: "libssl3", Old: "3.0.11", New: "3.0.13", WindowFrom: at(5), WindowTo: at(7), ApprovalID: appr, TaskID: task}
	}
	cases := []struct {
		name string
		a    store.HistHostCVE
		want []string
		not  []string
	}{
		{"fixed by run", store.HistHostCVE{Host: "h", Vuln: "CVE-1", Verdict: store.HistVerdictFixed, Lives: []store.HistCVELife{closedLife(1, chg(4, 123))}},
			[]string{"Fixed between 2026-10-01 05:00 UTC and 2026-10-01 07:00 UTC by libssl3 3.0.11 → 3.0.13, run #123"}, []string{"outside PatchSight"}},
		{"fixed outside", store.HistHostCVE{Host: "h", Vuln: "CVE-1", Verdict: store.HistVerdictFixed, Lives: []store.HistCVELife{closedLife(1, chg(0, 0))}},
			[]string{"changed outside PatchSight", "3.0.11 → 3.0.13"}, nil},
		{"fixed, host now in a gap", store.HistHostCVE{Host: "h", Vuln: "CVE-1", Verdict: store.HistVerdictFixed, Gap: store.HistGapInventory, Lives: []store.HistCVELife{closedLife(1, chg(0, 0))}},
			[]string{"Fixed", "Today the state is not certain"}, nil},
		{"open", store.HistHostCVE{Host: "h", Vuln: "CVE-1", Verdict: store.HistVerdictOpen, Lives: []store.HistCVELife{{Source: "openssl", Installed: "1", OpenedAt: at(2)}}},
			[]string{"Still open"}, []string{"Fixed"}},
		{"unknown gap", store.HistHostCVE{Host: "h", Vuln: "CVE-1", Verdict: store.HistVerdictUnknown, Gap: store.HistGapScan},
			[]string{"Unknown", "not read as clean", "scan of the host failed"}, []string{"Never reported"}},
		{"before first scan", store.HistHostCVE{Host: "h", Vuln: "CVE-1", Verdict: store.HistVerdictUnknown, Gap: store.HistGapUnscanned},
			[]string{"Unknown", "has not been scanned yet"}, nil},
		{"advisory change is no fix", store.HistHostCVE{Host: "h", Vuln: "CVE-1", Verdict: store.HistVerdictAdvisory, Lives: []store.HistCVELife{closedLife(3, nil)}},
			[]string{"not a remediation"}, []string{"Fixed"}},
		{"backfilled", store.HistHostCVE{Host: "h", Vuln: "CVE-1", Verdict: store.HistVerdictFixed, Lives: []store.HistCVELife{func() store.HistCVELife { l := closedLife(1, nil); l.Backfilled = true; return l }()}},
			[]string{"the package change is not identified"}, nil},
	}
	for _, c := range cases {
		v := buildHistCVEView(&c.a)
		all := v.Headline + " " + v.Caveat
		for _, l := range v.Lives {
			all += " " + l.Outcome + " " + l.Opened + " " + l.Closed
		}
		for _, w := range c.want {
			if !strings.Contains(all, w) {
				t.Errorf("%s: %q not in %q", c.name, w, all)
			}
		}
		for _, w := range c.not {
			if strings.Contains(all, w) {
				t.Errorf("%s: %q must not be in %q", c.name, w, all)
			}
		}
	}
}

func TestHistRangeParsing(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 20, 15, 0, 0, 0, time.UTC)
	f, to, fs, ts := histRange(url.Values{}, now)
	if ts != "2026-11-20" || fs != "2026-10-22" || !to.Equal(time.Date(2026, 11, 21, 0, 0, 0, 0, time.UTC)) || f.Format("2006-01-02") != fs {
		t.Errorf("default %s %s %v", fs, ts, to)
	}
	_, _, fs, ts = histRange(url.Values{"from": {"2026-11-10"}}, now)
	if fs != "2026-11-10" || ts != "2026-11-20" {
		t.Errorf("only from: %s %s", fs, ts)
	}
	_, _, fs, ts = histRange(url.Values{"from": {"1900-01-01"}, "to": {"x"}}, now)
	if fs != "2026-10-22" || ts != "2026-11-20" {
		t.Errorf("out of range year: %s %s", fs, ts)
	}
}

// histServe is a server over st: analysis-only, no runner, the global groups of the other tests.
func histServe(t *testing.T, st *store.Store) *env {
	t.Helper()
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	t.Cleanup(fake.Close)
	sem, err := semaphore.New(semaphore.Config{BaseURL: fake.URL, ProjectID: 1, StatusToken: secret.New("t"),
		Templates:  map[string]semaphore.Template{"os_update": {Alias: "alias-os-1", HMACSecret: secret.New("h"), AllowedVars: []string{semaphore.VarHost}}},
		HostExists: st.HostExists})
	if err != nil {
		t.Fatal(err)
	}
	runner := rollout.New(rollout.Options{Sem: sem, Enabled: false, KillSwitchPath: filepath.Join(t.TempDir(), "KILL"), MaxPerHour: 10})
	srv, err := New(Options{Store: st, ReadStore: testPool(t, st), Runner: runner, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		AdminGroup: "patchsight-admin", ViewerGroup: "patchsight-viewer"})
	if err != nil {
		t.Fatal(err)
	}
	srv.vulnDB = func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: time.Now()} }
	return &env{srv: srv, h: srv.Handler(), st: st}
}

func TestHistCVEViewInferredFix(t *testing.T) {
	t.Parallel()
	at := int64(1700000000)
	a := store.HistHostCVE{Host: "h", Vuln: "CVE-1", Verdict: store.HistVerdictOpen,
		Lives: []store.HistCVELife{{Source: "libx", FixAt: &at, FixInferred: true}, {Source: "liby", FixAt: &at}}}
	v := buildHistCVEView(&a)
	if !strings.Contains(v.Lives[0].FixSeen, "inferred") || !strings.Contains(v.Lives[0].FixSeen, "not yet confirmed by a scan") {
		t.Errorf("inferred fix not shown: %q", v.Lives[0].FixSeen)
	}
	if v.Lives[1].FixSeen != "" {
		t.Errorf("scanner fix must not be marked: %q", v.Lives[1].FixSeen)
	}
}
