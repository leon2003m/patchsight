package web

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/rollout"
	"patchsight/internal/store"
)

// histEnv is a small recorded history over ~12 days with two tenants:
//
//	day 0   alpha-1, alpha-2 (tenant a), bravo-1 (tenant b); all have CVE-2026-5000 (host) and run
//	        the image with CVE-2026-6000; bravo-1 also has CVE-2026-5001 and the image CVE-2026-6001
//	day 2   alpha-3 appears (never scanned until day 10: unknown before)
//	day 5   alpha-1 is fixed (scan without the finding)
//	day 8   alpha-2's scan fails (gap), the CVE stays open on it
type histEnv struct {
	*env
	base time.Time
	path string
}

var (
	histA = hdr("a-viewer@x", "pw-a-viewer")
	histB = hdr("b-viewer@x", "pw-b-viewer")
	histG = hdr("g-viewer@x", "patchsight-viewer")
)

func newHistEnv(t *testing.T) *histEnv {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "hist.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	base := time.Now().UTC().Truncate(24 * time.Hour).Add(-14*24*time.Hour + 6*time.Hour)
	clock := base
	st.SetClock(func() time.Time { return clock })
	st.SetHistory(store.HistoryOptions{Enabled: true})
	dig := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	snap := func(name, tenant string, id int, ctrs ...inventory.Container) store.HostSnapshot {
		return store.HostSnapshot{Name: name, ZabbixID: fmt.Sprint(id), TenantID: tenant, IPs: []string{fmt.Sprintf("10.0.0.%d", id)},
			Packages:   []inventory.Package{{Name: "openssl", Version: "1", Arch: "amd64", SourceName: "openssl", SourceVersion: "1"}},
			Containers: ctrs, ContainersKnown: true}
	}
	shared := inventory.Container{Name: "web", ImageRef: "registry.example/shared:1", ImageDigest: dig("c"), State: "running", ScanRef: "registry.example/shared@" + dig("c")}
	other := inventory.Container{Name: "zz-b", ImageRef: "registry.example/zzb:1", ImageDigest: dig("b"), State: "running", ScanRef: "registry.example/zzb@" + dig("b")}
	hosts := []store.HostSnapshot{snap("alpha-1", "a", 1, shared), snap("alpha-2", "a", 2, shared), snap("bravo-1", "b", 3, shared, other)}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.ReplaceSnapshot(ctx, hosts))
	cveX := store.Finding{Pkg: "openssl", Installed: "1", VulnID: "CVE-2026-5000", Severity: "HIGH", FixedVersion: "2", Status: "fixed", Title: "shared"}
	cveB := store.Finding{Pkg: "otherpkg", Installed: "1", VulnID: "CVE-2026-5001", Severity: "CRITICAL", Status: "affected", Title: "b only"}
	for _, h := range []string{"alpha-1", "alpha-2"} {
		must(st.SaveScan(ctx, h, "h", "db", []store.Finding{cveX}))
	}
	must(st.SaveScan(ctx, "bravo-1", "h", "db", []store.Finding{cveX, cveB}))
	must(st.SaveImageScan(ctx, dig("c"), "registry.example/shared@"+dig("c"), "db", 0, []store.Finding{
		{Pkg: "libz", Installed: "1", VulnID: "CVE-2026-6000", Severity: "CRITICAL", Status: "affected", Title: "image"}}))
	must(st.SaveImageScan(ctx, dig("b"), "registry.example/zzb@"+dig("b"), "db", 0, []store.Finding{
		{Pkg: "libq", Installed: "1", VulnID: "CVE-2026-6001", Severity: "HIGH", Status: "affected", Title: "image b"}}))
	_, err = st.SnapshotDaily(ctx)
	must(err)
	clock = base.Add(2 * 24 * time.Hour)
	must(st.ReplaceSnapshot(ctx, append(hosts, snap("alpha-3", "a", 4, shared))))
	_, err = st.SnapshotDaily(ctx)
	must(err)
	clock = base.Add(5 * 24 * time.Hour)
	must(st.SaveScan(ctx, "alpha-1", "h", "db", nil))
	_, err = st.SnapshotDaily(ctx)
	must(err)
	clock = base.Add(8 * 24 * time.Hour)
	must(st.SaveScanFailure(ctx, "alpha-2", "boom"))
	_, err = st.SnapshotDaily(ctx)
	must(err)
	clock = base.Add(10 * 24 * time.Hour)
	must(st.SaveScan(ctx, "alpha-3", "h", "db", []store.Finding{cveX}))
	_, err = st.SnapshotDaily(ctx)
	must(err)
	srv, err := New(Options{Store: st, ReadStore: testPool(t, st), Runner: rollout.New(rollout.Options{KillSwitchPath: filepath.Join(t.TempDir(), "KILL")}), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		AdminGroup: "patchsight-admin", ViewerGroup: "patchsight-viewer",
		Tenants: []TenantAccess{{ID: "a", ViewerGroup: "pw-a-viewer"}, {ID: "b", ViewerGroup: "pw-b-viewer"}}})
	if err != nil {
		t.Fatal(err)
	}
	return &histEnv{env: &env{srv: srv, h: srv.Handler(), st: st}, base: base, path: dbPath}
}

func (e *histEnv) day(n int) string {
	return e.base.Add(time.Duration(n) * 24 * time.Hour).Format("2006-01-02")
}

func (e *histEnv) get(t *testing.T, h map[string][]string, path string, want int) string {
	t.Helper()
	w := do(e.env, "GET", path, h, nil)
	if w.Code != want {
		t.Fatalf("GET %s: %d, want %d\n%s", path, w.Code, want, w.Body)
	}
	return w.Body.String()
}

func TestHistoryCVEPage(t *testing.T) {
	t.Parallel()
	e := newHistEnv(t)
	b := e.get(t, histA, "/cves/CVE-2026-5000/timeline", 200)
	for _, s := range []string{"First seen", "alpha-1", "alpha-2", "Data of the chart", `class="hchart"`, "Lives per host", "Lives per container"} {
		if !strings.Contains(b, s) {
			t.Errorf("tenant a page lacks %q", s)
		}
	}
	if strings.Contains(b, "bravo-1") {
		t.Error("tenant a sees tenant b's host")
	}
	if !strings.Contains(b, "Still open on 2 host") || !strings.Contains(b, "Affected so far: 3 host(s)") {
		t.Errorf("sentence: %s", regexp.MustCompile(`First seen[^<]*`).FindString(b))
	}
	if svg := histSVG(b); strings.Contains(svg, "NaN") || strings.Contains(svg, "style=") || strings.Contains(svg, "<script") {
		t.Error("chart must be plain svg: no NaN, inline style or script")
	}
	g := e.get(t, histG, "/cves/CVE-2026-5000/timeline", 200)
	if !strings.Contains(g, "bravo-1") || !strings.Contains(g, "Affected so far: 4 host(s)") {
		t.Error("global viewer sees the whole fleet")
	}
	// the image side
	c := e.get(t, histA, "/cves/CVE-2026-6000/timeline?show=containers", 200)
	if !strings.Contains(c, "web") || !strings.Contains(c, "registry.example/shared") || strings.Contains(c, "bravo-1") {
		t.Errorf("container side wrong")
	}
	e.get(t, histA, "/cves/CVE-2026-5000/timeline?mode=bogus", 200)
	// an id with no record in scope has no page (the same 404 as an unknown id); the old URL still redirects
	e.get(t, histA, "/cves/CVE-NONE-0000/timeline", 404)
	for _, p := range []string{"/cves/CVE-2026-5000/timeline?date=yesterday", "/cves/CVE-2026-5000/timeline?date=2026-13-45",
		"/history/day?date=nope"} {
		e.get(t, histA, p, 400)
	}
	if e.get(t, histA, "/cves/CVE-2026-5000/timeline?mode=exposed", 200) == "" {
		t.Error("exposed")
	}
}

func TestHistoryCVELeak(t *testing.T) {
	t.Parallel()
	e := newHistEnv(t)
	for _, p := range []string{
		"/cves/CVE-2026-5001/timeline", "/cves/CVE-2026-5001/timeline?mode=exposed", "/cves/CVE-2026-5001/timeline?date=" + e.day(3),
		"/cves/CVE-2026-6001/timeline", "/cves/CVE-2026-6001/timeline?date=" + e.day(3) + "&mode=exposed",
	} {
		b := e.get(t, histA, p, 404) // nothing in scope: the page does not exist for tenant a
		for _, bad := range []string{"bravo", "zz-b", "zzb", "hchart", "First seen", "Affected so far", "host(s) and", "At most"} {
			if strings.Contains(b, bad) {
				t.Errorf("%s leaks %q", p, bad)
			}
		}
		pb := p
		if strings.Contains(p, "6001") && !strings.Contains(p, "date=") { // a container CVE: its lives are in the containers table
			pb += "?show=containers"
		}
		if bb := e.get(t, histB, pb, 200); !strings.Contains(bb, "bravo-1") {
			t.Errorf("%s: tenant b sees nothing of its own CVE", p)
		}
	}
	// a user with no tenant sees nothing at all
	for _, p := range []string{"/cves/CVE-2026-5000/timeline", "/history/day?date=" + e.day(3)} {
		if b := e.get(t, hdr("nobody@x", "unrelated"), p, 403); strings.Contains(b, "alpha-") || strings.Contains(b, "bravo-") {
			t.Error("no-tenant user sees history")
		}
	}
	for _, h := range []map[string][]string{histA, histB} {
		d := e.get(t, h, "/history/day?date="+e.day(3), 200)
		other := map[bool]string{true: "bravo-1", false: "alpha-"}[len(h["X-Forwarded-Groups"]) > 0 && h["X-Forwarded-Groups"][0] == "pw-a-viewer"]
		if strings.Contains(d, other) {
			t.Errorf("day view leaks %q", other)
		}
		if strings.Contains(d, "<td>findings") || !strings.Contains(d, "<td>open findings") {
			t.Error("host state of a day with findings must read \"open findings\"")
		}
	}
}

func TestHistoryCVEDate(t *testing.T) {
	t.Parallel()
	e := newHistEnv(t)
	// day 4: alpha-3 exists but was never scanned: unknown, never clean
	b := e.get(t, histA, "/cves/CVE-2026-5000/timeline?date="+e.day(4), 200)
	if !strings.Contains(b, "2 host(s) and 0 container(s) had CVE-2026-5000") || !strings.Contains(b, "1 host(s) and 0 container(s) are unknown") {
		t.Errorf("counts: %s", regexp.MustCompile(`\d+ host\(s\) and \d+ container\(s\) had[^<]*<strong>[^<]*`).FindString(b))
	}
	i := strings.Index(b, "<h3>Unknown on that date</h3>")
	if i < 0 || !strings.Contains(b[i:], "alpha-3") || !strings.Contains(b[i:], "not scanned yet") {
		t.Error("alpha-3 must be listed as unknown (not scanned yet)")
	}
	if strings.Contains(b[:i], "alpha-3") && strings.Contains(b[strings.Index(b, "<h3>Hosts with"):i], "alpha-3") {
		t.Error("alpha-3 listed as affected")
	}
	// day 6: alpha-1 was fixed on day 5, alpha-2 still has it
	b = e.get(t, histA, "/cves/CVE-2026-5000/timeline?date="+e.day(6), 200)
	hs := b[strings.Index(b, "<h3>Hosts with"):strings.Index(b, "<h3>Containers with")]
	if strings.Contains(hs, "alpha-1") || !strings.Contains(hs, "alpha-2") {
		t.Errorf("day 6 hosts: %s", hs)
	}
	// day 9: alpha-2 is in a scan gap but the open life is positive evidence: listed with the note
	b = e.get(t, histA, "/cves/CVE-2026-5000/timeline?date="+e.day(9), 200)
	if !strings.Contains(b, "host scan failing") {
		t.Error("gap reason of alpha-2 missing")
	}
	// before the recording began
	b = e.get(t, histA, "/cves/CVE-2026-5000/timeline?date=2020-01-01", 200)
	if !strings.Contains(b, "No history recorded for this date") || strings.Contains(b, "<h3>Hosts with") {
		t.Error("date before the recording")
	}
	// the future: clamped to now
	b = e.get(t, histA, "/cves/CVE-2026-5000/timeline?date=2999-01-01", 200)
	if !strings.Contains(b, "not over yet") {
		t.Error("future date not clamped")
	}
	// exposed mode: baseline lives start with the recording, so day 0 is exposed too
	b = e.get(t, histA, "/cves/CVE-2026-5000/timeline?mode=exposed&date="+e.day(0), 200)
	if !strings.Contains(b, "exposed") || !strings.Contains(b, "alpha-1") {
		t.Error("exposed mode")
	}
}

// histTableRe finds the data rows of the first table after marker.
func histRows(b, from, to string) []string {
	i := strings.Index(b, from)
	if i < 0 {
		return nil
	}
	seg := b[i:]
	if j := strings.Index(seg[len(from):], to); j >= 0 && to != "" {
		seg = seg[:len(from)+j]
	}
	var out []string
	for _, m := range regexp.MustCompile(`<tr><td>(?:<a href="/(?:hosts|history)/[^"]*"[^>]*>)?([^<]*)`).FindAllStringSubmatch(seg, -1) {
		out = append(out, m[1])
	}
	return out
}

func TestHistoryCVESorting(t *testing.T) {
	t.Parallel()
	e := newHistEnv(t)
	date := "&date=" + e.day(4)
	for _, tc := range []struct {
		tbl, id string
		cols    []string
	}{
		{"days", "CVE-2026-5000", []string{"day", "hosts", "containers", "opened", "ended"}},
		{"hlives", "CVE-2026-5000", []string{"host", "pkg", "installed", "opened", "present", "closed", "reason"}},
		{"clives", "CVE-2026-6000", []string{"host", "container", "repo", "from", "since", "until", "packages"}},
		{"dhosts", "CVE-2026-5000", []string{"host", "pkg", "installed", "opened", "present", "gap"}},
		{"dctrs", "CVE-2026-6000", []string{"host", "container", "repo", "pkg", "from", "gap"}},
		{"dunk", "CVE-2026-5000", []string{"host", "container", "reason"}},
	} {
		for _, id := range []string{tc.id} {
			for _, col := range tc.cols {
				for _, dir := range []string{"asc", "desc"} {
					p := fmt.Sprintf("/cves/%s/timeline?tbl=%s&sort=%s&dir=%s&per=25%s", id, tc.tbl, col, dir, date)
					b := e.get(t, histG, p, 200)
					want := map[string]string{"asc": "ascending", "desc": "descending"}[dir]
					if !strings.Contains(b, `aria-sort="`+want+`"`) {
						t.Errorf("%s: header not marked %s", p, want)
					}
					if !strings.Contains(b, `<option value="25" selected>`) {
						t.Errorf("%s: per not kept", p)
					}
				}
			}
		}
	}
	// the rows really flip
	for _, tc := range []struct{ id, tbl, col, from, to string }{
		{"CVE-2026-5000", "hlives", "host", "<h2>Lives per host</h2>", ""},
		{"CVE-2026-5000", "days", "day", "<h3>Data of the chart</h3>", ""},
		{"CVE-2026-6000", "clives", "host", "<h2>Lives per container</h2>", ""},
		{"CVE-2026-5000", "dhosts", "host", "<h3>Hosts with", "<h3>Containers with"},
	} {
		asc := histRows(e.get(t, histG, "/cves/"+tc.id+"/timeline?tbl="+tc.tbl+"&sort="+tc.col+"&dir=asc"+date, 200), tc.from, tc.to)
		desc := histRows(e.get(t, histG, "/cves/"+tc.id+"/timeline?tbl="+tc.tbl+"&sort="+tc.col+"&dir=desc"+date, 200), tc.from, tc.to)
		if len(asc) < 2 || len(asc) != len(desc) {
			t.Fatalf("%s: %d / %d rows", tc.tbl, len(asc), len(desc))
		}
		for i := range asc {
			if asc[i] != desc[len(desc)-1-i] {
				t.Errorf("%s sorted by %s: asc %v desc %v", tc.tbl, tc.col, asc, desc)
				break
			}
		}
	}
	// per= pages the table; every header of every table links to a sort
	b := e.get(t, histG, "/cves/CVE-2026-5000/timeline?tbl=hlives&per=25&sort=host&dir=asc", 200)
	if n := strings.Count(b, `class="sortlink"`); n < 8 {
		t.Errorf("only %d sortable headers", n)
	}
	if strings.Contains(b, "<th>Host</th>") || strings.Contains(b, "<th>Closed</th>") {
		t.Error("unsortable header")
	}
	// paging: per=25 keeps all rows of this small fixture on one page; an out-of-range page is empty, not an error
	e.get(t, histG, "/cves/CVE-2026-5000/timeline?tbl=hlives&page=99999", 200)
	e.get(t, histG, "/cves/CVE-2026-5000/timeline?tbl=hlives&per=7&sort=zzz&dir=sideways&page=-3", 200)
}

func TestHistoryDayPage(t *testing.T) {
	t.Parallel()
	e := newHistEnv(t)
	b := e.get(t, histA, "/history/day?date="+e.day(4), 200)
	for _, s := range []string{"alpha-1", "alpha-2", "alpha-3", "unknown", "not scanned yet", "latest earlier snapshot", "Open findings per host"} {
		if !strings.Contains(b, s) {
			t.Errorf("day page lacks %q", s)
		}
	}
	if strings.Contains(b, "bravo-1") {
		t.Error("tenant a sees bravo-1")
	}
	for _, col := range histDaySpec.Cols {
		for _, dir := range []string{"asc", "desc"} {
			p := fmt.Sprintf("/history/day?date=%s&sort=%s&dir=%s&per=25", e.day(4), col.Key, dir)
			bb := e.get(t, histG, p, 200)
			if !strings.Contains(bb, `aria-sort="`+map[string]string{"asc": "ascending", "desc": "descending"}[dir]+`"`) || !strings.Contains(bb, `<option value="25" selected>`) {
				t.Errorf("%s: sort or per not kept", p)
			}
		}
	}
	asc := histRows(e.get(t, histG, "/history/day?date="+e.day(4)+"&sort=host&dir=asc", 200), "<table", "CVEs open on")
	desc := histRows(e.get(t, histG, "/history/day?date="+e.day(4)+"&sort=host&dir=desc", 200), "<table", "CVEs open on")
	if len(asc) != 4 || asc[0] != "alpha-1" || desc[0] != "bravo-1" {
		t.Errorf("host sort: %v / %v", asc, desc)
	}
	// before the recording, and no date at all (today)
	if b := e.get(t, histA, "/history/day?date=2020-01-01", 200); !strings.Contains(b, "No history recorded for this date") || strings.Contains(b, "alpha-1") {
		t.Error("date before the recording")
	}
	e.get(t, histA, "/history/day", 200)
}

// TestHistoryCVEPageEqualsStore: for many dates and both modes the host and
// container lists of the page are exactly the Open hosts and containers of
// store.HistoryAsOf (proved equal to the true state by TestHistoryOracle in the
// store tests), and the unknown list is exactly its Unknown entries.
func TestHistoryCVEPageEqualsStore(t *testing.T) {
	t.Parallel()
	e := newHistEnv(t)
	ctx := context.Background()
	for _, tc := range []struct {
		h  map[string][]string
		sc store.Scope
	}{{histA, store.TenantScope("a")}, {histB, store.TenantScope("b")}, {histG, store.AllScope}} {
		for _, cve := range []string{"CVE-2026-5000", "CVE-2026-5001", "CVE-2026-6000", "CVE-2026-6001"} {
			for _, mode := range []store.HistMode{store.HistKnown, store.HistExposed} {
				for n := 0; n <= 13; n++ {
					day := e.day(n)
					at, _, err := parseHistDate(day, time.Now())
					if err != nil {
						t.Fatal(err)
					}
					as, err := e.st.HistoryAsOf(ctx, tc.sc, store.HistAsOfQuery{Vuln: cve, At: at, Mode: mode})
					if err != nil {
						t.Fatal(err)
					}
					var wantH, wantC, wantU []string
					for _, h := range as.Hosts {
						switch h.State {
						case store.HistOpen:
							wantH = append(wantH, h.Host)
						case store.HistUnknown:
							wantU = append(wantU, h.Host+"/")
						}
					}
					for _, c := range as.Containers {
						switch c.State {
						case store.HistOpen:
							wantC = append(wantC, c.Host+"/"+c.Container)
						case store.HistUnknown:
							wantU = append(wantU, c.Host+"/"+c.Container)
						}
					}
					path := "/cves/" + cve + "/timeline?date=" + day + "&mode=" + string(mode) + "&per=500"
					w := do(e.env, "GET", path, tc.h, nil)
					b := w.Body.String()
					if w.Code != 200 && w.Code != 404 {
						t.Fatalf("GET %s: %d", path, w.Code)
					}
					if !strings.Contains(b, "<h3>Hosts with") { // nothing of this CVE visible: the page says so (404), or says no history
						if len(wantH)+len(wantC)+len(wantU) != 0 && w.Code != 404 && !strings.Contains(b, "No history for") && !strings.Contains(b, "No history recorded") {
							t.Fatalf("%s: store has answers, page none", path)
						}
						continue
					}
					gotH := histRows(b, "<h3>Hosts with", "<h3>Containers with")
					gotCRows := regexp.MustCompile(`<tr><td><a href="/hosts/([^"]*)">[^<]*</a></td><td>([^<]*)</td>`).FindAllStringSubmatch(
						b[strings.Index(b, "<h3>Containers with"):strings.Index(b, "<h3>Unknown on that date</h3>")], -1)
					var gotC []string
					for _, m := range gotCRows {
						gotC = append(gotC, m[1]+"/"+m[2])
					}
					us := b[strings.Index(b, "<h3>Unknown on that date</h3>"):]
					var gotU []string
					for _, m := range regexp.MustCompile(`<tr><td><a href="/hosts/([^"]*)">[^<]*</a></td><td>([^<]*)</td><td>`).FindAllStringSubmatch(us, -1) {
						gotU = append(gotU, m[1]+"/"+m[2])
					}
					for _, p := range [][2][]string{{gotH, wantH}, {gotC, wantC}, {gotU, wantU}} {
						if !sameSet(p[0], p[1]) {
							t.Fatalf("%s scope %v:\npage  %v\nstore %v\n(hosts %v/%v containers %v/%v unknown %v/%v)", path, tc.sc, p[0], p[1], gotH, wantH, gotC, wantC, gotU, wantU)
						}
					}
				}
			}
		}
	}
}

func sameSet(a, b []string) bool {
	x, y := map[string]int{}, map[string]int{}
	for _, s := range a {
		x[s]++
	}
	for _, s := range b {
		y[s]++
	}
	return fmt.Sprint(x) == fmt.Sprint(y)
}

func TestHistoryChartShape(t *testing.T) {
	t.Parallel()
	c := buildHistChart(nil, 1, 0)
	if !c.Empty {
		t.Error("no days: empty chart")
	}
	days := []store.HistCVEDay{{Day: 86400 * 100, Hosts: 0, Containers: 0}, {Day: 86400 * 101, Hosts: 3, Containers: 1}, {Day: 86400 * 102, Hosts: 1, Containers: 0}}
	c = buildHistChart(days, 1, 86400*101+5)
	if c.Empty || !strings.HasPrefix(c.HostsLine, "M") || c.DateX == "" || len(c.XTicks) == 0 || len(c.YTicks) == 0 {
		t.Errorf("chart: %+v", c)
	}
	for _, s := range []string{c.HostsArea, c.HostsLine, c.Ctr} {
		if strings.Contains(s, "NaN") || strings.Contains(s, "Inf") {
			t.Errorf("bad path %q", s)
		}
	}
	// one day only: no division by zero
	c = buildHistChart(days[:1], 1, 0)
	if strings.Contains(c.HostsLine, "NaN") {
		t.Error("single day")
	}
}

// TestHistoryChartPalette: the chart draws with the ramp tokens and the existing
// pattern only, no literal colours and nothing that reads as red/orange/green
// (the series differ by pattern and dash, not hue).
func TestHistoryChartPalette(t *testing.T) {
	t.Parallel()
	css, err := os.ReadFile("static/style.css")
	if err != nil {
		t.Fatal(err)
	}
	ok := map[string]bool{"--s1": true, "--sok": true, "--fg": true, "--line": true, "--mut": true}
	n := 0
	for _, line := range strings.Split(string(css), "\n") {
		if !strings.Contains(line, ".hc-host") && !strings.Contains(line, ".hl-") && !strings.Contains(line, ".hax") && !strings.Contains(line, ".htx") {
			continue
		}
		n++
		if regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b|rgb|hsl`).MatchString(line) {
			t.Errorf("literal colour in %q", line)
		}
		for _, m := range regexp.MustCompile(`var\((--[a-z0-9]+)\)`).FindAllStringSubmatch(line, -1) {
			if !ok[m[1]] {
				t.Errorf("token %s not allowed in the history chart: %q", m[1], line)
			}
		}
	}
	if n == 0 {
		t.Fatal("no chart rules found")
	}
	if !strings.Contains(string(css), ".hc-host { fill: url(#pw-stripe)") || !strings.Contains(string(css), "stroke-dasharray") {
		t.Error("series must differ by pattern and dash")
	}
	_ = url.Values{}
}

// histSVG is the chart element of a page.
// histSVGs returns every chart (<svg class="hchart") of a page.
func histSVGs(b string) []string {
	var out []string
	for {
		i := strings.Index(b, "<svg class=\"hchart\"")
		if i < 0 {
			return out
		}
		j := strings.Index(b[i:], "</svg>")
		out = append(out, b[i:i+j])
		b = b[i+j:]
	}
}

func histSVG(b string) string {
	i := strings.Index(b, "<svg class=\"hchart\"")
	if i < 0 {
		return ""
	}
	return b[i : i+strings.Index(b[i:], "</svg>")]
}
