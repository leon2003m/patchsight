package web

import (
	"context"
	"io/fs"
	"regexp"
	"strings"
	"testing"

	"patchsight/internal/store"
)

// attackEnv: dmz1, mgmt1 and noip each have CVE-2026-0001 (network, no login, code
// execution: Immediate), CVE-2026-0002 (local privilege escalation: Soon) and
// CVE-2026-0003 (unknown vector: Soon). Nine findings, three CVEs, three hosts.

func vulnsBody(e *env, path string) string {
	return plainHeads(do(e, "GET", path, viewer, nil).Body.String())
}

var sortHead = regexp.MustCompile(`<th(?: class="num")?(?: aria-sort="[a-z]+")?>(?:<a class="sortlink" href="[^"]*">([^<]*?)(?: <span class="arrow"[^>]*>[^<]*</span>)?</a>|([^<]*))</th>`)

// plainHeads turns the server-side sort headers back into <th>Label</th>, so
// tests can check the column order without the sort links.
func plainHeads(b string) string {
	return sortHead.ReplaceAllStringFunc(b, func(m string) string {
		g := sortHead.FindStringSubmatch(m)
		return "<th>" + g[1] + g[2] + "</th>"
	})
}

func TestVulnsActNowCount(t *testing.T) {
	t.Parallel()
	e := attackEnv(t)
	ctx := context.Background()
	b := vulnsBody(e, "/vulns")
	for _, want := range []string{"Act now", `1 <span class="of">CVE on 3 hosts</span>`, "9 findings across 3 CVEs"} {
		if !strings.Contains(b, want) {
			t.Errorf("tier only: lacks %q", want)
		}
	}
	// KEV makes a Soon CVE count, on every host that has it
	if err := e.st.ReplaceKEV(ctx, []store.KEVRow{{CVE: "CVE-2026-0002", DateAdded: "2026-01-01"}}, "2026-01-01"); err != nil {
		t.Fatal(err)
	}
	if b := vulnsBody(e, "/vulns"); !strings.Contains(b, `2 <span class="of">CVEs on 3 hosts</span>`) {
		t.Errorf("KEV not counted")
	}
	// EPSS below the floor (0.10) does not count, at or above it does
	if err := e.st.ReplaceEPSS(ctx, []store.EPSSRow{{CVE: "CVE-2026-0003", Score: 0.05, Percentile: 0.5}}, "2026-01-01"); err != nil {
		t.Fatal(err)
	}
	if b := vulnsBody(e, "/vulns"); !strings.Contains(b, `2 <span class="of">CVEs on 3 hosts</span>`) {
		t.Errorf("low EPSS counted")
	}
	if err := e.st.ReplaceEPSS(ctx, []store.EPSSRow{{CVE: "CVE-2026-0003", Score: 0.5, Percentile: 0.99}}, "2026-01-01"); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/vulns", "/vulns?view=findings"} {
		if b := vulnsBody(e, p); !strings.Contains(b, `3 <span class="of">CVEs on 3 hosts</span>`) {
			t.Errorf("%s: lacks the act-now headline", p)
		}
	}
	// a filtered page is a drill-down: it lists the result and has no overview headline
	for _, p := range []string{"/vulns?priority=plan", "/vulns?host=dmz1"} {
		if b := vulnsBody(e, p); strings.Contains(b, `class="of">CVEs on`) || !strings.Contains(b, `id="drill-title"`) {
			t.Errorf("%s: should be a drill-down without the overview headline", p)
		}
	}
}

func TestVulnsDefaultViewIsGroupedByCVE(t *testing.T) {
	t.Parallel()
	e := attackEnv(t)
	b := vulnsBody(e, "/vulns")
	for _, want := range []string{"<th>Hosts</th>", "<th>Packages</th>", "<th>Fix available</th>", "<th>Findings</th>"} {
		if !strings.Contains(b, want) {
			t.Errorf("CVE view lacks %q", want)
		}
	}
	if strings.Contains(b, "<th>Attack path</th>") {
		t.Error("the default view is the per-finding table")
	}
	for _, id := range []string{"CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"} {
		if n := strings.Count(b, ">"+id+"<"); n != 1 {
			t.Errorf("%s has %d rows in the CVE view, want 1", id, n)
		}
	}
	f := vulnsBody(e, "/vulns?view=findings")
	if !strings.Contains(f, "sort=attack") || strings.Count(f, ">CVE-2026-0001<") != 3 {
		t.Errorf("view=findings is not the per-finding table (%d rows of CVE-2026-0001)", strings.Count(f, ">CVE-2026-0001<"))
	}
	if !strings.Contains(b, `href="/vulns?view=findings"`) || !strings.Contains(f, `<a href="/vulns">One row per CVE</a>`) {
		t.Error("the two views do not link to each other")
	}
	// every finding is reachable: the totals line links to the full list
	if !strings.Contains(b, `<a href="/vulns?view=findings">Every finding</a>`) {
		t.Error("no link to the full list")
	}
}

func TestVulnsCVEViewRowsAndOrder(t *testing.T) {
	t.Parallel()
	e := attackEnv(t)
	ctx := context.Background()
	// KEV on the Soon CVE-2026-0003: KEV first, then the Immediate one, then the rest
	if err := e.st.ReplaceKEV(ctx, []store.KEVRow{{CVE: "CVE-2026-0003", DateAdded: "2026-01-01", Ransomware: true}}, "2026-01-01"); err != nil {
		t.Fatal(err)
	}
	b := vulnsBody(e, "/vulns")
	i3, i1, i2 := strings.Index(b, ">CVE-2026-0003<"), strings.Index(b, ">CVE-2026-0001<"), strings.Index(b, ">CVE-2026-0002<")
	if !(i3 > 0 && i3 < i1 && i1 < i2) {
		t.Errorf("order: 0003 at %d, 0001 at %d, 0002 at %d; want KEV, Immediate, rest", i3, i1, i2)
	}
	row := regexp.MustCompile(`(?s)<tr>\s*<td class="mono vid"><a href="[^"]*">CVE-2026-0001</a>.*?</tr>`).FindString(b)
	for _, want := range []string{"Now", `<td>3</td>`, "openssl", "remote, no login", "t CVE-2026-0001"} {
		if !strings.Contains(row, want) {
			t.Errorf("row of CVE-2026-0001 lacks %q: %s", want, row)
		}
	}
	if kev := regexp.MustCompile(`(?s)<tr>\s*<td class="mono vid"><a href="[^"]*">CVE-2026-0003</a>.*?</tr>`).FindString(b); !strings.Contains(kev, "used by ransomware") || !strings.Contains(kev, "in KEV") {
		t.Errorf("KEV row: %s", kev)
	}
}

func TestVulnsIDIsFirstColumn(t *testing.T) {
	t.Parallel()
	e := attackEnv(t)
	for path, header := range map[string]string{
		"/vulns?view=findings": `<tr><th>CVE</th><th>Priority</th><th>Severity</th><th>Host and location</th><th>Package</th><th>Fixed in</th>`,
		"/vulns":               `<tr><th>CVE</th><th>Priority</th><th>Severity</th><th>Why now</th><th>Hosts</th>`,
	} {
		b := vulnsBody(e, path)
		if !strings.Contains(b, header) {
			t.Errorf("%s: header does not start with the id: want %s", path, header)
		}
	}
	f := vulnsBody(e, "/vulns?view=findings")
	if strings.Contains(f, "<th>Title</th>") {
		t.Error("the title is shown under the id, not as a late column")
	}
	// id and short title share the first cell
	cell := regexp.MustCompile(`(?s)<tr>\s*<td class="mono vid">.*?</td>`).FindString(f)
	for _, want := range []string{"CVE-2026-000", `class="vtitle" title="t CVE-2026-000`, `href="/cves/CVE-2026-000`} {
		if !strings.Contains(cell, want) {
			t.Errorf("first cell lacks %q: %s", want, cell)
		}
	}
	// the table of assessed findings leads with the id too
	lay, err := fs.ReadFile(templatesFS, "templates/layout.html")
	if err != nil || !strings.Contains(string(lay), `{{define "assessedlisttable"}}<div class="card tw"><table>`+"\n"+`<tr><th>ID</th>`) {
		t.Error("the assessed list does not start with the id")
	}
}

func TestVulnsDrillDown(t *testing.T) {
	t.Parallel()
	e := attackEnv(t)
	ctx := context.Background()
	// a longer id that starts like another one: the q search alone would match both
	if err := e.st.SaveScan(ctx, "dmz1", "h", "d", []store.Finding{
		{Pkg: "openssl", Installed: "1", VulnID: "CVE-2026-0001", Severity: "HIGH", Status: "affected", Title: "short id", AttackVector: "network", PrivRequired: "none", Impact: store.ImpactCodeExec, RemoteUnauth: true},
		{Pkg: "bash", Installed: "1", VulnID: "CVE-2026-00011", Severity: "LOW", Status: "affected", Title: "long id"},
	}); err != nil {
		t.Fatal(err)
	}
	b := vulnsBody(e, "/vulns?host=dmz1&severity=")
	if !strings.Contains(b, `href="/cves/CVE-2026-0001"`) {
		t.Errorf("the CVE row does not link to its findings with the active filters:\n%s", b)
	}
	d := vulnsBody(e, "/vulns?view=findings&cve=CVE-2026-0001")
	if n := strings.Count(d, ">CVE-2026-0001<"); n != 3 {
		t.Errorf("drill-down lists %d findings of CVE-2026-0001, want 3 (one per host)", n)
	}
	if strings.Contains(d, "CVE-2026-00011") || strings.Contains(d, ">CVE-2026-0002<") {
		t.Error("drill-down shows other ids")
	}
	if !strings.Contains(d, "3 finding") {
		t.Errorf("drill-down total is not the exact count")
	}
	// the plain search still finds both
	if q := vulnsBody(e, "/vulns?view=findings&q=CVE-2026-0001"); !strings.Contains(q, ">CVE-2026-00011<") {
		t.Error("q search lost its substring match")
	}
	// a hostile cve value is dropped, not echoed
	if h := vulnsBody(e, `/vulns?view=findings&cve=%3Cscript%3E`); strings.Contains(h, "<script>") || strings.Contains(h, "&lt;script") {
		t.Error("cve parameter echoed")
	}
}

// Tenant a must see only its own hosts and CVEs in the CVE view and the headline;
// the global user sees all hosts.
func TestLeakCVEViewIsScoped(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	ctx := context.Background()
	// CVE-2026-2000 (only the non-a hosts have it) is on KEV: it must count for them only
	if err := e.st.ReplaceKEV(ctx, []store.KEVRow{{CVE: "CVE-2026-2000", DateAdded: "2026-01-01"}}, "2026-01-01"); err != nil {
		t.Fatal(err)
	}
	a := do(e.env, "GET", "/vulns", uAViewer, nil).Body.String()
	if !strings.Contains(a, `0 <span class="of">CVEs on 0 hosts</span>`) {
		t.Errorf("tenant a: the headline counts the other side's KEV CVE")
	}
	for _, leak := range []string{"CVE-2026-2000", "CVE-2026-2001", "bravo", "orphan-x", "ambig-x", "otherpkg"} {
		if strings.Contains(a, leak) {
			t.Errorf("tenant a CVE view leaks %q", leak)
		}
	}
	if !strings.Contains(a, ">CVE-2026-1000<") || !strings.Contains(a, "<td>2</td>") {
		t.Errorf("tenant a lacks its own CVE with 2 hosts")
	}
	if d := do(e.env, "GET", "/vulns?view=findings&cve=CVE-2026-2000", uAViewer, nil).Body.String(); strings.Contains(strings.ReplaceAll(d, "Findings of CVE-2026-2000</h2>", ""), "CVE-2026-2000<") || strings.Contains(d, "bravo") {
		t.Errorf("tenant a drill-down reaches the other side")
	}
	g := do(e.env, "GET", "/vulns", uGViewer, nil).Body.String()
	if !strings.Contains(g, `1 <span class="of">CVE on 4 hosts</span>`) {
		t.Errorf("global headline wrong")
	}
	if !strings.Contains(g, ">CVE-2026-2000<") || !strings.Contains(g, "<td>4</td>") {
		t.Errorf("global CVE view lacks the KEV CVE on 4 hosts")
	}
	if n := strings.Count(do(e.env, "GET", "/vulns?view=findings&cve=CVE-2026-2000", uGViewer, nil).Body.String(), ">CVE-2026-2000<"); n != 4 {
		t.Errorf("global drill-down lists %d findings, want 4", n)
	}
}

func TestVulnsHeroBreakdown(t *testing.T) {
	t.Parallel()
	e := fixEnv(t)
	// CNO has no fix: it is act-now only because it is on KEV (without KEV it would be "watch")
	if err := e.st.ReplaceKEV(context.Background(), []store.KEVRow{{CVE: "CVE-2026-HFIX", DateAdded: "2026-01-01"}, {CVE: "CVE-2026-CNO", DateAdded: "2026-01-01"}}, "2026-01-01"); err != nil {
		t.Fatal(err)
	}
	// act now: HFIX (host, LOW, OS update, KEV), CFIX (image, CRITICAL), CNO (no fix, CRITICAL, KEV)
	b := vulnsBody(e, "/vulns?host=")
	for _, want := range []string{
		`<li><a href="/vulns?severity=CRITICAL"><span class="sev-CRITICAL">CRITICAL</span> <strong>2</strong></a></li>`,
		`<span class="sev-LOW">LOW</span> <strong>1</strong>`,
		`<a href="/proposals">1 fixable by OS package update</a>`,
		`<a href="/vulns?location=container">1 in container images</a>`,
		`1 no fix yet</a>`,
		`They show up as 3 findings`,
	} {
		if !strings.Contains(b, want) {
			t.Errorf("hero lacks %q", want)
		}
	}
	if strings.Contains(b, `sev-HIGH">HIGH</span> <strong>`) {
		t.Error("a severity without act-now CVEs gets a chip")
	}
	// the chips keep the other filters
	if b := vulnsBody(e, "/vulns?location=container"); !strings.Contains(b, `href="/vulns?location=container&amp;severity=CRITICAL"`) {
		t.Error("chip drops the location filter")
	}
}
