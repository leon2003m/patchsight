package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// hostSubPages are the sub-pages of the host page (the empty string is the overview).
var hostSubPages = []string{"", "/vulns", "/software", "/containers", "/facts", "/history"}

var cveRowRE = regexp.MustCompile(`<td class="mono lead nw" data-label="CVE"><a href="/cves/([^"]+)">`)

func cveRows(body string) []string {
	var out []string
	for _, m := range cveRowRE.FindAllStringSubmatch(body, -1) {
		out = append(out, m[1])
	}
	return out
}

// bigHostEnv is a host with 60 packages, 53 findings of four sources (50 OS packages,
// one Python package, two findings of one container), unmanaged files and one fact.
func bigHostEnv(t *testing.T) *env {
	t.Helper()
	e := setup(t, false)
	ctx := context.Background()
	var pkgs []inventory.Package
	var fs []store.Finding
	for i := 0; i < 60; i++ {
		n := fmt.Sprintf("pkg%02d", i)
		pkgs = append(pkgs, inventory.Package{Name: n, Version: "1.0", Arch: "amd64", SourceName: n, SourceVersion: "1.0"})
		if i < 50 {
			fix := "2.0"
			if i%3 == 0 {
				fix = ""
			}
			fs = append(fs, store.Finding{Pkg: n, Installed: "1.0", VulnID: fmt.Sprintf("CVE-2026-%04d", 1000+i), Severity: []string{"CRITICAL", "HIGH", "MEDIUM", "LOW"}[i%4],
				FixedVersion: fix, Status: "affected", Title: "title " + n, SourceName: n, SourceVersion: "1.0"})
		}
	}
	fs = append(fs, store.Finding{Ecosystem: "pypi", Pkg: "requests", Installed: "2.25.1", Path: "/srv/venv/requests", VulnID: "CVE-2026-2000", Severity: "HIGH", FixedVersion: "2.31.0", Status: "fixed", Title: "py"})
	d := "sha256:" + strings.Repeat("a", 64)
	snap := store.HostSnapshot{Name: "big", ZabbixID: "9", PackagesAt: time.Now(), Packages: pkgs,
		Upgradable: []inventory.Upgradable{{Name: "pkg00", Current: "1.0", Candidate: "2.0"}, {Name: "pkg01", Current: "1.0", Candidate: "2.0"}},
		Origin:     &inventory.Origins{Known: true, Packages: []inventory.OutOfDistro{{Name: "pkg05", Version: "1.0", Origin: "vendor.example"}}},
		Files:      &inventory.Result[string]{Items: []string{"/opt/tool/bin", "/usr/local/bin/x"}}, Procs: &inventory.Result[string]{},
		Lang:            &inventory.LangScan{GeneratedAt: time.Now(), Packages: []inventory.LangPackage{{Ecosystem: "pypi", Name: "requests", Version: "2.25.1", Path: "/srv/venv/requests", Count: 1}}},
		ContainersKnown: true, Containers: []inventory.Container{
			{Name: "app", ImageRef: "reg:5000/app:1", ImageDigest: d, ComposeProject: "demo", State: "running", ScanRef: "reg:5000/app@" + d},
			{Name: "zeta", ImageRef: "x:dev", State: "exited", SkipReason: "no registry digest"}}}
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{snap}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveScan(ctx, "big", "h", "db", fs); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveImageScan(ctx, d, "reg:5000/app@"+d, "db", 0, []store.Finding{
		{Pkg: "musl", Installed: "1", VulnID: "CVE-2026-3000", Severity: "CRITICAL", FixedVersion: "2", Status: "fixed", Title: "c1"},
		{Pkg: "zlib", Installed: "1", VulnID: "CVE-2026-3001", Severity: "LOW", Status: "affected", Title: "c2"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.SetFactScoped(ctx, store.AllScope, "admin@x", "big", "nginx.public", "true", 0); err != nil {
		t.Fatal(err)
	}
	return e
}

func getBody(t *testing.T, e *env, h http.Header, path string) string {
	t.Helper()
	w := do(e, "GET", path, h, nil)
	if w.Code != 200 {
		t.Fatalf("GET %s: %d", path, w.Code)
	}
	return w.Body.String()
}

// Every sub-page uses the guard of the old host page: a tenant viewer gets 404 for a host of
// another tenant (and of no tenant), a global viewer sees all, nobody sees an unknown host.
func TestHostSubPagesTenantScope(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	for _, sub := range hostSubPages {
		for _, c := range []struct {
			who  string
			h    http.Header
			host string
			code int
		}{
			{"tenant a viewer, own host", uAViewer, "alpha-web", 200},
			{"tenant a admin, own host", uAAdmin, "alpha-db", 200},
			{"tenant a viewer, tenant b host", uAViewer, "bravo-web", 404},
			{"tenant a admin, tenant b host", uAAdmin, "bravo-db", 404},
			{"tenant a viewer, host without tenant", uAViewer, "orphan-x", 404},
			{"tenant a viewer, ambiguous host", uAViewer, "ambig-x", 404},
			{"global viewer", uGViewer, "bravo-web", 200},
			{"global admin, host without tenant", uGAdmin, "orphan-x", 200},
			{"tenant a viewer, unknown host", uAViewer, "no-such-host", 404},
			{"global admin, unknown host", uGAdmin, "no-such-host", 404},
		} {
			w := do(e.env, "GET", "/hosts/"+c.host+sub, c.h, nil)
			if w.Code != c.code {
				t.Errorf("%s: GET /hosts/%s%s: %d, want %d", c.who, c.host, sub, w.Code, c.code)
			}
			if c.code == 404 && (strings.Contains(w.Body.String(), "CVE-2026-2000") || strings.Contains(w.Body.String(), c.host+".")) {
				t.Errorf("%s: the 404 of %s%s leaks data", c.who, c.host, sub)
			}
		}
	}
	// no other tenant's finding on a tenant's own pages
	for _, sub := range []string{"/vulns?status=all", "/software", "/containers", "/facts"} {
		b := getBody(t, e.env, uAViewer, "/hosts/alpha-web"+sub)
		for _, bad := range []string{"CVE-2026-2000", "CVE-2026-3001", "otherpkg", "bravo"} {
			if strings.Contains(b, bad) {
				t.Errorf("alpha-web%s shows %q", sub, bad)
			}
		}
	}
	// the POST routes are unchanged: a viewer cannot write
	if w := e.postForm(t, uAViewer, "/hosts/alpha-web/facts", url.Values{"action": {"set"}, "key": {"a.b"}, "value": {"1"}}); w.Code != http.StatusForbidden {
		t.Errorf("viewer fact write: %d", w.Code)
	}
}

// The header is the same on every sub-page and the active tab is announced.
func TestHostSubNavigation(t *testing.T) {
	t.Parallel()
	e := bigHostEnv(t)
	names := map[string]string{"": "Overview", "/vulns": "Vulnerabilities", "/software": "Software", "/containers": "Containers", "/facts": "Facts &amp; assessments", "/history": "History"}
	for _, sub := range hostSubPages {
		b := getBody(t, e, viewer, "/hosts/big"+sub)
		i := strings.Index(b, `aria-label="Host sections"`)
		if i < 0 {
			t.Fatalf("%s: no sub-navigation", sub)
		}
		nav := b[i : i+strings.Index(b[i:], "</div>")]
		if n := strings.Count(nav, `aria-current="page"`); n != 1 {
			t.Errorf("%s: %d current tabs, want 1", sub, n)
			continue
		}
		cur := nav[strings.Index(nav, `aria-current="page"`):]
		if !strings.HasPrefix(cur[strings.Index(cur, ">")+1:], names[sub]) {
			t.Errorf("%s: the current tab is not %q: %.80s", sub, names[sub], cur)
		}
		for _, want := range []string{`<a href="/hosts/big/vulns"`, `<a href="/hosts/big/software"`, `<a href="/hosts/big/containers"`, `<a href="/hosts/big/facts"`, `<a href="/hosts/big/history"`, `class="crumb"`, `aria-label="Key facts"`} {
			if !strings.Contains(b, want) {
				t.Errorf("%s lacks %q", sub, want)
			}
		}
		// the main navigation keeps Hosts as the current entry
		if !strings.Contains(b, `class="on" aria-current="page" href="/hosts"`) {
			t.Errorf("%s: Hosts is not the current main entry", sub)
		}
	}
	// badges count what the tabs list: 53 open findings, 60 packages + 2 files + 1 language package
	b := getBody(t, e, viewer, "/hosts/big")
	for _, want := range []string{`Vulnerabilities <span class="tb">53</span>`, `Software <span class="tb">63</span>`, `Containers <span class="tb">2</span>`, `Facts &amp; assessments <span class="tb">1</span>`} {
		if !strings.Contains(b, want) {
			t.Errorf("tab badge: lacks %q", want)
		}
	}
}

func TestHostOverview(t *testing.T) {
	t.Parallel()
	e := bigHostEnv(t)
	b := getBody(t, e, viewer, "/hosts/big")
	for _, want := range []string{"Open CVEs", `<a href="/hosts/big/vulns">53</a>`, "Not scanned by the CVE scan", `href="/hosts/big/software#not-covered"`,
		"What to do now", `id="todo"`, "Reboot pending"} {
		if !strings.Contains(b, want) {
			t.Errorf("overview lacks %q", want)
		}
	}
	// the old long page is gone: no package tables on the overview
	for _, bad := range []string{"pkg30", `id="packages"`, `id="containers"`} {
		if strings.Contains(b, bad) {
			t.Errorf("overview still carries %q", bad)
		}
	}
	if err := e.st.SyncProposals(context.Background(), "big", ""); err != nil {
		t.Fatal(err)
	}
	b = do(e, "GET", "/hosts/big", admin, nil).Body.String()
	if !strings.Contains(b, `href="/proposals/`) || !strings.Contains(b, "Command to run on the host") {
		t.Errorf("overview without the proposed fix:\n%s", b)
	}
	// more than four packages: the first four, the rest folded
	if strings.Count(b, `data-label="Package"`) < 1 {
		t.Error("no package row")
	}
	// a viewer has no approve control
	if v := do(e, "GET", "/hosts/big", viewer, nil).Body.String(); strings.Contains(v, `name="csrf_token"`) {
		t.Error("a viewer sees an approve form")
	}
}

// pkg00 has no scanner fix but an apt candidate (an inferred fix): it counts as fixable.
func TestHostVulnsTable(t *testing.T) {
	t.Parallel()
	e := bigHostEnv(t)
	b := getBody(t, e, viewer, "/hosts/big/vulns")
	if n := len(cveRows(b)); n != 25 {
		t.Fatalf("page 1 has %d rows, want 25", n)
	}
	for _, want := range []string{"Page 1 of 3", `data-serversort`, `aria-sort="ascending"`, `Items per page`, `OS package`, `Language package`, `Container app`, `Open (53)`, "All 53"} {
		if !strings.Contains(b, want) {
			t.Errorf("vulns lacks %q", want)
		}
	}
	if b3 := getBody(t, e, viewer, "/hosts/big/vulns?page=3"); len(cveRows(b3)) != 3 {
		t.Errorf("page 3: %d rows, want 3", len(cveRows(b3)))
	}
	if bx := getBody(t, e, viewer, "/hosts/big/vulns?page=99"); len(cveRows(bx)) != 3 || !strings.Contains(bx, "Page 3 of 3") {
		t.Error("a page past the end must show the last page")
	}
	if b50 := getBody(t, e, viewer, "/hosts/big/vulns?per=50"); len(cveRows(b50)) != 50 || !strings.Contains(b50, "Page 1 of 2") {
		t.Error("per=50")
	}
	if bj := getBody(t, e, viewer, "/hosts/big/vulns?per=7&page=2"); len(cveRows(bj)) != 25 {
		t.Error("a page size outside the whitelist must fall back to 25")
	}
	// sorting is over all rows, in SQL: the CVE id, descending
	desc := cveRows(getBody(t, e, viewer, "/hosts/big/vulns?sort=id&dir=desc"))
	if len(desc) != 25 || desc[0] != "CVE-2026-3001" || desc[1] != "CVE-2026-3000" || desc[2] != "CVE-2026-2000" {
		t.Errorf("sort=id desc: %v", desc[:3])
	}
	asc := cveRows(getBody(t, e, viewer, "/hosts/big/vulns?sort=id&dir=asc"))
	if asc[0] != "CVE-2026-1000" {
		t.Errorf("sort=id asc: %v", asc[:2])
	}
	pk := cveRows(getBody(t, e, viewer, "/hosts/big/vulns?sort=package&dir=desc&per=50"))
	if len(pk) != 50 || pk[0] != "CVE-2026-3001" { // zlib sorts last
		t.Errorf("sort=package desc: %v", pk[:2])
	}
	// filters
	for _, c := range []struct {
		q    string
		want int
	}{
		{"severity=CRITICAL", 14}, {"source=lang", 1}, {"source=os", 50}, {"source=container", 2}, {"source=container:app", 2}, {"source=container:nope", 0},
		{"fix=none", 17 + 1 - 1}, {"fix=available", 35 + 1}, {"q=pkg07", 1}, {"q=CVE-2026-300", 2}, {"q=title+pkg1", 10}, {"package=requests", 1}, {"status=assessed", 0},
		{"severity=bogus&source=bogus&fix=bogus&status=bogus", 53},
	} {
		b := getBody(t, e, viewer, "/hosts/big/vulns?per=100&"+c.q)
		if n := len(cveRows(b)); n != c.want {
			t.Errorf("?%s: %d rows, want %d", c.q, n, c.want)
		}
	}
	// assessing a finding moves it from Open to the assessed status
	if _, err := e.st.AssessScoped(context.Background(), store.AllScope, "admin@x", store.AssessInput{Host: "big", VulnID: "CVE-2026-1007", State: store.AssessNotAffected, Justification: "component_not_present", Note: "n"}); err != nil {
		t.Fatal(err)
	}
	if n := len(cveRows(getBody(t, e, viewer, "/hosts/big/vulns?per=100"))); n != 52 {
		t.Errorf("open after assessing: %d, want 52", n)
	}
	as := getBody(t, e, viewer, "/hosts/big/vulns?status=assessed")
	if r := cveRows(as); len(r) != 1 || r[0] != "CVE-2026-1007" || !strings.Contains(as, "assessed not affected") {
		t.Errorf("assessed filter: %v", r)
	}
	if n := len(cveRows(getBody(t, e, viewer, "/hosts/big/vulns?per=100&status=all"))); n != 53 {
		t.Errorf("status=all: %d, want 53", n)
	}
	// CVE ids link to the CVE page, the assess action stays
	if !strings.Contains(b, `href="/hosts/big/assess?cve=CVE-2026-`) || strings.Contains(b, `href="/vulns?`) {
		t.Error("assess link missing or the table links back into the fleet list")
	}
	// every header is a sort link (nine, eight while the Open filter folds the Status column)
	if strings.Count(b, `class="sortlink"`) < 8 {
		t.Error("headers are not sortable")
	}
}

func TestHostSoftwareTable(t *testing.T) {
	t.Parallel()
	e := bigHostEnv(t)
	rowRE := regexp.MustCompile(`<td class="lead full wr mono" data-label="Name"><strong>([^<]+)</strong>`)
	names := func(path string) []string {
		var out []string
		for _, m := range rowRE.FindAllStringSubmatch(getBody(t, e, viewer, path), -1) {
			out = append(out, m[1])
		}
		return out
	}
	b := getBody(t, e, viewer, "/hosts/big/software")
	for _, want := range []string{"All <b>63</b>", "Upgradable <b>2</b>", "Outside distribution <b>1</b>", "Unknown software <b>2</b>", "Language <b>1</b>", "Page 1 of 3", "data-serversort", "Distribution", "Other repository vendor.example"} {
		if !strings.Contains(b, want) {
			t.Errorf("software lacks %q", want)
		}
	}
	if n := names("/hosts/big/software"); len(n) != 25 {
		t.Errorf("page 1: %d rows", len(n))
	}
	if n := names("/hosts/big/software?page=3"); len(n) != 13 {
		t.Errorf("page 3: %d rows, want 13", len(n))
	}
	// default order: most open CVEs first; by name it is over the whole inventory
	if n := names("/hosts/big/software?sort=name&dir=desc"); n[0] != "requests" {
		t.Errorf("sort=name desc: %v", n[:3])
	}
	if n := names("/hosts/big/software?sort=name&dir=asc"); n[0] != "/opt/tool/bin" {
		t.Errorf("sort=name asc: %v", n[:3])
	}
	for _, c := range []struct {
		q    string
		want []string
	}{
		{"origin=upgradable&sort=name", []string{"pkg00", "pkg01"}},
		{"origin=outside", []string{"pkg05"}},
		{"origin=unmanaged&sort=name", []string{"/opt/tool/bin", "/usr/local/bin/x"}},
		{"origin=language", []string{"requests"}},
		{"origin=php", nil},
		{"q=pkg3&sort=name&per=50", []string{"pkg30", "pkg31", "pkg32", "pkg33", "pkg34", "pkg35", "pkg36", "pkg37", "pkg38", "pkg39"}},
		{"q=%2Fopt", []string{"/opt/tool/bin"}},
	} {
		if got := names("/hosts/big/software?" + c.q); strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("?%s: %v, want %v", c.q, got, c.want)
		}
	}
	// "not scanned" where the scan does not cover the item, never a 0
	un := getBody(t, e, viewer, "/hosts/big/software?origin=unmanaged")
	if strings.Count(un, ">Not scanned<") != 2 || strings.Contains(un, ">0<") || strings.Contains(un, ">Covered, no findings<") {
		t.Errorf("a compiled or unmanaged item without metadata must show Not scanned, never 0 or clean:\n%s", un)
	}
	// a covered package without finding shows "Covered, no findings", one with findings its count and a link to the findings tab
	if !strings.Contains(getBody(t, e, viewer, "/hosts/big/software?q=pkg02"), `href="/hosts/big/vulns?package=pkg02&amp;source=os"`) {
		t.Error("the open CVE count does not link to the findings tab")
	}
	if b := getBody(t, e, viewer, "/hosts/big/software?q=pkg55"); !strings.Contains(b, ">Covered, no findings<") || strings.Contains(b, ">Not scanned<") {
		t.Errorf("a matched clean package must show Covered, no findings:\n%s", b)
	}
}

func TestHostContainersTable(t *testing.T) {
	t.Parallel()
	e := bigHostEnv(t)
	b := getBody(t, e, viewer, "/hosts/big/containers")
	for _, want := range []string{`href="/hosts/big/vulns?source=container:app"`, `<b>1</b> critical`, `<b>1</b> low`, "not scanned", "no registry digest", `data-serversort`} {
		if !strings.Contains(b, want) {
			t.Errorf("containers lacks %q", want)
		}
	}
	desc := getBody(t, e, viewer, "/hosts/big/containers?sort=name&dir=desc")
	if strings.Index(desc, ">zeta<") > strings.Index(desc, ">app<") {
		t.Error("sort=name desc: zeta must come before app")
	}
	cves := getBody(t, e, viewer, "/hosts/big/containers?sort=cves&dir=desc")
	if strings.Index(cves, ">app<") > strings.Index(cves, ">zeta<") {
		t.Error("sort=cves desc: app (2 findings) must come first")
	}
}

func TestHostFactsPage(t *testing.T) {
	t.Parallel()
	e := bigHostEnv(t)
	ctx := context.Background()
	if _, err := e.st.SetFactScoped(ctx, store.AllScope, "admin@x", "big", "a.first", "x", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.AssessScoped(ctx, store.AllScope, "admin@x", store.AssessInput{Host: "big", VulnID: "CVE-2026-1007", State: store.AssessNotAffected, Justification: "component_not_present", Note: "n1"}); err != nil {
		t.Fatal(err)
	}
	b := getBody(t, e, admin, "/hosts/big/facts")
	for _, want := range []string{"nginx.public", "a.first", `<h2>Assessed not affected</h2><span class="cnt">1</span>`, "CVE-2026-1007", "the component is not present", "Add or change a fact", `action="/hosts/big/facts"`, `name="csrf_token"`, `Revoke`} {
		if !strings.Contains(b, want) {
			t.Errorf("facts lacks %q", want)
		}
	}
	// the add form is collapsed
	if !strings.Contains(b, `<details class="fold"><summary>Add or change a fact`) || strings.Contains(b, `<details class="fold" open>`) {
		t.Error("the add form is not collapsed")
	}
	// a viewer sees the facts but has no form and no revoke button
	v := getBody(t, e, viewer, "/hosts/big/facts")
	if !strings.Contains(v, "nginx.public") || strings.Contains(v, `name="csrf_token"`) {
		t.Error("viewer view of the facts")
	}
	if strings.Index(getBody(t, e, viewer, "/hosts/big/facts?f_sort=key&f_dir=desc"), "nginx.public") > strings.Index(getBody(t, e, viewer, "/hosts/big/facts?f_sort=key&f_dir=desc"), "a.first") {
		t.Error("f_sort=key desc")
	}
}

// Old links into the host page land on the right sub-page.
func TestHostOldLinksLandOnSubPages(t *testing.T) {
	t.Parallel()
	e := bigHostEnv(t)
	hosts := getBody(t, e, viewer, "/hosts")
	if strings.Contains(hosts, `/hosts/big#`) || !strings.Contains(hosts, `/hosts/big/software#not-covered`) {
		t.Error("the not-covered link of the host list does not point to the software tab")
	}
	if b := getBody(t, e, viewer, "/hosts/big/software"); !strings.Contains(b, `id="not-covered"`) {
		t.Error("software tab has no not-covered section")
	}
}

// The pager says which rows the page shows.
func TestHostPagerShowsRange(t *testing.T) {
	t.Parallel()
	e := bigHostEnv(t)
	if b := getBody(t, e, viewer, "/hosts/big/vulns"); !strings.Contains(b, "1&ndash;25 of 53 &middot; Page 1 of 3") {
		t.Error("pager lacks the row range on page 1")
	}
	if b := getBody(t, e, viewer, "/hosts/big/vulns?page=3"); !strings.Contains(b, "51&ndash;53 of 53 &middot; Page 3 of 3") {
		t.Error("pager lacks the row range on the last page")
	}
}

// A host with a pending reboot and a kernel fix that is installed: the finding has its
// own status, and the overview card links to it. Without reboot information the card says so.
func TestHostRebootPending(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	build := func(reboot *bool) *env {
		e := setup(t, false)
		var pkgs []inventory.Package
		var fs []store.Finding
		for _, b := range []struct{ abi, ver string }{{"85", "6.8.0-85.85"}, {"87", "6.8.0-87.88"}} {
			for _, n := range []string{"linux-image-6.8.0-" + b.abi + "-generic", "linux-modules-6.8.0-" + b.abi + "-generic"} {
				pkgs = append(pkgs, inventory.Package{Name: n, Version: b.ver, Arch: "amd64", SourceName: "linux", SourceVersion: b.ver})
			}
		}
		for _, n := range []string{"linux-image-6.8.0-85-generic", "linux-modules-6.8.0-85-generic"} {
			fs = append(fs, store.Finding{Pkg: n, Installed: "6.8.0-85.85", FixedVersion: "6.8.0-87.88", VulnID: "CVE-2026-1111", Severity: "HIGH", Status: "fixed", Title: "k",
				SourceName: "linux", SourceVersion: "6.8.0-85.85"})
		}
		fs = append(fs, store.Finding{Pkg: "curl", Installed: "1", FixedVersion: "2", VulnID: "CVE-2026-2222", Severity: "LOW", Status: "fixed", Title: "c", SourceName: "curl", SourceVersion: "1"})
		pkgs = append(pkgs, inventory.Package{Name: "curl", Version: "1", Arch: "amd64", SourceName: "curl", SourceVersion: "1"})
		if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "u2", ZabbixID: "1", PackagesAt: time.Now(), RebootRequired: reboot, OS: inventory.OS{ID: "ubuntu", Version: "24.04"}, Packages: pkgs}}); err != nil {
			t.Fatal(err)
		}
		if err := e.st.SaveScan(ctx, "u2", "h", "d", fs); err != nil {
			t.Fatal(err)
		}
		return e
	}
	yes := true
	e := build(&yes)
	b := getBody(t, e, viewer, "/hosts/u2/vulns?status=reboot")
	if r := cveRows(b); len(r) != 1 || r[0] != "CVE-2026-1111" || !strings.Contains(b, "Reboot pending (1)") {
		t.Errorf("status=reboot: %v", r)
	}
	if r := cveRows(getBody(t, e, viewer, "/hosts/u2/vulns")); len(r) != 2 {
		t.Errorf("open: %v", r)
	}
	if o := getBody(t, e, viewer, "/hosts/u2"); !strings.Contains(o, `href="/hosts/u2/vulns?status=reboot">Yes</a>`) || !strings.Contains(o, "reboot to apply") {
		t.Errorf("overview card:\n%s", o)
	}
	if o := getBody(t, build(nil), viewer, "/hosts/u2"); !strings.Contains(o, "Unknown") || !strings.Contains(o, "did not report whether a reboot is pending") {
		t.Error("unknown reboot state not explained")
	}
	no := false
	if r := cveRows(getBody(t, build(&no), viewer, "/hosts/u2/vulns?status=reboot")); len(r) != 0 {
		t.Errorf("no pending reboot, but status=reboot lists %v", r)
	}
}
