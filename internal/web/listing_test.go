package web

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
	"patchsight/internal/vuln"
)

func TestParseListWhitelists(t *testing.T) {
	t.Parallel()
	spec := listSpec{Path: "/x", DefSort: "hosts", DefDesc: true, DefPer: 100,
		Cols: []listCol{{Key: "name", Label: "N"}, {Key: "hosts", Label: "H", DescFirst: true}}}
	cases := []struct {
		q        string
		sort     string
		desc     bool
		explicit bool
		per      int
	}{
		{"", "hosts", true, false, 100},
		{"sort=name", "name", false, true, 100},
		{"sort=name&dir=desc&per=250", "name", true, true, 250},
		{"sort=hosts", "hosts", true, true, 100},
		{"sort=hosts&dir=asc&per=7", "hosts", false, true, 100},
		{"sort=name%3Bx&dir=desc&per=-1", "hosts", true, false, 100},
		{"sort=1&per=99999", "hosts", true, false, 100},
	}
	for _, c := range cases {
		q, _ := url.ParseQuery(c.q)
		p := parseList(q, spec)
		if p.Sort != c.sort || p.Desc != c.desc || p.Explicit != c.explicit || p.Per != c.per {
			t.Errorf("%q: got %+v", c.q, p)
		}
	}
}

func packageFleet(t *testing.T, e *env, n int) {
	t.Helper()
	ps := []inventory.Package{}
	for i := 0; i < n; i++ {
		ps = append(ps, pk(fmt.Sprintf("p%03d", i), "1", fmt.Sprintf("p%03d", i)))
	}
	// p007 runs in two versions on two hosts: it leads by hosts and by versions
	h2 := []inventory.Package{pk("p007", "2", "p007")}
	if err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{
		{Name: "h1", ZabbixID: "1", PackagesAt: time.Now(), Packages: ps}, {Name: "h2", ZabbixID: "2", PackagesAt: time.Now(), Packages: h2}}); err != nil {
		t.Fatal(err)
	}
}

var firstPkg = regexp.MustCompile(`<td class="pkgname"><a href="/package\?name=(p\d+)&`)

func firstPackage(b string) string {
	if m := firstPkg.FindStringSubmatch(b); m != nil {
		return m[1]
	}
	return ""
}

// Sorting reorders ALL pages: the globally greatest name leads page 1, though
// the default order would put it on a later page.
func TestPackagesServerSideSortAllPages(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	packageFleet(t, e, 130) // 130 packages: six pages of 25
	get := func(q string) string { return do(e, "GET", "/packages"+q, viewer, nil).Body.String() }

	if got := firstPackage(get("")); got != "p007" { // default: most hosts (2) first
		t.Errorf("default order: first %q", got)
	}
	if got := firstPackage(get("?sort=name&dir=desc")); got != "p129" {
		t.Errorf("name desc: first %q", got)
	}
	if got := firstPackage(get("?sort=name&dir=asc")); got != "p000" {
		t.Errorf("name asc: first %q", got)
	}
	if got := firstPackage(get("?sort=versions&dir=desc")); got != "p007" {
		t.Errorf("versions desc: first %q", got)
	}
	if got := firstPackage(get("?sort=versions&dir=asc")); got != "p000" {
		t.Errorf("versions asc: first %q", got)
	}
	// page 2 continues the same global order
	if got := firstPackage(get("?sort=name&dir=desc&page=2")); got != "p104" {
		t.Errorf("name desc page 2: first %q", got)
	}

	// per= changes the row count; an invalid value falls back to the default
	rows := func(b string) int { return strings.Count(b, `<td class="pkgname"><a href="/package?name=`) }
	if n := rows(get("?per=25")); n != 25 {
		t.Errorf("per=25: %d rows", n)
	}
	if n := rows(get("?per=500")); n != 130 {
		t.Errorf("per=500: %d rows", n)
	}
	for _, bad := range []string{"?per=7", "?per=abc", "?per=-5", "?per=100000"} {
		if n := rows(get(bad)); n != 25 {
			t.Errorf("%s: %d rows, want the default 25", bad, n)
		}
	}

	// sort, dir, per and filters survive in the pager links
	b := get("?sort=name&dir=desc&per=50&kind=dpkg")
	i := strings.Index(b, `rel="next"`)
	if i < 0 {
		t.Fatal("no next link")
	}
	next := b[strings.LastIndex(b[:i], `href="`):i]
	for _, want := range []string{"sort=name", "dir=desc", "per=50", "kind=dpkg", "page=2"} {
		if !strings.Contains(next, want) {
			t.Errorf("next link lacks %q: %s", want, next)
		}
	}
	if !strings.Contains(b, `aria-sort="descending"`) || !strings.Contains(b, "▼") {
		t.Error("active sort not shown in the header")
	}
	if !strings.Contains(b, `name="per"`) || !strings.Contains(b, `<option value="50" selected>`) {
		t.Error("items-per-page select missing or wrong selection")
	}
	// the page-size form keeps the sort and the filter
	f := b[strings.Index(b, `class="pagesize"`):]
	f = f[:strings.Index(f, "</form>")]
	for _, want := range []string{`name="sort" value="name"`, `name="dir" value="desc"`, `name="kind" value="dpkg"`} {
		if !strings.Contains(f, want) {
			t.Errorf("page-size form lacks %q", want)
		}
	}
	// a header click resets to page 1 and toggles the direction
	b = get("?sort=name&dir=desc&page=2")
	if !strings.Contains(b, `href="/packages?dir=asc&amp;sort=name"`) {
		t.Error("header link of the active column does not toggle to page 1")
	}
	// the table is excluded from the client-side (per page) sort
	if !strings.Contains(b, "data-serversort") {
		t.Error("paged table not marked data-serversort")
	}
}

// An unknown sort column is ignored: same order as the default, no error.
func TestPackagesUnknownSortIgnored(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	packageFleet(t, e, 5)
	def := do(e, "GET", "/packages", viewer, nil)
	for _, q := range []string{"?sort=name%3BDROP+TABLE+hosts", "?sort=1)+OR+1=1--&dir=desc", "?sort=host;--", "?dir=sideways"} {
		r := do(e, "GET", "/packages"+q, viewer, nil)
		if r.Code != 200 || firstPackage(r.Body.String()) != firstPackage(def.Body.String()) {
			t.Errorf("%s: code %d, first %q", q, r.Code, firstPackage(r.Body.String()))
		}
	}
}

func TestContainersServerSideSortAllPages(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	var snaps []store.HostSnapshot
	for i := 0; i < 30; i++ {
		cs := []inventory.Container{{Name: "c", ImageRef: fmt.Sprintf("reg/img%02d:1", i), State: "running", SkipReason: "no digest"}}
		if i == 7 { // two containers: first by "containers" desc
			cs = append(cs, inventory.Container{Name: "c2", ImageRef: "reg/img07:1", State: "running", SkipReason: "no digest"})
		}
		snaps = append(snaps, store.HostSnapshot{Name: fmt.Sprintf("h%02d", i), ZabbixID: fmt.Sprint(i + 1), PackagesAt: time.Now(), ContainersKnown: true, Containers: cs})
	}
	if err := e.st.ReplaceSnapshot(context.Background(), snaps); err != nil {
		t.Fatal(err)
	}
	get := func(q string) string { return do(e, "GET", "/containers"+q, viewer, nil).Body.String() }
	first := regexp.MustCompile(`<td class="ref"><span title="(reg/img\d+)`)
	lead := func(b string) string {
		if m := first.FindStringSubmatch(b); m != nil {
			return m[1]
		}
		return ""
	}
	if got := lead(get("")); got != "reg/img00" {
		t.Errorf("default: %q", got)
	}
	if got := lead(get("?sort=name&dir=desc")); got != "reg/img29" { // image 29 is on page 2 by default
		t.Errorf("name desc: %q", got)
	}
	if got := lead(get("?sort=containers&dir=desc")); got != "reg/img07" {
		t.Errorf("containers desc: %q", got)
	}
	if n := strings.Count(get("?per=50"), `<td class="ref">`); n != 30 {
		t.Errorf("per=50: %d images", n)
	}
	if n := strings.Count(get("?per=3"), `<td class="ref">`); n != 25 {
		t.Errorf("invalid per: %d images, want the default 25", n)
	}
	b := get("?sort=name&dir=desc&q=img")
	i := strings.Index(b, `rel="next"`)
	if i < 0 {
		t.Fatal("no next link")
	}
	next := b[strings.LastIndex(b[:i], `href="`):i]
	for _, want := range []string{"sort=name", "dir=desc", "q=img"} {
		if !strings.Contains(next, want) {
			t.Errorf("next link lacks %q: %s", want, next)
		}
	}
}

// With a search, /vulns lists by severity rank (CRITICAL first); the Severity
// column sorts by rank, never alphabetically (HIGH < LOW < MEDIUM), in both views.
func TestVulnsSeverityDefaultWithSearchAndRankSort(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	if err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{{Name: "web1", ZabbixID: "1", PackagesAt: time.Now(), Packages: []inventory.Package{pk("nginx-common", "1", "nginx")}}}); err != nil {
		t.Fatal(err)
	}
	err := e.st.SaveScan(context.Background(), "web1", "h", "db", []store.Finding{
		{Pkg: "nginx-common", Installed: "1", VulnID: "CVE-2024-1001", Severity: "LOW", Status: "affected"},
		{Pkg: "nginx-common", Installed: "1", VulnID: "CVE-2024-1002", Severity: "CRITICAL", Status: "affected"},
		{Pkg: "nginx-common", Installed: "1", VulnID: "CVE-2024-1003", Severity: "MEDIUM", Status: "affected"},
		{Pkg: "nginx-common", Installed: "1", VulnID: "CVE-2024-1004", Severity: "HIGH", Status: "affected"},
	})
	if err != nil {
		t.Fatal(err)
	}
	e.srv.vulnDB = func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: time.Now()} }
	e.h = e.srv.Handler()
	// order returns the last digits of the CVE ids in table order:
	// 1=LOW 2=CRITICAL 3=MEDIUM 4=HIGH
	order := func(q string) string {
		b := do(e, "GET", "/vulns"+q, viewer, nil).Body.String()
		i := strings.Index(b, "<table data-serversort")
		if i < 0 {
			t.Fatalf("%s: no table: %.3000s", q, b)
		}
		b = b[i:]
		type pos struct {
			id string
			i  int
		}
		var ps []pos
		for _, id := range []string{"1", "2", "3", "4"} {
			if j := strings.Index(b, "CVE-2024-100"+id); j >= 0 {
				ps = append(ps, pos{id, j})
			}
		}
		slices.SortFunc(ps, func(a, b pos) int { return a.i - b.i })
		s := ""
		for _, p := range ps {
			s += p.id
		}
		return s
	}
	const critFirst, lowFirst = "2431", "1342"
	for _, view := range []string{"", "&view=findings"} {
		if got := order("?q=nginx-common" + view); got != critFirst {
			t.Errorf("search default%s: %s, want severity desc %s", view, got, critFirst)
		}
		if got := order("?q=nginx-common&sort=severity&dir=desc" + view); got != critFirst {
			t.Errorf("severity desc%s: %s", view, got)
		}
		if got := order("?q=nginx-common&sort=severity&dir=asc" + view); got != lowFirst {
			t.Errorf("severity asc%s: %s", view, got)
		}
		if got := order("?sort=severity" + view); got != critFirst { // first click: most severe first
			t.Errorf("severity first click%s: %s", view, got)
		}
	}
	b := do(e, "GET", "/vulns?q=nginx-common&sort=severity&dir=asc", viewer, nil).Body.String()
	if !strings.Contains(b, `aria-sort="ascending"`) || !strings.Contains(b, "q=nginx-common") {
		t.Error("active severity header or kept filter missing")
	}
}

// A CR or LF in q is a space: it must not reach the store's unbounded slow path
// for texts with a newline (the page is the one of the space-separated search).
func TestVulnsQueryNewlineIsSpace(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	if err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{{Name: "web1", ZabbixID: "1", PackagesAt: time.Now(), Packages: []inventory.Package{pk("nginx-common", "1", "nginx")}}}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveScan(context.Background(), "web1", "h", "db", []store.Finding{{Pkg: "nginx-common", Installed: "1", VulnID: "CVE-2024-1001", Severity: "LOW", Status: "affected"}}); err != nil {
		t.Fatal(err)
	}
	e.srv.vulnDB = func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: time.Now()} }
	e.h = e.srv.Handler()
	for _, view := range []string{"", "&view=findings"} {
		nl := do(e, "GET", "/vulns?q=nginx%0A%0Dcommon"+view, viewer, nil)
		sp := do(e, "GET", "/vulns?q=nginx++common"+view, viewer, nil)
		if nl.Code != 200 || nl.Body.String() != sp.Body.String() {
			t.Errorf("view %q: newline query differs from the space query (status %d)", view, nl.Code)
		}
	}
}
