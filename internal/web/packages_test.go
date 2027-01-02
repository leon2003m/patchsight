package web

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func pk(name, ver, src string) inventory.Package {
	return inventory.Package{Name: name, Version: ver, Arch: "amd64", SourceName: src, SourceVersion: ver}
}

func TestPackagesPageSearchKindAndCoverage(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	gen := time.Now().UTC()
	err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{
		{Name: "web1", ZabbixID: "1", PackagesAt: time.Now(), Packages: []inventory.Package{pk("libssl3", "3.0.1", "openssl")},
			Lang: &inventory.LangScan{GeneratedAt: gen, Packages: []inventory.LangPackage{{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", Path: "/a", Count: 1}}}},
		{Name: "web2", ZabbixID: "2", PackagesAt: time.Now(), Packages: []inventory.Package{pk("libssl3", "3.0.2", "openssl")}},
		{Name: "old1", ZabbixID: "3", PackagesAt: time.Now(), Stale: []string{"patchsight.dpkg"}, Packages: []inventory.Package{pk("hidden-pkg", "1", "hidden-pkg")}},
		{Name: "cut1", ZabbixID: "4", PackagesAt: time.Now(), Truncated: []string{"patchsight.dpkg"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	b := do(e, "GET", "/packages?q=SSL", viewer, nil).Body.String()
	for _, want := range []string{"libssl3", "2 versions", "3.0.1", "3.0.2", `<a href="/hosts/web1">web1</a>`, `<a href="/hosts/web2">web2</a>`,
		"2 host(s) have no current package list, so they are not included", "/vulns?q=libssl3"} {
		if !strings.Contains(b, want) {
			t.Errorf("search page lacks %q", want)
		}
	}
	if strings.Contains(b, "hidden-pkg") || strings.Contains(b, "lodash") {
		t.Error("package of an uncovered host or non-matching package shown")
	}
	// overview without a query: name, kind, counts, sorted by name
	ov := do(e, "GET", "/packages", viewer, nil).Body.String()
	if i, j := strings.Index(ov, "libssl3"), strings.Index(ov, "lodash"); i < 0 || j < 0 || i > j {
		t.Errorf("overview order or content:\n%s", ov)
	}
	if strings.Contains(ov, "hidden-pkg") {
		t.Error("stale host's package in the overview")
	}
	// kind filter
	k := do(e, "GET", "/packages?kind=npm", viewer, nil).Body.String()
	if !strings.Contains(k, "lodash") || strings.Contains(k, "libssl3</a>") {
		t.Errorf("kind filter:\n%s", k)
	}
	if !strings.Contains(k, "have no known Python/npm/composer list") {
		t.Error("language coverage note missing")
	}
	// an unknown kind is ignored and not echoed
	u := do(e, "GET", "/packages?kind=%3Cscript%3E", viewer, nil)
	if u.Code != 200 || strings.Contains(u.Body.String(), "<script>") {
		t.Errorf("unknown kind: %d", u.Code)
	}
	if !strings.Contains(do(e, "GET", "/hosts", viewer, nil).Body.String(), `href="/packages">Packages</a>`) {
		t.Error("no nav link")
	}
	if w := do(e, "GET", "/packages", hdr("n@x", "nogroup"), nil); w.Code != 403 {
		t.Errorf("no group: %d", w.Code)
	}
	if w := do(e, "GET", "/packages", nil, nil); w.Code != 401 {
		t.Errorf("no identity: %d", w.Code)
	}
}

func TestPackagesPageEscapesHostileNames(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	evil := `<img src=x onerror=alert(1)>"'&`
	err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{
		{Name: "web1", ZabbixID: "1", PackagesAt: time.Now(), Packages: []inventory.Package{pk(evil, `1"><b>`, evil)},
			Lang: &inventory.LangScan{GeneratedAt: time.Now().UTC(), Packages: []inventory.LangPackage{{Ecosystem: "x<i>", Name: evil, Version: "1", Path: "/a", Count: 1}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/packages", "/packages?q=img", "/packages?q=%3Cimg", "/packages?kind=x%3Ci%3E&q=img"} {
		b := do(e, "GET", p, viewer, nil).Body.String()
		for _, bad := range []string{"<img src=x", "<b>", "<i>", "onerror=alert(1)>"} {
			if strings.Contains(b, bad) {
				t.Errorf("%s: unescaped %q", p, bad)
			}
		}
	}
	if b := do(e, "GET", "/packages?q=img", viewer, nil).Body.String(); !strings.Contains(b, "&lt;img src=x") {
		t.Error("hostile package name not shown escaped")
	}
}

func TestPackagesPagePagingAndBounds(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	var ps []inventory.Package
	for i := 0; i < 250; i++ {
		ps = append(ps, pk(fmt.Sprintf("pkg%04d", i), "1", "s"))
	}
	if err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{{Name: "web1", ZabbixID: "1", PackagesAt: time.Now(), Packages: ps}}); err != nil {
		t.Fatal(err)
	}
	p1 := do(e, "GET", "/packages?per=100", viewer, nil).Body.String()
	if !strings.Contains(p1, "page 1 of 3") || !strings.Contains(p1, "pkg0099") || strings.Contains(p1, "pkg0100") ||
		!strings.Contains(p1, `href="/packages?page=2&amp;per=100"`) || strings.Contains(p1, `rel="prev"`) {
		t.Error("page 1 wrong")
	}
	p3 := do(e, "GET", "/packages?per=100&page=3", viewer, nil).Body.String()
	if !strings.Contains(p3, "pkg0249") || strings.Contains(p3, "pkg0199") || strings.Contains(p3, `rel="next"`) || !strings.Contains(p3, `rel="prev"`) {
		t.Error("page 3 wrong")
	}
	for _, p := range []string{"/packages?page=-5", "/packages?page=abc", "/packages?page=99999999999999999999", "/packages?page=500", "/packages?q=" + strings.Repeat("a", 10000)} {
		if w := do(e, "GET", p, viewer, nil); w.Code != 200 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
}

func TestPackagesPageSpeed(t *testing.T) {
	e := setup(t, false)
	var snaps []store.HostSnapshot
	for i := 0; i < 25; i++ {
		var ps []inventory.Package
		for j := 0; j < 3000; j++ {
			ps = append(ps, pk(fmt.Sprintf("pkg%04d", j), fmt.Sprintf("1.%d", (i+j)%3), "s"))
		}
		snaps = append(snaps, store.HostSnapshot{Name: fmt.Sprintf("host%02d", i), ZabbixID: fmt.Sprint(i + 1), PackagesAt: time.Now(), Packages: ps})
	}
	if err := e.st.ReplaceSnapshot(context.Background(), snaps); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/packages", "/packages?q=pkg0001", "/packages?q=pkg00"} {
		start := time.Now()
		w := do(e, "GET", p, viewer, nil)
		if w.Code != 200 {
			t.Fatalf("%s: %d", p, w.Code)
		}
		if d := time.Since(start); !raceEnabled && d > time.Second {
			t.Errorf("%s took %s", p, d)
		}
	}
}

// A search that finds several packages opens the first group only; the others stay folded.
func TestPackagesSearchOpensFirstGroupOnly(t *testing.T) {
	e := setup(t, false)
	err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{
		{Name: "web1", ZabbixID: "1", PackagesAt: time.Now(), Packages: []inventory.Package{pk("libaa1", "1", "aa"), pk("libbb1", "1", "bb"), pk("libcc1", "1", "cc")}},
	})
	if err != nil {
		t.Fatal(err)
	}
	b := do(e, "GET", "/packages?q=lib", viewer, nil).Body.String()
	if got := strings.Count(b, `class="card fold pkggroup" open`); got != 1 {
		t.Errorf("%d groups are open, want 1", got)
	}
	if got := strings.Count(b, `class="card fold pkggroup"`); got != 3 {
		t.Errorf("%d groups, want 3", got)
	}
}
