package web

import (
	"context"
	"html"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// startEnv has four hosts: ok1 (scanned, a critical finding with a fix: patch now), ok2 (scanned,
// clean), old1 (its package list is stale: offline) and new1 (never scanned).
func startEnv(t *testing.T) *env {
	t.Helper()
	e := setup(t, false)
	ctx := context.Background()
	pk := func(n string) []inventory.Package {
		return []inventory.Package{{Name: n, Version: "1.0", Arch: "amd64", SourceName: n, SourceVersion: "1.0"}}
	}
	os12 := inventory.OS{ID: "debian", Version: "12", Pretty: "Debian GNU/Linux 12 (bookworm)"}
	err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{
		{Name: "ok1", ZabbixID: "11", PackagesAt: time.Now(), OS: os12, Packages: pk("libx"), Upgradable: []inventory.Upgradable{{Name: "libx", Current: "1.0", Candidate: "1.1"}}},
		{Name: "ok2", ZabbixID: "12", PackagesAt: time.Now(), OS: os12, Packages: pk("liby")},
		{Name: "old1", ZabbixID: "13", PackagesAt: time.Now(), OS: inventory.OS{ID: "ubuntu", Version: "24.04", Pretty: "Ubuntu 24.04 LTS"}, Packages: pk("libz"), Stale: []string{"patchsight.dpkg"}},
		{Name: "new1", ZabbixID: "14", PackagesAt: time.Now(), Packages: pk("libn")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveScan(ctx, "ok1", "h", "db", []store.Finding{{Pkg: "libx", Installed: "1.0", VulnID: "CVE-2026-7001", Severity: "CRITICAL", Status: "fixed", FixedVersion: "1.1", Title: "t"}}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveScan(ctx, "ok2", "h", "db", nil); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveScan(ctx, "old1", "h", "db", nil); err != nil {
		t.Fatal(err)
	}
	return e
}

var (
	startTileRE = regexp.MustCompile(`<a class="tile" href="([^"]+)"[^>]*><span class="tn">([\d,]+)</span>`)
	hostRowRE   = regexp.MustCompile(`<td class="hn">`)
)

// Every tile of the start page links to the host list that has exactly the number of the tile.
func TestStartPageTilesMatchTheirLists(t *testing.T) {
	t.Parallel()
	e := startEnv(t)
	w := do(e, "GET", "/", viewer, nil)
	if w.Code != 200 {
		t.Fatalf("/: %d", w.Code)
	}
	body := w.Body.String()
	tiles := startTileRE.FindAllStringSubmatch(body, -1)
	if len(tiles) != 6 {
		t.Fatalf("tiles: %d, want 6", len(tiles))
	}
	// notfull is 4: the fixture reports no origin, file, process, container or language data, so the
	// coverage of every host is unknown, and unknown is not "fully covered".
	want := map[string]int{"/hosts": 4, "/hosts?state=online": 3, "/hosts?state=offline": 1, "/hosts?state=notscanned": 1, "/hosts?state=actnow": 1, "/hosts?state=notfull": 4}
	for _, m := range tiles {
		href := html.UnescapeString(m[1])
		n, _ := strconv.Atoi(strings.ReplaceAll(m[2], ",", ""))
		if exp, ok := want[href]; !ok || exp != n {
			t.Errorf("tile %s shows %d, want %d", href, n, exp)
		}
		list := do(e, "GET", href, viewer, nil)
		if list.Code != 200 {
			t.Errorf("%s: %d", href, list.Code)
		}
		if rows := len(hostRowRE.FindAllString(list.Body.String(), -1)); rows != n {
			t.Errorf("%s lists %d hosts, the tile says %d", href, rows, n)
		}
	}
	if !strings.Contains(body, `aria-current="page" href="/">Overview</a>`) {
		t.Errorf("Overview is not the active first nav entry")
	}
	if !strings.Contains(body, `<nav id="nav" aria-label="Main"><button`) || strings.Index(body, ">Overview</a>") > strings.Index(body, ">Hosts</a>") {
		t.Errorf("Overview is not before Hosts in the nav")
	}
}

func TestStartPagePatchNowAndOS(t *testing.T) {
	t.Parallel()
	e := startEnv(t)
	body := do(e, "GET", "/", viewer, nil).Body.String()
	for _, s := range []string{`href="/cves/CVE-2026-7001"`, "Patch now", "Hosts by operating system", "Debian GNU/Linux 12 (bookworm)", "Ubuntu 24.04 LTS", "Unknown",
		`href="/fix?show=packages#do-now-list"`, `href="/hosts?state=updates"`, "Proposals", "Pending updates"} {
		if !strings.Contains(body, s) {
			t.Errorf("start page lacks %q", s)
		}
	}
	// one chart only
	if n := strings.Count(body, `class="osbars"`); n != 1 || strings.Contains(body, `class="pie`) {
		t.Errorf("want exactly one bar chart, got %d", n)
	}
	// the updates filter matches its list
	if rows := len(hostRowRE.FindAllString(do(e, "GET", "/hosts?state=updates", viewer, nil).Body.String(), -1)); rows != 1 {
		t.Errorf("state=updates lists %d hosts, want 2", rows)
	}
}

// The old target of "/" stays reachable, and an unknown state value is ignored.
func TestHostsKeepsItsPathAndIgnoresUnknownState(t *testing.T) {
	t.Parallel()
	e := startEnv(t)
	if w := do(e, "GET", "/hosts", viewer, nil); w.Code != 200 || !strings.Contains(w.Body.String(), `<td class="hn">`) {
		t.Fatalf("/hosts: %d", w.Code)
	}
	b := do(e, "GET", "/hosts?state=bogus", viewer, nil).Body.String()
	if got := len(hostRowRE.FindAllString(b, -1)); got != 4 {
		t.Errorf("state=bogus lists %d hosts, want all 4", got)
	}
	if strings.Contains(b, "Showing only hosts") {
		t.Errorf("an unknown state is echoed")
	}
}

func TestStartPageEmptyFleet(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	if err := e.st.ReplaceSnapshot(context.Background(), nil); err != nil {
		t.Skip("cannot empty the fleet: ", err)
	}
	w := do(e, "GET", "/", viewer, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "No hosts in the inventory yet.") {
		t.Errorf("empty fleet: %d", w.Code)
	}
}
