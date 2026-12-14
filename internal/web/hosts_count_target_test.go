package web

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
	"patchsight/internal/vuln"
)

// The CVE count of a host row counts the findings of the host's packages. Its link
// must land on a list with the same number: the location filter keeps the findings
// of the container images (which the host page adds to its own number) out.
func TestHostsListCountLinkMatchesItsTarget(t *testing.T) {
	t.Parallel()
	e := locationEnv(t) // web1: one host finding, one container finding
	hosts := do(e, "GET", "/hosts", viewer, nil).Body.String()
	m := regexp.MustCompile(`<a href="(/vulns\?host=web1&amp;location=host)"[^>]*>(\d+)</a>`).FindStringSubmatch(hosts)
	if m == nil {
		t.Fatalf("hosts page: no count link with the host location filter")
	}
	if m[2] != "1" {
		t.Errorf("host row count %s, want 1 (the container finding is not in it)", m[2])
	}
	target := vulnsBody(e, strings.ReplaceAll(m[1], "&amp;", "&")+"&view=findings")
	if !strings.Contains(target, "CVE-2026-H1") || strings.Contains(target, "CVE-2026-C1") {
		t.Errorf("link target must list the host finding and not the container finding")
	}
	if !strings.Contains(hosts, `+ <a href="/vulns?host=web1&amp;location=container"`) || !strings.Contains(hosts, "</a> in images") {
		t.Errorf("host row does not show the findings in images next to the host count")
	}
	if !strings.Contains(hosts, "Findings in the images of its containers are not in this number") {
		t.Errorf("CVEs column header does not say what it counts")
	}
}

// The Software badge counts the rows of the Software tab: the binary packages of one
// kernel build are one row there, so three kernel binaries and one other package are two rows.
func TestHostSoftwareBadgeEqualsTabTotal(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	pk := func(n, src string) inventory.Package {
		return inventory.Package{Name: n, Version: "6.8.0-1.1", Arch: "amd64", SourceName: src, SourceVersion: "6.8.0-1.1"}
	}
	err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{{Name: "web1", ZabbixID: "1", PackagesAt: time.Now(), Packages: []inventory.Package{
		pk("linux-image-6.8.0-1-generic", "linux"), pk("linux-headers-6.8.0-1", "linux"), pk("linux-modules-6.8.0-1-generic", "linux"), pk("nginx", "nginx")}}})
	if err != nil {
		t.Fatal(err)
	}
	body := do(e, "GET", "/hosts/web1/software", viewer, nil).Body.String()
	badge := regexp.MustCompile(`Software <span class="[^"]*">(\d+)</span>`).FindStringSubmatch(body)
	all := regexp.MustCompile(`All <b>(\d+)</b>`).FindStringSubmatch(body)
	if badge == nil || all == nil || badge[1] != "2" || all[1] != "2" {
		t.Errorf("software badge %v, tab total %v, want 2 and 2", badge, all)
	}
}

// A kernel row of a system container shows its CVEs as "in the host kernel" and links to
// that block: a link to the findings filter would land on an empty list.
func TestSystemContainerKernelRowLinksToHostKernelBlock(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	pk := inventory.Package{Name: "linux-image-6.8.0-1-generic", Version: "6.8.0-1.1", Arch: "amd64", SourceName: "linux", SourceVersion: "6.8.0-1.1"}
	err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{{Name: "ct1", ZabbixID: "1", PackagesAt: time.Now(), VirtContainer: "lxc", Packages: []inventory.Package{pk}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveScan(context.Background(), "ct1", "h", "db", []store.Finding{
		{Pkg: pk.Name, Installed: pk.Version, VulnID: "CVE-2026-K1", Severity: "HIGH", Status: "fixed", FixedVersion: "6.8.0-2.2", SourceName: "linux", SourceVersion: pk.Version}}); err != nil {
		t.Fatal(err)
	}
	body := do(e, "GET", "/hosts/ct1/software", viewer, nil).Body.String()
	if !strings.Contains(body, `href="/hosts/ct1/vulns#host-kernel"`) || !strings.Contains(body, "in the host kernel") {
		t.Errorf("kernel row does not link to the host-kernel block")
	}
	if strings.Contains(body, "package=linux-image") {
		t.Errorf("kernel row links to a findings filter that is empty on a system container")
	}
	// the overview says how many findings are counted apart, and the host has no open CVEs of its own
	e.srv.vulnDB = func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: time.Now()} }
	e.h = e.srv.Handler()
	ov := do(e, "GET", "/hosts/ct1", viewer, nil).Body.String()
	if !strings.Contains(ov, "1 finding, counted separately") {
		t.Errorf("overview does not give the count of the host-kernel block")
	}
}

// The tier Watch is explained where the tiers are explained, and Now no longer says
// that every finding without a fix is Now.
func TestVulnsExplainsTierWatch(t *testing.T) {
	t.Parallel()
	e := locationEnv(t)
	body := vulnsBody(e, "/vulns")
	for _, want := range []string{"<strong>Watch</strong>: the issue would be Now, but no fix exists and it is not on the KEV list", "Without a fix and not on the KEV list it is Watch"} {
		if !strings.Contains(body, want) {
			t.Errorf("vulns page lacks %q", want)
		}
	}
}

// A CVE id in the host findings table stays on one line (a squeezed column broke it into three).
func TestHostFindingsCVEIdDoesNotWrap(t *testing.T) {
	t.Parallel()
	e := locationEnv(t)
	body := do(e, "GET", "/hosts/web1/vulns", viewer, nil).Body.String()
	if !strings.Contains(body, `class="mono lead nw" data-label="CVE"`) {
		t.Error("CVE id cell of the host findings table can wrap")
	}
}

// With the Open filter every row is open: the Status column is left out and the filter line says so.
func TestHostFindingsFoldStatusColumnOnOpenFilter(t *testing.T) {
	t.Parallel()
	e := locationEnv(t)
	open := do(e, "GET", "/hosts/web1/vulns", viewer, nil).Body.String()
	if strings.Contains(open, `data-label="Status"`) || strings.Contains(open, ">Status</a>") || !strings.Contains(open, "so the Status column is not shown") {
		t.Error("the Open filter still shows the Status column")
	}
	all := do(e, "GET", "/hosts/web1/vulns?status=all", viewer, nil).Body.String()
	if !strings.Contains(all, `data-label="Status"`) {
		t.Error("another status filter must show the Status column")
	}
}

// The Versions column of /packages is left out while every package on the page has one version.
func TestPackagesFoldVersionsColumn(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	pk := func(n, v string) inventory.Package {
		return inventory.Package{Name: n, Version: v, Arch: "amd64", SourceName: n, SourceVersion: v}
	}
	snap := func(hs ...store.HostSnapshot) {
		if err := e.st.ReplaceSnapshot(context.Background(), hs); err != nil {
			t.Fatal(err)
		}
	}
	snap(store.HostSnapshot{Name: "web1", ZabbixID: "1", PackagesAt: time.Now(), Packages: []inventory.Package{pk("nginx", "1"), pk("curl", "7")}})
	body := do(e, "GET", "/packages", viewer, nil).Body.String()
	if strings.Contains(body, ">Versions</a>") || !strings.Contains(body, "so the Versions column is not shown") {
		t.Error("one-version page still shows the Versions column")
	}
	snap(store.HostSnapshot{Name: "web1", ZabbixID: "1", PackagesAt: time.Now(), Packages: []inventory.Package{pk("nginx", "1"), pk("curl", "7")}},
		store.HostSnapshot{Name: "web2", ZabbixID: "2", PackagesAt: time.Now(), Packages: []inventory.Package{pk("curl", "8")}})
	body = do(e, "GET", "/packages", viewer, nil).Body.String()
	if !strings.Contains(body, ">Versions</a>") {
		t.Error("a package with two versions needs the Versions column")
	}
}

func TestThousands(t *testing.T) {
	t.Parallel()
	for n, want := range map[int]string{0: "0", 545: "545", 4438: "4,438", 1234567: "1,234,567", -4438: "-4,438"} {
		if got := thousands(n); got != want {
			t.Errorf("thousands(%d) = %q, want %q", n, got, want)
		}
	}
}

// /containers has one sort control (the table header), not a second "Sort by" bar above it.
func TestContainersHasNoSecondSortBar(t *testing.T) {
	t.Parallel()
	e := locationEnv(t)
	body := do(e, "GET", "/containers", viewer, nil).Body.String()
	if strings.Contains(body, "<span>Sort by</span>") {
		t.Error("a second sort bar above the table")
	}
	if !strings.Contains(body, `class="sortlink"`) {
		t.Error("the table header is not sortable")
	}
}

// A long CVE description is folded; a short one is shown as it is.
func TestCVEPageFoldsLongDescription(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	ctx := context.Background()
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "web1", ZabbixID: "1"}}); err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("A long advisory text. ", 40)
	if err := e.st.SaveScan(ctx, "web1", "h", "d", []store.Finding{
		{Pkg: "p", Installed: "1", VulnID: "CVE-2026-L1", Severity: "LOW", Status: "affected", Description: long},
		{Pkg: "q", Installed: "1", VulnID: "CVE-2026-S1", Severity: "LOW", Status: "affected", Description: "A short text."}}); err != nil {
		t.Fatal(err)
	}
	if b := do(e, "GET", "/cves/CVE-2026-L1", viewer, nil).Body.String(); !strings.Contains(b, `<details class="fold cvedesc-fold">`) {
		t.Error("long description is not folded")
	}
	if b := do(e, "GET", "/cves/CVE-2026-S1", viewer, nil).Body.String(); strings.Contains(b, "cvedesc-fold") || !strings.Contains(b, "A short text.") {
		t.Error("short description must be shown as it is")
	}
}
