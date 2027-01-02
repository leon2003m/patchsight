package web

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func imagesFixture(t *testing.T) (*env, string, string, string) {
	t.Helper()
	e := setup(t, false)
	d1, d2, d3 := "sha256:"+strings.Repeat("1", 64), "sha256:"+strings.Repeat("2", 64), "sha256:"+strings.Repeat("3", 64)
	err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{
		{Name: "web1", ZabbixID: "1", ContainersKnown: true, Containers: []inventory.Container{
			{Name: "app", ImageRef: "reg/app:1", ImageDigest: d1, ComposeProject: "shop", State: "running", ScanRef: "reg/app@" + d1},
			{Name: "waiting", ImageRef: "reg/w:1", ImageDigest: d3, State: "running", ScanRef: "reg/w@" + d3}}},
		{Name: "web2", ZabbixID: "2", ContainersKnown: true, Containers: []inventory.Container{
			{Name: "app2", ImageRef: "reg/app:1", ImageDigest: d1, State: "running", ScanRef: "reg/app@" + d1},
			{Name: "other", ImageRef: "reg/other:2", ImageDigest: d2, State: "running", ScanRef: "reg/other@" + d2}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := e.st.SaveImageScan(ctx, d1, "reg/app@"+d1, "db", 0, []store.Finding{
		{Pkg: "musl", Installed: "1.1", VulnID: "CVE-2099-1", Severity: "CRITICAL", FixedVersion: "1.2", Status: "fixed", Title: "t"},
		{Pkg: "zlib", Installed: "1.0", VulnID: "CVE-2099-2", Severity: "LOW", Status: "affected", Title: "t"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveImageScan(ctx, d2, "reg/other@"+d2, "db", 0, nil); err != nil {
		t.Fatal(err)
	}
	return e, d1, d2, d3
}

func TestContainersImageViewActNowAndScan(t *testing.T) {
	t.Parallel()
	e, d1, _, _ := imagesFixture(t)
	b := do(e, "GET", "/containers", viewer, nil).Body.String()
	for _, want := range []string{`href="/images/` + d1 + `"`, ">Act now", ">Last scan", `class="sortlink" href="/containers?dir=desc&amp;sort=actnow"`,
		`class="sortlink" href="/containers?dir=desc&amp;sort=scanned"`, `colspan="8"`, "never"} {
		if !strings.Contains(b, want) {
			t.Errorf("image list lacks %q", want)
		}
	}
	// reg/app: one act-now finding (critical with a fix); the low one without a fix does not count
	i := strings.Index(b, "reg/app")
	row := b[i : i+strings.Index(b[i:], "</tr>")]
	if !strings.Contains(row, "<strong>1</strong>") || !strings.Contains(row, "UTC") {
		t.Errorf("act-now or last scan missing in the reg/app row: %s", row)
	}
	// server-side sort by act now: reg/app (1) before reg/other (0) when descending
	s := do(e, "GET", "/containers?sort=actnow&dir=desc", viewer, nil).Body.String()
	if strings.Index(s, "reg/app") > strings.Index(s, "reg/other") {
		t.Error("actnow desc order wrong")
	}
	s = do(e, "GET", "/containers?sort=scanned&dir=desc", viewer, nil).Body.String()
	if strings.Index(s, "reg/w") < strings.Index(s, "reg/app") {
		t.Error("never-scanned image must come last when sorting by last scan descending")
	}
}

func TestContainerFlatList(t *testing.T) {
	t.Parallel()
	e, d1, _, _ := imagesFixture(t)
	b := do(e, "GET", "/containers?view=containers", viewer, nil).Body.String()
	for _, want := range []string{"4 container(s)", `href="/images/` + d1 + `"`, `<a href="/hosts/web1">web1</a>`, `<a href="/hosts/web2">web2</a>`, "<strong>app2</strong>",
		`data-serversort`, `class="sortlink" href="/containers?dir=asc&amp;sort=host&amp;view=containers"`, "Items per page", "not scanned (pending)", `aria-current="true">Containers</a>`} {
		if !strings.Contains(b, want) {
			t.Errorf("container list lacks %q", want)
		}
	}
	s := do(e, "GET", "/containers?view=containers&sort=host&dir=desc&q=app", viewer, nil).Body.String()
	if !strings.Contains(s, "2 container(s) matching") || strings.Index(s, "<strong>app2</strong>") > strings.Index(s, "<strong>app</strong>") {
		t.Errorf("host desc or search wrong:\n%s", s)
	}
	pg := do(e, "GET", "/containers?view=containers&per=25&sort=findings&dir=desc", viewer, nil).Body.String()
	if strings.Index(pg, "<strong>other</strong>") < strings.Index(pg, "<strong>app</strong>") {
		t.Error("findings desc: images with findings first")
	}
}

func TestImageDetailPage(t *testing.T) {
	t.Parallel()
	e, d1, d2, d3 := imagesFixture(t)
	b := do(e, "GET", "/images/"+d1, viewer, nil).Body.String()
	for _, want := range []string{d1, "reg/app:1", `href="/hosts/web1"`, `href="/hosts/web2"`, `href="/cves/CVE-2099-1"`, `href="/cves/CVE-2099-2"`, "2 container(s) on 2 host(s)",
		"2 open, 1 act now", "<strong>yes</strong>", "no fix", `data-serversort`, `class="sortlink" href="/images/` + d1 + `?dir=asc&amp;sort=cve"`, "Items per page", "shop", "UTC"} {
		if !strings.Contains(b, want) {
			t.Errorf("image page lacks %q", want)
		}
	}
	if strings.Index(b, "CVE-2099-1") > strings.Index(b, "CVE-2099-2") {
		t.Error("worst severity must come first")
	}
	r := do(e, "GET", "/images/"+d1+"?sort=cve&dir=desc", viewer, nil).Body.String()
	if strings.Index(r, "CVE-2099-2<") > strings.Index(r, "CVE-2099-1<") {
		t.Error("cve desc order wrong")
	}
	// scanned without findings is clean; not scanned is unknown, never an empty "0 open"
	if c := do(e, "GET", "/images/"+d2, viewer, nil).Body.String(); !strings.Contains(c, "No open findings in this scan") {
		t.Error("clean scan not shown")
	}
	u := do(e, "GET", "/images/"+d3, viewer, nil).Body.String()
	if !strings.Contains(u, "not scanned (pending)") || !strings.Contains(u, "unknown") || strings.Contains(u, "0 open") {
		t.Errorf("unscanned image must show unknown findings:\n%s", u)
	}
	for _, p := range []string{"/images/sha256:" + strings.Repeat("9", 64), "/images/nope", "/images/sha256:" + strings.Repeat("G", 64)} {
		if w := do(e, "GET", p, viewer, nil); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
}

// Language package findings of an image show on its detail page and in the image list with
// ecosystem, fixed version and location, apart from the OS findings. A Java DB limit shows as not covered.
func TestImageLangFindingsDisplay(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	d := "sha256:" + strings.Repeat("4", 64)
	if err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{{Name: "web1", ZabbixID: "1", ContainersKnown: true,
		Containers: []inventory.Container{{Name: "j", ImageRef: "reg/java:1", ImageDigest: d, State: "running", ScanRef: "reg/java@" + d}}}}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveImageScanLimits(context.Background(), d, "reg/java@"+d, "db", 0, []store.Finding{
		{Ecosystem: "maven", Pkg: "org.apache.logging.log4j:log4j-core", Installed: "2.14.1", VulnID: "CVE-2021-44228", Severity: "CRITICAL", FixedVersion: "2.15.0", Status: "fixed", Title: "t", Path: "app/lib/log4j.jar"},
	}, []string{store.LimitFindingsRejected}); err != nil {
		t.Fatal(err)
	}
	b := do(e, "GET", "/images/"+d, viewer, nil).Body.String()
	for _, want := range []string{"Language package findings", "maven", "org.apache.logging.log4j:log4j-core", "2.15.0", "app/lib/log4j.jar", "not fully covered", "failed validation"} {
		if !strings.Contains(b, want) {
			t.Errorf("image page lacks %q", want)
		}
	}
	if l := do(e, "GET", "/containers", viewer, nil).Body.String(); !strings.Contains(l, "incl. 1 language") {
		t.Errorf("image list lacks the language count")
	}
}

// A Harbor report names no package type: the image page does not claim zero language findings.
func TestImageHarborLanguageCountUnknown(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	d := "sha256:" + strings.Repeat("5", 64)
	if err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{{Name: "web1", ZabbixID: "1", ContainersKnown: true,
		Containers: []inventory.Container{{Name: "j", ImageRef: "reg/n:1", ImageDigest: d, State: "running", ScanRef: "reg/n@" + d}}}}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveImageScanSource(context.Background(), d, "reg/n@"+d, "db", store.SourceHarbor, 0, []store.Finding{
		{Pkg: "lodash", Installed: "1", VulnID: "CVE-2026-1", Severity: "HIGH", Status: "affected"}}, nil); err != nil {
		t.Fatal(err)
	}
	b := do(e, "GET", "/images/"+d, viewer, nil).Body.String()
	if !strings.Contains(b, "number of language findings is <strong>unknown</strong>") || strings.Contains(b, "No open language package findings") {
		t.Errorf("image page of a Harbor scan:\n%s", b)
	}
}
