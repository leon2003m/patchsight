package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// layoutProbe is appended to every page: it reports table widths and badges that
// wrap, as JSON in <pre id="LAYOUT">.
const layoutProbe = `<script>addEventListener('load',function(){var o={tables:[],wrapped:[],cut:[],doc:document.documentElement.scrollWidth>innerWidth+1};
document.querySelectorAll('table').forEach(function(t){var p=t.parentElement;if(t.scrollWidth>p.clientWidth+2)o.tables.push({w:t.scrollWidth,cw:p.clientWidth,first:(t.querySelector('th')||{}).textContent})});
document.querySelectorAll('table.st tr:first-child').forEach(function(r){if(r.scrollWidth>r.clientWidth+1)o.cut.push(r.textContent.trim().slice(0,40))});
document.querySelectorAll('td.wr > span[class^="state-"]').forEach(function(e){if(e.getBoundingClientRect().height>2*parseFloat(getComputedStyle(e).fontSize))o.wrapped.push(e.textContent+' h='+e.getBoundingClientRect().height)});
var p=document.createElement('pre');p.id='LAYOUT';p.textContent=JSON.stringify(o);document.body.appendChild(p)})</script></body>`

type layout struct {
	Tables []struct {
		W, CW int
		First string
	}
	Wrapped []string
	Cut     []string
	Doc     bool
}

func layoutAt(t *testing.T, browser, base, path string, width int) layout {
	t.Helper()
	out := dumpDOM(t, browser, base+path, fmt.Sprintf("--window-size=%d,900", width), "--virtual-time-budget=4000")
	m := regexp.MustCompile(`(?s)<pre id="LAYOUT">(.*?)</pre>`).FindSubmatch(out)
	if m == nil {
		t.Fatalf("%s: no probe output", path)
	}
	var l layout
	if err := json.Unmarshal([]byte(strings.NewReplacer("&quot;", `"`, "&amp;", "&").Replace(string(m[1]))), &l); err != nil {
		t.Fatalf("%s: %v: %s", path, err, m[1])
	}
	return l
}

// Real fleets break three layouts the small fixtures never hit: the host list grew past
// the card because of the long machine type text, and "open" broke into "ope" and "n" in
// the status column next to wide version and source columns.
func TestLayoutOfRealFleetShapes(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("short, or under the race detector")
	}
	browser := headlessBrowser(t)
	e := setup(t, false)
	ctx := context.Background()
	long := "harbor.example.internal/dockerhub/clusterzx/some-long-image-name/with/a/deep/path/and-a-long-name:2.3.21.1-4-rc1"
	d := "sha256:" + strings.Repeat("b", 64)
	var snaps []store.HostSnapshot
	for i := 0; i < 6; i++ {
		s := store.HostSnapshot{Name: fmt.Sprintf("host-%03d-with-a-long-name", i), ZabbixID: fmt.Sprint(100 + i), VirtContainer: "lxc", VirtMachine: "none",
			OS:       inventory.OS{ID: "debian", Version: "12", Pretty: "Debian GNU/Linux 12 (bookworm)"},
			Stale:    []string{"patchsight.apt.upgradable", "patchsight.docker.containers", "patchsight.lang"},
			Packages: []inventory.Package{{Name: "libx", Version: "1.0", Arch: "amd64", SourceName: "libx", SourceVersion: "1.0"}, {Name: "liby", Version: "1.0", Arch: "amd64", SourceName: "liby", SourceVersion: "1.0"}}}
		if i < 3 {
			s.Origin = &inventory.Origins{Known: true, Packages: []inventory.OutOfDistro{{Name: "a-very-long-third-party-package-name-for-the-layout-check", Version: "2:8.0.0-1+vendor1~bpo12+1.long-build-suffix-0123456789", Origin: "A-Long-Vendor-Origin-Name"}}}
		}
		if i == 0 {
			s.ContainersKnown = true
			s.Containers = []inventory.Container{{Name: "examplestackdockerized-service-example-1", ImageRef: long, ImageDigest: d, State: "running", ScanRef: long + "@" + d}}
		}
		snaps = append(snaps, s)
	}
	if err := e.st.ReplaceSnapshot(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	for _, s := range snaps {
		fs := []store.Finding{
			{Pkg: "libx", Installed: "2:8.0.0-1+debian12u1~bpo12+1.long-build-suffix-0123456789-abcdef-0123456789", VulnID: "CVE-2026-0001", Severity: "CRITICAL", FixedVersion: "2:8.0.0-1+debian12u2", Status: "fixed", Title: "t"},
			{Pkg: "liby", Installed: "2:8.0.0-1+debian12u1~bpo12+1.long-build-suffix-0123456789-abcdef-0123456789", VulnID: "CVE-2026-0002", Severity: "CRITICAL", Status: "affected", Title: "t"},
			{Pkg: "liby", Installed: "2:8.0.0-1+debian12u1~bpo12+1.long-build-suffix-0123456789-abcdef-0123456789", VulnID: "CVE-2026-0003", Severity: "HIGH", Status: "affected", Title: "t"},
		}
		if err := e.st.SaveScan(ctx, s.Name, "h", "db", fs); err != nil {
			t.Fatal(err)
		}
	}
	// a kernel CVE on 14 binary packages of one source (the bulk assess page lists them in one cell)
	var kfs []store.Finding
	for _, n := range []string{"linux-headers-6.8.0-149", "linux-headers-6.8.0-149-generic", "linux-headers-6.8.0-151", "linux-headers-6.8.0-151-generic", "linux-libc-dev",
		"linux-modules-6.8.0-149-generic", "linux-modules-6.8.0-151-generic", "linux-modules-extra-6.8.0-149-generic", "linux-modules-extra-6.8.0-151-generic",
		"linux-tools-6.8.0-149", "linux-tools-6.8.0-149-generic", "linux-tools-6.8.0-151", "linux-tools-6.8.0-151-generic", "linux-tools-common"} {
		kfs = append(kfs, store.Finding{Pkg: n, Installed: "6.8.0-149.149", VulnID: "CVE-2026-0005", Severity: "CRITICAL", Status: "affected", Title: "k", SourceName: "linux", SourceVersion: "6.8.0-149.149"})
	}
	if err := e.st.SaveScan(ctx, snaps[1].Name, "h", "db", kfs); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveImageScan(ctx, d, long+"@"+d, "db", 0, []store.Finding{{Pkg: "musl", Installed: "1.2.4_git20230717-r4", VulnID: "CVE-2026-0004", Severity: "HIGH", Status: "affected", Title: "c"}}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, v := range admin {
			r.Header[k] = v
		}
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, r)
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.Header().Del("Content-Length")
		w.Header().Del("Content-Security-Policy") // the probe is an inline script
		w.WriteHeader(rec.Code)
		_, _ = w.Write([]byte(strings.Replace(rec.Body.String(), "</body>", layoutProbe, 1)))
	}))
	defer srv.Close()

	if err := e.st.SyncProposals(ctx, snaps[0].Name, ""); err != nil {
		t.Fatal(err)
	}
	ps, _ := e.st.ListProposals(ctx, 5)
	paths := []string{"/", "/hosts", "/vulns", "/vulns?view=findings", "/packages", "/package?kind=dpkg&name=libx", "/containers", "/containers?view=containers", "/images/" + d, "/sources", "/sources/A-Long-Vendor-Origin-Name", "/sources/A-Long-Vendor-Origin-Name?tab=packages", "/proposals", "/vulns/assess?cve=CVE-2026-0005", "/cves/CVE-2026-0005", "/cves/CVE-2026-0004", "/approvals"}
	for _, h := range snaps[:2] {
		for _, sub := range []string{"", "/vulns", "/software", "/containers", "/facts", "/history"} {
			paths = append(paths, "/hosts/"+h.Name+sub)
		}
	}
	for _, p := range ps {
		paths = append(paths, store.ProposalPath(p.ID))
	}
	for _, width := range []int{1440, 1280, 1024, 412} {
		for _, p := range paths {
			l := layoutAt(t, browser, srv.URL, p, width)
			if len(l.Tables) != 0 || l.Doc {
				t.Errorf("%s at %d px: wider than its card: tables %+v, page %v", p, width, l.Tables, l.Doc)
			}
			if len(l.Cut) != 0 {
				t.Errorf("%s at %d px: the sort bar is cut off: %v", p, width, l.Cut)
			}
			if len(l.Wrapped) != 0 {
				t.Errorf("%s at %d px: badges wrap inside the word: %v", p, width, l.Wrapped)
			}
		}
	}
}
