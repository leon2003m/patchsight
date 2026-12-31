package web

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func modulesEnv(t *testing.T) *env {
	t.Helper()
	e := setup(t, false)
	res := func(items ...string) *inventory.Result[string] { return &inventory.Result[string]{Items: items} }
	lang := []inventory.LangPackage{
		{Ecosystem: "golang", Name: "github.com/AdguardTeam/AdGuardHome", Version: "v0.107.52", Path: "/opt/AdGuardHome/AdGuardHome", Count: 1, Main: true},
		{Ecosystem: "golang", Name: "github.com/patchmon/agent", Version: "v1.2.3", Path: "/usr/local/bin/patchmon-agent", Count: 1, Main: true},
		{Ecosystem: "golang", Name: "golang.org/x/net", Version: "v0.30.0", Path: "/opt/AdGuardHome/AdGuardHome", Count: 1},
	}
	snap := func(name, id string, l *inventory.LangScan) store.HostSnapshot {
		return store.HostSnapshot{Name: name, ZabbixID: id, PackagesAt: time.Now(), Origin: &inventory.Origins{Known: true},
			Files: res("/opt/AdGuardHome", "/opt/other"), Procs: res("/opt/AdGuardHome/AdGuardHome", "/usr/local/bin/patchmon-agent"), ContainersKnown: true, Lang: l}
	}
	if err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{
		snap("dns1", "1", &inventory.LangScan{GeneratedAt: time.Now(), Packages: lang}),
		snap("old1", "2", nil), // no current lang list: its modules are unknown
	}); err != nil {
		t.Fatal(err)
	}
	return e
}

// The Software modules page lists the detected programs with product, version, host, path, source and coverage. A program
// without a vulnerability feed is "not covered"; a host without a current lang list is named as unknown.
func TestModulesPage(t *testing.T) {
	e := modulesEnv(t)
	w := do(e, "GET", "/modules", viewer, nil)
	if w.Code != 200 {
		t.Fatalf("code %d", w.Code)
	}
	b := w.Body.String()
	for _, want := range []string{
		"Detected software modules", "AdGuard Home", "v0.107.52", "/opt/AdGuardHome/AdGuardHome", "Go program", "github.com/patchmon/agent", "/usr/local/bin/patchmon-agent",
		`<span class="warn">Not covered</span>`, "not fetched yet", "no vulnerability feed is known", "0 covered, 2 not covered",
		"1 of 2 host", "no current language inventory", `href="/hosts/dns1/software#modules"`, `aria-current="page" href="/modules">Software modules`,
		">Product</a></th>", ">Open CVEs</a></th>",
	} {
		if !strings.Contains(b, want) && !strings.Contains(strings.ReplaceAll(b, ` class="on" aria-current="page"`, ` aria-current="page"`), want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(b, "golang.org/x/net") {
		t.Error("a dependency is listed as module")
	}
	if w := do(e, "GET", "/modules", hdr("n@x", "nogroup"), nil); w.Code != 403 {
		t.Errorf("no role: %d", w.Code)
	}
}

// The module page shows what was read and why the module is not covered; a path that is no module is a 404.
func TestModulePage(t *testing.T) {
	e := modulesEnv(t)
	u := "/module?" + url.Values{"host": {"dns1"}, "path": {"/opt/AdGuardHome/AdGuardHome"}}.Encode()
	w := do(e, "GET", u, viewer, nil)
	if w.Code != 200 {
		t.Fatalf("code %d", w.Code)
	}
	b := w.Body.String()
	for _, want := range []string{"AdGuard Home v0.107.52", "pkg:golang/github.com/AdguardTeam/AdGuardHome@v0.107.52", "a:adguard:adguardhome",
		"Detected, not covered", "Go build information of the program at /opt/AdGuardHome/AdGuardHome", `href="/hosts/dns1/software#modules"`} {
		if !strings.Contains(b, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	for _, p := range []string{"/module?host=dns1&path=/nope", "/module?host=nohost&path=/opt/AdGuardHome/AdGuardHome", "/module"} {
		if w := do(e, "GET", p, viewer, nil); w.Code != 404 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
}

// The host Software tab has the modules section, and the paths that modules explain are not unknown software any more.
func TestHostSoftwareModules(t *testing.T) {
	e := modulesEnv(t)
	b := do(e, "GET", "/hosts/dns1/software", viewer, nil).Body.String()
	for _, want := range []string{`id="modules"`, "Software modules: programs detected outside the package manager (2)", "AdGuard Home", "/usr/local/bin/patchmon-agent", "detected, not covered"} {
		if !strings.Contains(b, want) {
			t.Errorf("host page lacks %q", want)
		}
	}
	if b := do(e, "GET", "/hosts/old1/software", viewer, nil).Body.String(); strings.Contains(b, `id="modules"`) {
		t.Error("a host with an unknown lang list shows modules")
	}
	// dns1 has a current lang list: the program of AdGuard Home and the patchmon agent are explained; the folder
	// /opt/AdGuardHome (it can hold other software) and /opt/other are not.
	// old1 has none, so its paths stay unknown software (nothing is explained from data that is not there).
	un := do(e, "GET", "/unmanaged", viewer, nil).Body.String()
	for _, link := range []string{"/hosts/dns1/software?origin=unmanaged&amp;q=%2Fopt%2FAdGuardHome%2FAdGuardHome", "/hosts/dns1/software?origin=unmanaged&amp;q=%2Fusr%2Flocal%2Fbin%2Fpatchmon-agent"} {
		if strings.Contains(un, link) {
			t.Errorf("dns1: a path that a module explains is still unknown software: %s", link)
		}
	}
	for _, link := range []string{"/hosts/dns1/software?origin=unmanaged&amp;q=%2Fopt%2FAdGuardHome\"", "/hosts/dns1/software?origin=unmanaged&amp;q=%2Fopt%2Fother", "/hosts/old1/software?origin=unmanaged&amp;q=%2Fopt%2FAdGuardHome\""} {
		if !strings.Contains(un, link) {
			t.Errorf("missing unknown software %s", link)
		}
	}
}

// Gem programs, programs with a version file and Perl distributions: the modules page lists the first two with their source
// and honest coverage; a Perl distribution is no module and the host Software tab never shows it as scanned.
func TestModulesPageGemProbeCPAN(t *testing.T) {
	e := setup(t, false)
	lang := []inventory.LangPackage{
		{Ecosystem: "probe", Name: "glpi-agent", Version: "1.7.2", Path: "/opt/glpi_agent", Count: 1, Main: true},
		{Ecosystem: "probe", Name: "webdavcgi", Version: "2.1.4", Path: "/var/www/webdavcgi", Count: 1, Main: true},
		{Ecosystem: "gem", Name: "wayback_machine_downloader", Version: "2.3.1", Path: "/usr/local/bin/wayback_machine_downloader", Count: 1, Main: true},
		{Ecosystem: "gem", Name: "wayback_machine_downloader", Version: "2.3.1", Path: "/usr/local/lib/ruby/gems/3.2.0/specifications/wayback_machine_downloader-2.3.1.gemspec", Count: 1},
		{Ecosystem: "cpan", Name: "libwww-perl", Version: "6.72", Path: "/usr/local/share/perl/5.36.0/MYMETA.json", Count: 1},
	}
	if err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{{Name: "web1", ZabbixID: "1", PackagesAt: time.Now(),
		Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{}, ContainersKnown: true,
		Lang: &inventory.LangScan{GeneratedAt: time.Now(), Packages: lang}}}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveScan(context.Background(), "web1", "h", "db", nil); err != nil { // a gem is covered by the scan
		t.Fatal(err)
	}
	b := do(e, "GET", "/modules", viewer, nil).Body.String()
	for _, want := range []string{"GLPI Agent", "WebDAV CGI", "wayback_machine_downloader", "program with a version file", "Ruby gem program",
		"/opt/glpi_agent", "no product for this program", "not fetched yet", "matched to the Ruby advisories", "1 covered, 2 not covered"} {
		if !strings.Contains(b, want) {
			t.Errorf("modules page lacks %q", want)
		}
	}
	if strings.Contains(b, "libwww-perl") {
		t.Error("a Perl distribution is listed as a module")
	}
	u := "/module?" + url.Values{"host": {"web1"}, "path": {"/usr/local/bin/wayback_machine_downloader"}}.Encode()
	d := do(e, "GET", u, viewer, nil).Body.String()
	for _, want := range []string{"pkg:gem/wayback_machine_downloader@2.3.1", "RubyGems wrapper script /usr/local/bin/wayback_machine_downloader"} {
		if !strings.Contains(d, want) {
			t.Errorf("module page lacks %q", want)
		}
	}
}

// A module is named by host and path: without a host there is no page, not the page of some host's module.
func TestModulePageNeedsHost(t *testing.T) {
	e := setup(t, false)
	if err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{{Name: "web1", ZabbixID: "1", Origin: &inventory.Origins{Known: true},
		Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{}, ContainersKnown: true,
		Lang: &inventory.LangScan{GeneratedAt: time.Now(), Packages: []inventory.LangPackage{
			{Ecosystem: "probe", Name: "glpi-agent", Version: "1.7.2", Path: "/opt/glpi_agent", Count: 1, Main: true}}}}}); err != nil {
		t.Fatal(err)
	}
	if d := do(e, "GET", "/module?host=web1&path=%2Fopt%2Fglpi_agent", viewer, nil); d.Code != 200 {
		t.Fatalf("with host: %d", d.Code)
	}
	for _, u := range []string{"/module?path=%2Fopt%2Fglpi_agent", "/module?host=&path=%2Fopt%2Fglpi_agent"} {
		if d := do(e, "GET", u, viewer, nil); d.Code != 404 {
			t.Errorf("%s: %d, want 404", u, d.Code)
		}
	}
}

// A git checkout module is in the module list with its identity and version, and its path is not unknown software.
func TestModulesPageGitCheckout(t *testing.T) {
	e := setup(t, false)
	if err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{{Name: "mail1", ZabbixID: "1", Origin: &inventory.Origins{Known: true},
		Files: &inventory.Result[string]{Items: []string{"/opt/mailcow-dockerized"}}, Procs: &inventory.Result[string]{}, ContainersKnown: true, Lang: &inventory.LangScan{}}}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.RecordGitCheckouts(context.Background(), "mail1", []inventory.GitCheckout{{Path: "/opt/mailcow-dockerized",
		Remote: "https://github.com/mailcow/mailcow-dockerized.git", Head: "0123456789abcdef0123456789abcdef01234567", Describe: "2026-11b", CommitDate: "2026-11-20"}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	b := do(e, "GET", "/modules", viewer, nil).Body.String()
	for _, want := range []string{"mailcow/mailcow-dockerized", "2026-11b", "Git checkout", "/opt/mailcow-dockerized", "Not covered"} {
		if !strings.Contains(b, want) {
			t.Errorf("modules page lacks %q", want)
		}
	}
	if u := do(e, "GET", "/unmanaged", viewer, nil).Body.String(); strings.Contains(u, "/opt/mailcow-dockerized") {
		t.Error("the checkout path is still unknown software")
	}
	d := do(e, "GET", "/module?host=mail1&path=%2Fopt%2Fmailcow-dockerized", viewer, nil)
	if d.Code != 200 || !strings.Contains(d.Body.String(), "pkg:github/mailcow/mailcow-dockerized@2026-11b") {
		t.Errorf("module detail: %d", d.Code)
	}
}
