package web

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
	"patchsight/internal/vuln"
)

func TestLangSection(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	ctx := context.Background()
	// Nothing delivered: unknown, never "none found".
	body := do(e, "GET", "/hosts/web1/software", viewer, nil).Body.String()
	if !strings.Contains(body, "Python, npm, composer, Cargo, Go and Maven packages") || !strings.Contains(body, "Not delivered by the host") {
		t.Errorf("unknown lang state not shown:\n%s", body)
	}
	if strings.Contains(body, "None found") {
		t.Error("unknown lang state shown as none found")
	}

	snap := []store.HostSnapshot{{Name: "web1", ZabbixID: "1", Lang: &inventory.LangScan{
		GeneratedAt: time.Now().Add(-5 * time.Hour),
		Packages: []inventory.LangPackage{{Ecosystem: "pypi", Name: "requests", Version: "2.25.1",
			Path: "/home/u/<b>venv/lib/python3.11/site-packages/requests-2.25.1.dist-info/METADATA", Count: 1}}}}}
	if err := e.st.ReplaceSnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveScan(ctx, "web1", "h", "db", []store.Finding{{Ecosystem: "pypi", Pkg: "requests", Installed: "2.25.1",
		Path: "/home/u/<b>venv", VulnID: "CVE-2023-32681", Severity: "MEDIUM", FixedVersion: "2.31.0", Status: "fixed"}}); err != nil {
		t.Fatal(err)
	}
	body = do(e, "GET", "/hosts/web1/software", viewer, nil).Body.String()
	for _, want := range []string{"Language inventory: ok", "5 h ago", "pip", "requests", "2.25.1", "2.31.0", "<b>1</b> open", "/home/u/&lt;b&gt;venv"} {
		if !strings.Contains(body, want) {
			t.Errorf("software page lacks %q", want)
		}
	}
	vb := do(e, "GET", "/hosts/web1/vulns", viewer, nil).Body.String()
	for _, want := range []string{"requests", "(pypi)", "2.31.0", "manual fix needed", "CVE-2023-32681", "Language package"} {
		if !strings.Contains(vb, want) {
			t.Errorf("findings tab lacks %q", want)
		}
	}
	if strings.Contains(body, "<b>venv") {
		t.Error("path not escaped")
	}
	e.srv.vulnDB = func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: time.Now()} }
	e.h = e.srv.Handler()
	vulns := do(e, "GET", "/vulns?view=findings", viewer, nil).Body.String()
	if !strings.Contains(vulns, "pypi") || !strings.Contains(vulns, "manual fix needed") {
		t.Errorf("vulns page lacks ecosystem / manual fix hint:\n%s", vulns)
	}
}

func TestComposerApps(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	ctx := context.Background()
	snap := []store.HostSnapshot{{Name: "web1", ZabbixID: "1", Lang: &inventory.LangScan{
		GeneratedAt: time.Now().Add(-time.Hour),
		Packages: []inventory.LangPackage{
			{Ecosystem: "composer", Name: "acme/intranet", Version: "unknown", Path: "/var/www/in<b>tranet/vendor/composer/installed.php", Count: 1},
			{Ecosystem: "composer", Name: "glpi/glpi", Version: "10.0.10", Path: "/var/www/glpi/vendor/composer/installed.php", Count: 1},
			{Ecosystem: "composer", Name: "twig/twig", Version: "3.7.0", Path: "/var/www/glpi/vendor/composer/installed.json", Count: 1}}}}}
	if err := e.st.ReplaceSnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveScan(ctx, "web1", "h", "db", []store.Finding{{Ecosystem: "composer", Pkg: "twig/twig", Installed: "3.7.0",
		Path: "/var/www/glpi/vendor/composer/installed.json", VulnID: "CVE-2024-45411", Severity: "HIGH", FixedVersion: "3.14.0", Status: "fixed"}}); err != nil {
		t.Fatal(err)
	}
	body := do(e, "GET", "/hosts/web1/software", viewer, nil).Body.String()
	for _, want := range []string{"no confirmed advisory source", "glpi/glpi", "10.0.10", "acme/intranet", "no CVEs can be matched", "/var/www/in&lt;b&gt;tranet/",
		"composer", "twig/twig", "PHP application", "not scanned"} {
		if !strings.Contains(body, want) {
			t.Errorf("software page lacks %q", want)
		}
	}
	if vb := do(e, "GET", "/hosts/web1/vulns", viewer, nil).Body.String(); !strings.Contains(vb, "CVE-2024-45411") || !strings.Contains(vb, "manual fix needed") {
		t.Error("findings tab lacks the composer finding")
	}
	if strings.Contains(body, "in<b>tranet") {
		t.Error("untrusted path not escaped")
	}
	e.srv.vulnDB = func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: time.Now()} }
	e.h = e.srv.Handler()
	vulns := do(e, "GET", "/vulns?view=findings", viewer, nil).Body.String()
	if !strings.Contains(vulns, "composer") || !strings.Contains(vulns, "twig/twig") {
		t.Errorf("/vulns lacks the composer finding:\n%s", vulns)
	}
}

func TestHostHeaderLangInventoryAge(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		lang *inventory.LangScan
		want string
		old  bool
	}{
		{"fresh", &inventory.LangScan{GeneratedAt: time.Now().Add(-5 * time.Hour)}, "5 h ago", false},
		{"old", &inventory.LangScan{GeneratedAt: time.Now().Add(-40 * time.Hour)}, "40 h ago", true},
		{"missing", nil, "no current list", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := setup(t, false)
			if err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{{Name: "web1", ZabbixID: "1", Lang: c.lang}}); err != nil {
				t.Fatal(err)
			}
			body := do(e, "GET", "/hosts/web1", viewer, nil).Body.String()
			_, item, found := strings.Cut(body, ">Language inventory</span>")
			item, _, _ = strings.Cut(item, "</li>")
			if !found || !strings.Contains(item, c.want) || strings.Contains(item, "(old)") != c.old {
				t.Errorf("header item = %q, want %q, old %v", item, c.want, c.old)
			}
		})
	}
}
