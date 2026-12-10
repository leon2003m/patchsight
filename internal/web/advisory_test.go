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

const hostile = `<script>alert(1)</script>"><img src=x onerror=alert(2)>`

func TestAdvisorySectionEscapesUntrustedText(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	ctx := context.Background()
	e.st.SetAdvisoryPolicy(store.AdvisoryPolicy{Enabled: true, Interval: time.Hour, Apps: map[string]string{"glpi/glpi": "o/r"}})
	snap := []store.HostSnapshot{{Name: "web1", ZabbixID: "1", Origin: &inventory.Origins{Known: true},
		Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{}, ContainersKnown: true,
		Lang: &inventory.LangScan{GeneratedAt: time.Now(), Packages: []inventory.LangPackage{
			{Ecosystem: "composer", Name: "glpi/glpi", Version: "10.0.11", Path: "/var/www/glpi/vendor/composer/installed.php", Count: 1}}}}}
	if err := e.st.ReplaceSnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveAdvisories(ctx, "o/r", nil); err != nil {
		t.Fatal(err)
	}
	f := store.Finding{Host: "web1", Pkg: "glpi/glpi", Installed: "10.0.11", Path: "/var/www/glpi/vendor/composer/installed.php",
		VulnID: "CVE-2026-1" + hostile, Severity: "HIGH", FixedVersion: "10.0.28" + hostile, Status: "affected", Title: hostile,
		URL: "https://github.com/o/r/security/advisories/GHSA-aaaa-bbbb-cccc"}
	bad := f
	bad.VulnID, bad.Title, bad.URL = "GHSA-2222-3333-4444", "javascript link", "javascript:alert(3)"
	evil := bad
	evil.VulnID, evil.URL = "GHSA-5555-6666-7777", "https://evil.example/x"
	good := f
	good.VulnID, good.Title, good.FixedVersion = "GHSA-aaaa-bbbb-cccc", "plain title", ""
	rev := store.ReviewItem{Host: "web1", App: "glpi/glpi", Version: "10.0.11", GHSA: "GHSA-8888-9999-cccc", Reason: "range" + hostile,
		Title: hostile, URL: "https://evil.example/y"}
	if err := e.st.SaveAdvisoryMatches(ctx, []store.Finding{f, good, bad, evil}, []store.ReviewItem{rev}); err != nil {
		t.Fatal(err)
	}
	e.srv.vulnDB = func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: time.Now()} }
	e.h = e.srv.Handler()
	for _, path := range []string{"/hosts/web1/vulns?status=all", "/hosts/web1/software?origin=php", "/vulns?view=findings"} {
		body := do(e, "GET", path, viewer, nil).Body.String()
		for _, bad := range []string{"<script>alert(1)", "<img src=x", "javascript:alert(3)", `href="https://evil.example`} {
			if strings.Contains(body, bad) {
				t.Errorf("%s: unescaped or linked: %q", path, bad)
			}
		}
		if !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
			t.Errorf("%s: hostile text not shown escaped", path)
		}
	}
	// the advisory id is served by the CVE page; only the github.com advisory URL is linked
	for id, c := range map[string]struct {
		code int
		link bool
	}{"GHSA-aaaa-bbbb-cccc": {200, true}, "GHSA-2222-3333-4444": {-1, false}, "GHSA-5555-6666-7777": {-1, false}} {
		w := do(e, "GET", "/cves/"+id, viewer, nil)
		if c.code > 0 && w.Code != c.code {
			t.Errorf("/cves/%s: status %d, want %d", id, w.Code, c.code)
		}
		b := w.Body.String()
		if has := strings.Contains(b, `href="https://github.com/o/r/security/advisories/GHSA-aaaa-bbbb-cccc"`); has != c.link {
			t.Errorf("/cves/%s: github advisory link present=%v, want %v", id, has, c.link)
		}
		if strings.Contains(b, "evil.example") || strings.Contains(b, "javascript:") {
			t.Errorf("/cves/%s links an unsafe URL", id)
		}
	}
	body := do(e, "GET", "/hosts/web1/software?origin=php", viewer, nil).Body.String()
	for _, want := range []string{"Not scanned", "needs review", "GHSA-8888-9999-cccc"} {
		if !strings.Contains(body, want) {
			t.Errorf("software page lacks %q", want)
		}
	}
	if vb := do(e, "GET", "/hosts/web1/vulns?source=php", viewer, nil).Body.String(); !strings.Contains(vb, "manual fix needed") || !strings.Contains(vb, "PHP application") {
		t.Error("vulns tab lacks the application finding with its source")
	}
}

func TestAdvisoryCoveredAndReasonsOnHostPage(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	ctx := context.Background()
	snap := []store.HostSnapshot{{Name: "web1", ZabbixID: "1", Origin: &inventory.Origins{Known: true},
		Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{}, ContainersKnown: true,
		Lang: &inventory.LangScan{GeneratedAt: time.Now(), Packages: []inventory.LangPackage{
			{Ecosystem: "composer", Name: "glpi/glpi", Version: "10.0.11", Path: "/var/www/glpi/vendor/composer/installed.php", Count: 1}}}}}
	if err := e.st.ReplaceSnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	page := func() string { return do(e, "GET", "/hosts/web1/software?origin=php", viewer, nil).Body.String() }
	// feature off
	if b := page(); !strings.Contains(b, "Not scanned</span>: not configured") {
		t.Errorf("off:\n%s", b)
	}
	e.st.SetAdvisoryPolicy(store.AdvisoryPolicy{Enabled: true, Interval: time.Hour, Apps: map[string]string{"glpi/glpi": "o/r"}})
	if b := page(); !strings.Contains(b, "advisories not fetched yet") {
		t.Errorf("not fetched:\n%s", b)
	}
	if err := e.st.SaveAdvisories(ctx, "o/r", nil); err != nil {
		t.Fatal(err)
	}
	b := page()
	if !strings.Contains(b, "Covered, no findings<br><small>Only as good as") || !strings.Contains(b, "a project without any shows") {
		t.Errorf("covered:\n%s", b)
	}
}
