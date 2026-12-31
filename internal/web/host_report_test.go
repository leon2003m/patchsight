package web

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// pkgHistEnv has two hosts with libssl3; the second snapshot updates it on web-a only,
// so the change log knows one update.
func pkgHistEnv(t *testing.T) *env {
	t.Helper()
	e := setup(t, false)
	e.st.SetHistory(store.HistoryOptions{Enabled: true})
	snap := func(v string) []store.HostSnapshot {
		return []store.HostSnapshot{
			{Name: "web-a", ZabbixID: "11", PackagesAt: time.Now(), TenantID: "a", Packages: []inventory.Package{pk("libssl3", v, "openssl"), pk("=evil", "1", "=evil")}},
			{Name: "web-b", ZabbixID: "12", PackagesAt: time.Now(), TenantID: "b", Packages: []inventory.Package{pk("libssl3", "3.0.1", "openssl")}},
		}
	}
	if err := e.st.ReplaceSnapshot(context.Background(), snap("3.0.1")); err != nil {
		t.Fatal(err)
	}
	if err := e.st.ReplaceSnapshot(context.Background(), snap("3.0.2")); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestPackageDetailListsHostsWithLastUpdated(t *testing.T) {
	t.Parallel()
	e := pkgHistEnv(t)
	w := do(e, "GET", "/package?kind=dpkg&name=libssl3", viewer, nil)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	b := w.Body.String()
	day := time.Now().UTC().Format("2006-01-02")
	for _, want := range []string{`href="/hosts/web-a"`, `href="/hosts/web-b"`, "3.0.2", "3.0.1", "2 host(s)", day,
		"sort=host", "sort=version", "sort=updated", "data-serversort", "Last updated"} {
		if !strings.Contains(b, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	// sorted by host, descending: web-b before web-a
	d := do(e, "GET", "/package?kind=dpkg&name=libssl3&sort=host&dir=desc", viewer, nil).Body.String()
	if i, j := strings.Index(d, `href="/hosts/web-b"`), strings.Index(d, `href="/hosts/web-a"`); i < 0 || j < 0 || i > j {
		t.Error("sort=host&dir=desc order wrong")
	}
	// paged server-side
	p := do(e, "GET", "/package?kind=dpkg&name=libssl3&sort=host&per=10", viewer, nil)
	if p.Code != 200 {
		t.Errorf("per: %d", p.Code)
	}
	// the overview links to the detail page
	if o := do(e, "GET", "/packages", viewer, nil).Body.String(); !strings.Contains(o, `href="/package?name=libssl3&amp;kind=dpkg"`) {
		t.Errorf("no link to the detail page:\n%s", o)
	}
	// a tenant sees its own host only
	e.srv.tenants = []TenantAccess{{ID: "a", ViewerGroup: "pw-a-viewer"}, {ID: "b", ViewerGroup: "pw-b-viewer"}}
	e.h = e.srv.Handler()
	a := do(e, "GET", "/package?kind=dpkg&name=libssl3", hdr("a@x", "pw-a-viewer"), nil).Body.String()
	if !strings.Contains(a, "web-a") || strings.Contains(a, "web-b") {
		t.Errorf("tenant scope:\n%s", a)
	}
	if c := do(e, "GET", "/package?name=%3Cx%3E", viewer, nil); c.Code != 400 {
		t.Errorf("bad name: %d", c.Code)
	}
	if c := do(e, "GET", "/package?name=libssl3", hdr("n@x", "nogroup"), nil); c.Code != 403 {
		t.Errorf("no group: %d", c.Code)
	}
}

func TestHostSoftwareLastUpdatedColumn(t *testing.T) {
	t.Parallel()
	e := pkgHistEnv(t)
	b := do(e, "GET", "/hosts/web-a/software", viewer, nil).Body.String()
	if !strings.Contains(b, "Last updated") || !strings.Contains(b, "sort=changed") {
		t.Error("no sortable Last updated column")
	}
	if !strings.Contains(b, time.Now().UTC().Format("2006-01-02")) {
		t.Errorf("no update day on the page:\n%s", b)
	}
	if w := do(e, "GET", "/hosts/web-a/software?sort=changed&dir=desc", viewer, nil); w.Code != 200 {
		t.Errorf("sort=changed: %d", w.Code)
	}
}

func TestHostReportDownload(t *testing.T) {
	t.Parallel()
	e := pkgHistEnv(t)
	w := do(e, "GET", "/hosts/web-a/report", viewer, nil)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if cd := w.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment;") || !strings.Contains(cd, "patchsight-web-a-report.json") {
		t.Errorf("Content-Disposition %q", cd)
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type %q", ct)
	}
	var rep hostReport
	if err := json.Unmarshal(w.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Host.Name != "web-a" || len(rep.Packages) != 2 {
		t.Errorf("host %q, %d packages", rep.Host.Name, len(rep.Packages))
	}
	var upd bool
	for _, p := range rep.Packages {
		upd = upd || (p.Name == "libssl3" && p.LastUpdated != "")
		if p.Coverage == "" {
			t.Errorf("package %q has no coverage state", p.Name)
		}
	}
	if !upd {
		t.Error("libssl3 has no last_updated")
	}
	if len(rep.PackageChanges) != 1 || rep.PackageChanges[0].NewVersion != "3.0.2" {
		t.Errorf("package changes: %+v", rep.PackageChanges)
	}
	for _, key := range []string{`"summary"`, `"findings"`, `"assessments"`, `"facts"`, `"package_changes"`, `"limits"`, `"act_now"`} {
		if !strings.Contains(w.Body.String(), key) {
			t.Errorf("JSON lacks %s", key)
		}
	}
	if strings.Contains(w.Body.String(), `"11"`) {
		t.Error("the Zabbix id is in the report")
	}
	// csv: findings table with a header; a formula cell is quoted
	c := do(e, "GET", "/hosts/web-a/report?format=csv", viewer, nil)
	if c.Code != 200 || !strings.HasPrefix(c.Header().Get("Content-Type"), "text/csv") || !strings.Contains(c.Header().Get("Content-Disposition"), "attachment") {
		t.Errorf("csv: %d %v", c.Code, c.Header())
	}
	rows, err := csv.NewReader(strings.NewReader(c.Body.String())).ReadAll()
	if err != nil || len(rows) < 1 || rows[0][1] != "cve" || rows[0][4] != "act_now" {
		t.Errorf("csv header: %v %v", rows, err)
	}
	if got := csvCell("=HYPERLINK(1)"); got != "'=HYPERLINK(1)" {
		t.Errorf("csvCell %q", got)
	}
	if bad := do(e, "GET", "/hosts/web-a/report?format=xml", viewer, nil); bad.Code != 400 {
		t.Errorf("bad format: %d", bad.Code)
	}
	// GET only
	if p := do(e, "POST", "/hosts/web-a/report", admin, nil); p.Code == 200 {
		t.Errorf("POST allowed: %d", p.Code)
	}
}

func TestHostReportFindingsActNow(t *testing.T) {
	t.Parallel()
	e := pkgHistEnv(t)
	fs := []store.Finding{
		{Pkg: "libssl3", Installed: "3.0.2", VulnID: "CVE-2026-1001", Severity: "CRITICAL", FixedVersion: "3.0.3", Status: "fixed", Title: "fixable"},
		{Pkg: "libssl3", Installed: "3.0.2", VulnID: "CVE-2026-1002", Severity: "LOW", Status: "affected", Title: "no fix"},
	}
	if err := e.st.SaveScan(context.Background(), "web-a", "h", "db", fs); err != nil {
		t.Fatal(err)
	}
	var rep hostReport
	if err := json.Unmarshal(do(e, "GET", "/hosts/web-a/report", viewer, nil).Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	act := map[string]bool{}
	for _, f := range rep.Findings {
		act[f.CVE] = f.ActNow
		if f.Tier == "" || f.Source == "" {
			t.Errorf("finding without tier or source: %+v", f)
		}
	}
	if len(rep.Findings) != 2 || !act["CVE-2026-1001"] || act["CVE-2026-1002"] || rep.Summary.ActNow != 1 {
		t.Errorf("findings %+v summary %+v", rep.Findings, rep.Summary)
	}
	c := do(e, "GET", "/hosts/web-a/report?format=csv", viewer, nil).Body.String()
	if !strings.Contains(c, "CVE-2026-1001,CRITICAL,") || !strings.Contains(c, ",yes,") {
		t.Errorf("csv:\n%s", c)
	}
}

func TestHostReportScopeAndRole(t *testing.T) {
	t.Parallel()
	e := pkgHistEnv(t)
	e.srv.tenants = []TenantAccess{{ID: "a", ViewerGroup: "pw-a-viewer"}, {ID: "b", ViewerGroup: "pw-b-viewer"}}
	e.h = e.srv.Handler()
	a := hdr("a@x", "pw-a-viewer")
	if w := do(e, "GET", "/hosts/web-b/report", a, nil); w.Code != 404 || strings.Contains(w.Body.String(), "libssl3") {
		t.Errorf("other tenant's host: %d", w.Code)
	}
	if w := do(e, "GET", "/hosts/web-a/report", a, nil); w.Code != 200 {
		t.Errorf("own host: %d", w.Code)
	}
	if w := do(e, "GET", "/hosts/web-a/report", hdr("n@x", "nogroup"), nil); w.Code != 403 {
		t.Errorf("no group: %d", w.Code)
	}
	if w := do(e, "GET", "/hosts/web-a/report", nil, nil); w.Code != 401 {
		t.Errorf("no identity: %d", w.Code)
	}
	// the host pages offer the download
	if b := do(e, "GET", "/hosts/web-a", a, nil).Body.String(); !strings.Contains(b, "/hosts/web-a/report?format=json") || !strings.Contains(b, "/hosts/web-a/report?format=csv") {
		t.Error("no download links on the host page")
	}
}

func TestHostReportProgramFindings(t *testing.T) {
	t.Parallel()
	e, ctx := setup(t, false), context.Background()
	const pkg = "github.com/AdguardTeam/AdGuardHome"
	snap := store.HostSnapshot{Name: "web-a", ZabbixID: "11", TenantID: "a", PackagesAt: time.Now(),
		Lang: &inventory.LangScan{GeneratedAt: time.Now(), Packages: []inventory.LangPackage{
			{Ecosystem: "golang", Name: pkg, Version: "v0.107.52", Path: "/opt/AdGuardHome/AdGuardHome", Count: 1, Main: true},
		}}}
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{snap}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SyncModuleAssets(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveScan(ctx, "web-a", "h", "db", nil); err != nil {
		t.Fatal(err)
	}
	id := store.ModuleAssetID("a", "adguard", "adguardhome", "0.107.52")
	const cve = "CVE-2099-1111"
	if err := e.st.ReplaceAssetFindings(ctx, id, []store.AssetFinding{
		{VulnID: cve, Source: "nvd", State: store.AssetAffected, Severity: "CRITICAL"},
		{VulnID: cve, Source: "kev", State: store.AssetAssess, Severity: "HIGH"},
		{VulnID: "CVE-2099-2222", Source: "nvd", State: store.AssetAssess, Severity: "HIGH"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.AssetReviewScoped(ctx, store.TenantScope("a"), "admin", store.AssetReviewInput{AssetID: id, VulnID: "CVE-2099-2222", Verdict: store.ReviewMitigated, Note: "mitigated"}); err != nil {
		t.Fatal(err)
	}
	report := func() hostReport {
		t.Helper()
		w := do(e, "GET", "/hosts/web-a/report", viewer, nil)
		var r hostReport
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &r) != nil {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		return r
	}
	r := report()
	if r.Summary.Open != 1 || r.Summary.NoFixOpen != 1 || r.Summary.ActNow != 0 || r.Summary.Severity["critical"] != 1 || len(r.Findings) != 1 ||
		r.Findings[0].CVE != cve || r.Findings[0].Package != "adguard:adguardhome" || r.Findings[0].Installed != "0.107.52" || r.Findings[0].FirstSeen == "" || r.Summary.Tiers[r.Findings[0].Tier] != 1 {
		t.Fatalf("program-only report %+v", r)
	}
	for _, p := range r.Packages {
		if p.Name == pkg && p.Coverage != store.CoverFindings {
			t.Fatalf("package with a program finding: %q", p.Coverage)
		}
	}
	w := do(e, "GET", "/hosts/web-a/report?format=csv", viewer, nil)
	rows, err := csv.NewReader(w.Body).ReadAll()
	if err != nil || len(rows) != 2 || rows[1][1] != cve || rows[1][5] != "Detected program" || rows[1][7] != "adguard:adguardhome" {
		t.Fatalf("csv %v %v", rows, err)
	}
	if fs, err := e.st.HostProgramFindingsScoped(ctx, store.TenantScope("b"), "web-a"); err != nil || len(fs) != 0 {
		t.Fatalf("other tenant %v %v", fs, err)
	}
	if err := e.st.SaveScan(ctx, "web-a", "h2", "db", []store.Finding{{Ecosystem: "golang", Pkg: pkg, Installed: "v0.107.52", VulnID: cve, Severity: "CRITICAL"}}); err != nil {
		t.Fatal(err)
	}
	if r = report(); r.Summary.Open != 1 || len(r.Findings) != 1 || r.Findings[0].Source == "Detected program" {
		t.Fatalf("scanner duplicate %+v", r)
	}
}
