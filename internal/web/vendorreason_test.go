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

// vendorReasonEnv adds to newVendorEnv a second tenant-A host and CVEs on both
// A hosts: CVE-2026-3000 has the same verdict on both.
func vendorReasonEnv(t *testing.T) *env {
	t.Helper()
	e := newVendorEnv(t)
	ctx := context.Background()
	deb := inventory.OS{ID: "debian", Version: "12", Pretty: "Debian GNU/Linux 12"}
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{
		{Name: "alpha-web", ZabbixID: "1", TenantID: "a", OS: deb, IPs: []string{"10.1.0.1"}},
		{Name: "alpha-db", ZabbixID: "3", TenantID: "a", OS: deb, IPs: []string{"10.1.0.2"}},
		{Name: "bravo-web", ZabbixID: "2", TenantID: "b", OS: deb, IPs: []string{"10.2.0.1"}},
	}); err != nil {
		t.Fatal(err)
	}
	scan := func(host string, fs ...store.Finding) {
		if err := e.st.SaveScan(ctx, host, "h", "db", fs); err != nil {
			t.Fatal(err)
		}
	}
	mk := func(pkg, id string) store.Finding {
		return store.Finding{Pkg: pkg, Installed: "1", VulnID: id, Severity: "HIGH", Status: "affected", Title: "t " + id}
	}
	scan("alpha-web", mk("openssl", "CVE-2026-1000"), mk("zlib", "CVE-2026-3000"), mk("libx", "CVE-2026-4000"))
	scan("alpha-db", mk("zlib", "CVE-2026-3000"), mk("libx2", "CVE-2026-4000"))
	scan("bravo-web", mk("secretpkg", "CVE-2026-2000"), mk("libx", "CVE-2026-4000"))
	v := func(pkg, id, verdict, raw string) store.VendorVerdict {
		return store.VendorVerdict{Source: "debian", Release: "bookworm", Pkg: pkg, CVE: id, Verdict: verdict, RawState: raw,
			URL: "https://security-tracker.debian.org/tracker/" + id}
	}
	if err := e.st.ReplaceVendorSource(ctx, store.VendorDebian, []store.VendorVerdict{
		v("openssl", "CVE-2026-1000", store.VerdictWontFix, "open, ignored"),
		v("secretpkg", "CVE-2026-2000", store.VerdictMinor, "no-dsa: bravo-secret-raw"),
		v("zlib", "CVE-2026-3000", store.VerdictWontFix, "no-dsa: minor issue"),
		v("libx", "CVE-2026-4000", store.VerdictDeferred, "postponed"),
		v("libx2", "CVE-2026-4000", store.VerdictMinor, "no-dsa"),
	}, "bookworm"); err != nil {
		t.Fatal(err)
	}
	return e
}

func rowOf(t *testing.T, body, id string) string {
	t.Helper()
	i := strings.Index(body, id)
	if i < 0 {
		t.Fatalf("%s not on the page", id)
	}
	return body[i : i+strings.Index(body[i:], "</tr>")]
}

func TestVendorReasonCVEViewSingle(t *testing.T) {
	t.Parallel()
	e := vendorReasonEnv(t)
	body := do(e, "GET", "/vulns?fix=none", hdr("a@x", "pw-a-viewer"), nil).Body.String()
	if !strings.Contains(plainHeads(body), "<th>Vendor says</th>") {
		t.Fatal("CVE view has no Vendor says header")
	}
	row := rowOf(t, body, "CVE-2026-3000")
	for _, want := range []string{"will not fix", "Debian", "no-dsa: minor issue", "tracker/CVE-2026-3000"} {
		if !strings.Contains(row, want) {
			t.Errorf("single-verdict row lacks %q: %s", want, row)
		}
	}
	if strings.Contains(row, "other:") {
		t.Error("single verdict shown as mixed")
	}
	// the verdict has its own column: the Fix available cell must not repeat it (it overflowed into the next column)
	if strings.Contains(row, `class="nofix">NO FIX</span><small class="why">`) {
		t.Error("Fix available cell repeats the vendor verdict")
	}
}

func TestVendorReasonCVEViewMixed(t *testing.T) {
	t.Parallel()
	e := vendorReasonEnv(t)
	gl, err := e.st.ListCVEGroupsScoped(context.Background(), store.Scope{Tenants: []string{"a"}}, store.CombinedFilter{Park: true}, 50)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, g := range gl.Groups {
		if g.VulnID == "CVE-2026-4000" {
			found = true
			if len(g.Vendor) != 2 || g.Vendor[0].Count != 1 || g.Findings != 2 || g.VendorNone != 0 {
				t.Fatalf("mixed summary wrong: %+v", g)
			}
		}
	}
	if !found {
		t.Fatal("no group")
	}
	body := do(e, "GET", "/vulns", hdr("a@x", "pw-a-viewer"), nil).Body.String()
	row := rowOf(t, body, "CVE-2026-4000")
	for _, want := range []string{"+1 other:", "1x ", "1 of 2 findings"} {
		if !strings.Contains(row, want) {
			t.Errorf("mixed row lacks %q: %s", want, row)
		}
	}
}

func TestVendorReasonFindingNoFixCell(t *testing.T) {
	t.Parallel()
	e := vendorReasonEnv(t)
	body := plainHeads(do(e, "GET", "/vulns?view=findings&cve=CVE-2026-1000", hdr("a@x", "pw-a-viewer"), nil).Body.String())
	for _, want := range []string{`class="nofix">NO FIX</span><small class="why">`, "Debian: will not fix", "(open, ignored)", "<th>Fixed in</th>"} {
		if !strings.Contains(body, want) {
			t.Errorf("per-finding page lacks %q", want)
		}
	}
}

func TestVendorReasonHostPage(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	ctx := context.Background()
	var pkgs []inventory.Package
	var fs []store.Finding
	for _, b := range []struct{ abi, ver string }{{"85", "6.1.0-85"}, {"87", "6.1.0-87"}} {
		n := "linux-image-6.1.0-" + b.abi + "-amd64"
		pkgs = append(pkgs, inventory.Package{Name: n, Version: b.ver, Arch: "amd64", SourceName: "linux", SourceVersion: b.ver})
		fs = append(fs, store.Finding{Pkg: n, Installed: b.ver, VulnID: "CVE-2026-1111", Severity: "HIGH", Status: "affected", Title: "kernel bug",
			SourceName: "linux", SourceVersion: b.ver, AttackVector: "local", PrivRequired: "low", UserInteraction: "none", Impact: store.ImpactPrivesc})
	}
	no := false
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "d1", ZabbixID: "1", RebootRequired: &no, OS: inventory.OS{ID: "debian", Version: "12"}, Packages: pkgs}}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveScan(ctx, "d1", "h", "d", fs); err != nil {
		t.Fatal(err)
	}
	if err := e.st.ReplaceVendorSource(ctx, store.VendorDebian, []store.VendorVerdict{
		{Source: "debian", Release: "bookworm", Pkg: "linux", CVE: "CVE-2026-1111", Verdict: store.VerdictMinor, RawState: "no-dsa: minor issue", URL: "https://security-tracker.debian.org/tracker/CVE-2026-1111"},
	}, "bookworm"); err != nil {
		t.Fatal(err)
	}
	e.srv.vulnDB = func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: time.Now()} }
	e.h = e.srv.Handler()
	body := do(e, "GET", "/hosts/d1", viewer, nil).Body.String()
	for _, want := range []string{`class="nofix">NO FIX</span><small class="why">`, "Debian: minor issue", "no-dsa: minor issue"} {
		if !strings.Contains(body, want) {
			t.Errorf("host page lacks %q", want)
		}
	}
}

func TestVendorReasonTenantScope(t *testing.T) {
	t.Parallel()
	e := vendorReasonEnv(t)
	for _, path := range []string{"/vulns", "/vulns?view=findings", "/vulns?fix=none", "/hosts/alpha-web"} {
		a := do(e, "GET", path, hdr("a@x", "pw-a-viewer"), nil).Body.String()
		for _, bad := range []string{"bravo-secret-raw", "secretpkg", "CVE-2026-2000", "bravo-web"} {
			if strings.Contains(a, bad) {
				t.Errorf("tenant A %s leaks %q", path, bad)
			}
		}
	}
	if c := do(e, "GET", "/hosts/bravo-web", hdr("a@x", "pw-a-viewer"), nil).Code; c != 404 {
		t.Errorf("bravo host for A: %d", c)
	}
	// B's view of the shared CVE counts only B's finding and shows only B's verdict
	body := do(e, "GET", "/vulns", hdr("b@x", "pw-b-viewer"), nil).Body.String()
	for _, bad := range []string{"alpha-", "no-dsa: minor issue", "open, ignored", "+1 other"} {
		if strings.Contains(body, bad) {
			t.Errorf("tenant B sees %q", bad)
		}
	}
	row := rowOf(t, body, "CVE-2026-4000")
	if !strings.Contains(row, "fix deferred") || strings.Contains(row, "minor issue") {
		t.Errorf("tenant B row wrong: %s", row)
	}
}
