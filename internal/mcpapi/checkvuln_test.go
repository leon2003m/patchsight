package mcpapi

import (
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func hostsOf(as []AffectedHost) []string {
	var hs []string
	for _, a := range as {
		hs = append(hs, a.Host)
	}
	return hs
}

func TestCheckVulnAffected(t *testing.T) {
	f := newFixture(t, nil)
	var out CheckVulnOut
	r := f.call(t, uA, "check_vuln", map[string]any{"cves": []string{"cve-2026-1000", "CVE-2026-1000", "CVE-2026-9999"}}, &out)
	if r.errText() != "" {
		t.Fatal(r.errText())
	}
	if len(out.Results) != 2 { // the duplicate is folded
		t.Fatalf("results: %+v", out.Results)
	}
	got := out.Results[0]
	if got.Query != "CVE-2026-1000" || got.Status != "affected" || got.AffectedTotal != 2 || got.Caveat != "" {
		t.Fatalf("affected result: %+v", got)
	}
	for _, a := range got.Affected {
		if !strings.HasPrefix(a.Host, "alpha-") || a.Package != "openssl" || a.Installed != "1" || a.FixedVersion != "2" || !a.FixExists ||
			a.Location != "host" || a.Severity != "HIGH" || a.Tier == "" || a.ProposalID != f.props[a.Host] {
			t.Errorf("affected row: %+v", a)
		}
		if strings.Contains(a.Title, "\n") {
			t.Errorf("title not flattened: %q", a.Title)
		}
	}
	if !strings.Contains(out.Notice, "untrusted") {
		t.Errorf("notice: %q", out.Notice)
	}
}

func TestCheckVulnNotFoundCarriesCoverageCaveat(t *testing.T) {
	f := newFixture(t, nil)
	var out CheckVulnOut
	f.call(t, uAll, "check_vuln", map[string]any{"cves": []string{"CVE-2030-0001"}}, &out)
	if len(out.Results) != 1 || out.Results[0].Status != "not_found" || len(out.Results[0].Affected) != 0 {
		t.Fatalf("%+v", out.Results)
	}
	c := out.Results[0].Caveat
	for _, w := range []string{"NOT FOUND", "not in our findings", "NOT mean safe", "very new CVE", "incomplete coverage", "not scanned"} {
		if !strings.Contains(c, w) {
			t.Errorf("caveat lacks %q: %s", w, c)
		}
	}
	// The fixture hosts carry no origin/files/procs inventory: coverage is unknown on all four.
	if out.Coverage.HostsTotal != 4 || out.Coverage.HostsNotOK != 4 || len(out.Coverage.Hosts) != 4 || !strings.Contains(c, "alpha-web") {
		t.Errorf("coverage: %+v / %s", out.Coverage, c)
	}
	if !strings.Contains(c, "4 of 4 host(s)") {
		t.Errorf("counts missing: %s", c)
	}
}

func TestCheckVulnTenantIsolation(t *testing.T) {
	f := newFixtureWith(t, nil, []extraHost{{snap: store.HostSnapshot{Name: "alpha-clean", TenantID: "a", IPs: []string{"10.8.8.8"},
		Packages: []inventory.Package{{Name: "zlib1g", Version: "1.2", Arch: "amd64"}}},
		findings: []store.Finding{{Pkg: "other", Installed: "1", VulnID: "CVE-2026-5555", Severity: "LOW", FixedVersion: "2", Status: "fixed", Title: "t"}}}})
	var b CheckVulnOut
	f.call(t, uB, "check_vuln", map[string]any{"cves": []string{"CVE-2026-1000"}, "package": "openssl"}, &b)
	if len(b.Results) != 2 {
		t.Fatalf("%+v", b.Results)
	}
	for _, r := range b.Results {
		if r.AffectedTotal != 1 || r.Affected[0].Host != "bravo-web" {
			t.Errorf("tenant b result %s: %v", r.Query, hostsOf(r.Affected))
		}
	}
	if got := b.Results[1].Installed; len(got) != 1 || got[0].Host != "bravo-web" {
		t.Errorf("installed leaks: %+v", got)
	}
	if b.Coverage.HostsTotal != 1 || strings.Contains(string(f.rpc(t, uB, "tools/call", map[string]any{"name": "check_vuln",
		"arguments": map[string]any{"package": "zlib1g"}}).Body), "alpha") {
		t.Errorf("tenant b sees tenant a: %+v", b.Coverage)
	}
	// another tenant's unfixed CVE is not found, not counted
	var a CheckVulnOut
	f.call(t, uA, "check_vuln", map[string]any{"package": "zlib1g"}, &a)
	if len(a.Results) != 1 || len(a.Results[0].Installed) != 1 || a.Results[0].Installed[0].Host != "alpha-clean" {
		t.Errorf("tenant a: %+v", a.Results)
	}
	var b2 CheckVulnOut
	f.call(t, uB, "check_vuln", map[string]any{"package": "zlib1g"}, &b2)
	if b2.Results[0].InstalledTotal != 0 || b2.Results[0].Status != "not_found" {
		t.Errorf("tenant b zlib1g: %+v", b2.Results[0])
	}
}

func TestCheckVulnInvalidInput(t *testing.T) {
	f := newFixture(t, nil)
	many := make([]string, 21)
	for i := range many {
		many[i] = "CVE-2026-1000"
	}
	bad := []any{
		map[string]any{},
		map[string]any{"cves": []string{}},
		map[string]any{"cves": []string{"CVE-26-1"}},
		map[string]any{"cves": []string{"CVE-2026-123"}},
		map[string]any{"cves": []string{"CVE-2026-1000; DROP"}},
		map[string]any{"cves": many},
		map[string]any{"package": ""},
		map[string]any{"package": strings.Repeat("a", 101)},
		map[string]any{"package": "bad\x00name"},
		map[string]any{"package": 5},
		map[string]any{"package": "x", "extra": true},
	}
	for _, args := range bad {
		if r := f.call(t, uAll, "check_vuln", args, nil); r.errText() == "" {
			t.Errorf("%v accepted: %s", args, r.Body)
		}
	}
}

func TestCheckVulnPackageListsInstalledVersionsWithoutFindings(t *testing.T) {
	f := newFixtureWith(t, nil, []extraHost{{snap: store.HostSnapshot{Name: "alpha-clean", TenantID: "a", IPs: []string{"10.8.8.8"},
		Packages: []inventory.Package{{Name: "ZLIB1G", Version: "1.2.3", Arch: "amd64"}}},
		findings: []store.Finding{{Pkg: "other", Installed: "1", VulnID: "CVE-2026-5555", Severity: "LOW", FixedVersion: "2", Status: "fixed", Title: "t"}}}})
	var out CheckVulnOut
	f.call(t, uA, "check_vuln", map[string]any{"package": "zlib1g"}, &out)
	r := out.Results[0]
	if r.QueryType != "package" || r.Status != "not_found" || r.Caveat == "" || r.InstalledTotal != 1 ||
		r.Installed[0].Host != "alpha-clean" || r.Installed[0].Version != "1.2.3" || r.Installed[0].Kind != "os" {
		t.Fatalf("%+v", r)
	}
	// a package with findings: affected, and the installed versions of every visible host
	var o2 CheckVulnOut
	f.call(t, uA, "check_vuln", map[string]any{"package": "OpenSSL"}, &o2)
	r = o2.Results[0]
	if r.Status != "affected" || r.AffectedTotal != 2 || r.InstalledTotal != 2 || r.Caveat != "" {
		t.Fatalf("%+v", r)
	}
}

// A host whose only gap is a lockfile that was not read must show up in the coverage gaps, with
// ecosystem and path, and not be called an application.
func TestCheckVulnCoverageListsUnparsedLockfileMarker(t *testing.T) {
	marker := inventory.LangPackage{Ecosystem: "cargo", Name: "unparsed-lockfile", Version: "unknown", Path: "/opt/svc/Cargo.lock", Count: 1}
	f := newFixtureWith(t, nil, []extraHost{{snap: store.HostSnapshot{Name: "alpha-rust", TenantID: "a", IPs: []string{"10.8.8.9"},
		Packages: []inventory.Package{{Name: "zlib1g", Version: "1.2", Arch: "amd64"}},
		Lang:     &inventory.LangScan{GeneratedAt: time.Now(), Packages: []inventory.LangPackage{marker}}},
		findings: []store.Finding{{Pkg: "other", Installed: "1", VulnID: "CVE-2026-5556", Severity: "LOW", FixedVersion: "2", Status: "fixed", Title: "t"}}}})
	var out CheckVulnOut
	f.call(t, uA, "check_vuln", map[string]any{"cves": []string{"CVE-2030-0001"}}, &out)
	if len(out.Results) != 1 || out.Results[0].Status != "not_found" {
		t.Fatalf("%+v", out.Results)
	}
	var got *GapApp
	for i, a := range out.Coverage.Apps {
		if a.Host == "alpha-rust" {
			got = &out.Coverage.Apps[i]
		}
	}
	if got == nil || got.Kind != "lockfile-not-scanned" || got.Ecosystem != "cargo" || got.Path != "/opt/svc/Cargo.lock" || out.Coverage.AppsNotCovered < 1 {
		t.Fatalf("marker missing: %+v", out.Coverage)
	}
	c := out.Results[0].Caveat
	if !strings.Contains(c, "lockfile not scanned (cargo /opt/svc/Cargo.lock)@alpha-rust") {
		t.Errorf("caveat: %s", c)
	}
}
