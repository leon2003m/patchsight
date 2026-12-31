package mcpapi

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// A host_language_package row says where the package was found: one example path and the number of
// locations. A golang row names the program binary. A row without a stored location has neither field.
func TestListFixActionsLanguageRowCarriesPath(t *testing.T) {
	lp := []inventory.LangPackage{
		{Ecosystem: "golang", Name: "stdlib", Version: "1.25.5", Path: "/usr/local/bin/tool", Count: 3},
		{Ecosystem: "pypi", Name: "requests", Version: "2.0", Path: "/opt/app/venv", Count: 1},
	}
	fnd := func(eco, pkg, inst, fixed, id string) store.Finding {
		return store.Finding{Ecosystem: eco, Pkg: pkg, Installed: inst, Path: "/x", VulnID: id, Severity: "HIGH", FixedVersion: fixed, Status: "fixed",
			SourceName: pkg, SourceVersion: inst, AttackVector: "network", PrivRequired: "none", Impact: "code-exec"}
	}
	f := newFixtureWith(t, nil, []extraHost{{snap: store.HostSnapshot{Name: "alpha-go", TenantID: "a", IPs: []string{"10.8.8.10"},
		Packages:   []inventory.Package{{Name: "openssl", Version: "1", Arch: "amd64", SourceName: "openssl", SourceVersion: "1"}},
		Upgradable: []inventory.Upgradable{{Name: "openssl", Current: "1", Candidate: "2"}},
		Lang:       &inventory.LangScan{GeneratedAt: time.Now(), Packages: lp}},
		findings: []store.Finding{ // the apt finding gives the host a proposal, as the fixture expects
			{Pkg: "openssl", Installed: "1", VulnID: "CVE-2026-7000", Severity: "HIGH", FixedVersion: "2", Status: "fixed", AttackVector: "network", PrivRequired: "none", Impact: "code-exec"},
			fnd("golang", "stdlib", "1.25.5", "1.25.6", "CVE-2026-7001"),
			fnd("pypi", "requests", "2.0", "2.31.0", "CVE-2026-7002"),
			fnd("npm", "lodash", "4.0.0", "4.17.21", "CVE-2026-7003"), // no lang_packages row
		}}})
	out := f.fix(t, uA, map[string]any{"host": "alpha-go", "bucket": allBuckets, "limit": 200})
	by := rowsBy(out)
	g := by["alpha-go/stdlib"]
	if g.Location != LocHostLanguage || g.Ecosystem != "golang" || g.Path != "/usr/local/bin/tool" || g.PathCount != 3 {
		t.Errorf("golang row: %+v", g)
	}
	if p := by["alpha-go/requests"]; p.Path != "/opt/app/venv" || p.PathCount != 1 {
		t.Errorf("pypi row: %+v", p)
	}
	l := by["alpha-go/lodash"]
	if l.Location != LocHostLanguage || l.Path != "" || l.PathCount != 0 {
		t.Errorf("row without a location: %+v", l)
	}
	b, _ := json.Marshal(l)
	if s := string(b); strings.Contains(s, `"path"`) || strings.Contains(s, `"path_count"`) {
		t.Errorf("empty location is in the JSON: %s", s)
	}
	gb, _ := json.Marshal(g)
	t.Logf("golang row JSON: %s", gb)
}
