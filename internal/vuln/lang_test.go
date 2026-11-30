package vuln

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func TestParseResultsLangPackages(t *testing.T) {
	raw := []byte(`{"Results":[
	 {"Target":"Python","Class":"lang-pkgs","Type":"python-pkg","Vulnerabilities":[
	  {"VulnerabilityID":"CVE-2023-32681","PkgName":"requests","InstalledVersion":"2.25.1","FixedVersion":"2.31.0","Status":"fixed","Severity":"MEDIUM",
	   "PkgIdentifier":{"PURL":"pkg:pypi/requests@2.25.1"}}]},
	 {"Target":"Node.js","Class":"lang-pkgs","Type":"node-pkg","Vulnerabilities":[
	  {"VulnerabilityID":"CVE-2023-45133","PkgName":"@babel/traverse","InstalledVersion":"7.20.0","FixedVersion":"7.23.2, 8.0.0-alpha.4","Status":"fixed","Severity":"CRITICAL",
	   "PkgIdentifier":{"PURL":"pkg:npm/%40babel/traverse@7.20.0"}},
	  {"VulnerabilityID":"CVE-X","PkgName":"@babel/traverse","InstalledVersion":"7.20.0","Status":"fixed","Severity":"LOW",
	   "PkgIdentifier":{"PURL":"pkg:deb/debian/bash@5"}}]}]}`)
	fs, rejected, err := ParseResults(raw)
	if err != nil {
		t.Fatal(err)
	}
	// The last entry claims to be a deb package but has an npm-style name: rejected.
	if len(fs) != 2 || rejected != 1 {
		t.Fatalf("got %d findings, %d rejected: %+v", len(fs), rejected, fs)
	}
	if fs[0].Ecosystem != "pypi" || fs[0].Pkg != "requests" || fs[1].Ecosystem != "npm" || fs[1].Pkg != "@babel/traverse" {
		t.Fatalf("%+v", fs)
	}
}

type recordingEngine struct {
	fakeEngine
	sboms []string
}

func (r *recordingEngine) Scan(ctx context.Context, sbom []byte) (Report, error) {
	r.sboms = append(r.sboms, string(sbom))
	return r.fakeEngine.Scan(ctx, sbom)
}

func TestScannerLangPackages(t *testing.T) {
	sc, eng, st, clock := newScanner(t)
	rec := &recordingEngine{fakeEngine: *eng}
	rec.out = []store.Finding{
		{Ecosystem: "pypi", Pkg: "requests", Installed: "2.25.1", VulnID: "CVE-L1", Severity: "MEDIUM", FixedVersion: "2.31.0", Status: "fixed"},
		{Ecosystem: "npm", Pkg: "lodash", Installed: "4.17.20", VulnID: "CVE-L2", Severity: "HIGH", FixedVersion: "4.17.21", Status: "fixed"},
	}
	sc.Engine = rec
	ctx := context.Background()
	d12 := inventory.OS{ID: "debian", Version: "12"}
	snap := host("a", d12, "5")
	snap.Lang = &inventory.LangScan{GeneratedAt: *clock, Packages: []inventory.LangPackage{
		{Ecosystem: "pypi", Name: "Requests", Version: "2.25.1", Path: "/home/u/venv/lib/python3.11/site-packages/requests-2.25.1.dist-info/METADATA", Count: 1},
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", Path: "/opt/app/node_modules/lodash/package.json", Count: 1},
	}}
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{snap}); err != nil {
		t.Fatal(err)
	}
	sc.Once(ctx)
	if len(rec.sboms) != 1 || !strings.Contains(rec.sboms[0], "pkg:pypi/requests@2.25.1") || !strings.Contains(rec.sboms[0], "pkg:npm/lodash@4.17.20") {
		t.Fatalf("SBOM lacks the language packages: %v", rec.sboms)
	}
	fs, total, _ := st.ListFindings(ctx, "a", "", 10)
	if total != 2 {
		t.Fatalf("findings: %+v", fs)
	}
	for _, f := range fs {
		if f.Path == "" || f.Ecosystem == "deb" {
			t.Errorf("finding without ecosystem/path: %+v", f)
		}
	}
	if ps, _ := st.ListProposals(ctx, 10); len(ps) != 0 {
		t.Fatalf("language findings must not create proposals: %+v", ps)
	}
	// Unchanged inventory: no rescan. A changed language package set: rescan.
	*clock = clock.Add(time.Minute)
	sc.Once(ctx)
	if len(rec.sboms) != 1 {
		t.Fatalf("rescanned without change: %d", len(rec.sboms))
	}
	snap.Lang.Packages[0].Version = "2.31.0"
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{snap}); err != nil {
		t.Fatal(err)
	}
	sc.Once(ctx)
	if len(rec.sboms) != 2 {
		t.Fatalf("language package change did not trigger a rescan: %d", len(rec.sboms))
	}
	// Language inventory becomes unknown: scan without it, keep the last known language findings.
	snap.Lang = nil
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{snap}); err != nil {
		t.Fatal(err)
	}
	sc.Once(ctx)
	if len(rec.sboms) != 3 || strings.Contains(rec.sboms[2], "pkg:pypi") {
		t.Fatalf("unknown state should rescan without language packages: %d", len(rec.sboms))
	}
	if _, total, _ := st.ListFindings(ctx, "a", "", 10); total != 2 {
		t.Fatalf("language findings dropped while state unknown: %d", total)
	}
}
