package store

import (
	"context"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

func langFnd(eco, pkg, id, fixed string) Finding {
	return Finding{Ecosystem: eco, Pkg: pkg, Installed: "1.0", Path: "/opt/app/x", VulnID: id, Severity: "HIGH", FixedVersion: fixed, Status: "fixed"}
}

func TestLangFindingsNeverBecomeProposals(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	// Only language findings (even with a fixed version): no proposal at all.
	e.scan(t, "a", langFnd("pypi", "requests", "CVE-L1", "2.31.0"), langFnd("npm", "lodash", "CVE-L2", "4.17.21"))
	if ps, _ := e.s.ListProposals(ctx, 10); len(ps) != 0 {
		t.Fatalf("language findings created a proposal: %+v", ps)
	}
	// With a deb finding: the proposal targets the deb finding only.
	e.scan(t, "a", langFnd("pypi", "requests", "CVE-L1", "2.31.0"), fnd("CVE-D1", "HIGH", "6"))
	p := e.only(t)
	if len(p.Targets) != 1 || p.Targets[0].VulnID != "CVE-D1" {
		t.Fatalf("targets must be deb only: %+v", p.Targets)
	}
	// The deb CVE is fixed by the task, the language finding remains: the
	// proposal still verifies (language findings are not its business).
	e.approveAndFinish(t, p, "started", "success")
	e.advance(time.Hour)
	e.scan(t, "a", langFnd("pypi", "requests", "CVE-L1", "2.31.0"))
	if got := e.only(t); got.State != StateVerifiedFixed {
		t.Fatalf("state = %s, want verified_fixed (remaining language findings do not count)", got.State)
	}
	// The language finding itself stays visible (manual fix needed).
	if _, fs, _ := e.s.ListFindings(ctx, "a", "", 10); fs != 1 {
		t.Fatalf("language finding was dropped: total=%d", fs)
	}
}

func TestLangFindingsStoredWithEcosystemAndPath(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	// Same package name in two ecosystems must not collide.
	e.scan(t, "a", langFnd("pypi", "x", "CVE-1", ""), langFnd("npm", "x", "CVE-1", ""), fnd("CVE-1", "LOW", ""))
	fs, total, err := e.s.ListFindings(ctx, "a", "", 10)
	if err != nil || total != 3 {
		t.Fatalf("total=%d err=%v", total, err)
	}
	seen := map[string]string{}
	for _, f := range fs {
		seen[f.Ecosystem] = f.Path
	}
	if path, ok := seen["os"]; !ok || path != "" || seen["pypi"] != "/opt/app/x" || seen["npm"] != "/opt/app/x" {
		t.Fatalf("ecosystem/path lost: %v", seen)
	}
	li, err := e.s.HostLang(ctx, "a")
	if err != nil || len(li.Findings) != 2 {
		t.Fatalf("HostLang findings: %+v %v", li, err)
	}
	// A scan without language inventory keeps the language findings; a full one replaces them.
	if err := e.s.SaveScanKeepLang(ctx, "a", "h2", "db", []Finding{fnd("CVE-1", "LOW", "")}); err != nil {
		t.Fatal(err)
	}
	if _, total, _ := e.s.ListFindings(ctx, "a", "", 10); total != 3 {
		t.Fatalf("SaveScanKeepLang dropped language findings: total=%d", total)
	}
	if err := e.s.SaveScan(ctx, "a", "h3", "db", []Finding{fnd("CVE-1", "LOW", "")}); err != nil {
		t.Fatal(err)
	}
	if _, total, _ := e.s.ListFindings(ctx, "a", "", 10); total != 1 {
		t.Fatalf("SaveScan kept stale language findings: total=%d", total)
	}
}

func TestLangStateUnknownVsNone(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	gen := time.Date(2026, 11, 8, 3, 0, 0, 0, time.UTC)
	err := s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "unknown", ZabbixID: "1"},
		{Name: "none", ZabbixID: "2", Lang: &inventory.LangScan{GeneratedAt: gen}},
		{Name: "some", ZabbixID: "3", Lang: &inventory.LangScan{GeneratedAt: gen, Truncated: true, Packages: []inventory.LangPackage{
			{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", Path: "/opt/a/node_modules/lodash/package.json", Count: 2}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]struct {
		known bool
		n     int
	}{"unknown": {false, 0}, "none": {true, 0}, "some": {true, 1}} {
		pkgs, known, err := s.HostLangPackages(ctx, name)
		if err != nil || known != want.known || len(pkgs) != want.n {
			t.Errorf("%s: pkgs=%v known=%v err=%v", name, pkgs, known, err)
		}
	}
	d, _, _ := s.GetHost(ctx, "some")
	if d.Lang.State != StateOK || d.Lang.At != "2026-11-08T03:00:00Z" || !d.Lang.Truncated || d.Lang.Packages[0].Count != 2 {
		t.Errorf("lang info: %+v", d.Lang)
	}
	if d, _, _ := s.GetHost(ctx, "unknown"); d.Lang.State != StateUnknown || d.Lang.At != "" {
		t.Errorf("unknown host: %+v", d.Lang)
	}
}
