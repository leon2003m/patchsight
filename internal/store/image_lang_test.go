package store

import (
	"context"
	"testing"

	"patchsight/internal/inventory"
)

func TestImageLangFindings(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "h1", ZabbixID: "1", ContainersKnown: true,
		Containers: []inventory.Container{ctrOf("web", "app:1", dg("1"), "")}}}); err != nil {
		t.Fatal(err)
	}
	fs := []Finding{
		{Ecosystem: EcoDeb, Pkg: "libssl3", Installed: "3.0.11-1", VulnID: "CVE-2024-0001", Severity: "HIGH", FixedVersion: "3.0.13-1", Status: "fixed"},
		{Ecosystem: EcoPyPI, Pkg: "requests", Installed: "2.25.0", VulnID: "CVE-2023-3001", Severity: "MEDIUM", FixedVersion: "2.31.0", Status: "fixed", Path: "Python"},
		{Ecosystem: "maven", Pkg: "org.apache.logging.log4j:log4j-core", Installed: "2.14.1", VulnID: "CVE-2021-44228", Severity: "CRITICAL", FixedVersion: "2.15.0", Status: "fixed", Path: "app/lib/log4j.jar"},
	}
	if err := s.SaveImageScan(ctx, dg("1"), "reg/x@"+dg("1"), "db", 0, fs); err != nil {
		t.Fatal(err)
	}
	var osn, langn int
	if err := s.db.QueryRow(`SELECT COUNT(*) FILTER (WHERE ecosystem='deb'), COUNT(*) FILTER (WHERE ecosystem<>'deb') FROM image_findings`).Scan(&osn, &langn); err != nil {
		t.Fatal(err)
	}
	if osn != 1 || langn != 2 {
		t.Fatalf("deb=%d language=%d in image_findings, want 1 and 2", osn, langn)
	}

	// detail page: OS findings and language findings apart, language ones with ecosystem and fixed version
	d, err := s.ImageDetailScoped(ctx, AllScope, dg("1"), "", false, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if d.Scan != ImageScanned {
		t.Errorf("language-only coverage: %q", d.Scan)
	}
	if d.Total != 3 || len(d.Findings) != 3 {
		t.Errorf("all image findings count in the total: %+v", d.Findings)
	}
	if d.LangTotal != 2 || len(d.LangFindings) != 2 || d.LangSeverities.Critical != 1 || d.LangSeverities.Medium != 1 {
		t.Fatalf("language findings: %+v", d.LangFindings)
	}
	if f := d.LangFindings[0]; f.Ecosystem != "maven" || f.Fixed != "2.15.0" || f.Path != "app/lib/log4j.jar" {
		t.Errorf("worst first: %+v", f)
	}

	// list counts
	inv, err := s.ContainerInventoryScoped(ctx, AllScope, ContainerFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if r := inv.Images[0].Refs[0]; r.Total != 3 || r.LangTotal != 2 {
		t.Errorf("counts: total=%d lang=%d", r.Total, r.LangTotal)
	}

	// a rescan without the language findings removes them
	if err := s.SaveImageScan(ctx, dg("1"), "reg/x@"+dg("1"), "db2", 0, fs[:1]); err != nil {
		t.Fatal(err)
	}
	if d, _ = s.ImageDetailScoped(ctx, AllScope, dg("1"), "", false, 0, 50); d.LangTotal != 0 || d.Total != 1 || d.Scan != ImageScanned {
		t.Errorf("after rescan: %+v", d)
	}
}

// A pypi and a maven image finding count in the combined list, the totals, the act-now count and the
// fix candidates like any image finding, and never become an apt (host package) fix action.
func TestImageLangFindingsCountEverywhere(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, true)
	d := imgDig(7)
	e.snap(host("a", ctr("web", d, "r/web", "")))
	e.scan(d, nil,
		Finding{Ecosystem: EcoPyPI, Pkg: "requests", Installed: "2.25.0", VulnID: "CVE-2023-3001", Severity: "CRITICAL", FixedVersion: "2.31.0", Status: "fixed",
			AttackVector: "network", PrivRequired: "none", Impact: "code-exec", Path: "Python"},
		Finding{Ecosystem: "maven", Pkg: "org.apache.logging.log4j:log4j-core", Installed: "2.14.1", VulnID: "CVE-2021-44228", Severity: "CRITICAL", FixedVersion: "2.15.0", Status: "fixed",
			AttackVector: "network", PrivRequired: "none", Impact: "code-exec", Path: "app/lib/log4j.jar"})

	l, err := e.s.ListCombinedPage(e.ctx, AllScope, CombinedFilter{}, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if l.Total != 2 || len(l.Findings) != 2 {
		t.Fatalf("combined list: total=%d findings=%d, want 2", l.Total, len(l.Findings))
	}
	for _, f := range l.Findings {
		if f.Container != "web" {
			t.Errorf("%s is not a container finding: %+v", f.VulnID, f)
		}
	}
	fleet, err := e.s.ActNowFleetScoped(e.ctx, AllScope)
	if err != nil {
		t.Fatal(err)
	}
	if fleet.CVEs != 2 || fleet.Images != 1 {
		t.Errorf("act-now fleet: %+v, want 2 CVEs on 1 image", fleet)
	}
	fc, err := e.s.FixCandidatesScoped(e.ctx, AllScope, FixCandidatesQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if len(fc.Findings) != 2 {
		t.Fatalf("fix candidates: %d, want 2 image-update rows", len(fc.Findings))
	}
	for _, f := range fc.Findings {
		if f.Container == "" {
			t.Errorf("language finding became a host package action: %+v", f)
		}
	}
	if len(fc.DoNow) != 0 {
		t.Errorf("host package do-now units from image findings: %v", fc.DoNow)
	}
	verifyAggregates(t, e.s, "language image findings")
}
