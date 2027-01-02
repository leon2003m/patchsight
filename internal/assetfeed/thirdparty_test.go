package assetfeed

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/knownrepo"
	"patchsight/internal/store"
)

func TestUpstreamVersion(t *testing.T) {
	for in, want := range map[string]string{
		"5:28.1.1-1~debian.12~bookworm": "28.1.1",
		"3:28.1.1-1.el9":                "28.1.1",
		"1.7.27-1":                      "1.7.27",
		"17.6-1.pgdg13+1":               "17.6",
		"18~beta1-1.pgdg13+1":           "18-beta1",
		"1:7.0.12-1+debian12":           "7.0.12",
		"1:7.4.0~rc1-1+ubuntu24.04":     "7.4.0-rc1",
		"12.0.1+security-01":            "12.0.1",
		"2.4.1+dfsg-2":                  "2.4.1",
		"1.2.3+ds1-1":                   "1.2.3",
		// never a guess
		"":                "",
		"x:1.0-1":         "",
		":1.0":            "",
		"1.0~git2026-1":   "",
		"1.0+really0.9-1": "",
		"2024a-1":         "",
		"abc":             "",
	} {
		got, ok := UpstreamVersion(in)
		if got != want || ok != (want != "") {
			t.Errorf("UpstreamVersion(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
}

const nvdPostgres = `{"resultsPerPage":2000,"startIndex":0,"totalResults":2,"vulnerabilities":[
{"cve":{"id":"CVE-2026-5001","lastModified":"2026-11-01T00:00:00.000",
 "metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":8.8}}]},
 "configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[
   {"vulnerable":true,"criteria":"cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*","versionStartIncluding":"17.0","versionEndExcluding":"17.6"}]}]}]}},
{"cve":{"id":"CVE-2026-5002","lastModified":"2026-11-01T00:00:00.000",
 "configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[
   {"vulnerable":true,"criteria":"cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*","versionEndExcluding":"15.1"}]}]}]}}]}`

func pgdgHost(name string, pkgs map[string]string) store.HostSnapshot {
	h := store.HostSnapshot{Name: name, ZabbixID: name, TenantID: "default", PackagesAt: time.Now(), Origin: &inventory.Origins{Known: true}}
	for n, v := range pkgs {
		h.Packages = append(h.Packages, inventory.Package{Name: n, Version: v, Arch: "amd64", SourceName: n, SourceVersion: v})
		h.Origin.Packages = append(h.Origin.Packages, inventory.OutOfDistro{Name: n, Version: v, Origin: "apt.postgresql.org",
			Repo: "apt.postgresql.org/pub/repos/apt trixie-pgdg"})
	}
	return h
}

// A PGDG package gets NVD findings and is covered only with fresh NVD data. An unmapped package and a package
// whose version cannot be read stay not covered.
func TestThirdPartyMatchedByNVD(t *testing.T) {
	e := newEnv(t)
	e.fake.body = nvdPostgres
	e.r.ThirdParty = knownrepo.Default()
	ctx := context.Background()
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{pgdgHost("db1", map[string]string{
		"postgresql-17":     "17.4-1.pgdg13+1",
		"postgresql-common": "278.pgdg13+1",
		"libpq5":            "17.4+weird-1",
	})}); err != nil {
		t.Fatal(err)
	}
	e.r.Once(ctx)
	if len(e.fake.queries) != 1 || !strings.Contains(e.fake.queries[0], "postgresql") {
		t.Fatalf("one query for the one product expected: %v", e.fake.queries)
	}
	get := func() []store.Finding {
		t.Helper()
		fs, _, err := e.st.ListFindings(ctx, "db1", "", 100)
		if err != nil {
			t.Fatal(err)
		}
		return fs
	}
	fs := get()
	if len(fs) != 1 || fs[0].VulnID != "CVE-2026-5001" || fs[0].Pkg != "postgresql-17" || fs[0].Ecosystem != store.EcoNVDCPE ||
		fs[0].FixedVersion != "17.6" || !strings.HasPrefix(fs[0].Title, "NVD by CPE (known source PostgreSQL (PGDG))") {
		t.Fatalf("findings: %+v", fs)
	}
	cover := func() map[[2]string]store.ThirdPartyCoverage {
		t.Helper()
		c, err := e.st.HostThirdPartyCoverageScoped(ctx, store.AllScope, "db1")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := cover()
	if len(c) != 2 { // postgresql-common has no mapping: no row, stays not covered
		t.Fatalf("coverage rows: %+v", c)
	}
	if !c[[2]string{"postgresql-17", "17.4-1.pgdg13+1"}].Covered {
		t.Errorf("postgresql-17 not covered: %+v", c)
	}
	if l := c[[2]string{"libpq5", "17.4+weird-1"}]; l.Covered || !strings.Contains(l.Text, "no upstream version") {
		t.Errorf("unreadable version: %+v", l)
	}
	// every count agrees: only the covered package leaves "not covered", and the vulnerable package is counted
	counts := func(wantUncovered int) {
		t.Helper()
		st, err := e.st.HostStatusScoped(ctx, store.AllScope)
		if err != nil {
			t.Fatal(err)
		}
		hs, err := e.st.ListHostsScoped(ctx, store.AllScope)
		if err != nil {
			t.Fatal(err)
		}
		o, err := e.st.OverviewScoped(ctx, store.AllScope)
		if err != nil {
			t.Fatal(err)
		}
		if len(st) != 1 || len(hs) != 1 || st[0].OutOfDistro != wantUncovered || hs[0].OutOfDistro != wantUncovered || o.PackagesVulnerable != 1 {
			t.Errorf("counts: status %+v, list %+v, overview %+v; want %d uncovered", st, hs, o, wantUncovered)
		}
	}
	counts(2)
	// the vulnerability scan keeps the matcher's findings
	if err := e.st.SaveScan(ctx, "db1", "h", "db", nil); err != nil {
		t.Fatal(err)
	}
	if len(get()) != 1 {
		t.Fatal("a scan removed the NVD findings")
	}
	// stale NVD data: the findings stay, the package is no longer covered
	e.st.SetClock(func() time.Time { return time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC) })
	if err := e.st.SaveNVD(ctx, "a:postgresql:postgresql", nil, false); err != nil {
		t.Fatal(err)
	}
	e.st.SetClock(time.Now)
	if l := cover()[[2]string{"postgresql-17", "17.4-1.pgdg13+1"}]; l.Covered || !strings.Contains(l.Text, "stale") {
		t.Errorf("stale feed: %+v", l)
	}
	counts(3)
	// switch off: rows and findings go away
	e.r.ThirdParty = nil
	e.r.Once(ctx)
	if len(get()) != 0 || len(cover()) != 0 {
		t.Errorf("switch off leaves data: %+v %+v", get(), cover())
	}
}

const nvdGrafana = `{"resultsPerPage":2000,"startIndex":0,"totalResults":1,"vulnerabilities":[
{"cve":{"id":"CVE-2026-5101","lastModified":"2026-11-01T00:00:00.000",
 "configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[
   {"vulnerable":true,"criteria":"cpe:2.3:a:grafana:grafana:*:*:*:*:*:*:*:*","versionStartIncluding":"11.0.0","versionEndExcluding":"11.3.1"}]}]}]}}]}`

// A "+security" rebuild cannot be compared: its findings are under_investigation and it is never covered.
func TestThirdPartySecurityBuild(t *testing.T) {
	e := newEnv(t)
	e.fake.body = nvdGrafana
	e.r.ThirdParty = knownrepo.Default()
	ctx := context.Background()
	const v = "11.3.0+security-01"
	h := pgdgHost("g1", map[string]string{"grafana": v})
	h.Origin.Packages[0].Origin, h.Origin.Packages[0].Repo = "apt.grafana.com", "apt.grafana.com stable"
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{h}); err != nil {
		t.Fatal(err)
	}
	e.r.Once(ctx)
	fs, _, err := e.st.ListFindings(ctx, "g1", "", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].Status != "under_investigation" || fs[0].FixedVersion != "11.3.1" {
		t.Fatalf("findings: %+v", fs)
	}
	c, err := e.st.HostThirdPartyCoverageScoped(ctx, store.AllScope, "g1")
	if err != nil {
		t.Fatal(err)
	}
	if l := c[[2]string{"grafana", v}]; l.Covered || !strings.Contains(l.Text, "+security") {
		t.Errorf("coverage: %+v", c)
	}
}

func TestThirdPartyCoverageRequiresSuccessfulMatch(t *testing.T) {
	e := newEnv(t)
	e.r.ThirdParty = knownrepo.Default()
	ctx := context.Background()
	const key = "a:postgresql:postgresql"
	const v = "17.4-1.pgdg13+1"
	h := pgdgHost("db", map[string]string{"postgresql-17": v})
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{h}); err != nil {
		t.Fatal(err)
	}
	e.fake.body = nvdPostgres
	if err := e.r.syncThirdParty(ctx); err != nil {
		t.Fatal(err)
	}
	e.r.fetchDue(ctx)
	check := func(want bool) {
		t.Helper()
		c, err := e.st.HostThirdPartyCoverageScoped(ctx, store.AllScope, "db")
		if err != nil || len(c) != 1 || c[[2]string{"postgresql-17", v}].Covered != want {
			t.Fatalf("want covered=%v: %+v %v", want, c, err)
		}
		hs, err := e.st.HostStatus(ctx)
		if err != nil || len(hs) != 1 || (hs[0].OutOfDistro == 0) != want {
			t.Fatalf("status: %+v %v", hs, err)
		}
	}
	check(false)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := e.r.Recompute(cancelled); err == nil {
		t.Fatal("cancelled pass succeeded")
	}
	check(false)
	if err := e.r.Recompute(ctx); err != nil {
		t.Fatal(err)
	}
	check(true)
	if err := e.st.SaveNVD(ctx, key, nil, false); err != nil {
		t.Fatal(err)
	}
	check(false)
	if err := e.r.Recompute(ctx); err != nil {
		t.Fatal(err)
	}
	check(true) // same findings, new feed
	// The independently collected origin list can still name the previous version.
	h.Packages[0].Version = "17.5-1.pgdg13+1"
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{h}); err != nil {
		t.Fatal(err)
	}
	check(false)
	h.Packages[0].Version = v
	h.PackagesAt = time.Now().Add(-25 * time.Hour) // a package list of yesterday covers nothing
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{h}); err != nil {
		t.Fatal(err)
	}
	check(false)
	h.PackagesAt, h.Truncated = time.Now(), []string{"patchsight.dpkg"} // nor a cut one
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{h}); err != nil {
		t.Fatal(err)
	}
	check(false)
	h.Truncated = nil
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{h}); err != nil {
		t.Fatal(err)
	}
	check(true)
	// the matcher leaves out what the scan reports; a scan that stops doing so puts the NVD finding back at once
	dup := []store.Finding{{Pkg: "postgresql-17", Installed: v, VulnID: "CVE-2026-5001", Severity: "HIGH"}}
	if err := e.st.SaveScan(ctx, "db", "h1", "db", dup); err != nil {
		t.Fatal(err)
	}
	if err := e.r.Recompute(ctx); err != nil {
		t.Fatal(err)
	}
	check(true)
	if err := e.st.SaveScan(ctx, "db", "h2", "db2", nil); err != nil {
		t.Fatal(err)
	}
	check(true)
	back, _, err := e.st.ListFindings(ctx, "db", "", 100)
	if err != nil || !slices.ContainsFunc(back, func(f store.Finding) bool { return f.VulnID == "CVE-2026-5001" && f.Ecosystem == store.EcoNVDCPE }) {
		t.Fatalf("NVD finding not back: %+v %v", back, err)
	}
	if err := e.r.Recompute(ctx); err != nil {
		t.Fatal(err)
	}
	check(true)
	h.Origin.Packages[0].Repo = "other"
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{h}); err != nil {
		t.Fatal(err)
	}
	check(false)
}
