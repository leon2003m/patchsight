package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

const appPath = "/var/www/glpi/vendor/composer/installed.php"

func appSnapshot(name, version string) HostSnapshot {
	return HostSnapshot{Name: name, ZabbixID: name, Origin: &inventory.Origins{Known: true},
		Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{}, ContainersKnown: true,
		Lang: &inventory.LangScan{GeneratedAt: time.Now(), Packages: []inventory.LangPackage{
			{Ecosystem: "composer", Name: "glpi/glpi", Version: version, Path: appPath, Count: 1},
			// a bundled library, not an application
			{Ecosystem: "composer", Name: "twig/twig", Version: "3.0.0", Path: "/var/www/glpi/vendor/composer/installed.json", Count: 1},
		}}}
}

type advEnv struct {
	s     *Store
	clock *time.Time
}

func newAdvEnv(t *testing.T, enabled bool) *advEnv {
	t.Helper()
	s := open(t)
	clock := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return clock }
	s.SetAdvisoryPolicy(AdvisoryPolicy{Enabled: enabled, Interval: time.Hour,
		Apps: map[string]string{"glpi/glpi": "glpi-project/glpi"}})
	if err := s.ReplaceSnapshot(context.Background(), []HostSnapshot{
		appSnapshot("ok", "10.0.11"), appSnapshot("unk", "unknown"),
	}); err != nil {
		t.Fatal(err)
	}
	return &advEnv{s: s, clock: &clock}
}

func (e *advEnv) views(t *testing.T, host string) AppView {
	t.Helper()
	d, ok, err := e.s.GetHost(context.Background(), host)
	if err != nil || !ok || len(d.AppViews) != 1 {
		t.Fatalf("%s: %+v %v %v", host, d.AppViews, ok, err)
	}
	return d.AppViews[0]
}

func (e *advEnv) notCovered(t *testing.T, host string) int {
	t.Helper()
	hs, err := e.s.ListHosts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	st, err := e.s.HostStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var a, b int
	for _, h := range hs {
		if h.Name == host {
			a = h.NotCovered()
		}
	}
	for _, h := range st {
		if h.Name == host {
			b = h.NotCovered()
		}
	}
	if a != b {
		t.Fatalf("host list (%d) and status API (%d) disagree", a, b)
	}
	return a
}

func hasReason(v AppView, sub string) bool {
	for _, r := range v.Reasons {
		if strings.Contains(r, sub) {
			return true
		}
	}
	return false
}

func TestAppCoverageReasons(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newAdvEnv(t, true)
	// Nothing fetched yet: not covered, with the reason.
	if v := e.views(t, "ok"); v.Covered || !hasReason(v, "not fetched yet") || e.notCovered(t, "ok") != 1 {
		t.Fatalf("never fetched: %+v", v)
	}
	if err := e.s.SaveAdvisories(ctx, "glpi-project/glpi", nil); err != nil {
		t.Fatal(err)
	}
	// Zero advisories, fresh, version known, nothing to review: covered.
	if v := e.views(t, "ok"); !v.Covered || len(v.Reasons) != 0 || e.notCovered(t, "ok") != 0 {
		t.Fatalf("zero-match must be covered: %+v", v)
	}
	// Version unknown stays not covered, with its own reason.
	if v := e.views(t, "unk"); v.Covered || !hasReason(v, "version unknown") || e.notCovered(t, "unk") != 1 {
		t.Fatalf("unknown version: %+v", v)
	}
	// A failed fetch keeps the data and the last success; still fresh -> covered.
	*e.clock = e.clock.Add(90 * time.Minute)
	if err := e.s.SaveAdvisoryFailure(ctx, "glpi-project/glpi", "HTTP 403"); err != nil {
		t.Fatal(err)
	}
	src, _ := e.s.AdvisorySources(ctx)
	if s := src["glpi-project/glpi"]; s.OK || s.LastOK == "" || s.Error != "HTTP 403" {
		t.Fatalf("source: %+v", s)
	}
	if v := e.views(t, "ok"); !v.Covered {
		t.Fatalf("within 2 x interval a failed retry must not uncover: %+v", v)
	}
	// 2 x interval after the last success: stale -> not covered, says when.
	*e.clock = e.clock.Add(31 * time.Minute)
	v := e.views(t, "ok")
	if v.Covered || !hasReason(v, "advisories stale, last success 2026-11-08T12:00:00Z") || e.notCovered(t, "ok") != 1 {
		t.Fatalf("stale: %+v", v)
	}
	// A fresh success covers it again; review items uncover it.
	if err := e.s.SaveAdvisories(ctx, "glpi-project/glpi", nil); err != nil {
		t.Fatal(err)
	}
	if err := e.s.SaveAdvisoryMatches(ctx, nil, []ReviewItem{{Host: "ok", App: "glpi/glpi", Version: "10.0.11", GHSA: "GHSA-aaaa-bbbb-cccc", Reason: "range", Title: "t"}}); err != nil {
		t.Fatal(err)
	}
	if v := e.views(t, "ok"); v.Covered || !hasReason(v, "needs review") || len(v.Review) != 1 || e.notCovered(t, "ok") != 1 {
		t.Fatalf("review: %+v", v)
	}
	if err := e.s.SaveAdvisoryMatches(ctx, nil, nil); err != nil {
		t.Fatal(err)
	}
	if v := e.views(t, "ok"); !v.Covered {
		t.Fatalf("review gone: %+v", v)
	}
	// Mapping removed: not configured.
	e.s.SetAdvisoryPolicy(AdvisoryPolicy{Enabled: true, Interval: time.Hour, Apps: map[string]string{}})
	if v := e.views(t, "ok"); v.Covered || !hasReason(v, "not configured") {
		t.Fatalf("unmapped: %+v", v)
	}
}

func TestAppCoverageDisabled(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newAdvEnv(t, false)
	if err := e.s.SaveAdvisories(ctx, "glpi-project/glpi", nil); err != nil {
		t.Fatal(err)
	}
	if v := e.views(t, "ok"); v.Covered || !hasReason(v, "not configured") || e.notCovered(t, "ok") != 1 {
		t.Fatalf("feature disabled must never cover: %+v", v)
	}
}

func advFinding(host, id string) Finding {
	return Finding{Host: host, Pkg: "glpi/glpi", Installed: "10.0.11", Path: appPath, VulnID: id, Severity: "HIGH",
		FixedVersion: "10.0.28", Status: "affected", Title: "t", URL: "https://github.com/glpi-project/glpi/security/advisories/" + id}
}

func TestAdvisoryFindingsSurviveTrivyRescan(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newAdvEnv(t, true)
	s := e.s
	if err := s.SaveAdvisories(ctx, "glpi-project/glpi", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveAdvisoryMatches(ctx, []Finding{advFinding("ok", "CVE-2026-1")}, nil); err != nil {
		t.Fatal(err)
	}
	deb := Finding{Pkg: "bash", Installed: "5", VulnID: "CVE-D", Severity: "LOW", Status: "affected"}
	// A Trivy rescan (with and without language inventory) neither deletes nor duplicates them,
	// even if an engine handed over a finding of that ecosystem.
	dup := advFinding("ok", "CVE-2026-1")
	dup.Ecosystem = EcoGitHubRepo
	for i, save := range []func(context.Context, string, string, string, []Finding) error{s.SaveScan, s.SaveScanKeepLang, s.SaveScan} {
		if err := save(ctx, "ok", "h", "db", []Finding{deb, dup}); err != nil {
			t.Fatal(err)
		}
		fs, total, err := s.ListFindings(ctx, "ok", "", 10)
		if err != nil || total != 2 {
			t.Fatalf("round %d: total=%d %+v %v", i, total, fs, err)
		}
	}
	st, err := s.HostStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range st {
		if h.Name == "ok" && (h.Findings == nil || h.Findings.High != 1 || h.Findings.Low != 1) {
			t.Fatalf("status counts: %+v", h.Findings)
		}
	}
	// The matcher replaces them: vanishes when out of range / withdrawn / app gone.
	if err := s.SaveAdvisoryMatches(ctx, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, total, _ := s.ListFindings(ctx, "ok", "", 10); total != 1 {
		t.Fatalf("advisory finding did not vanish: total=%d", total)
	}
	// A host whose inventory is unknown keeps its last known advisory findings.
	if err := s.SaveAdvisoryMatches(ctx, []Finding{advFinding("ok", "CVE-2026-1")}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "ok", ZabbixID: "ok"}}); err != nil { // no lang item
		t.Fatal(err)
	}
	if err := s.SaveAdvisoryMatches(ctx, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, total, _ := s.ListFindings(ctx, "ok", "", 10); total != 2 {
		t.Fatalf("last known advisory finding must stay while the inventory is unknown: total=%d", total)
	}
	// A host that is gone loses them.
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "other", ZabbixID: "o"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveAdvisoryMatches(ctx, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, total, _ := s.ListFindings(ctx, "ok", "", 10); total != 1 { // only the deb finding stays until PruneScans
		t.Fatalf("total=%d", total)
	}
}

func TestAdvisoryFindingsNeverBecomeProposals(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	f := advFinding("a", "CVE-2026-9")
	if err := e.s.SaveAdvisoryMatches(ctx, []Finding{f}, nil); err != nil {
		t.Fatal(err)
	}
	e.scan(t, "a") // a Trivy scan without findings, then the sync
	if ps, _ := e.s.ListProposals(ctx, 10); len(ps) != 0 {
		t.Fatalf("advisory finding created a proposal: %+v", ps)
	}
	// With a deb finding the proposal targets that one only.
	e.scan(t, "a", fnd("CVE-D1", "HIGH", "6"))
	p := e.only(t)
	if len(p.Targets) != 1 || p.Targets[0].VulnID != "CVE-D1" {
		t.Fatalf("targets must be deb only: %+v", p.Targets)
	}
}

func TestPruneAdvisories(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newAdvEnv(t, true)
	s := e.s
	for _, r := range []string{"a/one", "b/two"} {
		if err := s.SaveAdvisories(ctx, r, []Advisory{{Repo: r, GHSA: "GHSA-aaaa-bbbb-cccc", Severity: "HIGH", Vulns: []AdvisoryVuln{{Range: "< 1", Patched: "1"}}}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.PruneAdvisories(ctx, []string{"a/one"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.RepoAdvisories(ctx, "b/two"); len(got) != 0 {
		t.Fatalf("unmapped repo kept: %+v", got)
	}
	got, _ := s.RepoAdvisories(ctx, "a/one")
	if len(got) != 1 || got[0].Vulns[0].Patched != "1" {
		t.Fatalf("mapped repo lost: %+v", got)
	}
	if err := s.SaveAdvisoryMatches(ctx, []Finding{advFinding("ok", "X")}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.PruneAdvisories(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, total, _ := s.ListFindings(ctx, "", "", 10); total != 0 {
		t.Fatalf("disabled feature left findings: %d", total)
	}
	if src, _ := s.AdvisorySources(ctx); len(src) != 0 {
		t.Fatalf("sources: %+v", src)
	}
}
