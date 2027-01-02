package advisory

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func adv(id, cve string, vulns ...store.AdvisoryVuln) store.Advisory {
	return store.Advisory{Repo: "glpi-project/glpi", GHSA: id, CVE: cve, Summary: "title " + id, Severity: "HIGH",
		URL: "https://github.com/glpi-project/glpi/security/advisories/" + id, Vulns: vulns}
}

func vu(rng, patched string) store.AdvisoryVuln {
	return store.AdvisoryVuln{Range: rng, Patched: patched}
}

func TestMatchApp(t *testing.T) {
	app := store.AppInstance{Host: "h", Name: "glpi/glpi", Version: "10.0.11", Path: "/p/installed.php"}
	affected := adv("GHSA-aaaa-bbbb-cccc", "CVE-2026-1", vu(">= 9.2.0, < 11.0.0", "10.0.28"), vu(">= 11.0.0", "11.0.10"))
	other := adv("GHSA-2222-3333-4444", "", vu(">= 11.0.0", "11.0.10"))
	// OR over ranges: an unparseable one does not hide a range that matches.
	mixedHit := adv("GHSA-5555-6666-7777", "", vu("garbage", ""), vu("< 10.1", "10.0.12"))
	mixedMiss := adv("GHSA-8888-9999-cccc", "", vu("garbage", ""), vu(">= 11", "11.0.1"))
	noRange := adv("GHSA-dddd-eeee-ffff", "")
	emptyRange := adv("GHSA-gggg-hhhh-jjjj", "", vu("", ""))
	unkSev := adv("GHSA-kkkk-mmmm-nnnn", "", vu("< 11", ""))
	unkSev.Severity = "UNKNOWN"

	fs, rs := MatchApp(app, []store.Advisory{affected, other, mixedHit, mixedMiss, noRange, emptyRange, unkSev})
	ids := map[string]store.Finding{}
	for _, f := range fs {
		ids[f.VulnID] = f
		if f.Ecosystem != store.EcoGitHubRepo || f.Host != "h" || f.Pkg != "glpi/glpi" || f.Installed != "10.0.11" || f.Path != "/p/installed.php" || f.Status != "affected" {
			t.Errorf("finding fields: %+v", f)
		}
	}
	if len(fs) != 3 || ids["CVE-2026-1"].FixedVersion != "10.0.28" || ids["CVE-2026-1"].Title != "title GHSA-aaaa-bbbb-cccc" ||
		ids["GHSA-5555-6666-7777"].FixedVersion != "10.0.12" || ids["GHSA-kkkk-mmmm-nnnn"].Severity != "UNKNOWN" || ids["GHSA-kkkk-mmmm-nnnn"].FixedVersion != "" {
		t.Errorf("findings: %+v", fs)
	}
	reasons := map[string]string{}
	for _, r := range rs {
		reasons[r.GHSA] = r.Reason
	}
	if len(rs) != 3 || reasons["GHSA-8888-9999-cccc"] != reasonRange || reasons["GHSA-dddd-eeee-ffff"] != reasonNoRange || reasons[emptyRange.GHSA] != reasonRange {
		t.Errorf("review: %+v", rs)
	}
	if _, ok := ids["GHSA-2222-3333-4444"]; ok {
		t.Error("an advisory for 11.x matched 10.0.11")
	}

	// Installed version that cannot be compared: every advisory needs review, none is dropped.
	bad := app
	bad.Version = "10.x-custom"
	fs, rs = MatchApp(bad, []store.Advisory{affected, other})
	if len(fs) != 0 || len(rs) != 2 || rs[0].Reason != reasonInstalled {
		t.Errorf("unparseable installed: %+v %+v", fs, rs)
	}
	if fs, rs = MatchApp(bad, nil); len(fs) != 0 || len(rs) != 1 || rs[0].GHSA != "" {
		t.Errorf("unparseable installed, no advisories: %+v %+v", fs, rs)
	}
	// Unknown version: no matching at all (coverage says "version unknown").
	unk := app
	unk.Version = "unknown"
	if fs, rs = MatchApp(unk, []store.Advisory{affected}); fs != nil || rs != nil {
		t.Errorf("unknown: %+v %+v", fs, rs)
	}
}

type fakeFetcher struct {
	advs  []store.Advisory
	err   error
	calls int
}

func (f *fakeFetcher) Fetch(_ context.Context, _ string) ([]store.Advisory, error) {
	f.calls++
	return f.advs, f.err
}

type env struct {
	st    *store.Store
	f     *fakeFetcher
	l     *Loop
	clock *time.Time
}

func appHost(version string) store.HostSnapshot {
	h := store.HostSnapshot{Name: "web1", ZabbixID: "1", Origin: &inventory.Origins{Known: true},
		Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{}, ContainersKnown: true,
		Lang: &inventory.LangScan{GeneratedAt: time.Now()}}
	if version != "" {
		h.Lang.Packages = []inventory.LangPackage{{Ecosystem: "composer", Name: "glpi/glpi", Version: version,
			Path: "/var/www/glpi/vendor/composer/installed.php", Count: 1}}
	}
	return h
}

func newEnv(t *testing.T) *env {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	clock := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	st.SetClock(func() time.Time { return clock })
	apps := []App{{Name: "glpi/glpi", Repo: "glpi-project/glpi"}}
	st.SetAdvisoryPolicy(store.AdvisoryPolicy{Enabled: true, Interval: time.Hour, Apps: map[string]string{"glpi/glpi": "glpi-project/glpi"}})
	if err := st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{appHost("10.0.11")}); err != nil {
		t.Fatal(err)
	}
	f := &fakeFetcher{}
	l := &Loop{Fetcher: f, Store: st, Apps: apps, Interval: time.Hour, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		now: func() time.Time { return clock }}
	return &env{st, f, l, &clock}
}

func (e *env) state(t *testing.T) (findings int, view store.AppView) {
	t.Helper()
	ctx := context.Background()
	_, n, err := e.st.ListFindings(ctx, "web1", "", 100)
	if err != nil {
		t.Fatal(err)
	}
	d, ok, err := e.st.GetHost(ctx, "web1")
	if err != nil || !ok {
		t.Fatal(err)
	}
	if len(d.AppViews) == 1 {
		view = d.AppViews[0]
	}
	return n, view
}

func TestLoopLifecycle(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	hit := adv("GHSA-aaaa-bbbb-cccc", "CVE-2026-1", vu(">= 9.2.0, < 10.0.28", "10.0.28"))
	miss := adv("GHSA-2222-3333-4444", "", vu(">= 11.0.0", "11.0.10"))
	bad := adv("GHSA-5555-6666-7777", "", vu("???", ""))

	// First round: one finding, one review item -> not covered.
	e.f.advs = []store.Advisory{hit, miss, bad}
	e.l.Once(ctx)
	if n, v := e.state(t); n != 1 || v.Covered || len(v.Review) != 1 || len(v.Findings) != 1 || v.Findings[0].FixedVersion != "10.0.28" {
		t.Fatalf("round 1: n=%d %+v", n, v)
	}
	// Once per interval: a second Once does not fetch again.
	e.l.Once(ctx)
	if e.f.calls != 1 {
		t.Fatalf("fetched %d times within one interval", e.f.calls)
	}
	// A Trivy rescan leaves the advisory findings alone.
	if err := e.st.SaveScan(ctx, "web1", "h", "db", nil); err != nil {
		t.Fatal(err)
	}
	if n, _ := e.state(t); n != 1 {
		t.Fatalf("Trivy rescan changed advisory findings: %d", n)
	}

	// The bad range is fixed upstream: nothing to review, one finding -> covered.
	*e.clock = e.clock.Add(time.Hour)
	e.f.advs = []store.Advisory{hit, miss}
	e.l.Once(ctx)
	if n, v := e.state(t); n != 1 || !v.Covered {
		t.Fatalf("round 2: n=%d %+v", n, v)
	}

	// A failed fetch (rate limit) keeps the advisories and findings and records the error.
	*e.clock = e.clock.Add(time.Hour)
	e.f.advs, e.f.err = nil, errors.New("github: rate limited or forbidden (HTTP 403)")
	e.l.Once(ctx)
	src, _ := e.st.AdvisorySources(ctx)
	if s := src["glpi-project/glpi"]; s.OK || s.Error == "" || s.LastOK == "" {
		t.Fatalf("source: %+v", s)
	}
	if n, v := e.state(t); n != 1 || !v.Covered {
		t.Fatalf("round 3 (error): n=%d %+v", n, v)
	}
	// ... but not forever: after 2 x interval without success it is stale -> not covered.
	*e.clock = e.clock.Add(time.Hour)
	e.l.Once(ctx)
	if n, v := e.state(t); n != 1 || v.Covered || len(v.Reasons) != 1 {
		t.Fatalf("round 4 (stale): n=%d %+v", n, v)
	}

	// Recovery, then the advisory is withdrawn: the finding vanishes.
	e.f.err, e.f.advs = nil, []store.Advisory{miss}
	*e.clock = e.clock.Add(time.Hour)
	e.l.Once(ctx)
	if n, v := e.state(t); n != 0 || !v.Covered {
		t.Fatalf("withdrawn: n=%d %+v", n, v)
	}

	// The advisory is back; the host updates out of range: the finding vanishes.
	e.f.advs = []store.Advisory{hit, miss}
	*e.clock = e.clock.Add(time.Hour)
	e.l.Once(ctx)
	if n, _ := e.state(t); n != 1 {
		t.Fatalf("back: n=%d", n)
	}
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{appHost("10.0.28")}); err != nil {
		t.Fatal(err)
	}
	e.l.Once(ctx)
	if n, v := e.state(t); n != 0 || !v.Covered {
		t.Fatalf("out of range: n=%d %+v", n, v)
	}

	// Back in range, then the host no longer has the application.
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{appHost("10.0.11")}); err != nil {
		t.Fatal(err)
	}
	e.l.Once(ctx)
	if n, _ := e.state(t); n != 1 {
		t.Fatalf("n=%d", n)
	}
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{appHost("")}); err != nil {
		t.Fatal(err)
	}
	e.l.Once(ctx)
	if n, _ := e.state(t); n != 0 {
		t.Fatalf("app gone: n=%d", n)
	}

	// Mapping removed: findings, advisories and fetch state go; the app is "not configured".
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{appHost("10.0.11")}); err != nil {
		t.Fatal(err)
	}
	e.l.Once(ctx)
	if n, _ := e.state(t); n != 1 {
		t.Fatalf("n=%d", n)
	}
	e.l.Apps = []App{{Name: "other/app", Repo: "o/r"}}
	e.st.SetAdvisoryPolicy(store.AdvisoryPolicy{Enabled: true, Interval: time.Hour, Apps: map[string]string{"other/app": "o/r"}})
	e.f.advs = nil
	e.l.Once(ctx)
	n, v := e.state(t)
	if n != 0 || v.Covered || len(v.Reasons) == 0 || v.Reasons[0] != "not configured" {
		t.Fatalf("unmapped: n=%d %+v", n, v)
	}
	if got, _ := e.st.RepoAdvisories(ctx, "glpi-project/glpi"); len(got) != 0 {
		t.Fatalf("advisories of an unmapped repo kept: %+v", got)
	}
}

func TestLoopVersionUnknownAndFirstFailure(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{appHost("unknown")}); err != nil {
		t.Fatal(err)
	}
	e.f.advs = []store.Advisory{adv("GHSA-aaaa-bbbb-cccc", "", vu("< 99", ""))}
	e.l.Once(ctx)
	if n, v := e.state(t); n != 0 || v.Covered || len(v.Reasons) != 1 || v.Reasons[0] != "version unknown" {
		t.Fatalf("unknown version: n=%d %+v", n, v)
	}
	// Never succeeded: not covered, no data.
	e2 := newEnv(t)
	e2.f.err = errors.New("github: HTTP 500")
	e2.l.Once(ctx)
	if n, v := e2.state(t); n != 0 || v.Covered || len(v.Reasons) != 1 {
		t.Fatalf("never fetched: n=%d %+v", n, v)
	}
}

func TestLoopDisabledStateIsNeverCovered(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.f.advs = nil
	e.l.Once(ctx)
	if _, v := e.state(t); !v.Covered {
		t.Fatalf("setup: %+v", v)
	}
	e.st.SetAdvisoryPolicy(store.AdvisoryPolicy{})
	if _, v := e.state(t); v.Covered {
		t.Fatalf("feature disabled but covered: %+v", v)
	}
}

// A git checkout with a GitHub origin is a software module that needs no mapping: the loop fetches the advisories of its
// repository, matches the tag at HEAD, and the module is covered. A month tag cannot be compared: it stays in review.
func TestLoopGitCheckoutModule(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	h := appHost("")
	h.Name, h.ZabbixID = "web1", "1"
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{h}); err != nil {
		t.Fatal(err)
	}
	co := func(path, repo, tag string) inventory.GitCheckout {
		return inventory.GitCheckout{Path: path, Remote: "https://github.com/" + repo + ".git", Head: "0123456789abcdef", Describe: tag, CommitDate: "2026-11-01"}
	}
	if err := e.st.RecordGitCheckouts(ctx, "web1", []inventory.GitCheckout{co("/opt/tool", "acme/tool", "v1.2.3"), co("/opt/mail", "acme/mail", "2026-11b")}, *e.clock); err != nil {
		t.Fatal(err)
	}
	e.f.advs = []store.Advisory{{Repo: "acme/tool", GHSA: "GHSA-aaaa-bbbb-cccc", CVE: "CVE-2026-9", Summary: "t", Severity: "HIGH",
		URL: "https://github.com/acme/tool/security/advisories/GHSA-aaaa-bbbb-cccc", Vulns: []store.AdvisoryVuln{{Range: "< 1.3.0", Patched: "1.3.0"}}}}
	e.l.Once(ctx)
	if e.f.calls != 3 { // the configured application and the two checkouts
		t.Fatalf("fetched %d repositories, want 3", e.f.calls)
	}
	ms, err := e.st.SoftwareModulesScoped(ctx, store.AllScope, "web1")
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]store.SoftwareModule{}
	for _, m := range ms {
		by[m.Identity] = m
	}
	if m := by["acme/tool"]; m.Coverage != store.ModCovered || m.Open != 1 {
		t.Errorf("tool: %+v", m)
	}
	// the month tag has the same advisory list (the fake returns it for every repo): undecidable, so not covered
	if m := by["acme/mail"]; m.Coverage != store.ModNotCovered || m.Open != 0 {
		t.Errorf("mail: %+v", m)
	}
	// the checkout is gone: the finding is gone with the next round
	if err := e.st.RecordGitCheckouts(ctx, "web1", nil, *e.clock); err != nil {
		t.Fatal(err)
	}
	*e.clock = e.clock.Add(time.Hour)
	e.l.Once(ctx)
	if _, n, err := e.st.ListFindings(ctx, "web1", "", 100); err != nil || n != 0 {
		t.Errorf("findings after the checkout is gone: %d %v", n, err)
	}
}
