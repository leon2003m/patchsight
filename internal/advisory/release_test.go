package advisory

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"patchsight/internal/notify"
	"patchsight/internal/store"
)

type fakeRel struct {
	rels  []Release
	tags  []string
	err   error
	calls int
}

func (f *fakeRel) Releases(context.Context, string) ([]Release, error) {
	f.calls++
	return f.rels, f.err
}
func (f *fakeRel) Tags(context.Context, string) ([]string, error) { return f.tags, f.err }

type capture struct {
	msgs []notify.Message
	fail bool
}

func (c *capture) Send(_ context.Context, m notify.Message) error {
	if c.fail {
		return errors.New("down")
	}
	c.msgs = append(c.msgs, m)
	return nil
}

func TestReleasesFromAPIIgnoreDraftsAndPrereleases(t *testing.T) {
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/o/r/releases":
			_, _ = io.WriteString(w, `[
{"tag_name":"11.0.0-rc1","draft":false,"prerelease":true},
{"tag_name":"10.0.99","draft":true,"prerelease":false},
{"tag_name":"10.0.12","draft":false,"prerelease":false},
{"tag_name":"9.5.20","draft":false,"prerelease":false},
{"tag_name":"../x","draft":false,"prerelease":false},
{"tag_name":"11.0.1-beta","draft":false,"prerelease":false}]`)
		case "/repos/o/notags/releases":
			_, _ = io.WriteString(w, `[]`)
		case "/repos/o/notags/tags":
			_, _ = io.WriteString(w, `[{"name":"nightly"},{"name":"v2.1.0"},{"name":"v2.3.0-rc1"},{"name":"v2.2.5"},{"name":"junk/../x"}]`)
		case "/repos/o/draftsonly/releases":
			_, _ = io.WriteString(w, `[{"tag_name":"5.0.0","draft":true,"prerelease":false}]`)
		case "/repos/o/draftsonly/tags":
			_, _ = io.WriteString(w, `[{"name":"4.9.0"}]`)
		default:
			http.NotFound(w, r)
		}
	}), "")
	ctx := context.Background()
	// the highest stable release wins: not the newest by date, not a draft, not a prerelease
	if v, src, err := latestVersion(ctx, c, "o/r"); err != nil || v != "10.0.12" || src != "release" {
		t.Errorf("releases: %q %q %v", v, src, err)
	}
	// no releases: the highest version-like stable tag
	if v, src, err := latestVersion(ctx, c, "o/notags"); err != nil || v != "v2.2.5" || src != "tag" {
		t.Errorf("tag fallback: %q %q %v", v, src, err)
	}
	// only a draft: it is ignored, the tag is used
	if v, src, err := latestVersion(ctx, c, "o/draftsonly"); err != nil || v != "4.9.0" || src != "tag" {
		t.Errorf("drafts only: %q %q %v", v, src, err)
	}
	if _, _, err := latestVersion(ctx, c, "o/missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing repository: %v", err)
	}
}

func TestBehind(t *testing.T) {
	for _, c := range []struct {
		inst, latest string
		want         bool
	}{
		{"10.0.11", "10.0.12", true}, {"10.0.12", "10.0.12", false}, {"10.1.0", "10.0.12", false},
		{"v10.0.11", "10.0.12", true}, {"unknown", "10.0.12", false}, {"dev-main", "1.0", false}, {"11.0.0-rc1", "11.0.0", true},
	} {
		if got := Behind(c.inst, c.latest); got != c.want {
			t.Errorf("Behind(%q,%q)=%v", c.inst, c.latest, got)
		}
	}
}

func updater(st *store.Store, gh ReleaseAPI, clock *time.Time, targets ...UpdateTarget) *Updater {
	return &Updater{GitHub: gh, Store: st, Targets: targets, PublicURL: "https://pw.example", Interval: time.Hour, Log: discard,
		now: func() time.Time { return *clock }}
}

func TestUpdateNoticeOncePerVersionAcrossRestart(t *testing.T) {
	ctx := context.Background()
	pol := detectPolicy
	pol.Apps = map[string]string{"acme/app": "acme/app"}
	st, clock := detectStore(t, pol, appSnap("h1", "acme/app", "1.0.0"), appSnap("h2", "acme/app", "1.0.0"), appSnap("h3", "acme/app", "1.2.0"))
	gh := &fakeRel{rels: []Release{{Tag: "1.2.0"}}}
	chat := &capture{}
	u := updater(st, gh, clock, UpdateTarget{Name: "matrix", Sender: chat})
	u.Once(ctx)
	if len(chat.msgs) != 1 {
		t.Fatalf("messages: %+v", chat.msgs)
	}
	m := chat.msgs[0]
	if !strings.Contains(m.Title, "acme/app 1.2.0") || !strings.Contains(m.Title, "2 host(s)") || !strings.Contains(m.Text, "not a security finding") ||
		!strings.Contains(m.Text, "1.0.0 (2)") || m.Severity != notify.SevInfo {
		t.Errorf("message: %+v", m)
	}
	// the UI view: update info, but coverage and findings are untouched
	d, _, _ := st.GetHost(ctx, "h1")
	v := d.AppViews[0]
	if v.Release == nil || v.Release.Latest != "1.2.0" || v.Covered || len(v.Findings) != 0 || len(v.Review) != 0 {
		t.Errorf("view: %+v", v)
	}
	for _, r := range v.Reasons {
		if strings.Contains(r, "update") {
			t.Errorf("an update notice became a coverage reason: %q", r)
		}
	}
	// same version again: not resent. A brand-new Updater (restart) does not resend either.
	*clock = clock.Add(2 * time.Hour)
	u.Once(ctx)
	u2 := updater(st, gh, clock, UpdateTarget{Name: "matrix", Sender: chat})
	u2.Once(ctx)
	if len(chat.msgs) != 1 {
		t.Fatalf("resent: %d messages", len(chat.msgs))
	}
	// a newer version is announced once more
	gh.rels = []Release{{Tag: "1.3.0"}, {Tag: "1.2.0"}}
	*clock = clock.Add(2 * time.Hour)
	u2.Once(ctx)
	if len(chat.msgs) != 2 || !strings.Contains(chat.msgs[1].Title, "1.3.0") || !strings.Contains(chat.msgs[1].Title, "3 host(s)") {
		t.Errorf("new version: %+v", chat.msgs)
	}
	// a failing target does not mark the notice as sent: it is retried
	down := &capture{fail: true}
	gh.rels = []Release{{Tag: "1.4.0"}}
	*clock = clock.Add(2 * time.Hour)
	u3 := updater(st, gh, clock, UpdateTarget{Name: "rc", Sender: down})
	u3.Once(ctx)
	down.fail = false
	u3.Once(ctx)
	if len(down.msgs) != 1 {
		t.Errorf("retry after a failed send: %d", len(down.msgs))
	}
}

func TestUpdateCheckIntervalAndRateLimit(t *testing.T) {
	ctx := context.Background()
	pol := detectPolicy
	pol.Apps = map[string]string{"acme/app": "acme/app"}
	st, clock := detectStore(t, pol, appSnap("h1", "acme/app", "1.0.0"))
	gh := &fakeRel{rels: []Release{{Tag: "1.2.0"}}}
	u := updater(st, gh, clock)
	u.Once(ctx)
	u.Once(ctx)
	if gh.calls != 1 {
		t.Errorf("checked %d times within the interval", gh.calls)
	}
	*clock = clock.Add(2 * time.Hour)
	gh.err = ErrRateLimited
	u.Once(ctx)
	u.Once(ctx)
	if gh.calls != 2 {
		t.Errorf("did not pause after a rate limit: %d calls", gh.calls)
	}
	// a failed check keeps the last known release
	if rel, _ := st.Releases(ctx); rel["acme/app"].Latest != "1.2.0" {
		t.Errorf("last known release lost: %+v", rel)
	}
}

func TestUpdateNoticeTenantRouting(t *testing.T) {
	ctx := context.Background()
	pol := detectPolicy
	pol.Apps = map[string]string{"acme/app": "acme/app"}
	mk := func(host, tenant string) store.HostSnapshot {
		s := appSnap(host, "acme/app", "1.0.0")
		s.TenantID = tenant
		return s
	}
	amb := mk("amb", "")
	amb.Ambiguous = true
	st, clock := detectStore(t, pol, mk("a1", "a"), mk("a2", "a"), mk("b1", "b"), mk("none", ""), amb)
	g, ta, tb, tc := &capture{}, &capture{}, &capture{}, &capture{}
	updater(st, &fakeRel{rels: []Release{{Tag: "2.0.0"}}}, clock,
		UpdateTarget{Name: "global", Sender: g},
		UpdateTarget{Name: "a", Sender: ta, Tenant: "a"},
		UpdateTarget{Name: "b", Sender: tb, Tenant: "b"},
		UpdateTarget{Name: "c", Sender: tc, Tenant: "c"}).Once(ctx)
	if len(g.msgs) != 1 || !strings.Contains(g.msgs[0].Title, "5 host(s)") {
		t.Errorf("global: %+v", g.msgs)
	}
	if len(ta.msgs) != 1 || !strings.Contains(ta.msgs[0].Title, "2 host(s)") || strings.Contains(ta.msgs[0].Link, "b1") {
		t.Errorf("tenant a: %+v", ta.msgs)
	}
	if len(tb.msgs) != 1 || !strings.Contains(tb.msgs[0].Title, "1 host(s)") || !strings.HasSuffix(tb.msgs[0].Link, "/hosts/b1/software?origin=php") {
		t.Errorf("tenant b: %+v", tb.msgs)
	}
	if len(tc.msgs) != 0 {
		t.Errorf("tenant c has no hosts and must hear nothing: %+v", tc.msgs)
	}
	for _, m := range append(append([]notify.Message{}, ta.msgs...), tb.msgs...) {
		for _, bad := range []string{"none", "amb"} {
			if strings.Contains(m.Title+m.Text+m.Link, bad) {
				t.Errorf("a tenant message names %q: %+v", bad, m)
			}
		}
	}
}

func TestLoopReadsConfirmedMappingsAndConfigWins(t *testing.T) {
	ctx := context.Background()
	pol := detectPolicy
	pol.Apps = map[string]string{"cfg/app": "cfg/repo"}
	st, clock := detectStore(t, pol, appSnap("h1", "acme/app", "1.2.3"), appSnap("h2", "cfg/app", "1.0.0"))
	gh := good()
	newDetector(st, gh, clock).Once(ctx)
	if err := st.ConfirmAppRepo(ctx, store.AllScope, "admin", "h1", "acme/app", "acme/app"); err != nil {
		t.Fatal(err)
	}
	var fetched []string
	ft := fetcherFunc(func(repo string) { fetched = append(fetched, repo) })
	l := &Loop{Fetcher: ft, Store: st, Apps: []App{{Name: "cfg/app", Repo: "cfg/repo"}}, Interval: time.Hour, Log: discard, now: func() time.Time { return *clock }}
	l.Once(ctx)
	if strings.Join(sortedCopy(fetched), ",") != "acme/app,cfg/repo" {
		t.Errorf("fetched %v: the loop must read the confirmed mapping next to the config", fetched)
	}
}

type fetcherFunc func(repo string)

func (f fetcherFunc) Fetch(_ context.Context, repo string) ([]store.Advisory, error) {
	f(repo)
	return nil, nil
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

// A bug-fix release is never announced and sets no state: a later feature
// release is announced once, and only once.
func TestUpdateNoticeSkipsBugfixKeepsStateCorrect(t *testing.T) {
	ctx := context.Background()
	pol := detectPolicy
	pol.Apps = map[string]string{"acme/app": "acme/app"}
	st, clock := detectStore(t, pol, appSnap("h1", "acme/app", "1.2.0"), appSnap("h2", "acme/app", "1.2.3"))
	gh := &fakeRel{rels: []Release{{Tag: "1.2.4"}}}
	chat := &capture{}
	u := updater(st, gh, clock, UpdateTarget{Name: "matrix", Sender: chat})
	u.Once(ctx)
	if len(chat.msgs) != 0 {
		t.Fatalf("a bug-fix release was announced: %+v", chat.msgs)
	}
	if done, _ := st.UpdateNotified(ctx, "matrix", "acme/app", "1.2.4"); done {
		t.Error("a skipped bug-fix release left state")
	}
	// the feature release comes: announced, with the label, for both hosts
	gh.rels = []Release{{Tag: "1.3.0"}, {Tag: "1.2.4"}}
	*clock = clock.Add(2 * time.Hour)
	u.Once(ctx)
	if len(chat.msgs) != 1 || !strings.HasPrefix(chat.msgs[0].Title, "Feature release available: acme/app 1.3.0") || !strings.Contains(chat.msgs[0].Title, "2 host(s)") {
		t.Fatalf("feature release: %+v", chat.msgs)
	}
	// and not twice
	*clock = clock.Add(2 * time.Hour)
	u.Once(ctx)
	if len(chat.msgs) != 1 {
		t.Errorf("announced twice: %d", len(chat.msgs))
	}
	// a following bug-fix release of the new branch is silent too
	gh.rels = []Release{{Tag: "1.3.1"}}
	*clock = clock.Add(2 * time.Hour)
	u.Once(ctx)
	if len(chat.msgs) != 1 {
		t.Errorf("bug-fix after feature: %d messages", len(chat.msgs))
	}
}

// Only the hosts with a feature gap are counted: a host that is one patch
// behind is not in the notice.
func TestUpdateNoticeCountsOnlyNotableHosts(t *testing.T) {
	ctx := context.Background()
	pol := detectPolicy
	pol.Apps = map[string]string{"acme/app": "acme/app"}
	st, clock := detectStore(t, pol, appSnap("old", "acme/app", "1.1.0"), appSnap("patch", "acme/app", "1.2.0"))
	chat := &capture{}
	updater(st, &fakeRel{rels: []Release{{Tag: "1.2.1"}}}, clock, UpdateTarget{Name: "m", Sender: chat}).Once(ctx)
	if len(chat.msgs) != 1 || !strings.Contains(chat.msgs[0].Title, "1 host(s)") || strings.Contains(chat.msgs[0].Text, "1.2.0") {
		t.Errorf("notice: %+v", chat.msgs)
	}
	if !strings.HasSuffix(chat.msgs[0].Link, "/hosts/old/software?origin=php") {
		t.Errorf("link: %q", chat.msgs[0].Link)
	}
}

// A release that fixes a known advisory of the installed version is labelled
// as a security release, even when it is only a patch release.
func TestUpdateNoticeSecurityRelease(t *testing.T) {
	ctx := context.Background()
	pol := detectPolicy
	pol.Apps = map[string]string{"acme/app": "acme/app"}
	st, clock := detectStore(t, pol, appSnap("h1", "acme/app", "1.2.0"))
	if err := st.SaveAdvisoryMatches(ctx, []store.Finding{{Host: "h1", Ecosystem: store.EcoGitHubRepo, Pkg: "acme/app", Installed: "1.2.0",
		Path: "/var/www/x/vendor/composer/installed.php", VulnID: "CVE-2026-1", Severity: "HIGH", FixedVersion: "1.2.1", Status: "affected", Title: "t"}}, nil); err != nil {
		t.Fatal(err)
	}
	chat := &capture{}
	updater(st, &fakeRel{rels: []Release{{Tag: "1.2.1"}}}, clock, UpdateTarget{Name: "m", Sender: chat}).Once(ctx)
	if len(chat.msgs) != 1 || !strings.HasPrefix(chat.msgs[0].Title, "Security release available: acme/app 1.2.1") || !strings.Contains(chat.msgs[0].Text, "CVE scanner") {
		t.Errorf("security notice: %+v", chat.msgs)
	}
}

// latestVersion is the newest stable version and its source, without the release list.
func latestVersion(ctx context.Context, gh ReleaseAPI, repo string) (latest, source string, err error) {
	latest, source, _, err = readReleases(ctx, gh, repo)
	return
}
