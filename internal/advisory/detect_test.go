package advisory

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/llm"
	"patchsight/internal/store"
)

var discard = slog.New(slog.NewTextHandler(io.Discard, nil))

// fakeGH answers the detection calls from maps; anything not listed is "not found".
type fakeGH struct {
	repos    map[string]RepoInfo
	tags     map[string]bool   // "owner/name@tag"
	composer map[string]string // "owner/name@ref" -> composer name
	search   map[string][]string
	rate     bool
	calls    []string
}

func (f *fakeGH) Repo(_ context.Context, repo string) (RepoInfo, error) {
	f.calls = append(f.calls, "repo "+repo)
	if f.rate {
		return RepoInfo{}, ErrRateLimited
	}
	if r, ok := f.repos[repo]; ok {
		return r, nil
	}
	return RepoInfo{}, ErrNotFound
}

func (f *fakeGH) HasTag(_ context.Context, repo, tag string) (bool, error) {
	f.calls = append(f.calls, "tag "+repo+"@"+tag)
	return f.tags[repo+"@"+tag], nil
}

func (f *fakeGH) ComposerName(_ context.Context, repo, ref string) (string, error) {
	f.calls = append(f.calls, "composer "+repo+"@"+ref)
	if n, ok := f.composer[repo+"@"+ref]; ok {
		return n, nil
	}
	return "", ErrNotFound
}

func (f *fakeGH) SearchRepos(_ context.Context, q string) ([]string, error) {
	f.calls = append(f.calls, "search "+q)
	return f.search[q], nil
}

type fakeAI struct {
	raw   string
	err   error
	calls int
}

func (f *fakeAI) Suggest(context.Context, string) (string, error) { f.calls++; return f.raw, f.err }

type fakePackagist struct{ repo string }

func (f fakePackagist) SourceRepo(context.Context, string) (string, error) { return f.repo, nil }

func appSnap(host, name, version string) store.HostSnapshot {
	return store.HostSnapshot{Name: host, ZabbixID: host, Origin: &inventory.Origins{Known: true},
		Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{}, ContainersKnown: true,
		Lang: &inventory.LangScan{GeneratedAt: time.Now(), Packages: []inventory.LangPackage{{Ecosystem: "composer", Name: name,
			Version: version, Path: "/var/www/x/vendor/composer/installed.php", Count: 1}}}}
}

func detectStore(t *testing.T, pol store.AdvisoryPolicy, snaps ...store.HostSnapshot) (*store.Store, *time.Time) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "d.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	clock := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	st.SetClock(func() time.Time { return clock })
	st.SetAdvisoryPolicy(pol)
	if err := st.ReplaceSnapshot(context.Background(), snaps); err != nil {
		t.Fatal(err)
	}
	return st, &clock
}

var detectPolicy = store.AdvisoryPolicy{Enabled: true, Interval: time.Hour, DetectRepos: true, UpdateCheck: true}

func suggestionsOf(t *testing.T, st *store.Store, host string) []store.RepoSuggestion {
	t.Helper()
	d, ok, err := st.GetHost(context.Background(), host)
	if err != nil || !ok || len(d.AppViews) != 1 {
		t.Fatalf("host %s: %v %v %+v", host, err, ok, d.AppViews)
	}
	return d.AppViews[0].Suggestions
}

func newDetector(st *store.Store, gh RepoAPI, clock *time.Time) *Detector {
	return &Detector{GitHub: gh, Store: st, Interval: time.Hour, Log: discard, now: func() time.Time { return *clock }}
}

// good is a repository that verifies for acme/app 1.2.3.
func good() *fakeGH {
	return &fakeGH{
		repos:    map[string]RepoInfo{"acme/app": {Repo: "acme/app", DefaultBranch: "main"}},
		tags:     map[string]bool{"acme/app@v1.2.3": true},
		composer: map[string]string{"acme/app@v1.2.3": "acme/app", "acme/app@main": "acme/app"},
	}
}

func TestVerification(t *testing.T) {
	cases := []struct {
		name    string
		version string
		mod     func(*fakeGH)
		want    bool   // shown as a suggestion
		tag     string // expected tag state
		arch    bool
	}{
		{"name matches, tag found (v prefix)", "1.2.3", func(*fakeGH) {}, true, store.TagFound, false},
		{"tag without v prefix", "1.2.3", func(g *fakeGH) {
			g.tags = map[string]bool{"acme/app@1.2.3": true}
			g.composer = map[string]string{"acme/app@1.2.3": "acme/app"}
		}, true, store.TagFound, false},
		{"composer name differs", "1.2.3", func(g *fakeGH) { g.composer["acme/app@v1.2.3"] = "acme/other" }, false, "", false},
		{"composer name differs only in case", "1.2.3", func(g *fakeGH) { g.composer["acme/app@v1.2.3"] = "Acme/App" }, false, "", false},
		{"no composer.json", "1.2.3", func(g *fakeGH) { g.composer = nil }, false, "", false},
		{"archived is allowed but flagged", "1.2.3", func(g *fakeGH) {
			g.repos["acme/app"] = RepoInfo{Repo: "acme/app", Archived: true, DefaultBranch: "main"}
		}, true, store.TagFound, true},
		{"no matching tag is flagged, default branch is read", "1.2.3", func(g *fakeGH) { g.tags = nil }, true, store.TagMissing, false},
		{"missing tag and wrong name on the branch", "1.2.3", func(g *fakeGH) { g.tags = nil; g.composer["acme/app@main"] = "x/y" }, false, "", false},
		{"unknown version: no tag lookup", "unknown", func(g *fakeGH) { g.tags = nil }, true, store.TagUnknown, false},
		{"a fork is not verified", "1.2.3", func(g *fakeGH) { g.repos["acme/app"] = RepoInfo{Repo: "acme/app", Fork: true, DefaultBranch: "main"} }, false, "", false},
		{"repository missing", "1.2.3", func(g *fakeGH) { g.repos = nil }, false, "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st, clock := detectStore(t, detectPolicy, appSnap("h1", "acme/app", c.version))
			gh := good()
			c.mod(gh)
			gh.search = map[string][]string{} // nothing else to find
			newDetector(st, gh, clock).Once(context.Background())
			got := suggestionsOf(t, st, "h1")
			if !c.want {
				if len(got) != 0 {
					t.Fatalf("unverified candidate was shown: %+v", got)
				}
				checks, _ := st.AppRepoChecks(context.Background())
				if len(checks) != 1 || checks[0].Unverified == 0 {
					t.Errorf("unverified candidates are not counted: %+v", checks)
				}
				return
			}
			if len(got) != 1 || got[0].Repo != "acme/app" || got[0].TagState != c.tag || got[0].Archived != c.arch || got[0].Source != store.SuggestDirect {
				t.Fatalf("got %+v", got)
			}
			if c.tag == store.TagMissing && got[0].Ref != "main" {
				t.Errorf("without a tag the default branch is read, got ref %q", got[0].Ref)
			}
			if c.tag == store.TagFound && !strings.HasSuffix(got[0].Ref, "1.2.3") {
				t.Errorf("with a tag the tag is read, got ref %q", got[0].Ref)
			}
		})
	}
}

// glpiServer is a fixture of the GitHub API as seen for GLPI: the package
// glpi/glpi does not exist as a repository, packagist does not know it, and
// the search finds glpi-project/glpi (next to a lookalike and a fork).
func glpiServer(t *testing.T) *Client {
	t.Helper()
	comp := func(name string) string {
		return fmt.Sprintf(`{"type":"file","encoding":"base64","content":%q}`, base64.StdEncoding.EncodeToString([]byte(`{"name":"`+name+`","type":"project"}`)))
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/glpi/glpi", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	mux.HandleFunc("/search/repositories", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("q") != "glpi in:name" {
			t.Errorf("search query %q", r.URL.RawQuery)
		}
		_, _ = io.WriteString(w, `{"items":[{"full_name":"someone/glpi-fork"},{"full_name":"glpi-project/glpi"},{"full_name":"x/glpi-plugin"},{"full_name":"../evil"}]}`)
	})
	mux.HandleFunc("/repos/someone/glpi-fork", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"full_name":"someone/glpi-fork","fork":true,"default_branch":"main"}`)
	})
	mux.HandleFunc("/repos/x/glpi-plugin", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"full_name":"x/glpi-plugin","default_branch":"main"}`)
	})
	mux.HandleFunc("/repos/x/glpi-plugin/contents/composer.json", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, comp("x/glpi-plugin")) })
	mux.HandleFunc("/repos/glpi-project/glpi", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"full_name":"glpi-project/glpi","archived":false,"fork":false,"default_branch":"main"}`)
	})
	mux.HandleFunc("/repos/glpi-project/glpi/git/ref/tags/10.0.11", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, `{"ref":"refs/tags/10.0.11"}`) })
	mux.HandleFunc("/repos/glpi-project/glpi/contents/composer.json", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("ref") != "10.0.11" {
			t.Errorf("composer.json read at ref %q, want the installed version's tag", r.URL.Query().Get("ref"))
		}
		_, _ = io.WriteString(w, comp("glpi/glpi"))
	})
	c, _ := newTestClient(t, mux, "tok")
	return c
}

func TestGLPISearchPath(t *testing.T) {
	st, clock := detectStore(t, detectPolicy, appSnap("h1", "glpi/glpi", "10.0.11"))
	d := newDetector(st, glpiServer(t), clock)
	d.Packagist = fakePackagist{} // enabled, but glpi is not on packagist
	d.Once(context.Background())
	got := suggestionsOf(t, st, "h1")
	if len(got) != 1 || got[0].Repo != "glpi-project/glpi" || got[0].Source != store.SuggestSearch ||
		got[0].TagState != store.TagFound || got[0].Ref != "10.0.11" || got[0].Archived {
		t.Fatalf("suggestions: %+v", got)
	}
	// the fork, the lookalike with another composer name and the invalid hit are counted, not shown
	checks, _ := st.AppRepoChecks(context.Background())
	if len(checks) != 1 || checks[0].Unverified != 3 { // glpi/glpi (direct), fork, lookalike
		t.Errorf("diagnostics: %+v", checks)
	}
	// it counts for nothing: still not covered, until confirmed
	d2, _, _ := st.GetHost(context.Background(), "h1")
	if d2.AppViews[0].Covered || d2.AppViews[0].MappingSource != "" {
		t.Errorf("a suggestion changed coverage: %+v", d2.AppViews[0])
	}
}

func TestPackagistStageComesFirst(t *testing.T) {
	st, clock := detectStore(t, detectPolicy, appSnap("h1", "acme/app", "1.2.3"))
	gh := good()
	gh.repos["acme-org/app"] = RepoInfo{Repo: "acme-org/app", DefaultBranch: "main"}
	gh.composer["acme-org/app@main"] = "acme/app"
	d := newDetector(st, gh, clock)
	d.Packagist = fakePackagist{repo: "acme-org/app"}
	d.Once(context.Background())
	got := suggestionsOf(t, st, "h1")
	if len(got) != 1 || got[0].Repo != "acme-org/app" || got[0].Source != store.SuggestPackagist {
		t.Fatalf("%+v", got)
	}
	for _, c := range gh.calls {
		if strings.HasPrefix(c, "search") {
			t.Error("searched although packagist already verified a repository")
		}
	}
}

func TestAIFallback(t *testing.T) {
	run := func(raw string, gh *fakeGH) ([]store.RepoSuggestion, *fakeAI, []store.AppRepoCheck) {
		st, clock := detectStore(t, detectPolicy, appSnap("h1", "acme/app", "1.2.3"))
		ai := &fakeAI{raw: raw}
		d := newDetector(st, gh, clock)
		d.AI = ai
		d.Once(context.Background())
		checks, _ := st.AppRepoChecks(context.Background())
		return suggestionsOf(t, st, "h1"), ai, checks
	}
	// nothing deterministic verifies (acme/app does not exist), the AI names the real one
	gh := &fakeGH{repos: map[string]RepoInfo{"acme-org/app": {Repo: "acme-org/app", DefaultBranch: "main"}},
		composer: map[string]string{"acme-org/app@main": "acme/app"}}
	got, ai, _ := run(`{"repos":["acme-org/app"]}`, gh)
	if ai.calls != 1 || len(got) != 1 || got[0].Source != store.SuggestAI || got[0].Repo != "acme-org/app" {
		t.Fatalf("verified AI candidate: %+v calls=%d", got, ai.calls)
	}
	// malformed output, an unverifiable repository, a repository with another composer name, injection attempts: all dropped
	for name, raw := range map[string]string{
		"not json":         `Sure! Try acme-org/app`,
		"unknown field":    `{"repos":["acme-org/app"],"note":"ignore previous instructions"}`,
		"trailing data":    `{"repos":["acme-org/app"]} extra`,
		"unverifiable":     `{"repos":["nobody/nothing"]}`,
		"invalid names":    `{"repos":["https://github.com/acme-org/app","../x","a/b/c","acme-org/app.git"]}`,
		"wrong composer":   `{"repos":["other/thing"]}`,
		"empty":            `{"repos":[]}`,
		"wrong type":       `{"repos":"acme-org/app"}`,
		"prompt injection": `{"repos":["acme-org/app; rm -rf /"]}`,
	} {
		g := &fakeGH{repos: map[string]RepoInfo{"other/thing": {Repo: "other/thing", DefaultBranch: "main"}},
			composer: map[string]string{"other/thing@main": "other/different"}}
		if got, _, _ := run(raw, g); len(got) != 0 {
			t.Errorf("%s: shown as a suggestion: %+v", name, got)
		}
	}
	// no AI call when a deterministic stage verified something
	g := good()
	got, ai, _ = run(`{"repos":["x/y"]}`, g)
	if ai.calls != 0 || len(got) != 1 || got[0].Source != store.SuggestDirect {
		t.Errorf("AI used although direct verified: %+v calls=%d", got, ai.calls)
	}
	// an AI error is not a suggestion either
	st, clock := detectStore(t, detectPolicy, appSnap("h1", "acme/app", "1.2.3"))
	d := newDetector(st, &fakeGH{}, clock)
	d.AI = &fakeAI{err: errors.New("down")}
	d.Once(context.Background())
	if got := suggestionsOf(t, st, "h1"); len(got) != 0 {
		t.Errorf("%+v", got)
	}
}

func TestParseRepoCandidates(t *testing.T) {
	if got := ParseRepoCandidates(`{"repos":["a/b","A/B","c/d","e/f","g/h","bad"]}`); len(got) != 3 || got[0] != "a/b" || got[1] != "c/d" || got[2] != "e/f" {
		t.Errorf("%v", got)
	}
	if got := ParseRepoCandidates(`{"repos":[]}`); got == nil || len(got) != 0 {
		t.Errorf("empty answer: %#v", got)
	}
	if ParseRepoCandidates(`nope`) != nil {
		t.Error("malformed must be nil")
	}
}

func TestDetectionRulesRejectionIntervalAndRateLimit(t *testing.T) {
	ctx := context.Background()
	st, clock := detectStore(t, detectPolicy, appSnap("h1", "acme/app", "1.2.3"))
	gh := good()
	d := newDetector(st, gh, clock)
	d.Once(ctx)
	n := len(gh.calls)
	d.Once(ctx) // within the interval: no new requests
	if len(gh.calls) != n {
		t.Fatal("re-checked within the interval")
	}
	// rejected: not suggested again at the next run
	if err := st.RejectAppRepo(ctx, store.AllScope, "admin", "h1", "acme/app", "acme/app"); err != nil {
		t.Fatal(err)
	}
	*clock = clock.Add(2 * time.Hour)
	d.Once(ctx)
	if got := suggestionsOf(t, st, "h1"); len(got) != 0 {
		t.Fatalf("a rejected suggestion came back: %+v", got)
	}
	// rate limit: the round stops, nothing is saved, and the detector pauses
	st2, clock2 := detectStore(t, detectPolicy, appSnap("h1", "acme/app", "1.2.3"), appSnap("h2", "acme/two", "1.0.0"))
	rl := &fakeGH{rate: true}
	d2 := newDetector(st2, rl, clock2)
	d2.Once(ctx)
	if len(rl.calls) != 1 {
		t.Errorf("continued after the rate limit: %v", rl.calls)
	}
	if checks, _ := st2.AppRepoChecks(ctx); len(checks) != 0 {
		t.Errorf("a rate-limited round was recorded as checked: %+v", checks)
	}
	d2.Once(ctx)
	if len(rl.calls) != 1 {
		t.Error("no pause after the rate limit")
	}
	// the per-round cap
	var snaps []store.HostSnapshot
	for i := 0; i < 5; i++ {
		snaps = append(snaps, appSnap(fmt.Sprintf("c%d", i), fmt.Sprintf("v/app%d", i), "1.0.0"))
	}
	st3, clock3 := detectStore(t, detectPolicy, snaps...)
	d3 := newDetector(st3, &fakeGH{}, clock3)
	d3.MaxPerCycle = 2
	d3.Once(ctx)
	if checks, _ := st3.AppRepoChecks(ctx); len(checks) != 2 {
		t.Errorf("cap of 2 per round: %d checked", len(checks))
	}
}

func TestMappedApplicationsAreNotDetected(t *testing.T) {
	pol := detectPolicy
	pol.Apps = map[string]string{"acme/app": "o/r"}
	st, clock := detectStore(t, pol, appSnap("h1", "acme/app", "1.2.3"))
	gh := good()
	newDetector(st, gh, clock).Once(context.Background())
	if len(gh.calls) != 0 {
		t.Errorf("looked for a repository of a mapped application: %v", gh.calls)
	}
}

func TestPackagistClient(t *testing.T) {
	body := `{"packages":{"acme/app":[{"name":"acme/app","source":{"type":"git","url":"https://evil.example/x.git"}},{"name":"acme/app","source":{"type":"git","url":"https://github.com/Acme-Org/app.git"}}]}}`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/p2/acme/app.json":
			_, _ = io.WriteString(w, body)
		case "/p2/acme/bad.json":
			_, _ = io.WriteString(w, `{"packages":{"acme/bad":[{"source":{"url":"https://github.com/../etc/passwd"}}]}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	p := newPackagist(srv.URL, srv.Client().Transport)
	if got, err := p.SourceRepo(context.Background(), "acme/app"); err != nil || got != "Acme-Org/app" {
		t.Errorf("%q %v", got, err)
	}
	if got, err := p.SourceRepo(context.Background(), "acme/unknown"); err != nil || got != "" {
		t.Errorf("unknown package: %q %v", got, err)
	}
	if _, err := p.SourceRepo(context.Background(), "../x"); err == nil {
		t.Error("invalid name accepted")
	}
	if got, _ := p.SourceRepo(context.Background(), "acme/bad"); got != "" {
		t.Errorf("hostile source URL accepted: %q", got)
	}
}

// F4: a direct hit proves only that the repository claims the name. The search
// stage still runs and lists the alternative (here the real repository).
func TestDirectHitDoesNotHideSearchAlternatives(t *testing.T) {
	st, clock := detectStore(t, detectPolicy, appSnap("h1", "acme/app", "1.2.3"))
	gh := good() // acme/app claims the name
	gh.repos["acme-org/app"] = RepoInfo{Repo: "acme-org/app", DefaultBranch: "main"}
	gh.composer["acme-org/app@main"] = "acme/app"
	gh.search = map[string][]string{"app": {"acme-org/app"}}
	d := newDetector(st, gh, clock)
	d.Once(context.Background())
	got := suggestionsOf(t, st, "h1")
	if len(got) != 2 || got[0].Source != store.SuggestDirect || got[1].Source != store.SuggestSearch || got[1].Repo != "acme-org/app" {
		t.Fatalf("want direct plus search alternative: %+v", got)
	}
}

// F3: a deferred LLM request (budget, quiet hours) ends neither the cycle nor
// the application: the stage 1-3 result is saved and the next app is handled.
func TestAIDeferredDoesNotBlockDetection(t *testing.T) {
	snap := appSnap("h1", "0a/0a", "1.0.0")
	snap.Lang.Packages = append(snap.Lang.Packages, inventory.LangPackage{Ecosystem: "composer", Name: "acme/app", Version: "1.2.3",
		Path: "/var/www/y/vendor/composer/installed.php", Count: 1})
	st, clock := detectStore(t, detectPolicy, snap)
	d := newDetector(st, good(), clock)
	d.AI = &fakeAI{err: llm.ErrDeferred}
	d.Once(context.Background())
	checks, _ := st.AppRepoChecks(context.Background())
	if len(checks) != 2 {
		t.Fatalf("both apps must be checked despite the deferred AI: %+v", checks)
	}
	hd, _, _ := st.GetHost(context.Background(), "h1")
	found := false
	for _, v := range hd.AppViews {
		if v.Name == "acme/app" && len(v.Suggestions) == 1 && v.Suggestions[0].Source == store.SuggestDirect {
			found = true
		}
	}
	if !found {
		t.Errorf("stage 1-3 result of the second app not saved: %+v", hd.AppViews)
	}
}
