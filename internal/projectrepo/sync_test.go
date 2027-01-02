package projectrepo

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/secret"
	"patchsight/internal/store"
	"patchsight/internal/vuln"
)

const (
	testToken = "s3cret-read-token"
	headSHA   = "1111111111111111111111111111111111111111"
	tagSHA    = "2222222222222222222222222222222222222222"
	mainSHA   = "3333333333333333333333333333333333333333"
	goSum     = "github.com/a/b v1.0.0 h1:x=\ngithub.com/a/b v1.0.0/go.mod h1:y=\n"
)

// forgejo is a fake server with the repositories org/app (readable) and org/secret (forbidden).
type forgejo struct {
	tags    map[string]string            // tag -> commit
	commits map[string]bool              // known commits
	files   map[string]map[string]string // commit -> path -> content
	raws    []string                     // commits that files were read from
}

func (f *forgejo) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || r.Header.Get("Authorization") != "token "+testToken {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	p, ok := strings.CutPrefix(r.URL.Path, "/api/v1/repos/org/app")
	if !ok {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("no " + r.Header.Get("Authorization")))
		return
	}
	reply := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	switch {
	case p == "":
		reply(map[string]string{"default_branch": "main"})
		return
	case p == "/branches/main":
		reply(map[string]any{"commit": map[string]string{"id": mainSHA}})
		return
	case strings.HasPrefix(p, "/tags/"):
		if sha, ok := f.tags[strings.TrimPrefix(p, "/tags/")]; ok {
			reply(map[string]any{"commit": map[string]string{"sha": sha}})
			return
		}
	case strings.HasPrefix(p, "/git/commits/"):
		if sha := strings.TrimPrefix(p, "/git/commits/"); f.commits[sha] {
			reply(map[string]string{"sha": sha})
			return
		}
	case strings.HasPrefix(p, "/git/trees/"):
		var tree []map[string]string
		for name := range f.files[strings.TrimPrefix(p, "/git/trees/")] {
			tree = append(tree, map[string]string{"path": name, "type": "blob"})
		}
		reply(map[string]any{"tree": tree})
		return
	case strings.HasPrefix(p, "/raw/"):
		ref := r.URL.Query().Get("ref")
		if body, ok := f.files[ref][strings.TrimPrefix(p, "/raw/")]; ok {
			f.raws = append(f.raws, ref)
			_, _ = w.Write([]byte(body))
			return
		}
	}
	w.WriteHeader(http.StatusNotFound)
}

// engine reports one finding for github.com/a/b when the scan input has it.
type engine struct{}

func (engine) DBStatus() vuln.DBStatus {
	return vuln.DBStatus{Present: true, UpdatedAt: time.Now().Add(-time.Hour)}
}

func (engine) ReleaseKnown(context.Context, string, string) (bool, error) { return true, nil }

func (engine) Scan(_ context.Context, sbom []byte) (vuln.Report, error) {
	rep := vuln.Report{OSFamily: "debian", OSName: "12", Sections: 1}
	if bytes.Contains(sbom, []byte("pkg:golang/github.com/a/b@v1.0.0")) {
		rep.Findings = []store.Finding{{Ecosystem: store.EcoGolang, Pkg: "github.com/a/b", Installed: "v1.0.0", VulnID: "CVE-2026-1",
			Severity: "HIGH", Status: "affected", FixedVersion: "v1.0.1"}}
	}
	return rep, nil
}

type env struct {
	st   *store.Store
	srv  *httptest.Server
	log  *bytes.Buffer
	sync *Syncer
}

func newEnv(t *testing.T, f *forgejo, repo, describe string) env {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "web1", ZabbixID: "1", OS: inventory.OS{ID: "debian", Version: "12"},
		Packages: []inventory.Package{{Name: "bash", Version: "5", Arch: "amd64", SourceName: "bash", SourceVersion: "5"}},
		Lang:     &inventory.LangScan{GeneratedAt: time.Now()}}}); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordGitCheckouts(ctx, "web1", []inventory.GitCheckout{{Path: "/opt/app", Remote: srv.URL + "/" + repo + ".git",
		Head: headSHA, Describe: describe}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	buf := &bytes.Buffer{}
	s := New(Options{APIURL: srv.URL, Token: secret.New(testToken), AutoLink: true,
		Projects: []Project{{Repo: repo, Path: "/opt/app"}},
		Log:      slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))}, st)
	return env{st: st, srv: srv, log: buf, sync: s}
}

// run reads the repositories, scans the host and returns its one module.
func (e env) run(t *testing.T) store.SoftwareModule {
	t.Helper()
	ctx := context.Background()
	if err := e.sync.Once(ctx); err != nil {
		t.Fatal(err)
	}
	(&vuln.Scanner{Engine: engine{}, Store: e.st, Interval: time.Hour, Log: e.sync.o.Log}).Once(ctx)
	ms, err := e.st.SoftwareModulesScoped(ctx, store.AllScope, "web1")
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 1 || ms[0].Source != store.ModSourceRepo {
		t.Fatalf("modules: %+v", ms)
	}
	if strings.Contains(e.log.String()+ms[0].Reason+ms[0].Evidence, testToken) {
		t.Fatal("the token is in a log or a reason")
	}
	return ms[0]
}

func TestLinkedCheckoutGetsFindingsFromGoSum(t *testing.T) {
	t.Parallel()
	f := &forgejo{commits: map[string]bool{headSHA: true}, files: map[string]map[string]string{headSHA: {"go.sum": goSum}}}
	m := newEnv(t, f, "org/app", "").run(t)
	if m.Coverage != store.ModCovered || m.Open != 1 {
		t.Fatalf("module: %+v", m)
	}
}

// A tag that was moved after the deployment must not replace the commit that the host runs.
func TestDeployedCommitWinsOverMovedTag(t *testing.T) {
	t.Parallel()
	f := &forgejo{tags: map[string]string{"v2.0.0": tagSHA}, commits: map[string]bool{headSHA: true},
		files: map[string]map[string]string{tagSHA: {"go.sum": ""}, headSHA: {"go.sum": goSum}}}
	m := newEnv(t, f, "org/app", "v2.0.0").run(t)
	if m.Coverage != store.ModCovered || m.Version != "v2.0.0" || m.Open != 1 {
		t.Fatalf("module: %+v", m)
	}
	for _, ref := range f.raws {
		if ref != headSHA {
			t.Errorf("file read at %s, not at the deployed commit", ref)
		}
	}
}

func TestTagWithoutTheDeployedCommitIsNotCovered(t *testing.T) {
	t.Parallel()
	f := &forgejo{tags: map[string]string{"v2.0.0": tagSHA}, files: map[string]map[string]string{tagSHA: {"go.sum": goSum}}}
	m := newEnv(t, f, "org/app", "v2.0.0").run(t)
	if m.Coverage != store.ModNotCovered || m.Open != 1 || !strings.Contains(m.Reason, "does not have the commit") {
		t.Fatalf("module: %+v", m)
	}
}

// Without a checkout and without a ref the running version is not known; a branch ref moves. Both are not covered.
func TestUnknownRevisionIsNotCovered(t *testing.T) {
	t.Parallel()
	for ref, want := range map[string]bool{"": false, "main": false, "v2.0.0": true, tagSHA: true} {
		f := &forgejo{tags: map[string]string{"v2.0.0": tagSHA}, commits: map[string]bool{tagSHA: true},
			files: map[string]map[string]string{tagSHA: {"go.sum": goSum}, mainSHA: {"go.sum": goSum}}}
		e := newEnv(t, f, "org/app", "")
		e.sync.o.AutoLink = false
		e.sync.o.Projects[0].Ref = ref
		m := e.run(t)
		if (m.Coverage == store.ModCovered) != want || m.Open != 1 || (!want && !strings.Contains(m.Reason, "not known")) {
			t.Errorf("ref %q: %+v", ref, m)
		}
	}
}

// A synchronizer that stopped must not leave an old dependency list covered.
func TestStaleReadIsNotCovered(t *testing.T) {
	t.Parallel()
	f := &forgejo{commits: map[string]bool{headSHA: true}, files: map[string]map[string]string{headSHA: {"go.sum": goSum}}}
	e := newEnv(t, f, "org/app", "")
	e.sync.o.Now = func() time.Time { return time.Now().Add(-27 * time.Hour) }
	if m := e.run(t); m.Coverage != store.ModNotCovered || !strings.Contains(m.Reason, "26 hours") {
		t.Fatalf("module: %+v", m)
	}
}

// The host chooses the origin of its checkout: it must not make the server read a repository that is not configured
// for it.
func TestCheckoutCannotChooseTheRepository(t *testing.T) {
	t.Parallel()
	for name, projects := range map[string][]Project{
		"nothing configured": nil,
		"other repository":   {{Repo: "org/other", Path: "/srv/other"}},
		"other host":         {{Repo: "org/app", Path: "/opt/app", Hosts: []string{"web2"}}},
		"other path":         {{Repo: "org/app", Path: "/srv/app"}},
	} {
		f := &forgejo{commits: map[string]bool{headSHA: true}, files: map[string]map[string]string{headSHA: {"go.sum": goSum}}}
		e := newEnv(t, f, "org/app", "")
		e.sync.o.Projects = projects
		if err := e.sync.Once(context.Background()); err != nil {
			t.Fatal(err)
		}
		links, err := e.st.ProjectLinks(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(links) != 0 || len(f.raws) != 0 {
			t.Errorf("%s: links %+v, reads %v", name, links, f.raws)
		}
	}
}

// A lock file that breaks keeps the dependencies, and so the findings, that were known before.
func TestBrokenLockFileKeepsKnownDependencies(t *testing.T) {
	t.Parallel()
	f := &forgejo{commits: map[string]bool{headSHA: true, tagSHA: true}, files: map[string]map[string]string{
		headSHA: {"go.sum": goSum}, tagSHA: {"go.sum": "", "composer.lock": "{"},
	}}
	e := newEnv(t, f, "org/app", "")
	if m := e.run(t); m.Open != 1 {
		t.Fatalf("first read: %+v", m)
	}
	if err := e.st.RecordGitCheckouts(context.Background(), "web1", []inventory.GitCheckout{{Path: "/opt/app",
		Remote: e.srv.URL + "/org/app.git", Head: tagSHA}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second round reads nothing new and must keep them too
		m := e.run(t)
		if m.Coverage != store.ModNotCovered || m.Open != 1 || !strings.Contains(m.Reason, "known before are kept") {
			t.Fatalf("module: %+v", m)
		}
		e.sync.o.Now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	}
}

func TestUnreadableRepositoryIsNotCovered(t *testing.T) {
	t.Parallel()
	e := newEnv(t, &forgejo{}, "org/secret", "")
	m := e.run(t)
	if m.Coverage != store.ModNotCovered || !strings.Contains(m.Reason, "could not be read") || !strings.Contains(m.Reason, "403") {
		t.Fatalf("module: %+v", m)
	}
}

func TestMissingLockFileIsNotCovered(t *testing.T) {
	t.Parallel()
	for name, files := range map[string]map[string]string{
		"nothing":          {"README.md": "x"},
		"manifest only":    {"package.json": "{}"},
		"one of two":       {"go.sum": goSum, "web/package.json": "{}"},
		"unknown":          {"pom.xml": "<project/>"},
		"unpinned":         {"requirements.txt": "flask>=2\n"},
		"broken lock file": {"composer.lock": "{"},
	} {
		f := &forgejo{commits: map[string]bool{headSHA: true}, files: map[string]map[string]string{headSHA: files}}
		if m := newEnv(t, f, "org/app", "").run(t); m.Coverage != store.ModNotCovered || m.Reason == "" {
			t.Errorf("%s: %+v", name, m)
		}
	}
}

func TestUnknownCommitReadsDefaultBranchAndIsNotCovered(t *testing.T) {
	t.Parallel()
	f := &forgejo{files: map[string]map[string]string{mainSHA: {"go.sum": goSum}}}
	m := newEnv(t, f, "org/app", "").run(t)
	if m.Coverage != store.ModNotCovered || m.Open != 1 || !strings.Contains(m.Reason, "default branch main") {
		t.Fatalf("module: %+v", m)
	}
}

func TestRepoOfRemote(t *testing.T) {
	t.Parallel()
	s := New(Options{APIURL: "https://git.example.org/forge", OriginHosts: []string{"ssh.example.org"}}, nil)
	for remote, want := range map[string]string{
		"https://git.example.org/forge/org/app.git":     "org/app",
		"ssh://git.example.org/org/app.git":             "org/app",
		"git@ssh.example.org:org/app.git":               "org/app",
		"https://git.example.org/org/app":               "",
		"https://evil.example.org/forge/org/app":        "",
		"https://git.example.org:8443/forge/org/app":    "",
		"https://git.example.org/forge/org/app/../../x": "",
		"https://git.example.org/forge/a/b/c":           "",
	} {
		if got := s.repoOfRemote(remote); got != want {
			t.Errorf("%s: %q, want %q", remote, got, want)
		}
	}
}
