package updatecover_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"patchsight/internal/playbookrepo"
	"patchsight/internal/secret"
	"patchsight/internal/semaphore"
	. "patchsight/internal/updatecover"
)

const gitToken = "s3cret-read-token"

// fakeRepo serves raw files like Forgejo: /api/v1/repos/ops/ansible/raw/<path>.
type fakeRepo struct {
	mu    sync.Mutex
	files map[string]string
	auth  []string
	paths []string
}

func (f *fakeRepo) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	f.paths = append(f.paths, r.Method+" "+r.URL.Path)
	const pre = "/api/v1/repos/ops/ansible/raw/"
	if r.Method != http.MethodGet || !strings.HasPrefix(r.URL.Path, pre) || r.URL.Query().Get("ref") != "main" {
		http.NotFound(w, r)
		return
	}
	body, ok := f.files[strings.TrimPrefix(r.URL.Path, pre)]
	if !ok {
		http.NotFound(w, r)
		return
	}
	_, _ = io.WriteString(w, body)
}

func gitChecker(t *testing.T, files map[string]string, inv []string, limit string) (*Checker, *fakeRepo, *bytes.Buffer) {
	t.Helper()
	fr := &fakeRepo{files: files}
	srv := httptest.NewServer(fr)
	t.Cleanup(srv.Close)
	repo := playbookrepo.New(playbookrepo.Options{APIURL: srv.URL, Repo: "ops/ansible", Branch: "main", Dir: "playbooks",
		Token: secret.New(gitToken)})
	var logs bytes.Buffer
	c := New(Options{Git: repo, GitInventories: inv, GitLimit: limit, Log: slog.New(slog.NewTextHandler(&logs, nil))})
	c.Refresh(context.Background())
	return c, fr, &logs
}

const gitINI = "[pve]\npve0\npve1\n[web]\nweb1.example.org\n[left]\nlefty\n"

func TestGitSourceINIWithLimit(t *testing.T) {
	c, fr, _ := gitChecker(t, map[string]string{"inventories/prod.ini": gitINI}, []string{"inventories/prod.ini"}, "pve:web")
	for h, want := range map[string]State{"pve0": Covered, "web1": Covered, "lefty": NotCovered, "nowhere": NotCovered} {
		if got := c.Verdict(HostID{Name: h}).State; got != want {
			t.Errorf("%s: %s, want %s", h, got, want)
		}
	}
	if st := c.Status(); st.Mode != "git" || st.LastOK.IsZero() || st.Err != "" {
		t.Fatalf("status %+v", st)
	}
	for _, a := range fr.auth {
		if a != "token "+gitToken {
			t.Fatalf("auth header %q", a)
		}
	}
	for _, p := range fr.paths {
		if !strings.HasPrefix(p, "GET ") {
			t.Fatalf("non-read request %s", p)
		}
	}
}

func TestGitSourceYAMLAndMergeOfTwoFiles(t *testing.T) {
	yml := "all:\n  children:\n    db:\n      hosts:\n        db1:\n          ansible_host: 10.1.1.1\n"
	c, _, _ := gitChecker(t, map[string]string{"inv/a.yml": yml, "inv/b.ini": "[db]\ndb2\n[other]\nx\n"}, []string{"inv/a.yml", "inv/b.ini"}, "db")
	for h, want := range map[string]State{"db1": Covered, "db2": Covered, "x": NotCovered} {
		if got := c.Verdict(HostID{Name: h}).State; got != want {
			t.Errorf("%s: %s, want %s", h, got, want)
		}
	}
	if got := c.Verdict(HostID{Name: "other", IPs: []string{"10.1.1.1"}}).State; got != Covered {
		t.Errorf("by ansible_host: %s", got)
	}
}

func TestGitSourceNoLimitMeansAllHosts(t *testing.T) {
	c, _, _ := gitChecker(t, map[string]string{"i.ini": gitINI}, []string{"i.ini"}, "")
	if got := c.Verdict(HostID{Name: "lefty"}).State; got != Covered {
		t.Fatal(got)
	}
}

func TestGitSourceFailuresAreUnknownAndLeakNothing(t *testing.T) {
	cases := map[string]struct {
		files map[string]string
		inv   []string
		limit string
	}{
		"missing file":         {map[string]string{}, []string{"inv/none.ini"}, ""},
		"one of two gone":      {map[string]string{"a.ini": "[g]\nx\n"}, []string{"a.ini", "b.ini"}, ""},
		"unparsable yaml":      {map[string]string{"a.yml": "all: [unclosed"}, []string{"a.yml"}, ""},
		"limit not understood": {map[string]string{"a.ini": "[g]\nx\n"}, []string{"a.ini"}, "web*"},
		"bad path":             {map[string]string{}, []string{"../etc/passwd"}, ""},
		"no files":             {map[string]string{}, nil, ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c, _, logs := gitChecker(t, tc.files, tc.inv, tc.limit)
			v := c.Verdict(HostID{Name: "x"})
			if v.State != Unknown || v.Reason == "" {
				t.Fatalf("verdict %+v", v)
			}
			if st := c.Status(); st.Err == "" || !st.LastOK.IsZero() {
				t.Fatalf("status %+v", st)
			}
			for _, s := range []string{v.Reason, logs.String()} {
				if strings.Contains(s, gitToken) || strings.Contains(s, "127.0.0.1") {
					t.Fatalf("leak in %q", s)
				}
			}
		})
	}
}

func TestGitSourceKeepsLastOKAfterFailure(t *testing.T) {
	c, fr, _ := gitChecker(t, map[string]string{"i.ini": gitINI}, []string{"i.ini"}, "")
	first := c.Status().LastOK
	fr.mu.Lock()
	delete(fr.files, "i.ini")
	fr.mu.Unlock()
	c.Refresh(context.Background())
	st := c.Status()
	if st.Err == "" || !st.LastOK.Equal(first) {
		t.Fatalf("status %+v", st)
	}
	if got := c.Verdict(HostID{Name: "pve0"}).State; got != Unknown {
		t.Fatalf("after a failed read the host must be unknown, got %s", got)
	}
}

func TestGitSourceReportsResult(t *testing.T) {
	var got []string
	fr := &fakeRepo{files: map[string]string{"i.ini": gitINI}}
	srv := httptest.NewServer(fr)
	defer srv.Close()
	repo := playbookrepo.New(playbookrepo.Options{APIURL: srv.URL, Repo: "ops/ansible", Branch: "main"})
	c := New(Options{Git: repo, GitInventories: []string{"i.ini", "gone.ini"},
		Report: func(_ context.Context, e string) { got = append(got, e) }, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	c.Refresh(context.Background())
	if len(got) != 1 || got[0] == "" || strings.Contains(got[0], srv.URL) {
		t.Fatalf("report %q", got)
	}
}

func TestValidRepoPathAndLimit(t *testing.T) {
	for _, p := range []string{"a.ini", "inventories/prod/hosts.yml"} {
		if !ValidRepoPath(p) {
			t.Errorf("%q rejected", p)
		}
	}
	for _, p := range []string{"", "/a", "../a", "a/../b", "a?x=1", "a#b", "a\\b", "a b", "dir/"} {
		if ValidRepoPath(p) {
			t.Errorf("%q accepted", p)
		}
	}
	if ValidLimit("pve:!web") != nil || ValidLimit("") != nil {
		t.Error("good limit rejected")
	}
	if ValidLimit("web*") == nil || ValidLimit("~re") == nil {
		t.Error("bad limit accepted")
	}
}

type semSrc struct{ args []string }

func (s semSrc) GetTemplate(context.Context, int) (semaphore.TemplateDef, error) {
	return semaphore.TemplateDef{InventoryID: 1, Arguments: s.args}, nil
}
func (semSrc) GetInventory(context.Context, int) (semaphore.InventoryDef, error) {
	return semaphore.InventoryDef{Type: "static", Inventory: gitINI}, nil
}

// The two sources give the same verdicts for the same inventory and limit.
func TestGitAndSemaphoreSourcesAgree(t *testing.T) {
	g, _, _ := gitChecker(t, map[string]string{"i.ini": gitINI}, []string{"i.ini"}, "all:!left")
	s := New(Options{Source: semSrc{[]string{"--limit", "all:!left"}}, TemplateID: 1, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	s.Refresh(context.Background())
	for _, h := range []HostID{{Name: "pve0"}, {Name: "web1"}, {Name: "lefty"}, {Name: "none"}, {Name: "a", ZabbixName: "pve1"}} {
		if gv, sv := g.Verdict(h), s.Verdict(h); gv != sv {
			t.Errorf("%+v: git %+v, semaphore %+v", h, gv, sv)
		}
	}
}
