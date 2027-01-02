package playbook

import (
	"context"
	"testing"
)

type fakeRepo struct {
	paths []string
	ok    bool
	why   string
}

func (f fakeRepo) PlaybookPaths() ([]string, bool, string) { return f.paths, f.ok, f.why }

func repoChecker(r RepoLister) *Checker {
	return New(Options{Entries: []Entry{
		{Name: "os_update", Fixes: FixOSUpdate, Playbook: "playbooks/os-update.yml"},
		{Name: "stack", Fixes: FixStackUpdate, Playbook: "playbooks/stack.yml"},
	}, Repo: r, Log: quiet})
}

func TestRepoModeVerdicts(t *testing.T) {
	c := repoChecker(fakeRepo{paths: []string{"playbooks/os-update.yml", "playbooks/other.yml"}, ok: true})
	if !c.RepoMode() {
		t.Fatal("not in repo mode")
	}
	c.CheckOnce(context.Background())
	s := c.Snapshot()
	if s.Err != "" || !s.Repo || s.LastOK.IsZero() {
		t.Fatalf("%+v", s)
	}
	got := map[string]Verdict{}
	for _, r := range s.Results {
		got[r.Name] = r.Verdict
	}
	if got["os_update"] != OK || got["stack"] != Missing {
		t.Fatalf("%v", got)
	}
	if a := c.Advise(FixOSUpdate); a.Kind != Fits {
		t.Fatalf("os_update: %s", a.Kind)
	}
	if a := c.Advise(FixStackUpdate); a.Kind != MissingTpl {
		t.Fatalf("stack: %s", a.Kind)
	}
}

func TestRepoModeUnreadRepoIsNotChecked(t *testing.T) {
	c := repoChecker(fakeRepo{ok: false, why: "reading the playbook repository: connection failed"})
	c.CheckOnce(context.Background())
	s := c.Snapshot()
	if s.Err == "" || s.Problems() != 2 {
		t.Fatalf("%+v", s)
	}
	for _, r := range s.Results {
		if r.Verdict != NotChecked {
			t.Fatalf("%s: %s", r.Name, r.Verdict)
		}
	}
	if a := c.Advise(FixOSUpdate); a.Kind != Unchecked {
		t.Fatalf("kind %s", a.Kind)
	}
}

func TestNeitherSemaphoreNorRepoIsNotChecked(t *testing.T) {
	c := New(Options{Entries: []Entry{{Name: "a", Fixes: FixOSUpdate, Playbook: "p.yml"}}, Log: quiet})
	c.CheckOnce(context.Background())
	if s := c.Snapshot(); s.Err == "" || s.Results[0].Verdict != NotChecked || s.Repo {
		t.Fatalf("%+v", s)
	}
}

func TestSemaphoreWinsOverRepo(t *testing.T) {
	c := New(Options{Entries: []Entry{{Name: "a", Fixes: FixOSUpdate, Playbook: "p.yml"}}, Repo: fakeRepo{ok: true}, Lister: nil, Log: quiet})
	if !c.RepoMode() {
		t.Fatal("repo mode expected without a Semaphore lister")
	}
}
