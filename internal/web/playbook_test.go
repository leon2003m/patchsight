package web

import (
	"context"
	"errors"
	"strings"
	"testing"

	"patchsight/internal/playbook"
	"patchsight/internal/semaphore"
	"patchsight/internal/store"
)

type stubLister struct {
	list []semaphore.RemoteTemplate
	err  error
}

func (s stubLister) ListTemplates(context.Context) ([]semaphore.RemoteTemplate, error) {
	return s.list, s.err
}

var pbEntries = []playbook.Entry{
	{Name: "os_update", Fixes: playbook.FixOSUpdate, TemplateID: 12, Playbook: "system-update.yml"},
	{Name: "stop_svc", Fixes: playbook.FixDisableSvc, TemplateID: 20, Playbook: "disable-service.yml"},
}

func pbChecker(entries []playbook.Entry, l stubLister) *playbook.Checker {
	c := playbook.New(playbook.Options{Entries: entries, Lister: l, BaseURL: "https://sem.example", ProjectID: 3})
	c.CheckOnce(context.Background())
	return c
}

func proposalBody(t *testing.T, e *env, c *playbook.Checker) string {
	t.Helper()
	p := withProposal(t, e)
	if c != nil {
		e.srv.playbook = c
	}
	w := do(e, "GET", store.ProposalPath(p.ID), admin, nil)
	if w.Code != 200 {
		t.Fatalf("%d", w.Code)
	}
	return w.Body.String()
}

func TestProposalPagePlaybookVerdicts(t *testing.T) {
	t.Parallel()
	good := []semaphore.RemoteTemplate{{ID: 12, Name: "Update", Playbook: "system-update.yml"}, {ID: 20, Name: "Stop", Playbook: "disable-service.yml"}}
	for name, tc := range map[string]struct {
		entries  []playbook.Entry
		lister   stubLister
		proposal []string // texts the proposal block must contain
		mitig    []string // texts the no-fix block must contain
		absent   []string
	}{
		"ok": {pbEntries, stubLister{list: good},
			[]string{"Roll out via Semaphore template <code>os_update</code> (#12, playbook <code>system-update.yml</code>), checked less than a minute ago",
				`href="https://sem.example/project/3/templates/12"`},
			[]string{"Mitigation via Semaphore template <code>stop_svc</code> (#20", `href="https://sem.example/project/3/templates/20"`},
			[]string{"No fitting playbook", "No mitigation playbook"}},
		"missing": {pbEntries, stubLister{list: []semaphore.RemoteTemplate{{ID: 99, Name: "Other", Playbook: "x.yml"}}},
			[]string{"No fitting playbook: roll out by hand", "configured template is missing in Semaphore"},
			[]string{"configured template is missing in Semaphore"},
			[]string{"Roll out via", "Mitigation via"}},
		"mismatch": {pbEntries, stubLister{list: []semaphore.RemoteTemplate{{ID: 12, Name: "Update", Playbook: "evil.yml"}, {ID: 20, Name: "Stop", Playbook: "disable-service.yml"}}},
			[]string{"No fitting playbook: roll out by hand", "runs <code>evil.yml</code> instead of the configured <code>system-update.yml</code>, not suggested"},
			[]string{"Mitigation via Semaphore template <code>stop_svc</code>"},
			[]string{"Roll out via"}},
		"not checked: http error": {pbEntries, stubLister{err: errors.New("semaphore: list templates: HTTP status 403")},
			[]string{"Not checked since start", "unknown", "HTTP status 403"},
			[]string{"Not checked since start"},
			[]string{"Roll out via", "Mitigation via", "No fitting playbook"}},
		"no template of the kind": {pbEntries[1:], stubLister{list: good},
			[]string{"No fitting playbook: roll out by hand"},
			[]string{"Mitigation via Semaphore template <code>stop_svc</code>"},
			[]string{"Roll out via"}},
		"no mitigation template": {pbEntries[:1], stubLister{list: good},
			[]string{"Roll out via Semaphore template <code>os_update</code>"},
			[]string{"No mitigation playbook in the Semaphore project. A playbook must be written, reviewed and merged into the playbook repo first."},
			[]string{"Mitigation via"}},
		"empty catalog": {nil, stubLister{list: good},
			[]string{"No fitting playbook: roll out by hand"},
			[]string{"No mitigation playbook in the Semaphore project"},
			nil},
	} {
		e := setupAnalysis(t, "https://sem.example/project/3")
		body := proposalBody(t, e, pbChecker(tc.entries, tc.lister))
		i := strings.Index(body, "No fix available on this host")
		if i < 0 {
			t.Fatalf("%s: no no-fix section", name)
		}
		prop, mit := body[:i], body[i:]
		for _, w := range tc.proposal {
			if !strings.Contains(prop, w) {
				t.Errorf("%s: proposal block lacks %q", name, w)
			}
		}
		for _, w := range tc.mitig {
			if !strings.Contains(mit, w) {
				t.Errorf("%s: no-fix block lacks %q", name, w)
			}
		}
		for _, w := range tc.absent {
			if strings.Contains(body, w) {
				t.Errorf("%s: page contains %q", name, w)
			}
		}
		// Analysis-only text stays and nothing can be started.
		if !strings.Contains(body, "PatchSight only analyses") || strings.Contains(body, "csrf_token") {
			t.Errorf("%s: analysis-only page changed", name)
		}
	}
}

func TestProposalPagePlaybookNoNoFixFindings(t *testing.T) {
	t.Parallel()
	// Without findings lacking a fix there is no mitigation block.
	e := setupAnalysis(t, "")
	p := withProposal(t, e)
	_ = p
	e.srv.playbook = pbChecker(pbEntries, stubLister{})
	if err := e.st.SaveScan(t.Context(), "web1", "h2", "db", []store.Finding{
		{Pkg: "bash", Installed: "5", VulnID: "CVE-2026-1", Severity: "HIGH", FixedVersion: "6", Status: "fixed", Title: "t"}}); err != nil {
		t.Fatal(err)
	}
	w := do(e, "GET", store.ProposalPath(p.ID), admin, nil)
	if strings.Contains(w.Body.String(), "No mitigation playbook") {
		t.Error("mitigation block without no-fix findings")
	}
}

func TestProposalPagePlaybookEscapesAndApprovalsMode(t *testing.T) {
	t.Parallel()
	// Approvals enabled: the approve form and the check line both show, the form is unchanged.
	e := setup(t, true)
	body := proposalBody(t, e, pbChecker(pbEntries, stubLister{list: []semaphore.RemoteTemplate{{ID: 12, Name: "Update", Playbook: "system-update.yml"}}}))
	if !strings.Contains(body, `action="/proposals/1/approve"`) || !strings.Contains(body, "Approve: run os_update on web1") ||
		!strings.Contains(body, "Roll out via Semaphore template") {
		t.Errorf("approvals mode: %s", body)
	}
}

func TestProposalPageWithoutCheckerHasNoPlaybookLines(t *testing.T) {
	t.Parallel()
	e := setupAnalysis(t, "")
	body := proposalBody(t, e, nil)
	if strings.Contains(body, "playbook") || strings.Contains(body, "Semaphore template") {
		t.Error("playbook lines without a checker")
	}
}
