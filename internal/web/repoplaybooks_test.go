package web

import (
	"net/http"
	"strings"
	"testing"

	"patchsight/internal/playbook"
	"patchsight/internal/playbookrepo"
	"patchsight/internal/semaphore"
	"patchsight/internal/store"
)

// fakeRepo answers every need with one header entry and one AI entry whose
// path names the need, so a page that shows a need shows its path.
type fakeRepo struct {
	st    playbookrepo.Status
	state playbookrepo.TemplateState
	empty bool
	needs []playbookrepo.Need
}

func (f *fakeRepo) Status() playbookrepo.Status { return f.st }

func (f *fakeRepo) Recommend(n playbookrepo.Need) []playbookrepo.Rec {
	f.needs = append(f.needs, n)
	if f.empty {
		return nil
	}
	name := "for-" + n.Fix
	if n.App != "" {
		name += "-" + n.App
	}
	mk := func(src playbookrepo.Source, suffix string) playbookrepo.Rec {
		r := playbookrepo.Rec{Path: "playbooks/" + name + suffix + ".yml", Name: name + suffix + ".yml", Source: src,
			Description: "does <b>" + name + "</b> things", TemplateState: f.state}
		if f.state == playbookrepo.TemplateFound {
			r.Templates = []playbookrepo.TemplateRef{{ID: 7, Name: "Tpl " + name + suffix, Link: "https://sem.example.org/project/1/templates/7"}}
		}
		return r
	}
	return []playbookrepo.Rec{mk(playbookrepo.SourceHeader, ""), mk(playbookrepo.SourceAI, "-ai")}
}

var repoOK = playbookrepo.Status{Attempted: true}

func TestRepoPlaybooksOffShowsNothing(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	p := e.proposal["bravo-web"]
	for _, path := range []string{"/hosts/bravo-web", "/hosts/alpha-web", store.ProposalPath(p), "/hosts", "/proposals"} {
		b := do(e.env, "GET", path, uGViewer, nil).Body.String()
		for _, s := range []string{"Suggested playbooks", "Playbooks from the repository", "AI suggestion", "no Semaphore template yet", "template not checked"} {
			if strings.Contains(b, s) {
				t.Errorf("%s shows %q with the feature off", path, s)
			}
		}
	}
}

func TestRepoPlaybooksHostPage(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	f := &fakeRepo{st: repoOK, state: playbookrepo.TemplateFound}
	e.srv.playbookRepo = f
	b := do(e.env, "GET", "/hosts/bravo-web", uGViewer, nil).Body.String()
	for _, s := range []string{
		`id="suggested-playbooks"`, "Suggested playbooks",
		"Fixable critical OS vulnerabilities", "for-os_update.yml", "No fix available: disable the service", "for-disable_service.yml",
		"No fix available: limit access", "for-ip_limit.yml",
		"Findings in zz-img-b", "for-stack_update-zz-img-b.yml", "Findings in shared-app", "for-stack_update-shared-app.yml",
		"header (reviewed)", `<span class="warn">AI suggestion, not reviewed</span>`,
		"Semaphore template <code>Tpl for-os_update</code> (#7)", `href="https://sem.example.org/project/1/templates/7"`,
		"<th>Problem</th><th>Playbook</th><th>Source</th><th>What it does</th><th>Semaphore</th>",
	} {
		if !strings.Contains(b, s) {
			t.Errorf("host page lacks %q", s)
		}
	}
	// the description is untrusted text: escaped, never markup
	if strings.Contains(b, "<b>for-os_update</b>") || !strings.Contains(b, "does &lt;b&gt;for-os_update&lt;/b&gt; things") {
		t.Error("description not escaped")
	}
	// reboot and package_remove only when the host has such a finding
	if strings.Contains(b, "for-reboot") || strings.Contains(b, "for-package_remove") {
		t.Error("category without a finding")
	}
	for _, n := range f.needs {
		if n.Fix == playbook.FixStackUpdate && n.App == "" {
			t.Errorf("stack need without an app on the host page: %+v", n)
		}
	}
}

func TestRepoPlaybooksTemplateLines(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	for state, want := range map[playbookrepo.TemplateState]string{
		playbookrepo.TemplateNone:      "no Semaphore template yet",
		playbookrepo.TemplateUnchecked: "template not checked",
	} {
		e.srv.playbookRepo = &fakeRepo{st: repoOK, state: state}
		b := do(e.env, "GET", "/hosts/bravo-web", uGViewer, nil).Body.String()
		if !strings.Contains(b, want) || strings.Contains(b, "Semaphore template <code>") {
			t.Errorf("%s: %q missing or a template claimed", state, want)
		}
	}
}

func TestRepoPlaybooksNothingMatches(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	e.srv.playbookRepo = &fakeRepo{st: repoOK, empty: true}
	b := do(e.env, "GET", "/hosts/bravo-web", uGViewer, nil).Body.String()
	if !strings.Contains(b, "No matching playbook in the repository.") || strings.Contains(b, "AI suggestion, not reviewed") {
		t.Error("empty answer not shown")
	}
}

func TestRepoPlaybooksStateNotes(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	e.srv.playbookRepo = &fakeRepo{st: playbookrepo.Status{}}
	if b := do(e.env, "GET", "/hosts/bravo-web", uGViewer, nil).Body.String(); !strings.Contains(b, "has not been read yet") {
		t.Error("not-read note missing")
	}
	e.srv.playbookRepo = &fakeRepo{st: playbookrepo.Status{Attempted: true, Err: "reading the playbook repository: access denied (HTTP 403)"}}
	if b := do(e.env, "GET", "/hosts/bravo-web", uGViewer, nil).Body.String(); !strings.Contains(b, "access denied (HTTP 403)") || !strings.Contains(b, "may be out of date") {
		t.Error("error note missing")
	}
}

func TestRepoPlaybooksProposalPage(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	e.srv.playbookRepo = &fakeRepo{st: repoOK, state: playbookrepo.TemplateNone}
	pb := playbook.New(playbook.Options{
		Entries: []playbook.Entry{{Name: "os_update", Fixes: playbook.FixOSUpdate, TemplateID: 12, Playbook: "for-os_update.yml"}},
		Lister:  stubLister{list: []semaphore.RemoteTemplate{{ID: 12, Name: "Update", Playbook: "for-os_update.yml"}}},
		BaseURL: "https://sem.example.org", ProjectID: 3})
	pb.CheckOnce(t.Context())
	e.srv.playbook = pb
	b := do(e.env, "GET", store.ProposalPath(e.proposal["bravo-web"]), uGViewer, nil).Body.String()
	for _, s := range []string{"Playbooks from the repository", "This proposal&#39;s fix", "No fix available: disable the service", "for-disable_service.yml", "for-ip_limit.yml",
		"AI suggestion, not reviewed", "no Semaphore template yet"} {
		if !strings.Contains(b, s) {
			t.Errorf("proposal page lacks %q", s)
		}
	}
	// the configured catalog entry comes first and the same playbook is not offered twice
	i, j := strings.Index(b, "configured catalog"), strings.Index(b, "AI suggestion, not reviewed")
	if i < 0 || j < 0 || i > j {
		t.Errorf("configured entry not first (%d, %d)", i, j)
	}
	if n := strings.Count(b, "<code>playbooks/for-os_update.yml</code>"); n != 0 {
		t.Errorf("duplicate of the configured playbook: %d", n)
	}
	if !strings.Contains(b, "<code>for-os_update.yml</code>") || !strings.Contains(b, "for-os_update-ai.yml") {
		t.Errorf("configured entry or the AI entry missing")
	}
	// the existing playbook line stays
	if !strings.Contains(b, "Roll out via Semaphore template <code>os_update</code>") {
		t.Error("existing playbook line gone")
	}
}

// The categories come from findings the viewer can see: a tenant A user never
// gets a suggestion for a problem that only the other side has, and no page
// of any route shows the other side's names.
func TestLeakRepoPlaybooks(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	e.srv.playbookRepo = &fakeRepo{st: repoOK, state: playbookrepo.TemplateNone}
	onlyB := []string{"for-os_update", "for-disable_service", "for-ip_limit", "for-stack_update-zz-img-b"}
	for name, h := range map[string]http.Header{"a-viewer": uAViewer, "a-admin": uAAdmin} {
		for _, rq := range e.walk(t) {
			if rq.method != http.MethodGet {
				continue
			}
			w := do(e.env, rq.method, rq.path, h, nil)
			body := stripEcho(w.Body.String(), rq.path)
			for _, bad := range append(e.otherSide(), onlyB...) {
				// the proposal of an own host is an os_update proposal: its suggestion is the viewer's own
				if bad == "for-os_update" && strings.HasPrefix(rq.path, "/proposals/") {
					continue
				}
				if strings.Contains(body, bad) {
					t.Errorf("%s GET %s (%d) leaks %q", name, rq.path, w.Code, bad)
				}
			}
		}
		b := do(e.env, "GET", "/hosts/alpha-web", h, nil).Body.String()
		if !strings.Contains(b, "for-stack_update-shared-app.yml") {
			t.Errorf("%s: own suggestion missing", name)
		}
	}
	// the global viewer sees the problems of every host
	if b := do(e.env, "GET", "/hosts/bravo-web", uGViewer, nil).Body.String(); !strings.Contains(b, "for-os_update.yml") {
		t.Error("global viewer misses the suggestion")
	}
}

func TestHostRepoNeeds(t *testing.T) {
	t.Parallel()
	h := &store.HostDetail{}
	if len(hostRepoNeeds(h)) != 0 {
		t.Error("needs without findings")
	}
	h.CriticalActionable, h.CriticalRebootNeeded, h.CriticalOrphaned, h.VulnNoFix = 1, 1, 1, 2
	h.ContainerViews = []store.ContainerView{{Total: 3}, {}}
	h.ContainerViews[0].ImageRef = "registry.example.org/x/Nextcloud:29"
	h.Lang.Findings = []store.Finding{{Pkg: "Requests"}}
	h.AppViews = []store.AppView{{Name: "glpi/glpi", Findings: []store.Finding{{}}}, {Name: "quiet"}}
	var got []string
	for _, n := range hostRepoNeeds(h) {
		got = append(got, n.need.Fix+":"+n.need.App)
	}
	want := "os_update:,reboot:,package_remove:,disable_service:,ip_limit:,stack_update:glpi,stack_update:nextcloud,stack_update:requests"
	if strings.Join(got, ",") != want {
		t.Errorf("%v", got)
	}
}
