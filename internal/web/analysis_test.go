package web

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"patchsight/internal/store"
)

// assessForm matches the contextual assessment forms (facts, assessment).
var assessForm = regexp.MustCompile(`(?s)<form[^>]*action="[^"]*/(facts|assess)".*?</form>`)

// V1 default (semaphore.enabled = false): no approve or start path exists.
func TestAnalysisOnlyHasNoApproveRoutes(t *testing.T) {
	t.Parallel()
	e := setupAnalysis(t, "")
	p := withProposal(t, e)
	c, csrf := login(t, e)
	for _, path := range []string{"/hosts/web1/approve", store.ProposalPath(p.ID) + "/approve"} {
		for _, h := range []map[string][]string{admin, viewer} {
			w := do(e, "POST", path, withOrigin(h), url.Values{"csrf_token": {csrf}, "template": {"os_update"}}, c)
			if w.Code != 404 {
				t.Errorf("POST %s: %d, want 404", path, w.Code)
			}
		}
	}
	if w := do(e, "GET", "/approvals", admin, nil); w.Code != 404 {
		t.Errorf("GET /approvals: %d, want 404", w.Code)
	}
	for _, rt := range e.srv.Routes() {
		// The contextual assessment (docs/ASSESSMENT.md, single, facts and bulk) is an
		// admin write that starts nothing, so exactly these routes exist in
		// analysis-only mode too. So is confirming the main software of a host and a suggested repository (a mapping only
		// changes which advisories are matched), and confirming unmanaged software. The
		// purge of a retired host only deletes PatchSight's own rows of a host that is
		// gone from Zabbix; it starts nothing on a host. Park and unpark of a host only change what PatchSight collects. The dismiss of the update bar only sets a cookie.
		if rt.Method != "GET" && !slices.Contains([]string{"/hosts/{name}/assess", "/hosts/{name}/facts", "/vulns/assess", "/hosts/{name}/apps/repo", "/hosts/{name}/main-software",
			"/hosts/{name}/confirm", "/confirmations/{id}/edit", "/confirmations/{id}/remove", "/hosts/{name}/purge", "/hosts/{name}/park", "/hosts/{name}/unpark", "/whats-new/seen"}, rt.Path) {
			t.Errorf("analysis-only route table has %s %s", rt.Method, rt.Path)
		}
	}
	as, _ := e.st.ListApprovals(t.Context(), 10)
	if len(as) != 0 || *e.calls != 0 {
		t.Fatalf("approvals=%v calls=%d", as, *e.calls)
	}
}

func TestAnalysisOnlyRendersNoApproveUI(t *testing.T) {
	t.Parallel()
	e := setupAnalysis(t, "https://sem.example/project/1")
	p := withProposal(t, e)
	for _, path := range []string{"/hosts", "/hosts/web1", "/vulns", "/proposals", store.ProposalPath(p.ID)} {
		w := do(e, "GET", path, admin, nil)
		// The assessment forms carry a CSRF token; everything else must not.
		b := assessForm.ReplaceAllString(w.Body.String(), "")
		if w.Code != 200 {
			t.Fatalf("%s: %d", path, w.Code)
		}
		for _, bad := range []string{"csrf_token", "/approve", "/approvals", "Approve", "Kill switch"} {
			if strings.Contains(b, bad) {
				t.Errorf("%s contains %q", path, bad)
			}
		}
	}
	b := do(e, "GET", store.ProposalPath(p.ID), admin, nil).Body.String()
	for _, want := range []string{"CVE-2026-1", "bash", "recommendation", `href="https://sem.example/project/1"`} {
		if !strings.Contains(b, want) {
			t.Errorf("proposal page lacks %q", want)
		}
	}
	// Without a URL there is just the text, no link.
	e = setupAnalysis(t, "")
	p = withProposal(t, e)
	b = do(e, "GET", store.ProposalPath(p.ID), admin, nil).Body.String()
	if !strings.Contains(b, "recommendation") || strings.Contains(b, "sem.example") {
		t.Error("proposal page without semaphore url")
	}
}

// With enabled approvals the UI is unchanged.
func TestApprovalsEnabledStillApproves(t *testing.T) {
	t.Parallel()
	e := setup(t, true)
	p := withProposal(t, e)
	c, csrf := login(t, e)
	w := do(e, "POST", store.ProposalPath(p.ID)+"/approve", withOrigin(admin), url.Values{"csrf_token": {csrf}}, c)
	if w.Code != 303 || *e.calls != 1 {
		t.Fatalf("%d calls=%d", w.Code, *e.calls)
	}
	if !strings.Contains(do(e, "GET", "/hosts/web1", admin, nil).Body.String(), "Approve and start") {
		t.Error("host page lost the approve form")
	}
}
