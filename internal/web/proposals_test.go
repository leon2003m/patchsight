package web

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// withProposal stores a fixable and an unfixable finding for web1 and opens
// the proposal. The CVE title is hostile HTML to check escaping.
func withProposal(t *testing.T, e *env) store.Proposal {
	t.Helper()
	ctx := context.Background()
	fs := []store.Finding{
		{Pkg: "bash", Installed: "5", VulnID: "CVE-2026-1", Severity: "HIGH", FixedVersion: "6", Status: "fixed", Title: "<img src=x onerror=alert(1)>"},
		{Pkg: "libfoo", Installed: "1", VulnID: "CVE-2026-2", Severity: "LOW", Status: "affected", Title: "nofix"},
	}
	if err := e.st.SaveScan(ctx, "web1", "h", "db", fs); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SyncProposals(ctx, "web1", ""); err != nil {
		t.Fatal(err)
	}
	ps, _ := e.st.ListProposals(ctx, 10)
	if len(ps) != 1 {
		t.Fatalf("%+v", ps)
	}
	return ps[0]
}

func TestProposalPages(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	p := withProposal(t, e)
	if err := e.st.SetProposalAISummary(context.Background(), p.ID, p.TargetHash, "<script>alert(2)</script>"); err != nil {
		t.Fatal(err)
	}
	w := do(e, "GET", "/proposals", viewer, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), store.ProposalPath(p.ID)) || !strings.Contains(w.Body.String(), "web1") {
		t.Fatalf("list: %d %s", w.Code, w.Body)
	}
	w = do(e, "GET", store.ProposalPath(p.ID), viewer, nil)
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, "CVE-2026-1") || !strings.Contains(body, "No fix available") || !strings.Contains(body, "CVE-2026-2") {
		t.Fatalf("detail: %d %s", w.Code, body)
	}
	if strings.Contains(body, "<img src=x") || strings.Contains(body, "<script>alert") {
		t.Error("CVE title or AI summary not escaped")
	}
	if !strings.Contains(body, "&lt;script&gt;alert(2)") {
		t.Error("AI summary not shown")
	}
	if strings.Contains(body, "csrf_token") {
		t.Error("viewer sees an approve form")
	}
	if !strings.Contains(body, "open") || !strings.Contains(body, "History") {
		t.Error("state or history missing")
	}
	// Unknown / malformed ids.
	for _, path := range []string{"/proposals/99", "/proposals/abc", "/proposals/-1"} {
		if w := do(e, "GET", path, viewer, nil); w.Code != 404 {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	// Admin sees the form.
	w = do(e, "GET", store.ProposalPath(p.ID), admin, nil)
	if !strings.Contains(w.Body.String(), `action="/proposals/1/approve"`) {
		t.Error("admin sees no approve form")
	}
}

func TestProposalApproveViewerForbidden(t *testing.T) {
	t.Parallel()
	e := setup(t, true)
	withProposal(t, e)
	if w := do(e, "POST", "/proposals/1/approve", withOrigin(viewer), url.Values{"csrf_token": {"x"}}); w.Code != 403 {
		t.Fatalf("viewer POST: %d", w.Code)
	}
}

func TestProposalApproveCSRF(t *testing.T) {
	t.Parallel()
	e := setup(t, true)
	withProposal(t, e)
	c, csrf := login(t, e)
	if w := do(e, "POST", "/proposals/1/approve", admin, url.Values{"csrf_token": {csrf}}, c); w.Code != 403 {
		t.Errorf("no origin: %d", w.Code)
	}
	if w := do(e, "POST", "/proposals/1/approve", withOrigin(admin), url.Values{"csrf_token": {"bad"}}, c); w.Code != 403 {
		t.Errorf("bad token: %d", w.Code)
	}
	if as, _ := e.st.ListApprovals(context.Background(), 10); len(as) != 0 || *e.calls != 0 {
		t.Fatal("approval despite failed checks")
	}
}

func TestProposalApproveStartsTaskOnce(t *testing.T) {
	t.Parallel()
	e := setup(t, true)
	p := withProposal(t, e)
	c, csrf := login(t, e)
	w := do(e, "POST", "/proposals/1/approve", withOrigin(admin), url.Values{"csrf_token": {csrf}}, c)
	if w.Code != 303 || w.Header().Get("Location") != store.ProposalPath(p.ID)+"?done=approved-started" {
		t.Fatalf("%d %s %s", w.Code, w.Header().Get("Location"), w.Body)
	}
	ctx := context.Background()
	as, _ := e.st.ListApprovals(ctx, 10)
	if len(as) != 1 || as[0].Status != "started" || as[0].Template != "os_update" || as[0].Host != "web1" || as[0].Params != `{"target_host":"web1"}` {
		t.Fatalf("%+v", as)
	}
	got, ev, _, _ := e.st.GetProposal(ctx, p.ID)
	if got.State != store.StateStarted || got.ApprovalID != as[0].ID || len(ev) != 3 {
		t.Fatalf("%+v %+v", got, ev)
	}
	// Second POST (double click): conflict, no second task.
	if w := do(e, "POST", "/proposals/1/approve", withOrigin(admin), url.Values{"csrf_token": {csrf}}, c); w.Code != 409 {
		t.Errorf("second approve: %d", w.Code)
	}
	if as, _ = e.st.ListApprovals(ctx, 10); len(as) != 1 || *e.calls != 1 {
		t.Errorf("approvals=%d calls=%d", len(as), *e.calls)
	}
	// The page no longer offers approval.
	if w := do(e, "GET", store.ProposalPath(p.ID), admin, nil); strings.Contains(w.Body.String(), "csrf_token") {
		t.Error("approve form still shown")
	}
	// Task status from the poller completes the proposal path.
	if err := e.st.FinishApproval(ctx, "system", as[0].ID, "success", 99, ""); err != nil {
		t.Fatal(err)
	}
	if got, _, _, _ = e.st.GetProposal(ctx, p.ID); got.State != store.StateAwaitingRescan {
		t.Errorf("%s", got.State)
	}
}

// Runner disabled (audit verification failed): the proposal approval is refused
// before anything is recorded, so the proposal stays open and approvable later.
func TestProposalApproveWithRunnerDisabledStaysOpen(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	p := withProposal(t, e)
	c, csrf := login(t, e)
	if w := do(e, "POST", "/proposals/1/approve", withOrigin(admin), url.Values{"csrf_token": {csrf}}, c); w.Code != 503 {
		t.Fatalf("%d", w.Code)
	}
	ctx := context.Background()
	got, _, _, _ := e.st.GetProposal(ctx, p.ID)
	as, _ := e.st.ListApprovals(ctx, 10)
	if got.State != store.StateOpen || len(as) != 0 {
		t.Errorf("state=%s approvals=%+v", got.State, as)
	}
}

func TestProposalApproveKillSwitchKeepsItOpen(t *testing.T) {
	t.Parallel()
	e := setup(t, true)
	p := withProposal(t, e)
	c, csrf := login(t, e)
	_ = os.WriteFile(e.kill, nil, 0o600)
	if w := do(e, "POST", "/proposals/1/approve", withOrigin(admin), url.Values{"csrf_token": {csrf}}, c); w.Code != 503 {
		t.Fatalf("%d", w.Code)
	}
	got, _, _, _ := e.st.GetProposal(context.Background(), p.ID)
	if got.State != store.StateOpen || *e.calls != 0 {
		t.Fatalf("%+v calls=%d", got, *e.calls)
	}
	// Kill switch lifted: can be approved again.
	_ = os.Remove(e.kill)
	if w := do(e, "POST", "/proposals/1/approve", withOrigin(admin), url.Values{"csrf_token": {csrf}}, c); w.Code != 303 {
		t.Fatalf("retry: %d", w.Code)
	}
}

func TestProposalApproveUnknown(t *testing.T) {
	t.Parallel()
	e := setup(t, true)
	c, csrf := login(t, e)
	if w := do(e, "POST", "/proposals/7/approve", withOrigin(admin), url.Values{"csrf_token": {csrf}}, c); w.Code != 404 {
		t.Fatalf("%d", w.Code)
	}
}

func TestProposalPageShowsProposedFix(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	ctx := context.Background()
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{{
		Name: "web1", ZabbixID: "1", PackagesAt: time.Now(),
		Packages: []inventory.Package{
			{Name: "libssl3", Version: "3.0.11-1", Arch: "amd64", SourceName: "openssl", SourceVersion: "3.0.11-1"},
			{Name: "openssl", Version: "3.0.11-1", Arch: "amd64", SourceName: "openssl", SourceVersion: "3.0.11-1"},
		},
	}}); err != nil {
		t.Fatal(err)
	}
	fs := []store.Finding{
		{Pkg: "libssl3", Installed: "3.0.11-1", VulnID: "CVE-2026-10", Severity: "HIGH", FixedVersion: "3.0.12-1", Status: "fixed", Title: "a"},
		{Pkg: "libssl3", Installed: "3.0.11-1", VulnID: "CVE-2026-11", Severity: "CRITICAL", FixedVersion: "3.0.13-1, 3.1.1-1", Status: "fixed", Title: "b"},
		{Pkg: "openssl", Installed: "3.0.11-1", VulnID: "CVE-2026-10", Severity: "HIGH", FixedVersion: "3.0.12-1", Status: "fixed", Title: "a"},
		{Ecosystem: "pypi", Pkg: "requests", Installed: "2.0", Path: "/opt/<app>", VulnID: "CVE-2026-12", Severity: "LOW", FixedVersion: "2.32.0", Status: "fixed", Title: "c"},
	}
	if err := e.st.SaveScan(ctx, "web1", "h", "db", fs); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SyncProposals(ctx, "web1", ""); err != nil {
		t.Fatal(err)
	}
	ps, _ := e.st.ListProposals(ctx, 10)
	if len(ps) != 1 {
		t.Fatalf("%+v", ps)
	}
	body := do(e, "GET", store.ProposalPath(ps[0].ID), viewer, nil).Body.String()
	for _, want := range []string{
		"Proposed fix",
		"from source package <code>openssl</code>",
		`<pre class="cmd"><code>apt-get update &amp;&amp; apt-get install --only-upgrade libssl3 openssl</code></pre>`,
		"3.0.13-1", // highest of the CVEs, on the installed branch
		"Restart the services",
		"Manual fixes",
		"update <code>requests</code> 2.0 at <code>/opt/&lt;app&gt;</code> to 2.32.0",
		"CVEs fixed by this proposal",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in:\n%s", want, body)
		}
	}
	if strings.Index(body, "Proposed fix") > strings.Index(body, "CVEs fixed by this proposal") {
		t.Error("fix section is not above the CVE table")
	}
	list := do(e, "GET", "/proposals", viewer, nil).Body.String()
	if !strings.Contains(list, "upgrade 2 packages: libssl3, openssl") {
		t.Errorf("list has no fix summary: %s", list)
	}
}

// dropCandidates replaces web1's inventory with fresh data in which apt offers
// no upgrade at all: the proposal's fixed version is then unreachable.
func dropCandidates(t *testing.T, e *env) {
	t.Helper()
	err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{{
		Name: "web1", ZabbixID: "1", PackagesAt: time.Now(),
		Packages: []inventory.Package{{Name: "bash", Version: "5", Arch: "amd64"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
}

func TestProposalApproveNeedsCandidate(t *testing.T) {
	t.Parallel()
	e := setup(t, true)
	p := withProposal(t, e)
	c, csrf := login(t, e)
	ctx := context.Background()
	// Page load: the plan is installable and the form is offered.
	if b := do(e, "GET", store.ProposalPath(p.ID), admin, nil).Body.String(); strings.Contains(b, "Nothing to install.") {
		t.Fatal("page claims nothing to install before the candidate vanished")
	}
	// The candidate vanishes between page load and POST.
	dropCandidates(t, e)
	if b := do(e, "GET", store.ProposalPath(p.ID), admin, nil).Body.String(); !strings.Contains(b, "Nothing to install.") {
		t.Fatal("page does not show nothing to install")
	}
	w := do(e, "POST", store.ProposalPath(p.ID)+"/approve", withOrigin(admin), url.Values{"csrf_token": {csrf}}, c)
	if w.Code != 422 || !strings.Contains(w.Body.String(), "Nothing to install") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	as, _ := e.st.ListApprovals(ctx, 10)
	if len(as) != 0 || *e.calls != 0 {
		t.Errorf("approvals=%d calls=%d", len(as), *e.calls)
	}
	got, _, _, _ := e.st.GetProposal(ctx, p.ID)
	if got.State != store.StateOpen {
		t.Errorf("proposal state %s", got.State)
	}
}
