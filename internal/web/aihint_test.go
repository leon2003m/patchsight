package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"patchsight/internal/store"
)

const aiQuestion = `Does it serve <script>alert(1)</script> public repos?`

// aiEnv is the leak fixture with a description and extracted preconditions for the shared CVE
// (on every host) and for the CVE only the other side has.
func aiEnv(t *testing.T, on bool) *leakEnv {
	t.Helper()
	ctx := context.Background()
	e := newLeakEnv(t)
	e.srv.aiSuggest = on
	for _, h := range leakHosts {
		fs := []store.Finding{{Pkg: "gitlab", Installed: "1", VulnID: "CVE-2026-1000", Severity: "HIGH", FixedVersion: "2", Status: "fixed", Title: "shared", Description: "shared advisory"}}
		if h.tenant != "a" {
			fs = append(fs,
				store.Finding{Pkg: "bravo", Installed: "1", VulnID: "CVE-2026-2000", Severity: "CRITICAL", FixedVersion: "2", Status: "fixed", Title: "other side", Description: "other advisory"},
				store.Finding{Pkg: "bravo", Installed: "1", VulnID: "CVE-2026-2001", Severity: "LOW", Status: "affected", Title: "other side 2"})
		}
		if err := e.st.SaveScan(ctx, h.name, "h", "db", fs); err != nil {
			t.Fatal(err)
		}
	}
	for id, ps := range map[string][]store.Precondition{
		"CVE-2026-1000": {{Fact: "gitlab.public_repos", Question: aiQuestion, Safe: "false"}},
		"CVE-2026-2000": {{Fact: "bravo.secret_feature", Question: "BRAVO ONLY QUESTION", Safe: "off"}},
	} {
		jobs, err := e.st.ExtractionCandidates(ctx, 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, j := range jobs {
			if j.VulnID == id {
				if err := e.st.SaveExtraction(ctx, id, j.Hash, ps); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	return e
}

func (e *leakEnv) get(t *testing.T, h http.Header, path string) (int, string) {
	t.Helper()
	w := do(e.env, "GET", path, h, nil)
	return w.Code, w.Body.String()
}

func setFact(t *testing.T, e *leakEnv, host, key, value string) {
	t.Helper()
	if _, err := e.st.SetFactScoped(context.Background(), store.AllScope, "admin", host, key, value, 0); err != nil {
		t.Fatal(err)
	}
}

const aPage = "/hosts/alpha-web/assess?cve=CVE-2026-1000"

func TestAIQuestionOnAssessPage(t *testing.T) {
	t.Parallel()
	e := aiEnv(t, true)
	code, body := e.get(t, uAAdmin, aPage)
	if code != 200 || !strings.Contains(body, "AI question") || !strings.Contains(body, "AI-generated") {
		t.Fatalf("%d: AI question missing or not labelled", code)
	}
	if strings.Contains(body, "<script>alert(1)") || !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Error("AI text is not escaped")
	}
	// the small form goes to the existing facts route, records only a fact
	for _, want := range []string{`action="/hosts/alpha-web/facts"`, `name="action" value="set"`, `name="key" value="gitlab.public_repos"`, "Record fact"} {
		if !strings.Contains(body, want) {
			t.Errorf("fact form lacks %q", want)
		}
	}
	if strings.Contains(body, "Probably not affected") || strings.Contains(body, "Confirm as not affected") {
		t.Error("a question must not look like a suggestion")
	}
	// the admin's answer through the existing route
	f := url.Values{"action": {"set"}, "key": {"gitlab.public_repos"}, "value": {"false"}}
	if w := e.postForm(t, uAAdmin, "/hosts/alpha-web/facts", f); w.Code != http.StatusSeeOther {
		t.Fatalf("fact post: %d", w.Code)
	}
	_, body = e.get(t, uAAdmin, aPage)
	if !strings.Contains(body, "Probably not affected") {
		t.Error("the answered precondition does not give the suggestion")
	}
}

func TestAIProbablyNotAffectedAdminForm(t *testing.T) {
	t.Parallel()
	e := aiEnv(t, true)
	setFact(t, e, "alpha-web", "gitlab.public_repos", "False")
	_, body := e.get(t, uAAdmin, aPage)
	for _, want := range []string{
		"Probably not affected", "AI suggestion, not an assessment", "fact <code>gitlab.public_repos</code> = False",
		`action="/hosts/alpha-web/assess"`, `name="state" value="not_affected"`, `name="cve" value="CVE-2026-1000"`,
		`name="relies" value="gitlab.public_repos"`, `<option value="vulnerable_code_not_in_execute_path" selected>`,
		"Confirm as not affected", "Confirmed from the AI suggestion", "gitlab.public_repos=False",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("confirm form lacks %q", want)
		}
	}
	if strings.Contains(body, "<script>alert(1)") {
		t.Error("AI text is not escaped")
	}
	// the page only displays: no state changed, the finding is still open
	if n := assessmentRows(t, e); n != 0 {
		t.Errorf("a GET wrote an assessment: %d", n)
	}
	l, _ := e.st.ListFindingsFilteredScoped(context.Background(), store.AllScope, store.FindingFilter{Host: "alpha-web"}, 10)
	if l.Total != 1 || len(l.Assessed) != 0 {
		t.Errorf("the suggestion changed the counts: open %d assessed %d", l.Total, len(l.Assessed))
	}
}

func TestAIConfirmGoesThroughTheExistingRoute(t *testing.T) {
	t.Parallel()
	e := aiEnv(t, true)
	setFact(t, e, "alpha-web", "gitlab.public_repos", "false")
	// what the confirm form submits (its hidden fields, the pre-filled note, a chosen justification)
	f := url.Values{"cve": {"CVE-2026-1000"}, "state": {"not_affected"}, "relies": {"gitlab.public_repos"},
		"justification": {"vulnerable_code_not_in_execute_path"}, "note": {store.SuggestionNote([]store.Matched{{Precondition: store.Precondition{Fact: "gitlab.public_repos"}, Value: "false"}})}}
	// a viewer cannot, and nothing is written
	if w := e.postForm(t, uAViewer, "/hosts/alpha-web/assess", f); w.Code != http.StatusForbidden {
		t.Errorf("viewer confirm: %d", w.Code)
	}
	if n := assessmentRows(t, e); n != 0 {
		t.Fatalf("rows %d", n)
	}
	if w := e.postForm(t, uAAdmin, "/hosts/alpha-web/assess", f); w.Code != http.StatusSeeOther {
		t.Fatalf("admin confirm: %d %s", w.Code, w.Body)
	}
	v, _, _ := e.st.AssessmentViewScoped(context.Background(), store.AllScope, "alpha-web", "CVE-2026-1000")
	c := v.Current
	if c == nil || c.State != store.AssessNotAffected || c.Source != store.SourceHuman || c.Actor != "a-admin@x" || len(c.Facts) != 1 || c.Facts[0] != "gitlab.public_repos" {
		t.Errorf("assessment %+v", c)
	}
	// now it is a human assessment: the hint is context only, no buttons
	_, body := e.get(t, uAAdmin, aPage)
	if strings.Contains(body, "Confirm as not affected") || !strings.Contains(body, "for context only") {
		t.Error("an existing human assessment must turn the hint into context")
	}
}

func TestAIViewerSeesHintWithoutButtons(t *testing.T) {
	t.Parallel()
	e := aiEnv(t, true)
	setFact(t, e, "alpha-web", "gitlab.public_repos", "false")
	// the host's findings only mark the hint; its text and forms are on the assessment page
	if code, body := e.get(t, uAViewer, "/hosts/alpha-web/vulns?status=ai"); code != 200 || !strings.Contains(body, "CVE-2026-1000") || !strings.Contains(body, "AI hint") ||
		strings.Contains(body, "Confirm as not affected") || strings.Contains(body, `name="relies"`) {
		t.Errorf("host findings tab: viewer lacks the AI hint mark or sees buttons (%d)", code)
	}
	for _, path := range []string{aPage} {
		code, body := e.get(t, uAViewer, path)
		if code != 200 || !strings.Contains(body, "Probably not affected") || !strings.Contains(body, "AI suggestion, not an assessment") {
			t.Errorf("%s: viewer lacks the hint (%d)", path, code)
		}
		for _, bad := range []string{"Confirm as not affected", "Record fact", `name="relies"`} {
			if strings.Contains(body, bad) {
				t.Errorf("%s: viewer sees %q", path, bad)
			}
		}
	}
	// a viewer also sees an open question, as text only
	e2 := aiEnv(t, true)
	_, body := e2.get(t, uAViewer, aPage)
	if !strings.Contains(body, "AI question") || strings.Contains(body, "Record fact") {
		t.Error("viewer question view")
	}
}

func TestAIHostPage(t *testing.T) {
	t.Parallel()
	e := aiEnv(t, true)
	// the findings tab lists the hint as a value of the Status filter, with a mark that links to the assessment page
	_, body := e.get(t, uAAdmin, "/hosts/alpha-web/vulns?status=ai")
	for _, want := range []string{"CVE-2026-1000", "AI hint", `href="/hosts/alpha-web/assess?cve=CVE-2026-1000"`, `value="ai" selected`} {
		if !strings.Contains(body, want) {
			t.Errorf("host findings tab lacks %q", want)
		}
	}
	if strings.Contains(body, "<script>alert(1)") || strings.Contains(body, "AI-generated suggestions") {
		t.Error("the host page must not carry the AI text")
	}
	// without the AI feature the filter value does not exist and the mark never shows
	off := aiEnv(t, false)
	if _, b := off.get(t, uAAdmin, "/hosts/alpha-web/vulns?status=ai"); strings.Contains(b, `class="tag"`) || strings.Contains(b, "With AI hint") {
		t.Error("AI hint shown with the feature off")
	}
	// the confirm form is on the assessment page
	setFact(t, e, "alpha-web", "gitlab.public_repos", "false")
	_, body = e.get(t, uAAdmin, aPage)
	if !strings.Contains(body, "Probably not affected") || !strings.Contains(body, `action="/hosts/alpha-web/assess"`) || !strings.Contains(body, "Confirm as not affected") {
		t.Error("assessment page: no confirm form for the admin")
	}
	// the host pages do not carry another tenant's hint
	for _, p := range []string{"/hosts/alpha-web", "/hosts/alpha-web/vulns?status=all", "/hosts/alpha-web/facts"} {
		_, body = e.get(t, uAAdmin, p)
		for _, bad := range []string{"CVE-2026-2000", "BRAVO ONLY QUESTION", "bravo.secret_feature"} {
			if strings.Contains(body, bad) {
				t.Errorf("%s of tenant a shows %q", p, bad)
			}
		}
	}
}

func TestAIOtherTenantIs404AndLeaksNothing(t *testing.T) {
	t.Parallel()
	e := aiEnv(t, true)
	setFact(t, e, "bravo-web", "bravo.secret_feature", "off")
	for _, path := range []string{"/hosts/bravo-web/assess?cve=CVE-2026-2000", "/hosts/bravo-web", "/hosts/orphan-x/assess?cve=CVE-2026-2000", "/hosts/orphan-x"} {
		for name, h := range map[string]http.Header{"tenant a admin": uAAdmin, "tenant a viewer": uAViewer} {
			code, body := e.get(t, h, path)
			if code != http.StatusNotFound || strings.Contains(body, "BRAVO ONLY") || strings.Contains(body, "bravo.secret_feature") {
				t.Errorf("%s %s: %d", name, path, code)
			}
		}
	}
	// the other side's own admin does see it
	if _, body := e.get(t, hdr("b-admin@x", "pw-b-admin"), "/hosts/bravo-web/assess?cve=CVE-2026-2000"); !strings.Contains(body, "Probably not affected") {
		t.Error("b admin lacks the hint")
	}
	// and the fact post of tenant a for a bravo host is refused, nothing is recorded
	f := url.Values{"action": {"set"}, "key": {"bravo.secret_feature"}, "value": {"on"}}
	if w := e.postForm(t, uAAdmin, "/hosts/bravo-web/facts", f); w.Code != http.StatusNotFound {
		t.Errorf("cross-tenant fact: %d", w.Code)
	}
}

func TestAIOffPagesAreUnchanged(t *testing.T) {
	t.Parallel()
	// [llm] disabled: cached results and matching facts exist, the pages show nothing of it
	e := aiEnv(t, false)
	setFact(t, e, "alpha-web", "gitlab.public_repos", "false")
	for _, path := range []string{aPage, "/hosts/alpha-web"} {
		_, body := e.get(t, uAAdmin, path)
		for _, bad := range []string{"AI hint", "AI question", "Probably not affected", "ai-hints", "Confirm as not affected", "AI-generated"} {
			if strings.Contains(body, bad) {
				t.Errorf("%s with AI off shows %q", path, bad)
			}
		}
	}
}

func TestAINoPreconditionsNoHint(t *testing.T) {
	t.Parallel()
	// a CVE without a cached result (extraction not done or failed) shows exactly part 1
	e := newLeakEnv(t)
	e.srv.aiSuggest = true
	for _, path := range []string{aPage, "/hosts/alpha-web"} {
		if _, body := e.get(t, uAAdmin, path); strings.Contains(body, "AI hint") || strings.Contains(body, "ai-hints") {
			t.Errorf("%s: hint without data", path)
		}
	}
}
