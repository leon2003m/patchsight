package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"patchsight/internal/store"
)

// postForm sends a POST with a valid session, CSRF token and Origin.
func (e *leakEnv) postForm(t *testing.T, h http.Header, path string, f url.Values) *httptest.ResponseRecorder {
	t.Helper()
	c, tok := e.session(t, h)
	f.Set("csrf_token", tok)
	return do(e.env, "POST", path, withOrigin(h), f, c)
}

func assessForm1(cve, state string) url.Values {
	f := url.Values{"cve": {cve}, "state": {state}}
	if state == store.AssessNotAffected {
		f.Set("justification", "component_not_present")
		f.Set("note", "no public repos")
	}
	return f
}

func assessURL(host, cve string) string { return "/hosts/" + host + "/assess?cve=" + cve }

func assessmentRows(t *testing.T, e *leakEnv) int {
	t.Helper()
	// the global view: every host's assessments
	n := 0
	for _, h := range leakHosts {
		v, ok, err := e.st.AssessmentViewScoped(context.Background(), store.AllScope, h.name, "CVE-2026-1000")
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			n += len(v.History)
		}
	}
	return n
}

func TestAssessWriteAccessRules(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-1000"
	save := func(host string) string { return "/hosts/" + host + "/assess" }
	t.Run("tenant admin: own host yes, everything else 404 and nothing written", func(t *testing.T) {
		e := newLeakEnv(t)
		if w := e.postForm(t, uAAdmin, save("alpha-web"), assessForm1(cve, store.AssessNotAffected)); w.Code != http.StatusSeeOther {
			t.Fatalf("own host: %d %s", w.Code, w.Body)
		} else if loc := w.Header().Get("Location"); loc != "/hosts/alpha-web/assess?cve="+cve+"&done=assess-saved" {
			t.Errorf("redirect %q", loc)
		} else if code, body := e.get(t, uAAdmin, loc); code != http.StatusOK || !strings.Contains(body, `role="status">The assessment was saved.<`) {
			t.Errorf("the page after the save shows no success notice: %d", code)
		}
		if n := assessmentRows(t, e); n != 1 {
			t.Fatalf("rows %d", n)
		}
		for _, host := range []string{"bravo-web", "bravo-db", "orphan-x", "ambig-x", "no-such-host"} {
			if w := e.postForm(t, uAAdmin, save(host), assessForm1(cve, store.AssessNotAffected)); w.Code != http.StatusNotFound {
				t.Errorf("assess %s: %d, want 404", host, w.Code)
			}
		}
		// a CVE the own host does not have is 404 as well
		if w := e.postForm(t, uAAdmin, save("alpha-web"), assessForm1("CVE-2026-2000", store.AssessAffected)); w.Code != http.StatusNotFound {
			t.Errorf("foreign cve: %d, want 404", w.Code)
		}
		if n := assessmentRows(t, e); n != 1 {
			t.Errorf("a refused write wrote: %d rows", n)
		}
	})
	t.Run("viewers are 403, on their own side too", func(t *testing.T) {
		e := newLeakEnv(t)
		for name, h := range map[string]http.Header{"tenant viewer": uAViewer, "global viewer": uGViewer} {
			for _, host := range []string{"alpha-web", "orphan-x"} {
				// the route needs admin somewhere, so a viewer is 403 before any host is looked at
				if w := e.postForm(t, h, save(host), assessForm1(cve, store.AssessAffected)); w.Code != http.StatusForbidden {
					t.Errorf("%s assess %s: %d, want 403", name, host, w.Code)
				}
			}
			if w := e.postForm(t, h, "/hosts/alpha-web/facts", url.Values{"action": {"set"}, "key": {"k"}, "value": {"v"}}); name == "tenant viewer" && w.Code != http.StatusForbidden {
				t.Errorf("%s fact: %d", name, w.Code)
			}
		}
		if n := assessmentRows(t, e); n != 0 {
			t.Errorf("a viewer wrote: %d rows", n)
		}
	})
	t.Run("role follows the host's tenant", func(t *testing.T) {
		e := newLeakEnv(t)
		mixed := hdr("mixed@x", "pw-a-viewer,pw-b-admin")
		if w := e.postForm(t, mixed, save("alpha-web"), assessForm1(cve, store.AssessAffected)); w.Code != http.StatusForbidden {
			t.Errorf("viewer tenant: %d", w.Code)
		}
		if w := e.postForm(t, mixed, save("bravo-web"), assessForm1(cve, store.AssessAffected)); w.Code != http.StatusSeeOther {
			t.Errorf("admin tenant: %d", w.Code)
		}
		if w := e.postForm(t, mixed, save("orphan-x"), assessForm1(cve, store.AssessAffected)); w.Code != http.StatusNotFound {
			t.Errorf("unassigned host: %d", w.Code)
		}
	})
	t.Run("global admin reaches everything, unassigned and ambiguous hosts included", func(t *testing.T) {
		e := newLeakEnv(t)
		for _, h := range leakHosts {
			if w := e.postForm(t, uGAdmin, save(h.name), assessForm1(cve, store.AssessNotAffected)); w.Code != http.StatusSeeOther {
				t.Errorf("global admin on %s: %d %s", h.name, w.Code, w.Body)
			}
		}
		// the audit entries carry the tenant of the host and the chain verifies
		es, err := e.st.AuditList(context.Background(), 50)
		if err != nil {
			t.Fatal(err)
		}
		tags := map[string]string{}
		for _, a := range es {
			if a.Action == "assess" {
				tags[a.Target] = a.Params[strings.LastIndex(a.Params, " tenant="):]
			}
		}
		want := map[string]string{"alpha-web": " tenant=a", "alpha-db": " tenant=a", "bravo-web": " tenant=b", "bravo-db": " tenant=b", "orphan-x": " tenant=none", "ambig-x": " tenant=none"}
		for h, tag := range want {
			if tags[h] != tag {
				t.Errorf("audit tag of %s: %q, want %q", h, tags[h], tag)
			}
		}
		if err := e.st.Verify(context.Background()); err != nil {
			t.Errorf("audit chain: %v", err)
		}
	})
	t.Run("csrf and origin still apply", func(t *testing.T) {
		e := newLeakEnv(t)
		c, _ := e.session(t, uAAdmin)
		f := assessForm1(cve, store.AssessAffected)
		f.Set("csrf_token", "wrong")
		if w := do(e.env, "POST", save("alpha-web"), withOrigin(uAAdmin), f, c); w.Code != http.StatusForbidden {
			t.Errorf("bad csrf: %d", w.Code)
		}
		if w := do(e.env, "POST", save("alpha-web"), uAAdmin, f, c); w.Code != http.StatusForbidden {
			t.Errorf("no origin: %d", w.Code)
		}
		if n := assessmentRows(t, e); n != 0 {
			t.Errorf("wrote %d rows", n)
		}
	})
}

func TestAssessValidationOverHTTP(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	post := func(f url.Values) int {
		return e.postForm(t, uAAdmin, "/hosts/alpha-web/assess", f).Code
	}
	base := func() url.Values { return assessForm1("CVE-2026-1000", store.AssessNotAffected) }
	bad := map[string]func(url.Values){
		"unknown state":        func(f url.Values) { f.Set("state", "fixed") },
		"no justification":     func(f url.Values) { f.Del("justification") },
		"unknown justif":       func(f url.Values) { f.Set("justification", "x") },
		"no note":              func(f url.Values) { f.Set("note", "") },
		"long note":            func(f url.Values) { f.Set("note", strings.Repeat("a", 501)) },
		"expiry text":          func(f url.Values) { f.Set("expiry_days", "soon") },
		"expiry too long":      func(f url.Values) { f.Set("expiry_days", "366") },
		"expiry zero-negative": func(f url.Values) { f.Set("expiry_days", "-3") },
		"bad fact key":         func(f url.Values) { f.Set("fact_key_1", "Bad Key"); f.Set("fact_value_1", "v") },
		"fact without value":   func(f url.Values) { f.Set("fact_key_1", "k") },
		"fact without key":     func(f url.Values) { f.Set("fact_value_1", "v") },
		"unknown relies":       func(f url.Values) { f["relies"] = []string{"nope"} },
	}
	for name, mod := range bad {
		f := base()
		mod(f)
		if code := post(f); code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, code)
		}
	}
	if n := assessmentRows(t, e); n != 0 {
		t.Errorf("invalid input wrote %d rows", n)
	}
	good := base()
	good.Set("expiry_days", "30")
	good.Set("fact_key_1", "gitlab.public_repos")
	good.Set("fact_value_1", "false")
	if code := post(good); code != http.StatusSeeOther {
		t.Fatalf("valid: %d", code)
	}
	fs, _ := e.st.HostFactsScoped(context.Background(), store.AllScope, "alpha-web")
	if len(fs) != 1 || fs[0].Key != "gitlab.public_repos" || fs[0].ConfirmedBy != "a-admin@x" {
		t.Errorf("facts: %+v", fs)
	}
	// the facts route
	fact := func(f url.Values) int { return e.postForm(t, uAAdmin, "/hosts/alpha-web/facts", f).Code }
	if c := fact(url.Values{"action": {"set"}, "key": {"k2"}, "value": {"v"}, "expiry_days": {"5"}}); c != http.StatusSeeOther {
		t.Errorf("set fact: %d", c)
	}
	for name, f := range map[string]url.Values{
		"unknown action": {"action": {"drop"}, "key": {"k2"}},
		"no action":      {"key": {"k2"}},
		"bad key":        {"action": {"set"}, "key": {"A"}, "value": {"v"}},
		"empty value":    {"action": {"set"}, "key": {"k2"}, "value": {""}},
		"bad expiry":     {"action": {"set"}, "key": {"k2"}, "value": {"v"}, "expiry_days": {"1000"}},
		"expiry not num": {"action": {"set"}, "key": {"k2"}, "value": {"v"}, "expiry_days": {"x"}},
	} {
		if c := fact(f); c != http.StatusBadRequest {
			t.Errorf("fact %s: %d, want 400", name, c)
		}
	}
	if c := fact(url.Values{"action": {"revoke"}, "key": {"nope"}}); c != http.StatusNotFound {
		t.Errorf("revoke missing: %d", c)
	}
	if c := fact(url.Values{"action": {"revoke"}, "key": {"k2"}}); c != http.StatusSeeOther {
		t.Errorf("revoke: %d", c)
	}
	// other tenants' facts are out of reach
	if c := e.postForm(t, uAAdmin, "/hosts/bravo-web/facts", url.Values{"action": {"set"}, "key": {"k"}, "value": {"v"}}).Code; c != http.StatusNotFound {
		t.Errorf("fact on another tenant's host: %d", c)
	}
	if c := e.postForm(t, uAAdmin, "/hosts/orphan-x/facts", url.Values{"action": {"revoke"}, "key": {"k"}}).Code; c != http.StatusNotFound {
		t.Errorf("revoke on an unassigned host: %d", c)
	}
}

func TestAssessPageAccess(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	get := func(h http.Header, host, cve string) *httptest.ResponseRecorder {
		return do(e.env, "GET", assessURL(host, cve), h, nil)
	}
	// own host: viewers see the page without the form, admins with it
	if w := get(uAViewer, "alpha-web", "CVE-2026-1000"); w.Code != 200 || strings.Contains(w.Body.String(), "Save assessment") {
		t.Errorf("viewer: %d form=%v", w.Code, strings.Contains(w.Body.String(), "Save assessment"))
	}
	if w := get(uAAdmin, "alpha-web", "CVE-2026-1000"); w.Code != 200 || !strings.Contains(w.Body.String(), "Save assessment") {
		t.Errorf("admin: %d", w.Code)
	}
	if w := get(uGViewer, "alpha-web", "CVE-2026-1000"); w.Code != 200 || strings.Contains(w.Body.String(), "Save assessment") {
		t.Errorf("global viewer: %d", w.Code)
	}
	mixed := hdr("mixed@x", "pw-a-viewer,pw-b-admin")
	if strings.Contains(get(mixed, "alpha-web", "CVE-2026-1000").Body.String(), "Save assessment") ||
		!strings.Contains(get(mixed, "bravo-web", "CVE-2026-1000").Body.String(), "Save assessment") {
		t.Error("the form does not follow the host's tenant")
	}
	// anything out of reach, or not a finding, is a 404 that echoes nothing
	for _, c := range []struct{ host, cve string }{
		{"bravo-web", "CVE-2026-1000"}, {"orphan-x", "CVE-2026-1000"}, {"ambig-x", "CVE-2026-1000"}, {"no-such-host", "CVE-2026-1000"},
		{"alpha-web", "CVE-2026-2000"}, {"alpha-web", ""}, {"alpha-web", "nonsense"}, {"alpha-web", strings.Repeat("A", 300)},
	} {
		w := get(uAAdmin, c.host, c.cve)
		if w.Code != http.StatusNotFound {
			t.Errorf("%s %q: %d, want 404", c.host, c.cve, w.Code)
		}
		if c.cve != "" && strings.Contains(w.Body.String(), c.cve) {
			t.Errorf("%s %q: the 404 echoes the CVE", c.host, c.cve)
		}
	}
	// a global user sees every host's page
	for _, h := range leakHosts {
		if w := get(uGAdmin, h.name, "CVE-2026-1000"); w.Code != 200 {
			t.Errorf("global admin %s: %d", h.name, w.Code)
		}
	}
}

func TestAssessEffectShownOnPages(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	if w := e.postForm(t, uAAdmin, "/hosts/alpha-web/assess", assessForm1("CVE-2026-1000", store.AssessNotAffected)); w.Code != http.StatusSeeOther {
		t.Fatal(w.Code)
	}
	for _, p := range []string{"/hosts/alpha-web/facts", "/vulns?host=alpha-web", store.ProposalPath(e.proposal["alpha-web"])} {
		b := do(e.env, "GET", p, uAViewer, nil).Body.String()
		for _, want := range []string{"Assessed not affected", "the component is not present", "no public repos", "a-admin@x"} {
			if !strings.Contains(b, want) {
				t.Errorf("%s lacks %q", p, want)
			}
		}
	}
	// the finding is no longer in the open list of /vulns
	b := do(e.env, "GET", "/vulns?view=findings&host=alpha-web&q=CVE-2026-1000", uAViewer, nil).Body.String()
	if !strings.Contains(b, "No findings") {
		t.Error("the assessed finding is still listed as open")
	}
	// the other hosts are untouched
	if b := do(e.env, "GET", "/vulns?view=findings&host=alpha-db", uAViewer, nil).Body.String(); strings.Contains(b, "Assessed not affected") || !strings.Contains(b, "CVE-2026-1000") {
		t.Error("another host changed")
	}
	// the other side never sees it (a B user has no way to reach A's host)
	if b := do(e.env, "GET", "/vulns?view=findings", hdr("b-viewer@x", "pw-b-viewer"), nil).Body.String(); strings.Contains(b, "no public repos") || strings.Contains(b, "alpha-web") {
		t.Error("tenant B sees A's assessment")
	}
	// under_investigation and affected stay in the open list with a mark
	if w := e.postForm(t, uAAdmin, "/hosts/alpha-web/assess", assessForm1("CVE-2026-1000", store.AssessInvestigating)); w.Code != http.StatusSeeOther {
		t.Fatal(w.Code)
	}
	b = do(e.env, "GET", "/vulns?view=findings&host=alpha-web", uAViewer, nil).Body.String()
	if !strings.Contains(b, "under investigation") || strings.Contains(b, "Assessed not affected") {
		t.Error("under investigation is not marked or still lowers the finding")
	}
}

func TestAssessOutputIsEscaped(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	const evil = `<script>alert(1)</script>"><img src=x onerror=alert(2)>`
	f := assessForm1("CVE-2026-1000", store.AssessNotAffected)
	f.Set("note", evil)
	f.Set("fact_key_1", "evil.key")
	f.Set("fact_value_1", evil)
	if w := e.postForm(t, uAAdmin, "/hosts/alpha-web/assess", f); w.Code != http.StatusSeeOther {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	for _, p := range []string{"/hosts/alpha-web", "/hosts/alpha-web/facts", "/hosts/alpha-web/vulns?status=all", "/vulns?host=alpha-web", store.ProposalPath(e.proposal["alpha-web"]), assessURL("alpha-web", "CVE-2026-1000")} {
		b := do(e.env, "GET", p, uAAdmin, nil).Body.String()
		if strings.Contains(b, "<script>alert") || strings.Contains(b, "<img src=x") {
			t.Errorf("%s: unescaped note or fact", p)
		}
	}
	if b := do(e.env, "GET", assessURL("alpha-web", "CVE-2026-1000"), uAAdmin, nil).Body.String(); !strings.Contains(b, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Error("note is not shown escaped")
	}
}

func TestAssessReopenVisibleInUI(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	if w := e.postForm(t, uAAdmin, "/hosts/alpha-web/facts", url.Values{"action": {"set"}, "key": {"gitlab.public_repos"}, "value": {"false"}}); w.Code != http.StatusSeeOther {
		t.Fatal(w.Code)
	}
	f := assessForm1("CVE-2026-1000", store.AssessNotAffected)
	f["relies"] = []string{"gitlab.public_repos"}
	if w := e.postForm(t, uAAdmin, "/hosts/alpha-web/assess", f); w.Code != http.StatusSeeOther {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if b := do(e.env, "GET", "/hosts/alpha-web/facts", uAAdmin, nil).Body.String(); !strings.Contains(b, `<h2>Assessed not affected</h2><span class="cnt">1</span>`) || !strings.Contains(b, "gitlab.public_repos") {
		t.Fatal("assessment or fact not shown")
	}
	if w := e.postForm(t, uAAdmin, "/hosts/alpha-web/facts", url.Values{"action": {"set"}, "key": {"gitlab.public_repos"}, "value": {"true"}}); w.Code != http.StatusSeeOther {
		t.Fatal(w.Code)
	}
	b := do(e.env, "GET", "/vulns?view=findings&host=alpha-web", uAAdmin, nil).Body.String()
	if !strings.Contains(b, "under investigation (fact gitlab.public_repos changed)") || strings.Contains(b, "Assessed not affected") {
		t.Error("the finding was not reopened in the UI")
	}
	if w := e.postForm(t, uAAdmin, "/hosts/alpha-web/facts", url.Values{"action": {"revoke"}, "key": {"gitlab.public_repos"}}); w.Code != http.StatusSeeOther {
		t.Fatal(w.Code)
	}
	if b := do(e.env, "GET", "/hosts/alpha-web/facts", uAAdmin, nil).Body.String(); strings.Contains(b, "<code>gitlab.public_repos</code></td>") {
		t.Error("revoked fact still listed")
	}
}

func TestFactFormKnownKeysAndExpiry(t *testing.T) {
	e := newLeakEnv(t)
	ctx := context.Background()
	post := func(f url.Values) *httptest.ResponseRecorder {
		f.Set("action", "set")
		return e.postForm(t, uAAdmin, "/hosts/alpha-web/facts", f)
	}
	facts := func() map[string]store.Fact {
		fs, err := e.st.HostFactsScoped(ctx, store.AllScope, "alpha-web")
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]store.Fact{}
		for _, f := range fs {
			m[f.Key] = f
		}
		return m
	}
	// the form offers every known key from the Go list, in groups, with plain labels
	_, page := e.get(t, uAAdmin, "/hosts/alpha-web/facts")
	for _, k := range store.KnownFacts {
		if !strings.Contains(page, `<option value="`+k.Key+`" data-values="true false">`+k.Label+" ("+k.Key+")") {
			t.Errorf("form lacks known key %s", k.Key)
		}
	}
	for _, want := range []string{`<optgroup label="Exposure">`, `<optgroup label="Access">`, `<optgroup label="Applications">`,
		`<option value="true">Yes</option>`, `<option value="false">No</option>`,
		`name="key_choice"`, `value="custom"`, `name="value_choice"`, `name="never_expires"`, `id="fact-days"`, `/static/factform.js`} {
		if !strings.Contains(page, want) {
			t.Errorf("form lacks %s", want)
		}
	}
	if strings.Contains(page, `<option value="true">true</option>`) {
		t.Error("the value select shows raw true")
	}
	if code, js := e.get(t, uAAdmin, "/static/factform.js"); code != http.StatusOK || !strings.Contains(js, "fact-key") {
		t.Errorf("factform.js: %d", code)
	}

	t.Run("known key with an allowed value", func(t *testing.T) {
		if w := post(url.Values{"key_choice": {"gitlab.public_repos"}, "value_choice": {"false"}, "expiry_days": {"7"}}); w.Code != http.StatusSeeOther {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		if f := facts()["gitlab.public_repos"]; f.Value != "false" || f.ExpiresAt == "" {
			t.Errorf("fact: %+v", f)
		}
	})
	t.Run("known key with an invalid value", func(t *testing.T) {
		w := post(url.Values{"key_choice": {"host.internet_reachable"}, "value": {"maybe"}})
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "must be one of: true, false") {
			t.Errorf("%d %s", w.Code, w.Body)
		}
		if _, ok := facts()["host.internet_reachable"]; ok {
			t.Error("invalid value was saved")
		}
	})
	t.Run("no fact chosen", func(t *testing.T) {
		if !strings.Contains(page, `<option value="">Choose a fact</option>`) {
			t.Error("form lacks the empty first option")
		}
		for _, f := range []url.Values{{"key_choice": {""}, "value_choice": {"true"}}, {"key_choice": {""}, "value": {"x"}}, {"key_choice": {"custom"}, "value": {"x"}}} {
			if w := post(f); w.Code != http.StatusBadRequest {
				t.Errorf("empty fact %v: %d", f, w.Code)
			}
		}
		if len(facts()) != 1 {
			t.Errorf("an empty fact was saved: %v", facts())
		}
	})
	t.Run("custom key", func(t *testing.T) {
		if w := post(url.Values{"key_choice": {"custom"}, "key": {"nginx.public"}, "value": {"anything goes"}}); w.Code != http.StatusSeeOther {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		if f := facts()["nginx.public"]; f.Value != "anything goes" {
			t.Errorf("fact: %+v", f)
		}
		if w := post(url.Values{"key_choice": {"custom"}, "key": {"Bad Key"}, "value": {"v"}}); w.Code != http.StatusBadRequest {
			t.Errorf("bad custom key: %d", w.Code)
		}
	})
	t.Run("never expires", func(t *testing.T) {
		if w := post(url.Values{"key_choice": {"ssh.present"}, "value_choice": {"true"}, "expiry_days": {"3"}, "never_expires": {"1"}}); w.Code != http.StatusSeeOther {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		if f := facts()["ssh.present"]; f.ExpiresAt != "" {
			t.Errorf("expires %q, want none", f.ExpiresAt)
		}
		_, page := e.get(t, uAAdmin, "/hosts/alpha-web/facts")
		if !strings.Contains(page, `data-label="Expires">never</td>`) {
			t.Error("the table does not show never")
		}
		// the sweep keeps it
		if _, err := e.st.SweepAssessments(ctx); err != nil {
			t.Fatal(err)
		}
		if _, ok := facts()["ssh.present"]; !ok {
			t.Error("the sweep removed a fact without expiry")
		}
	})
	t.Run("a negative number of days is refused", func(t *testing.T) {
		if w := post(url.Values{"key": {"k3"}, "value": {"v"}, "expiry_days": {"-1"}}); w.Code != http.StatusBadRequest {
			t.Errorf("%d", w.Code)
		}
	})
	t.Run("days still work", func(t *testing.T) {
		if w := post(url.Values{"key": {"k4"}, "value": {"v"}, "expiry_days": {"5"}}); w.Code != http.StatusSeeOther {
			t.Fatalf("%d", w.Code)
		}
		if f := facts()["k4"]; f.ExpiresAt == "" {
			t.Error("days did not set an expiry")
		}
	})
}
