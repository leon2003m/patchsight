package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"patchsight/internal/store"
)

const (
	imgCVE   = "CVE-2026-3000" // in the shared image, which every host runs
	otherCVE = "CVE-2026-3001" // only in the other side's image
)

func imgURL(host, cve, repo string) string {
	return "/hosts/" + host + "/assess?cve=" + cve + "&image=" + url.QueryEscape(repo)
}

func imgForm(cve, repo, state string) url.Values {
	f := assessForm1(cve, state)
	f.Set("image", repo)
	return f
}

// imageRows counts the assessment rows of the image CVE of a host (any image).
func imageRows(t *testing.T, e *leakEnv, host, cve, repo string) int {
	t.Helper()
	v, ok, err := e.st.AssessmentViewImageScoped(context.Background(), store.AllScope, host, repo, cve)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		return 0
	}
	return len(v.History)
}

func TestAssessImageSingleFlow(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	// the page: the form carries the image, container rows link to it
	w := do(e.env, "GET", imgURL("alpha-web", imgCVE, leakSharedRepo), uAAdmin, nil)
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, `name="image" value="`+leakSharedRepo+`"`) || !strings.Contains(body, "shared-alpha-web") {
		t.Fatalf("image assess page: %d", w.Code)
	}
	host := do(e.env, "GET", "/hosts/alpha-web/vulns?source=container", uAAdmin, nil).Body.String()
	if !strings.Contains(host, "/hosts/alpha-web/assess?cve="+imgCVE+"&amp;image=registry.example%2fshared-app") {
		t.Error("the host page does not link its container findings to the assess page")
	}
	// save
	w = e.postForm(t, uAAdmin, "/hosts/alpha-web/assess", imgForm(imgCVE, leakSharedRepo, store.AssessNotAffected))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/hosts/alpha-web/assess?cve="+imgCVE+"&image=registry.example%2Fshared-app&done=assess-saved" {
		t.Fatalf("save: %d %q", w.Code, w.Header().Get("Location"))
	}
	// the finding moved: host page, /vulns, other hosts untouched
	host = do(e.env, "GET", "/hosts/alpha-web/facts", uViewerOfA(), nil).Body.String()
	for _, want := range []string{`<h2>Assessed not affected</h2><span class="cnt">1</span>`, "the component is not present", "no public repos", "a-admin@x"} {
		if !strings.Contains(host, want) {
			t.Errorf("host page lacks %q", want)
		}
	}
	vulns := do(e.env, "GET", "/vulns?view=findings&host=alpha-web&location=container&q="+imgCVE, uAViewer, nil).Body.String()
	if !strings.Contains(vulns, "No findings") || !strings.Contains(vulns, "Assessed not affected (1)") {
		t.Error("/vulns still lists the assessed container finding as open")
	}
	if b := do(e.env, "GET", "/vulns?view=findings&host=alpha-db&location=container&q="+imgCVE, uAViewer, nil).Body.String(); strings.Contains(b, "Assessed not affected") || !strings.Contains(b, imgCVE) {
		t.Error("another host with the same digest changed")
	}
	// the package assessment key is separate: the page of the same CVE without image is a 404
	if w := do(e.env, "GET", assessURL("alpha-web", imgCVE), uAAdmin, nil); w.Code != http.StatusNotFound {
		t.Errorf("package view of an image CVE: %d", w.Code)
	}
	// access: viewers 403, other tenant 404, other tenant's repo 404, bad repos 404/400
	if w := e.postForm(t, uAViewer, "/hosts/alpha-web/assess", imgForm(imgCVE, leakSharedRepo, store.AssessAffected)); w.Code != http.StatusForbidden {
		t.Errorf("viewer: %d", w.Code)
	}
	for _, host := range []string{"bravo-web", "orphan-x", "ambig-x"} {
		if w := e.postForm(t, uAAdmin, "/hosts/"+host+"/assess", imgForm(imgCVE, leakSharedRepo, store.AssessAffected)); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d, want 404", host, w.Code)
		}
	}
	for name, repo := range map[string]string{"other side's repo": leakOtherRepo, "unknown repo": "nope/nope"} {
		if w := e.postForm(t, uAAdmin, "/hosts/alpha-web/assess", imgForm(imgCVE, repo, store.AssessAffected)); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d, want 404", name, w.Code)
		}
	}
	if w := e.postForm(t, uAAdmin, "/hosts/alpha-web/assess", imgForm(imgCVE, "reg/x:tag", store.AssessAffected)); w.Code != http.StatusBadRequest {
		t.Errorf("repo with a tag: %d, want 400", w.Code)
	}
	// the other side's CVE on the own host is 404 for the page and the save
	if w := do(e.env, "GET", imgURL("alpha-web", otherCVE, leakOtherRepo), uAAdmin, nil); w.Code != http.StatusNotFound {
		t.Errorf("other side's image page: %d", w.Code)
	}
	if n := imageRows(t, e, "alpha-db", imgCVE, leakSharedRepo) + imageRows(t, e, "bravo-web", imgCVE, leakSharedRepo); n != 0 {
		t.Errorf("refused writes wrote %d rows", n)
	}
	// the status API count of the host: the finding is in not_affected, not in findings
	st, _ := e.st.HostStatus(context.Background())
	for _, h := range st {
		if h.Name == "alpha-web" && h.NotAffected != 1 {
			t.Errorf("not_affected: %d", h.NotAffected)
		}
	}
}

func uViewerOfA() http.Header { return uAViewer }

func TestAssessImageOutputIsEscaped(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	f := imgForm(imgCVE, leakSharedRepo, store.AssessNotAffected)
	f.Set("note", `<script>alert(1)</script>`)
	if w := e.postForm(t, uAAdmin, "/hosts/alpha-web/assess", f); w.Code != http.StatusSeeOther {
		t.Fatal(w.Code)
	}
	for _, p := range []string{"/hosts/alpha-web", "/hosts/alpha-web/vulns?status=all", "/hosts/alpha-web/facts", "/hosts/alpha-web/containers", imgURL("alpha-web", imgCVE, leakSharedRepo), "/vulns?host=alpha-web", bulkURL(imgCVE)} {
		if b := do(e.env, "GET", p, uAAdmin, nil).Body.String(); strings.Contains(b, "<script>alert") {
			t.Errorf("%s: unescaped note", p)
		}
	}
}

func bulkURL(cve string) string { return "/vulns/assess?cve=" + cve }

func bulkForm(cve, state string, targets ...string) url.Values {
	f := assessForm1(cve, state)
	f["target"] = targets
	return f
}

func TestBulkAssessPage(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	// a tenant admin sees its own hosts only, with the image scope
	b := do(e.env, "GET", bulkURL(imgCVE), uAAdmin, nil).Body.String()
	for _, want := range []string{`value="i:alpha-web|` + leakSharedRepo + `"`, `value="i:alpha-db|` + leakSharedRepo + `"`, "shared-alpha-web", "Save for the selected targets"} {
		if !strings.Contains(b, want) {
			t.Errorf("tenant admin page lacks %q", want)
		}
	}
	for _, bad := range []string{"bravo", "orphan-x", "ambig-x", `value="i:bravo`} {
		if strings.Contains(b, bad) {
			t.Errorf("tenant admin page leaks %q", bad)
		}
	}
	// a package CVE offers the package scope
	if b := do(e.env, "GET", bulkURL("CVE-2026-1000"), uAAdmin, nil).Body.String(); !strings.Contains(b, `value="p:alpha-web"`) || strings.Contains(b, "checked") {
		t.Error("package target missing or preselected")
	}
	if b := do(e.env, "GET", bulkURL("CVE-2026-1000")+"&all=1", uAAdmin, nil).Body.String(); !strings.Contains(b, "checked") {
		t.Error("all=1 does not preselect")
	}
	// a viewer has no admin scope: no targets, no form, and nothing of the others either
	if w := do(e.env, "GET", bulkURL(imgCVE), uAViewer, nil); w.Code != http.StatusNotFound {
		t.Errorf("viewer: %d", w.Code)
	}
	// the other side's CVE is not found for tenant A
	for _, cve := range []string{"CVE-2026-2000", otherCVE, "", "CVE-NONE"} {
		if w := do(e.env, "GET", bulkURL(cve), uAAdmin, nil); w.Code != http.StatusNotFound {
			t.Errorf("cve %q: %d, want 404", cve, w.Code)
		}
	}
	// a global admin sees all six hosts
	b = do(e.env, "GET", bulkURL(imgCVE), uGAdmin, nil).Body.String()
	for _, h := range leakHosts {
		if !strings.Contains(b, `value="i:`+h.name+`|`) {
			t.Errorf("global admin misses %s", h.name)
		}
	}
	// a global VIEWER has an empty admin scope
	if w := do(e.env, "GET", bulkURL(imgCVE), uGViewer, nil); w.Code != http.StatusNotFound {
		t.Errorf("global viewer: %d", w.Code)
	}
	// mixed roles: only the administered tenant
	mixed := hdr("mixed@x", "pw-a-viewer,pw-b-admin")
	b = do(e.env, "GET", bulkURL(imgCVE), mixed, nil).Body.String()
	if !strings.Contains(b, "bravo-web") || strings.Contains(b, "alpha-web") {
		t.Error("the page does not follow the admin scope")
	}
}

func TestBulkAssessSave(t *testing.T) {
	t.Parallel()
	a := func(h, repo string) string { return "i:" + h + "|" + repo }
	t.Run("writes every target in one transaction, one batch, one redirect", func(t *testing.T) {
		e := newLeakEnv(t)
		w := e.postForm(t, uAAdmin, "/vulns/assess", bulkForm(imgCVE, store.AssessNotAffected, a("alpha-web", leakSharedRepo), a("alpha-db", leakSharedRepo)))
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/vulns/assess?cve="+imgCVE+"&done=assess-bulk-saved" {
			t.Fatalf("%d %q %s", w.Code, w.Header().Get("Location"), w.Body)
		}
		for _, h := range []string{"alpha-web", "alpha-db"} {
			if imageRows(t, e, h, imgCVE, leakSharedRepo) != 1 {
				t.Errorf("%s not written", h)
			}
		}
		evs, _ := e.st.AssessmentEventsAfter(context.Background(), 0, 10)
		if len(evs) != 2 || evs[0].Batch == "" || evs[0].Batch != evs[1].Batch {
			t.Errorf("events: %+v", evs)
		}
		// the page now shows the current assessment
		if b := do(e.env, "GET", bulkURL(imgCVE), uAAdmin, nil).Body.String(); !strings.Contains(b, "not_affected") || !strings.Contains(b, "a-admin@x") {
			t.Error("the bulk page does not show the new assessments")
		}
	})
	t.Run("a package and an image target of one host", func(t *testing.T) {
		e := newLeakEnv(t)
		if w := e.postForm(t, uAAdmin, "/vulns/assess", bulkForm("CVE-2026-1000", store.AssessNotAffected, "p:alpha-web", "p:alpha-db")); w.Code != http.StatusSeeOther {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		if n := assessmentRows(t, e); n != 2 {
			t.Errorf("rows %d", n)
		}
	})
	t.Run("one foreign target fails the whole request and nothing is written", func(t *testing.T) {
		e := newLeakEnv(t)
		for name, bad := range map[string]string{
			"tenant b host": a("bravo-web", leakSharedRepo), "unassigned": a("orphan-x", leakSharedRepo), "ambiguous": "p:ambig-x",
			"no such host": a("nope", leakSharedRepo), "b's repo on an own host": a("alpha-db", leakOtherRepo), "package scope of an image CVE": "p:alpha-db",
		} {
			w := e.postForm(t, uAAdmin, "/vulns/assess", bulkForm(imgCVE, store.AssessNotAffected, a("alpha-web", leakSharedRepo), bad))
			if w.Code != http.StatusNotFound {
				t.Errorf("%s: %d, want 404", name, w.Code)
			}
			if imageRows(t, e, "alpha-web", imgCVE, leakSharedRepo) != 0 {
				t.Fatalf("%s: the valid target was written", name)
			}
		}
		if n := tableCount(t, e, "assessment_events"); n != 0 {
			t.Errorf("%d events", n)
		}
	})
	t.Run("viewers are 403", func(t *testing.T) {
		e := newLeakEnv(t)
		for _, h := range []http.Header{uAViewer, uGViewer} {
			if w := e.postForm(t, h, "/vulns/assess", bulkForm(imgCVE, store.AssessNotAffected, a("alpha-web", leakSharedRepo))); w.Code != http.StatusForbidden {
				t.Errorf("%d", w.Code)
			}
		}
		// the role follows the host's tenant: a viewer of A who administers B cannot write A
		mixed := hdr("mixed@x", "pw-a-viewer,pw-b-admin")
		if w := e.postForm(t, mixed, "/vulns/assess", bulkForm(imgCVE, store.AssessNotAffected, a("alpha-web", leakSharedRepo))); w.Code != http.StatusNotFound {
			t.Errorf("mixed on the viewer side: %d", w.Code)
		}
		if w := e.postForm(t, mixed, "/vulns/assess", bulkForm(imgCVE, store.AssessNotAffected, a("bravo-web", leakSharedRepo))); w.Code != http.StatusSeeOther {
			t.Errorf("mixed on the admin side: %d", w.Code)
		}
		if imageRows(t, e, "alpha-web", imgCVE, leakSharedRepo) != 0 {
			t.Error("a viewer wrote")
		}
	})
	t.Run("global admin reaches everything", func(t *testing.T) {
		e := newLeakEnv(t)
		var ts []string
		for _, h := range leakHosts {
			ts = append(ts, a(h.name, leakSharedRepo))
		}
		if w := e.postForm(t, uGAdmin, "/vulns/assess", bulkForm(imgCVE, store.AssessNotAffected, ts...)); w.Code != http.StatusSeeOther {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		for _, h := range leakHosts {
			if imageRows(t, e, h.name, imgCVE, leakSharedRepo) != 1 {
				t.Errorf("%s not written", h.name)
			}
		}
		es, _ := e.st.AuditList(context.Background(), 50)
		for _, x := range es {
			if x.Action == "assess" && !strings.Contains(x.Params, " tenant=") {
				t.Errorf("audit entry without a tenant tag: %+v", x)
			}
		}
		if err := e.st.Verify(context.Background()); err != nil {
			t.Errorf("audit chain: %v", err)
		}
	})
	t.Run("validation, the cap and csrf", func(t *testing.T) {
		e := newLeakEnv(t)
		ok := a("alpha-web", leakSharedRepo)
		bad := map[string]url.Values{
			"no targets":     bulkForm(imgCVE, store.AssessNotAffected),
			"garbled target": bulkForm(imgCVE, store.AssessNotAffected, ok, "alpha-web"),
			"empty host":     bulkForm(imgCVE, store.AssessNotAffected, ok, "p:"),
			"image no repo":  bulkForm(imgCVE, store.AssessNotAffected, ok, "i:alpha-db|"),
			"no note":        func() url.Values { f := bulkForm(imgCVE, store.AssessNotAffected, ok); f.Set("note", ""); return f }(),
			"bad expiry": func() url.Values {
				f := bulkForm(imgCVE, store.AssessNotAffected, ok)
				f.Set("expiry_days", "x")
				return f
			}(),
		}
		var many []string
		for i := 0; i <= store.MaxBulkTargets; i++ {
			many = append(many, fmt.Sprintf("p:h%d", i))
		}
		bad["too many targets"] = bulkForm(imgCVE, store.AssessNotAffected, many...)
		for name, f := range bad {
			if w := e.postForm(t, uAAdmin, "/vulns/assess", f); w.Code != http.StatusBadRequest {
				t.Errorf("%s: %d, want 400", name, w.Code)
			}
		}
		if imageRows(t, e, "alpha-web", imgCVE, leakSharedRepo) != 0 {
			t.Error("invalid requests wrote")
		}
		c, _ := e.session(t, uAAdmin)
		f := bulkForm(imgCVE, store.AssessNotAffected, ok)
		f.Set("csrf_token", "wrong")
		if w := do(e.env, "POST", "/vulns/assess", withOrigin(uAAdmin), f, c); w.Code != http.StatusForbidden {
			t.Errorf("bad csrf: %d", w.Code)
		}
		if w := do(e.env, "POST", "/vulns/assess", uAAdmin, f, c); w.Code != http.StatusForbidden {
			t.Errorf("no origin: %d", w.Code)
		}
		if imageRows(t, e, "alpha-web", imgCVE, leakSharedRepo) != 0 {
			t.Error("csrf-rejected request wrote")
		}
	})
}

func tableCount(t *testing.T, e *leakEnv, table string) int {
	t.Helper()
	// through the global audit/event readers: the events are the only table without a reader here
	evs, err := e.st.AssessmentEventsAfter(context.Background(), 0, 1000)
	if err != nil || table != "assessment_events" {
		t.Fatal(err)
	}
	return len(evs)
}

// Tenant B's assessments never reach tenant A's pages, whatever the page.
func TestLeakImageAssessmentsAndBulk(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	note := "zzbravonote"
	f := bulkForm(imgCVE, store.AssessNotAffected, "i:bravo-web|"+leakSharedRepo, "i:bravo-db|"+leakSharedRepo, "i:orphan-x|"+leakSharedRepo)
	f.Set("note", note)
	f.Set("fact_key_1", "zzbravo.fact")
	f.Set("fact_value_1", "zzbravo-value")
	if w := e.postForm(t, uGAdmin, "/vulns/assess", f); w.Code != http.StatusSeeOther {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	// and one own assessment of tenant A so the pages have something of their own
	if w := e.postForm(t, uAAdmin, "/vulns/assess", bulkForm(imgCVE, store.AssessNotAffected, "i:alpha-web|"+leakSharedRepo)); w.Code != http.StatusSeeOther {
		t.Fatal(w.Code)
	}
	bad := append(e.otherSide(), note, "zzbravo.fact", "zzbravo-value", "g-admin@x")
	for _, rq := range e.walk(t) {
		if rq.method != http.MethodGet {
			continue
		}
		for name, h := range map[string]http.Header{"a-viewer": uAViewer, "a-admin": uAAdmin} {
			body := stripEcho(do(e.env, rq.method, rq.path, h, nil).Body.String(), rq.path)
			for _, b := range bad {
				if strings.Contains(body, b) {
					t.Errorf("%s GET %s leaks %q", name, rq.path, b)
				}
			}
		}
	}
	// own side shows its assessment, the global admin sees the other side's
	if b := do(e.env, "GET", "/hosts/alpha-web/vulns?status=assessed", uAViewer, nil).Body.String(); !strings.Contains(b, "assessed not affected") {
		t.Error("own assessed finding missing")
	}
	if b := do(e.env, "GET", bulkURL(imgCVE), uGAdmin, nil).Body.String(); !strings.Contains(b, "bravo-web") || !strings.Contains(b, "g-admin@x") {
		t.Error("global admin does not see the other side's assessments")
	}
}
