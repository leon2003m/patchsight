package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"patchsight/internal/store"
)

// selectedOption reports whether the option with this value carries "selected".
func selectedOption(body, value string) bool {
	return strings.Contains(body, `<option value="`+value+`" selected>`)
}

func TestAssessFormPreselectsCurrentState(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	const cve = "CVE-2026-1000"
	if _, b := e.get(t, uAAdmin, assessURL("alpha-web", cve)); strings.Contains(b, `" selected>`) {
		t.Error("no assessment yet, but an option is preselected")
	}
	if w := e.postForm(t, uAAdmin, "/hosts/alpha-web/assess", url.Values{"cve": {cve}, "state": {store.AssessInvestigating}}); w.Code != http.StatusSeeOther {
		t.Fatalf("save: %d %s", w.Code, w.Body)
	}
	if _, b := e.get(t, uAAdmin, assessURL("alpha-web", cve)); !selectedOption(b, store.AssessInvestigating) {
		t.Error("the saved state is not preselected")
	}
	if w := e.postForm(t, uAAdmin, "/hosts/alpha-web/assess", assessForm1(cve, store.AssessNotAffected)); w.Code != http.StatusSeeOther {
		t.Fatalf("save: %d %s", w.Code, w.Body)
	}
	_, b := e.get(t, uAAdmin, assessURL("alpha-web", cve))
	if !selectedOption(b, store.AssessNotAffected) || !selectedOption(b, "component_not_present") {
		t.Error("state and justification are not preselected")
	}
}

func TestAssetReviewFormPreselectsCurrentVerdict(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	if w := e.postForm(t, uAAdmin, "/assets/alpha-fw/review", reviewForm("CVE-2026-7001", store.ReviewMitigated, "firewall rule")); w.Code != http.StatusSeeOther {
		t.Fatalf("save: %d", w.Code)
	}
	if _, b := e.get(t, uAAdmin, "/assets/alpha-fw"); !selectedOption(b, store.ReviewMitigated) {
		t.Error("the saved verdict is not preselected")
	}
}

func TestSuccessNoticeHasOwnClass(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	_, b := e.get(t, uAAdmin, assessURL("alpha-web", "CVE-2026-1000")+"&done=assess-saved")
	if !strings.Contains(b, `<div class="note ok" role="status">The assessment was saved.</div>`) {
		t.Error("success notice lacks the ok class")
	}
}

func TestParamsText(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		`{"target_host":"alpha-web"}`: "target_host: alpha-web",
		`{"b":"2","a":"1"}`:           "a: 1, b: 2",
		`{"n":3,"f":true}`:            "f: true, n: 3",
		`{}`:                          "",
		`not json`:                    "not json",
		`["x"]`:                       `["x"]`,
		`null`:                        "null",
	} {
		if got := paramsText(in); got != want {
			t.Errorf("paramsText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestApprovalsPageParamsReadable(t *testing.T) {
	t.Parallel()
	e := setup(t, true)
	c, csrf := login(t, e)
	if w := do(e, "POST", "/hosts/web1/approve", withOrigin(admin), approveForm(csrf), c); w.Code != 303 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	b := getBody(t, e, admin, "/approvals")
	if !strings.Contains(b, "target_host: web1") || strings.Contains(b, `{&#34;`) || strings.Contains(b, `{"`) {
		t.Error("parameters are not shown as key: value")
	}
}

func TestDialogBodyHasNoRejectedPrefix(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	w := e.postForm(t, uAAdmin, "/hosts/alpha-web/assess", url.Values{"cve": {"CVE-2026-1000"}, "state": {store.AssessInvestigating}, "expiry_days": {"abc"}})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("code %d", w.Code)
	}
	b := w.Body.String()
	if strings.Contains(b, "Rejected:") || !strings.Contains(b, "Assessment not saved") || !strings.Contains(b, "must be a number of days") {
		t.Errorf("dialog: %s", b)
	}
}
