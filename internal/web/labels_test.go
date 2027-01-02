package web

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"patchsight/internal/store"
)

// The assess page shows human text: a formatted time, no snake_case state or
// justification, while the option values stay the stored enum.
func TestAssessPageShowsReadableText(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	if w := e.postForm(t, uAAdmin, "/hosts/alpha-web/assess", assessForm1("CVE-2026-1000", store.AssessNotAffected)); w.Code != http.StatusSeeOther {
		t.Fatal(w.Code)
	}
	b := do(e.env, "GET", assessURL("alpha-web", "CVE-2026-1000"), uAAdmin, nil).Body.String()
	for _, want := range []string{
		"State <strong>not affected</strong> (the component is not present)",
		`<option value="not_affected" selected>not affected</option>`,
		`<option value="vulnerable_code_not_in_execute_path">the vulnerable code is never executed</option>`,
		`Justification (required for "not affected")`,
	} {
		if !strings.Contains(b, want) {
			t.Errorf("assess page lacks %q", want)
		}
	}
	if !regexp.MustCompile(`on \d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC`).MatchString(b) {
		t.Error("the current assessment time is not formatted")
	}
	if regexp.MustCompile(`on \d{4}-\d{2}-\d{2}T`).MatchString(b) {
		t.Error("a raw RFC 3339 time is shown")
	}
	for _, bad := range []string{"(required for not_affected)", ">under_investigation<", ">vulnerable_code_not_in_execute_path<"} {
		if strings.Contains(b, bad) {
			t.Errorf("assess page shows raw %q", bad)
		}
	}
}

func TestUILabelFallback(t *testing.T) {
	if got := uiLabel("some_new_value"); got != "some new value" {
		t.Errorf("fallback = %q", got)
	}
}

// The approvals list links the host and the Semaphore task and shows the
// status as words.
func TestApprovalsPageReadable(t *testing.T) {
	t.Parallel()
	e := setup(t, true)
	c, csrf := login(t, e)
	if w := do(e, "POST", "/hosts/web1/approve", withOrigin(admin), approveForm(csrf), c); w.Code != 303 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	b := getBody(t, e, admin, "/approvals")
	for _, want := range []string{`<a href="/hosts/web1">web1</a>`, `<td>task running</td>`, `<a href="` + e.semURL + `/project/1/templates/7?t=99" rel="noreferrer noopener">#99</a>`} {
		if !strings.Contains(b, want) {
			t.Errorf("approvals page lacks %q", want)
		}
	}
	if strings.Contains(b, "<td>started</td>") {
		t.Error("raw status shown")
	}
}
