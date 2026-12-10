package web

import (
	"errors"
	"strings"
	"testing"

	"patchsight/internal/secret"
)

// The unkeyed audit chain is reported on every page; a key removes the banner.
func TestAuditUnkeyedBanner(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	const msg = "Audit log is not keyed"
	if body := do(e, "GET", "/hosts", viewer, nil).Body.String(); !strings.Contains(body, msg) {
		t.Error("no banner without an audit key")
	}
	if err := e.st.SetAuditKey(secret.New(strings.Repeat("k", 40))); err != nil {
		t.Fatal(err)
	}
	if body := do(e, "GET", "/hosts", viewer, nil).Body.String(); strings.Contains(body, msg) {
		t.Error("banner although an audit key is set")
	}
}

// A failed audit verification is shown on every page.
func TestAuditFailedBanner(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	const msg = "Audit log verification FAILED"
	if body := do(e, "GET", "/hosts", viewer, nil).Body.String(); strings.Contains(body, msg) {
		t.Error("banner although nothing failed")
	}
	e.st.SetAuditVerified(errors.New("boom"))
	body := do(e, "GET", "/hosts", viewer, nil).Body.String()
	if !strings.Contains(body, msg) {
		t.Error("no banner after a failed verification")
	}
	if strings.Contains(body, "boom") {
		t.Error("error text leaked into the page")
	}
}

// A failed history consistency check is shown in the configuration warnings of every page.
func TestHistoryCheckBanner(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	const msg = "history consistency check found"
	if body := do(e, "GET", "/hosts", viewer, nil).Body.String(); strings.Contains(body, msg) {
		t.Error("banner although nothing failed")
	}
	e.st.RecordHistoryCheck([]string{"a: 1", "b: 2"})
	body := do(e, "GET", "/hosts", viewer, nil).Body.String()
	if !strings.Contains(body, msg+" 2 problems") || !strings.Contains(body, "failing since") {
		t.Error("no banner after a failed check")
	}
	if strings.Contains(body, "a: 1") {
		t.Error("check names leaked into the page")
	}
	e.st.RecordHistoryCheck(nil)
	if body := do(e, "GET", "/hosts", viewer, nil).Body.String(); strings.Contains(body, msg) {
		t.Error("banner after a clean check")
	}
}
