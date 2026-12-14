package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// A lookup on /history that finds nothing shows the error by the form with the typed value kept;
// a known id or package still redirects.
func TestHistoryLookupInlineError(t *testing.T) {
	t.Parallel()
	e := newHistEnv(t)
	for _, tc := range []struct{ name, path, input, msg, errID string }{
		{"bad format", "/history/cve?id=" + url.QueryEscape("../x"), `value="../x"`, "not a valid CVE or advisory id", "cve-err"},
		{"unknown cve", "/history/cve?id=CVE-2026-99999", `value="CVE-2026-99999"`, "CVE-2026-99999 is not known to PatchSight", "cve-err"},
		{"bad package", "/history/package?name=" + url.QueryEscape("a b"), `value="a b"`, "not a valid package name", "pkg-err"},
		{"unknown package", "/history/package?name=nosuchpkg", `value="nosuchpkg"`, "nosuchpkg is not known to PatchSight", "pkg-err"},
	} {
		w := do(e.env, "GET", tc.path, histG, nil)
		body := w.Body.String()
		if w.Code != http.StatusUnprocessableEntity || w.Header().Get("Location") != "" {
			t.Errorf("%s: status %d, want 422 without redirect", tc.name, w.Code)
		}
		for _, want := range []string{tc.msg, tc.input, `aria-invalid="true"`, `aria-describedby="` + tc.errID + `"`, `id="` + tc.errID + `"`, "Open at the same time"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: body lacks %q", tc.name, want)
			}
		}
	}
	// known ids redirect as before; empty input is unchanged
	for from, to := range map[string]string{
		"/history/cve?id=CVE-2026-5000": "/cves/CVE-2026-5000/timeline",
		"/history/package?name=openssl": "/package/history?name=openssl",
		"/history/cve?id=":              "/history",
		"/history/package?name=":        "/packages",
		"/history/package?name=%20%20":  "/packages",
	} {
		if w := do(e.env, "GET", from, histG, nil); w.Code != http.StatusFound || w.Header().Get("Location") != to {
			t.Errorf("%s: %d -> %q, want 302 -> %q", from, w.Code, w.Header().Get("Location"), to)
		}
	}
	if b := e.get(t, histG, "/history", 200); strings.Contains(b, "aria-invalid") {
		t.Error("plain /history shows an error")
	}
	// a tenant does not learn of a CVE it cannot see: CVE-2026-5001 is on bravo-1 (tenant b) only
	if w := do(e.env, "GET", "/history/cve?id=CVE-2026-5001", histA, nil); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("out-of-scope cve: %d, want 422", w.Code)
	}
}
