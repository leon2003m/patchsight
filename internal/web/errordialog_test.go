package web

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// assertDialogBody fails when an error response is not the in-app dialog page (HTML with an open
// dialog), which is what a status-code-only assertion cannot see.
func assertDialogBody(t *testing.T, what string, w *httptest.ResponseRecorder) {
	t.Helper()
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("%s: status %d content type %q, want text/html", what, w.Code, ct)
	}
	body := w.Body.String()
	if !strings.Contains(body, "<dialog open") {
		t.Errorf("%s: status %d body is not the in-app dialog: %.200q", what, w.Code, body)
	}
}

// Every registered route answers every cheap error with the dialog page, not plain text:
// 401 without identity, 403 for a user without a role, 403 for a viewer on an admin route,
// 403 for a POST with a bad CSRF token, and any error for an unknown host or id.
func TestEveryRouteErrorIsADialog(t *testing.T) {
	t.Parallel()
	e := setup(t, true)
	c, csrf := login(t, e)
	seen := map[int]int{}
	for _, rt := range e.srv.Routes() {
		if strings.HasPrefix(rt.Path, "/static") {
			continue
		}
		fill := func(name, id string) string {
			return strings.NewReplacer("{name}", name, "{id}", id, "{$}", "").Replace(rt.Path)
		}
		path := fill("web1", "1")
		check := func(what string, w *httptest.ResponseRecorder, want int) {
			t.Helper()
			seen[w.Code]++
			if want != 0 && w.Code != want {
				t.Errorf("%s %s %s: status %d, want %d", rt.Method, path, what, w.Code, want)
				return
			}
			if w.Code >= 400 {
				assertDialogBody(t, rt.Method+" "+path+" "+what, w)
			}
		}
		var form url.Values
		if rt.Method != "GET" {
			form = url.Values{}
		}
		check("no identity", do(e, rt.Method, path, nil, form), 401)
		check("no role", do(e, rt.Method, path, hdr("u@x", "unrelated"), form), 403)
		if rt.Role == RoleAdmin {
			check("viewer on admin route", do(e, rt.Method, path, withOrigin(viewer), form), 403)
		}
		if rt.Method != "GET" {
			check("bad csrf", do(e, rt.Method, path, withOrigin(admin), url.Values{"csrf_token": {"bad"}}, c), 403)
		}
		if strings.Contains(rt.Path, "{name}") || strings.Contains(rt.Path, "{id}") {
			p := fill("no-such-host", "999999")
			var f url.Values
			if rt.Method != "GET" {
				f = url.Values{"csrf_token": {csrf}}
			}
			w := do(e, rt.Method, p, withOrigin(admin), f, c)
			path = p
			check("unknown id", w, 0)
		}
	}
	for _, want := range []int{401, 403, 404} {
		if seen[want] == 0 {
			t.Errorf("no route produced a %d: the test checks nothing for it (%v)", want, seen)
		}
	}
}
