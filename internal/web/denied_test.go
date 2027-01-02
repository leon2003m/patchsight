package web

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// withReferer returns a copy of h with a Referer set.
func withReferer(h http.Header, ref string) http.Header {
	n := h.Clone()
	if n == nil {
		n = http.Header{}
	}
	n.Set("Referer", ref)
	return n
}

func TestDeniedPagesAreDialogs(t *testing.T) {
	t.Parallel()
	e := setup(t, true)
	c, csrf := login(t, e)
	nobody := hdr("u@x", "unrelated")
	cases := []struct {
		name   string
		method string
		path   string
		h      http.Header
		form   url.Values
		cookie bool
		status int
		old    string
	}{
		{"401", "GET", "/hosts", nil, nil, false, 401, "authentication required\n"},
		{"empty scope", "GET", "/hosts", nobody, nil, false, 403, e.srv.noAccessText() + "\n"},
		{"role", "POST", "/hosts/web1/facts", viewer, url.Values{}, false, 403, "forbidden\n"},
		{"origin", "POST", "/hosts/web1/facts", http.Header{"X-Forwarded-Email": {"admin@x"}, "X-Forwarded-Groups": {"patchsight-admin"}, "Origin": {"http://evil.example"}}, url.Values{"csrf_token": {csrf}}, true, 403, "forbidden\n"},
		{"csrf", "POST", "/hosts/web1/facts", withOrigin(admin), url.Values{"csrf_token": {"bad"}}, true, 403, "forbidden\n"},
		{"bad form", "POST", "/hosts/web1/facts?a=%zz", withOrigin(admin), url.Values{"csrf_token": {csrf}}, true, 400, "bad request\n"},
		{"unknown route", "GET", "/nope/x", nil, nil, false, 404, "404 page not found\n"},
		{"unknown route, signed in", "GET", "/nope/x", admin, nil, false, 404, "404 page not found\n"},
		{"cve bad id", "GET", "/cves/bad%20id/hosts", admin, nil, false, 404, "404 page not found\n"},
		{"static listing", "GET", "/static/", viewer, nil, false, 404, "404 page not found\n"},
		{"fail page", "GET", "/hosts/no-such-host", admin, nil, false, 404, ""},
	}
	for _, tc := range cases {
		for _, ref := range []struct{ in, want string }{
			{"http://evil.example/steal?x=1", "/"},
			{"http://pw.test/hosts?a=b", "/hosts?a=b"},
			{"http://pw.test//evil.example", "/"},
		} {
			var cookies []*http.Cookie
			if tc.cookie {
				cookies = append(cookies, c)
			}
			w := do(e, tc.method, tc.path, withReferer(tc.h, ref.in), tc.form, cookies...)
			body := w.Body.String()
			if w.Code != tc.status {
				t.Errorf("%s: status %d, want %d", tc.name, w.Code, tc.status)
			}
			if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
				t.Errorf("%s: content type %q", tc.name, ct)
			}
			if !strings.Contains(body, "<dialog open") {
				t.Errorf("%s: no dialog in %q", tc.name, body)
			}
			if tc.old != "" && body == tc.old {
				t.Errorf("%s: still the plain text", tc.name)
			}
			link := `<a class="btnlink" href="` + ref.want + `">Back</a>`
			if tc.status == http.StatusUnauthorized {
				link = `<a class="btnlink" href="/">Sign in</a>`
			}
			if !strings.Contains(body, link) {
				t.Errorf("%s: back link for referer %q should be %q: %s", tc.name, ref.in, ref.want, body)
			}
			if w.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Errorf("%s: security headers missing", tc.name)
			}
		}
	}
}

func TestDeniedRoleText(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	w := do(e, "POST", "/hosts/web1/facts", viewer, url.Values{})
	if b := w.Body.String(); !strings.Contains(b, "Permission needed") || !strings.Contains(b, "needs the admin role") || !strings.Contains(b, "highest role is viewer") {
		t.Errorf("role text: %s", b)
	}
	w = do(e, "GET", "/hosts", nil, nil)
	if !strings.Contains(w.Body.String(), "Sign-in required") {
		t.Errorf("401 title: %s", w.Body)
	}
}

func TestRenderFallbackIsDialog(t *testing.T) {
	t.Parallel()
	for _, s := range []string{"<dialog open", "Something went wrong", `<a href="/">Back</a>`} {
		if !strings.Contains(deniedFallback, s) {
			t.Errorf("fallback lacks %q", s)
		}
	}
}

func TestStandalonePageIsSelfStyled(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	for _, w := range []*httptest.ResponseRecorder{
		do(e, "GET", "/hosts", nil, nil),
		do(e, "GET", "/hosts", hdr("u@x", "unrelated"), nil),
		do(e, "GET", "/nope", nil, nil),
	} {
		body := w.Body.String()
		i, j := strings.Index(body, "<style>"), strings.Index(body, "</style>")
		if i < 0 || j < i {
			t.Fatalf("no inline style: %s", body)
		}
		sum := sha256.Sum256([]byte(body[i+len("<style>") : j]))
		want := "style-src 'self' 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
		if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, want) || !strings.Contains(csp, "script-src 'self'") {
			t.Errorf("CSP %q lacks %q", csp, want)
		}
		if strings.Contains(body, "/static/style.css") {
			t.Error("standalone page links a stylesheet it cannot load")
		}
		if strings.Contains(body, "forbidden:") {
			t.Errorf("old prefix: %s", body)
		}
	}
	// the constant fallback carries the same CSS under the same hash
	if !strings.Contains(deniedFallback, "<style>"+deniedCSS+"</style>") {
		t.Error("fallback CSS differs")
	}
	// a role denial has a session, so it is the in-layout dialog
	w := do(e, "POST", "/hosts/web1/facts", viewer, url.Values{})
	if !strings.Contains(w.Body.String(), `<nav id="nav"`) {
		t.Errorf("role denial not in layout: %s", w.Body)
	}
}
