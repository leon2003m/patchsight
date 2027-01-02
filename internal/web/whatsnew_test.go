package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

const wnSample = `# Changelog

## [Unreleased]

### Added - New <b>thing</b>
- Uses ` + "`<i>code</i>`" + ` and **bold** and [docs](https://example.com/a?x=1&y=2) and [home](/hosts).
- Hostile: <script>alert(1)</script> [x](javascript:alert(1)) [y](//evil.test) <img src=x onerror=alert(2)>
- three
- four
- five
- six

### Fixed - A bug
- fixed it

## [1.0.0] - 2026-01-01

### Changed - Old
- old change
`

const wnFixOnly = `## [Unreleased]

### Fixed - A bug
- fixed it
`

func wnCookie(w interface{ Result() *http.Response }) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == wnSeenCookie {
			return c
		}
	}
	return nil
}

func TestWhatsNewRender(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	e.srv.changelog = parseChangelog(wnSample)
	w := do(e, "GET", "/whats-new", viewer, nil)
	if w.Code != 200 {
		t.Fatalf("status %d", w.Code)
	}
	b := w.Body.String()
	for _, want := range []string{"In this build", "1.0.0", "<code>&lt;i&gt;code&lt;/i&gt;</code>", "<strong>bold</strong>",
		`<a href="https://example.com/a?x=1&amp;y=2" rel="noopener noreferrer">docs</a>`, `<a href="/hosts">home</a>`,
		"New &lt;b&gt;thing&lt;/b&gt;", "&lt;script&gt;alert(1)&lt;/script&gt;", "<details><summary>Show 2 more</summary>"} {
		if !strings.Contains(b, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, bad := range []string{"<script>alert", "<img src=x", "javascript:", `href="//evil`, "<b>thing"} {
		if strings.Contains(b, bad) {
			t.Errorf("unsafe output %q", bad)
		}
	}
	if strings.Index(b, "In this build") > strings.Index(b, "1.0.0") {
		t.Error("newest version is not first")
	}
}

func TestWhatsNewRealChangelog(t *testing.T) {
	t.Parallel()
	vs := loadChangelog()
	// Unreleased is empty right after a release; the released versions must parse.
	if len(vs) < 2 || vs[0].Name != "Unreleased" || len(vs[1].Entries) == 0 {
		t.Fatalf("embedded changelog not parsed: %d versions", len(vs))
	}
}

func TestUpdateBar(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	e.srv.changelog = parseChangelog(wnFixOnly)
	// First visit: no cookie, baseline set, no bar.
	w := do(e, "GET", "/hosts", viewer, nil)
	c := wnCookie(w)
	if c == nil || strings.Contains(w.Body.String(), "PatchSight was updated") {
		t.Fatalf("first visit: cookie %v, bar %v", c, strings.Contains(w.Body.String(), "was updated"))
	}
	// An update with a fix only: no bar.
	e.srv.changelog = parseChangelog(wnFixOnly + "\n### Fixed - Another\n- x\n")
	if w = do(e, "GET", "/hosts", viewer, nil, c); strings.Contains(w.Body.String(), "was updated") {
		t.Error("bar for fixes only")
	}
	// An update with two Added/Changed entries: bar with N=2.
	e.srv.changelog = parseChangelog("## [Unreleased]\n\n### Added - A\n- a\n\n### Changed - B\n- b\n\n### Fixed - C\n- c\n" + strings.TrimPrefix(wnFixOnly, "## [Unreleased]\n"))
	w = do(e, "GET", "/hosts?q=1", viewer, nil, c)
	b := w.Body.String()
	if !strings.Contains(b, "PatchSight was updated") || !strings.Contains(b, "(2 changes)") || !strings.Contains(b, `href="/whats-new"`) {
		t.Fatalf("no bar: %s", b)
	}
	if strings.Count(b, "was updated") != 1 {
		t.Error("more than one bar")
	}
	// The bar stays until it is dismissed (same cookie).
	if !strings.Contains(do(e, "GET", "/sources", viewer, nil, c).Body.String(), "was updated") {
		t.Error("bar gone without dismiss")
	}
	// Dismiss: POST with the CSRF token of the session.
	sc := sessionCookieOf(t, w)
	form := url.Values{"csrf_token": {e.srv.csrfToken(sc.Value, "v@x")}, "next": {"/hosts?q=1"}}
	d := do(e, "POST", "/whats-new/seen", withOrigin(viewer), form, sc, c)
	if d.Code != 303 || d.Header().Get("Location") != "/hosts?q=1" {
		t.Fatalf("dismiss: %d %s", d.Code, d.Header().Get("Location"))
	}
	c2 := wnCookie(d)
	if c2 == nil || strings.Contains(do(e, "GET", "/hosts", viewer, nil, c2).Body.String(), "was updated") {
		t.Error("bar after dismiss")
	}
	// Without the CSRF token the dismiss is refused.
	form.Set("csrf_token", "bad")
	if d = do(e, "POST", "/whats-new/seen", withOrigin(viewer), form, sc, c); d.Code != 403 {
		t.Errorf("bad csrf: %d", d.Code)
	}
	// A visit to /whats-new marks the entries as seen too.
	v := do(e, "GET", "/whats-new", viewer, nil, c)
	c3 := wnCookie(v)
	if c3 == nil || strings.Contains(v.Body.String(), "was updated") || strings.Contains(do(e, "GET", "/hosts", viewer, nil, c3).Body.String(), "was updated") {
		t.Error("bar after visit")
	}
	// An off-site next goes to "/".
	form.Set("csrf_token", e.srv.csrfToken(sc.Value, "v@x"))
	form.Set("next", "//evil.test")
	if d = do(e, "POST", "/whats-new/seen", withOrigin(viewer), form, sc, c); d.Header().Get("Location") != "/" {
		t.Errorf("next: %q", d.Header().Get("Location"))
	}
}

func TestUpdateBarNotOnOtherResponses(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	e.srv.changelog = parseChangelog(wnFixOnly)
	c := wnCookie(do(e, "GET", "/hosts", viewer, nil))
	e.srv.changelog = parseChangelog("## [Unreleased]\n\n### Added - A\n- a\n")
	for _, p := range []string{"/static/style.css", "/hosts/nosuchhost"} {
		w := do(e, "GET", p, viewer, nil, c)
		if strings.Contains(w.Body.String(), "was updated") {
			t.Errorf("%s: bar shown", p)
		}
	}
	// A page of another route: the bar shows (control), a plain-text error does not.
	if !strings.Contains(do(e, "GET", "/hosts", viewer, nil, c).Body.String(), "was updated") {
		t.Fatal("control: no bar")
	}
	if w := do(e, "GET", "/hosts", nil, nil, c); strings.Contains(w.Body.String(), "was updated") {
		t.Error("bar on a 401")
	}
}

func sessionCookieOf(t *testing.T, w interface{ Result() *http.Response }) *http.Cookie {
	t.Helper()
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookie {
			return c
		}
	}
	t.Fatal("no session cookie")
	return nil
}

const wnNested = `## [Unreleased]

### Fixed
- **Kernel module item no longer times out**
  - The item ran ` + "`modinfo`" + ` for each module. On hosts with many modules, or under
    load, it was slow.
  - The item has a new field.
- plain item
  wrapped here
- three
- four
- five
- six
`

func TestWhatsNewNestedAndWrapped(t *testing.T) {
	t.Parallel()
	e := parseChangelog(wnNested)[0].Entries[0]
	want := "<ul><li><strong>Kernel module item no longer times out</strong><ul>" +
		"<li>The item ran <code>modinfo</code> for each module. On hosts with many modules, or under load, it was slow.</li>" +
		"<li>The item has a new field.</li></ul></li><li>plain item wrapped here</li><li>three</li><li>four</li></ul>"
	if string(e.Head) != want {
		t.Errorf("head:\n%s\nwant:\n%s", e.Head, want)
	}
	if e.MoreN != 2 || string(e.More) != "<ul><li>five</li><li>six</li></ul>" {
		t.Errorf("fold: %d %q", e.MoreN, e.More)
	}
	if e.FP != fingerprint("Fixed", "", strings.SplitN(wnNested, "### Fixed\n", 2)[1]) {
		t.Error("fingerprint is not computed from the raw body")
	}
}

func TestWhatsNewRealChangelogNoSplitSentences(t *testing.T) {
	t.Parallel()
	for _, v := range loadChangelog() {
		for _, e := range v.Entries {
			for _, h := range []string{string(e.Head), string(e.More)} {
				for _, p := range strings.Split(h, "<p>")[1:] {
					if r := p[0]; r >= 'a' && r <= 'z' {
						t.Fatalf("%s / %s: paragraph starts in lowercase: %.60s", v.Name, e.Title, p)
					}
				}
			}
		}
	}
}
