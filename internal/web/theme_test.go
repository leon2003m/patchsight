package web

import (
	"net/http"
	"strings"
	"testing"
)

func TestThemeCookieSet(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	e.srv.cookieSecure = true
	e.h = e.srv.Handler()
	for _, who := range []http.Header{viewer, admin} {
		w := do(e, "GET", "/theme?set=dark&next=/vulns%3Fseverity%3DHIGH", who, nil)
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/vulns?severity=HIGH" {
			t.Fatalf("code %d, location %q", w.Code, w.Header().Get("Location"))
		}
		var c *http.Cookie
		for _, x := range w.Result().Cookies() {
			if x.Name == themeCookie {
				c = x
			}
		}
		if c == nil || c.Value != "dark" || c.Path != "/" || !c.HttpOnly || !c.Secure ||
			c.SameSite != http.SameSiteLaxMode || c.MaxAge < 30*24*3600 {
			t.Errorf("bad theme cookie: %+v", c)
		}
	}
	// Auto clears the cookie.
	w := do(e, "GET", "/theme?set=auto", viewer, nil)
	for _, x := range w.Result().Cookies() {
		if x.Name == themeCookie && x.MaxAge >= 0 {
			t.Errorf("auto must delete the cookie: %+v", x)
		}
	}
}

func TestThemeInvalidValueIgnored(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	for _, v := range []string{"", "Dark", "purple", "dark;x=1", "light%0d%0a"} {
		w := do(e, "GET", "/theme?set="+v, viewer, nil)
		for _, x := range w.Result().Cookies() {
			if x.Name == themeCookie {
				t.Errorf("set=%q set a cookie", v)
			}
		}
		if w.Header().Get("Location") != "/" {
			t.Errorf("set=%q: location %q", v, w.Header().Get("Location"))
		}
	}
}

func TestThemeRenderedFromCookie(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	for _, tc := range []struct {
		val  string
		want string // "" = no data-theme attribute
	}{
		{"light", `data-theme="light"`}, {"dark", `data-theme="dark"`}, {"grey", `data-theme="grey"`},
		{"auto", ""}, {"", ""}, {"purple", ""}, {`dark" onload="x`, ""}, {"DARK", ""},
	} {
		body := do(e, "GET", "/hosts", viewer, nil, &http.Cookie{Name: themeCookie, Value: tc.val}).Body.String()
		if tc.want == "" {
			if strings.Contains(body, "data-theme") {
				t.Errorf("cookie %q: data-theme rendered", tc.val)
			}
		} else if !strings.Contains(body, "<html lang=\"en\" "+tc.want+">") {
			t.Errorf("cookie %q: %s missing", tc.val, tc.want)
		}
	}
	body := do(e, "GET", "/hosts", viewer, nil).Body.String()
	for _, want := range []string{`href="/theme?set=light" referrerpolicy="same-origin">White</a>`, `href="/theme?set=grey" referrerpolicy="same-origin">Grey</a>`, `href="/theme?set=dark" referrerpolicy="same-origin">Blue</a>`, `href="/theme?set=auto" referrerpolicy="same-origin"`} {
		if !strings.Contains(body, want) {
			t.Errorf("switch lacks %s", want)
		}
	}
}

func TestThemeRedirectSafe(t *testing.T) {
	t.Parallel()
	for next, want := range map[string]string{
		"/hosts/web1":            "/hosts/web1",
		"/vulns?a=b":             "/vulns?a=b",
		"":                       "/",
		"hosts":                  "/",
		"//evil.example":         "/",
		"/\\evil.example":        "/",
		"https://evil.example/x": "/",
		"javascript:alert(1)":    "/",
		"/ok\r\nSet-Cookie: a=b": "/",
	} {
		if got := safeNext(next); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", next, got, want)
		}
	}
	e := setup(t, false)
	for _, next := range []string{"//evil.example", "https://evil.example", "%2F%5Cevil.example"} {
		w := do(e, "GET", "/theme?set=light&next="+next, viewer, nil)
		if w.Header().Get("Location") != "/" {
			t.Errorf("next=%q: location %q", next, w.Header().Get("Location"))
		}
	}
}

func TestThemeRouteRegistered(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	found := false
	for _, rt := range e.srv.Routes() {
		if rt.Method == http.MethodGet && rt.Path == "/theme" {
			found = rt.Role == RoleViewer
		}
	}
	if !found {
		t.Error("GET /theme must exist with the viewer role")
	}
	if w := do(e, "GET", "/theme?set=dark", nil, nil); w.Code != http.StatusUnauthorized {
		t.Errorf("anonymous: %d", w.Code)
	}
}

func TestThemeGreySetAndOldValues(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	w := do(e, "GET", "/theme?set=grey", viewer, nil)
	var got *http.Cookie
	for _, x := range w.Result().Cookies() {
		if x.Name == themeCookie {
			got = x
		}
	}
	if got == nil || got.Value != "grey" {
		t.Fatalf("grey cookie: %+v", got)
	}
	// the old Light and Dark cookies still select White and Blue
	for val, label := range map[string]string{"light": "White", "dark": "Blue", "grey": "Grey"} {
		body := do(e, "GET", "/hosts", viewer, nil, &http.Cookie{Name: themeCookie, Value: val}).Body.String()
		if !strings.Contains(body, `<a class="on" aria-current="true" href="/theme?set=`+val+`" referrerpolicy="same-origin">`+label+`</a>`) {
			t.Errorf("cookie %q: %s not marked active", val, label)
		}
	}
}
