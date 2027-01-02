package web

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
)

func TestSkinCookieSet(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	e.srv.cookieSecure = true
	e.h = e.srv.Handler()
	w := do(e, "GET", "/skin?set=panel&next=/vulns%3Fseverity%3DHIGH", viewer, nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/vulns?severity=HIGH" {
		t.Fatalf("code %d, location %q", w.Code, w.Header().Get("Location"))
	}
	var c *http.Cookie
	for _, x := range w.Result().Cookies() {
		if x.Name == skinCookie {
			c = x
		}
	}
	if c == nil || c.Value != "panel" || c.Path != "/" || !c.HttpOnly || !c.Secure ||
		c.SameSite != http.SameSiteLaxMode || c.MaxAge < 30*24*3600 {
		t.Errorf("bad skin cookie: %+v", c)
	}
	w = do(e, "GET", "/skin?set=default", viewer, nil)
	for _, x := range w.Result().Cookies() {
		if x.Name == skinCookie && x.MaxAge >= 0 {
			t.Errorf("default must delete the cookie: %+v", x)
		}
	}
	for _, v := range []string{"", "Panel", "purple", "panel;x=1"} {
		w := do(e, "GET", "/skin?set="+v, viewer, nil)
		for _, x := range w.Result().Cookies() {
			if x.Name == skinCookie {
				t.Errorf("set=%q set a cookie", v)
			}
		}
	}
}

func TestSkinControlAndAttribute(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	body := do(e, "GET", "/hosts", viewer, nil).Body.String()
	if strings.Contains(body, "data-skin") {
		t.Error("default page has data-skin")
	}
	for _, want := range []string{
		`role="group" aria-label="Look"`,
		`<a class="on" aria-current="true" href="/skin?set=default" referrerpolicy="same-origin"`,
		`<a href="/skin?set=panel" referrerpolicy="same-origin"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("default page lacks %s", want)
		}
	}
	if n := strings.Count(body, `href="/skin?set=panel"`); n != 2 {
		t.Errorf("skin switch appears %d times, want 2 (top bar, drawer)", n)
	}
	body = do(e, "GET", "/hosts", viewer, nil, &http.Cookie{Name: skinCookie, Value: "panel"}).Body.String()
	if !strings.Contains(body, `<html lang="en" data-skin="panel">`) {
		t.Error("panel cookie: data-skin missing")
	}
	if !strings.Contains(body, `<a class="on" aria-current="true" href="/skin?set=panel"`) {
		t.Error("panel page does not mark Panel as current")
	}
	for _, val := range []string{"purple", `panel" onload="x`, "PANEL"} {
		body = do(e, "GET", "/hosts", viewer, nil, &http.Cookie{Name: skinCookie, Value: val}).Body.String()
		if strings.Contains(body, "data-skin") {
			t.Errorf("cookie %q rendered data-skin", val)
		}
	}
	body = do(e, "GET", "/hosts", viewer, nil, &http.Cookie{Name: skinCookie, Value: "panel"},
		&http.Cookie{Name: paletteCookie, Value: "classic"}, &http.Cookie{Name: themeCookie, Value: "dark"}).Body.String()
	if !strings.Contains(body, `<html lang="en" data-theme="dark" data-palette="classic" data-skin="panel">`) {
		t.Error("theme, palette and skin attributes do not combine")
	}
}

// An unknown skin value renders the same page as no value, and the default page
// carries no panel markup beyond the Look switch.
func TestSkinDefaultRenderUnchanged(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	a := do(e, "GET", "/hosts", viewer, nil).Body.String()
	b := do(e, "GET", "/hosts", viewer, nil, &http.Cookie{Name: skinCookie, Value: "bogus"}).Body.String()
	if a != b {
		t.Error("an unknown skin cookie changes the page")
	}
}

// Every rule of skin-panel.css starts with :root[data-skin="panel"], so the default
// look cannot change. The check reads selectors: the text before each "{" that is
// not inside a @media block header, with comments removed.
func TestSkinCSSIsScoped(t *testing.T) {
	t.Parallel()
	b, err := staticFS.ReadFile("static/skin-panel.css")
	if err != nil {
		t.Fatal(err)
	}
	css := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(string(b), "")
	const scope = `:root[data-skin="panel"]`
	depth := 0
	rest := css
	for {
		i := strings.IndexAny(rest, "{}")
		if i < 0 {
			break
		}
		if rest[i] == '}' {
			depth--
			rest = rest[i+1:]
			continue
		}
		head := strings.TrimSpace(rest[:i])
		rest = rest[i+1:]
		depth++
		if strings.HasPrefix(head, "@media") {
			continue
		}
		for _, sel := range strings.Split(head, ",") {
			if !strings.HasPrefix(strings.TrimSpace(sel), scope) {
				t.Errorf("unscoped selector %q", strings.TrimSpace(sel))
			}
		}
	}
}
