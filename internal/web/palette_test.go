package web

import (
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestPaletteCookieSet(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	e.srv.cookieSecure = true
	e.h = e.srv.Handler()
	w := do(e, "GET", "/palette?set=classic&next=/vulns%3Fseverity%3DHIGH", viewer, nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/vulns?severity=HIGH" {
		t.Fatalf("code %d, location %q", w.Code, w.Header().Get("Location"))
	}
	var c *http.Cookie
	for _, x := range w.Result().Cookies() {
		if x.Name == paletteCookie {
			c = x
		}
	}
	if c == nil || c.Value != "classic" || c.Path != "/" || !c.HttpOnly || !c.Secure ||
		c.SameSite != http.SameSiteLaxMode || c.MaxAge < 30*24*3600 {
		t.Errorf("bad palette cookie: %+v", c)
	}
	w = do(e, "GET", "/palette?set=default", viewer, nil)
	for _, x := range w.Result().Cookies() {
		if x.Name == paletteCookie && x.MaxAge >= 0 {
			t.Errorf("default must delete the cookie: %+v", x)
		}
	}
	for _, v := range []string{"", "Classic", "purple", "classic;x=1"} {
		w := do(e, "GET", "/palette?set="+v, viewer, nil)
		for _, x := range w.Result().Cookies() {
			if x.Name == paletteCookie {
				t.Errorf("set=%q set a cookie", v)
			}
		}
	}
}

func TestPaletteControlAndAttribute(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	body := do(e, "GET", "/hosts", viewer, nil).Body.String()
	if strings.Contains(body, "data-palette") {
		t.Error("default page has data-palette")
	}
	for _, want := range []string{
		`role="group" aria-label="Colour palette"`,
		`<a class="on" aria-current="true" href="/palette?set=default" referrerpolicy="same-origin"`,
		`<a href="/palette?set=classic" referrerpolicy="same-origin"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("default page lacks %s", want)
		}
	}
	for _, val := range []string{"classic"} {
		body = do(e, "GET", "/hosts", viewer, nil, &http.Cookie{Name: paletteCookie, Value: val}).Body.String()
		if !strings.Contains(body, `<html lang="en" data-palette="classic">`) {
			t.Errorf("cookie %q: data-palette missing", val)
		}
		for _, want := range []string{
			`<a class="on" aria-current="true" href="/palette?set=classic" referrerpolicy="same-origin"`,
			`<a href="/palette?set=default" referrerpolicy="same-origin"`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("classic page lacks %s", want)
			}
		}
	}
	for _, val := range []string{"purple", `classic" onload="x`, "CLASSIC"} {
		body = do(e, "GET", "/hosts", viewer, nil, &http.Cookie{Name: paletteCookie, Value: val}).Body.String()
		if strings.Contains(body, "data-palette") {
			t.Errorf("cookie %q rendered data-palette", val)
		}
	}
	// theme and palette combine
	body = do(e, "GET", "/hosts", viewer, nil, &http.Cookie{Name: paletteCookie, Value: "classic"}, &http.Cookie{Name: themeCookie, Value: "dark"}).Body.String()
	if !strings.Contains(body, `<html lang="en" data-theme="dark" data-palette="classic">`) {
		t.Error("theme and palette attributes do not combine")
	}
}

// cssBlock returns the hex custom properties of the first block that starts with start.
func cssBlock(t *testing.T, start string) map[string]string {
	t.Helper()
	css, err := os.ReadFile("static/style.css")
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(string(css), start)
	if i < 0 {
		t.Fatalf("no %q block", start)
	}
	b := string(css)[i:]
	b = b[:strings.Index(b, "}")]
	m := map[string]string{}
	for _, x := range regexp.MustCompile(`(--[a-z0-9-]+): #([0-9a-f]{6}|[0-9a-f]{3});`).FindAllStringSubmatch(b, -1) {
		h := x[2]
		if len(h) == 3 {
			h = string([]byte{h[0], h[0], h[1], h[1], h[2], h[2]})
		}
		m[x[1]] = "#" + h
	}
	return m
}

// Tokens that are not severity, tier or status colours: the classic palette
// leaves them alone. Every other token of the default block must be overridden.
var nonPaletteTokens = map[string]bool{
	"--bg": true, "--surf": true, "--line": true, "--fg": true, "--mut": true,
	"--acc": true, "--accbg": true, "--mast": true, "--mastfg": true, "--onacc": true,
}

func classicBlocks(t *testing.T) (light, dark, autoDark map[string]string) {
	return cssBlock(t, `:root[data-palette="classic"] {`),
		cssBlock(t, `:root[data-palette="classic"][data-theme="dark"] {`),
		cssBlock(t, `:root[data-palette="classic"]:not([data-theme="light"]) {`)
}

func TestClassicPaletteCoversEveryToken(t *testing.T) {
	t.Parallel()
	defLight, defDark := cssBlock(t, ":root {"), cssBlock(t, `:root[data-theme="dark"] {`)
	clLight, clDark, clAuto := classicBlocks(t)
	for _, c := range []struct {
		name     string
		def, cls map[string]string
	}{{"light", defLight, clLight}, {"dark", defDark, clDark}, {"auto dark", defDark, clAuto}} {
		n := 0
		for tok := range c.def {
			if nonPaletteTokens[tok] {
				continue
			}
			n++
			if c.cls[tok] == "" {
				t.Errorf("classic %s: no override for %s", c.name, tok)
			}
		}
		if n < 15 {
			t.Errorf("classic %s: only %d palette tokens found, parser broken?", c.name, n)
		}
		for tok := range c.cls {
			if c.def[tok] == "" {
				t.Errorf("classic %s: %s is not a default token", c.name, tok)
			}
		}
	}
	for tok, v := range clDark {
		if clAuto[tok] != v {
			t.Errorf("classic dark blocks differ at %s: %s vs %s", tok, v, clAuto[tok])
		}
	}
}

func contrast(t *testing.T, a, b string) float64 {
	la, lb := relLum(t, a), relLum(t, b)
	return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)
}

func TestClassicPaletteContrast(t *testing.T) {
	t.Parallel()
	defLight, defDark := cssBlock(t, ":root {"), cssBlock(t, `:root[data-theme="dark"] {`)
	clLight, clDark, _ := classicBlocks(t)
	for name, c := range map[string]struct{ def, cls map[string]string }{"light": {defLight, clLight}, "dark": {defDark, clDark}} {
		for _, bgTok := range []string{"--surf", "--bg"} {
			bg := c.def[bgTok]
			for _, tok := range []string{"--sev-crit", "--amb-t", "--grn-t"} {
				if cr := contrast(t, c.cls[tok], bg); cr < 4.5 {
					t.Errorf("%s: text %s (%s) on %s (%s) has %.2f, want 4.5", name, tok, c.cls[tok], bgTok, bg, cr)
				}
			}
		}
		// text on the filled critical and high chips
		for _, tok := range []string{"--s1", "--s2"} {
			if cr := contrast(t, c.cls["--onsev"], c.cls[tok]); cr < 4.5 {
				t.Errorf("%s: chip text %s on %s (%s) has %.2f, want 4.5", name, c.cls["--onsev"], tok, c.cls[tok], cr)
			}
		}
		// lines and markers in the history charts
		for _, tok := range []string{"--l1", "--l2", "--l3", "--l4", "--sok"} {
			if cr := contrast(t, c.cls[tok], c.def["--surf"]); cr < 3 {
				t.Errorf("%s: chart colour %s (%s) has %.2f against the card, want 3", name, tok, c.cls[tok], cr)
			}
		}
		// rated severity dots are told apart from each other
		seen := map[string]string{}
		for _, tok := range []string{"--s1", "--s2", "--s3", "--s4", "--sun"} {
			if o, dup := seen[c.cls[tok]]; dup {
				t.Errorf("%s: %s and %s share %s", name, tok, o, c.cls[tok])
			}
			seen[c.cls[tok]] = tok
		}
	}
}
