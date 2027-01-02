package web

import (
	"net/http"
	"net/url"
	"strings"
)

const themeCookie = "pw_theme"

// themeValue returns the stored theme, strictly "light", "grey", "dark" or
// "auto". The shown names are White (light), Grey and Blue (dark); the cookie
// values of the old Light and Dark choices keep their meaning.
// Anything else (missing, tampered) is "auto".
func themeValue(r *http.Request) string {
	if c, err := r.Cookie(themeCookie); err == nil && (c.Value == "light" || c.Value == "grey" || c.Value == "dark") {
		return c.Value
	}
	return "auto"
}

const paletteCookie = "pw_palette"

// paletteValue returns the stored colour palette: "classic" or "default"
// (the colour-blind-safe palette). Anything else is "default".
func paletteValue(r *http.Request) string {
	if c, err := r.Cookie(paletteCookie); err == nil && c.Value == "classic" {
		return "classic"
	}
	return "default"
}

const skinCookie = "pw_skin"

// skinValue returns the stored look: "panel" or "default" (the console look).
// Anything else is "default".
func skinValue(r *http.Request) string {
	if c, err := r.Cookie(skinCookie); err == nil && c.Value == "panel" {
		return "panel"
	}
	return "default"
}

// pageCtx carries what render needs from the request (render gets no request):
// the theme, the colour palette and the look.
type pageCtx struct {
	http.ResponseWriter
	theme   string
	palette string
	skin    string
	// update bar: the seen cookie of this browser, whether a GET page, the page to return to
	wnSeen, next string
	wnHas, get   bool
	done         string // key of doneNotices from ?done= (GET only)
	back         string // same-site Referer path for the error dialog's Back link
}

func (p *pageCtx) Unwrap() http.ResponseWriter { return p.ResponseWriter }

// safeNext returns v if it is a same-site relative path, else "/".
func safeNext(v string) string {
	if len(v) == 0 || len(v) > 2048 || v[0] != '/' || strings.HasPrefix(v, "//") || strings.ContainsAny(v, "\\\r\n\t") {
		return "/"
	}
	for _, c := range v {
		if c < 0x20 || c == 0x7f {
			return "/"
		}
	}
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || !strings.HasPrefix(u.Path, "/") {
		return "/"
	}
	return v
}

// handleTheme stores the theme choice in a cookie and goes back. It is a GET
// (the viewer role has no POST route) and changes only a display preference of
// the caller's own browser, so a forged request is harmless.
func (s *Server) handleTheme(w http.ResponseWriter, r *http.Request, _ Session) {
	switch set := r.URL.Query().Get("set"); set {
	case "auto", "light", "grey", "dark":
		c := &http.Cookie{Name: themeCookie, Value: set, Path: "/", HttpOnly: true,
			Secure: s.cookieSecure, SameSite: http.SameSiteLaxMode, MaxAge: 365 * 24 * 3600}
		if set == "auto" {
			c.MaxAge = -1 // no cookie is the auto state
			c.Value = ""
		}
		http.SetCookie(w, c) // #nosec G124 -- Secure is config-driven (cookieSecure), default true
	}
	http.Redirect(w, r, s.backTo(r), http.StatusSeeOther) // #nosec G710 -- backTo returns only a same-site path checked by safeNext
}

// handlePalette stores the colour palette choice like handleTheme does: a
// cookie, a GET, only a display preference of the caller's own browser.
func (s *Server) handlePalette(w http.ResponseWriter, r *http.Request, _ Session) {
	s.setChoice(w, r, paletteCookie, "classic")
}

// handleSkin stores the look choice like handlePalette does.
func (s *Server) handleSkin(w http.ResponseWriter, r *http.Request, _ Session) {
	s.setChoice(w, r, skinCookie, "panel")
}

// setChoice sets cookie name to the query value "set" if it is "default" (which
// deletes the cookie: no cookie is the default state) or alt, then goes back.
func (s *Server) setChoice(w http.ResponseWriter, r *http.Request, name, alt string) {
	switch set := r.URL.Query().Get("set"); set {
	case "default", alt:
		c := &http.Cookie{Name: name, Value: set, Path: "/", HttpOnly: true,
			Secure: s.cookieSecure, SameSite: http.SameSiteLaxMode, MaxAge: 365 * 24 * 3600}
		if set == "default" {
			c.MaxAge = -1
			c.Value = ""
		}
		http.SetCookie(w, c) // #nosec G124 -- Secure is config-driven (cookieSecure), default true
	}
	http.Redirect(w, r, s.backTo(r), http.StatusSeeOther) // #nosec G710 -- backTo returns only a same-site path checked by safeNext
}

// backTo is the page the user came from. The page-wide policy is same-origin
// (the theme links also carry referrerpolicy="same-origin"), so the Referer is
// the previous page; it counts only if it is on this host. The path
// is not put into the links, so no page echoes its own URL. Else "/".
func (s *Server) backTo(r *http.Request) string {
	if n := r.URL.Query().Get("next"); n != "" {
		return safeNext(n)
	}
	ref, err := url.Parse(r.Header.Get("Referer"))
	if err != nil || ref.Host == "" || !s.sameOrigin(ref.Scheme+"://"+ref.Host, r) {
		return "/"
	}
	return safeNext(ref.RequestURI())
}
