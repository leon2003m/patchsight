package web

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"html/template"
	"net/http"
	"net/url"
	"strings"
)

// Every user-facing error is a dialog, never plain text. With a session the
// dialog sits in the normal layout (error.html); without one (no identity, no
// access, unknown route) it is a standalone page with the same CSS.

const (
	askAdmin = "If you think this is wrong, ask your administrator."
)

var deniedTmpl = template.Must(template.New("").Funcs(template.FuncMap{"css": func() template.CSS { return template.CSS(deniedCSS) }}).ParseFS(templatesFS, "templates/dialog.html", "templates/denied.html"))

// deniedCSS styles the standalone pages. A user without identity or scope
// may not load /static/, so the page carries its own CSS; the response CSP
// allows exactly this text by hash (deniedCSP).
const deniedCSS = `:root{--bg:#f4f5f7;--surf:#fff;--line:#d9dde3;--fg:#1d232b;--acc:#1f5fbf;color-scheme:light}
@media(prefers-color-scheme:dark){:root:not([data-theme="light"]){--bg:#15181d;--surf:#1c2026;--line:#2f353e;--fg:#e4e8ed;--acc:#5b9bf0;color-scheme:dark}}
:root[data-theme="dark"],:root[data-theme="grey"]{--bg:#15181d;--surf:#1c2026;--line:#2f353e;--fg:#e4e8ed;--acc:#5b9bf0;color-scheme:dark}
body{margin:0;min-height:100vh;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,sans-serif}
dialog[open]{position:fixed;inset:0;z-index:999;display:flex;align-items:center;justify-content:center;width:100%;height:100%;max-width:none;max-height:none;margin:0;padding:16px;border:0;background:rgba(0,0,0,.45);color:var(--fg)}
dialog article{width:100%;max-width:520px;padding:16px 20px;background:var(--surf);border:1px solid var(--line)}
dialog h2{margin:0 0 8px;font-size:18px}
dialog p{margin:0 0 10px;overflow-wrap:anywhere}
dialog footer{text-align:right}
dialog footer a{display:inline-block;padding:8px 14px;border:1px solid var(--line);background:var(--bg);color:var(--fg);text-decoration:none}`

const globalCSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; " +
	"base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

var deniedCSP = func() string {
	sum := sha256.Sum256([]byte(deniedCSS))
	return strings.Replace(globalCSP, "style-src 'self'", "style-src 'self' 'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'", 1)
}()

// deniedFallback is the last resort when even the dialog template fails: a
// constant page, no template.
const deniedFallback = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Something went wrong - PatchSight</title><style>` + deniedCSS + `</style></head><body><dialog open aria-labelledby="dlg-title"><article class="card dlg"><header><h2 id="dlg-title">Something went wrong</h2></header><p>The page could not be shown. Try again in a moment. If it keeps failing, ask your administrator.</p><footer><a href="/">Back</a></footer></article></dialog></body></html>`

// denial is the data of the standalone page; the field names match the
// "dialog" template that the layout pages use too.
type denial struct {
	DlgTitle, Message, Ask, Back, Action string
	Theme, Palette, Skin                 string
}

// dialogTitle is the title for a status when the caller gives none.
func dialogTitle(status int) string {
	switch {
	case status == http.StatusUnauthorized:
		return "Sign-in required"
	case status == http.StatusForbidden:
		return "Permission needed"
	case status == http.StatusNotFound:
		return "Not found"
	case status >= 400 && status < 500:
		return "Request rejected"
	}
	return "Something went wrong"
}

// backLink returns the same-site path of the Referer, else "/". Only path and
// query are kept, so a foreign or odd URL is never reflected.
func (s *Server) backLink(r *http.Request) string {
	u, err := url.Parse(r.Header.Get("Referer"))
	if err != nil || u.Host == "" {
		return "/"
	}
	host := r.Host
	if s.publicOrigin != "" {
		if po, err := url.Parse(s.publicOrigin); err == nil && po.Host != "" {
			host = po.Host
		}
	}
	if !strings.EqualFold(u.Host, host) {
		return "/"
	}
	p := u.EscapedPath()
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.Contains(p, `\`) {
		return "/"
	}
	if u.RawQuery != "" {
		p += "?" + u.RawQuery
	}
	return p
}

// deny writes the standalone dialog page with the given status.
func (s *Server) deny(w http.ResponseWriter, r *http.Request, status int, title, msg, ask string) {
	d := denial{DlgTitle: title, Message: msg, Ask: ask, Back: s.backLink(r),
		Theme: themeValue(r), Palette: paletteValue(r), Skin: skinValue(r)}
	if status == http.StatusUnauthorized {
		// "/" goes through the auth proxy, which starts the sign-in.
		d.Back, d.Action = "/", "Sign in"
	}
	var buf bytes.Buffer
	if err := deniedTmpl.ExecuteTemplate(&buf, "denied", d); err != nil {
		s.log.Error("render denied page", "err", err)
		buf.Reset()
		buf.WriteString(deniedFallback)
		status = http.StatusInternalServerError
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", deniedCSP)
	h.Del("Content-Length")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

// notFoundSniffer turns the ServeMux's own plain 404 and 405 into dialogs.
type notFoundSniffer struct {
	http.ResponseWriter
	s    *Server
	r    *http.Request
	drop bool
}

func (n *notFoundSniffer) WriteHeader(code int) {
	switch code {
	case http.StatusNotFound:
		n.drop = true
		n.s.deny(n.ResponseWriter, n.r, code, "Not found", "This page does not exist.", "")
	case http.StatusMethodNotAllowed:
		n.drop = true
		n.s.deny(n.ResponseWriter, n.r, code, "Request rejected", "This address does not accept that kind of request.", "")
	default:
		n.ResponseWriter.WriteHeader(code)
	}
}

func (n *notFoundSniffer) Write(b []byte) (int, error) {
	if n.drop {
		return len(b), nil
	}
	return n.ResponseWriter.Write(b)
}
