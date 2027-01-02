package web

import (
	"crypto/sha256"
	"encoding/hex"
	"html"
	"html/template"
	"net/http"
	"strings"

	"patchsight"
)

// The What's new page and the update bar. The text is CHANGELOG.md of this
// build (embedded by the root package). It is rendered with a small Markdown
// subset; everything else is escaped, so no raw HTML passes through.

// wnSeenCookie holds the fingerprints of the Added and Changed entries this
// browser has seen. No per-user settings table exists, so a cookie keeps them.
const wnSeenCookie = "pw_wn_seen"

// wnMaxSeen bounds the cookie: only the newest entries count for the bar.
const wnMaxSeen = 150

// wnFold: an entry with more body blocks than this shows the rest in a fold.
const wnFold = 4

type wnEntry struct {
	Kind, Title string
	FP          string        // fingerprint of kind, title and body
	Head        template.HTML // the first blocks
	More        template.HTML // the rest, in a fold
	MoreN       int
}

type wnVersion struct {
	Name, Date string
	Entries    []wnEntry
}

// Label is the heading of the version.
func (v wnVersion) Label() string {
	if v.Name == "Unreleased" {
		return "In this build"
	}
	return v.Name
}

// counts reports whether an entry of this kind makes the update bar show.
func counts(kind string) bool { return kind == "Added" || kind == "Changed" }

// parseChangelog reads Keep a Changelog text: "## [version] - date" starts a
// version, "### Kind - Title" an entry; list items and paragraphs are the body.
func parseChangelog(md string) []wnVersion {
	var vs []wnVersion
	var body []string
	flush := func() {
		if len(vs) == 0 || len(vs[len(vs)-1].Entries) == 0 {
			body = nil
			return
		}
		v := &vs[len(vs)-1]
		e := &v.Entries[len(v.Entries)-1]
		blocks := renderBlocks(body)
		e.FP = fingerprint(e.Kind, e.Title, strings.Join(body, "\n"))
		if len(blocks) > wnFold {
			e.Head, e.More, e.MoreN = wrapBlocks(blocks[:wnFold]), wrapBlocks(blocks[wnFold:]), len(blocks)-wnFold
		} else {
			e.Head = wrapBlocks(blocks)
		}
		body = nil
	}
	for _, line := range strings.Split(strings.ReplaceAll(md, "\r", ""), "\n") {
		switch {
		case strings.HasPrefix(line, "## "):
			flush()
			name, date, _ := strings.Cut(strings.TrimPrefix(line, "## "), " - ")
			vs = append(vs, wnVersion{Name: strings.Trim(strings.TrimSpace(name), "[]"), Date: strings.TrimSpace(date)})
		case strings.HasPrefix(line, "### ") && len(vs) > 0:
			flush()
			kind, title, _ := strings.Cut(strings.TrimPrefix(line, "### "), " - ")
			v := &vs[len(vs)-1]
			v.Entries = append(v.Entries, wnEntry{Kind: strings.TrimSpace(kind), Title: strings.TrimSpace(title)})
		case len(vs) > 0 && len(vs[len(vs)-1].Entries) > 0:
			body = append(body, line)
		}
	}
	flush()
	return vs
}

func fingerprint(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:3])
}

// A block is one rendered body element: "li" (list item, with Sub for nested
// items), "p" (paragraph) or "h4". Wrapped lines are joined to the block above.
type wnBlock struct {
	tag, html string
	sub       []string // nested list items (html)
}

func renderBlocks(lines []string) []wnBlock {
	var out []wnBlock
	var text *string // the text that a continuation line extends
	for _, l := range lines {
		t := strings.TrimSpace(l)
		bullet := strings.HasPrefix(t, "- ") || strings.HasPrefix(t, "* ")
		switch {
		case t == "":
			text = nil
		case bullet && strings.HasPrefix(l, " ") && len(out) > 0 && out[len(out)-1].tag == "li":
			b := &out[len(out)-1]
			b.sub = append(b.sub, inline(t[2:]))
			text = &b.sub[len(b.sub)-1]
		case bullet:
			out = append(out, wnBlock{tag: "li", html: inline(t[2:])})
			text = &out[len(out)-1].html
		case strings.HasPrefix(t, "#### "):
			out = append(out, wnBlock{tag: "h4", html: inline(t[5:])})
			text = nil
		case text != nil:
			*text += " " + inline(t)
		default:
			out = append(out, wnBlock{tag: "p", html: inline(t)})
			text = &out[len(out)-1].html
		}
	}
	return out
}

// wrapBlocks joins blocks; consecutive list items share one <ul>.
func wrapBlocks(bs []wnBlock) template.HTML {
	var b strings.Builder
	inList := false
	for _, x := range bs {
		if inList && x.tag != "li" {
			b.WriteString("</ul>")
			inList = false
		}
		if x.tag == "li" && !inList {
			b.WriteString("<ul>")
			inList = true
		}
		b.WriteString("<" + x.tag + ">" + x.html)
		if len(x.sub) > 0 {
			b.WriteString("<ul><li>" + strings.Join(x.sub, "</li><li>") + "</li></ul>")
		}
		b.WriteString("</" + x.tag + ">")
	}
	if inList {
		b.WriteString("</ul>")
	}
	return template.HTML(b.String()) // #nosec G203 -- every text part went through html.EscapeString
}

// inline renders `code`, **bold** and [text](url). The rest is escaped. A link
// target is used only if it is http(s) or a path on this site.
func inline(s string) string {
	var b strings.Builder
	for len(s) > 0 {
		switch {
		case s[0] == '`':
			if j := strings.IndexByte(s[1:], '`'); j >= 0 {
				b.WriteString("<code>" + html.EscapeString(s[1:1+j]) + "</code>")
				s = s[j+2:]
				continue
			}
		case strings.HasPrefix(s, "**"):
			if j := strings.Index(s[2:], "**"); j > 0 {
				b.WriteString("<strong>" + inline(s[2:2+j]) + "</strong>")
				s = s[j+4:]
				continue
			}
		case s[0] == '[':
			if j := strings.Index(s, "]("); j > 0 {
				if k := strings.IndexByte(s[j+2:], ')'); k >= 0 {
					text, url := s[1:j], s[j+2:j+2+k]
					s = s[j+3+k:]
					b.WriteString(link(text, url))
					continue
				}
			}
		}
		b.WriteString(html.EscapeString(s[:1]))
		s = s[1:]
	}
	return b.String()
}

func link(text, url string) string {
	switch {
	case strings.HasPrefix(url, "https://"), strings.HasPrefix(url, "http://"):
		return `<a href="` + html.EscapeString(url) + `" rel="noopener noreferrer">` + inline(text) + "</a>"
	case strings.HasPrefix(url, "/") && !strings.HasPrefix(url, "//") && !strings.ContainsAny(url, "\\"):
		return `<a href="` + html.EscapeString(url) + `">` + inline(text) + "</a>"
	}
	return inline(text)
}

// wnSeenList returns the fingerprints of the entries that count (newest first).
func wnSeenList(vs []wnVersion) []string {
	var fps []string
	for _, v := range vs {
		for _, e := range v.Entries {
			if counts(e.Kind) && len(fps) < wnMaxSeen {
				fps = append(fps, e.FP)
			}
		}
	}
	return fps
}

// wnUnseen counts the entries that count and are not in the cookie value.
func wnUnseen(vs []wnVersion, seen string) int {
	have := map[string]bool{}
	for _, f := range strings.Split(seen, ".") {
		have[f] = true
	}
	n := 0
	for _, f := range wnSeenList(vs) {
		if !have[f] {
			n++
		}
	}
	return n
}

// markSeen stores the current entries as seen in this browser.
func (s *Server) markSeen(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: wnSeenCookie, Value: strings.Join(wnSeenList(s.changelog), "."), Path: "/", HttpOnly: true,
		Secure: s.cookieSecure, SameSite: http.SameSiteLaxMode, MaxAge: 365 * 24 * 3600}) // #nosec G124 -- Secure is config-driven, default true
}

// updateBar sets the update bar of a page. A browser without the cookie is new
// or has cleared it: it gets the current state as seen and no bar.
func (s *Server) updateBar(w http.ResponseWriter, p *pageCtx, data *pageData) {
	if !p.get {
		return
	}
	if !p.wnHas {
		s.markSeen(w)
		return
	}
	data.UpdateN = wnUnseen(s.changelog, p.wnSeen)
	data.UpdateNext = p.next
}

func (s *Server) handleWhatsNew(w http.ResponseWriter, _ *http.Request, sess Session) {
	s.markSeen(w)
	d := s.base(sess, "What's new")
	d.Versions = s.changelog
	s.render(w, http.StatusOK, "whats_new", d)
}

// handleWhatsNewSeen is the dismiss button of the update bar. It changes only
// a display preference of the caller's own browser; the CSRF check of guard applies.
func (s *Server) handleWhatsNewSeen(w http.ResponseWriter, r *http.Request, _ Session) {
	s.markSeen(w)
	http.Redirect(w, r, safeNext(r.PostFormValue("next")), http.StatusSeeOther) // #nosec G710 -- safeNext returns only a same-site path
}

func loadChangelog() []wnVersion { return parseChangelog(patchsight.Changelog) }
