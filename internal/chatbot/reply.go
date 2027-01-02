package chatbot

import (
	"html"
	"strconv"
	"strings"
	"unicode/utf8"

	"patchsight/internal/notify"
)

// Bounds of a reply.
const (
	maxReplyRunes  = 3000
	maxLineRunes   = 300
	maxCaveatRunes = 900
	maxHostLines   = 10 // named hosts per CVE
	maxFieldRunes  = 100
	maxTitleRunes  = 150
)

// line is one line of a reply in both forms. Everything that is not a literal
// of this package goes through U, which cleans, defangs and escapes it; the
// HTML never contains markup from untrusted text.
type line struct {
	plain strings.Builder
	html  strings.Builder
}

func newLine() *line { return &line{} }

// T appends trusted literal text.
func (l *line) T(s string) *line {
	l.plain.WriteString(s)
	l.html.WriteString(html.EscapeString(s))
	return l
}

// B appends trusted literal text in bold.
func (l *line) B(s string) *line {
	l.plain.WriteString(s)
	l.html.WriteString("<strong>" + html.EscapeString(s) + "</strong>")
	return l
}

// U appends untrusted text, cut at n runes.
func (l *line) U(s string, n int) *line {
	s = notify.SafeText(s, n)
	l.plain.WriteString(s)
	l.html.WriteString(html.EscapeString(s))
	return l
}

// Link appends a link that notify.LinkPolicy accepted.
func (l *line) Link(u string) *line {
	l.plain.WriteString(u)
	l.html.WriteString(`<a href="` + html.EscapeString(u) + `">` + html.EscapeString(u) + `</a>`)
	return l
}

func (l *line) runes() int { return utf8.RuneCountInString(l.plain.String()) }

// reply collects lines up to the length budget.
type reply struct {
	lines []*line
}

func (r *reply) add(l *line) { r.lines = append(r.lines, l) }

func (r *reply) runes() int {
	n := 0
	for _, l := range r.lines {
		n += l.runes() + 1
	}
	return n
}

// render returns the plain body and the HTML body.
func (r *reply) render() (plain, htmlBody string) {
	p, h := make([]string, 0, len(r.lines)), make([]string, 0, len(r.lines))
	for _, l := range r.lines {
		p = append(p, l.plain.String())
		h = append(h, l.html.String())
	}
	return strings.Join(p, "\n"), strings.Join(h, "<br>")
}

// section is the lines of one CVE: head, optional body lines that may be
// dropped to fit the budget, and a link line that is always kept.
type section struct {
	head *line
	body []*line
	foot *line
}

// fit returns the lines of s within budget runes (the head and the foot always).
func (s section) fit(budget int) []*line {
	out := []*line{s.head}
	used := s.head.runes() + s.foot.runes() + 2
	dropped := 0
	for i, b := range s.body {
		if used+b.runes()+1 > budget {
			dropped = len(s.body) - i
			break
		}
		out = append(out, b)
		used += b.runes() + 1
	}
	if dropped > 0 {
		out = append(out, newLine().T("(reply shortened: "+strconv.Itoa(dropped)+" more line(s), see the link)"))
	}
	return append(out, s.foot)
}
