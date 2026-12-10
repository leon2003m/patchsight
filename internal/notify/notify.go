// Package notify sends short, informational messages to Rocket.Chat
// (incoming webhook) and Matrix. A message carries a summary and ONE link to
// the PatchSight web UI. The intended flow:
//
//	Trivy finds CVEs -> notification with a direct link -> a human opens the
//	link, logs in through oauth2-proxy (MFA) and approves in the UI.
//
// Notifications never approve anything: no buttons, no actions, no tokens in
// links. Title and Text may contain untrusted text (CVE titles from Trivy);
// every target neutralises markup and mentions, and Link is validated against
// the configured public URL.
//
// Wiring (the proposal lifecycle will do this; see config.Config.Notifier):
//
//	n, err := cfg.Notifier()                 // no targets = disabled, Send is a no-op
//	err = n.Send(ctx, notify.Message{
//	    Title:    "3 new critical CVEs on pw-debian12",
//	    Text:     "openssl: CVE-2026-0001 (fixed in 3.0.17)",
//	    Link:     notify.JoinLink(cfg.PublicURL, "/proposals/42"),
//	    Severity: notify.SevCritical,
//	})
//
// Send never fails fast: every target is tried and the errors are joined.
package notify

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Severity of a message.
type Severity string

// Severities, lowest to highest.
const (
	SevInfo     Severity = "info"
	SevLow      Severity = "low"
	SevMedium   Severity = "medium"
	SevHigh     Severity = "high"
	SevCritical Severity = "critical"
)

func (s Severity) valid() bool {
	switch s {
	case SevInfo, SevLow, SevMedium, SevHigh, SevCritical:
		return true
	}
	return false
}

// Length caps (runes). Longer input is truncated, never rejected.
const (
	MaxTitle   = 200
	MaxText    = 1500
	maxLinkLen = 2048
)

// Message is what is sent. Title and Text are untrusted plain text.
type Message struct {
	Title    string
	Text     string
	Link     string // absolute URL below the configured public_url
	Severity Severity
}

// Notifier delivers a message to one target. The message passed to Notify has
// already been validated and truncated by Fanout.Send; implementations still
// escape it for their markup.
type Notifier interface {
	Name() string
	Notify(ctx context.Context, m Message) error
}

// Fanout sends to all Targets. A failing target does not stop the others.
type Fanout struct {
	Targets []Notifier
	Link    LinkPolicy
}

// Send validates m, then delivers it to every target and returns the joined
// errors (nil if all succeeded or there are no targets).
func (f Fanout) Send(ctx context.Context, m Message) error {
	if len(f.Targets) == 0 {
		return nil
	}
	m, err := f.Link.prepare(m)
	if err != nil {
		return fmt.Errorf("notify: %w", err)
	}
	var errs []error
	for _, t := range f.Targets {
		if err := t.Notify(ctx, m); err != nil {
			errs = append(errs, fmt.Errorf("notify %s: %w", t.Name(), err))
		}
	}
	return errors.Join(errs...)
}

// LinkPolicy restricts links to the PatchSight UI.
type LinkPolicy struct {
	PublicURL string // e.g. https://patchsight.example
	AllowHTTP bool   // lab only
}

// JoinLink returns publicURL + path (path must start with "/").
func JoinLink(publicURL, path string) string {
	return strings.TrimRight(publicURL, "/") + path
}

func (p LinkPolicy) prepare(m Message) (Message, error) {
	if m.Severity == "" {
		m.Severity = SevInfo
	}
	if !m.Severity.valid() {
		return m, errors.New("invalid severity")
	}
	if err := p.Check(m.Link); err != nil {
		return m, err
	}
	m.Title = defang(truncate(cleanText(m.Title, false), MaxTitle))
	m.Text = defang(truncate(cleanText(m.Text, true), MaxText))
	if m.Title == "" {
		return m, errors.New("empty title")
	}
	return m, nil
}

// Check validates link: absolute https (http only with AllowHTTP), no
// userinfo, no control characters, and it lies below PublicURL (same scheme,
// host and port; path equal to or below the public path).
func (p LinkPolicy) Check(link string) error {
	base, err := p.base()
	if err != nil {
		return err
	}
	if link == "" || len(link) > maxLinkLen {
		return errors.New("link missing or too long")
	}
	for _, r := range link {
		if r <= ' ' || r == 0x7f || r == '\\' || r == '<' || r == '>' || r == '"' || r > unicode.MaxASCII {
			return errors.New("link contains forbidden characters")
		}
	}
	u, err := url.Parse(link)
	if err != nil {
		return errors.New("link is not a valid URL")
	}
	if u.User != nil || u.Opaque != "" || u.Fragment != "" {
		return errors.New("link must not contain userinfo or a fragment")
	}
	if u.Scheme != base.Scheme || !strings.EqualFold(u.Host, base.Host) {
		return errors.New("link is not below public_url")
	}
	bp := strings.TrimRight(base.Path, "/")
	if u.Path != bp && !strings.HasPrefix(u.Path, bp+"/") {
		return errors.New("link is not below public_url")
	}
	if strings.Contains(u.Path, "/../") || strings.HasSuffix(u.Path, "/..") {
		return errors.New("link contains a path traversal")
	}
	return nil
}

func (p LinkPolicy) base() (*url.URL, error) {
	u, err := url.Parse(p.PublicURL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("public_url is not a valid absolute URL")
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && p.AllowHTTP:
	default:
		return nil, errors.New("public_url must be https (http only with allow_http)")
	}
	return u, nil
}

// cleanText drops control characters (newlines kept in multi-line text) and
// invalid UTF-8, and normalises line endings.
func cleanText(s string, multiline bool) string {
	s = strings.ToValidUTF8(s, "�")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' && multiline:
			b.WriteRune(r)
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteRune(' ')
		case unicode.IsControl(r) || isBidiControl(r) || r == '\u2028' || r == '\u2029':
			// dropped (bidi controls, control characters)
		default:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

// isBidiControl reports the characters that change the text direction: marks,
// embeddings, overrides and isolates. They can reorder a line so that it reads
// differently from what it is.
func isBidiControl(r rune) bool {
	return r == '\u061c' || r == '\u200e' || r == '\u200f' || r >= '\u202a' && r <= '\u202e' || r >= '\u2066' && r <= '\u2069'
}

func truncate(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max-1]) + "…"
}

var (
	reDomainDot = regexp.MustCompile(`([\p{L}\p{N}_-])\.(\p{L})`)
	reIPv4      = regexp.MustCompile(`\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b`)
)

// defang makes addresses in untrusted text non-clickable. Chat clients (e.g.
// Element X) linkify even inside code blocks, so markup alone is not enough:
// "://" becomes "[:]//", a dot before a letter becomes "[.]" (evil[.]example)
// and IPv4 addresses are broken up. Version strings like 3.0.13-1 stay intact.
func defang(s string) string {
	s = strings.ReplaceAll(s, "://", "[:]//")
	s = reIPv4.ReplaceAllString(s, "$1[.]$2[.]$3[.]$4")
	// twice: overlapping matches like a.b.c only get every other dot per pass
	for range 2 {
		s = reDomainDot.ReplaceAllString(s, "$1[.]$2")
	}
	return s
}

// breakMentions inserts a zero width space after '@' (and '#') so that
// @all, @here, @room, @user:server and #channel are no longer parsed.
func breakMentions(s string) string {
	s = strings.ReplaceAll(s, "@", "@\u200b")
	return strings.ReplaceAll(s, "#", "#\u200b")
}

// named gives a Notifier a different Name, so several targets of the same kind
// (several Rocket.Chat webhooks) have distinct names in errors and as the key of
// the delivery state.
type named struct {
	Notifier
	name string
}

func (n named) Name() string { return n.name }

// Named returns n under the given name.
func Named(n Notifier, name string) Notifier { return named{Notifier: n, name: name} }

// Router sends a message about one host to the global (operator) targets and to
// the targets of that host's tenant, and to no other tenant's targets. A host
// without a tenant (unassigned or ambiguous: tenant "") goes to the global
// targets only. A message must be about hosts of ONE tenant; a message that
// covers several tenants has to be split by the caller or sent with tenant ""
// (global targets only).
type Router struct {
	Global Fanout
	Tenant map[string]Fanout // tenant id -> its own targets
}

// Send delivers m to the global targets and to the targets of tenant.
func (r Router) Send(ctx context.Context, tenant string, m Message) error {
	errs := []error{r.Global.Send(ctx, m)}
	if tenant != "" {
		if f, ok := r.Tenant[tenant]; ok {
			errs = append(errs, f.Send(ctx, m))
		}
	}
	return errors.Join(errs...)
}

// PlainLine prepares one line of untrusted text for a plain text mail: control
// characters and bidi controls dropped, cut at max runes. With links set, the
// addresses are defanged as in SafeText. Mentions are not broken (a mail has none).
func PlainLine(s string, max int, links bool) string {
	s = truncate(strings.Join(strings.Fields(cleanText(s, false)), " "), max)
	if links {
		s = defang(s)
	}
	return s
}

// SafeText prepares one line of untrusted text for chat: control characters
// and bidi overrides dropped, cut at max runes, addresses defanged and
// mentions broken (the same treatment as the title of a notification).
func SafeText(s string, max int) string {
	return breakMentions(defang(truncate(cleanText(s, false), max)))
}
