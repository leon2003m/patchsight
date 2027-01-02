package chatbot

import (
	"context"
	"errors"
	"html"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// Bounds of the article fetch.
const (
	maxArticleURLs      = 2
	maxRedirects        = 3
	articleTimeout      = 15 * time.Second
	maxArticleBodyBytes = 2 << 20
	maxArticleTextBytes = 30 << 10
	maxURLLen           = 2048
)

// NotAllowedError says that a link was not fetched because its domain (or
// scheme) is not allowed. Domain is untrusted text: escape it.
type NotAllowedError struct {
	Domain string
	Reason string // "domain" or "scheme"
	Via    string // the redirector the link came through, if any (untrusted text)
}

func (e *NotAllowedError) Error() string { return "article link not allowed" }

// domainRule is one article_domains entry: a host (subdomains included) and
// optionally path patterns ("/gitlab-org", "/*/security/advisories"): a path
// matches when its leading segments match the pattern, "*" is one segment.
type domainRule struct {
	host string
	path []string // nil = every path
}

// Allowlist is the parsed article_domains list.
type Allowlist struct{ rules []domainRule }

// normHost lower-cases a host and drops a trailing dot. Only ASCII hosts are
// accepted (punycode labels are ASCII): an internationalised name written in
// Unicode never matches, so a look-alike cannot slip through.
func normHost(h string) (string, bool) {
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if h == "" || len(h) > 253 {
		return "", false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
			return "", false
		}
	}
	if strings.Contains(h, "..") || strings.HasPrefix(h, ".") || strings.HasPrefix(h, "-") {
		return "", false
	}
	return h, true
}

// ParseAllowlist validates entries of the form "host" or "host/path/pattern".
func ParseAllowlist(entries []string) (Allowlist, error) {
	return ParseDomainList("article_domains", entries)
}

// ParseDomainList is ParseAllowlist for a list with another config name.
func ParseDomainList(name string, entries []string) (Allowlist, error) {
	var a Allowlist
	for _, e := range entries {
		host, path, _ := strings.Cut(e, "/")
		h, ok := normHost(host)
		if !ok || !strings.Contains(h, ".") {
			return Allowlist{}, errors.New(name + ": an entry is not a plain ASCII domain (use punycode for internationalised names)")
		}
		r := domainRule{host: h}
		if path != "" {
			for _, seg := range strings.Split(strings.Trim(path, "/"), "/") {
				if seg == "" || strings.ContainsAny(seg, " ?#%\\") {
					return Allowlist{}, errors.New(name + ": an entry has an invalid path")
				}
				r.path = append(r.path, seg)
			}
		}
		a.rules = append(a.rules, r)
	}
	return a, nil
}

// Len is the number of entries; an empty list fetches nothing.
func (a Allowlist) Len() int { return len(a.rules) }

// Allows reports whether the URL may be fetched according to the list.
func (a Allowlist) Allows(u *url.URL) bool {
	h, ok := normHost(u.Hostname())
	if !ok {
		return false
	}
	segs := strings.Split(strings.TrimPrefix(u.EscapedPath(), "/"), "/")
	for _, sg := range segs { // dot segments and encoded separators could leave the allowed path on the server
		d, err := url.PathUnescape(sg)
		if err != nil || d == "." || d == ".." || strings.ContainsAny(d, `/\`) {
			return false
		}
	}
	for _, r := range a.rules {
		if h != r.host && !strings.HasSuffix(h, "."+r.host) {
			continue
		}
		if len(r.path) == 0 {
			return true
		}
		if len(segs) < len(r.path) {
			continue
		}
		match := true
		for i, p := range r.path {
			if p != "*" && !strings.EqualFold(p, segs[i]) {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

var urlRe = regexp.MustCompile(`(?i)https?://[^\s<>"'` + "`" + `\]\[(){}|\\^]+`)

// ExtractURLs returns at most max distinct http(s) URLs of a message, with
// trailing punctuation removed. Only the syntax is checked here.
func ExtractURLs(s string, max int) []*url.URL {
	var out []*url.URL
	seen := map[string]bool{}
	for _, m := range urlRe.FindAllString(s, -1) {
		m = strings.TrimRight(m, ".,;:!?")
		if len(m) > maxURLLen || seen[m] {
			continue
		}
		u, err := url.Parse(m)
		if err != nil || u.Host == "" {
			continue
		}
		seen[m] = true
		out = append(out, u)
		if len(out) >= max {
			break
		}
	}
	return out
}

// blockedPrefixText lists the non-public address ranges that BlockedIP refuses.
var blockedPrefixText = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
	"192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
	"224.0.0.0/4", "240.0.0.0/4",
	"::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8", "2001:db8::/32", "100::/64",
	"fec0::/10", "64:ff9b:1::/48", "2001::/32", "::/96", "192.88.99.0/24",
	"::ffff:0:0:0/96", // deprecated IPv4-translated form (RFC 2765)
}

var blockedPrefixes = func() []netip.Prefix {
	ps := make([]netip.Prefix, 0, len(blockedPrefixText))
	for _, s := range blockedPrefixText {
		ps = append(ps, netip.MustParsePrefix(s))
	}
	return ps
}()

// BlockedIP reports whether an address is not a public unicast address:
// loopback, private, link-local, ULA, CGNAT, multicast, unspecified, reserved
// and the IPv6 forms that embed an IPv4 address (mapped, translated, NAT64,
// 6to4).
func BlockedIP(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	a = a.Unmap()
	if a.Is6() {
		b := a.As16()
		if p := netip.MustParsePrefix("64:ff9b::/96"); p.Contains(a) { // NAT64
			return BlockedIP(net.IP(b[12:]))
		}
		if b[0] == 0x20 && b[1] == 0x02 { // 6to4
			return BlockedIP(net.IP(b[2:6]))
		}
	}
	for _, p := range blockedPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return !a.IsGlobalUnicast()
}

// Fetcher reads articles. It is the only outbound web access of the bot
// besides the homeserver, NVD and the local LLM.
type Fetcher struct {
	Domains Allowlist
	// Redirectors are known short-link hosts (share.google, t.co, ...). Such a link is only
	// followed to its target, its own body is never read as an article.
	Redirectors Allowlist
	AllowHTTP   bool // lab only
	Timeout     time.Duration
	// Resolver and AllowIP are for tests; nil = the system resolver and BlockedIP.
	Resolver func(ctx context.Context, host string) ([]net.IP, error)
	AllowIP  func(net.IP) bool
	// AnyPort is for tests (lab servers on random ports). Without it only the
	// default port of the scheme may be fetched.
	AnyPort bool
}

func (f *Fetcher) allowIP(ip net.IP) bool {
	if f.AllowIP != nil {
		return f.AllowIP(ip)
	}
	return !BlockedIP(ip)
}

func (f *Fetcher) resolve(ctx context.Context, host string) ([]net.IP, error) {
	if f.Resolver != nil {
		return f.Resolver(ctx, host)
	}
	as, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, len(as))
	for i, a := range as {
		ips[i] = a.IP
	}
	return ips, nil
}

// dial resolves the host and dials the checked IP itself, so a changing DNS
// answer (rebinding) cannot lead to another address than the one checked.
func (f *Fetcher) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, errors.New("bad address")
	}
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else if ips, err = f.resolve(ctx, host); err != nil || len(ips) == 0 {
		return nil, errors.New("name not resolved")
	}
	for _, ip := range ips { // one blocked address refuses the host
		if !f.allowIP(ip) {
			return nil, errors.New("address not allowed")
		}
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	var last error
	for _, ip := range ips {
		c, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return c, nil
		}
		last = err
	}
	_ = last
	return nil, errors.New("connection failed")
}

// portOK reports whether the URL uses the default port of its scheme (or no
// port). Article fetches and every redirector hop use the same rule.
func (f *Fetcher) portOK(u *url.URL) bool {
	p := u.Port()
	return p == "" || f.AnyPort || (u.Scheme == "https" && p == "443") || (u.Scheme == "http" && p == "80")
}

func (f *Fetcher) check(u *url.URL) error {
	if u.User != nil {
		return errors.New("credentials in URL")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && f.AllowHTTP) {
		return &NotAllowedError{Domain: u.Hostname(), Reason: "scheme"}
	}
	if !f.portOK(u) {
		return &NotAllowedError{Domain: u.Hostname(), Reason: "port"}
	}
	if !f.Domains.Allows(u) {
		return &NotAllowedError{Domain: u.Hostname(), Reason: "domain"}
	}
	return nil
}

func (f *Fetcher) client(cr func(*http.Request, []*http.Request) error) *http.Client {
	to := f.Timeout
	if to <= 0 {
		to = articleTimeout
	}
	return &http.Client{
		Timeout: to,
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           f.dial,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: to,
			DisableKeepAlives:     true,
		},
		CheckRedirect: cr,
	}
}

// IsRedirector reports whether the link is on the redirector list.
func (f *Fetcher) IsRedirector(u *url.URL) bool { return f.Redirectors.Allows(u) }

// maxRedirectBodyBytes bounds the page of a redirector that answered 200: only
// a meta refresh in it is looked at.
const maxRedirectBodyBytes = 64 << 10

var (
	reMetaTag     = regexp.MustCompile(`(?is)<meta\b[^>]*>`)
	reHTTPEquiv   = regexp.MustCompile(`(?is)\bhttp-equiv\s*=\s*["']?\s*refresh\b`)
	reMetaContent = regexp.MustCompile(`(?is)\bcontent\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	reRefreshURL  = regexp.MustCompile(`(?is)^\s*\d+\s*[;,]\s*url\s*=\s*['"]?\s*([^'"]+?)\s*['"]?\s*$`)
)

// metaRefreshTarget returns the URL of a plain <meta http-equiv="refresh"
// content="0;url=..."> of an HTML page, or "". No script is interpreted.
func metaRefreshTarget(page string) string {
	for _, tag := range reMetaTag.FindAllString(page, -1) {
		if !reHTTPEquiv.MatchString(tag) {
			continue
		}
		m := reMetaContent.FindStringSubmatch(tag)
		if m == nil {
			continue
		}
		c := html.UnescapeString(m[1] + m[2])
		if r := reRefreshURL.FindStringSubmatch(c); r != nil {
			return r[1]
		}
	}
	return ""
}

// Resolve follows the redirect chain of a redirector link and returns the
// final URL, which is on the article allowlist. Nothing of any response body
// is returned. Every hop must be https and on the redirector list or the
// article allowlist; the hop count is capped by maxRedirects. A chain that ends
// off the allowlist gives a NotAllowedError with Via set; any other failure
// (loop, too many hops, unreadable answer) a plain error.
func (f *Fetcher) Resolve(ctx context.Context, u *url.URL) (*url.URL, error) {
	via := u.Hostname()
	cl := f.client(func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse })
	defer cl.CloseIdleConnections()
	cur := u
	for hop := 0; ; hop++ {
		if cur.User != nil {
			return nil, errors.New("credentials in URL")
		}
		if cur.Scheme != "https" && !(cur.Scheme == "http" && f.AllowHTTP) {
			return nil, &NotAllowedError{Domain: cur.Hostname(), Reason: "scheme", Via: via}
		}
		if !f.portOK(cur) {
			return nil, &NotAllowedError{Domain: cur.Hostname(), Reason: "port", Via: via}
		}
		isRedir := f.IsRedirector(cur)
		if !isRedir {
			if f.Domains.Allows(cur) {
				return cur, nil
			}
			return nil, &NotAllowedError{Domain: cur.Hostname(), Reason: "domain", Via: via}
		}
		if hop > maxRedirects {
			return nil, errors.New("too many redirects")
		}
		next, err := f.resolveHop(ctx, cl, cur)
		if err != nil {
			return nil, err
		}
		cur = next
	}
}

func (f *Fetcher) resolveHop(ctx context.Context, cl *http.Client, cur *url.URL) (*url.URL, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cur.String(), nil)
	if err != nil {
		return nil, errors.New("invalid URL")
	}
	req.Header.Set("User-Agent", "patchsight-chatbot")
	req.Header.Set("Accept", "text/html")
	resp, err := cl.Do(req)
	if err != nil {
		return nil, errors.New("resolve failed")
	}
	defer resp.Body.Close()
	var target string
	switch {
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		target = resp.Header.Get("Location")
	case resp.StatusCode == http.StatusOK:
		mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if mt != "text/html" {
			return nil, errors.New("not a redirect")
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, maxRedirectBodyBytes))
		if err != nil {
			return nil, errors.New("resolve failed")
		}
		target = metaRefreshTarget(strings.ToValidUTF8(string(b), ""))
	}
	if target == "" || len(target) > maxURLLen {
		return nil, errors.New("not a redirect")
	}
	next, err := cur.Parse(target)
	if err != nil || next.Host == "" {
		return nil, errors.New("bad redirect target")
	}
	return next, nil
}

// Fetch downloads one article and returns its text (HTML stripped, at most
// about 30 KB). Errors carry no URL or remote text.
func (f *Fetcher) Fetch(ctx context.Context, u *url.URL) (string, error) {
	if err := f.check(u); err != nil {
		return "", err
	}
	cl := f.client(func(req *http.Request, via []*http.Request) error {
		if len(via) > maxRedirects {
			return errors.New("too many redirects")
		}
		return f.check(req.URL)
	})
	defer cl.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", errors.New("invalid URL")
	}
	req.Header.Set("User-Agent", "patchsight-chatbot")
	req.Header.Set("Accept", "text/html, text/plain")
	resp, err := cl.Do(req)
	if err != nil {
		var na *NotAllowedError
		if errors.As(err, &na) {
			return "", na
		}
		return "", errors.New("fetch failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", errors.New("fetch failed: HTTP status " + http.StatusText(resp.StatusCode))
	}
	mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || (mt != "text/html" && mt != "text/plain") {
		return "", errors.New("not a text/html or text/plain page")
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxArticleBodyBytes))
	if err != nil {
		return "", errors.New("fetch failed")
	}
	s := strings.ToValidUTF8(string(b), "")
	if mt == "text/html" {
		s = HTMLToText(s)
	} else {
		s = collapseSpace(s)
	}
	return capBytes(s, maxArticleTextBytes), nil
}

var (
	reDropBlocks = regexp.MustCompile(`(?is)<(script|style|noscript|template|svg|head)\b.*?</(script|style|noscript|template|svg|head)\s*>|<!--.*?-->`)
	reBlockTags  = regexp.MustCompile(`(?i)</?(p|div|br|li|ul|ol|h[1-6]|tr|td|th|table|section|article|pre|blockquote)\b[^>]*>`)
	reTags       = regexp.MustCompile(`(?s)<[^>]*>`)
	reSpaces     = regexp.MustCompile(`[ \t\f\v\r\x{a0}]+`)
	reNewlines   = regexp.MustCompile(`\n\s*\n+`)
)

// HTMLToText strips markup: scripts, styles and comments are dropped, block
// tags become line breaks, the rest of the tags vanish, entities are decoded.
func HTMLToText(s string) string {
	s = reDropBlocks.ReplaceAllString(s, " ")
	s = reBlockTags.ReplaceAllString(s, "\n")
	s = reTags.ReplaceAllString(s, "")
	return collapseSpace(html.UnescapeString(s))
}

func collapseSpace(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' {
			return r
		}
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = reSpaces.ReplaceAllString(s, " ")
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = strings.TrimSpace(lines[i])
	}
	return strings.TrimSpace(reNewlines.ReplaceAllString(strings.Join(lines, "\n"), "\n"))
}

// capBytes cuts s at n bytes on a rune boundary.
func capBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
