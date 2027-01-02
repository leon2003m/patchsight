package advisory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"patchsight/internal/secret"
	"patchsight/internal/store"
)

const (
	// apiBase is fixed. Only tests can use another one (newClient).
	apiBase = "https://api.github.com"

	perPage      = 100
	maxPages     = 20      // 2000 advisories per repository; more is a fetch error
	maxPageBytes = 4 << 20 // response size cap per page; more is a fetch error
	fetchTimeout = 30 * time.Second

	maxTitle = 300
	maxRange = 256 // longest usable range (InRange); a longer one is kept as maxRange+1 runes
	maxFixed = 128
	maxVulns = 100
)

var (
	reGHSA = regexp.MustCompile(`^GHSA-[2-9a-z]{4}-[2-9a-z]{4}-[2-9a-z]{4}$`)
	reCVE  = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,10}$`)
	// ghURL: the only form of link that is ever stored and rendered.
	ghURL = regexp.MustCompile(`^https://github\.com/[A-Za-z0-9._/-]{1,200}$`)
)

// Client reads the published security advisories of a repository from the
// GitHub REST API. It uses https only, never follows a redirect (so the
// token cannot be sent anywhere else), and bounds time, size and page count.
type Client struct {
	base  string
	token secret.Secret
	http  *http.Client
}

// NewClient returns a client for api.github.com. token may be unset
// (anonymous: a much lower rate limit).
func NewClient(token secret.Secret) *Client { return newClient(apiBase, nil, token) }

func newClient(base string, rt http.RoundTripper, token secret.Secret) *Client {
	return &Client{base: base, token: token, http: &http.Client{
		Timeout:       fetchTimeout,
		Transport:     rt,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// Fetch returns the published, non-withdrawn advisories of repo (owner/name).
// Any problem, including reaching a size or page cap, is an error: the result
// is never silently truncated.
func (c *Client) Fetch(ctx context.Context, repo string) ([]store.Advisory, error) {
	if !ValidRepo(repo) {
		return nil, errors.New("invalid repository")
	}
	if base, err := neturl.Parse(c.base); err != nil || base.Scheme != "https" || base.Host == "" {
		return nil, errors.New("github: base URL must be https")
	}
	next := c.base + "/repos/" + repo + "/security-advisories?state=published&per_page=" + strconv.Itoa(perPage)
	var out []store.Advisory
	for page := 1; ; page++ {
		if page > maxPages {
			return nil, fmt.Errorf("github: more than %d pages of advisories", maxPages)
		}
		advs, link, err := c.page(ctx, repo, next)
		if err != nil {
			return nil, err
		}
		out = append(out, advs...)
		if link == "" {
			return out, nil
		}
		if !c.sameAPI(link) {
			return nil, errors.New("github: unexpected pagination link")
		}
		next = link
	}
}

// sameAPI reports whether a pagination link stays on the API host: anywhere
// else the token would follow it.
func (c *Client) sameAPI(link string) bool {
	base, err := neturl.Parse(c.base)
	if err != nil {
		return false
	}
	u, err := neturl.Parse(link)
	return err == nil && u.Scheme == base.Scheme && u.Host == base.Host && u.User == nil &&
		(strings.HasPrefix(u.Path, "/repos/") || strings.HasPrefix(u.Path, "/repositories/"))
}

// page fetches one page and returns its advisories and the URL of the next page.
func (c *Client) page(ctx context.Context, repo, url string) ([]store.Advisory, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, "", errors.New("github: bad request")
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "patchsight")
	if c.token.IsSet() {
		req.Header.Set("Authorization", "Bearer "+c.token.Reveal())
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// net/http errors carry the URL, which holds no secret; the token is only in a header.
		return nil, "", fmt.Errorf("github: request failed: %w", errors.Unwrap(err))
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests:
		return nil, "", fmt.Errorf("github: rate limited or forbidden (HTTP %d)", resp.StatusCode)
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return nil, "", fmt.Errorf("github: redirect refused (HTTP %d)", resp.StatusCode)
	default:
		return nil, "", fmt.Errorf("github: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPageBytes+1))
	if err != nil {
		return nil, "", errors.New("github: reading the response failed")
	}
	if len(body) > maxPageBytes {
		return nil, "", fmt.Errorf("github: response larger than %d bytes", maxPageBytes)
	}
	advs, err := parseAdvisories(repo, body)
	if err != nil {
		return nil, "", err
	}
	return advs, nextLink(resp.Header.Values("Link")), nil
}

// nextLink returns the rel="next" URL of Link headers, or "".
func nextLink(values []string) string {
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			u, params, ok := strings.Cut(strings.TrimSpace(part), ";")
			u = strings.TrimSpace(u)
			if !ok || !strings.HasPrefix(u, "<") || !strings.HasSuffix(u, ">") {
				continue
			}
			for _, p := range strings.Split(params, ";") {
				if strings.ReplaceAll(strings.TrimSpace(p), " ", "") == `rel="next"` {
					return u[1 : len(u)-1]
				}
			}
		}
	}
	return ""
}

type rawAdvisory struct {
	GHSA        string  `json:"ghsa_id"`
	CVE         *string `json:"cve_id"`
	HTMLURL     string  `json:"html_url"`
	Summary     string  `json:"summary"`
	Severity    *string `json:"severity"`
	State       string  `json:"state"`
	WithdrawnAt *string `json:"withdrawn_at"`
	Vulns       []struct {
		Range   string  `json:"vulnerable_version_range"`
		Patched *string `json:"patched_versions"`
	} `json:"vulnerabilities"`
}

// parseAdvisories decodes one page. Withdrawn and unpublished advisories are
// ignored. An entry without a valid GHSA id makes the whole page an error:
// dropping it would hide an advisory.
func parseAdvisories(repo string, body []byte) ([]store.Advisory, error) {
	var raw []rawAdvisory
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, errors.New("github: unexpected response format")
	}
	var out []store.Advisory
	for _, r := range raw {
		if r.State != "published" || (r.WithdrawnAt != nil && *r.WithdrawnAt != "") {
			continue
		}
		if len(r.GHSA) != 19 || !reGHSA.MatchString(strings.ToUpper(r.GHSA[:4])+strings.ToLower(r.GHSA[4:])) {
			return nil, errors.New("github: advisory without a valid id")
		}
		if len(r.Vulns) > maxVulns {
			return nil, errors.New("github: advisory with too many ranges")
		}
		a := store.Advisory{Repo: repo, GHSA: strings.ToUpper(r.GHSA[:4]) + strings.ToLower(r.GHSA[4:]),
			Summary: clean(r.Summary, maxTitle), Severity: severity(r.Severity)}
		if r.CVE != nil && reCVE.MatchString(*r.CVE) {
			a.CVE = *r.CVE
		}
		if ghURL.MatchString(r.HTMLURL) {
			a.URL = r.HTMLURL
		}
		for _, v := range r.Vulns {
			// One rune over the limit is kept: InRange refuses such a range, so
			// it goes to review. A range cut to the limit could still parse.
			rng := clean(v.Range, maxRange+1)
			av := store.AdvisoryVuln{Range: rng}
			if v.Patched != nil {
				av.Patched = clean(*v.Patched, maxFixed)
			}
			a.Vulns = append(a.Vulns, av)
		}
		out = append(out, a)
	}
	return out, nil
}

// severity maps GitHub's low|medium|high|critical; null or anything else is UNKNOWN.
func severity(s *string) string {
	if s != nil {
		switch strings.ToLower(*s) {
		case "critical":
			return "CRITICAL"
		case "high":
			return "HIGH"
		case "medium", "moderate":
			return "MEDIUM"
		case "low":
			return "LOW"
		}
	}
	return "UNKNOWN"
}

// clean makes untrusted text safe to store and show: no control characters,
// at most max runes, valid UTF-8. It is still escaped when rendered.
func clean(s string, max int) string {
	s = strings.ToValidUTF8(s, "?")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > max {
		s = string([]rune(s)[:max])
	}
	return s
}
