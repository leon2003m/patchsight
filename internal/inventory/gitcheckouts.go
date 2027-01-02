package inventory

import (
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxGitCheckouts bounds the patchsight.git.checkouts item (the agent script emits at most 50 rows).
const MaxGitCheckouts = 200

// GitCheckout is one git checkout that the agent found in an admin-configured directory. All fields are
// host input: the parser keeps a row only if every field has the expected shape. Remote never carries
// credentials (the script removes them; ParseGitCheckouts removes them again).
type GitCheckout struct {
	Path, Remote, Head, Describe string
	// CommitDate is the date of the HEAD commit (YYYY-MM-DD, "" = not reported: an old agent sends no such column).
	CommitDate string
	// HadCredentials: the reported remote carried a user or password (the script marks a removed one of an https URL).
	// Such a repository is likely private. It is also set for a four column row: that agent removes credentials without
	// the mark, so PatchSight cannot know that there were none.
	HadCredentials bool
}

// PublicGitHub reports whether the origin is the URL that anybody uses to clone a GitHub repository without an account:
// https://github.com/<owner>/<repo>, optional ".git", no user or password. Only such a repository may be named to GitHub.
func (c GitCheckout) PublicGitHub() bool {
	return !c.HadCredentials && strings.HasPrefix(c.Remote, "https://github.com/") && GitHubRepoFromURL(c.Remote) != ""
}

var (
	reDomain      = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$`)
	reGitHead     = regexp.MustCompile(`^[0-9a-f]{7,64}$`)
	reGitDescribe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+/-]{0,127}$`)
	reGitDate     = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
)

// StripURLCredentials removes user, password and query from a remote URL and returns "" for anything that is
// not an http, https, ssh or git URL or an scp-like "git@host:path" address. For the scp-like form it drops the
// user part, too ("git@github.com:o/r.git" becomes "ssh://github.com/o/r.git").
func StripURLCredentials(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 300 || !utf8.ValidString(raw) || strings.ContainsFunc(raw, func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r) || r == '\\'
	}) {
		return ""
	}
	if !strings.Contains(raw, "://") {
		// scp-like: [user@]host:path
		at := strings.LastIndex(raw, "@")
		rest := raw[at+1:]
		host, path, ok := strings.Cut(rest, ":")
		if !ok || !strings.Contains(host, ".") || path == "" || strings.ContainsAny(host, "/@") || !reDomain.MatchString(host) {
			return ""
		}
		return StripURLCredentials("ssh://" + host + "/" + strings.TrimPrefix(path, "/"))
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	switch u.Scheme {
	case "http", "https", "ssh", "git":
	default:
		return ""
	}
	// A password may contain "@": take the host after the LAST "@" of the authority.
	host := u.Host
	if i := strings.LastIndex(host, "@"); i >= 0 {
		host = host[i+1:]
	}
	if host == "" {
		return ""
	}
	return u.Scheme + "://" + host + u.EscapedPath()
}

// ParseGitCheckouts parses the patchsight.git.checkouts item: header "#pw-v1 git", then one row per checkout:
// path, remote URL, HEAD commit, "git describe --tags" (may be empty), date of the HEAD commit (may be empty; an old
// agent sends four columns, and its checkouts are never public). A row that is not valid is rejected.
func ParseGitCheckouts(s string) (Result[GitCheckout], error) {
	r, err := parseWire(s, "git", 5, func(f []string) (GitCheckout, bool) {
		c := GitCheckout{Path: CleanComposePath(f[0]), Remote: StripURLCredentials(f[1]), Head: f[2], Describe: f[3]}
		if len(f) > 4 {
			c.CommitDate = f[4]
			c.HadCredentials = httpsUserinfo(f[1])
		} else {
			c.HadCredentials = true
		}
		ok := c.Path != "" && match(reGitHead, c.Head) && (c.Describe == "" || match(reGitDescribe, c.Describe)) &&
			(c.CommitDate == "" || match(reGitDate, c.CommitDate))
		return c, ok
	})
	if err != nil {
		return r, err
	}
	if len(r.Items)+r.Rejected > MaxGitCheckouts {
		return Result[GitCheckout]{}, ErrTooManyRows
	}
	return r, nil
}

// httpsUserinfo reports whether raw is an https URL with a user or password. The scheme is compared without case.
func httpsUserinfo(raw string) bool {
	const scheme = "https://"
	raw = strings.TrimSpace(raw)
	if len(raw) < len(scheme) || !strings.EqualFold(raw[:len(scheme)], scheme) {
		return false
	}
	authority, _, _ := strings.Cut(raw[len(scheme):], "/")
	return strings.Contains(authority, "@")
}

var reImageVersionLabel = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+-]{0,63}$`)

// CleanImageVersion returns v if it is at most 64 letters, digits, dots, dashes and plus signs with a letter or
// digit first, else "".
func CleanImageVersion(v string) string {
	if !reImageVersionLabel.MatchString(v) {
		return ""
	}
	return v
}

// CleanImageSource returns v if it is a plain https URL (no credentials, query or fragment) of at most 200
// bytes, else "".
func CleanImageSource(v string) string {
	if v == "" || len(v) > 200 || !strings.HasPrefix(v, "https://") {
		return ""
	}
	if c := StripURLCredentials(v); c != v {
		return ""
	}
	return v
}
