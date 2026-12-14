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
}

var (
	reDomain      = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$`)
	reGitHead     = regexp.MustCompile(`^[0-9a-f]{7,64}$`)
	reGitDescribe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+/-]{0,127}$`)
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
// path, remote URL, HEAD commit, "git describe --tags" (may be empty). A row that is not valid is rejected.
func ParseGitCheckouts(s string) (Result[GitCheckout], error) {
	r, err := parseWire(s, "git", 4, func(f []string) (GitCheckout, bool) {
		c := GitCheckout{Path: CleanComposePath(f[0]), Remote: StripURLCredentials(f[1]), Head: f[2], Describe: f[3]}
		ok := c.Path != "" && match(reGitHead, c.Head) && (c.Describe == "" || match(reGitDescribe, c.Describe))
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
