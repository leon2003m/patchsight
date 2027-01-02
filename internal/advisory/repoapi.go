package advisory

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"regexp"
	"strconv"
	"strings"

	"patchsight/internal/llm"
)

// The read calls of repository detection and the release check. They share the
// rules of Fetch: https only, no redirect, the token only in a header, bounded
// time and size. Every answer is untrusted data and is validated by the caller
// or here before it is used.

const (
	maxAPIBytes    = 1 << 20 // response size cap of the small calls
	maxComposerLen = 256 << 10
	maxSearchHits  = 5
	// maxListPages caps the releases and tags lists (pages of perPage entries). A longer list fails the
	// check: a part of a list says nothing about the newest version.
	maxListPages = 20
	// maxReleasesBytes caps one page of the releases list: it carries the release notes.
	maxReleasesBytes = 16 << 20
)

var (
	// ErrNotFound: HTTP 404 (the repository, file or tag does not exist).
	ErrNotFound = errors.New("github: not found")
	// ErrIncomplete: a list has more pages than PatchSight reads.
	ErrIncomplete = errors.New("github: list too long to read completely")
	// ErrRateLimited: HTTP 403 or 429. Callers stop their cycle on it.
	ErrRateLimited = errors.New("github: rate limited or forbidden")
	// reTagName is the only form of tag that is placed into a URL.
	reTagName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
	reBranch  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/+-]{0,99}$`)
)

// RepoInfo is what verification needs to know about a repository.
type RepoInfo struct {
	Repo          string // canonical owner/name as GitHub reports it
	Archived      bool
	Fork          bool
	DefaultBranch string
}

// get performs one GET below the API base and returns the body (capped).
func (c *Client) get(ctx context.Context, path string, query neturl.Values) ([]byte, error) {
	return c.getMax(ctx, path, query, maxAPIBytes)
}

// getMax is get with another size cap.
func (c *Client) getMax(ctx context.Context, path string, query neturl.Values, limit int) ([]byte, error) {
	body, _, err := c.getPage(ctx, c.url(path, query), limit)
	return body, err
}

func (c *Client) url(path string, query neturl.Values) string {
	u := c.base + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	return u
}

// getList reads every page of a list and hands each one to add. A list that cannot be read completely is
// an error.
func (c *Client) getList(ctx context.Context, path string, limit int, add func([]byte) error) error {
	next := c.url(path, neturl.Values{"per_page": {strconv.Itoa(perPage)}})
	for page := 1; ; page++ {
		if page > maxListPages {
			return fmt.Errorf("%w (more than %d pages)", ErrIncomplete, maxListPages)
		}
		body, link, err := c.getPage(ctx, next, limit)
		if err != nil {
			return err
		}
		if err := add(body); err != nil {
			return err
		}
		if link == "" {
			return nil
		}
		if !c.sameAPI(link) {
			return errors.New("github: unexpected pagination link")
		}
		next = link
	}
}

// getPage performs one GET of a URL below the API base and returns the body and the URL of the next page.
func (c *Client) getPage(ctx context.Context, u string, limit int) ([]byte, string, error) {
	base, err := neturl.Parse(c.base)
	if err != nil || base.Scheme != "https" || base.Host == "" {
		return nil, "", errors.New("github: base URL must be https")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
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
		return nil, "", fmt.Errorf("github: request failed: %w", errors.Unwrap(err))
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode == http.StatusNotFound:
		return nil, "", ErrNotFound
	case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests:
		return nil, "", ErrRateLimited
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		// A renamed repository answers 301. Not followed: the candidate is not verified.
		return nil, "", ErrNotFound
	default:
		return nil, "", fmt.Errorf("github: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil {
		return nil, "", errors.New("github: reading the response failed")
	}
	if len(body) > limit {
		return nil, "", fmt.Errorf("github: response larger than %d bytes", limit)
	}
	return body, nextLink(resp.Header.Values("Link")), nil
}

// Repo reads the repository's metadata. The canonical name must equal repo
// (case-insensitively), or the answer is refused.
func (c *Client) Repo(ctx context.Context, repo string) (RepoInfo, error) {
	if !ValidRepo(repo) {
		return RepoInfo{}, errors.New("invalid repository")
	}
	b, err := c.get(ctx, "/repos/"+repo, nil)
	if err != nil {
		return RepoInfo{}, err
	}
	var r struct {
		FullName      string `json:"full_name"`
		Archived      bool   `json:"archived"`
		Fork          bool   `json:"fork"`
		DefaultBranch string `json:"default_branch"`
	}
	if err := json.Unmarshal(b, &r); err != nil || !ValidRepo(r.FullName) || !strings.EqualFold(r.FullName, repo) {
		return RepoInfo{}, errors.New("github: unexpected repository answer")
	}
	br := r.DefaultBranch
	if !reBranch.MatchString(br) {
		br = ""
	}
	return RepoInfo{Repo: r.FullName, Archived: r.Archived, Fork: r.Fork, DefaultBranch: br}, nil
}

// HasTag reports whether the repository has a tag with exactly this name.
func (c *Client) HasTag(ctx context.Context, repo, tag string) (bool, error) {
	if !ValidRepo(repo) || !reTagName.MatchString(tag) {
		return false, errors.New("invalid tag")
	}
	_, err := c.get(ctx, "/repos/"+repo+"/git/ref/tags/"+neturl.PathEscape(tag), nil)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// ComposerName returns the "name" of the repository's composer.json at ref
// (a tag or a branch). A missing file is ErrNotFound.
func (c *Client) ComposerName(ctx context.Context, repo, ref string) (string, error) {
	if !ValidRepo(repo) || ref == "" || len(ref) > 100 || strings.ContainsAny(ref, " \x00\r\n?#") {
		return "", errors.New("invalid ref")
	}
	b, err := c.get(ctx, "/repos/"+repo+"/contents/composer.json", neturl.Values{"ref": {ref}})
	if err != nil {
		return "", err
	}
	var f struct {
		Type     string `json:"type"`
		Encoding string `json:"encoding"`
		Content  string `json:"content"`
	}
	if err := json.Unmarshal(b, &f); err != nil || f.Type != "file" || f.Encoding != "base64" {
		return "", errors.New("github: unexpected composer.json answer")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.NewReplacer("\n", "", "\r", "").Replace(f.Content))
	if err != nil || len(raw) > maxComposerLen {
		return "", errors.New("github: unreadable composer.json")
	}
	var comp struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(raw, &comp); err != nil {
		return "", errors.New("github: composer.json is not valid JSON")
	}
	return comp.Name, nil
}

// SearchRepos returns the top few repositories whose name matches q. Hits that
// are not valid owner/name values are dropped. Forks are not searched.
func (c *Client) SearchRepos(ctx context.Context, q string) ([]string, error) {
	q = strings.TrimSpace(q)
	if q == "" || len(q) > 100 || strings.ContainsAny(q, "\x00\r\n") {
		return nil, errors.New("invalid query")
	}
	b, err := c.get(ctx, "/search/repositories", neturl.Values{"q": {q + " in:name"}, "per_page": {strconv.Itoa(maxSearchHits)}})
	if err != nil {
		return nil, err
	}
	var r struct {
		Items []struct {
			FullName string `json:"full_name"`
		} `json:"items"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, errors.New("github: unexpected search answer")
	}
	var out []string
	for _, it := range r.Items {
		if ValidRepo(it.FullName) && len(out) < maxSearchHits {
			out = append(out, it.FullName)
		}
	}
	return out, nil
}

// Release is a published release of a repository. Body is the release notes text (cleaned, capped; "" = the
// release has no notes). The list call returns the bodies, so reading them costs no extra request.
type Release struct {
	Tag  string
	Body string
}

// Releases lists all releases that are neither drafts nor prereleases, newest
// first as GitHub orders them.
func (c *Client) Releases(ctx context.Context, repo string) ([]Release, error) {
	if !ValidRepo(repo) {
		return nil, errors.New("invalid repository")
	}
	var out []Release
	err := c.getList(ctx, "/repos/"+repo+"/releases", maxReleasesBytes, func(b []byte) error {
		var raw []struct {
			Tag        string `json:"tag_name"`
			Draft      bool   `json:"draft"`
			Prerelease bool   `json:"prerelease"`
			Body       string `json:"body"`
		}
		if err := json.Unmarshal(b, &raw); err != nil {
			return errors.New("github: unexpected releases answer")
		}
		for _, r := range raw {
			if r.Draft || r.Prerelease || !reTagName.MatchString(r.Tag) {
				continue
			}
			out = append(out, Release{Tag: r.Tag, Body: llm.CleanNotes(r.Body)})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Tags lists all tag names of the repository. GitHub does not order them by date or version.
func (c *Client) Tags(ctx context.Context, repo string) ([]string, error) {
	if !ValidRepo(repo) {
		return nil, errors.New("invalid repository")
	}
	var out []string
	err := c.getList(ctx, "/repos/"+repo+"/tags", maxAPIBytes, func(b []byte) error {
		var raw []struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(b, &raw); err != nil {
			return errors.New("github: unexpected tags answer")
		}
		for _, t := range raw {
			if reTagName.MatchString(t.Name) {
				out = append(out, t.Name)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
