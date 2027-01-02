package playbookrepo

// Read-only access to the commits and files of a repository, for the lock files of [project_repos]. All requests go
// through get: GET only, the read token in the API token header, no redirects, errors without URL and token.

import (
	"context"
	"encoding/json"
	"errors"
	neturl "net/url"
	"strconv"
	"strings"
)

// Ref kinds of Resolve.
const (
	RefBranch = "branch"
	RefTag    = "tag"
	RefCommit = "commit"
)

// Limits of the tree listing.
const (
	maxTreePages = 20
	maxTreeBytes = 8 << 20
)

func (c *Checker) getJSON(ctx context.Context, out any, limit int64, query string, parts ...string) error {
	u, err := c.apiURL(query, parts...)
	if err != nil {
		return err
	}
	body, err := c.get(ctx, u, limit)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, out); err != nil {
		return errors.New("unexpected answer from the repository server")
	}
	return nil
}

// DefaultBranch reads the repository itself; an error means that the repository cannot be read.
func (c *Checker) DefaultBranch(ctx context.Context) (string, error) {
	var in struct {
		DefaultBranch string `json:"default_branch"`
	}
	if err := c.getJSON(ctx, &in, maxListBytes, ""); err != nil {
		return "", err
	}
	if !ValidBranch(in.DefaultBranch) {
		return "", errors.New("the repository has no usable default branch")
	}
	return in.DefaultBranch, nil
}

// Resolve returns the commit id of a branch, tag or commit. An error that wraps ErrNotFound says that the
// repository does not have it.
func (c *Checker) Resolve(ctx context.Context, kind, name string) (string, error) {
	if !ValidBranch(name) && (kind != RefTag || !validTag(name)) {
		return "", ErrNotFound
	}
	var parts []string
	switch kind {
	case RefBranch:
		parts = append([]string{"branches"}, strings.Split(name, "/")...)
	case RefTag:
		parts = append([]string{"tags"}, strings.Split(name, "/")...)
	default:
		parts = []string{"git", "commits", name}
	}
	var in struct {
		SHA    string `json:"sha"`
		Commit struct {
			ID  string `json:"id"`
			SHA string `json:"sha"`
		} `json:"commit"`
	}
	if err := c.getJSON(ctx, &in, maxListBytes, "", parts...); err != nil {
		return "", err
	}
	sha := in.SHA // git/commits
	switch kind {
	case RefBranch:
		sha = in.Commit.ID
	case RefTag:
		sha = in.Commit.SHA
	}
	if !shaRe.MatchString(sha) {
		return "", errors.New("unexpected answer from the repository server")
	}
	return sha, nil
}

// validTag also allows the "+" of build metadata in a tag name.
func validTag(s string) bool { return ValidBranch(strings.ReplaceAll(s, "+", "-")) }

// Tree lists the files of a commit. truncated says that the list is not complete.
func (c *Checker) Tree(ctx context.Context, sha string) (files []string, truncated bool, err error) {
	if !shaRe.MatchString(sha) {
		return nil, false, errors.New("bad commit id")
	}
	for page := 1; page <= maxTreePages; page++ {
		var in struct {
			Tree []struct {
				Path string `json:"path"`
				Type string `json:"type"`
			} `json:"tree"`
			Truncated bool `json:"truncated"`
		}
		q := "recursive=true&per_page=1000&page=" + strconv.Itoa(page)
		if err := c.getJSON(ctx, &in, maxTreeBytes, q, "git", "trees", sha); err != nil {
			return nil, false, err
		}
		for _, e := range in.Tree {
			if e.Type == "blob" {
				files = append(files, e.Path)
			}
		}
		if !in.Truncated || len(in.Tree) == 0 {
			return files, in.Truncated, nil
		}
	}
	return files, true, nil
}

// FileAt reads one file of a commit. path comes from Tree; segments that would leave the repository are refused.
func (c *Checker) FileAt(ctx context.Context, sha, path string, limit int64) ([]byte, error) {
	segs := strings.Split(path, "/")
	for _, s := range segs {
		if s == "" || s == "." || s == ".." || strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f || r == '\\' }) {
			return nil, errors.New("unacceptable file path")
		}
	}
	u, err := c.apiURL("ref="+neturl.QueryEscape(sha), append([]string{"raw"}, segs...)...)
	if err != nil {
		return nil, err
	}
	return c.get(ctx, u, limit)
}
