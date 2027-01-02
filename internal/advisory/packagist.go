package advisory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const (
	packagistBase  = "https://repo.packagist.org"
	packagistBytes = 8 << 20 // p2 metadata of a package with many releases can be large
)

// reGitHubSource is the only source URL that is used: a GitHub repository.
var reGitHubSource = regexp.MustCompile(`^(?:https://github\.com/|git@github\.com:|git://github\.com/)([A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}?)(?:\.git)?/?$`)

// Packagist reads the source repository of a package from the packagist p2
// metadata. It is only used when the admin enabled it (packagist = true): the
// composer names of the installed applications leave the network this way.
type Packagist struct {
	base string
	http *http.Client
}

// NewPackagist returns a client for repo.packagist.org.
func NewPackagist() *Packagist { return newPackagist(packagistBase, nil) }

func newPackagist(base string, rt http.RoundTripper) *Packagist {
	return &Packagist{base: base, http: &http.Client{Timeout: 30 * time.Second, Transport: rt,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// SourceRepo returns the GitHub owner/name that packagist lists as the source
// of the composer package name ("" = none listed or not on GitHub). A package
// that packagist does not know is not an error.
func (p *Packagist) SourceRepo(ctx context.Context, name string) (string, error) {
	if !ValidAppName(name) {
		return "", errors.New("invalid package name")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.base+"/p2/"+name+".json", nil)
	if err != nil {
		return "", errors.New("packagist: bad request")
	}
	req.Header.Set("User-Agent", "patchsight")
	resp, err := p.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("packagist: request failed: %w", errors.Unwrap(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return "", nil
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("packagist: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, packagistBytes+1))
	if err != nil || len(body) > packagistBytes {
		return "", errors.New("packagist: unreadable or too large answer")
	}
	var doc struct {
		Packages map[string][]struct {
			Source struct {
				URL string `json:"url"`
			} `json:"source"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return "", errors.New("packagist: unexpected answer")
	}
	for _, v := range doc.Packages[name] {
		if m := reGitHubSource.FindStringSubmatch(strings.TrimSpace(v.Source.URL)); m != nil && ValidRepo(m[1]) {
			return m[1], nil
		}
	}
	return "", nil
}
