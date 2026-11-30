package semaphore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
)

var (
	// templateNameRe and playbookRe are strict on purpose: whatever Semaphore
	// answers is untrusted and may end up on a page, in a log or in a chat.
	templateNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._:+()/-]{0,127}$`)
	playbookRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$`)
)

// ValidPlaybook reports whether s is acceptable as a playbook path: a relative
// path of letters, digits, dot, underscore, dash and slash, without ".." or "//".
func ValidPlaybook(s string) bool {
	return playbookRe.MatchString(s) && !strings.Contains(s, "..") && !strings.Contains(s, "//")
}

// RemoteTemplate is what PatchSight reads of one template in the Semaphore
// project: nothing but its id, name and playbook path.
type RemoteTemplate struct {
	ID       int
	Name     string
	Playbook string
	// Bad: name or playbook failed validation. The values are then cleared
	// and must not be shown; the template can only be reported as unreadable.
	Bad bool
}

// ListTemplates reads the project's template list with the read-only status
// token (GET /api/project/{id}/templates). The response is untrusted: the body
// is bounded, only id, name and playbook are decoded, entries without a
// positive id are dropped and entries with an unacceptable name or playbook
// are returned with Bad set and empty values.
func (c *Client) ListTemplates(ctx context.Context) ([]RemoteTemplate, error) {
	if !c.cfg.StatusToken.IsSet() {
		return nil, errors.New("semaphore: no status token configured")
	}
	if c.cfg.BaseURL == "" || c.cfg.ProjectID <= 0 {
		return nil, errors.New("semaphore: url and project_id are not configured")
	}
	url := fmt.Sprintf("%s/api/project/%d/templates", c.cfg.BaseURL, c.cfg.ProjectID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.cfg.StatusToken.Reveal())
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("semaphore: list templates: %w", urlErrNoURL(err))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("semaphore: read response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("semaphore: list templates: HTTP status %d", resp.StatusCode)
	}
	if len(raw) > maxResponseBytes {
		return nil, errors.New("semaphore: list templates: response too large")
	}
	var in []struct {
		ID       int    `json:"id"`
		Name     string `json:"name"`
		Playbook string `json:"playbook"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, errors.New("semaphore: list templates: unexpected response")
	}
	out := make([]RemoteTemplate, 0, len(in))
	for _, t := range in {
		if t.ID <= 0 {
			continue
		}
		rt := RemoteTemplate{ID: t.ID, Name: t.Name, Playbook: t.Playbook}
		if !templateNameRe.MatchString(t.Name) || !ValidPlaybook(t.Playbook) {
			rt = RemoteTemplate{ID: t.ID, Bad: true}
		}
		out = append(out, rt)
	}
	return out, nil
}
