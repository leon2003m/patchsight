package semaphore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
)

// ErrForbidden is returned (wrapped) when Semaphore answers 401 or 403: the
// status token may not read that object.
var ErrForbidden = errors.New("access denied (HTTP 401/403)")

// TemplateDef is the part of a Semaphore template the update coverage check
// reads: which inventory it runs against and its extra ansible-playbook args.
type TemplateDef struct {
	InventoryID int
	Arguments   []string
}

// InventoryDef is the part of a Semaphore inventory the check reads.
type InventoryDef struct {
	Type         string // static, static-yaml, file, ...
	Inventory    string // static: the inventory text; file: the path in the repository
	RepositoryID int
}

// GetTemplate reads one template (GET /api/project/{id}/templates/{id}) with
// the read-only status token.
func (c *Client) GetTemplate(ctx context.Context, id int) (TemplateDef, error) {
	var in struct {
		InventoryID int             `json:"inventory_id"`
		Arguments   json.RawMessage `json:"arguments"`
	}
	if err := c.getJSON(ctx, fmt.Sprintf("/templates/%d", id), "get template", &in); err != nil {
		return TemplateDef{}, err
	}
	def := TemplateDef{InventoryID: in.InventoryID}
	// arguments is a JSON-encoded string array inside a JSON string; be
	// liberal and also accept a plain array.
	if len(in.Arguments) > 0 && string(in.Arguments) != "null" {
		var s string
		raw := in.Arguments
		if json.Unmarshal(raw, &s) == nil {
			raw = json.RawMessage(s)
		}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &def.Arguments); err != nil {
				return TemplateDef{}, errors.New("semaphore: get template: arguments are not a JSON string array")
			}
		}
	}
	return def, nil
}

// GetInventory reads one inventory (GET /api/project/{id}/inventory/{id}).
func (c *Client) GetInventory(ctx context.Context, id int) (InventoryDef, error) {
	var in struct {
		Type         string `json:"type"`
		Inventory    string `json:"inventory"`
		RepositoryID int    `json:"repository_id"`
	}
	if err := c.getJSON(ctx, fmt.Sprintf("/inventory/%d", id), "get inventory", &in); err != nil {
		return InventoryDef{}, err
	}
	return InventoryDef{Type: in.Type, Inventory: in.Inventory, RepositoryID: in.RepositoryID}, nil
}

// getJSON GETs /api/project/{project}{path} with the status token, bounded and
// without echoing the response body or the URL into the error.
func (c *Client) getJSON(ctx context.Context, path, what string, out any) error {
	if !c.cfg.StatusToken.IsSet() {
		return errors.New("semaphore: no status token configured")
	}
	if c.cfg.BaseURL == "" || c.cfg.ProjectID <= 0 {
		return errors.New("semaphore: url and project_id are not configured")
	}
	url := fmt.Sprintf("%s/api/project/%d%s", c.cfg.BaseURL, c.cfg.ProjectID, path)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.cfg.StatusToken.Reveal())
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("semaphore: %s: %w", what, urlErrNoURL(err))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("semaphore: read response: %w", err)
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return fmt.Errorf("semaphore: %s: %w", what, ErrForbidden)
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("semaphore: %s: HTTP status %d", what, resp.StatusCode)
	case len(raw) > maxResponseBytes:
		return fmt.Errorf("semaphore: %s: response too large", what)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("semaphore: %s: unexpected response", what)
	}
	return nil
}
