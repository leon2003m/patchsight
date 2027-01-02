// Package semaphore starts Ansible templates through Semaphore Integrations.
//
// The client can do exactly one thing: start a task for a template that is in
// the configured allowlist, with extra-vars from a fixed set of names whose
// values are validated here. Anything else is rejected before any HTTP call.
// Parameters are references (host, tag, stack), never commands. Tasks are
// started via signed integration webhooks, never via POST /tasks (see
// SECURITY.md); the only API token held is read-only.
package semaphore

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"patchsight/internal/secret"
)

// Extra-var names PatchSight knows. Each has a fixed validator; a template
// may be allowed to receive any subset of them, nothing else.
const (
	VarHost  = "target_host" // must exist in current inventory
	VarTag   = "image_tag"   // must match tagRe
	VarStack = "stack"       // must be in the configured stack allowlist
)

const (
	maxResponseBytes = 1 << 20
	maxValueBytes    = 128
)

var tagRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// SignatureHeader carries the hex HMAC-SHA256 signature of the request body.
// Measured against Semaphore v2.19.17: bare hex is accepted, a "sha256=" prefix
// is NOT stripped (the request is silently ignored). The integration's
// auth_header must be this header name.
const SignatureHeader = "X-Hub-Signature-256"

var aliasRe = regexp.MustCompile(`^[A-Za-z0-9_-]{8,128}$`)

// ValidAlias reports whether s is acceptable as an integration alias.
func ValidAlias(s string) bool { return aliasRe.MatchString(s) }

// Template is one allowlisted Semaphore template, reached through its
// Semaphore Integration.
type Template struct {
	Alias       string        // integration alias (the secret-ish URL path part)
	HMACSecret  secret.Secret // signs the request body
	AllowedVars []string      // subset of VarHost, VarTag, VarStack
	// TemplateID is the id of the template in the Semaphore project (0 = not
	// configured). It only builds the link to a task page.
	TemplateID int
}

// HostChecker tells whether a host exists in the current inventory.
type HostChecker func(ctx context.Context, name string) (bool, error)

// Config configures a Client.
type Config struct {
	BaseURL     string // e.g. https://semaphore.example.invalid
	ProjectID   int
	StatusToken secret.Secret       // guest-role API token: can read task status, cannot create tasks
	Templates   map[string]Template // logical name -> template
	Stacks      []string            // allowed stack names
	HostExists  HostChecker
	HTTP        *http.Client // optional; default has a 15s timeout
}

// Client starts allowlisted tasks.
type Client struct {
	cfg    Config
	stacks map[string]bool
	http   *http.Client
}

// New validates the configuration and returns a Client.
func New(cfg Config) (*Client, error) {
	known := map[string]bool{VarHost: true, VarTag: true, VarStack: true}
	for name, t := range cfg.Templates {
		if !ValidAlias(t.Alias) {
			return nil, fmt.Errorf("semaphore: template %q: invalid integration alias", name)
		}
		for _, v := range t.AllowedVars {
			if !known[v] {
				return nil, fmt.Errorf("semaphore: template %q: unknown var %q", name, v)
			}
		}
	}
	if cfg.HostExists == nil {
		return nil, errors.New("semaphore: HostExists is required")
	}
	c := &Client{cfg: cfg, stacks: map[string]bool{}, http: cfg.HTTP}
	for _, s := range cfg.Stacks {
		c.stacks[s] = true
	}
	if c.http == nil {
		// No redirects: the status token and the signed start request must
		// never be replayed to another place. A 3xx is a non-2xx failure.
		c.http = &http.Client{
			Timeout:       15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return c, nil
}

// TemplateInfo describes a template for display.
type TemplateInfo struct {
	Name string
	Vars []string
}

// Templates lists the allowlisted templates, sorted by name.
func (c *Client) Templates() []TemplateInfo {
	if len(c.cfg.Templates) == 0 {
		return nil // nil, not an empty list
	}
	out := make([]TemplateInfo, 0, len(c.cfg.Templates))
	for n, t := range c.cfg.Templates {
		out = append(out, TemplateInfo{Name: n, Vars: append([]string(nil), t.AllowedVars...)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Stacks returns the allowed stack names, sorted.
func (c *Client) Stacks() []string {
	out := make([]string, 0, len(c.stacks))
	for s := range c.stacks {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// Validate checks a start request without sending anything. The template must
// be allowlisted, vars must be exactly the template's allowed vars, and every
// value must pass its validator.
func (c *Client) Validate(ctx context.Context, template string, vars map[string]string) error {
	t, ok := c.cfg.Templates[template]
	if !ok {
		return errors.New("semaphore: template not allowed")
	}
	allowed := map[string]bool{}
	for _, v := range t.AllowedVars {
		allowed[v] = true
	}
	for name := range vars {
		if !allowed[name] {
			return fmt.Errorf("semaphore: variable %q not allowed for template", truncate(name))
		}
	}
	for name := range allowed {
		val, ok := vars[name]
		if !ok {
			return fmt.Errorf("semaphore: variable %q is required", name)
		}
		if err := c.validateValue(ctx, name, val); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) validateValue(ctx context.Context, name, val string) error {
	if len(val) == 0 || len(val) > maxValueBytes {
		return fmt.Errorf("semaphore: %s: invalid length", name)
	}
	switch name {
	case VarHost:
		// Check the charset first so odd strings never reach the database.
		if !hostRe.MatchString(val) {
			return fmt.Errorf("semaphore: %s: invalid host name", name)
		}
		ok, err := c.cfg.HostExists(ctx, val)
		if err != nil {
			return fmt.Errorf("semaphore: %s: inventory lookup: %w", name, err)
		}
		if !ok {
			return fmt.Errorf("semaphore: %s: host not in inventory or not a rollout target (a name derived from a Zabbix technical name is analysis-only)", name)
		}
	case VarTag:
		if !tagRe.MatchString(val) {
			return fmt.Errorf("semaphore: %s: invalid tag", name)
		}
	case VarStack:
		if !c.stacks[val] {
			return fmt.Errorf("semaphore: %s: stack not in allowlist", name)
		}
	default:
		return fmt.Errorf("semaphore: unknown variable %q", truncate(name))
	}
	return nil
}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func truncate(s string) string {
	if len(s) > 32 {
		return s[:32] + "..."
	}
	return s
}

// playbookVars renames the validated variables to the extra-var names the
// playbooks use (target_hosts, tag). Only the names change, never the values.
func playbookVars(vars map[string]string) map[string]string {
	out := make(map[string]string, len(vars))
	for k, v := range vars {
		switch k {
		case VarHost:
			k = "target_hosts"
		case VarTag:
			k = "tag"
		}
		out[k] = v
	}
	return out
}

// StartTask validates and then starts a task through the template's Semaphore
// Integration: the JSON body is signed with the template's HMAC secret and
// POSTed to /api/integrations/<alias>. The integration is bound to one
// template and turns only its declared extract-values into extra-vars, so this
// client holds no credential that can create arbitrary tasks. Semaphore
// answers 204 with X-Semaphore-Task-Id on success and 204 without it when the
// signature is wrong. It returns the Semaphore task id.
func (c *Client) StartTask(ctx context.Context, template string, vars map[string]string) (int, error) {
	if err := c.Validate(ctx, template, vars); err != nil {
		return 0, err
	}
	t := c.cfg.Templates[template]
	if !t.HMACSecret.IsSet() {
		return 0, fmt.Errorf("semaphore: template %q has no HMAC secret", template)
	}
	body, err := json.Marshal(playbookVars(vars)) // keys sorted: deterministic
	if err != nil {
		return 0, err
	}
	mac := hmac.New(sha256.New, []byte(t.HMACSecret.Reveal()))
	mac.Write(body)
	url := c.cfg.BaseURL + "/api/integrations/" + t.Alias
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(SignatureHeader, hex.EncodeToString(mac.Sum(nil)))
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, fmt.Errorf("semaphore: start task: %w", urlErrNoURL(err))
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return 0, fmt.Errorf("semaphore: start task: HTTP status %d", resp.StatusCode)
	}
	id, err := strconv.Atoi(resp.Header.Get("X-Semaphore-Task-Id"))
	if err != nil || id <= 0 {
		return 0, errors.New("semaphore: no task created - check integration secret")
	}
	return id, nil
}

// urlErrNoURL drops the request URL (which contains the secret alias) from
// transport errors.
func urlErrNoURL(err error) error {
	var ue *neturl.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// TaskURL is the Semaphore page of a task, in the form Semaphore itself uses
// in its alerts: <url>/project/<project>/templates/<template>?t=<task>. It is
// built only from the configured url, project id and template id and the
// numeric task id ("" = the template id is not configured: no link).
func (c *Client) TaskURL(template string, id int) string {
	base := strings.TrimRight(c.cfg.BaseURL, "/")
	tid := c.cfg.Templates[template].TemplateID
	if base == "" || c.cfg.ProjectID <= 0 || tid <= 0 || id <= 0 {
		return ""
	}
	return fmt.Sprintf("%s/project/%d/templates/%d?t=%d", base, c.cfg.ProjectID, tid, id)
}

// ErrTaskNotFound is returned by TaskStatus when Semaphore has no such task.
var ErrTaskNotFound = errors.New("semaphore: task not found")

var statusRe = regexp.MustCompile(`^[a-z_]{1,32}$`)

// IsFinal reports whether a Semaphore task status is terminal.
func IsFinal(status string) bool {
	return status == "success" || status == "error" || status == "stopped"
}

// TaskStatus reads the status of a task (e.g. "running", "success", "error")
// with the read-only status token. That token has the guest role and cannot
// create tasks.
func (c *Client) TaskStatus(ctx context.Context, id int) (string, error) {
	if id <= 0 {
		return "", errors.New("semaphore: invalid task id")
	}
	if !c.cfg.StatusToken.IsSet() {
		return "", errors.New("semaphore: no status token configured")
	}
	url := fmt.Sprintf("%s/api/project/%d/tasks/%d", c.cfg.BaseURL, c.cfg.ProjectID, id)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+c.cfg.StatusToken.Reveal())
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("semaphore: task status: %w", urlErrNoURL(err))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return "", fmt.Errorf("semaphore: read response: %w", err)
	}
	if resp.StatusCode == http.StatusNotFound {
		return "", ErrTaskNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("semaphore: task status: HTTP status %d", resp.StatusCode)
	}
	if len(raw) > maxResponseBytes {
		return "", errors.New("semaphore: task status: response too large")
	}
	var out struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || !statusRe.MatchString(out.Status) {
		return "", errors.New("semaphore: task status: unexpected response")
	}
	return out.Status, nil
}
