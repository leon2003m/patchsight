package zabbixsetup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// maxResponse caps what the setup client reads from one API answer.
const maxResponse = 16 << 20

type obj = map[string]any

// api is a small JSON-RPC client for provisioning. It is separate from the
// read-only client in package zabbix, which can call three methods only.
// In dry-run mode a write method is printed and not sent.
type api struct {
	url   string
	token string
	http  *http.Client
	dry   bool
	out   io.Writer
}

// isWrite reports whether a method changes Zabbix.
func isWrite(method string) bool {
	_, op, _ := strings.Cut(method, ".")
	switch op {
	case "create", "update", "delete", "import", "generate", "massadd":
		return true
	}
	return false
}

func newAPI(url, token string, dry bool, out io.Writer) *api {
	return &api{
		url: url, token: token, dry: dry, out: out,
		http: &http.Client{
			Timeout:       60 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// call sends one request. out may be nil. In dry-run mode a write method
// returns without a result and out stays untouched.
func (a *api) call(ctx context.Context, method string, params, out any) error {
	if a.dry && isWrite(method) {
		_, _ = fmt.Fprintf(a.out, "plan: %s %s\n", method, planParams(params))
		return nil
	}
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": method, "params": params, "id": 1})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json-rpc")
	// apiinfo.version must be called without authentication.
	if method != "apiinfo.version" {
		req.Header.Set("Authorization", "Bearer "+a.token)
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return fmt.Errorf("zabbix %s: %w", method, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("zabbix %s: HTTP status %d", method, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil || len(raw) > maxResponse {
		return fmt.Errorf("zabbix %s: cannot read the answer", method)
	}
	var rr struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
			Data    string `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &rr); err != nil {
		return fmt.Errorf("zabbix %s: decode: %w", method, err)
	}
	if rr.Error != nil {
		return &apiError{Method: method, Code: rr.Error.Code, Message: rr.Error.Message, Data: rr.Error.Data}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(rr.Result, out); err != nil {
		return fmt.Errorf("zabbix %s: decode result: %w", method, err)
	}
	return nil
}

// apiError is an error object of the API.
type apiError struct {
	Method, Message, Data string
	Code                  int
}

func (e *apiError) Error() string {
	return fmt.Sprintf("zabbix %s: API error %d: %s %s", e.Method, e.Code, e.Message, e.Data)
}

// noRights reports an error that means the token is wrong or has too few rights.
func noRights(err error) bool {
	var ae *apiError
	if !errors.As(err, &ae) {
		return false
	}
	s := strings.ToLower(ae.Message + " " + ae.Data)
	for _, w := range []string{"permission", "not authori", "session terminated", "re-login"} {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// list calls a get method that returns a list of objects.
func (a *api) list(ctx context.Context, method string, params obj) ([]obj, error) {
	var out []obj
	err := a.call(ctx, method, params, &out)
	return out, err
}

// one returns the first object of a get method, or nil.
func (a *api) one(ctx context.Context, method string, params obj) (obj, error) {
	rows, err := a.list(ctx, method, params)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0], nil
}

// create calls a create method and returns the first id of idKey ("" in dry-run).
func (a *api) create(ctx context.Context, method, idKey string, params obj) (string, error) {
	var res map[string][]string
	if err := a.call(ctx, method, params, &res); err != nil {
		return "", err
	}
	if ids := res[idKey]; len(ids) > 0 {
		return ids[0], nil
	}
	return "", nil
}

func str(o obj, k string) string {
	if v, ok := o[k]; ok && v != nil {
		return fmt.Sprint(v)
	}
	return ""
}

// planParams renders parameters for the plan output. Secret macro values and
// big import sources are not printed.
func planParams(p any) string {
	b, err := json.Marshal(p)
	if err != nil {
		return "(parameters not printable: " + err.Error() + ")"
	}
	var v any
	_ = json.Unmarshal(b, &v)
	var sb strings.Builder
	enc := json.NewEncoder(&sb)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(redact(v)); err != nil {
		return "(parameters not printable: " + err.Error() + ")"
	}
	return strings.TrimSpace(sb.String())
}

func redact(v any) any {
	switch t := v.(type) {
	case map[string]any:
		_, hasMacro := t["macro"]
		for k, x := range t {
			switch {
			case k == "source":
				t[k] = fmt.Sprintf("<%d bytes>", len(fmt.Sprint(x)))
			case k == "value" && hasMacro && fmt.Sprint(t["type"]) == "1":
				t[k] = "<secret>"
			default:
				t[k] = redact(x)
			}
		}
	case []any:
		for i := range t {
			t[i] = redact(t[i])
		}
	}
	return v
}

func sortedKeys(m map[string]bool) []string {
	k := make([]string, 0, len(m))
	for s := range m {
		k = append(k, s)
	}
	sort.Strings(k)
	return k
}
