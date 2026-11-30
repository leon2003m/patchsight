package semaphore

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"patchsight/internal/secret"
)

const testSecret = "s3cret-hmac"

type fakeSem struct {
	*httptest.Server
	calls atomic.Int32
	last  struct {
		method, path, sig, auth string
		body                    []byte
	}
	taskHeader string // value of X-Semaphore-Task-Id ("" = omit)
	respBody   string
	status     int
}

func newFake(t *testing.T) *fakeSem {
	f := &fakeSem{taskHeader: "42", status: http.StatusNoContent}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		f.last.method, f.last.path = r.Method, r.URL.Path
		f.last.sig = r.Header.Get(SignatureHeader)
		f.last.auth = r.Header.Get("Authorization")
		f.last.body, _ = io.ReadAll(r.Body)
		if f.taskHeader != "" {
			w.Header().Set("X-Semaphore-Task-Id", f.taskHeader)
		}
		w.WriteHeader(f.status)
		_, _ = w.Write([]byte(f.respBody))
	}))
	t.Cleanup(f.Close)
	return f
}

func newClient(t *testing.T, f *fakeSem) *Client {
	c, err := New(Config{
		BaseURL: f.URL, ProjectID: 7, StatusToken: secret.New("statustok"),
		Templates: map[string]Template{
			"os_update":    {Alias: "alias-os-update", HMACSecret: secret.New(testSecret), AllowedVars: []string{VarHost}},
			"stack_update": {Alias: "alias-stack-update", HMACSecret: secret.New(testSecret), AllowedVars: []string{VarHost, VarStack, VarTag}},
		},
		Stacks: []string{"grafana", "paperless"},
		HostExists: func(_ context.Context, n string) (bool, error) {
			return n == "web1" || n == "db1", nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestStartOK(t *testing.T) {
	f := newFake(t)
	c := newClient(t, f)
	id, err := c.StartTask(context.Background(), "stack_update",
		map[string]string{VarHost: "web1", VarStack: "grafana", VarTag: "v1.2.3-rc_1"})
	if err != nil || id != 42 {
		t.Fatalf("id=%d err=%v", id, err)
	}
	if f.last.method != "POST" || f.last.path != "/api/integrations/alias-stack-update" || f.last.auth != "" {
		t.Errorf("request: %+v", f.last)
	}
	// signature over the exact bytes received
	mac := hmac.New(sha256.New, []byte(testSecret))
	mac.Write(f.last.body)
	if want := hex.EncodeToString(mac.Sum(nil)); f.last.sig != want {
		t.Errorf("signature %q, want %q", f.last.sig, want)
	}
	var vars map[string]string
	if err := json.Unmarshal(f.last.body, &vars); err != nil || vars["stack"] != "grafana" || len(vars) != 3 {
		t.Errorf("body: %q", f.last.body)
	}
	// the playbooks expect target_hosts and tag as extra-var names
	if vars["target_hosts"] != "web1" || vars["tag"] != "v1.2.3-rc_1" {
		t.Errorf("playbook var names: %q", f.last.body)
	}
}

func TestStartTaskIDHeader(t *testing.T) {
	for name, hdr := range map[string]string{
		"missing": "", "non-numeric": "abc", "negative": "-5", "zero": "0", "float": "1.5", "empty-ish": " ",
	} {
		f := newFake(t)
		f.taskHeader = hdr
		c := newClient(t, f)
		_, err := c.StartTask(context.Background(), "os_update", map[string]string{VarHost: "web1"})
		if err == nil || !strings.Contains(err.Error(), "no task created") {
			t.Errorf("%s: want 'no task created' error, got %v", name, err)
		}
	}
}

func TestStartTaskBigResponseIgnored(t *testing.T) {
	f := newFake(t)
	f.status = http.StatusOK
	f.respBody = strings.Repeat("x", 3<<20)
	c := newClient(t, f)
	id, err := c.StartTask(context.Background(), "os_update", map[string]string{VarHost: "web1"})
	if err != nil || id != 42 {
		t.Fatalf("id=%d err=%v", id, err)
	}
}

func TestStartTaskNon2xx(t *testing.T) {
	f := newFake(t)
	f.status = http.StatusForbidden // even with a task id header
	c := newClient(t, f)
	if _, err := c.StartTask(context.Background(), "os_update", map[string]string{VarHost: "web1"}); err == nil {
		t.Fatal("expected error")
	}
}

// The default client must not follow redirects: the signed start request and
// the status token must never be replayed to another place.
func TestDefaultClientNoRedirect(t *testing.T) {
	for _, code := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		target := newFake(t)
		redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+r.URL.Path, code)
		}))
		defer redir.Close()
		c := newClient(t, &fakeSem{Server: redir}) // default client: Config.HTTP is nil
		if _, err := c.StartTask(context.Background(), "os_update", map[string]string{VarHost: "web1"}); err == nil {
			t.Errorf("start with %d: want error", code)
		}
		if _, err := c.TaskStatus(context.Background(), 5); err == nil {
			t.Errorf("status with %d: want error", code)
		}
		if n := target.calls.Load(); n != 0 {
			t.Errorf("redirect %d followed: target got %d requests", code, n)
		}
	}
}

func TestUnknownVarsNeverSent(t *testing.T) {
	f := newFake(t)
	c := newClient(t, f)
	if _, err := c.StartTask(context.Background(), "os_update",
		map[string]string{VarHost: "web1", "ansible_ssh_common_args": "x"}); err == nil {
		t.Fatal("unknown var accepted")
	}
	if f.calls.Load() != 0 {
		t.Fatal("request sent")
	}
	if _, err := c.StartTask(context.Background(), "os_update", map[string]string{VarHost: "web1"}); err != nil {
		t.Fatal(err)
	}
	var m map[string]string
	_ = json.Unmarshal(f.last.body, &m)
	if len(m) != 1 || m["target_hosts"] != "web1" {
		t.Errorf("body: %q", f.last.body)
	}
}

func TestTaskStatus(t *testing.T) {
	f := newFake(t)
	f.status = http.StatusOK
	f.respBody = `{"id":42,"status":"success","environment":"{}"}`
	c := newClient(t, f)
	st, err := c.TaskStatus(context.Background(), 42)
	if err != nil || st != "success" {
		t.Fatalf("st=%q err=%v", st, err)
	}
	if f.last.method != "GET" || f.last.path != "/api/project/7/tasks/42" || f.last.auth != "Bearer statustok" {
		t.Errorf("request: %+v", f.last)
	}
	for name, body := range map[string]string{
		"huge":      `{"status":"success","x":"` + strings.Repeat("a", 2<<20) + `"}`,
		"bad json":  `nope`,
		"no status": `{}`,
		"bad chars": `{"status":"suc cess\n"}`,
	} {
		f.respBody = body
		if _, err := c.TaskStatus(context.Background(), 42); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	f.status = http.StatusNotFound
	if _, err := c.TaskStatus(context.Background(), 42); !errors.Is(err, ErrTaskNotFound) {
		t.Errorf("404: %v", err)
	}
	f.status = http.StatusForbidden
	if _, err := c.TaskStatus(context.Background(), 42); err == nil {
		t.Error("403 must fail")
	}
	if _, err := c.TaskStatus(context.Background(), 0); err == nil {
		t.Error("id 0 must fail")
	}
}

func TestRejectedBeforeHTTP(t *testing.T) {
	f := newFake(t)
	c := newClient(t, f)
	ok := map[string]string{VarHost: "web1", VarStack: "grafana", VarTag: "1.0"}
	with := func(k, v string) map[string]string {
		m := map[string]string{}
		for a, b := range ok {
			m[a] = b
		}
		m[k] = v
		return m
	}
	cases := map[string]struct {
		tmpl string
		vars map[string]string
	}{
		"unknown template":      {"evil", ok},
		"empty template":        {"", ok},
		"unknown var":           {"stack_update", with("extra_vars", "x")},
		"var not for template":  {"os_update", map[string]string{VarHost: "web1", VarTag: "1"}},
		"missing var":           {"stack_update", map[string]string{VarHost: "web1"}},
		"no vars":               {"os_update", nil},
		"unknown host":          {"os_update", map[string]string{VarHost: "nope"}},
		"host newline":          {"os_update", map[string]string{VarHost: "web1\nansible_user=root"}},
		"host trailing newline": {"os_update", map[string]string{VarHost: "web1\n"}},
		"host list":             {"os_update", map[string]string{VarHost: "web1,db1"}},
		"host all":              {"os_update", map[string]string{VarHost: "all"}},
		"host semicolon":        {"os_update", map[string]string{VarHost: "web1;id"}},
		"host long":             {"os_update", map[string]string{VarHost: strings.Repeat("a", 5000)}},
		"tag newline":           {"stack_update", with(VarTag, "1.0\n")},
		"tag quote":             {"stack_update", with(VarTag, `1"0`)},
		"tag single quote":      {"stack_update", with(VarTag, "1'0")},
		"tag jinja":             {"stack_update", with(VarTag, "{{lookup('pipe','id')}}")},
		"tag jinja short":       {"stack_update", with(VarTag, "{{x}}")},
		"tag semicolon":         {"stack_update", with(VarTag, "1;rm")},
		"tag space":             {"stack_update", with(VarTag, "1 0")},
		"tag dollar":            {"stack_update", with(VarTag, "$(id)")},
		"tag backtick":          {"stack_update", with(VarTag, "`id`")},
		"tag path":              {"stack_update", with(VarTag, "../../etc")},
		"tag empty":             {"stack_update", with(VarTag, "")},
		"tag 129 chars":         {"stack_update", with(VarTag, strings.Repeat("a", 129))},
		"tag very long":         {"stack_update", with(VarTag, strings.Repeat("a", 1<<20))},
		"tag unicode":           {"stack_update", with(VarTag, "ｖ1")},
		"stack not allowed":     {"stack_update", with(VarStack, "../../tmp")},
		"stack case":            {"stack_update", with(VarStack, "Grafana")},
		"stack newline":         {"stack_update", with(VarStack, "grafana\n")},
		"var name newline":      {"stack_update", with("stack\n", "x")},
	}
	for name, tc := range cases {
		if _, err := c.StartTask(context.Background(), tc.tmpl, tc.vars); err == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}
	if n := f.calls.Load(); n != 0 {
		t.Fatalf("%d HTTP calls were made for rejected requests", n)
	}
	// Control: the baseline is accepted.
	if _, err := c.StartTask(context.Background(), "stack_update", ok); err != nil {
		t.Fatal(err)
	}
	if f.calls.Load() != 1 {
		t.Error("expected exactly one call")
	}
}

func TestTag128Accepted(t *testing.T) {
	f := newFake(t)
	c := newClient(t, f)
	_, err := c.StartTask(context.Background(), "stack_update",
		map[string]string{VarHost: "web1", VarStack: "grafana", VarTag: strings.Repeat("a", 128)})
	if err != nil {
		t.Fatal(err)
	}
}

func TestServerErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "secret internals tok", http.StatusForbidden)
	}))
	defer srv.Close()
	c := newClient(t, &fakeSem{Server: srv})
	_, err := c.StartTask(context.Background(), "os_update", map[string]string{VarHost: "web1"})
	if err == nil || strings.Contains(err.Error(), "internals") {
		t.Fatalf("want error without body echo, got %v", err)
	}
}

func TestNewRejectsBadConfig(t *testing.T) {
	hc := func(context.Context, string) (bool, error) { return true, nil }
	if _, err := New(Config{HostExists: hc, Templates: map[string]Template{"x": {Alias: "alias-12345", AllowedVars: []string{"command"}}}}); err == nil {
		t.Error("unknown var name must be rejected")
	}
	for _, a := range []string{"", "short", "has space 123", "bad/slash/alias", "ümlaut-alias", strings.Repeat("a", 129), "alias\n12345"} {
		if _, err := New(Config{HostExists: hc, Templates: map[string]Template{"x": {Alias: a}}}); err == nil {
			t.Errorf("alias %q must be rejected", a)
		}
	}
	if _, err := New(Config{}); err == nil {
		t.Error("missing HostExists must be rejected")
	}
}

// An error text never carries the status token, the HMAC secret or the
// integration alias, whether the server echoes them or the transport fails.
func TestErrorsNeverCarrySecrets(t *testing.T) {
	secrets := []string{"statustok", testSecret, "alias-os-update"}
	check := func(what string, err error) {
		t.Helper()
		if err == nil {
			t.Errorf("%s: want error", what)
			return
		}
		for _, s := range secrets {
			if strings.Contains(err.Error(), s) {
				t.Errorf("%s: error text %q contains %q", what, err, s)
			}
		}
	}
	vars := map[string]string{VarHost: "web1"}
	f := newFake(t)
	f.respBody = "Bearer statustok " + testSecret + " /api/integrations/alias-os-update"
	for _, st := range []int{http.StatusInternalServerError, http.StatusOK} {
		f.status = st
		c := newClient(t, f)
		if st == http.StatusOK {
			f.taskHeader = "" // 200 without a task id: "no task created"
		}
		_, err := c.StartTask(context.Background(), "os_update", vars)
		check("start", err)
		_, err = c.TaskStatus(context.Background(), 42)
		check("status", err)
	}
	c := newClient(t, f)
	f.Close() // transport error: the request URL carries the alias
	_, err := c.StartTask(context.Background(), "os_update", vars)
	check("start transport", err)
	_, err = c.TaskStatus(context.Background(), 42)
	check("status transport", err)
}
