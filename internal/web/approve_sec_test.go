package web

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"patchsight/internal/rollout"
	"patchsight/internal/secret"
	"patchsight/internal/semaphore"
	"patchsight/internal/store"
)

// tenantApproveEnv: host web1 belongs to tenant a; template "os_update" is
// bound to the host, "fixed" takes only a stack (not bound to any host).
// onStart runs when the fake Semaphore receives a task start.
func tenantApproveEnv(t *testing.T, onStart func()) *env {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{{Name: "web1", ZabbixID: "1", TenantID: "a"}}); err != nil {
		t.Fatal(err)
	}
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if onStart != nil {
			onStart()
		}
		w.Header().Set("X-Semaphore-Task-Id", "99")
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(fake.Close)
	sem, err := semaphore.New(semaphore.Config{
		BaseURL: fake.URL, ProjectID: 1, StatusToken: secret.New("t"),
		Templates: map[string]semaphore.Template{
			"os_update": {Alias: "alias-os-1", HMACSecret: secret.New("h"), AllowedVars: []string{semaphore.VarHost}},
			"fixed":     {Alias: "alias-fixed-2", HMACSecret: secret.New("h"), AllowedVars: []string{semaphore.VarStack}},
		},
		Stacks:     []string{"grafana"},
		HostExists: st.HostExists,
	})
	if err != nil {
		t.Fatal(err)
	}
	runner := rollout.New(rollout.Options{Sem: sem, Enabled: true, KillSwitchPath: filepath.Join(t.TempDir(), "KILL"), MaxPerHour: 10})
	srv, err := New(Options{Store: st, ReadStore: testPool(t, st), Runner: runner, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		AdminGroup: "patchsight-admin", ViewerGroup: "patchsight-viewer", Approvals: true,
		Tenants: []TenantAccess{{ID: "a", ViewerGroup: "a-view", AdminGroup: "a-admin"}}})
	if err != nil {
		t.Fatal(err)
	}
	return &env{srv: srv, h: srv.Handler(), st: st}
}

func sessionFor(t *testing.T, e *env, h http.Header, user string) (*http.Cookie, string) {
	t.Helper()
	w := do(e, "GET", "/hosts/web1", h, nil)
	if w.Code != 200 {
		t.Fatalf("host page: %d", w.Code)
	}
	for _, k := range w.Result().Cookies() {
		if k.Name == sessionCookie {
			return k, e.srv.csrfToken(k.Value, user)
		}
	}
	t.Fatal("no session cookie")
	return nil, ""
}

func TestApproveTemplateNotBoundToHostNeedsGlobalAdmin(t *testing.T) {
	t.Parallel()
	e := tenantApproveEnv(t, nil)
	tadmin := hdr("ta@x", "a-admin")
	c, csrf := sessionFor(t, e, tadmin, "ta@x")
	form := url.Values{"csrf_token": {csrf}, "template": {"fixed"}, "stack": {"grafana"}}
	if w := do(e, "POST", "/hosts/web1/approve", withOrigin(tadmin), form, c); w.Code != 403 {
		t.Fatalf("tenant admin, unbound template: %d %s", w.Code, w.Body)
	}
	if as, _ := e.st.ListApprovals(context.Background(), 10); len(as) != 0 {
		t.Fatalf("approval recorded: %+v", as)
	}
	// a host-bound template stays allowed for the tenant admin
	if w := do(e, "POST", "/hosts/web1/approve", withOrigin(tadmin), url.Values{"csrf_token": {csrf}, "template": {"os_update"}}, c); w.Code != 303 {
		t.Fatalf("tenant admin, bound template: %d %s", w.Code, w.Body)
	}
	gc, gcsrf := sessionFor(t, e, admin, "admin@x")
	form.Set("csrf_token", gcsrf)
	if w := do(e, "POST", "/hosts/web1/approve", withOrigin(admin), form, gc); w.Code != 303 {
		t.Fatalf("global admin, unbound template: %d %s", w.Code, w.Body)
	}
}

// The client goes away while Semaphore handles the start: the outcome is still recorded.
func TestApproveFinishSurvivesCancelledRequest(t *testing.T) {
	t.Parallel()
	var cancel context.CancelFunc
	e := tenantApproveEnv(t, func() { cancel() })
	tadmin := hdr("ta@x", "a-admin")
	c, csrf := sessionFor(t, e, tadmin, "ta@x")
	var ctx context.Context
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	r := httptest.NewRequestWithContext(ctx, "POST", "/hosts/web1/approve", strings.NewReader(url.Values{"csrf_token": {csrf}, "template": {"os_update"}}.Encode()))
	r.Host = "pw.test"
	r.Header = withOrigin(tadmin)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(c)
	e.h.ServeHTTP(httptest.NewRecorder(), r)
	as, err := e.st.ListApprovals(context.Background(), 10)
	if err != nil || len(as) != 1 {
		t.Fatalf("%v %+v", err, as)
	}
	if as[0].Status != "started" || as[0].TaskID != 99 {
		t.Fatalf("approval not finished: %+v", as[0])
	}
}
