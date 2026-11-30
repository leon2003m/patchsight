package playbook

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"patchsight/internal/secret"
	"patchsight/internal/semaphore"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// fakeSemaphore serves a template list over a real HTTP client (internal/semaphore).
type fakeSemaphore struct {
	*httptest.Server
	mu     sync.Mutex
	status int
	body   string
	auth   string
}

func newFakeSemaphore(t *testing.T, body string) *fakeSemaphore {
	f := &fakeSemaphore{status: http.StatusOK, body: body}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.auth = r.Header.Get("Authorization")
		if r.URL.Path != "/api/project/3/templates" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(f.status)
		_, _ = w.Write([]byte(f.body))
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeSemaphore) set(status int, body string) {
	f.mu.Lock()
	f.status, f.body = status, body
	f.mu.Unlock()
}

func client(t *testing.T, url string) *semaphore.Client {
	c, err := semaphore.New(semaphore.Config{BaseURL: url, ProjectID: 3, StatusToken: secret.New("guest"),
		HostExists: func(context.Context, string) (bool, error) { return false, nil }})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

var catalog = []Entry{
	{Name: "os_update", Fixes: FixOSUpdate, TemplateID: 12, Playbook: "system-update.yml"},
	{Name: "stop_svc", Fixes: FixDisableSvc, TemplateID: 20, Playbook: "disable-service.yml"},
	{Name: "limit_ip", Fixes: FixIPLimit, TemplateID: 21, Playbook: "ip-limit.yml"},
}

const listAll = `[{"id":12,"name":"System update","playbook":"system-update.yml"},
 {"id":20,"name":"Stop","playbook":"other.yml"}]`

var t0 = time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)

func newChecker(t *testing.T, f *fakeSemaphore, entries []Entry, now *time.Time) *Checker {
	o := Options{Entries: entries, BaseURL: "https://sem.example/", ProjectID: 3, Log: quiet, Now: func() time.Time { return *now }}
	if f != nil {
		o.Lister = client(t, f.URL)
	}
	return New(o)
}

func verdicts(c *Checker) map[string]Verdict {
	m := map[string]Verdict{}
	for _, r := range c.Snapshot().Results {
		m[r.Name] = r.Verdict
	}
	return m
}

func TestVerdictsOKMissingMismatch(t *testing.T) {
	f := newFakeSemaphore(t, listAll)
	now := t0
	c := newChecker(t, f, catalog, &now)
	c.CheckOnce(context.Background())
	v := verdicts(c)
	if v["os_update"] != OK || v["stop_svc"] != Mismatch || v["limit_ip"] != Missing {
		t.Fatalf("%v", v)
	}
	for _, r := range c.Snapshot().Results {
		if r.Name == "stop_svc" && r.Actual != "other.yml" {
			t.Errorf("actual playbook not kept: %+v", r)
		}
	}
	if f.auth != "Bearer guest" {
		t.Errorf("auth %q", f.auth)
	}
	h := c.Health()
	if h.OK || h.Problems != 2 || !h.CheckedAt.Equal(t0) {
		t.Errorf("health %+v", h)
	}
}

func TestNotCheckedCases(t *testing.T) {
	cases := map[string]func(f *fakeSemaphore){
		"http error": func(f *fakeSemaphore) { f.set(http.StatusForbidden, `[]`) },
		"server err": func(f *fakeSemaphore) { f.set(http.StatusInternalServerError, `oops`) },
		"oversized": func(f *fakeSemaphore) {
			f.set(200, `[{"id":12,"name":"a","playbook":"`+strings.Repeat("a", 2<<20)+`"}]`)
		},
		"malformed": func(f *fakeSemaphore) { f.set(200, `{"not":"a list"`) },
		"bad values": func(f *fakeSemaphore) {
			f.set(200, `[{"id":12,"name":"System update","playbook":"../../etc/passwd"}]`)
		},
	}
	for name, setup := range cases {
		f := newFakeSemaphore(t, listAll)
		setup(f)
		now := t0
		c := newChecker(t, f, catalog, &now)
		c.CheckOnce(context.Background())
		s := c.Snapshot()
		if s.Err == "" || !s.LastOK.IsZero() {
			t.Errorf("%s: err=%q lastOK=%v", name, s.Err, s.LastOK)
		}
		for _, r := range s.Results {
			if r.Verdict != NotChecked {
				t.Errorf("%s: %s is %s", name, r.Name, r.Verdict)
			}
		}
		if h := c.Health(); h.OK || h.Problems != 3 || !h.CheckedAt.IsZero() {
			t.Errorf("%s: health %+v", name, h)
		}
		if strings.Contains(s.Err, f.URL) || strings.Contains(s.Err, "guest") {
			t.Errorf("%s: error leaks: %q", name, s.Err)
		}
	}
}

func TestBadValuesOfUnrelatedTemplateDoNotBlock(t *testing.T) {
	f := newFakeSemaphore(t, `[{"id":12,"name":"System update","playbook":"system-update.yml"},
		{"id":99,"name":"Wartung für Server","playbook":"wartung.yml"}]`)
	now := t0
	c := newChecker(t, f, catalog[:1], &now)
	c.CheckOnce(context.Background())
	if v := verdicts(c); v["os_update"] != OK {
		t.Errorf("%v", v)
	}
}

func TestNoTokenNotChecked(t *testing.T) {
	now := t0
	c := newChecker(t, nil, catalog, &now)
	c.CheckOnce(context.Background())
	s := c.Snapshot()
	if s.Err == "" || verdicts(c)["os_update"] != NotChecked {
		t.Errorf("%+v", s)
	}
	if c.Advise(FixOSUpdate).Kind != Unchecked {
		t.Error("no token must be unchecked, never fits")
	}
}

func TestBeforeFirstCheckIsNotChecked(t *testing.T) {
	now := t0
	c := newChecker(t, nil, catalog, &now)
	if a := c.Advise(FixOSUpdate); a.Kind != Unchecked || a.Snap.Attempted {
		t.Errorf("%+v", a)
	}
}

func TestFailureKeepsLastSuccessTimeAndDropsFit(t *testing.T) {
	f := newFakeSemaphore(t, listAll)
	now := t0
	c := newChecker(t, f, catalog, &now)
	c.CheckOnce(context.Background())
	if c.Advise(FixOSUpdate).Kind != Fits {
		t.Fatal("setup")
	}
	f.set(http.StatusBadGateway, ``)
	now = t0.Add(10 * time.Minute)
	c.CheckOnce(context.Background())
	a := c.Advise(FixOSUpdate)
	if a.Kind != Unchecked || !a.Snap.LastOK.Equal(t0) || a.Snap.Err == "" {
		t.Errorf("%+v", a)
	}
	f.set(http.StatusOK, listAll)
	now = t0.Add(20 * time.Minute)
	c.CheckOnce(context.Background())
	if a := c.Advise(FixOSUpdate); a.Kind != Fits || !a.Snap.LastOK.Equal(now) || a.Snap.Err != "" {
		t.Errorf("recovered: %+v", a)
	}
}

func TestAdviseProposal(t *testing.T) {
	f := newFakeSemaphore(t, listAll)
	now := t0
	c := newChecker(t, f, catalog, &now)
	c.CheckOnce(context.Background())
	a := c.Advise(FixOSUpdate)
	if a.Kind != Fits || len(a.Results) != 1 || a.Results[0].Name != "os_update" {
		t.Fatalf("%+v", a)
	}
	if a.Links["os_update"] != "https://sem.example/project/3/templates/12" {
		t.Errorf("link %q", a.Links["os_update"])
	}
	if got := a.ChatLine(); got != "Semaphore: template os_update fits" {
		t.Errorf("chat %q", got)
	}
	// A stack_update need has no template in the catalog.
	if a := c.Advise(FixStackUpdate); a.Kind != None || a.ChatLine() != "Semaphore: no fitting playbook" {
		t.Errorf("none: %+v", a)
	}
}

func TestAdviseMismatchAndMissing(t *testing.T) {
	f := newFakeSemaphore(t, `[{"id":12,"name":"x","playbook":"other.yml"}]`)
	now := t0
	c := newChecker(t, f, catalog, &now)
	c.CheckOnce(context.Background())
	a := c.Advise(FixOSUpdate)
	if a.Kind != MismatchTpl || a.Results[0].Actual != "other.yml" || a.ChatLine() != "Semaphore: no fitting playbook" {
		t.Errorf("mismatch: %+v", a)
	}
	if a := c.Advise(FixIPLimit); a.Kind != MissingTpl || a.ChatLine() != "Semaphore: no fitting playbook" {
		t.Errorf("missing: %+v", a)
	}
}

func TestAdviseMitigation(t *testing.T) {
	// With mitigation templates: one fits.
	f := newFakeSemaphore(t, `[{"id":21,"name":"IP","playbook":"ip-limit.yml"},{"id":20,"name":"Stop","playbook":"other.yml"}]`)
	now := t0
	c := newChecker(t, f, catalog, &now)
	c.CheckOnce(context.Background())
	a := c.Advise(MitigationFixes...)
	if a.Kind != Fits || len(a.Results) != 1 || a.Results[0].Name != "limit_ip" {
		t.Errorf("with mitigation: %+v", a)
	}
	// Without any mitigation template in the catalog.
	c2 := newChecker(t, f, catalog[:1], &now)
	c2.CheckOnce(context.Background())
	if a := c2.Advise(MitigationFixes...); a.Kind != None {
		t.Errorf("without mitigation: %+v", a)
	}
	// Mitigation templates configured but none fits.
	f.set(200, `[]`)
	c.CheckOnce(context.Background())
	if a := c.Advise(MitigationFixes...); a.Kind != MissingTpl {
		t.Errorf("none fits: %+v", a)
	}
}

func TestEmptyCatalog(t *testing.T) {
	now := t0
	c := newChecker(t, nil, nil, &now)
	c.CheckOnce(context.Background())
	if h := c.Health(); !h.OK || h.Problems != 0 {
		t.Errorf("%+v", h)
	}
	if c.Advise(FixOSUpdate).Kind != None {
		t.Error("empty catalog: none")
	}
}

func TestLinkOnlyFromConfig(t *testing.T) {
	now := t0
	c := newChecker(t, nil, catalog, &now)
	if got := c.Link(catalog[0]); got != "https://sem.example/project/3/templates/12" {
		t.Errorf("%q", got)
	}
	noURL := New(Options{Entries: catalog, ProjectID: 3})
	if noURL.Link(catalog[0]) != "" {
		t.Error("no url: no link")
	}
}

func TestConcurrentUse(t *testing.T) {
	f := newFakeSemaphore(t, listAll)
	now := t0
	c := newChecker(t, f, catalog, &now)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(2)
		go func() { defer wg.Done(); c.CheckOnce(context.Background()) }()
		go func() { defer wg.Done(); _ = c.Advise(FixOSUpdate); _ = c.Health() }()
	}
	wg.Wait()
}

func TestRunStopsWithContext(t *testing.T) {
	now := t0
	c := newChecker(t, nil, catalog, &now)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx, time.Hour); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
	if !c.Snapshot().Attempted {
		t.Error("Run checks once at start")
	}
}

type errLister struct{ err error }

func (e errLister) ListTemplates(context.Context) ([]semaphore.RemoteTemplate, error) {
	return nil, e.err
}

func TestErrorTextIsCleaned(t *testing.T) {
	c := New(Options{Entries: catalog, Lister: errLister{errors.New("bad\nline\x00" + strings.Repeat("x", 500))}, Log: quiet})
	c.CheckOnce(context.Background())
	e := c.Snapshot().Err
	if strings.ContainsAny(e, "\n\x00") || len(e) > 200 {
		t.Errorf("%q", e)
	}
}

func TestViewAndAge(t *testing.T) {
	f := newFakeSemaphore(t, listAll)
	now := t0
	c := newChecker(t, f, catalog, &now)
	c.CheckOnce(context.Background())
	now = t0.Add(4*time.Minute + 5*time.Second)
	v := NewView(c.Advise(FixOSUpdate), now, false)
	if v.Kind != Fits || v.Age != "4 min ago" || len(v.Entries) != 1 || v.Entries[0].ID != 12 ||
		v.Entries[0].Link != "https://sem.example/project/3/templates/12" {
		t.Errorf("%+v", v)
	}
	for d, want := range map[time.Duration]string{30 * time.Second: "less than a minute ago", 3 * time.Hour: "3 h ago", 72 * time.Hour: "3 d ago"} {
		if got := Age(t0.Add(d), t0); got != want {
			t.Errorf("Age(%v) = %q", d, got)
		}
	}
}
