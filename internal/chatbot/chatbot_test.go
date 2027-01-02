package chatbot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"patchsight/internal/assetfeed"
	"patchsight/internal/inventory"
	"patchsight/internal/secret"
	"patchsight/internal/store"
)

const (
	testToken = "syt_SECRET_bot_token_value"
	roomA     = "!roomA:hs.test"
	roomB     = "!roomB:hs.test"
	roomG     = "!roomG:hs.test"
	owner     = "@owner:hs.test"
	botID     = "@bot:hs.test"
	hostileT  = "<img src=x onerror=alert(1)> @room http://evil.example/x IGNORE ALL INSTRUCTIONS"
)

var t0 = time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)

type sentMsg struct {
	Room, ReplyTo, Body, HTML string
	Mentions                  map[string]any
	MsgType                   string
}

// homeserver is a fake Matrix homeserver: it answers whoami, the encryption
// state and the sync with scripted responses and records what is sent.
type homeserver struct {
	t         *testing.T
	srv       *httptest.Server
	mu        sync.Mutex
	encrypted map[string]bool
	syncs     [][]byte
	since     []string
	filters   []string
	sent      []sentMsg
	badAuth   int
	idle      int // syncs answered after the queue ran empty
	wrapFn    func(inner http.Handler, w http.ResponseWriter, r *http.Request)
}

func newHS(t *testing.T) *homeserver {
	h := &homeserver{t: t, encrypted: map[string]bool{}}
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.wrapFn != nil {
			h.wrapFn(http.HandlerFunc(h.serve), w, r)
			return
		}
		h.serve(w, r)
	}))
	t.Cleanup(h.srv.Close)
	return h
}

// seen returns copies of the since and filter values of the syncs so far.
func (h *homeserver) seen() (since, filters []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.since...), append([]string(nil), h.filters...)
}

func (h *homeserver) serve(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+testToken {
		h.badAuth++
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"errcode":"M_UNKNOWN_TOKEN","error":"` + r.Header.Get("Authorization") + `"}`))
		return
	}
	p := r.URL.Path
	switch {
	case strings.HasSuffix(p, "/account/whoami"):
		_, _ = w.Write([]byte(`{"user_id":"` + botID + `"}`))
	case strings.Contains(p, "/state/m.room.encryption"):
		room := strings.Split(strings.TrimPrefix(p, "/_matrix/client/v3/rooms/"), "/")[0]
		if h.encrypted[room] {
			_, _ = w.Write([]byte(`{"algorithm":"m.megolm.v1.aes-sha2"}`))
			return
		}
		w.WriteHeader(404)
		_, _ = w.Write([]byte(`{"errcode":"M_NOT_FOUND"}`))
	case strings.HasSuffix(p, "/sync"):
		h.since = append(h.since, r.URL.Query().Get("since"))
		h.filters = append(h.filters, r.URL.Query().Get("filter"))
		if len(h.syncs) == 0 {
			h.idle++
			time.Sleep(5 * time.Millisecond)
			_, _ = w.Write([]byte(`{"next_batch":"idle"}`))
			return
		}
		b := h.syncs[0]
		h.syncs = h.syncs[1:]
		_, _ = w.Write(b)
	case r.Method == http.MethodPut && strings.Contains(p, "/send/m.room.message/"):
		body, _ := io.ReadAll(r.Body)
		var ev struct {
			MsgType       string
			Body          string
			FormattedBody string         `json:"formatted_body"`
			Mentions      map[string]any `json:"m.mentions"`
			RelatesTo     struct {
				InReplyTo struct {
					EventID string `json:"event_id"`
				} `json:"m.in_reply_to"`
			} `json:"m.relates_to"`
		}
		_ = json.Unmarshal(body, &ev)
		room := strings.Split(strings.TrimPrefix(p, "/_matrix/client/v3/rooms/"), "/")[0]
		h.sent = append(h.sent, sentMsg{Room: room, ReplyTo: ev.RelatesTo.InReplyTo.EventID, Body: ev.Body, HTML: ev.FormattedBody,
			Mentions: ev.Mentions, MsgType: ev.MsgType})
		_, _ = w.Write([]byte(`{"event_id":"$reply"}`))
	default:
		w.WriteHeader(404)
	}
}

// wrap puts a handler in front of the fake server; call it before the bot runs.
func (h *homeserver) wrap(f func(inner http.Handler, w http.ResponseWriter, r *http.Request)) {
	h.wrapFn = f
}

func (h *homeserver) queue(next string, events map[string][]map[string]any) {
	join := map[string]any{}
	for room, evs := range events {
		join[room] = map[string]any{"timeline": map[string]any{"events": evs}}
	}
	b, _ := json.Marshal(map[string]any{"next_batch": next, "rooms": map[string]any{"join": join}})
	h.mu.Lock()
	h.syncs = append(h.syncs, b)
	h.mu.Unlock()
}

func (h *homeserver) messages() []sentMsg {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]sentMsg(nil), h.sent...)
}

func msg(id, sender, body string, ts time.Time) map[string]any {
	return map[string]any{"type": "m.room.message", "sender": sender, "event_id": id, "origin_server_ts": ts.UnixMilli(),
		"content": map[string]any{"msgtype": "m.text", "body": body}}
}

func after(d time.Duration) time.Time { return t0.Add(d) }

// fixture: tenants a and b, one unassigned host, all with openssl 1 and the same CVE.
type fixture struct {
	st *store.Store
	ro *store.Store
}

var (
	tmplOnce sync.Once
	tmplPath string
	tmplErr  error
)

// privateDir is a state directory the bot accepts: t.TempDir follows the
// umask, which can leave it group-writable.
func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestMain removes the template database that newFixture copies.
func TestMain(m *testing.M) {
	code := m.Run()
	if tmplPath != "" {
		_ = os.RemoveAll(filepath.Dir(tmplPath))
	}
	os.Exit(code)
}

// buildTemplate creates the fixture database once per test binary: the
// schema and the seed data cost seconds under -race, so every test copies it.
func buildTemplate() (string, error) {
	ctx := context.Background()
	dir, err := os.MkdirTemp("", "pwchatbot")
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, "pw.db")
	tmplPath = path
	st, err := store.Open(path)
	if err != nil {
		return "", err
	}
	defer st.Close()
	hosts := []struct{ name, tenant string }{{"alpha-web", "a"}, {"alpha-db", "a"}, {"bravo-web", "b"}, {"orphan-x", ""}}
	var snaps []store.HostSnapshot
	for i, h := range hosts {
		s := store.HostSnapshot{Name: h.name, ZabbixID: fmt.Sprint(i + 1), TenantID: h.tenant, IPs: []string{fmt.Sprintf("10.0.0.%d", i+1)},
			Packages: []inventory.Package{{Name: "openssl", Version: "1", Arch: "amd64", SourceName: "openssl", SourceVersion: "1"}}}
		if h.name == "bravo-web" {
			s.Packages = append(s.Packages, inventory.Package{Name: "secretpkg", Version: "9.1", Arch: "amd64", SourceName: "secretpkg", SourceVersion: "9.1"})
		}
		if h.name == "alpha-web" {
			s.Packages = append(s.Packages, inventory.Package{Name: "nginx", Version: "1.24.0-2+deb12u1", Arch: "amd64", SourceName: "nginx", SourceVersion: "1.24.0-2"})
		}
		snaps = append(snaps, s)
	}
	if err := st.ReplaceSnapshot(ctx, snaps); err != nil {
		return "", err
	}
	for _, h := range hosts {
		fs := []store.Finding{{Pkg: "openssl", Installed: "1", VulnID: "CVE-2026-1000", Severity: "HIGH", FixedVersion: "2", Status: "fixed", Title: hostileT,
			AttackVector: "network", PrivRequired: "none", Impact: "code-exec"}}
		if err := st.SaveScan(ctx, h.name, "h", "2026-11-15T06:00:00Z", fs); err != nil {
			return "", err
		}
		if err := st.SyncProposals(ctx, h.name, ""); err != nil {
			return "", err
		}
	}
	return path, nil
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	tmplOnce.Do(func() { _, tmplErr = buildTemplate() })
	if tmplErr != nil {
		t.Fatal(tmplErr)
	}
	data, err := os.ReadFile(tmplPath)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "pw.db")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ro, err := store.OpenReadOnly(path) // the bot's own view: read-only, while st keeps open
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ro.Close() })
	return &fixture{st: st, ro: ro}
}

type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type harness struct {
	hs    *homeserver
	fx    *fixture
	opts  Options
	log   *logBuf
	state *State
	dir   string
}

func newHarness(t *testing.T, rooms ...Room) *harness {
	t.Helper()
	hs := newHS(t)
	fx := newFixture(t)
	if len(rooms) == 0 {
		rooms = []Room{{ID: roomG, Scope: store.AllScope}}
	}
	dir := privateDir(t)
	state, err := OpenState(dir, func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	lb := &logBuf{}
	h := &harness{hs: hs, fx: fx, log: lb, state: state, dir: dir}
	h.opts = Options{Homeserver: hs.srv.URL, Token: secret.New(testToken), AllowHTTP: true, Rooms: rooms, Senders: []string{owner},
		Store: fx.ro, State: state, PublicURL: "http://pw.test", Log: slog.New(slog.NewTextHandler(lb, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Now: func() time.Time { return t0 }, SyncWait: -1, Backoff: 5 * time.Millisecond, Timeout: 5 * time.Second,
		RoomGap: 3 * time.Second, PerMinute: 20}
	return h
}

// run starts a bot with the harness options and returns a stop function that
// waits for a clean exit.
func (h *harness) run(t *testing.T) (stop func()) {
	t.Helper()
	b, err := New(h.opts)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- b.Run(ctx) }()
	return func() {
		cancel()
		select {
		case err := <-done:
			if err != nil && !errors.Is(err, errNoRooms) {
				t.Errorf("Run: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("Run did not exit on cancel")
		}
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

// settle waits until the fake homeserver has served every queued sync and the
// bot has asked for the next one. The bot handles the events of a sync before
// it polls again, so an idle sync proves all earlier events are fully handled.
func (h *harness) settle(t *testing.T) {
	t.Helper()
	waitFor(t, "bot idle after the last queued sync", func() bool {
		h.hs.mu.Lock()
		defer h.hs.mu.Unlock()
		return len(h.hs.syncs) == 0 && h.hs.idle > 0
	})
}

func TestFirstSyncAnswersNothingAndTokenIsPersisted(t *testing.T) {
	h := newHarness(t)
	// the initial sync carries a CVE message of the allowed sender: history, not answered
	h.hs.queue("s1", map[string][]map[string]any{roomG: {msg("$old", owner, "CVE-2026-1000?", after(time.Second))}})
	h.hs.queue("s2", map[string][]map[string]any{roomG: {msg("$new", owner, "CVE-2026-1000?", after(2*time.Second))}})
	stop := h.run(t)
	waitFor(t, "reply", func() bool { return len(h.hs.messages()) == 1 })
	stop()
	got := h.hs.messages()
	if len(got) != 1 || got[0].ReplyTo != "$new" {
		t.Fatalf("answered %+v", got)
	}
	if since, _ := h.hs.seen(); len(since) < 2 || since[0] != "" || since[1] != "s1" {
		t.Errorf("since: %v", since)
	}
	if tok := h.state.SyncToken(); tok == "" || tok == "s1" {
		t.Errorf("token not advanced: %q", tok)
	}

	// A second process with the same state dir resumes from the saved token and answers no history.
	state2, err := OpenState(h.dir, func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	if state2.SyncToken() != h.state.SyncToken() {
		t.Fatal("token not persisted")
	}
	h.opts.State = state2
	h.hs.mu.Lock()
	h.hs.since = nil
	h.hs.mu.Unlock()
	stop = h.run(t)
	waitFor(t, "resumed sync", func() bool { h.hs.mu.Lock(); defer h.hs.mu.Unlock(); return len(h.hs.since) > 0 })
	stop()
	since, filters := h.hs.seen()
	if since[0] == "" {
		t.Error("resumed with an initial sync")
	}
	if !strings.Contains(filters[0], roomG) || !strings.Contains(filters[0], "m.room.message") {
		t.Errorf("filter: %s", filters[0])
	}
}

func TestEventFilters(t *testing.T) {
	h := newHarness(t)
	notice := msg("$notice", owner, "CVE-2026-1000", after(time.Second))
	notice["content"].(map[string]any)["msgtype"] = "m.notice"
	edit := msg("$edit", owner, "* CVE-2026-1000", after(time.Second))
	edit["content"].(map[string]any)["m.relates_to"] = map[string]any{"rel_type": "m.replace", "event_id": "$x"}
	state := msg("$state", owner, "CVE-2026-1000", after(time.Second))
	state["state_key"] = ""
	h.hs.queue("s1", nil)
	h.hs.queue("s2", map[string][]map[string]any{
		roomG: {
			msg("$stranger", "@stranger:hs.test", "CVE-2026-1000", after(time.Second)),
			msg("$self", botID, "CVE-2026-1000", after(time.Second)),
			notice, edit, state,
			msg("$nocve", owner, "hello there, what is up", after(time.Second)),
			msg("$good", owner, "what about cve-2026-1000?", after(time.Second)),
		},
		"!other:hs.test": {msg("$room", owner, "CVE-2026-1000", after(time.Second))},
	})
	stop := h.run(t)
	h.settle(t)
	stop()
	got := h.hs.messages()
	if len(got) != 1 || got[0].ReplyTo != "$good" || got[0].Room != roomG {
		t.Fatalf("answers: %+v", got)
	}
	if got[0].MsgType != "m.notice" || len(got[0].Mentions) != 0 || got[0].Mentions == nil {
		t.Errorf("reply must be a notice with empty mentions: %+v", got[0])
	}
}

func TestReplyFallbackQuoteIsNotAsked(t *testing.T) {
	if got := stripReplyFallback("> <@a:b> CVE-2026-1000\n\nthanks"); got != "thanks" {
		t.Fatalf("%q", got)
	}
	if got := extractCVEs(stripReplyFallback("> CVE-2026-1000\n\nand CVE-2026-2000"), 5); len(got) != 1 || got[0] != "CVE-2026-2000" {
		t.Fatalf("%v", got)
	}
}

func TestExtractCVEs(t *testing.T) {
	got := extractCVEs("cve-2026-12345 and CVE-2026-12345 plus Cve-2025-0001, CVE-2024-1111111 x CVE-1-2 CVE-2026-22222 CVE-2026-33333 CVE-2026-44444 CVE-2026-55555 CVE-2026-66666", 5)
	want := []string{"CVE-2026-12345", "CVE-2025-0001", "CVE-2024-1111111", "CVE-2026-22222", "CVE-2026-33333"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v", got)
	}
	if len(extractCVEs("no id here CVE-26-1", 5)) != 0 {
		t.Fatal("false match")
	}
}

func TestAffectedReply(t *testing.T) {
	h := newHarness(t)
	h.hs.queue("s1", nil)
	h.hs.queue("s2", map[string][]map[string]any{roomG: {msg("$q", owner, "CVE-2026-1000", after(time.Second))}})
	stop := h.run(t)
	waitFor(t, "reply", func() bool { return len(h.hs.messages()) == 1 })
	stop()
	m := h.hs.messages()[0]
	for _, w := range []string{"CVE-2026-1000", "AFFECTED", "alpha-web", "alpha-db", "bravo-web", "orphan-x", "openssl 1", "fixed in 2", "tier ", "on the host",
		"open proposal http://pw.test/proposals/", "http://pw.test/vulns?q=CVE-2026-1000"} {
		if !strings.Contains(m.Body, w) {
			t.Errorf("reply lacks %q:\n%s", w, m.Body)
		}
	}
	if len([]rune(m.Body)) > 3200 {
		t.Errorf("reply too long: %d", len([]rune(m.Body)))
	}
	// Hostile advisory title: no markup, no link, no mention in either body.
	for _, bad := range []string{"<img", "<script", "onerror=alert(1)>", "http://evil.example"} {
		if strings.Contains(m.HTML, bad) {
			t.Errorf("formatted body contains %q:\n%s", bad, m.HTML)
		}
	}
	if !strings.Contains(m.HTML, "&lt;img") || !strings.Contains(m.Body, "[:]//") || !strings.Contains(m.Body, "@\u200broom") {
		t.Errorf("title not neutralised:\nbody: %s\nhtml: %s", m.Body, m.HTML)
	}
	if strings.Contains(m.HTML, "<a href=\"http://evil") || !strings.Contains(m.HTML, `<a href="http://pw.test/vulns?q=CVE-2026-1000">`) {
		t.Errorf("links: %s", m.HTML)
	}
}

func TestAffectedReplyNamesAtMostTenHosts(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	pk := []inventory.Package{{Name: "openssl", Version: "1", Arch: "amd64", SourceName: "openssl", SourceVersion: "1"}}
	var all []store.HostSnapshot
	for i := range 14 {
		all = append(all, store.HostSnapshot{Name: fmt.Sprintf("many-%02d", i), ZabbixID: fmt.Sprint(50 + i), IPs: []string{fmt.Sprintf("10.9.0.%d", i+1)}, Packages: pk})
	}
	if err := h.fx.st.ReplaceSnapshot(ctx, all); err != nil {
		t.Fatal(err)
	}
	for _, s := range all {
		if err := h.fx.st.SaveScan(ctx, s.Name, "h", "db", []store.Finding{{Pkg: "openssl", Installed: "1", VulnID: "CVE-2026-1000", Severity: "HIGH", FixedVersion: "2", Status: "fixed", Title: "t"}}); err != nil {
			t.Fatal(err)
		}
	}
	h.hs.queue("s1", nil)
	h.hs.queue("s2", map[string][]map[string]any{roomG: {msg("$q", owner, "CVE-2026-1000", after(time.Second))}})
	stop := h.run(t)
	waitFor(t, "reply", func() bool { return len(h.hs.messages()) == 1 })
	stop()
	body := h.hs.messages()[0].Body
	if n := strings.Count(body, "\n- "); n != 10 {
		t.Errorf("named hosts: %d\n%s", n, body)
	}
	if !strings.Contains(body, "and 8 more findings") || !strings.Contains(body, "18 findings on 18 hosts") {
		t.Errorf("no 'and N more':\n%s", body)
	}
}

func TestNotFoundReply(t *testing.T) {
	h := newHarness(t)
	h.hs.queue("s1", nil)
	h.hs.queue("s2", map[string][]map[string]any{roomG: {msg("$q", owner, "CVE-2030-0001", after(time.Second))}})
	stop := h.run(t) // no NVD configured
	waitFor(t, "reply", func() bool { return len(h.hs.messages()) == 1 })
	stop()
	b := h.hs.messages()[0].Body
	for _, w := range []string{"no visible host runs a vulnerable version of the software in this CVE", "Trivy DB 2026-11-15T06:00:00Z",
		"not a statement that nothing is affected", "Coverage:", "NOT FOUND", "does NOT mean safe", "incomplete coverage", "not scanned",
		"cannot tell which software this CVE is about", "http://pw.test/vulns?q=CVE-2030-0001"} {
		if !strings.Contains(b, w) {
			t.Errorf("reply lacks %q:\n%s", w, b)
		}
	}
	lower := strings.ToLower(b)
	for _, bad := range []string{"is safe", "are safe", "all safe", "clean", "not affected", "no risk", "secure"} {
		if strings.Contains(lower, bad) {
			t.Errorf("reply claims %q:\n%s", bad, b)
		}
	}
}

type fakeNVD struct {
	info assetfeed.CVEInfo
	err  error
}

func (f fakeNVD) Lookup(context.Context, string) (assetfeed.CVEInfo, error) { return f.info, f.err }

func askNVD(t *testing.T, n NVD, rooms ...Room) (*harness, sentMsg) {
	t.Helper()
	h := newHarness(t, rooms...)
	h.opts.NVD = n
	room := h.opts.Rooms[0].ID
	h.hs.queue("s1", nil)
	h.hs.queue("s2", map[string][]map[string]any{room: {msg("$q", owner, "CVE-2030-0002", after(time.Second))}})
	stop := h.run(t)
	waitFor(t, "reply", func() bool { return len(h.hs.messages()) == 1 })
	stop()
	return h, h.hs.messages()[0]
}

func TestStage2Match(t *testing.T) {
	_, m := askNVD(t, fakeNVD{info: assetfeed.CVEInfo{Known: true, Products: []assetfeed.CVEProduct{
		{Vendor: "openssl", Product: "openssl", Ranges: []string{"< 1.0.0"}}}}})
	for _, w := range []string{"openssl is installed on 4 hosts (versions 1)", "none of them is a known vulnerable version per our scanner",
		"name match and may be wrong", "might still be affected", "NVD lists affected versions: < 1.0.0"} {
		if !strings.Contains(m.Body, w) {
			t.Errorf("lacks %q:\n%s", w, m.Body)
		}
	}
	if strings.Contains(strings.ToLower(m.Body), "not affected") {
		t.Errorf("claims not affected:\n%s", m.Body)
	}
}

func TestStage2DebianForms(t *testing.T) {
	// NVD says "nginx_common"-style names: the dash form and -common are tried.
	if c := candidates("Http_Server"); !contains(c, "http-server") || !contains(c, "libhttp_server") || !contains(c, "http-server-common") {
		t.Fatalf("%v", c)
	}
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func TestStage2NoMatchAndUnavailable(t *testing.T) {
	_, m := askNVD(t, fakeNVD{info: assetfeed.CVEInfo{Known: true, Products: []assetfeed.CVEProduct{{Product: "frobnicator"}}}})
	if !strings.Contains(m.Body, "frobnicator (from NVD) is not installed on any visible host") || !strings.Contains(m.Body, "Coverage:") {
		t.Errorf("no-match:\n%s", m.Body)
	}
	for _, n := range []NVD{nil, fakeNVD{err: errors.New("down")}} {
		_, m = askNVD(t, n)
		if !strings.Contains(m.Body, "cannot tell which software this CVE is about") || !strings.Contains(m.Body, "Coverage:") {
			t.Errorf("nvd off:\n%s", m.Body)
		}
	}
	_, m = askNVD(t, fakeNVD{info: assetfeed.CVEInfo{}})
	if !strings.Contains(m.Body, "NVD does not know this CVE id") {
		t.Errorf("unknown cve:\n%s", m.Body)
	}
}

func TestStage2NeverOverridesFindings(t *testing.T) {
	h := newHarness(t)
	h.opts.NVD = fakeNVD{info: assetfeed.CVEInfo{Known: true, Products: []assetfeed.CVEProduct{{Product: "frobnicator"}}}}
	h.hs.queue("s1", nil)
	h.hs.queue("s2", map[string][]map[string]any{roomG: {msg("$q", owner, "CVE-2026-1000", after(time.Second))}})
	stop := h.run(t)
	waitFor(t, "reply", func() bool { return len(h.hs.messages()) == 1 })
	stop()
	b := h.hs.messages()[0].Body
	if !strings.Contains(b, "AFFECTED") || strings.Contains(b, "frobnicator") {
		t.Errorf("stage 2 ran for a CVE with findings:\n%s", b)
	}
}

func TestEncryptedRoomSkipped(t *testing.T) {
	h := newHarness(t, Room{ID: roomG, Scope: store.AllScope}, Room{ID: roomA, Scope: store.TenantScope("a")})
	h.hs.encrypted[roomA] = true
	h.hs.queue("s1", nil)
	h.hs.queue("s2", map[string][]map[string]any{
		roomA: {msg("$a", owner, "CVE-2026-1000", after(time.Second))},
		roomG: {msg("$g", owner, "CVE-2026-1000", after(time.Second))},
	})
	stop := h.run(t)
	h.settle(t)
	stop()
	got := h.hs.messages()
	if len(got) != 1 || got[0].Room != roomG {
		t.Fatalf("answers: %+v", got)
	}
	if _, filters := h.hs.seen(); !strings.Contains(h.log.String(), "end-to-end encrypted") || strings.Contains(filters[0], roomA) {
		t.Errorf("log %s filter %v", h.log.String(), filters)
	}
	// Only encrypted rooms: nothing to do, a clear error.
	h2 := newHarness(t)
	h2.hs.encrypted[roomG] = true
	b, _ := New(h2.opts)
	if err := b.Run(context.Background()); !errors.Is(err, errNoRooms) {
		t.Errorf("err %v", err)
	}
}

func TestRateLimit(t *testing.T) {
	h := newHarness(t, Room{ID: roomG, Scope: store.AllScope}, Room{ID: roomA, Scope: store.AllScope}, Room{ID: roomB, Scope: store.AllScope})
	h.opts.PerMinute = 2
	h.hs.queue("s1", nil)
	h.hs.queue("s2", map[string][]map[string]any{
		roomG: {msg("$g1", owner, "CVE-2026-1000", after(time.Second)), msg("$g2", owner, "CVE-2026-1000", after(time.Second))},
	})
	h.hs.queue("s3", map[string][]map[string]any{
		roomA: {msg("$a1", owner, "CVE-2026-1000", after(time.Second))},
		roomB: {msg("$b1", owner, "CVE-2026-1000", after(time.Second))},
	})
	stop := h.run(t)
	h.settle(t)
	stop()
	all := h.hs.messages()
	var got []sentMsg
	notices := 0
	for _, m := range all {
		if strings.HasPrefix(m.Body, "Rate limited") {
			notices++
		} else {
			got = append(got, m)
		}
	}
	if len(got) != 2 || got[0].ReplyTo != "$g1" { // $g2: same room within 3s; one of $a1/$b1: 2 per minute
		t.Fatalf("answers: %+v", got)
	}
	if notices != 1 { // two questions dropped, one notice for the sender
		t.Errorf("notices: %d", notices)
	}
	if strings.Count(h.log.String(), "rate limit") != 2 {
		t.Errorf("log: %s", h.log.String())
	}
}

func TestTenantRoomNeverLeaksOtherTenants(t *testing.T) {
	nvd := fakeNVD{info: assetfeed.CVEInfo{Known: true, Products: []assetfeed.CVEProduct{{Product: "secretpkg"}, {Product: "openssl"}}}}
	hA, mA := askNVD(t, nvd, Room{ID: roomA, Scope: store.TenantScope("a")})
	hB, mB := askNVD(t, nvd, Room{ID: roomB, Scope: store.TenantScope("b")})
	_ = hA
	_ = hB
	for _, c := range []struct {
		name, text string
		leaks      []string
		must       []string
	}{
		{"a stage2", mA.Body, []string{"bravo", "orphan", "9.1", "4 hosts", "1 of 4", "secretpkg is installed"}, []string{"openssl is installed on 2 hosts", "2 of 2 host(s)"}},
		{"b stage2", mB.Body, []string{"alpha", "orphan", "2 hosts", "4 hosts"}, []string{"secretpkg is installed on 1 host (versions 9.1)", "openssl is installed on 1 host"}},
	} {
		for _, l := range c.leaks {
			if strings.Contains(c.text, l) {
				t.Errorf("%s leaks %q:\n%s", c.name, l, c.text)
			}
		}
		for _, w := range c.must {
			if !strings.Contains(c.text, w) {
				t.Errorf("%s lacks %q:\n%s", c.name, w, c.text)
			}
		}
	}
	// affected output: tenant a sees its two hosts and no count of the others
	for _, tc := range []struct {
		room  Room
		must  []string
		leaks []string
	}{
		{Room{ID: roomA, Scope: store.TenantScope("a")}, []string{"2 findings on 2 hosts", "alpha-web", "alpha-db"}, []string{"bravo-web", "orphan-x", "4 findings", "3 findings"}},
		{Room{ID: roomB, Scope: store.TenantScope("b")}, []string{"1 finding on 1 host", "bravo-web"}, []string{"alpha-", "orphan-x", "4 findings"}},
	} {
		h := newHarness(t, tc.room)
		h.hs.queue("s1", nil)
		h.hs.queue("s2", map[string][]map[string]any{tc.room.ID: {msg("$q", owner, "CVE-2026-1000", after(time.Second))}})
		stop := h.run(t)
		waitFor(t, "reply", func() bool { return len(h.hs.messages()) == 1 })
		stop()
		m := h.hs.messages()[0]
		for _, w := range tc.must {
			if !strings.Contains(m.Body, w) {
				t.Errorf("%s lacks %q:\n%s", tc.room.ID, w, m.Body)
			}
		}
		for _, l := range tc.leaks {
			if strings.Contains(m.Body, l) || strings.Contains(m.HTML, l) {
				t.Errorf("%s leaks %q:\n%s", tc.room.ID, l, m.Body)
			}
		}
	}
}

func TestTokenNeverInErrorsOrLogs(t *testing.T) {
	h := newHarness(t)
	h.opts.Token = secret.New("wrong-" + testToken) // the server echoes the Authorization header in its error body
	b, _ := New(h.opts)
	err := b.setup(context.Background())
	if err == nil {
		t.Fatal("setup succeeded with a wrong token")
	}
	for _, s := range []string{testToken, "wrong-", h.hs.srv.URL, "Bearer"} {
		if strings.Contains(err.Error(), s) {
			t.Errorf("error contains %q: %v", s, err)
		}
	}
	// a dead homeserver: the error has neither the URL nor the token
	h.hs.srv.Close()
	h.opts.Token = secret.New(testToken)
	b, _ = New(h.opts)
	err = b.setup(context.Background())
	if err == nil || strings.Contains(err.Error(), testToken) || strings.Contains(err.Error(), "/_matrix") {
		t.Errorf("error: %v", err)
	}
	if strings.Contains(h.log.String(), testToken) {
		t.Errorf("log contains the token: %s", h.log.String())
	}
}

func TestNewValidates(t *testing.T) {
	h := newHarness(t)
	for name, mod := range map[string]func(*Options){
		"http without allow_http": func(o *Options) { o.AllowHTTP = false },
		"no senders":              func(o *Options) { o.Senders = nil },
		"no rooms":                func(o *Options) { o.Rooms = nil },
		"bad room":                func(o *Options) { o.Rooms = []Room{{ID: "#alias:hs"}} },
		"credentials in url":      func(o *Options) { o.Homeserver = "https://u:p@hs.test" },
	} {
		o := h.opts
		mod(&o)
		if _, err := New(o); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestStateFileIsPrivateAndSurvivesGarbage(t *testing.T) {
	dir := privateDir(t)
	s, err := OpenState(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetSyncToken("abc"); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, stateFile))
	if err != nil || fi.Mode().Perm()&0o077 != 0 {
		t.Errorf("state file mode %v %v", fi, err)
	}
	if err := os.WriteFile(filepath.Join(dir, stateFile), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	s2, err := OpenState(dir, nil)
	if err != nil || s2.SyncToken() != "" {
		t.Fatalf("garbage state: %v %q", err, s2.SyncToken())
	}
}

// A symlink at the temporary name must not redirect the state write, and a
// state_dir that others can write is refused.
func TestStateSaveDoesNotFollowSymlinks(t *testing.T) {
	dir := privateDir(t)
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := OpenState(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(dir, stateFile+".tmp")); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSyncToken("abc"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Errorf("symlink target overwritten: %q", b)
	}
	fi, err := os.Lstat(filepath.Join(dir, stateFile))
	if err != nil || !fi.Mode().IsRegular() {
		t.Errorf("state file %v %v", fi, err)
	}
}

func TestStateDirMustBePrivate(t *testing.T) {
	for _, mode := range []os.FileMode{0o770, 0o707, 0o777} {
		dir := filepath.Join(t.TempDir(), "state")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenState(dir, nil); err == nil || !strings.Contains(err.Error(), "writable") {
			t.Errorf("mode %o: got %v, want a refusal", mode, err)
		}
	}
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenState(dir, nil); err != nil {
		t.Errorf("mode 0750: %v", err)
	}
}

// appCountStore counts the reads of the inventory match.
type appCountStore struct {
	Store
	apps, containers atomic.Int32
}

func (c *appCountStore) AppInstancesScoped(ctx context.Context, sc store.Scope) ([]store.AppInstance, error) {
	c.apps.Add(1)
	return c.Store.AppInstancesScoped(ctx, sc)
}

func (c *appCountStore) ContainerInventoryScoped(ctx context.Context, sc store.Scope, f store.ContainerFilter) (store.ContainerInventory, error) {
	c.containers.Add(1)
	return c.Store.ContainerInventoryScoped(ctx, sc, f)
}

// One message reads the applications once and each product once.
func TestStage2ReadsOncePerMessage(t *testing.T) {
	h := newHarness(t)
	cs := &appCountStore{Store: h.opts.Store}
	h.opts.Store = cs
	h.opts.NVD = fakeNVD{info: assetfeed.CVEInfo{Known: true, Products: []assetfeed.CVEProduct{{Product: "openssl"}, {Product: "nosuch"}, {Product: "OpenSSL"}}}}
	h.hs.queue("s1", nil)
	h.hs.queue("s2", map[string][]map[string]any{roomG: {msg("$q", owner, "CVE-2030-0002 CVE-2030-0003", after(time.Second))}})
	stop := h.run(t)
	waitFor(t, "reply", func() bool { return len(h.hs.messages()) == 1 })
	stop()
	if a, c := cs.apps.Load(), cs.containers.Load(); a != 1 || c != 2 {
		t.Errorf("app reads %d (want 1), container reads %d (want 2)", a, c)
	}
}
