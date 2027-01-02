package notify

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"patchsight/internal/secret"
)

const evil = "x @all @here @room <script>alert(1)</script> [click](https://evil.example) https://evil.example `code` ``` #general"

func okMsg() Message {
	return Message{Title: "Title", Text: "text", Link: "https://pw.example/proposals/1", Severity: SevHigh}
}

func TestLinkPolicy(t *testing.T) {
	p := LinkPolicy{PublicURL: "https://pw.example/app"}
	for _, ok := range []string{"https://pw.example/app", "https://pw.example/app/proposals/1?x=1", "https://PW.example/app/a"} {
		if err := p.Check(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"", "http://pw.example/app/a", "https://pw.example/application", "https://pw.example/",
		"https://pw.example/app/../x", "https://evil.example/app/a", "https://pw.example@evil.example/app/a",
		"https://user@pw.example/app/a", "https://pw.example:444/app/a", "https://pw.example/app/a#f",
		"https://pw.example/app/a b", "https://pw.example/app/a\n", "//pw.example/app/a", "javascript:alert(1)",
		"https://pw.example/app/\\a", "https://pw.example/app/ä", "https://pw.example/app/" + strings.Repeat("a", 3000),
	} {
		if p.Check(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if (LinkPolicy{PublicURL: "http://pw.lab"}).Check("http://pw.lab/a") == nil {
		t.Error("http accepted without allow_http")
	}
	if err := (LinkPolicy{PublicURL: "http://pw.lab", AllowHTTP: true}).Check("http://pw.lab/a"); err != nil {
		t.Error(err)
	}
	if (LinkPolicy{}).Check("https://pw.example/a") == nil {
		t.Error("empty public_url accepted")
	}
	if JoinLink("https://pw.example/", "/x") != "https://pw.example/x" {
		t.Error("JoinLink")
	}
}

func TestPrepare(t *testing.T) {
	p := LinkPolicy{PublicURL: "https://pw.example"}
	m := Message{Title: "a\nb\x00\u202ec", Text: strings.Repeat("é", 5000) + "\r\nx", Link: "https://pw.example/x"}
	got, err := p.prepare(m)
	if err != nil {
		t.Fatal(err)
	}
	if got.Title != "a bc" || got.Severity != SevInfo || len([]rune(got.Text)) != MaxText {
		t.Errorf("%q %q %d", got.Title, got.Severity, len([]rune(got.Text)))
	}
	if _, err := p.prepare(Message{Title: "t", Link: "https://pw.example/x", Severity: "urgent"}); err == nil {
		t.Error("bad severity")
	}
	if _, err := p.prepare(Message{Title: " \n", Link: "https://pw.example/x"}); err == nil {
		t.Error("empty title")
	}
}

func rcServer(t *testing.T, status *atomic.Int32, got *[]byte) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*got, _ = io.ReadAll(r.Body)
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("method/content-type: %s %s", r.Method, r.Header.Get("Content-Type"))
		}
		w.WriteHeader(int(status.Load()))
	}))
}

func TestRocketChatPayload(t *testing.T) {
	var st atomic.Int32
	st.Store(200)
	var body []byte
	srv := rcServer(t, &st, &body)
	defer srv.Close()
	rc, err := NewRocketChat(secret.New(srv.URL+"/hooks/ID/TOKEN"), true, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	m := Message{Title: evil, Text: evil + "\nline2", Link: "https://pw.example/proposals/1", Severity: SevCritical}
	if err := rc.Notify(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	var p map[string]any
	if err := json.Unmarshal(body, &p); err != nil || len(p) != 1 {
		t.Fatalf("payload must be exactly {text}: %s", body)
	}
	text := p["text"].(string)
	if strings.Contains(text, "@all") || strings.Contains(text, "@here") || strings.Contains(text, "@room") {
		t.Errorf("mention survives: %q", text)
	}
	// Untrusted text sits only inside one code span / one fence: after
	// removing backticks from the input there are exactly 2 + 6 backticks.
	if n := strings.Count(text, "`"); n != 8 {
		t.Errorf("backticks=%d: %q", n, text)
	}
	if !strings.HasPrefix(text, "*[CRITICAL]* `") || !strings.HasSuffix(text, "https://pw.example/proposals/1") {
		t.Errorf("shape: %q", text)
	}
	if strings.Count(text, "https://") != 5 { // inert copies in code (title, text) + our link
		t.Errorf("urls: %q", text)
	}
}

func TestRocketChatErrors(t *testing.T) {
	var st atomic.Int32
	var body []byte
	srv := rcServer(t, &st, &body)
	defer srv.Close()
	hook := srv.URL + "/hooks/ID/SECRETTOKEN"
	rc, _ := NewRocketChat(secret.New(hook), true, time.Second)
	rc.backoff = time.Millisecond
	st.Store(403)
	err := rc.Notify(context.Background(), okMsg())
	if err == nil || !strings.Contains(err.Error(), "403") || strings.Contains(err.Error(), "SECRETTOKEN") {
		t.Errorf("%v", err)
	}
	srv.Close() // transport error: url.Error would contain the URL
	err = rc.Notify(context.Background(), okMsg())
	if err == nil || strings.Contains(err.Error(), "SECRETTOKEN") || strings.Contains(err.Error(), "/hooks/") {
		t.Errorf("leak: %v", err)
	}
	for _, bad := range []string{"", "ftp://x/y", "http://h/x", "https:///x", "%zz"} {
		if _, err := NewRocketChat(secret.New(bad), false, 0); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestRetry(t *testing.T) {
	// answer returns a server that sends code first (every time with always) and counts the calls.
	answer := func(code int, always bool, n *atomic.Int32) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if n.Add(1) == 1 || always {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(code)
				return
			}
			w.WriteHeader(200)
		}))
	}
	for _, c := range []struct {
		name   string
		code   int
		always bool
		calls  int32
		fails  bool
	}{
		{"429 is refused, so it is sent again", 429, false, 2, false},
		{"at most one retry", 429, true, 2, true},
		{"a POST may have been taken despite the 503", 503, false, 1, true},
		{"no second POST after a 500", 500, true, 1, true},
		{"no retry on 400", 400, true, 1, true},
	} {
		var n atomic.Int32
		srv := answer(c.code, c.always, &n)
		rc, _ := NewRocketChat(secret.New(srv.URL+"/h"), true, time.Second)
		rc.backoff = time.Millisecond
		if err := rc.Notify(context.Background(), okMsg()); (err != nil) != c.fails || n.Load() != c.calls {
			t.Errorf("%s: err=%v calls=%d, want %d", c.name, err, n.Load(), c.calls)
		}
		srv.Close()
	}
	// an idempotent request (Matrix PUT with a transaction id) is still retried on 5xx
	var n atomic.Int32
	srv := answer(503, false, &n)
	defer srv.Close()
	if _, err := send(context.Background(), newHTTPClient(time.Second), time.Millisecond, http.MethodPut, srv.URL, nil, nil); err != nil || n.Load() != 2 {
		t.Errorf("PUT: err=%v calls=%d", err, n.Load())
	}
}

func TestNoRedirect(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(200)
	}))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	rc, _ := NewRocketChat(secret.New(srv.URL+"/h"), true, time.Second)
	if err := rc.Notify(context.Background(), okMsg()); err == nil || hits.Load() != 0 {
		t.Errorf("redirect followed: err=%v hits=%d", err, hits.Load())
	}
}

type matrixCapture struct {
	method, path, auth string
	body               matrixEvent
}

func matrixServer(t *testing.T, status int, caps *[]matrixCapture) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var c matrixCapture
		c.method, c.path, c.auth = r.Method, r.URL.EscapedPath(), r.Header.Get("Authorization")
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c.body); err != nil {
			t.Errorf("body: %v", err)
		}
		*caps = append(*caps, c)
		if status != 200 {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"errcode":"M_FORBIDDEN","error":"secret-bearer-xyz in text"}`))
			return
		}
		_, _ = w.Write([]byte(`{"event_id":"$e"}`))
	}))
}

func TestMatrixPayload(t *testing.T) {
	var caps []matrixCapture
	srv := matrixServer(t, 200, &caps)
	defer srv.Close()
	x, err := NewMatrix(srv.URL+"/", "!room:hs.example", secret.New("syt_TOKEN"), true, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	m := Message{Title: evil, Text: "a & b\n" + evil, Link: "https://pw.example/proposals/1?a=1&b=2", Severity: SevMedium}
	for i := 0; i < 2; i++ {
		if err := x.Notify(context.Background(), m); err != nil {
			t.Fatal(err)
		}
	}
	c := caps[0]
	if c.method != "PUT" || c.auth != "Bearer syt_TOKEN" ||
		!strings.HasPrefix(c.path, "/_matrix/client/v3/rooms/%21room:hs.example/send/m.room.message/pw-") {
		t.Errorf("%s %s %s", c.method, c.path, c.auth)
	}
	if c.path == caps[1].path {
		t.Error("txnId reused")
	}
	e := c.body
	if e.MsgType != "m.notice" || e.Format != "org.matrix.custom.html" || e.Mentions == nil || len(e.Mentions) != 0 {
		t.Errorf("%+v", e)
	}
	if strings.Contains(e.Body, "@all") || strings.Contains(e.Body, "@room") {
		t.Errorf("mention in body: %q", e.Body)
	}
	h := e.FormattedBody
	if strings.Contains(h, "<script") || strings.Contains(h, "[click](") && strings.Contains(h, "<a href=\"https://evil") {
		t.Errorf("html: %q", h)
	}
	// Only these tags may appear; untrusted text sits inside <code>/<pre>, which
	// Element does not linkify.
	rest := h
	for _, tag := range []string{"<strong>", "</strong>", "<code>", "</code>", "<pre>", "</pre>", "<br>", "</a>"} {
		rest = strings.ReplaceAll(rest, tag, "")
	}
	if strings.Count(h, "<a ") != 1 || strings.Count(rest, "<") != 1 { // the one <a href=...>
		t.Errorf("unexpected tags: %q", h)
	}
	if !strings.HasPrefix(h, "<strong><code>") || !strings.Contains(h, "<pre><code>") {
		t.Errorf("untrusted text not in code: %q", h)
	}
	if !strings.Contains(h, `<a href="https://pw.example/proposals/1?a=1&amp;b=2">`) || !strings.Contains(h, "a &amp; b\n") {
		t.Errorf("link/escaping: %q", h)
	}
	if strings.Contains(h, "@all") {
		t.Errorf("mention in html: %q", h)
	}
}

func TestMatrixErrors(t *testing.T) {
	var caps []matrixCapture
	srv := matrixServer(t, 403, &caps)
	x, _ := NewMatrix(srv.URL, "!r:hs", secret.New("TOKEN123"), true, time.Second)
	err := x.Notify(context.Background(), okMsg())
	if err == nil || !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "M_FORBIDDEN") ||
		strings.Contains(err.Error(), "secret-bearer") || strings.Contains(err.Error(), "TOKEN123") {
		t.Errorf("%v", err)
	}
	srv.Close()
	err = x.Notify(context.Background(), okMsg())
	if err == nil || strings.Contains(err.Error(), "/_matrix") || strings.Contains(err.Error(), "TOKEN123") {
		t.Errorf("leak: %v", err)
	}
	for _, c := range []struct{ hs, room string }{
		{"http://hs", "!r:hs"}, {"https://u:p@hs", "!r:hs"}, {"https://hs?x=1", "!r:hs"}, {"hs", "!r:hs"},
		{"https://hs", "r:hs"}, {"https://hs", "!r:hs/../x"}, {"https://hs", "#alias:hs"}, {"https://hs", ""},
	} {
		if _, err := NewMatrix(c.hs, c.room, secret.New("t"), false, 0); err == nil {
			t.Errorf("%+v accepted", c)
		}
	}
}

type fake struct {
	name string
	err  error
	n    int
}

func (f *fake) Name() string                          { return f.name }
func (f *fake) Notify(context.Context, Message) error { f.n++; return f.err }

func TestFanout(t *testing.T) {
	bad1, good, bad2 := &fake{name: "a", err: errors.New("boom1")}, &fake{name: "b"}, &fake{name: "c", err: errors.New("boom2")}
	f := Fanout{Targets: []Notifier{bad1, good, bad2}, Link: LinkPolicy{PublicURL: "https://pw.example"}}
	err := f.Send(context.Background(), Message{Title: "t", Link: "https://pw.example/x"})
	if good.n != 1 || bad2.n != 1 {
		t.Error("a failing target blocked the others")
	}
	if err == nil || !strings.Contains(err.Error(), "notify a: boom1") || !strings.Contains(err.Error(), "notify c: boom2") ||
		strings.Contains(err.Error(), "notify b") {
		t.Errorf("%v", err)
	}
	// invalid link: nothing is sent
	good.n = 0
	if f.Send(context.Background(), Message{Title: "t", Link: "https://evil.example/x"}) == nil || good.n != 0 {
		t.Error("invalid link must not be sent")
	}
	if (Fanout{}).Send(context.Background(), Message{}) != nil {
		t.Error("no targets must be a no-op")
	}
}

func TestDefang(t *testing.T) {
	for in, want := range map[string]string{
		"see https://evil.example/login now": "see https[:]//evil[.]example/login now",
		"www.evil.com":                       "www[.]evil[.]com",
		"mail a@b.co.uk":                     "mail a@b[.]co[.]uk",
		"host 10.0.0.1 down":                 "host 10[.]0[.]0[.]1 down",
		"openssl 3.0.11-1 -> 3.0.13-1":       "openssl 3.0.11-1 -> 3.0.13-1",
		"CVE-2026-0001 in 1.21-1+deb12u1":    "CVE-2026-0001 in 1.21-1+deb12u1",
		"Ende des Satzes. Neuer Satz":        "Ende des Satzes. Neuer Satz",
	} {
		if got := defang(in); got != want {
			t.Errorf("defang(%q) = %q, want %q", in, got, want)
		}
	}
	// end to end through prepare: nothing link-like reaches any target
	m, err := LinkPolicy{PublicURL: "https://pw.example"}.prepare(Message{
		Title: "x evil.example", Text: "go to https://evil.example", Link: "https://pw.example/p/1"})
	if err != nil || strings.Contains(m.Title+m.Text, "evil.example") || strings.Contains(m.Text, "://") {
		t.Fatalf("%+v %v", m, err)
	}
}

// A title must not be able to reorder the line it sits in: all bidi controls go.
func TestSafeTextDropsBidiControls(t *testing.T) {
	if got := SafeText("a\u202db\u2066c\u2069d\u200fe\u061cf\u202ag", 50); got != "abcdefg" {
		t.Errorf("%q", got)
	}
	m, err := LinkPolicy{PublicURL: "https://pw.example"}.prepare(Message{Title: "x\u202dy\u2067z", Text: "a\u200eb", Link: "https://pw.example/p/1"})
	if err != nil || m.Title != "xyz" || m.Text != "ab" {
		t.Errorf("%q %q %v", m.Title, m.Text, err)
	}
}
