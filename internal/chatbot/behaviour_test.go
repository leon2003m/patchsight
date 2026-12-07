package chatbot

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// These tests use the bot the way a chat user does: post a message, read the reply.

// askText posts one message in the global room and returns every reply.
func askText(t *testing.T, h *harness, text string, want int) []sentMsg {
	t.Helper()
	h.hs.queue("s1", nil)
	h.hs.queue("s2", map[string][]map[string]any{roomG: {msg("$q", owner, text, after(time.Second))}})
	stop := h.run(t)
	waitFor(t, "reply", func() bool { return len(h.hs.messages()) >= want })
	h.settle(t)
	stop()
	return h.hs.messages()
}

func TestSeveralCVEsInOneMessageAndDuplicates(t *testing.T) {
	h := newHarness(t)
	got := askText(t, h, "check CVE-2026-1000, cve-2026-1000, Cve-2026-2000 and CVE-2026-12345678", 1)
	if len(got) != 1 {
		t.Fatalf("want one reply, got %d", len(got))
	}
	b := got[0].Body
	if n := strings.Count(b, "CVE-2026-1000: AFFECTED"); n != 1 {
		t.Errorf("duplicate CVE answered %d times:\n%s", n, b)
	}
	for _, w := range []string{"CVE-2026-2000: no visible host", "CVE-2026-12345678: no visible host"} {
		if !strings.Contains(b, w) {
			t.Errorf("lacks %q:\n%s", w, b)
		}
	}
}

func TestMoreCVEsThanTheLimitIsSaid(t *testing.T) {
	h := newHarness(t)
	var ids []string
	for i := 0; i < 8; i++ {
		ids = append(ids, fmt.Sprintf("CVE-2026-%d", 3000+i))
	}
	got := askText(t, h, strings.Join(ids, " "), 1)
	b := got[0].Body
	if !strings.Contains(b, "CVE-2026-3004") || strings.Contains(b, "CVE-2026-3005:") {
		t.Errorf("limit of %d not applied:\n%s", maxCVEsPerMessage, b)
	}
	if !strings.Contains(b, "only the first 5 of 8 CVE ids were looked up") {
		t.Errorf("the reply does not say that CVE ids were skipped:\n%s", b)
	}
}

func TestMoreLinksThanTheLimitIsSaid(t *testing.T) {
	h := newHarness(t)
	got := askText(t, h, "https://a.example/1 https://b.example/2 https://c.example/3", 1)
	b := got[0].Body
	if !strings.Contains(b, "only the first 2 of 3 links were read") || strings.Contains(b, "c[.]example") {
		t.Errorf("reply:\n%s", b)
	}
}

func TestUppercaseSchemeLinkIsAnswered(t *testing.T) {
	h := newHarness(t)
	got := askText(t, h, "HTTPS://Evil.Example/x", 1)
	if !strings.Contains(strings.ToLower(got[0].Body), "link not fetched: evil[.]example is not on the article allowlist") {
		t.Errorf("reply:\n%s", got[0].Body)
	}
}

func TestCVEOnlyInContainerImage(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	d := "sha256:" + strings.Repeat("c", 64)
	snap := store.HostSnapshot{Name: "web1", ZabbixID: "9", ContainersKnown: true, Lang: &inventory.LangScan{},
		Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{},
		Containers: []inventory.Container{{Name: "app", ImageRef: "registry.example.org/app:1", ImageDigest: d, State: "running",
			ScanRef: "registry.example.org/app@" + d}}}
	if err := h.fx.st.ReplaceSnapshot(ctx, []store.HostSnapshot{snap}); err != nil {
		t.Fatal(err)
	}
	if err := h.fx.st.SaveImageScan(ctx, d, "registry.example.org/app@"+d, "db1", 0, []store.Finding{
		{Pkg: "musl", Installed: "1.2", VulnID: "CVE-2026-7000", Severity: "HIGH", FixedVersion: "1.3", Status: "fixed"}}); err != nil {
		t.Fatal(err)
	}
	got := askText(t, h, "CVE-2026-7000", 1)
	b := got[0].Body
	for _, w := range []string{"CVE-2026-7000: AFFECTED", "web1: musl 1.2", "in container app"} {
		if !strings.Contains(b, w) {
			t.Errorf("lacks %q:\n%s", w, b)
		}
	}
	if strings.Contains(b, "open proposal") {
		t.Errorf("a container finding has no proposal link:\n%s", b)
	}
}

func TestBidiControlsInUntrustedTextAreDropped(t *testing.T) {
	l := newLine().U("a\u202dB\u2066c\u2069d\u200fe\u061cf", 50)
	for _, r := range "\u202d\u2066\u2069\u200f\u061c" {
		if strings.ContainsRune(l.plain.String(), r) || strings.ContainsRune(l.html.String(), r) {
			t.Errorf("U+%04X kept: %q", r, l.plain.String())
		}
	}
	if l.plain.String() != "aBcdef" {
		t.Errorf("text: %q", l.plain.String())
	}
}

func TestOwnReplyIsNeverAnswered(t *testing.T) {
	// The bot's reply can come back through the sync as an m.text of the bot
	// user, even if the bot is on its own sender list. It must not start a loop.
	h := newHarness(t)
	h.opts.Senders = []string{owner, botID}
	h.opts.RoomGap = time.Second
	h.opts.Now = ticking()
	h.hs.queue("s1", nil)
	h.hs.queue("s2", map[string][]map[string]any{roomG: {msg("$q", owner, "CVE-2026-1000", after(time.Second))}})
	h.hs.queue("s3", map[string][]map[string]any{roomG: {msg("$echo", botID, "CVE-2026-1000: AFFECTED", after(2*time.Second))}})
	stop := h.run(t)
	h.settle(t)
	stop()
	if got := h.hs.messages(); len(got) != 1 {
		t.Fatalf("answers: %d", len(got))
	}
}

func TestSyncErrorsBackOffAndRecover(t *testing.T) {
	for _, code := range []int{429, 500, 502} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			h := newHarness(t)
			var syncs atomic.Int32
			h.hs.wrap(func(inner http.Handler, w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/sync") && r.URL.Query().Get("since") != "" && syncs.Add(1) <= 3 {
					w.Header().Set("Retry-After", "0")
					w.WriteHeader(code)
					_, _ = w.Write([]byte(`{"errcode":"M_LIMIT_EXCEEDED"}`))
					return
				}
				inner.ServeHTTP(w, r)
			})
			h.hs.queue("s1", nil)
			h.hs.queue("s2", map[string][]map[string]any{roomG: {msg("$q", owner, "CVE-2026-1000", after(time.Second))}})
			stop := h.run(t)
			waitFor(t, "reply after the errors", func() bool { return len(h.hs.messages()) == 1 })
			stop()
			if !strings.Contains(h.log.String(), "backing off") {
				t.Errorf("no backoff logged:\n%s", h.log.String())
			}
			if strings.Contains(h.log.String(), testToken) {
				t.Error("token in log")
			}
		})
	}
}

func TestUnknownSyncPositionStartsOverWithoutAnsweringHistory(t *testing.T) {
	h := newHarness(t)
	if err := h.state.SetSyncToken("stale"); err != nil {
		t.Fatal(err)
	}
	h.hs.wrap(func(inner http.Handler, w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/sync") && r.URL.Query().Get("since") == "stale" {
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"errcode":"M_UNKNOWN_POS"}`))
			return
		}
		inner.ServeHTTP(w, r)
	})
	// the restart sync carries history from before the start of the bot: not answered
	h.hs.queue("fresh", map[string][]map[string]any{roomG: {msg("$old", owner, "CVE-2026-1000", after(-time.Minute))}})
	h.hs.queue("next", map[string][]map[string]any{roomG: {msg("$new", owner, "CVE-2026-1000", after(time.Second))}})
	stop := h.run(t)
	waitFor(t, "reply", func() bool { return len(h.hs.messages()) >= 1 })
	h.settle(t)
	stop()
	got := h.hs.messages()
	if len(got) != 1 || got[0].ReplyTo != "$new" {
		t.Fatalf("answers: %+v", got)
	}
	if tok := h.state.SyncToken(); tok == "stale" || tok == "" {
		t.Errorf("token %q", tok)
	}
}

func TestFailedReplyDoesNotStopTheBot(t *testing.T) {
	h := newHarness(t)
	t.Cleanup(func() { t.Log(h.log.String()) })
	h.opts.RoomGap = time.Second
	h.opts.Now = ticking()
	var puts atomic.Int32
	h.hs.wrap(func(inner http.Handler, w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && puts.Add(1) <= 1 { // the first send fails (403 is not retried)
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`{"errcode":"M_FORBIDDEN"}`))
			return
		}
		inner.ServeHTTP(w, r)
	})
	h.hs.queue("s1", nil)
	h.hs.queue("s2", map[string][]map[string]any{roomG: {msg("$1", owner, "CVE-2026-1000", after(time.Second))}})
	h.hs.queue("s3", map[string][]map[string]any{roomG: {msg("$2", owner, "CVE-2026-1000", after(2*time.Second))}})
	stop := h.run(t)
	waitFor(t, "second reply", func() bool { return len(h.hs.messages()) == 1 || t.Failed() })
	t.Log(h.log.String())
	stop()
	if got := h.hs.messages(); got[0].ReplyTo != "$2" || !strings.Contains(h.log.String(), "reply failed") {
		t.Errorf("%+v\n%s", got, h.log.String())
	}
	if strings.Contains(h.log.String(), testToken) {
		t.Error("token in log")
	}
}

func TestSlowAndEndlessArticlesDoNotHangTheBot(t *testing.T) {
	h := newHarness(t)
	f, port := lab(t, []string{"heise.de"}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		if strings.HasSuffix(r.URL.Path, "/slow") {
			<-r.Context().Done() // never answers
			return
		}
		fl := w.(http.Flusher)
		for r.Context().Err() == nil {
			if _, err := io.WriteString(w, "CVE-2026-9999 "); err != nil {
				return
			}
			fl.Flush()
			time.Sleep(20 * time.Millisecond)
		}
	})
	f.Timeout = 400 * time.Millisecond
	h.opts.Fetcher = f
	h.hs.queue("s1", nil)
	h.hs.queue("s2", map[string][]map[string]any{roomG: {msg("$q", owner,
		"http://www.heise.de"+port+"/slow and http://www.heise.de"+port+"/endless", after(time.Second))}})
	start := time.Now()
	m := ask(t, h)
	if time.Since(start) > 10*time.Second {
		t.Errorf("took %v", time.Since(start))
	}
	if n := strings.Count(m.Body, "could not read the article"); n != 2 {
		t.Errorf("want 2 unreadable notes:\n%s", m.Body)
	}
	if strings.Contains(m.Body, "CVE-2026-9999") {
		t.Errorf("text of a failed fetch was used:\n%s", m.Body)
	}
}

func TestReplyIsBoundedForFiveCVEsWithHostileData(t *testing.T) {
	h := newHarness(t)
	got := askText(t, h, "CVE-2026-1000 CVE-2026-1001 CVE-2026-1002 CVE-2026-1003 CVE-2026-1004 https://x.example/a https://y.example/b", 1)
	m := got[0]
	if n := len([]rune(m.Body)); n > maxReplyRunes+400 {
		t.Errorf("reply has %d runes", n)
	}
	raw, _ := json.Marshal(m)
	if len(raw) > 60<<10 {
		t.Errorf("event is %d bytes", len(raw))
	}
	for _, bad := range []string{"<img", "onerror=alert(1)>", "http://evil.example"} {
		if strings.Contains(m.HTML, bad) {
			t.Errorf("html has %q", bad)
		}
	}
	if len(m.Mentions) != 0 {
		t.Errorf("mentions: %v", m.Mentions)
	}
}

func TestMessageNeverEchoesUserTextAsMarkup(t *testing.T) {
	h := newHarness(t)
	got := askText(t, h, "@room <b>CVE-2026-1000</b> [x](http://evil.example/p) https://evil.example/<script>alert(1)</script>", 1)
	m := got[0]
	if strings.Contains(m.HTML, "<script") || strings.Contains(m.HTML, "evil.example") || strings.Contains(m.Body, "evil.example") {
		t.Errorf("hostile text echoed:\nbody %s\nhtml %s", m.Body, m.HTML)
	}
	if strings.Contains(strings.ReplaceAll(m.Body, "@\u200b", ""), "@room") {
		t.Errorf("mention: %s", m.Body)
	}
}

// ticking is a clock that is 10 s later on each call after the first, so the
// per-room reply gap never blocks a test.
func ticking() func() time.Time {
	var n atomic.Int64
	return func() time.Time {
		k := n.Add(1) - 1
		if k == 0 {
			return t0
		}
		return t0.Add(time.Duration(k) * 10 * time.Second)
	}
}
