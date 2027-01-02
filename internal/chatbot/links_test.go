package chatbot

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// linkLab is a plain-HTTP lab server on loopback; every hostname resolves to
// it, except those in private, which resolve to a private address.
func linkLab(t *testing.T, articles, redirectors []string, private []string, h http.HandlerFunc) (*Fetcher, string) {
	t.Helper()
	f, port := lab(t, articles, h)
	f.Redirectors = mustAllow(t, redirectors...)
	f.Resolver = func(_ context.Context, host string) ([]net.IP, error) {
		for _, p := range private {
			if host == p {
				return []net.IP{net.ParseIP("10.0.0.7")}, nil
			}
		}
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}
	return f, port
}

func redirHandler(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/to-article":
		http.Redirect(w, r, "http://www.heise.de"+port0(r)+"/news/1", http.StatusFound)
	case "/two-hops":
		http.Redirect(w, r, "http://t.co"+port0(r)+"/to-article", http.StatusFound)
	case "/to-off":
		http.Redirect(w, r, "http://evil.example"+port0(r)+"/x", http.StatusFound)
	case "/to-private":
		http.Redirect(w, r, "http://internal.t.co"+port0(r)+"/x", http.StatusFound)
	case "/loop":
		http.Redirect(w, r, "/loop", http.StatusFound)
	case "/meta":
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><head><META content="0; URL='http://www.heise.de` + port0(r) + `/news/1'" http-equiv="Refresh"></head><body>CVE-2026-9999 redirector body</body></html>`))
	case "/meta-off":
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<meta http-equiv="refresh" content="0;url=http://evil.example` + port0(r) + `/x">`))
	case "/js":
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<script>location.href="http://www.heise.de/news/1"</script>`))
	case "/news/1":
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<p>Fixed: CVE-2026-1000 and cve-2026-2000.</p>`))
	}
}

func TestResolve(t *testing.T) {
	f, port := linkLab(t, []string{"heise.de"}, []string{"share.google", "t.co"}, []string{"internal.t.co"}, redirHandler)
	res := func(p string) (*url.URL, error) {
		u, _ := url.Parse("http://share.google" + port + p)
		return f.Resolve(context.Background(), u)
	}
	for _, p := range []string{"/to-article", "/two-hops", "/meta"} {
		if u, err := res(p); err != nil || u.Hostname() != "www.heise.de" || u.Path != "/news/1" {
			t.Errorf("%s: %v %v", p, u, err)
		}
	}
	var na *NotAllowedError
	for _, p := range []string{"/to-off", "/meta-off"} {
		if _, err := res(p); !errors.As(err, &na) || na.Domain != "evil.example" || na.Via != "share.google" || na.Reason != "domain" {
			t.Errorf("%s: %v", p, err)
		}
	}
	for _, p := range []string{"/to-private", "/loop", "/js"} {
		_, err := res(p)
		if err == nil || errors.As(err, &na) {
			t.Errorf("%s: want a plain error, got %v", p, err)
		}
	}
	// https only without AllowHTTP
	f.AllowHTTP = false
	u, _ := url.Parse("http://share.google" + port + "/to-article")
	if _, err := f.Resolve(context.Background(), u); !errors.As(err, &na) || na.Reason != "scheme" {
		t.Errorf("http redirector: %v", err)
	}
}

func TestResolveHopCap(t *testing.T) {
	var n atomic.Int32
	f, port := linkLab(t, []string{"heise.de"}, []string{"t.co"}, nil, func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		http.Redirect(w, r, "http://t.co"+port0(r)+"/next", http.StatusFound)
	})
	u, _ := url.Parse("http://t.co" + port + "/start")
	if _, err := f.Resolve(context.Background(), u); err == nil {
		t.Fatal("endless chain resolved")
	}
	if n.Load() > maxRedirects+1 {
		t.Errorf("%d requests, cap is %d", n.Load(), maxRedirects+1)
	}
}

func linkHarness(t *testing.T, llmOn bool, domains, redirectors []string, text string) *harness {
	t.Helper()
	h := newHarness(t)
	f, port := linkLab(t, domains, redirectors, []string{"internal.t.co"}, redirHandler)
	h.opts.Fetcher = f
	if llmOn {
		var c atomic.Value
		c.Store(`{"cves":["CVE-2026-3000"],"products":[]}`)
		h.opts.Extractor = llmFake(t, &c)
	}
	h.hs.queue("s1", nil)
	h.hs.queue("s2", map[string][]map[string]any{roomG: {msg("$q", owner, strings.ReplaceAll(text, "PORT", port), after(time.Second))}})
	return h
}

func TestLinkNoLLMOffListGetsReply(t *testing.T) {
	h := linkHarness(t, false, []string{"heise.de"}, nil, "see https://share.google/abc")
	m := ask(t, h)
	if !strings.Contains(m.Body, "link not fetched: share[.]google is not on the article allowlist") {
		t.Errorf("reply:\n%s", m.Body)
	}
}

func TestLinkNoLLMAllowedArticleLooksUpCVEs(t *testing.T) {
	h := linkHarness(t, false, []string{"heise.de"}, nil, "http://www.heise.dePORT/news/1")
	m := ask(t, h)
	for _, w := range []string{"read (CVE ids found in the text: 2; AI product extraction off)", "CVE-2026-1000", "CVE-2026-2000"} {
		if !strings.Contains(m.Body, w) {
			t.Errorf("lacks %q:\n%s", w, m.Body)
		}
	}
}

func TestLinkWithLLMMergesRegexCVEs(t *testing.T) {
	h := linkHarness(t, true, []string{"heise.de"}, nil, "http://www.heise.dePORT/news/1")
	m := ask(t, h)
	for _, w := range []string{"CVE-2026-1000", "CVE-2026-2000", "CVE-2026-3000", "AI-extracted identifiers, 3 CVE ids"} {
		if !strings.Contains(m.Body, w) {
			t.Errorf("lacks %q:\n%s", w, m.Body)
		}
	}
}

func TestLinkRedirectorToAllowedTarget(t *testing.T) {
	for _, p := range []string{"/to-article", "/meta"} {
		h := linkHarness(t, false, []string{"heise.de"}, []string{"share.google"}, "http://share.googlePORT"+p)
		m := ask(t, h)
		for _, w := range []string{"Article www[.]heise[.]de (via share[.]google): read", "CVE-2026-1000"} {
			if !strings.Contains(m.Body, w) {
				t.Errorf("%s lacks %q:\n%s", p, w, m.Body)
			}
		}
		if strings.Contains(m.Body, "CVE-2026-9999") {
			t.Errorf("redirector body was read as an article:\n%s", m.Body)
		}
	}
}

func TestLinkRedirectorToOffListTargetIsNamed(t *testing.T) {
	h := linkHarness(t, false, []string{"heise.de"}, []string{"share.google"}, "http://share.googlePORT/to-off")
	m := ask(t, h)
	if !strings.Contains(m.Body, "link not fetched: evil[.]example is not on the article allowlist (via share[.]google)") {
		t.Errorf("reply:\n%s", m.Body)
	}
}

func TestLinkRedirectorUnresolvable(t *testing.T) {
	for _, p := range []string{"/to-private", "/loop", "/js"} {
		h := linkHarness(t, false, []string{"heise.de"}, []string{"share.google", "t.co"}, "http://share.googlePORT"+p)
		m := ask(t, h)
		if !strings.Contains(m.Body, "could not resolve the short link") {
			t.Errorf("%s:\n%s", p, m.Body)
		}
	}
}

func TestPrepareFailureKeepsLinkNotes(t *testing.T) {
	h := linkHarness(t, false, []string{"heise.de"}, nil, "https://evil.example/x")
	_ = h.fx.ro.Close()
	m := ask(t, h)
	for _, w := range []string{"link not fetched: evil[.]example is not on the article allowlist", "I could not read PatchSight's data"} {
		if !strings.Contains(m.Body, w) {
			t.Errorf("lacks %q:\n%s", w, m.Body)
		}
	}
}
