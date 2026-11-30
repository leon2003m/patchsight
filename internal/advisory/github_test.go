package advisory

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"patchsight/internal/secret"
)

func fixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/glpi-advisories.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func newTestClient(t *testing.T, h http.Handler, tok string) (*Client, *httptest.Server) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	return newClient(srv.URL, srv.Client().Transport, secret.New(tok)), srv
}

func TestParseFixture(t *testing.T) {
	advs, err := parseAdvisories("glpi-project/glpi", fixture(t))
	if err != nil || len(advs) != 3 {
		t.Fatalf("%v %+v", err, advs)
	}
	a := advs[0]
	if a.GHSA != "GHSA-j5vx-jrmw-2498" || a.CVE != "" || a.Severity != "MEDIUM" || a.Repo != "glpi-project/glpi" ||
		a.URL != "https://github.com/glpi-project/glpi/security/advisories/GHSA-j5vx-jrmw-2498" ||
		a.Summary != "Users names enumaration via the planning feature" ||
		len(a.Vulns) != 2 || a.Vulns[0].Range != ">= 9.2.0, < 11.0.0" || a.Vulns[0].Patched != "10.0.28" || a.Vulns[1].Patched != "11.0.10" {
		t.Errorf("%+v", a)
	}
	if advs[1].CVE != "CVE-2026-57151" || advs[1].Severity != "HIGH" {
		t.Errorf("%+v", advs[1])
	}
	if advs[2].Vulns[0].Patched != "10.0.23, 11.0.5" {
		t.Errorf("%+v", advs[2])
	}
}

func TestParseRules(t *testing.T) {
	const ok = `"ghsa_id":"GHSA-aaaa-bbbb-cccc","state":"published","summary":"s","vulnerabilities":[]`
	advs, err := parseAdvisories("o/r", []byte(`[
{`+ok+`,"severity":null,"cve_id":"not-a-cve","html_url":"javascript:alert(1)"},
{`+ok+`,"withdrawn_at":"2026-01-01T00:00:00Z"},
{"ghsa_id":"GHSA-dddd-eeee-ffff","state":"withdrawn","withdrawn_at":null},
{"ghsa_id":"GHSA-gggg-hhhh-jjjj","state":"draft"},
{"ghsa_id":"GHSA-2222-3333-4444","state":"published","summary":"a\u0000b\u001b[31m\nc","severity":"weird","html_url":"https://evil.example/x","vulnerabilities":[{"vulnerable_version_range":"< 2","patched_versions":null}]}
]`))
	if err != nil || len(advs) != 2 {
		t.Fatalf("%v %+v", err, advs)
	}
	if a := advs[0]; a.Severity != "UNKNOWN" || a.CVE != "" || a.URL != "" || len(a.Vulns) != 0 {
		t.Errorf("null severity, bad cve, bad url: %+v", a)
	}
	if a := advs[1]; a.Severity != "UNKNOWN" || a.URL != "" || strings.ContainsAny(a.Summary, "\x00\x1b\n") || a.Vulns[0].Patched != "" {
		t.Errorf("%+v", a)
	}
	for _, bad := range []string{`{}`, `[{"ghsa_id":"nope","state":"published"}]`, `[{"ghsa_id":"","state":"published"}]`, `not json`} {
		if _, err := parseAdvisories("o/r", []byte(bad)); err == nil {
			t.Errorf("%s: expected error", bad)
		}
	}
}

func TestFetchPagination(t *testing.T) {
	var reqs []string
	var auths []string
	var srv *httptest.Server
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqs = append(reqs, r.URL.RequestURI())
		auths = append(auths, r.Header.Get("Authorization"))
		if r.URL.Query().Get("after") == "" {
			w.Header().Set("Link", `<`+srv.URL+`/repositories/1/security-advisories?state=published&per_page=100&after=abc>; rel="next", <`+srv.URL+`/x>; rel="last"`)
			_, _ = w.Write([]byte(`[{"ghsa_id":"GHSA-aaaa-bbbb-cccc","state":"published","vulnerabilities":[]}]`))
			return
		}
		_, _ = w.Write([]byte(`[{"ghsa_id":"GHSA-2222-3333-4444","state":"published","vulnerabilities":[]}]`))
	})
	c, s := newTestClient(t, h, "tok123")
	srv = s
	advs, err := c.Fetch(context.Background(), "glpi-project/glpi")
	if err != nil || len(advs) != 2 || advs[1].GHSA != "GHSA-2222-3333-4444" {
		t.Fatalf("%v %+v", err, advs)
	}
	if len(reqs) != 2 || reqs[0] != "/repos/glpi-project/glpi/security-advisories?state=published&per_page=100" ||
		!strings.HasPrefix(reqs[1], "/repositories/1/security-advisories?") {
		t.Errorf("requests: %v", reqs)
	}
	if auths[0] != "Bearer tok123" || auths[1] != "Bearer tok123" {
		t.Errorf("auth: %v", auths)
	}
	// Anonymous: no Authorization header at all.
	reqs, auths = nil, nil
	c2 := newClient(s.URL, s.Client().Transport, secret.Secret{})
	if _, err := c2.Fetch(context.Background(), "glpi-project/glpi"); err != nil || auths[0] != "" {
		t.Errorf("anonymous: %v %v", err, auths)
	}
}

func TestFetchPageCapIsAnError(t *testing.T) {
	var n atomic.Int32
	var srv *httptest.Server
	c, s := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		w.Header().Set("Link", `<`+srv.URL+`/repositories/1/security-advisories?after=x>; rel="next"`)
		_, _ = w.Write([]byte(`[]`))
	}), "")
	srv = s
	advs, err := c.Fetch(context.Background(), "o/r")
	if err == nil || advs != nil || !strings.Contains(err.Error(), "pages") || int(n.Load()) != maxPages {
		t.Fatalf("err=%v advs=%v requests=%d", err, advs, n.Load())
	}
}

func TestFetchRefusesRedirects(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`[]`))
	}))
	t.Cleanup(target.Close)
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/leak", http.StatusFound)
	}), "SECRET-TOKEN")
	_, err := c.Fetch(context.Background(), "o/r")
	if err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("err = %v", err)
	}
	if hits.Load() != 0 {
		t.Fatal("the redirect was followed")
	}
	if strings.Contains(err.Error(), "SECRET-TOKEN") {
		t.Fatal("token in error")
	}
}

func TestFetchRefusesForeignNextLink(t *testing.T) {
	for _, link := range []string{
		"https://evil.example/repositories/1/security-advisories",
		"http://127.0.0.1:1/repos/o/r/security-advisories",
		"/relative/path",
		"{srv}/other/path",
		"https://user:pw@{host}/repos/o/r",
	} {
		var srv *httptest.Server
		c, s := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			l := strings.ReplaceAll(strings.ReplaceAll(link, "{srv}", srv.URL), "{host}", strings.TrimPrefix(srv.URL, "https://"))
			w.Header().Set("Link", `<`+l+`>; rel="next"`)
			_, _ = w.Write([]byte(`[]`))
		}), "t")
		srv = s
		if _, err := c.Fetch(context.Background(), "o/r"); err == nil {
			t.Errorf("%s: expected error", link)
		}
	}
}

func TestFetchOversizeResponse(t *testing.T) {
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("["))
		_, _ = w.Write([]byte(strings.Repeat(" ", maxPageBytes)))
		_, _ = w.Write([]byte("]"))
	}), "")
	if _, err := c.Fetch(context.Background(), "o/r"); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Fatalf("err = %v", err)
	}
}

func TestFetchStatusErrors(t *testing.T) {
	for _, code := range []int{403, 429, 404, 500, 301} {
		c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "https://api.github.com/elsewhere")
			w.WriteHeader(code)
			_, _ = w.Write([]byte("secret body Bearer abc"))
		}), "SECRET-TOKEN")
		_, err := c.Fetch(context.Background(), "o/r")
		if err == nil || !strings.Contains(err.Error(), fmt.Sprint(code)) || strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "secret body") {
			t.Errorf("%d: %v", code, err)
		}
	}
}

func TestFetchRejectsBadRepo(t *testing.T) {
	var n atomic.Int32
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { n.Add(1) }), "")
	for _, repo := range []string{"", "o", "o/../x", "o/r?x", "o/r/s", "../o/r", "o/r\n"} {
		if _, err := c.Fetch(context.Background(), repo); err == nil {
			t.Errorf("%q: expected error", repo)
		}
	}
	if n.Load() != 0 {
		t.Fatal("a request was made for an invalid repository")
	}
}

func TestFetchNeedsHTTPS(t *testing.T) {
	c := newClient("http://127.0.0.1:1", nil, secret.New("t"))
	if _, err := c.Fetch(context.Background(), "o/r"); err == nil {
		t.Fatal("http base accepted")
	}
}

func TestNextLink(t *testing.T) {
	for in, want := range map[string]string{
		`<https://a/b?x=1>; rel="next", <https://a/c>; rel="last"`: "https://a/b?x=1",
		`<https://a/c>; rel="last", <https://a/n>; rel="next"`:     "https://a/n",
		`<https://a/c>; rel="prev"`:                                "",
		``:                                                         "",
		`garbage`:                                                  "",
	} {
		if got := nextLink([]string{in}); got != want {
			t.Errorf("%q = %q, want %q", in, got, want)
		}
	}
}

// A range over the limit must not be cut into a shorter one that parses: it
// stays unusable, so the advisory goes to review.
func TestParseOverlongRangeStaysUnusable(t *testing.T) {
	rng := strings.Repeat(">= 1.0.0,", 27) + ">= 9.2.0, < 11.0.0"
	v, _ := ParseVersion("10.0.11")
	// the old cut at maxRange would have parsed and given "not in range"
	if in, err := InRange(rng[:maxRange], v); err != nil || in {
		t.Fatalf("test setup: the cut prefix must parse and not match: %v %v", in, err)
	}
	body := `[{"ghsa_id":"GHSA-aaaa-bbbb-cccc","state":"published","summary":"s","vulnerabilities":[{"vulnerable_version_range":"` + rng + `","patched_versions":"11.0.0"}]}]`
	advs, err := parseAdvisories("o/r", []byte(body))
	if err != nil || len(advs) != 1 || len(advs[0].Vulns) != 1 {
		t.Fatalf("%v %+v", err, advs)
	}
	if _, err := InRange(advs[0].Vulns[0].Range, v); err == nil {
		t.Errorf("an over-long range must be an error, got a verdict")
	}
}
