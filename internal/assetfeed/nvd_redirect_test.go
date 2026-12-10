package assetfeed

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"patchsight/internal/feedhttp"
	"patchsight/internal/secret"
)

// nvdRedirectFixture starts a mirror that redirects to path on target and a
// target that records the apiKey header. The dialer maps mirror.test and
// cdn.test to the two loopback servers.
func nvdRedirectFixture(t *testing.T, target string) (*http.Client, *string) {
	t.Helper()
	got := new(string)
	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*got = r.Header.Get("apiKey")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"resultsPerPage":0,"startIndex":0,"totalResults":0,"vulnerabilities":[]}`))
	}))
	t.Cleanup(cdn.Close)
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/moved" {
			*got = r.Header.Get("apiKey")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"resultsPerPage":0,"startIndex":0,"totalResults":0,"vulnerabilities":[]}`))
			return
		}
		http.Redirect(w, r, target, http.StatusFound)
	}))
	t.Cleanup(mirror.Close)
	hc := feedhttp.Client(5*time.Second, true, false) // the production policy of Runner.client
	hc.Transport = &http.Transport{DialContext: func(ctx context.Context, n, addr string) (net.Conn, error) {
		to := mirror.Listener.Addr().String()
		if strings.HasPrefix(addr, "cdn.test") {
			to = cdn.Listener.Addr().String()
		}
		return (&net.Dialer{}).DialContext(ctx, n, to)
	}}
	return hc, got
}

// The NVD API key goes only to the configured host: a redirect to another host
// is followed without the apiKey header (audit finding: key forwarded on a
// cross-host redirect).
func TestNVDAPIKeyNotSentToOtherHostOnRedirect(t *testing.T) {
	hc, got := nvdRedirectFixture(t, "http://cdn.test/rest/json/cves/2.0?cveId=CVE-2024-0001")
	c := &nvdClient{base: "http://mirror.test/rest/json/cves/2.0", key: secret.New("DUMMY-NVD-KEY-123"), http: hc, allowHTTP: true}
	if _, err := c.getCVE(context.Background(), "CVE-2024-0001"); err != nil {
		t.Fatal(err)
	}
	if *got != "" {
		t.Fatalf("apiKey header sent to the redirect target cdn.test: %q", *got)
	}
}

// A redirect on the same host keeps the key.
func TestNVDAPIKeyKeptOnSameHostRedirect(t *testing.T) {
	hc, got := nvdRedirectFixture(t, "http://mirror.test/moved")
	c := &nvdClient{base: "http://mirror.test/rest/json/cves/2.0", key: secret.New("DUMMY-NVD-KEY-123"), http: hc, allowHTTP: true}
	if _, err := c.getCVE(context.Background(), "CVE-2024-0001"); err != nil {
		t.Fatal(err)
	}
	if *got != "DUMMY-NVD-KEY-123" {
		t.Fatalf("apiKey header on a same-host redirect = %q", *got)
	}
}
