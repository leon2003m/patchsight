package mcpapi

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"patchsight/internal/store"
)

var testMeta = &ResourceMetadata{
	Resource:             "https://pw.example/mcp",
	AuthorizationServers: []string{"https://id.example/realms/pw"},
	ScopesSupported:      []string{"openid", "patchsight-mcp"},
}

// metaServer serves the handler with an Identify that counts its calls and a
// zero store (any store call would panic).
func metaServer(t *testing.T, rm *ResourceMetadata, identify Identify) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	if identify == nil {
		identify = testIdentify
	}
	h, err := Handler(Options{Store: &store.Store{}, Log: testLog, ResourceMetadata: rm,
		Identify: func(r *http.Request) (Caller, int) { calls.Add(1); return identify(r) }})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv, &calls
}

func doReq(t *testing.T, method, url string, hdr ...string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestResourceMetadataDocument(t *testing.T) {
	srv, calls := metaServer(t, testMeta, nil)
	for _, p := range []string{WellKnownPath, WellKnownPath + "/mcp"} {
		resp, body := doReq(t, "GET", srv.URL+p)
		if resp.StatusCode != 200 {
			t.Fatalf("GET %s: %d %s", p, resp.StatusCode, body)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("content type %q", ct)
		}
		if cc := resp.Header.Get("Cache-Control"); cc != "public, max-age=300" {
			t.Errorf("cache control %q", cc)
		}
		var got map[string]any
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatal(err)
		}
		want := map[string]any{
			"resource":                 "https://pw.example/mcp",
			"authorization_servers":    []any{"https://id.example/realms/pw"},
			"scopes_supported":         []any{"openid", "patchsight-mcp"},
			"bearer_methods_supported": []any{"header"},
		}
		gb, _ := json.Marshal(got)
		wb, _ := json.Marshal(want)
		if string(gb) != string(wb) {
			t.Errorf("document\n got %s\nwant %s", gb, wb)
		}
		resp, body = doReq(t, "HEAD", srv.URL+p)
		if resp.StatusCode != 200 || body != "" || resp.Header.Get("Content-Type") != "application/json" || resp.ContentLength <= 0 {
			t.Errorf("HEAD %s: %d %q %v", p, resp.StatusCode, body, resp.Header)
		}
		for _, m := range []string{"POST", "PUT", "DELETE", "OPTIONS"} {
			resp, _ = doReq(t, m, srv.URL+p)
			if resp.StatusCode != 405 || resp.Header.Get("Allow") != "GET, HEAD" {
				t.Errorf("%s %s: %d allow=%q", m, p, resp.StatusCode, resp.Header.Get("Allow"))
			}
		}
	}
	// identity headers, a foreign origin or a bearer token change nothing and Identify never runs
	resp, _ := doReq(t, "GET", srv.URL+WellKnownPath+"/mcp", "X-Forwarded-User", "u@x", "Origin", "https://evil.example", "Authorization", "Bearer x")
	if resp.StatusCode != 200 {
		t.Errorf("with headers: %d", resp.StatusCode)
	}
	if n := calls.Load(); n != 0 {
		t.Errorf("Identify called %d times on the well-known path", n)
	}
	// only the exact paths exist
	for _, p := range []string{WellKnownPath + "/", WellKnownPath + "/other", WellKnownPath + "/mcp/x", "/.well-known/oauth-authorization-server"} {
		if resp, _ := doReq(t, "GET", srv.URL+p); resp.StatusCode != 404 {
			t.Errorf("GET %s: %d", p, resp.StatusCode)
		}
	}
}

func TestResourceMetadataOmitsEmptyScopes(t *testing.T) {
	srv, _ := metaServer(t, &ResourceMetadata{Resource: "https://pw.example:8443/", AuthorizationServers: []string{"https://id.example"}}, nil)
	_, body := doReq(t, "GET", srv.URL+WellKnownPath)
	if strings.Contains(body, "scopes_supported") || !strings.Contains(body, `"resource":"https://pw.example:8443/"`) {
		t.Errorf("document %s", body)
	}
	// a root resource has no path form
	if resp, _ := doReq(t, "GET", srv.URL+WellKnownPath+"/mcp"); resp.StatusCode != 404 {
		t.Errorf("path form for root resource: %d", resp.StatusCode)
	}
}

func TestResourceMetadataOff(t *testing.T) {
	srv, _ := metaServer(t, nil, nil)
	for _, p := range []string{WellKnownPath, WellKnownPath + "/mcp"} {
		if resp, _ := doReq(t, "GET", srv.URL+p); resp.StatusCode != 404 {
			t.Errorf("GET %s without config: %d", p, resp.StatusCode)
		}
	}
	resp, _ := doReq(t, "POST", srv.URL+Path)
	if resp.StatusCode != 401 || resp.Header.Get("WWW-Authenticate") != "" {
		t.Errorf("401 without config: %d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
}

func TestResourceMetadataChallenge(t *testing.T) {
	srv, _ := metaServer(t, testMeta, nil)
	resp, _ := doReq(t, "POST", srv.URL+Path, "Content-Type", "application/json")
	want := `Bearer resource_metadata="https://pw.example/.well-known/oauth-protected-resource/mcp"`
	if resp.StatusCode != 401 || resp.Header.Get("WWW-Authenticate") != want {
		t.Errorf("401: %d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
	resp, _ = doReq(t, "POST", srv.URL+Path, "X-Forwarded-User", "u@x", "X-Test-Scope", "empty")
	if resp.StatusCode != 403 || resp.Header.Get("WWW-Authenticate") != "" {
		t.Errorf("403: %d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
	// a foreign origin is refused before identity, without the challenge
	resp, _ = doReq(t, "POST", srv.URL+Path, "Origin", "https://evil.example")
	if resp.StatusCode != 403 || resp.Header.Get("WWW-Authenticate") != "" {
		t.Errorf("origin 403: %d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
	// a nested resource path keeps its full path in the URL
	srv2, _ := metaServer(t, &ResourceMetadata{Resource: "https://pw.example/api/mcp", AuthorizationServers: []string{"https://id.example"}}, nil)
	resp, _ = doReq(t, "POST", srv2.URL+Path)
	if got := resp.Header.Get("WWW-Authenticate"); got != `Bearer resource_metadata="https://pw.example/.well-known/oauth-protected-resource/api/mcp"` {
		t.Errorf("nested: %q", got)
	}
	if resp, _ := doReq(t, "GET", srv2.URL+WellKnownPath+"/api/mcp"); resp.StatusCode != 200 {
		t.Errorf("nested path form: %d", resp.StatusCode)
	}
}

func TestResourceMetadataInvalid(t *testing.T) {
	for _, rm := range []*ResourceMetadata{
		{Resource: "http://pw.example/mcp", AuthorizationServers: []string{"https://id.example"}},
		{Resource: "https://pw.example/mcp?x", AuthorizationServers: []string{"https://id.example"}},
		{Resource: "https://pw.example/{x}", AuthorizationServers: []string{"https://id.example"}},
		{Resource: "https://pw.example/m\"cp", AuthorizationServers: []string{"https://id.example"}},
		{Resource: "https://pw.example/mcp"},
	} {
		if _, err := Handler(Options{Store: &store.Store{}, Identify: testIdentify, Log: testLog, ResourceMetadata: rm}); err == nil {
			t.Errorf("accepted %+v", rm)
		}
	}
}
